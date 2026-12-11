package behavior

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"bluegate/internal/discovery"
	"bluegate/internal/state"
	"bluegate/internal/types"
)

var (
	numericSegRegex = regexp.MustCompile(`^\d+$`)
	uuidSegRegex    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexIDSegRegex   = regexp.MustCompile(`^[0-9a-fA-F]{16,64}$`)
	idParamNames    = map[string]bool{
		"id": true, "user_id": true, "userid": true, "uid": true,
		"order_id": true, "orderid": true, "account_id": true, "doc_id": true, "invoice_id": true,
	}
)

// Config controls thresholds for session-level behavioral circuit breaking.
type Config struct {
	WindowDuration          time.Duration
	QuarantineTTL           time.Duration
	QueueSize               int
	IDORDistinctThreshold   int // 窗口期内同一对象接口枚举不同 ID 数量阈值
	IDORForbiddenThreshold  int // 窗口期内同一对象接口越权失败 (401/403/404) 次数阈值
	ErrorBurstThreshold     int // 窗口期内累计 4xx/5xx 异常响应阈值
	SchemaMutationThreshold int // 窗口期内对同一接口注入未知异常参数组合次数阈值
	RiskQuarantineScore     int // 触发自动会话熔断的综合风险分阈值 (默认 100)
}

func DefaultConfig() Config {
	return Config{
		WindowDuration:          90 * time.Second,
		QuarantineTTL:           1 * time.Hour,
		QueueSize:               4096,
		IDORDistinctThreshold:   7,
		IDORForbiddenThreshold:  4,
		ErrorBurstThreshold:     12,
		SchemaMutationThreshold: 5,
		RiskQuarantineScore:     100,
	}
}

// SessionSummary provides live visibility into tracked session risk profiles for the UI dashboard.
type SessionSummary struct {
	ActorID             string    `json:"actor_id"`
	ClientIP            string    `json:"client_ip"`
	UserAgent           string    `json:"user_agent"`
	RequestCount        int       `json:"request_count"`
	ErrorCount          int       `json:"error_count"`
	MaxDistinctObjectID int       `json:"max_distinct_object_id"`
	AICadencePulses     int       `json:"ai_cadence_pulses"`
	SchemaDriftHits     int       `json:"schema_drift_hits"`
	RiskScore           int       `json:"risk_score"`
	Signals             []string  `json:"signals"`
	LastSeen            time.Time `json:"last_seen"`
}

type actorWindow struct {
	actor           types.ActorIdentity
	events          []timedEvent
	objectIDs       map[string]map[string]bool // routeTemplate -> set of object IDs
	objectErrors    map[string]int             // routeTemplate -> 401/403/404 count
	schemaMutations int
	aiPulses        int
	burstCount      int
	lastReqTime     time.Time
	lastFailRoute   string
	lastFailParams  string
	riskScore       int
	signals         []string
}

type timedEvent struct {
	ts         time.Time
	route      string
	statusCode int
}

type endpointSchema struct {
	sampleCount int
	knownParams map[string]int
}

// Engine consumes mirrored traffic completely off the critical path and detects
// BOLA/IDOR enumeration, API schema fuzzing, error bursts, and LLM closed-loop cadence.
type Engine struct {
	cfg       Config
	store     *state.Store
	inventory *discovery.Inventory
	queue     chan types.TrafficSample
	stopCh    chan struct{}

	mu       sync.RWMutex
	sessions map[string]*actorWindow
	schemas  map[string]*endpointSchema
}

func NewEngine(cfg Config, store *state.Store, inv *discovery.Inventory) *Engine {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 4096
	}
	e := &Engine{
		cfg:       cfg,
		store:     store,
		inventory: inv,
		queue:     make(chan types.TrafficSample, cfg.QueueSize),
		stopCh:    make(chan struct{}),
		sessions:  make(map[string]*actorWindow),
		schemas:   make(map[string]*endpointSchema),
	}
	go e.worker()
	return e
}

// Enqueue submits a mirrored transaction without ever blocking the main proxy goroutine.
func (e *Engine) Enqueue(sample types.TrafficSample) bool {
	select {
	case e.queue <- sample:
		return true
	default:
		return false
	}
}

func (e *Engine) Stop() {
	close(e.stopCh)
}

func (e *Engine) worker() {
	cleanupTicker := time.NewTicker(30 * time.Second)
	defer cleanupTicker.Stop()

	for {
		select {
		case <-e.stopCh:
			return
		case sample := <-e.queue:
			e.processSample(sample)
		case <-cleanupTicker.C:
			e.evictStaleSessions()
		}
	}
}

func (e *Engine) processSample(sm types.TrafficSample) {
	// Skip already quarantined sessions
	if _, q := e.store.IsQuarantined(sm.Actor); q {
		return
	}

	routeTemplate, extractedObjID := normalizeRouteAndObjectID(sm.Path, sm.QueryParams)
	routeKey := sm.Method + " " + routeTemplate
	paramSig := buildParamKeySignature(sm.QueryParams, sm.BodyParams)

	e.mu.Lock()
	win, exists := e.sessions[sm.Actor.ActorID]
	if !exists {
		win = &actorWindow{
			actor:        sm.Actor,
			objectIDs:    make(map[string]map[string]bool),
			objectErrors: make(map[string]int),
		}
		e.sessions[sm.Actor.ActorID] = win
	}
	win.actor = sm.Actor

	// Prune events outside sliding window
	cutoff := sm.Timestamp.Add(-e.cfg.WindowDuration)
	validIdx := 0
	for validIdx < len(win.events) && win.events[validIdx].ts.Before(cutoff) {
		validIdx++
	}
	if validIdx > 0 {
		win.events = win.events[validIdx:]
		if len(win.events) == 0 {
			// Window rolled completely; reset window counters
			win.objectIDs = make(map[string]map[string]bool)
			win.objectErrors = make(map[string]int)
			win.schemaMutations = 0
			win.aiPulses = 0
		}
	}

	// 1. Detect LLM Closed-Loop Cadence:
	// Rapid tool burst (<350ms gap, >=2 requests) -> LLM inference pause (800ms ~ 12s) -> adaptive parameter mutation on previous failing route!
	if !win.lastReqTime.IsZero() {
		gap := sm.Timestamp.Sub(win.lastReqTime)
		if gap <= 350*time.Millisecond {
			win.burstCount++
		} else if gap >= 750*time.Millisecond && gap <= 12*time.Second {
			if win.burstCount >= 1 && routeKey == win.lastFailRoute && paramSig != win.lastFailParams {
				win.aiPulses++
			}
			win.burstCount = 0
		} else {
			win.burstCount = 0
		}
	}
	win.lastReqTime = sm.Timestamp
	if sm.StatusCode >= 400 {
		win.lastFailRoute = routeKey
		win.lastFailParams = paramSig
	}

	// 2. Record event & error counts
	win.events = append(win.events, timedEvent{
		ts:         sm.Timestamp,
		route:      routeKey,
		statusCode: sm.StatusCode,
	})

	// 3. Track BOLA / IDOR horizontal object enumeration
	if extractedObjID != "" {
		if win.objectIDs[routeKey] == nil {
			win.objectIDs[routeKey] = make(map[string]bool)
		}
		win.objectIDs[routeKey][extractedObjID] = true
		if sm.StatusCode == 401 || sm.StatusCode == 403 || sm.StatusCode == 404 {
			win.objectErrors[routeKey]++
		}
	}

	// 4. API Schema baseline learning vs unexpected parameter mutation detection
	sc, hasSchema := e.schemas[routeKey]
	if !hasSchema {
		sc = &endpointSchema{knownParams: make(map[string]int)}
		e.schemas[routeKey] = sc
	}
	if sc.sampleCount >= 5 {
		// Check if request introduces unknown parameters not seen in clean baseline
		for k := range sm.QueryParams {
			if sc.knownParams["q:"+k] == 0 {
				win.schemaMutations++
				break
			}
		}
		for k := range sm.BodyParams {
			if sc.knownParams["b:"+k] == 0 {
				win.schemaMutations++
				break
			}
		}
	}

	// Compute composite risk score & human-readable signals
	score, signals, primaryReason := e.evaluateRiskLocked(win)
	win.riskScore = score
	win.signals = signals

	// Only learn schema & store normal replay corpus from clean, low-risk 2xx requests
	isCleanNormal := sm.StatusCode >= 200 && sm.StatusCode < 300 && score < 35
	if isCleanNormal {
		sc.sampleCount++
		for k := range sm.QueryParams {
			sc.knownParams["q:"+k]++
		}
		for k := range sm.BodyParams {
			sc.knownParams["b:"+k]++
		}
	}
	e.mu.Unlock()

	if isCleanNormal {
		e.store.AddNormalSample(sm)
		if e.inventory != nil {
			e.inventory.Observe(sm)
		}
	}

	if score >= e.cfg.RiskQuarantineScore {
		evidence := strings.Join(signals, "；")
		e.store.BehaviorBlocks.Add(1)
		e.store.Quarantine(
			sm.Actor,
			types.LayerBehavior,
			primaryReason,
			evidence,
			score,
			e.cfg.QuarantineTTL,
		)
		e.store.RecordEvent(types.SecurityEvent{
			Layer:    types.LayerBehavior,
			Severity: "HIGH",
			Action:   "QUARANTINED",
			Actor:    sm.Actor,
			Method:   sm.Method,
			URI:      sm.Path + formatQuery(sm.RawQuery),
			Summary:  fmt.Sprintf("会话行为熔断 (风险分 %d)：%s", score, primaryReason),
			Evidence: evidence,
		})
	}
}

func (e *Engine) evaluateRiskLocked(win *actorWindow) (int, []string, string) {
	score := 0
	var signals []string
	primaryReason := "会话级 AI 异常探测行为超限"

	// Signal A: BOLA / IDOR Horizontal Object Enumeration
	maxIDs := 0
	maxIDRoute := ""
	maxForbiddenIDs := 0
	for route, idSet := range win.objectIDs {
		if len(idSet) > maxIDs {
			maxIDs = len(idSet)
			maxIDRoute = route
		}
		if win.objectErrors[route] > maxForbiddenIDs {
			maxForbiddenIDs = win.objectErrors[route]
		}
	}
	if maxIDs >= e.cfg.IDORDistinctThreshold {
		score += 75
		signals = append(signals, fmt.Sprintf("水平越权对象遍历 (%s 连续枚举 %d 个不同对象 ID)", maxIDRoute, maxIDs))
		primaryReason = "疑似 BOLA/IDOR 水平越权批量对象枚举"
	} else if maxIDs >= 4 {
		score += 35
	}
	if maxForbiddenIDs >= e.cfg.IDORForbiddenThreshold {
		score += 65
		signals = append(signals, fmt.Sprintf("对象接口连续触发 %d 次越权/不存在拒绝 (401/403/404)", maxForbiddenIDs))
		primaryReason = "BOLA/IDOR 越权试探连续触发权限拒绝"
	}

	// Signal B: Sliding-window 4xx/5xx probing storm
	errCount := 0
	distinctErrRoutes := make(map[string]bool)
	for _, ev := range win.events {
		if ev.statusCode >= 400 {
			errCount++
			distinctErrRoutes[ev.route] = true
		}
	}
	if errCount >= e.cfg.ErrorBurstThreshold {
		score += 70
		signals = append(signals, fmt.Sprintf("高频异常探测风暴 (%d 秒内累计 %d 次错误响应，涉及 %d 个端点)",
			int(e.cfg.WindowDuration.Seconds()), errCount, len(distinctErrRoutes)))
		if primaryReason == "会话级 AI 异常探测行为超限" {
			primaryReason = "高频接口与参数异常探测风暴"
		}
	} else if errCount >= e.cfg.ErrorBurstThreshold/2 {
		score += 30
	}

	// Signal C: API Schema unexpected parameter fuzzing
	if win.schemaMutations >= e.cfg.SchemaMutationThreshold {
		score += 50
		signals = append(signals, fmt.Sprintf("API Schema 参数结构变异 Fuzzing (%d 次注入非基线参数)", win.schemaMutations))
	}

	// Signal D: LLM Closed-Loop Inference Cadence (Burst -> LLM Think Pause -> Targeted Param Mutation)
	if win.aiPulses >= 2 {
		score += 45
		signals = append(signals, fmt.Sprintf("检出 LLM 闭环推理脉冲节律 (%d 次 [突发探测->秒级思考->自适应参数变形])", win.aiPulses))
	}

	return score, signals, primaryReason
}

// ListSessionProfiles returns active tracked sessions sorted by risk score descending.
func (e *Engine) ListSessionProfiles() []SessionSummary {
	e.mu.RLock()
	defer e.mu.RUnlock()

	out := make([]SessionSummary, 0, len(e.sessions))
	for id, win := range e.sessions {
		errCount := 0
		for _, ev := range win.events {
			if ev.statusCode >= 400 {
				errCount++
			}
		}
		maxIDs := 0
		for _, set := range win.objectIDs {
			if len(set) > maxIDs {
				maxIDs = len(set)
			}
		}
		sigs := make([]string, len(win.signals))
		copy(sigs, win.signals)
		out = append(out, SessionSummary{
			ActorID:             id,
			ClientIP:            win.actor.ClientIP,
			UserAgent:           win.actor.UserAgent,
			RequestCount:        len(win.events),
			ErrorCount:          errCount,
			MaxDistinctObjectID: maxIDs,
			AICadencePulses:     win.aiPulses,
			SchemaDriftHits:     win.schemaMutations,
			RiskScore:           win.riskScore,
			Signals:             sigs,
			LastSeen:            win.lastReqTime,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

func (e *Engine) evictStaleSessions() {
	cutoff := time.Now().Add(-2 * e.cfg.WindowDuration)
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, win := range e.sessions {
		if win.lastReqTime.Before(cutoff) {
			delete(e.sessions, id)
		}
	}
}

func normalizeRouteAndObjectID(path string, queryParams map[string]string) (template string, objectID string) {
	parts := strings.Split(path, "/")
	norm := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if numericSegRegex.MatchString(p) || uuidSegRegex.MatchString(p) || hexIDSegRegex.MatchString(p) {
			norm = append(norm, "{id}")
			if objectID == "" {
				objectID = p
			}
		} else {
			norm = append(norm, p)
		}
	}
	template = "/" + strings.Join(norm, "/")
	if objectID == "" && len(queryParams) > 0 {
		for k, v := range queryParams {
			if idParamNames[strings.ToLower(k)] && v != "" {
				objectID = v
				break
			}
		}
	}
	return template, objectID
}

func buildParamKeySignature(q, b map[string]string) string {
	keys := make([]string, 0, len(q)+len(b))
	for k, v := range q {
		keys = append(keys, "q:"+k+"="+ truncateVal(v))
	}
	for k, v := range b {
		keys = append(keys, "b:"+k+"="+ truncateVal(v))
	}
	sort.Strings(keys)
	return strings.Join(keys, "&")
}

func truncateVal(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

func formatQuery(raw string) string {
	if raw == "" {
		return ""
	}
	return "?" + raw
}
