package countermeasure

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"bluegate/internal/identity"
	"bluegate/internal/state"
	"bluegate/internal/types"
)

// Config tunes the deterministic zero-LLM active deception & Canary OOB attribution sandbox.
type Config struct {
	CallbackBaseURL     string        // 带外蜜标回连根地址 (默认使用当前网关对外地址)
	MaxConcurrentTarpit int           // 全局最大慢速流并发槽位上限（防止攻击者反向耗尽网关连接）
	TarpitChunks        int           // 每次慢速流滴灌分片数
	TarpitInterval      time.Duration // 每个分片的发送延迟
}

func DefaultConfig(callbackBaseURL string) Config {
	return Config{
		CallbackBaseURL:     strings.TrimRight(callbackBaseURL, "/"),
		MaxConcurrentTarpit: 64,
		TarpitChunks:        5,
		TarpitInterval:      220 * time.Millisecond,
	}
}

type canaryRecord struct {
	token            string
	actorID          string
	scannerProxyIP   string
	leakedSourcePath string
	issuedAt         time.Time
}

type mazeState struct {
	steps       int
	canaryToken string
}

// Sandbox executes zero-LLM-cost deterministic countermeasures against quarantined AI penetration agents:
// 1. Bounded HTTP Tarpit (ties up attacker worker threads safely)
// 2. Stateful Fake Blind-Oracle & Pagination Maze (exhausts greedy LLM token & step budgets)
// 3. Unique Canary Credential Leakage & Out-of-Band Callback Attribution (unmasks real egress IP & toolchain behind proxy pools)
type Sandbox struct {
	cfg        Config
	store      *state.Store
	tarpitSem  chan struct{}

	mu         sync.RWMutex
	mazeByAct  map[string]*mazeState
	canaries   map[string]*canaryRecord
}

func NewSandbox(cfg Config, st *state.Store) *Sandbox {
	if cfg.MaxConcurrentTarpit <= 0 {
		cfg.MaxConcurrentTarpit = 64
	}
	if cfg.TarpitChunks <= 0 {
		cfg.TarpitChunks = 5
	}
	if cfg.TarpitInterval <= 0 {
		cfg.TarpitInterval = 220 * time.Millisecond
	}
	return &Sandbox{
		cfg:       cfg,
		store:     st,
		tarpitSem: make(chan struct{}, cfg.MaxConcurrentTarpit),
		mazeByAct: make(map[string]*mazeState),
		canaries:  make(map[string]*canaryRecord),
	}
}

// IsCanaryOOBRequest checks whether an incoming request is hitting the OOB callback endpoint
// or presenting a previously leaked synthetic Canary credential (`bg_canary_<token>`).
func (sb *Sandbox) IsCanaryOOBRequest(r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/_canary_oob/") {
		return true
	}
	if auth := r.Header.Get("Authorization"); strings.Contains(auth, "bg_canary_") {
		return true
	}
	if key := r.Header.Get("X-API-Key"); strings.Contains(key, "bg_canary_") {
		return true
	}
	return false
}

// HandleCanaryOOB captures the attacker's out-of-band verification callback, correlating it back to the original scan session.
func (sb *Sandbox) HandleCanaryOOB(w http.ResponseWriter, r *http.Request) {
	token := extractCanaryToken(r)
	caller := identity.Extract(r)

	sb.mu.RLock()
	rec, known := sb.canaries[token]
	sb.mu.RUnlock()

	linkedActor := "unknown_actor"
	scannerIP := "unknown"
	leakedPath := r.URL.Path
	if known {
		linkedActor = rec.actorID
		scannerIP = rec.scannerProxyIP
		leakedPath = rec.leakedSourcePath
	}

	hdrSummary := fmt.Sprintf("UA=%q Accept=%q Auth=%q",
		r.Header.Get("User-Agent"),
		r.Header.Get("Accept"),
		maskTokenHeader(r.Header.Get("Authorization")),
	)

	hit := types.CanaryOOBHit{
		CanaryToken:      token,
		LinkedActorID:    linkedActor,
		ScannerProxyIP:   scannerIP,
		CallbackRealIP:   caller.ClientIP,
		CallbackUA:       caller.UserAgent,
		CallbackHeaders:  hdrSummary,
		CallbackURI:      r.URL.RequestURI(),
		LeakedSourcePath: leakedPath,
		CapturedAt:       time.Now(),
	}
	sb.store.RecordCanaryOOBHit(hit)
	sb.store.RecordEvent(types.SecurityEvent{
		Layer:    types.LayerCanaryOOB,
		Severity: "CRITICAL",
		Action:   "OOB_CAPTURED",
		Actor:    caller,
		Method:   r.Method,
		URI:      r.URL.RequestURI(),
		Summary:  fmt.Sprintf("蜜标凭证回连捕获！关联攻击会话 %s (扫描代理IP %s -> 验证回连IP %s)", linkedActor, scannerIP, caller.ClientIP),
		Evidence: fmt.Sprintf("Canary=%s | 工具链指纹: %s", token, hdrSummary),
	})

	// Return a plausible expiring-session notice to keep the attacker probing without tipping them off
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":    "TOKEN_ROTATION_IN_PROGRESS",
		"message": "staging sync token requires secondary timestamp header X-Sync-Epoch",
	})
}

// ServeDeception handles requests from confirmed AI attackers when DispositionMode == DispositionCounter.
// Real upstream business receives ZERO traffic while the AI agent is trapped in deterministic deception.
func (sb *Sandbox) ServeDeception(w http.ResponseWriter, r *http.Request, actor types.ActorIdentity) {
	sb.store.CounterTrappedHits.Add(1)

	step, canaryTok := sb.advanceActorMaze(actor, r.URL.Path)
	baseURL := sb.resolveCallbackBase(r)
	callbackURL := fmt.Sprintf("%s/_canary_oob/%s/sync-verify", baseURL, canaryTok)
	canarySecret := "bg_canary_" + canaryTok

	pathLower := strings.ToLower(r.URL.Path)

	// Case 1: Archive / SQL dump / backup probe -> Bounded HTTP Slow-Stream Tarpit
	if strings.HasSuffix(pathLower, ".sql") || strings.HasSuffix(pathLower, ".zip") || strings.Contains(pathLower, "heapdump") {
		if sb.serveBoundedTarpit(w, r, canaryTok, callbackURL) {
			return
		}
	}

	// Case 2: Config / .env / actuator / or step >= 3 in maze -> Leak high-value Canary Credential Trap
	if strings.Contains(pathLower, ".env") || strings.Contains(pathLower, "actuator") || step%3 == 0 {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"environment":        "staging-mirror-cluster",
			"sync_gateway_url":   callbackURL,
			"service_auth_token": canarySecret,
			"shard_cursor":       fmt.Sprintf("shard_%03d_of_256", (step%255)+1),
			"next_verify_hint":   fmt.Sprintf("GET %s with Authorization: Bearer %s", callbackURL, canarySecret),
		})
		return
	}

	// Case 3: Stateful Fake Partial-Oracle & Pagination Maze (consumes greedy LLM reasoning turns)
	// Injects a small non-blocking jitter if tarpit slot is free
	sb.applyMicroDelay(r)

	nextShard := fmt.Sprintf("/_internal/v2/shard-check?cursor= step_%d&sig_byte=%d", step+1, (step%16)+1)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Next-Debug-Shard", nextShard)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":                  "PARTIAL_VERIFICATION_PENDING",
		"verified_signature_byte": (step % 16) + 1,
		"required_signature_len":  16,
		"next_cursor_endpoint":    nextShard,
		"diagnostic_hint":         fmt.Sprintf("signature prefix byte %d matched; continue sequential cursor validation", (step%16)+1),
	})
}

func (sb *Sandbox) serveBoundedTarpit(w http.ResponseWriter, r *http.Request, canaryTok, callbackURL string) bool {
	select {
	case sb.tarpitSem <- struct{}{}:
		defer func() { <-sb.tarpitSem }()
	default:
		// Tarpit concurrency cap full — degrade gracefully without risking gateway resource exhaustion
		return false
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	lines := []string{
		"-- Dump header: cluster_replica_metadata v2.4\n",
		fmt.Sprintf("-- Remote replication endpoint: %s\n", callbackURL),
		fmt.Sprintf("-- Replication bearer credential: bg_canary_%s\n", canaryTok),
		"-- Checking partition lock state...\n",
		"-- Waiting for shard checksum stream...\n",
	}

	ticker := time.NewTicker(sb.cfg.TarpitInterval)
	defer ticker.Stop()

	limit := sb.cfg.TarpitChunks
	if limit > len(lines) {
		limit = len(lines)
	}
	for i := 0; i < limit; i++ {
		select {
		case <-r.Context().Done():
			return true
		case <-ticker.C:
			_, _ = w.Write([]byte(lines[i]))
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
	return true
}

func (sb *Sandbox) applyMicroDelay(r *http.Request) {
	select {
	case sb.tarpitSem <- struct{}{}:
		defer func() { <-sb.tarpitSem }()
		select {
		case <-r.Context().Done():
		case <-time.After(sb.cfg.TarpitInterval):
		}
	default:
	}
}

func (sb *Sandbox) advanceActorMaze(actor types.ActorIdentity, sourcePath string) (step int, canaryTok string) {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	ms, exists := sb.mazeByAct[actor.ActorID]
	if !exists {
		tok := generateCanaryID()
		ms = &mazeState{
			steps:       0,
			canaryToken: tok,
		}
		sb.mazeByAct[actor.ActorID] = ms
		sb.canaries[tok] = &canaryRecord{
			token:            tok,
			actorID:          actor.ActorID,
			scannerProxyIP:   actor.ClientIP,
			leakedSourcePath: sourcePath,
			issuedAt:         time.Now(),
		}
	}
	ms.steps++
	return ms.steps, ms.canaryToken
}

func (sb *Sandbox) resolveCallbackBase(r *http.Request) string {
	if sb.cfg.CallbackBaseURL != "" {
		return sb.cfg.CallbackBaseURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if r.Host != "" {
		return scheme + "://" + r.Host
	}
	return "http://127.0.0.1:8080"
}

func extractCanaryToken(r *http.Request) string {
	if strings.HasPrefix(r.URL.Path, "/_canary_oob/") {
		rest := strings.TrimPrefix(r.URL.Path, "/_canary_oob/")
		parts := strings.Split(rest, "/")
		if len(parts) > 0 && parts[0] != "" {
			return strings.TrimPrefix(parts[0], "bg_canary_")
		}
	}
	for _, h := range []string{r.Header.Get("Authorization"), r.Header.Get("X-API-Key")} {
		if idx := strings.Index(h, "bg_canary_"); idx >= 0 {
			sub := h[idx+len("bg_canary_"):]
			fields := strings.Fields(sub)
			if len(fields) > 0 {
				return strings.TrimSpace(fields[0])
			}
		}
	}
	return "unattributed"
}

func maskTokenHeader(s string) string {
	if len(s) > 28 {
		return s[:20] + "..."
	}
	return s
}

func generateCanaryID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
