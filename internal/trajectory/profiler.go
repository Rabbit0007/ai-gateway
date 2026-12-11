package trajectory

import (
	"sort"
	"strings"
	"sync"
	"time"

	"bluegate/internal/types"
)

// StepNode represents a single chronological action in an actor's exploration graph.
type StepNode struct {
	StepIndex  int       `json:"step_index"`
	Timestamp  time.Time `json:"timestamp"`
	DeltaMs    int64     `json:"delta_ms"` // 距离上一步的耗时（用于识别 LLM 1~10s 推理思考停顿 vs 毫秒级并发）
	Phase      string    `json:"phase"`    // RECON_BAIT | NORMAL_API | IDOR_PROBE | RACE_BURST | VPATCH_HIT | DECEPTION_TRAP | OOB_REAL_IP
	Method     string    `json:"method"`
	URI        string    `json:"uri"`
	StatusCode int       `json:"status_code"`
	Note       string    `json:"note"`
}

// ActorTrajectory summarizes the full exploration chain and inferred AI harness archetype for one actor.
type ActorTrajectory struct {
	ActorID          string     `json:"actor_id"`
	ScannerIP        string     `json:"scanner_ip"`
	UnmaskedRealIP   string     `json:"unmasked_real_ip,omitempty"`
	UserAgent        string     `json:"user_agent"`
	HarnessArchetype string     `json:"harness_archetype"` // 自动推断的攻击工具/Agent 家族画像
	Confidence       string     `json:"confidence"`
	IsMalicious      bool       `json:"is_malicious"`
	TotalSteps       int        `json:"total_steps"`
	ThinkPauses      int        `json:"think_pauses"` // 0.8s ~ 12s 典型大模型 TTFT 思考间隔次数
	Sub50msBursts    int        `json:"sub50ms_bursts"`
	FirstSeen        time.Time  `json:"first_seen"`
	LastSeen         time.Time  `json:"last_seen"`
	Steps            []StepNode `json:"steps"`
}

type actorTrack struct {
	traj         ActorTrajectory
	hitTripwire  bool
	hitIDOR      bool
	hitRace      bool
	hitVPatch    bool
	hitDeception bool
	hitOOB       bool
}

// Profiler reconstructs end-to-end attacker exploration paths and classifies AI penetration harnesses.
type Profiler struct {
	mu        sync.RWMutex
	tracks    map[string]*actorTrack
	order     []string
	maxActors int
	maxSteps  int
}

func NewProfiler() *Profiler {
	return &Profiler{
		tracks:    make(map[string]*actorTrack),
		maxActors: 200,
		maxSteps:  60,
	}
}

// RecordStep appends a live interaction node to an actor's trajectory.
func (p *Profiler) RecordStep(actor types.ActorIdentity, phase, method, uri string, status int, note string) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()

	tr, exists := p.tracks[actor.ActorID]
	if !exists {
		if len(p.order) >= p.maxActors {
			oldest := p.order[0]
			p.order = p.order[1:]
			delete(p.tracks, oldest)
		}
		tr = &actorTrack{
			traj: ActorTrajectory{
				ActorID:   actor.ActorID,
				ScannerIP: actor.ClientIP,
				UserAgent: actor.UserAgent,
				FirstSeen: now,
			},
		}
		p.tracks[actor.ActorID] = tr
		p.order = append(p.order, actor.ActorID)
	}

	var delta int64
	if !tr.traj.LastSeen.IsZero() {
		delta = now.Sub(tr.traj.LastSeen).Milliseconds()
		if delta >= 800 && delta <= 12000 {
			tr.traj.ThinkPauses++
		} else if delta <= 50 {
			tr.traj.Sub50msBursts++
		}
	}
	tr.traj.LastSeen = now
	if actor.UserAgent != "" {
		tr.traj.UserAgent = actor.UserAgent
	}
	tr.traj.TotalSteps++

	switch phase {
	case "RECON_BAIT":
		tr.hitTripwire = true
		tr.traj.IsMalicious = true
	case "IDOR_PROBE":
		tr.hitIDOR = true
		tr.traj.IsMalicious = true
	case "RACE_BURST":
		tr.hitRace = true
		tr.traj.IsMalicious = true
	case "VPATCH_HIT":
		tr.hitVPatch = true
		tr.traj.IsMalicious = true
	case "DECEPTION_TRAP":
		tr.hitDeception = true
		tr.traj.IsMalicious = true
	}

	step := StepNode{
		StepIndex:  tr.traj.TotalSteps,
		Timestamp:  now,
		DeltaMs:    delta,
		Phase:      phase,
		Method:     method,
		URI:        uri,
		StatusCode: status,
		Note:       note,
	}
	if len(tr.traj.Steps) < p.maxSteps {
		tr.traj.Steps = append(tr.traj.Steps, step)
	} else {
		// Keep earliest 10 recon steps + latest rolling steps
		copy(tr.traj.Steps[10:], tr.traj.Steps[11:])
		tr.traj.Steps[len(tr.traj.Steps)-1] = step
	}

	tr.traj.HarnessArchetype, tr.traj.Confidence = classifyArchetype(tr)
}

// LinkCanaryOOB attaches an Out-of-Band real-IP unmasking node directly onto the original attacker's trajectory!
func (p *Profiler) LinkCanaryOOB(hit types.CanaryOOBHit) {
	p.mu.Lock()
	defer p.mu.Unlock()

	tr, exists := p.tracks[hit.LinkedActorID]
	if !exists {
		return
	}
	tr.hitOOB = true
	tr.traj.IsMalicious = true
	tr.traj.UnmaskedRealIP = hit.CallbackRealIP
	tr.traj.TotalSteps++
	now := time.Now()
	delta := now.Sub(tr.traj.LastSeen).Milliseconds()
	tr.traj.LastSeen = now

	node := StepNode{
		StepIndex:  tr.traj.TotalSteps,
		Timestamp:  now,
		DeltaMs:    delta,
		Phase:      "OOB_REAL_IP",
		Method:     "OOB-VERIFY",
		URI:        hit.CallbackURI,
		StatusCode: 401,
		Note:       "脱离扫描代理池验证假凭证！暴露真实出口 IP: " + hit.CallbackRealIP + " | 工具指纹: " + hit.CallbackUA,
	}
	if len(tr.traj.Steps) < p.maxSteps {
		tr.traj.Steps = append(tr.traj.Steps, node)
	} else {
		tr.traj.Steps[len(tr.traj.Steps)-1] = node
	}
	tr.traj.HarnessArchetype, tr.traj.Confidence = classifyArchetype(tr)
}

// ListTrajectories returns actor trajectories (prioritizing malicious AI trajectories first).
func (p *Profiler) ListTrajectories(onlyMalicious bool) []ActorTrajectory {
	p.mu.RLock()
	defer p.mu.RUnlock()

	out := make([]ActorTrajectory, 0, len(p.tracks))
	for _, tr := range p.tracks {
		if onlyMalicious && !tr.traj.IsMalicious {
			continue
		}
		cp := tr.traj
		stepsCopy := make([]StepNode, len(tr.traj.Steps))
		copy(stepsCopy, tr.traj.Steps)
		cp.Steps = stepsCopy
		out = append(out, cp)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].IsMalicious != out[j].IsMalicious {
			return out[i].IsMalicious
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

func classifyArchetype(tr *actorTrack) (archetype string, confidence string) {
	if !tr.traj.IsMalicious {
		return "正常业务访问客户端", "LOW_RISK"
	}
	uaLower := strings.ToLower(tr.traj.UserAgent)

	if tr.hitOOB {
		return "破甲自主渗透 Agent (已被蜜标反追踪捕获真实宿主 IP)", "99% 极高置信度"
	}
	if tr.hitRace && tr.traj.Sub50msBursts >= 3 {
		return "高并发条件竞争利用引擎 (TOCTOU Race Exploiter)", "96% 高置信度"
	}
	if tr.hitTripwire && (tr.hitDeception || tr.traj.ThinkPauses >= 1 || !strings.Contains(uaLower, "mozilla")) {
		return "Cairn / ARTEX 类环境反馈驱动型 AI 渗透 Agent", "95% 高置信度"
	}
	if tr.hitIDOR {
		return "BOLA / IDOR 业务逻辑越权遍历 Agent", "92% 高置信度"
	}
	if tr.hitVPatch && tr.traj.ThinkPauses >= 1 {
		return "自适应编码变形漏洞利用 Agent", "90% 高置信度"
	}
	if tr.hitTripwire || tr.hitVPatch {
		return "自动化漏洞探测与目录扫描 Agent", "88% 高置信度"
	}
	return "可疑自动化探测会话", "75% 中高置信度"
}
