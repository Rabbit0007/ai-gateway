package concurrency

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"bluegate/internal/state"
	"bluegate/internal/types"
)

var numPathSeg = regexp.MustCompile(`^\d+$`)

// Config defines limits against AI TOCTOU race-condition bursts on state-mutating write APIs.
type Config struct {
	MaxInFlightWritesPerActor int           // 同一身份对同一写接口允许的最大同时在途并发数 (默认 2)
	BurstWindow               time.Duration // 瞬时并发脉冲检测窗口 (默认 250ms)
	MaxBurstWritesInWindow    int           // 脉冲窗口内同一写接口最大允许写请求数 (默认 6)
	ViolationsToQuarantine    int           // 连续触发并发竞争阻断多少次后直接熔断封禁该会话 (默认 4)
	QuarantineTTL             time.Duration
}

func DefaultConfig() Config {
	return Config{
		MaxInFlightWritesPerActor: 2,
		BurstWindow:               250 * time.Millisecond,
		MaxBurstWritesInWindow:    6,
		ViolationsToQuarantine:    4,
		QuarantineTTL:             1 * time.Hour,
	}
}

type slotState struct {
	inFlight    int
	recentTS    []time.Time
	violations  int
	lastTouched time.Time
}

// Guard prevents AI agents from exploiting database race conditions (coupon double-spend, balance withdrawal TOCTOU)
// by enforcing per-Actor, per-write-route in-flight concurrency locks and sub-second burst caps.
type Guard struct {
	cfg   Config
	store *state.Store

	mu    sync.Mutex
	slots map[string]*slotState
}

func NewGuard(cfg Config, st *state.Store) *Guard {
	return &Guard{
		cfg:   cfg,
		store: st,
		slots: make(map[string]*slotState),
	}
}

// Acquire checks whether a state-mutating request (POST/PUT/PATCH/DELETE) is part of a race-condition burst.
// Returns (allowed=true, releaseFunc) for normal writes; caller MUST defer releaseFunc().
func (g *Guard) Acquire(r *http.Request, actor types.ActorIdentity) (allowed bool, release func(), reason string) {
	if !isStateMutatingMethod(r.Method) {
		return true, func() {}, ""
	}

	routeKey := r.Method + " " + normalizeWritePath(r.URL.Path)
	slotKey := actor.ActorID + "|" + routeKey
	now := time.Now()

	g.mu.Lock()
	st, ok := g.slots[slotKey]
	if !ok {
		st = &slotState{}
		g.slots[slotKey] = st
	}
	st.lastTouched = now

	// Prune burst timestamps outside BurstWindow
	cutoff := now.Add(-g.cfg.BurstWindow)
	idx := 0
	for idx < len(st.recentTS) && st.recentTS[idx].Before(cutoff) {
		idx++
	}
	if idx > 0 {
		st.recentTS = st.recentTS[idx:]
	}

	// Check 1: Simultaneous in-flight write lock violation
	if st.inFlight >= g.cfg.MaxInFlightWritesPerActor {
		st.violations++
		vCount := st.violations
		inF := st.inFlight
		g.mu.Unlock()

		msg := fmt.Sprintf("同一会话对写接口 %s 瞬时在途并发达 %d (上限 %d)，疑似条件竞争利用", routeKey, inF+1, g.cfg.MaxInFlightWritesPerActor)
		g.handleViolation(r, actor, routeKey, msg, vCount)
		return false, func() {}, msg
	}

	// Check 2: Sub-second micro-burst flood violation
	if len(st.recentTS) >= g.cfg.MaxBurstWritesInWindow {
		st.violations++
		vCount := st.violations
		bCount := len(st.recentTS) + 1
		g.mu.Unlock()

		msg := fmt.Sprintf("同一会话在 %dms 内对写接口 %s 突发 %d 次并发写请求", g.cfg.BurstWindow.Milliseconds(), routeKey, bCount)
		g.handleViolation(r, actor, routeKey, msg, vCount)
		return false, func() {}, msg
	}

	st.inFlight++
	st.recentTS = append(st.recentTS, now)
	g.mu.Unlock()

	released := false
	releaseFn := func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if !released {
			released = true
			if cur, exists := g.slots[slotKey]; exists && cur.inFlight > 0 {
				cur.inFlight--
			}
		}
	}
	return true, releaseFn, ""
}

func (g *Guard) handleViolation(r *http.Request, actor types.ActorIdentity, routeKey, detail string, violations int) {
	g.store.ConcurrencyBlocks.Add(1)
	if violations >= g.cfg.ViolationsToQuarantine {
		g.store.Quarantine(
			actor,
			types.LayerConcurrency,
			"高危并发条件竞争攻击熔断 ("+routeKey+")",
			detail,
			100,
			g.cfg.QuarantineTTL,
		)
		g.store.RecordEvent(types.SecurityEvent{
			Layer:    types.LayerConcurrency,
			Severity: "CRITICAL",
			Action:   "QUARANTINED",
			Actor:    actor,
			Method:   r.Method,
			URI:      r.URL.RequestURI(),
			Summary:  "检出 AI 并发条件竞争轰炸 (Race Condition)，已自动熔断封禁会话",
			Evidence: detail,
		})
		return
	}

	g.store.RecordEvent(types.SecurityEvent{
		Layer:    types.LayerConcurrency,
		Severity: "HIGH",
		Action:   "BLOCKED",
		Actor:    actor,
		Method:   r.Method,
		URI:      r.URL.RequestURI(),
		Summary:  "写接口并发互斥锁拦截额外竞争请求",
		Evidence: detail,
	})
}

func isStateMutatingMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
}

func normalizeWritePath(path string) string {
	parts := strings.Split(path, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if numPathSeg.MatchString(p) {
			out = append(out, "{id}")
		} else {
			out = append(out, p)
		}
	}
	return "/" + strings.Join(out, "/")
}
