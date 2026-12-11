package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"bluegate/internal/types"
)

// Store manages quarantined actors, security event timeline, normal traffic corpus,
// battle reports, Canary OOB hits, disposition policy, and full JSON disk persistence.
type Store struct {
	mu sync.RWMutex

	quarantineByActor map[string]*types.QuarantineRecord
	quarantineByFP    map[string]*types.QuarantineRecord

	events       []types.SecurityEvent
	maxEvents    int
	normalCorpus []types.TrafficSample
	maxCorpus    int
	corpusDedup  map[string]struct{}

	oobHits    []types.CanaryOOBHit
	reports    []types.BattleReport
	persistDir string

	eventHook   func(types.SecurityEvent)
	oobHook     func(types.CanaryOOBHit)
	disposition atomic.Value // stores types.DispositionMode

	// Atomic metrics for lock-free hot path accounting
	TotalRequests       atomic.Int64
	PassThroughRequests atomic.Int64
	TripwireBlocks      atomic.Int64
	BehaviorBlocks      atomic.Int64
	ConcurrencyBlocks   atomic.Int64
	VPatchBlocks        atomic.Int64
	VPatchShadowHits    atomic.Int64
	CounterTrappedHits  atomic.Int64
	CanaryOOBCaptures   atomic.Int64
	FailOpenCount       atomic.Int64
	MirrorDroppedCount  atomic.Int64
}

func NewStore(persistDir string) *Store {
	s := &Store{
		quarantineByActor: make(map[string]*types.QuarantineRecord),
		quarantineByFP:    make(map[string]*types.QuarantineRecord),
		events:            make([]types.SecurityEvent, 0, 256),
		maxEvents:         1000,
		normalCorpus:      make([]types.TrafficSample, 0, 512),
		maxCorpus:         5000,
		corpusDedup:       make(map[string]struct{}),
		oobHits:           make([]types.CanaryOOBHit, 0, 32),
		reports:           make([]types.BattleReport, 0, 16),
		persistDir:        persistDir,
	}
	s.disposition.Store(types.DispositionBlock)

	if persistDir != "" {
		_ = os.MkdirAll(persistDir, 0o755)
		s.loadAllFromDisk()
	}
	return s
}

func (s *Store) SetHooks(onEvent func(types.SecurityEvent), onOOB func(types.CanaryOOBHit)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eventHook = onEvent
	s.oobHook = onOOB
}

func (s *Store) GetDispositionMode() types.DispositionMode {
	if v, ok := s.disposition.Load().(types.DispositionMode); ok {
		return v
	}
	return types.DispositionBlock
}

func (s *Store) SetDispositionMode(mode types.DispositionMode) {
	if mode != types.DispositionCounter {
		mode = types.DispositionBlock
	}
	s.disposition.Store(mode)
}

// IsQuarantined checks whether an incoming ActorID or its underlying Fingerprint is quarantined.
func (s *Store) IsQuarantined(actor types.ActorIdentity) (*types.QuarantineRecord, bool) {
	now := time.Now()
	s.mu.RLock()
	rec, ok := s.quarantineByActor[actor.ActorID]
	if !ok && actor.Fingerprint != "" {
		rec, ok = s.quarantineByFP[actor.Fingerprint]
	}
	if !ok || now.After(rec.ExpiresAt) {
		s.mu.RUnlock()
		return nil, false
	}
	copyRec := *rec
	s.mu.RUnlock()
	return &copyRec, true
}

func (s *Store) IncrementQuarantineHit(actor types.ActorIdentity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.quarantineByActor[actor.ActorID]; ok {
		rec.HitCount++
		return
	}
	if rec, ok := s.quarantineByFP[actor.Fingerprint]; ok {
		rec.HitCount++
	}
}

func (s *Store) Quarantine(actor types.ActorIdentity, layer types.DefenseLayer, reason, evidence string, riskScore int, ttl time.Duration) types.QuarantineRecord {
	now := time.Now()
	s.mu.Lock()
	if existing, ok := s.quarantineByActor[actor.ActorID]; ok && now.Before(existing.ExpiresAt) {
		existing.HitCount++
		existing.ExpiresAt = now.Add(ttl)
		if riskScore > existing.RiskScore {
			existing.RiskScore = riskScore
		}
		res := *existing
		snap := s.snapshotQuarantinesLocked()
		s.mu.Unlock()
		s.saveJSON("quarantines.json", snap)
		return res
	}

	rec := &types.QuarantineRecord{
		ActorID:   actor.ActorID,
		Actor:     actor,
		Layer:     layer,
		Reason:    reason,
		Evidence:  evidence,
		RiskScore: riskScore,
		BlockedAt: now,
		ExpiresAt: now.Add(ttl),
		HitCount:  1,
	}
	s.quarantineByActor[actor.ActorID] = rec
	if actor.Fingerprint != "" {
		s.quarantineByFP[actor.Fingerprint] = rec
	}
	res := *rec
	snap := s.snapshotQuarantinesLocked()
	s.mu.Unlock()

	s.saveJSON("quarantines.json", snap)
	return res
}

func (s *Store) Unquarantine(actorID string) bool {
	s.mu.Lock()
	rec, ok := s.quarantineByActor[actorID]
	if !ok {
		s.mu.Unlock()
		return false
	}
	delete(s.quarantineByActor, actorID)
	if rec.Actor.Fingerprint != "" {
		delete(s.quarantineByFP, rec.Actor.Fingerprint)
	}
	snap := s.snapshotQuarantinesLocked()
	s.mu.Unlock()

	s.saveJSON("quarantines.json", snap)
	return true
}

func (s *Store) ClearAllQuarantines() {
	s.mu.Lock()
	s.quarantineByActor = make(map[string]*types.QuarantineRecord)
	s.quarantineByFP = make(map[string]*types.QuarantineRecord)
	s.mu.Unlock()
	s.saveJSON("quarantines.json", []types.QuarantineRecord{})
}

func (s *Store) ListQuarantined() []types.QuarantineRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshotQuarantinesLocked()
}

func (s *Store) snapshotQuarantinesLocked() []types.QuarantineRecord {
	now := time.Now()
	out := make([]types.QuarantineRecord, 0, len(s.quarantineByActor))
	for _, rec := range s.quarantineByActor {
		if now.Before(rec.ExpiresAt) {
			out = append(out, *rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].BlockedAt.After(out[j].BlockedAt)
	})
	return out
}

func (s *Store) RecordEvent(ev types.SecurityEvent) {
	if ev.ID == "" {
		ev.ID = newID("ev")
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now()
	}
	s.mu.Lock()
	s.events = append(s.events, ev)
	if len(s.events) > s.maxEvents {
		s.events = s.events[len(s.events)-s.maxEvents:]
	}
	var snap []types.SecurityEvent
	if s.persistDir != "" {
		snap = make([]types.SecurityEvent, len(s.events))
		copy(snap, s.events)
	}
	hook := s.eventHook
	s.mu.Unlock()

	if snap != nil {
		s.saveJSON("events.json", snap)
	}
	if hook != nil {
		hook(ev)
	}
}

func (s *Store) ListEvents(limit int) []types.SecurityEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.events) {
		limit = len(s.events)
	}
	out := make([]types.SecurityEvent, 0, limit)
	for i := len(s.events) - 1; i >= len(s.events)-limit; i-- {
		out = append(out, s.events[i])
	}
	return out
}

// RecordCanaryOOBHit stores an Out-of-Band credential/webhook attribution hit and persists to disk.
func (s *Store) RecordCanaryOOBHit(hit types.CanaryOOBHit) {
	if hit.ID == "" {
		hit.ID = newID("oob")
	}
	if hit.CapturedAt.IsZero() {
		hit.CapturedAt = time.Now()
	}
	s.CanaryOOBCaptures.Add(1)
	s.mu.Lock()
	s.oobHits = append(s.oobHits, hit)
	snap := make([]types.CanaryOOBHit, len(s.oobHits))
	copy(snap, s.oobHits)
	hook := s.oobHook
	s.mu.Unlock()

	s.saveJSON("oob_hits.json", snap)
	if hook != nil {
		hook(hit)
	}
}

func (s *Store) ListCanaryOOBHits() []types.CanaryOOBHit {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]types.CanaryOOBHit, 0, len(s.oobHits))
	for i := len(s.oobHits) - 1; i >= 0; i-- {
		out = append(out, s.oobHits[i])
	}
	return out
}

func (s *Store) AddNormalSample(sample types.TrafficSample) bool {
	if sample.StatusCode >= 400 && sample.StatusCode != 0 {
		return false
	}
	if _, q := s.IsQuarantined(sample.Actor); q {
		return false
	}

	dedupKey := sample.Method + "|" + sample.Path + "|" + sample.RawQuery + "|" + sample.BodyPreview
	s.mu.Lock()
	if _, exists := s.corpusDedup[dedupKey]; exists {
		s.mu.Unlock()
		return false
	}
	if sample.ID == "" {
		sample.ID = newID("norm")
	}
	if sample.Timestamp.IsZero() {
		sample.Timestamp = time.Now()
	}
	sample.IsNormal = true
	s.corpusDedup[dedupKey] = struct{}{}
	s.normalCorpus = append(s.normalCorpus, sample)
	if len(s.normalCorpus) > s.maxCorpus {
		evicted := s.normalCorpus[0]
		evKey := evicted.Method + "|" + evicted.Path + "|" + evicted.RawQuery + "|" + evicted.BodyPreview
		delete(s.corpusDedup, evKey)
		s.normalCorpus = s.normalCorpus[1:]
	}
	var snap []types.TrafficSample
	if s.persistDir != "" && (len(s.normalCorpus) <= 20 || len(s.normalCorpus)%20 == 0) {
		snap = make([]types.TrafficSample, len(s.normalCorpus))
		copy(snap, s.normalCorpus)
	}
	s.mu.Unlock()

	if snap != nil {
		s.saveJSON("normal_corpus.json", snap)
	}
	return true
}

func (s *Store) GetNormalCorpus() []types.TrafficSample {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]types.TrafficSample, len(s.normalCorpus))
	copy(out, s.normalCorpus)
	return out
}

func (s *Store) SaveBattleReport(rep types.BattleReport) {
	s.mu.Lock()
	updated := false
	for i := range s.reports {
		if s.reports[i].ID == rep.ID {
			s.reports[i] = rep
			updated = true
			break
		}
	}
	if !updated {
		s.reports = append(s.reports, rep)
	}
	snap := make([]types.BattleReport, len(s.reports))
	copy(snap, s.reports)
	s.mu.Unlock()

	s.saveJSON("battle_reports.json", snap)
}

func (s *Store) ListBattleReports() []types.BattleReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]types.BattleReport, 0, len(s.reports))
	for i := len(s.reports) - 1; i >= 0; i-- {
		out = append(out, s.reports[i])
	}
	return out
}

func (s *Store) SnapshotMetrics(enforceRules, shadowRules, discoveredAPIs int) types.GatewayMetrics {
	s.mu.RLock()
	now := time.Now()
	qCount := 0
	for _, r := range s.quarantineByActor {
		if now.Before(r.ExpiresAt) {
			qCount++
		}
	}
	corpusSize := len(s.normalCorpus)
	s.mu.RUnlock()

	return types.GatewayMetrics{
		TotalRequests:       s.TotalRequests.Load(),
		PassThroughRequests: s.PassThroughRequests.Load(),
		TripwireBlocks:      s.TripwireBlocks.Load(),
		BehaviorBlocks:      s.BehaviorBlocks.Load(),
		ConcurrencyBlocks:   s.ConcurrencyBlocks.Load(),
		VPatchBlocks:        s.VPatchBlocks.Load(),
		VPatchShadowHits:    s.VPatchShadowHits.Load(),
		CounterTrappedHits:  s.CounterTrappedHits.Load(),
		CanaryOOBCaptures:   s.CanaryOOBCaptures.Load(),
		FailOpenCount:       s.FailOpenCount.Load(),
		MirrorDroppedCount:  s.MirrorDroppedCount.Load(),
		QuarantinedActors:   qCount,
		DiscoveredAPICount:  discoveredAPIs,
		NormalCorpusSize:    corpusSize,
		ActiveEnforceRules:  enforceRules,
		ActiveShadowRules:   shadowRules,
		DispositionMode:     s.GetDispositionMode(),
	}
}

func (s *Store) saveJSON(filename string, v any) {
	if s.persistDir == "" {
		return
	}
	path := filepath.Join(s.persistDir, filename)
	if data, err := json.MarshalIndent(v, "", "  "); err == nil {
		_ = os.WriteFile(path, data, 0o644)
	}
}

func (s *Store) loadAllFromDisk() {
	now := time.Now()

	if data, err := os.ReadFile(filepath.Join(s.persistDir, "normal_corpus.json")); err == nil {
		var samples []types.TrafficSample
		if json.Unmarshal(data, &samples) == nil {
			for _, sm := range samples {
				key := sm.Method + "|" + sm.Path + "|" + sm.RawQuery + "|" + sm.BodyPreview
				s.corpusDedup[key] = struct{}{}
				s.normalCorpus = append(s.normalCorpus, sm)
			}
		}
	}

	if data, err := os.ReadFile(filepath.Join(s.persistDir, "quarantines.json")); err == nil {
		var qList []types.QuarantineRecord
		if json.Unmarshal(data, &qList) == nil {
			for i := range qList {
				rec := qList[i]
				if now.Before(rec.ExpiresAt) {
					rCopy := rec
					s.quarantineByActor[rCopy.ActorID] = &rCopy
					if rCopy.Actor.Fingerprint != "" {
						s.quarantineByFP[rCopy.Actor.Fingerprint] = &rCopy
					}
				}
			}
		}
	}

	if data, err := os.ReadFile(filepath.Join(s.persistDir, "events.json")); err == nil {
		var evs []types.SecurityEvent
		if json.Unmarshal(data, &evs) == nil {
			s.events = evs
		}
	}

	if data, err := os.ReadFile(filepath.Join(s.persistDir, "oob_hits.json")); err == nil {
		var hits []types.CanaryOOBHit
		if json.Unmarshal(data, &hits) == nil {
			s.oobHits = hits
			s.CanaryOOBCaptures.Store(int64(len(hits)))
		}
	}

	if data, err := os.ReadFile(filepath.Join(s.persistDir, "battle_reports.json")); err == nil {
		var reps []types.BattleReport
		if json.Unmarshal(data, &reps) == nil {
			s.reports = reps
		}
	}
}

func newID(prefix string) string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}
