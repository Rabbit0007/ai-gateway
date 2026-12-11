package tripwire

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"bluegate/internal/discovery"
	"bluegate/internal/state"
	"bluegate/internal/types"
)

var candidateHeaderNames = []string{
	"X-Service-Descriptor",
	"X-Upstream-Schema",
	"X-Api-Manifest",
	"X-Route-Metadata",
}

var candidateDecoySuffixes = []string{
	"internal-schema",
	"debug-manifest",
	"sync-config",
	"export-meta",
}

// CustomDecoyRule supports user-defined declarative decoy routes from disk (deception_policy.json).
type CustomDecoyRule struct {
	InjectHeader string `json:"inject_header"`
	DecoyPath    string `json:"decoy_path"`
	Description  string `json:"description"`
}

// PolymorphicStatus exposes the currently active dynamic instance-salted baits to the admin console.
type PolymorphicStatus struct {
	Epoch           int               `json:"epoch"`
	RotatedAt       time.Time         `json:"rotated_at"`
	ActiveHeaders   map[string]string `json:"active_headers"`
	DynamicPaths    []string          `json:"dynamic_paths"`
	CustomRules     int               `json:"custom_rules"`
}

// Config defines reconnaissance tripwire settings.
type Config struct {
	QuarantineTTL   time.Duration
	PersistDir      string
	TrapExactPaths  map[string]string
	TrapPrefixPaths []string
	CanaryParams    map[string]string
}

// DefaultConfig returns production-safe tripwire settings with polymorphic salt support.
func DefaultConfig() Config {
	return Config{
		QuarantineTTL: 2 * time.Hour,
		TrapExactPaths: map[string]string{
			"/.env":            "高频敏感文件探测：.env 环境密钥文件",
			"/.env.local":      "高频敏感文件探测：.env.local",
			"/.env.production": "高频敏感文件探测：.env.production",
			"/.git/config":     "源码泄露探测：.git/config",
			"/.git/HEAD":       "源码泄露探测：.git/HEAD",
			"/backup.sql":      "数据库备份泄露探测：backup.sql",
			"/www.zip":         "源码压缩包探测：www.zip",
			"/actuator/heapdump": "JVM 内存转储探测：/actuator/heapdump",
		},
		TrapPrefixPaths: []string{
			"/.git/",
		},
		CanaryParams: map[string]string{
			"_debug_override": "隐藏调试覆盖参数篡改试探",
			"_internal_role":  "隐藏权限蜜标参数篡改试探",
		},
	}
}

// Engine executes both static sensitive-file tripwires AND polymorphic business-context-derived tripwires
// salted with a per-deployment secret key so attackers reading BlueGate's open-source code cannot hardcode bypasses!
type Engine struct {
	cfg       Config
	store     *state.Store
	inventory *discovery.Inventory

	mu            sync.RWMutex
	instanceSalt  []byte
	epoch         int
	rotatedAt     time.Time
	activeHeaders map[string]string // headerName -> dynamic decoy path
	dynamicTraps  map[string]string // decoyPath -> description (includes recent previous epoch for graceful overlap)
	customRules   []CustomDecoyRule
}

func NewEngine(cfg Config, store *state.Store, inv *discovery.Inventory) *Engine {
	e := &Engine{
		cfg:           cfg,
		store:         store,
		inventory:     inv,
		activeHeaders: make(map[string]string),
		dynamicTraps:  make(map[string]string),
	}
	e.instanceSalt = loadOrCreateInstanceSalt(cfg.PersistDir)
	e.loadCustomPolicy(cfg.PersistDir)
	e.RotatePolymorphicBaits()
	return e
}

// RotatePolymorphicBaits regenerates instance-unique decoy routes blended into the real business's
// actual discovered API path prefixes (e.g., `/api/reports/...` -> `/api/reports/internal-schema-a7f31c`).
func (e *Engine) RotatePolymorphicBaits() PolymorphicStatus {
	prefixes := e.collectBusinessPrefixes()

	e.mu.Lock()
	defer e.mu.Unlock()

	e.epoch++
	e.rotatedAt = time.Now()
	newHeaders := make(map[string]string)

	for i, prefix := range prefixes {
		if i >= 2 {
			break
		}
		tag := e.hmacTag(fmt.Sprintf("epoch:%d:prefix:%s:%d", e.epoch, prefix, i))
		hdrIdx := int(tag[0]) % len(candidateHeaderNames)
		sufIdx := int(tag[1]) % len(candidateDecoySuffixes)

		hdrName := candidateHeaderNames[(hdrIdx+i)%len(candidateHeaderNames)]
		decoyPath := path.Join(prefix, fmt.Sprintf("%s-%s", candidateDecoySuffixes[sufIdx], hex.EncodeToString(tag[:3])))
		if !strings.HasPrefix(decoyPath, "/") {
			decoyPath = "/" + decoyPath
		}

		newHeaders[hdrName] = decoyPath
		e.dynamicTraps[decoyPath] = fmt.Sprintf("多态业务语境蜜标 (%s -> %s, epoch #%d)", hdrName, decoyPath, e.epoch)
	}

	// Also merge declarative custom policy rules if present
	for _, cr := range e.customRules {
		if cr.InjectHeader != "" && cr.DecoyPath != "" {
			newHeaders[cr.InjectHeader] = cr.DecoyPath
		}
		if cr.DecoyPath != "" {
			desc := cr.Description
			if desc == "" {
				desc = "自定义声明式蜜标端点 " + cr.DecoyPath
			}
			e.dynamicTraps[cr.DecoyPath] = desc
		}
	}

	e.activeHeaders = newHeaders
	return e.statusLocked()
}

// Status returns current polymorphic bait state for dashboard display.
func (e *Engine) Status() PolymorphicStatus {
	// If new real APIs were discovered since initial startup (when only fallback prefixes existed), refresh seamlessly once
	e.mu.RLock()
	needContextUpgrade := e.epoch == 1 && e.inventory != nil && e.inventory.Count() > 0
	e.mu.RUnlock()
	if needContextUpgrade {
		return e.RotatePolymorphicBaits()
	}

	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.statusLocked()
}

func (e *Engine) statusLocked() PolymorphicStatus {
	hdrs := make(map[string]string, len(e.activeHeaders))
	paths := make([]string, 0, len(e.dynamicTraps))
	for k, v := range e.activeHeaders {
		hdrs[k] = v
	}
	for p := range e.dynamicTraps {
		paths = append(paths, p)
	}
	return PolymorphicStatus{
		Epoch:         e.epoch,
		RotatedAt:     e.rotatedAt,
		ActiveHeaders: hdrs,
		DynamicPaths:  paths,
		CustomRules:   len(e.customRules),
	}
}

// InjectResponseBaits adds polymorphic, instance-unique decoy headers to normal HTTP responses (0 byte Body mutation).
func (e *Engine) InjectResponseBaits(h http.Header) {
	e.mu.RLock()
	shouldRefresh := e.epoch == 1 && e.inventory != nil && e.inventory.Count() > 0 && len(e.activeHeaders) <= 1
	e.mu.RUnlock()
	if shouldRefresh {
		e.RotatePolymorphicBaits()
	}

	e.mu.RLock()
	defer e.mu.RUnlock()
	for k, v := range e.activeHeaders {
		if h.Get(k) == "" {
			h.Set(k, v)
		}
	}
}

// Inspect checks whether an incoming request stepped on any polymorphic dynamic bait or static sensitive-file tripwire.
func (e *Engine) Inspect(r *http.Request, actor types.ActorIdentity) (triggered bool, reason string) {
	reqPath := r.URL.Path

	// 1. Dynamic polymorphic business-context decoy paths (impossible to guess or hardcode-bypass!)
	e.mu.RLock()
	dynDesc, hitDyn := e.dynamicTraps[reqPath]
	e.mu.RUnlock()
	if hitDyn {
		e.triggerQuarantine(r, actor, dynDesc, fmt.Sprintf("访问多态动态诱饵 %s", reqPath))
		return true, dynDesc
	}

	// 2. Classic high-confidence sensitive file probes (.env, .git, backup.sql)
	if desc, ok := e.cfg.TrapExactPaths[reqPath]; ok {
		e.triggerQuarantine(r, actor, desc, fmt.Sprintf("访问敏感诱饵路径 %s", reqPath))
		return true, desc
	}

	for _, prefix := range e.cfg.TrapPrefixPaths {
		if strings.HasPrefix(reqPath, prefix) {
			desc := fmt.Sprintf("访问源码/内部敏感目录前缀 %s", prefix)
			e.triggerQuarantine(r, actor, desc, fmt.Sprintf("URI=%s", r.URL.RequestURI()))
			return true, desc
		}
	}

	// 3. Canary query parameter tampering check
	q := r.URL.Query()
	for param, desc := range e.cfg.CanaryParams {
		if val, exists := q[param]; exists {
			ev := fmt.Sprintf("参数 %s=%v", param, val)
			e.triggerQuarantine(r, actor, desc, ev)
			return true, desc
		}
	}

	return false, ""
}

func (e *Engine) collectBusinessPrefixes() []string {
	seen := make(map[string]bool)
	var out []string
	if e.inventory != nil {
		for _, ep := range e.inventory.List() {
			dir := path.Dir(ep.SamplePath)
			if dir != "/" && dir != "." && !seen[dir] {
				seen[dir] = true
				out = append(out, dir)
			}
		}
	}
	if len(out) == 0 {
		out = []string{"/api/v1", "/api/system"}
	}
	return out
}

func (e *Engine) hmacTag(label string) []byte {
	mac := hmac.New(sha256.New, e.instanceSalt)
	_, _ = mac.Write([]byte(label))
	return mac.Sum(nil)
}

func (e *Engine) triggerQuarantine(r *http.Request, actor types.ActorIdentity, reason, evidence string) {
	e.store.TripwireBlocks.Add(1)
	e.store.Quarantine(
		actor,
		types.LayerTripwire,
		"侦察期踩中轻蜜标绊发雷："+reason,
		evidence,
		100,
		e.cfg.QuarantineTTL,
	)
	e.store.RecordEvent(types.SecurityEvent{
		Layer:    types.LayerTripwire,
		Severity: "CRITICAL",
		Action:   "QUARANTINED",
		Actor:    actor,
		Method:   r.Method,
		URI:      r.URL.RequestURI(),
		Summary:  "侦察期秒级截断：AI Agent 触发多态轻蜜标，会话与指纹已全局封禁",
		Evidence: reason + " | " + evidence,
	})
}

func loadOrCreateInstanceSalt(persistDir string) []byte {
	if persistDir != "" {
		_ = os.MkdirAll(persistDir, 0o755)
		keyPath := filepath.Join(persistDir, "instance_salt.key")
		if raw, err := os.ReadFile(keyPath); err == nil && len(raw) >= 16 {
			if decoded, err := hex.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(decoded) >= 16 {
				return decoded
			}
		}
		salt := make([]byte, 32)
		_, _ = rand.Read(salt)
		_ = os.WriteFile(keyPath, []byte(hex.EncodeToString(salt)), 0o600)
		return salt
	}
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	return salt
}

func (e *Engine) loadCustomPolicy(persistDir string) {
	if persistDir == "" {
		return
	}
	policyPath := filepath.Join(persistDir, "deception_policy.json")
	raw, err := os.ReadFile(policyPath)
	if err != nil {
		return
	}
	var rules []CustomDecoyRule
	if json.Unmarshal(raw, &rules) == nil {
		e.customRules = rules
	}
}
