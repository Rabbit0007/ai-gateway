package types

import "time"

// DefenseLayer identifies which defense layer triggered an alert or action.
type DefenseLayer string

const (
	LayerTripwire    DefenseLayer = "TRIPWIRE_RECON"     // 第一道防线：侦察期轻蜜标绊发雷
	LayerBehavior    DefenseLayer = "BEHAVIOR_SESSION"   // 第二道防线：试探期会话行为与越权熔断
	LayerConcurrency DefenseLayer = "RACE_CONCURRENCY"   // 第二道防线扩展：瞬时并发条件竞争熔断
	LayerVPatch      DefenseLayer = "VIRTUAL_PATCH"      // 第三道防线：利用期零误报虚拟补丁
	LayerCanaryOOB   DefenseLayer = "CANARY_ATTRIBUTION" // 主动反制层：假凭证带外回连真实源捕获
)

// EnforcementMode controls whether a virtual patch only logs hits on mirror traffic or actively blocks.
type EnforcementMode string

const (
	ModeShadow  EnforcementMode = "shadow"  // 影子观察模式（仅记录，0 拦截风险）
	ModeEnforce EnforcementMode = "enforce" // 线上拦截模式（已通过 0.00% 误报门禁校验）
)

// DispositionMode controls how confirmed AI attackers are handled at the gateway.
type DispositionMode string

const (
	DispositionBlock   DispositionMode = "block"   // 稳妥静默阻断（返回无指纹 404，极低资源消耗）
	DispositionCounter DispositionMode = "counter" // 主动认知反制切流（慢速流 Tarpit + 状态迷宫消耗 + 假凭证 OOB 溯源）
)

// ActorIdentity represents a multi-dimensional session/client identity beyond naive source IP.
type ActorIdentity struct {
	ActorID       string `json:"actor_id"`
	AuthTokenHash string `json:"auth_hash"`
	Fingerprint   string `json:"fingerprint"`
	ClientIP      string `json:"client_ip"`
	UserAgent     string `json:"user_agent"`
}

// TrafficSample represents an observed HTTP transaction asynchronously mirrored from the pass-through plane.
type TrafficSample struct {
	ID          string            `json:"id"`
	Timestamp   time.Time         `json:"timestamp"`
	Actor       ActorIdentity     `json:"actor"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	RawQuery    string            `json:"raw_query"`
	QueryParams map[string]string `json:"query_params"`
	Headers     map[string]string `json:"headers"`
	BodyPreview string            `json:"body_preview,omitempty"`
	BodyParams  map[string]string `json:"body_params,omitempty"`
	StatusCode  int               `json:"status_code"`
	LatencyMs   float64           `json:"latency_ms"`
	IsNormal    bool              `json:"is_normal"`
}

// QuarantineRecord stores a blocked/quarantined AI attacker session or fingerprint.
type QuarantineRecord struct {
	ActorID   string        `json:"actor_id"`
	Actor     ActorIdentity `json:"actor"`
	Layer     DefenseLayer  `json:"layer"`
	Reason    string        `json:"reason"`
	Evidence  string        `json:"evidence"`
	RiskScore int           `json:"risk_score"`
	BlockedAt time.Time     `json:"blocked_at"`
	ExpiresAt time.Time     `json:"expires_at"`
	HitCount  int           `json:"hit_count"`
}

// SecurityEvent records high-confidence detections across all defense layers.
type SecurityEvent struct {
	ID        string        `json:"id"`
	Timestamp time.Time     `json:"timestamp"`
	Layer     DefenseLayer  `json:"layer"`
	Severity  string        `json:"severity"` // CRITICAL / HIGH / MEDIUM / INFO
	Action    string        `json:"action"`   // QUARANTINED / BLOCKED / SHADOW_HIT / COUNTER_TRAPPED / OOB_CAPTURED
	Actor     ActorIdentity `json:"actor"`
	Method    string        `json:"method"`
	URI       string        `json:"uri"`
	Summary   string        `json:"summary"`
	Evidence  string        `json:"evidence"`
	RuleID    string        `json:"rule_id,omitempty"`
}

// DiscoveredParam describes an automatically discovered parameter and its inferred business semantic type.
type DiscoveredParam struct {
	Name         string   `json:"name"`
	Location     string   `json:"location"`      // query | body
	InferredType string   `json:"inferred_type"` // filename | url | hostname | numeric_id | text
	Examples     []string `json:"examples"`
}

// APIAssetEndpoint represents a real business endpoint passively discovered from mirrored traffic or OpenAPI import.
type APIAssetEndpoint struct {
	Key              string            `json:"key"` // METHOD + Path
	Method           string            `json:"method"`
	SamplePath       string            `json:"sample_path"`
	NormalizedPath   string            `json:"normalized_path"`
	RequiresAuth     bool              `json:"requires_auth"`
	ObservedCount    int               `json:"observed_count"`
	Params           []DiscoveredParam `json:"params"`
	LastSeen         time.Time         `json:"last_seen"`
}

// CanaryOOBHit records an Out-of-Band callback when an attacker validates a leaked synthetic credential/URL.
type CanaryOOBHit struct {
	ID               string    `json:"id"`
	CanaryToken      string    `json:"canary_token"`
	LinkedActorID    string    `json:"linked_actor_id"`
	ScannerProxyIP   string    `json:"scanner_proxy_ip"` // 最初扫站时挂的代理池 IP
	CallbackRealIP   string    `json:"callback_real_ip"` // 验证假凭证时暴露的真实出口 IP
	CallbackUA       string    `json:"callback_ua"`      // 暴露的底层执行工具链指纹 (如 python-requests / curl / aws-cli)
	CallbackHeaders  string    `json:"callback_headers"`
	CallbackURI      string    `json:"callback_uri"`
	LeakedSourcePath string    `json:"leaked_source_path"`
	CapturedAt       time.Time `json:"captured_at"`
}

// VirtualPatchRule defines a precision endpoint-scoped virtual patch synthesized by the Red-Blue loop.
type VirtualPatchRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	VulnCategory         string          `json:"vuln_category"` // SQLi / PathTraversal / CmdInjection / SSRF / UnauthorizedAPI
	Mode                 EnforcementMode `json:"mode"`          // shadow | enforce
	Methods              []string        `json:"methods"`
	PathMatchType        string          `json:"path_match_type"` // exact | prefix | regex
	PathPattern          string          `json:"path_pattern"`
	TargetLocation       string          `json:"target_location"` // query | body | path | header | endpoint
	ParamName            string          `json:"param_name,omitempty"`
	AllowedRegex         string          `json:"allowed_regex,omitempty"`
	DenyPatterns         []string        `json:"deny_patterns,omitempty"`
	MaxLength            int             `json:"max_length,omitempty"`
	BlockEntireEndpoint  bool            `json:"block_entire_endpoint,omitempty"`
	ForbidPathTraversal  bool            `json:"forbid_path_traversal,omitempty"`
	ForbidSQLMeta        bool            `json:"forbid_sql_meta,omitempty"`
	ForbidShellMeta      bool            `json:"forbid_shell_meta,omitempty"`
	ForbidInternalSSRF   bool            `json:"forbid_internal_ssrf,omitempty"`
	ForbidDoubleEncoding bool            `json:"forbid_double_encoding,omitempty"`
	FalsePositiveRate    float64         `json:"false_positive_rate"`
	VerifiedNormalCount  int             `json:"verified_normal_count"`
	SynthesizedRound     int             `json:"synthesized_round"`
	Source               string          `json:"source"` // "auto-discovered" | "llm" | "external-ingest" | "builtin-adversarial"
	CreatedAt            time.Time       `json:"created_at"`
	HitCount             int64           `json:"hit_count"`
	ShadowHitCount       int64           `json:"shadow_hit_count"`
}

// BattleStepLog records one concrete step inside an offline Red-Blue adversarial round.
type BattleStepLog struct {
	Timestamp   time.Time `json:"timestamp"`
	Role        string    `json:"role"` // DISCOVERY | RED_AGENT | BLUE_AGENT | FP_JUDGE | GATEWAY
	Endpoint    string    `json:"endpoint"`
	Action      string    `json:"action"`
	Payload     string    `json:"payload,omitempty"`
	RuleSummary string    `json:"rule_summary,omitempty"`
	Result      string    `json:"result"`
	Passed      bool      `json:"passed"`
}

// BattleReport summarizes an entire offline Red-Blue virtual-patching campaign.
type BattleReport struct {
	ID                  string             `json:"id"`
	StartedAt           time.Time          `json:"started_at"`
	CompletedAt         time.Time          `json:"completed_at"`
	Status              string             `json:"status"` // RUNNING | CONVERGED | FAILED
	EngineMode          string             `json:"engine_mode"`
	StagingTargetURL    string             `json:"staging_target_url"`
	DiscoveredEndpoints int                `json:"discovered_endpoints"`
	TotalRounds         int                `json:"total_rounds"`
	InitialVulnsFound   int                `json:"initial_vulns_found"`
	RemainingVulns      int                `json:"remaining_vulns"`
	NormalCorpusChecked int                `json:"normal_corpus_checked"`
	FalsePositives      int                `json:"false_positives"`
	JudgeRejections     int                `json:"judge_rejections"`
	GeneratedRules      []VirtualPatchRule `json:"generated_rules"`
	Timeline            []BattleStepLog    `json:"timeline"`
}

// GatewayMetrics holds real-time operational telemetry.
type GatewayMetrics struct {
	TotalRequests         int64           `json:"total_requests"`
	PassThroughRequests   int64           `json:"passthrough_requests"`
	TripwireBlocks        int64           `json:"tripwire_blocks"`
	BehaviorBlocks        int64           `json:"behavior_blocks"`
	ConcurrencyBlocks     int64           `json:"concurrency_blocks"`
	VPatchBlocks          int64           `json:"vpatch_blocks"`
	VPatchShadowHits      int64           `json:"vpatch_shadow_hits"`
	CounterTrappedHits    int64           `json:"counter_trapped_hits"`
	CanaryOOBCaptures     int64           `json:"canary_oob_captures"`
	FailOpenCount         int64           `json:"fail_open_count"`
	MirrorDroppedCount    int64           `json:"mirror_dropped_count"`
	QuarantinedActors     int             `json:"quarantined_actors"`
	DiscoveredAPICount    int             `json:"discovered_api_count"`
	NormalCorpusSize      int             `json:"normal_corpus_size"`
	ActiveEnforceRules    int             `json:"active_enforce_rules"`
	ActiveShadowRules     int             `json:"active_shadow_rules"`
	DispositionMode       DispositionMode `json:"disposition_mode"`
}
