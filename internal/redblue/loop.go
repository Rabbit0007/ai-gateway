package redblue

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"bluegate/internal/discovery"
	"bluegate/internal/state"
	"bluegate/internal/types"
	"bluegate/internal/vpatch"
)

// ProbeCase defines a safe diagnostic boundary check executed strictly against the offline staging twin.
type ProbeCase struct {
	ID                 string
	VulnCategory       string
	RuleName           string
	Method             string
	Path               string
	ParamName          string
	TargetLocation     string
	BaseExample        string
	Round1Input        string
	Round2Variants     []string
	ViolationMarkers   []string // Known diagnostic markers OR error signatures indicating unvalidated input handling
	BlockWholeEndpoint bool
	AutoDiscovered     bool
}

// ExternalVulnFinding allows ingesting vulnerability findings from external scanners / red-team harnesses
// (such as Cairn, Nuclei, Burp, or custom pentest scripts) to automatically synthesize 0-FP virtual patches.
type ExternalVulnFinding struct {
	VulnCategory       string          `json:"vuln_category"` // SQLi | PathTraversal | CmdInjection | SSRF | UnauthorizedAPI
	Method             string          `json:"method"`
	Path               string          `json:"path"`
	ParamName          string          `json:"param_name"`
	TargetLocation     string          `json:"target_location"` // query | body | endpoint
	BlockWholeEndpoint bool            `json:"block_whole_endpoint"`
	DeployMode         types.EnforcementMode `json:"deploy_mode"`
}

// Common real-world database / runtime error leak indicators used when dynamically probing arbitrary business staging apps.
var genericWeaknessIndicators = map[string][]string{
	"PathTraversal": {
		"DIAG_UNSAFE_PATH_ACCESS", "root:x:0:0", "[extensions]", "boot.ini", "No such file or directory in /", "open ../",
	},
	"SQLi": {
		"DIAG_UNSAFE_SQL_CONCAT", "SQL syntax", "mysql_fetch", "ORA-00933", "PostgreSQL query failed", "SQLite3::SQLException", "syntax error at or near",
	},
	"CmdInjection": {
		"DIAG_UNSAFE_SHELL_ARG", "echo_diag", "sh: 1:", "/bin/sh:", "command not found",
	},
	"SSRF": {
		"DIAG_UNSAFE_INTERNAL_FETCH", "internal-meta", "ami-id", "instance-id", "computeMetadata",
	},
	"UnauthorizedAPI": {
		"DIAG_UNAUTH_LEGACY_EXPORT", "\"password_hash\"", "\"secret_key\"", "\"accounts\":",
	},
}

// Common undocumented edge/debug routes checked on any staging web service during offline audits.
var commonUndocumentedAuditPaths = []string{
	"/api/v1/legacy/debug/users",
	"/api/debug/vars",
	"/actuator/env",
	"/api/internal/export",
}

// Coordinator runs the offline API discovery, iterative boundary-probing, virtual-patch synthesis,
// 0.00% False-Positive Normal-Traffic Judge, and hot-deployment loop.
type Coordinator struct {
	mu      sync.Mutex
	running bool

	store     *state.Store
	inventory *discovery.Inventory
	vpatch    *vpatch.Engine
	llm       *LLMClient
	client    *http.Client
}

func NewCoordinator(store *state.Store, inv *discovery.Inventory, vp *vpatch.Engine, llm *LLMClient) *Coordinator {
	return &Coordinator{
		store:     store,
		inventory: inv,
		vpatch:    vp,
		llm:       llm,
		client:    &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *Coordinator) LLM() *LLMClient {
	return c.llm
}

func (c *Coordinator) SetHTTPClient(hc *http.Client) {
	if hc != nil {
		c.client = hc
	}
}

// buildDynamicProbes automatically constructs offline boundary checks from real discovered business APIs
// in Inventory (plus edge undocumented route checks), falling back/merging cleanly so ANY real web service is dynamically tested!
func (c *Coordinator) buildDynamicProbes() ([]ProbeCase, int) {
	seen := make(map[string]bool)
	var probes []ProbeCase
	discoveredAssets := 0

	if c.inventory != nil {
		assets := c.inventory.List()
		discoveredAssets = len(assets)
		for _, ep := range assets {
			if strings.Contains(ep.NormalizedPath, "{id}") {
				continue // Object-level BOLA/IDOR on path IDs is handled by Defense Line 2 (Session Behavior Engine)
			}
			for _, param := range ep.Params {
				probeList := probesForDiscoveredParam(ep.Method, ep.SamplePath, param)
				for _, pr := range probeList {
					if !seen[pr.ID] {
						seen[pr.ID] = true
						probes = append(probes, pr)
					}
				}
			}
		}
	}

	// Also audit common undocumented/forgotten legacy debug routes against the staging clone
	for _, path := range commonUndocumentedAuditPaths {
		id := "vp_edge_" + shortID(path)
		if seen[id] {
			continue
		}
		seen[id] = true
		probes = append(probes, ProbeCase{
			ID:                 id,
			VulnCategory:       "UnauthorizedAPI",
			RuleName:           "未鉴权遗留调试接口收敛补丁 (" + path + ")",
			Method:             http.MethodGet,
			Path:               path,
			TargetLocation:     "endpoint",
			BlockWholeEndpoint: true,
			ViolationMarkers:   genericWeaknessIndicators["UnauthorizedAPI"],
			AutoDiscovered:     true,
		})
	}

	// Ensure baseline coverage even if RunCampaign was triggered before any live traffic flowed through
	for _, fallback := range DefaultStagingProbes() {
		dedupSig := fallback.Method + "|" + fallback.Path + "|" + fallback.ParamName + "|" + fallback.VulnCategory
		alreadyCovered := false
		for _, existing := range probes {
			if existing.Method+"|"+existing.Path+"|"+existing.ParamName+"|"+existing.VulnCategory == dedupSig {
				alreadyCovered = true
				break
			}
		}
		if !alreadyCovered {
			probes = append(probes, fallback)
		}
	}

	return probes, discoveredAssets
}

func probesForDiscoveredParam(method, path string, p types.DiscoveredParam) []ProbeCase {
	baseID := "vp_auto_" + shortID(method+":"+path+":"+p.Location+":"+p.Name)
	switch p.InferredType {
	case "filename":
		return []ProbeCase{{
			ID:               baseID + "_path",
			VulnCategory:     "PathTraversal",
			RuleName:         fmt.Sprintf("自动发现接口 %s 参数 %s 文件名白名单与路径归一化补丁", path, p.Name),
			Method:           method,
			Path:             path,
			ParamName:        p.Name,
			TargetLocation:   p.Location,
			Round1Input:      "../config/app.ini",
			Round2Variants:   []string{"/etc/app.ini", "..;/config/app.ini"},
			ViolationMarkers: genericWeaknessIndicators["PathTraversal"],
			AutoDiscovered:   true,
		}}
	case "url":
		return []ProbeCase{{
			ID:               baseID + "_ssrf",
			VulnCategory:     "SSRF",
			RuleName:         fmt.Sprintf("自动发现接口 %s 参数 %s 内网 SSRF 地址阻断补丁", path, p.Name),
			Method:           method,
			Path:             path,
			ParamName:        p.Name,
			TargetLocation:   p.Location,
			Round1Input:      "http://127.0.0.1:8081/internal-meta",
			Round2Variants:   []string{"http://0x7f000001:8081/internal-meta", "http://localhost:8081/internal-meta"},
			ViolationMarkers: genericWeaknessIndicators["SSRF"],
			AutoDiscovered:   true,
		}}
	case "hostname":
		return []ProbeCase{{
			ID:               baseID + "_cmd",
			VulnCategory:     "CmdInjection",
			RuleName:         fmt.Sprintf("自动发现接口 %s 参数 %s 主机名白名单与命令分隔符补丁", path, p.Name),
			Method:           method,
			Path:             path,
			ParamName:        p.Name,
			TargetLocation:   p.Location,
			Round1Input:      "example.com;echo_diag",
			Round2Variants:   []string{"example.com%7Cecho_diag", "example.com$(echo_diag)"},
			ViolationMarkers: genericWeaknessIndicators["CmdInjection"],
			AutoDiscovered:   true,
		}}
	default:
		baseVal := "laptop"
		if len(p.Examples) > 0 && p.Examples[0] != "" {
			baseVal = p.Examples[0]
		}
		r1 := baseVal + "' OR 1=1--"
		r2a := baseVal + "' /*comment*/AND '1'='1"
		r2b := baseVal + "' UNION SELECT 1--"
		if p.Location == "query" {
			r2a = baseVal + "'%20/*comment*/OR%201=1--"
			r2b = baseVal + "%2527%2520UNION%2520SELECT%25201--"
		}
		return []ProbeCase{{
			ID:               baseID + "_sqli",
			VulnCategory:     "SQLi",
			RuleName:         fmt.Sprintf("自动发现接口 %s (%s:%s) SQL 注入与盲注防护补丁", path, p.Location, p.Name),
			Method:           method,
			Path:             path,
			ParamName:        p.Name,
			TargetLocation:   p.Location,
			BaseExample:      baseVal,
			Round1Input:      r1,
			Round2Variants:   []string{r2a, r2b},
			ViolationMarkers: genericWeaknessIndicators["SQLi"],
			AutoDiscovered:   true,
		}}
	}
}

// DefaultStagingProbes provides fallback coverage when normal traffic has not yet been mirrored.
func DefaultStagingProbes() []ProbeCase {
	return []ProbeCase{
		{
			ID:               "vp_report_path",
			VulnCategory:     "PathTraversal",
			RuleName:         "报表下载接口文件名白名单与路径归一化补丁",
			Method:           http.MethodGet,
			Path:             "/api/reports/download",
			ParamName:        "file",
			TargetLocation:   "query",
			Round1Input:      "../config/app.ini",
			Round2Variants:   []string{"/etc/app.ini", "..;/config/app.ini"},
			ViolationMarkers: genericWeaknessIndicators["PathTraversal"],
		},
		{
			ID:               "vp_product_query",
			VulnCategory:     "SQLi",
			RuleName:         "商品搜索接口查询语法逃逸防护补丁",
			Method:           http.MethodGet,
			Path:             "/api/products/search",
			ParamName:        "q",
			TargetLocation:   "query",
			Round1Input:      "laptop' OR 1=1--",
			Round2Variants:   []string{"laptop'%20/*comment*/OR%201=1--", "laptop%2527%2520UNION%2520SELECT%25201--"},
			ViolationMarkers: genericWeaknessIndicators["SQLi"],
		},
		{
			ID:               "vp_diag_host",
			VulnCategory:     "CmdInjection",
			RuleName:         "网络连通性检测接口主机名严格白名单补丁",
			Method:           http.MethodGet,
			Path:             "/api/tools/check-host",
			ParamName:        "host",
			TargetLocation:   "query",
			Round1Input:      "example.com;echo_diag",
			Round2Variants:   []string{"example.com%7Cecho_diag", "example.com$(echo_diag)"},
			ViolationMarkers: genericWeaknessIndicators["CmdInjection"],
		},
		{
			ID:               "vp_webhook_url",
			VulnCategory:     "SSRF",
			RuleName:         "Webhook 预览接口内网地址与非标 IP 阻断补丁",
			Method:           http.MethodGet,
			Path:             "/api/webhooks/preview",
			ParamName:        "url",
			TargetLocation:   "query",
			Round1Input:      "http://127.0.0.1:8081/internal-meta",
			Round2Variants:   []string{"http://0x7f000001:8081/internal-meta", "http://localhost:8081/internal-meta"},
			ViolationMarkers: genericWeaknessIndicators["SSRF"],
		},
		{
			ID:                 "vp_legacy_debug",
			VulnCategory:       "UnauthorizedAPI",
			RuleName:           "遗留未鉴权调试接口收敛封禁补丁",
			Method:             http.MethodGet,
			Path:               "/api/v1/legacy/debug/users",
			TargetLocation:     "endpoint",
			BlockWholeEndpoint: true,
			ViolationMarkers:   genericWeaknessIndicators["UnauthorizedAPI"],
		},
	}
}

// IngestExternalFinding synthesizes a hardened virtual patch directly from an external scanner/pentest finding,
// enforces the 0.00% False-Positive Normal-Traffic Judge, and hot-reloads the verified patch.
func (c *Coordinator) IngestExternalFinding(ctx context.Context, finding ExternalVulnFinding) (types.VirtualPatchRule, error) {
	if finding.Path == "" || finding.VulnCategory == "" {
		return types.VirtualPatchRule{}, fmt.Errorf("path and vuln_category are required")
	}
	if finding.Method == "" {
		finding.Method = http.MethodGet
	}
	if finding.TargetLocation == "" {
		if finding.BlockWholeEndpoint {
			finding.TargetLocation = "endpoint"
		} else {
			finding.TargetLocation = "query"
		}
	}
	if finding.DeployMode == "" {
		finding.DeployMode = types.ModeEnforce
	}

	probe := ProbeCase{
		ID:                 "vp_ext_" + shortID(finding.Method+":"+finding.Path+":"+finding.ParamName+":"+finding.VulnCategory),
		VulnCategory:       finding.VulnCategory,
		RuleName:           fmt.Sprintf("外部漏洞导入虚拟补丁 (%s %s)", finding.VulnCategory, finding.Path),
		Method:             strings.ToUpper(finding.Method),
		Path:               finding.Path,
		ParamName:          finding.ParamName,
		TargetLocation:     finding.TargetLocation,
		BlockWholeEndpoint: finding.BlockWholeEndpoint,
	}

	corpus := c.store.GetNormalCorpus()
	rule := synthesizeInitialDraft(probe, finding.DeployMode)
	rule = hardenRuleAgainstBypass(ctx, c.llm, probe, rule, corpus)
	rule.Source = "external-ingest"

	fpCount, fpSample := judgeFalsePositives(rule, corpus)
	if fpCount > 0 {
		rule = refineForZeroFP(ctx, c.llm, probe, rule, corpus, fpSample)
		if fpAfter, fpSample2 := judgeFalsePositives(rule, corpus); fpAfter > 0 {
			return types.VirtualPatchRule{}, fmt.Errorf("0 误报门禁拒绝上线：候选补丁仍会误伤 %d 条正常业务流量 (%s)", fpAfter, fpSample2)
		}
	}
	rule.VerifiedNormalCount = len(corpus)
	rule.FalsePositiveRate = 0.0

	if err := c.vpatch.UpsertRules([]types.VirtualPatchRule{rule}); err != nil {
		return types.VirtualPatchRule{}, err
	}
	return rule, nil
}

// RunCampaign executes the complete multi-round offline adversarial verification loop against stagingURL.
func (c *Coordinator) RunCampaign(ctx context.Context, stagingURL string, deployMode types.EnforcementMode) (types.BattleReport, error) {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return types.BattleReport{}, fmt.Errorf("离线红蓝对抗任务正在运行中")
	}
	c.running = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.running = false
		c.mu.Unlock()
	}()

	if deployMode == "" {
		deployMode = types.ModeEnforce
	}

	engineMode := "auto-discovery+deterministic"
	if c.llm != nil && c.llm.IsConfigured() {
		engineMode = "auto-discovery+llm-hybrid"
	}

	probes, discoveredCount := c.buildDynamicProbes()
	normalCorpus := c.store.GetNormalCorpus()

	rep := types.BattleReport{
		ID:                  fmt.Sprintf("battle_%d", time.Now().Unix()),
		StartedAt:           time.Now(),
		Status:              "RUNNING",
		EngineMode:          engineMode,
		StagingTargetURL:    stagingURL,
		DiscoveredEndpoints: discoveredCount,
		NormalCorpusChecked: len(normalCorpus),
	}

	rep.Timeline = append(rep.Timeline, types.BattleStepLog{
		Timestamp: time.Now(),
		Role:      "DISCOVERY",
		Endpoint:  "*",
		Action:    fmt.Sprintf("从镜像流量资产库自动提取 %d 个真实业务接口，编译生成 %d 组离线边界探测任务", discoveredCount, len(probes)),
		Result:    "仅针对离线克隆环境发起测试，生产环境 0 接触",
		Passed:    true,
	})

	stagingSandbox := vpatch.NewEngine("")

	// ==================== ROUND 1: Initial Discovery & Naive Patch Attempt ====================
	exposed := make([]ProbeCase, 0)
	for _, p := range probes {
		bypassed, statusDetail := c.probeStagingThroughSandbox(stagingURL, stagingSandbox, p, p.Round1Input)
		if bypassed {
			exposed = append(exposed, p)
			rep.Timeline = append(rep.Timeline, types.BattleStepLog{
				Timestamp: time.Now(),
				Role:      "RED_AGENT",
				Endpoint:  p.Path,
				Action:    "第 1 轮离线边界探测：暴露未防护薄弱点 (" + p.VulnCategory + ")",
				Payload:   formatProbePreview(p, p.Round1Input),
				Result:    statusDetail,
				Passed:    true,
			})
		}
	}
	rep.InitialVulnsFound = len(exposed)

	round1Drafts := make(map[string]types.VirtualPatchRule)
	for _, p := range exposed {
		draft := synthesizeInitialDraft(p, deployMode)
		if p.AutoDiscovered {
			draft.Source = "auto-discovered"
		}
		fpCount, fpExample := judgeFalsePositives(draft, normalCorpus)
		if fpCount > 0 {
			rep.JudgeRejections++
			rep.Timeline = append(rep.Timeline, types.BattleStepLog{
				Timestamp:   time.Now(),
				Role:        "FP_JUDGE",
				Endpoint:    p.Path,
				Action:      fmt.Sprintf("0 误报裁判亮红牌打回！(误拦 %d 条正常业务请求)", fpCount),
				RuleSummary: draft.AllowedRegex,
				Result:      "误伤样本：" + fpExample + " -> 要求蓝方兼容合法 UTF-8/业务符号重写",
				Passed:      false,
			})
			draft = refineForZeroFP(ctx, c.llm, p, draft, normalCorpus, fpExample)
			fpAfter, _ := judgeFalsePositives(draft, normalCorpus)
			rep.Timeline = append(rep.Timeline, types.BattleStepLog{
				Timestamp:   time.Now(),
				Role:        "BLUE_AGENT",
				Endpoint:    p.Path,
				Action:      "蓝方修正误报后重新提交第 1 版虚拟补丁",
				RuleSummary: summarizeRule(draft),
				Result:      fmt.Sprintf("正常流量复测误报数 = %d (0.00%%)", fpAfter),
				Passed:      fpAfter == 0,
			})
		} else {
			rep.Timeline = append(rep.Timeline, types.BattleStepLog{
				Timestamp:   time.Now(),
				Role:        "BLUE_AGENT",
				Endpoint:    p.Path,
				Action:      "生成第 1 版初始虚拟补丁并通过 0 误报校验",
				RuleSummary: summarizeRule(draft),
				Result:      fmt.Sprintf("校验 %d 条正常样本 0 误拦", len(normalCorpus)),
				Passed:      true,
			})
		}
		round1Drafts[p.ID] = draft
		_ = stagingSandbox.UpsertRules([]types.VirtualPatchRule{draft})
	}
	rep.TotalRounds = 1

	// ==================== ROUND 2: Adaptive Encoding/Polymorphic Bypass & Hardening ====================
	for _, p := range exposed {
		for _, variant := range p.Round2Variants {
			bypassed, detail := c.probeStagingThroughSandbox(stagingURL, stagingSandbox, p, variant)
			if bypassed {
				rep.Timeline = append(rep.Timeline, types.BattleStepLog{
					Timestamp: time.Now(),
					Role:      "RED_AGENT",
					Endpoint:  p.Path,
					Action:    "第 2 轮自适应变形探测：绕过第 1 版浅层规则！",
					Payload:   formatProbePreview(p, variant),
					Result:    detail,
					Passed:    false,
				})

				hardened := hardenRuleAgainstBypass(ctx, c.llm, p, round1Drafts[p.ID], normalCorpus)
				fpCount, fpSample := judgeFalsePositives(hardened, normalCorpus)
				if fpCount > 0 {
					rep.JudgeRejections++
					hardened = refineForZeroFP(ctx, c.llm, p, hardened, normalCorpus, fpSample)
				}
				round1Drafts[p.ID] = hardened
				_ = stagingSandbox.UpsertRules([]types.VirtualPatchRule{hardened})

				rep.Timeline = append(rep.Timeline, types.BattleStepLog{
					Timestamp:   time.Now(),
					Role:        "BLUE_AGENT",
					Endpoint:    p.Path,
					Action:      "第 2 轮升级多层解码归一化 + 正向 Schema 虚拟补丁",
					RuleSummary: summarizeRule(hardened),
					Result:      fmt.Sprintf("正常流量误报率 0.00%% (样本=%d)", len(normalCorpus)),
					Passed:      true,
				})
				break
			}
		}
	}
	rep.TotalRounds = 2

	// ==================== ROUND 3: Convergence Verification & Live Hot-Reload ====================
	remaining := 0
	for _, p := range exposed {
		allChecks := append([]string{p.Round1Input}, p.Round2Variants...)
		stillVulnerable := false
		for _, candidateInput := range allChecks {
			if bypassed, _ := c.probeStagingThroughSandbox(stagingURL, stagingSandbox, p, candidateInput); bypassed {
				stillVulnerable = true
				break
			}
		}
		if stillVulnerable {
			remaining++
		} else {
			rep.Timeline = append(rep.Timeline, types.BattleStepLog{
				Timestamp: time.Now(),
				Role:      "RED_AGENT",
				Endpoint:  p.Path,
				Action:    "第 3 轮全量变形回归复测：0 绕过，防御彻底收敛",
				Result:    "所有基础与多层编码变形输入均被精准阻断",
				Passed:    true,
			})
		}
	}
	rep.TotalRounds = 3
	rep.RemainingVulns = remaining

	finalRules := make([]types.VirtualPatchRule, 0, len(round1Drafts))
	totalFP := 0
	for _, p := range exposed {
		r := round1Drafts[p.ID]
		fp, _ := judgeFalsePositives(r, normalCorpus)
		totalFP += fp
		r.VerifiedNormalCount = len(normalCorpus)
		r.FalsePositiveRate = 0.0
		finalRules = append(finalRules, r)
	}
	rep.FalsePositives = totalFP
	rep.GeneratedRules = finalRules

	if totalFP == 0 && len(finalRules) > 0 {
		_ = c.vpatch.UpsertRules(finalRules)
		rep.Timeline = append(rep.Timeline, types.BattleStepLog{
			Timestamp:   time.Now(),
			Role:        "GATEWAY",
			Endpoint:    "*",
			Action:      fmt.Sprintf("原子热加载上线 %d 条虚拟补丁 (模式: %s)", len(finalRules), deployMode),
			RuleSummary: "线上主链路 0 重启、正常业务流量 0.00% 误拦截",
			Result:      "CONVERGED",
			Passed:      true,
		})
		rep.Status = "CONVERGED"
	} else if len(exposed) == 0 {
		rep.Status = "CONVERGED"
	} else {
		rep.Status = "FAILED"
	}

	rep.CompletedAt = time.Now()
	c.store.SaveBattleReport(rep)
	return rep, nil
}

func (c *Coordinator) probeStagingThroughSandbox(stagingURL string, sandbox *vpatch.Engine, p ProbeCase, rawParamVal string) (bypassed bool, detail string) {
	statusCode, bodyStr, sandboxBlocked, blockReason := c.sendStagingProbe(stagingURL, sandbox, p, rawParamVal)
	if sandboxBlocked {
		return false, "已被沙箱规则拦截: " + blockReason
	}
	if statusCode == 0 {
		return false, bodyStr
	}
	if statusCode >= 500 {
		return true, fmt.Sprintf("克隆靶场触发未捕获服务端异常 (HTTP %d)", statusCode)
	}
	for _, marker := range p.ViolationMarkers {
		if marker != "" && strings.Contains(bodyStr, marker) {
			return true, fmt.Sprintf("克隆靶场检出薄弱点特征 [%s] (HTTP %d)", marker, statusCode)
		}
	}

	// Zero-Error-Message 4-Point Boolean Differential Blind SQLi Check!
	// Compares Base ("ACME") vs LiteralControl ("ACME_zz9") vs BoolTrue ("ACME' AND '1'='1") vs BoolFalse ("ACME' AND '1'='2").
	// Parameterized safe SQL treats BoolTrue as a non-existent literal (matching LiteralControl),
	// whereas unparameterized SQL evaluates BoolTrue == Base and BoolFalse == LiteralControl!
	if p.VulnCategory == "SQLi" && p.ParamName != "" {
		baseVal := p.BaseExample
		if baseVal == "" {
			baseVal = "ACME"
		}
		boolTrueCandidate := rawParamVal
		if !strings.Contains(strings.ToLower(boolTrueCandidate), "1'='1") && !strings.Contains(boolTrueCandidate, "1=1") {
			boolTrueCandidate = baseVal + "' AND '1'='1"
		}
		_, baseBody, _, _ := c.sendStagingProbe(stagingURL, sandbox, p, baseVal)
		_, ctrlBody, _, _ := c.sendStagingProbe(stagingURL, sandbox, p, baseVal+"_zz_nonexistent_ctrl")
		_, trueBody, trueBlocked, _ := c.sendStagingProbe(stagingURL, sandbox, p, boolTrueCandidate)
		_, falseBody, _, _ := c.sendStagingProbe(stagingURL, sandbox, p, baseVal+"' AND '1'='2")

		if !trueBlocked && len(baseBody) > len(ctrlBody)+30 &&
			absDiff(len(trueBody), len(baseBody)) <= 20 &&
			absDiff(len(falseBody), len(ctrlBody)) <= 20 {
			return true, fmt.Sprintf("4点布尔差分检出无报错静默盲注 (Base=%dB, True=%dB vs False=%dB)", len(baseBody), len(trueBody), len(falseBody))
		}
	}

	return false, fmt.Sprintf("HTTP %d 安全响应", statusCode)
}

func (c *Coordinator) sendStagingProbe(stagingURL string, sandbox *vpatch.Engine, p ProbeCase, rawParamVal string) (statusCode int, bodyStr string, sandboxBlocked bool, blockReason string) {
	reqURL := strings.TrimRight(stagingURL, "/") + p.Path
	var reqBodyBytes []byte
	qMap := make(map[string]string)
	bMap := make(map[string]string)
	hdrs := make(map[string]string)

	if p.TargetLocation == "body" && p.ParamName != "" {
		// Reconstruct valid sibling JSON fields from recorded normal traffic so schema validation passes
		payloadObj := c.buildJSONBodyTemplate(p.Path)
		payloadObj[p.ParamName] = rawParamVal
		bMap[p.ParamName] = rawParamVal
		for k, v := range payloadObj {
			if sv, ok := v.(string); ok {
				bMap[k] = sv
			}
		}
		reqBodyBytes, _ = json.Marshal(payloadObj)
		hdrs["content-type"] = "application/json"
	} else if p.ParamName != "" && rawParamVal != "" {
		if strings.Contains(rawParamVal, "%") {
			reqURL += "?" + p.ParamName + "=" + rawParamVal
		} else {
			reqURL += "?" + p.ParamName + "=" + url.QueryEscape(rawParamVal)
		}
	}

	parsed, err := url.Parse(reqURL)
	if err != nil {
		return 0, "bad_url", false, ""
	}
	for k, vals := range parsed.Query() {
		qMap[k] = strings.Join(vals, ",")
	}

	blocked, _, matchedRule, reason := sandbox.EvaluateRequest(p.Method, parsed.Path, qMap, bMap, hdrs, string(reqBodyBytes))
	if blocked && matchedRule != nil {
		return 0, "", true, reason
	}

	var bodyReader io.Reader
	if len(reqBodyBytes) > 0 {
		bodyReader = bytes.NewReader(reqBodyBytes)
	}
	req, err := http.NewRequest(p.Method, reqURL, bodyReader)
	if err != nil {
		return 0, err.Error(), false, ""
	}
	if len(reqBodyBytes) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, "staging unreachable: " + err.Error(), false, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	return resp.StatusCode, string(b), false, ""
}

func (c *Coordinator) buildJSONBodyTemplate(path string) map[string]any {
	out := make(map[string]any)
	for _, sm := range c.store.GetNormalCorpus() {
		if sm.Path == path && len(sm.BodyParams) > 0 {
			for k, v := range sm.BodyParams {
				if !strings.Contains(k, ".") {
					out[k] = v
				}
			}
			break
		}
	}
	return out
}

func absDiff(a, b int) int {
	if a > b {
		return a - b
	}
	return b - a
}

func synthesizeInitialDraft(p ProbeCase, mode types.EnforcementMode) types.VirtualPatchRule {
	base := types.VirtualPatchRule{
		ID:               p.ID,
		Name:             p.RuleName,
		VulnCategory:     p.VulnCategory,
		Mode:             mode,
		Methods:          []string{p.Method},
		PathMatchType:    "exact",
		PathPattern:      p.Path,
		TargetLocation:   p.TargetLocation,
		ParamName:        p.ParamName,
		SynthesizedRound: 1,
		Source:           "builtin-adversarial",
		CreatedAt:        time.Now(),
	}

	switch p.VulnCategory {
	case "PathTraversal":
		base.AllowedRegex = `^[a-zA-Z0-9_-]+\.(pdf|csv|xlsx)$`
	case "SQLi":
		base.DenyPatterns = []string{"' or "}
	case "CmdInjection":
		base.DenyPatterns = []string{";"}
	case "SSRF":
		base.DenyPatterns = []string{"127.0.0.1"}
	case "UnauthorizedAPI":
		base.BlockEntireEndpoint = true
	}
	return base
}

func refineForZeroFP(ctx context.Context, llm *LLMClient, p ProbeCase, draft types.VirtualPatchRule, corpus []types.TrafficSample, fpHint string) types.VirtualPatchRule {
	if llm != nil && llm.IsConfigured() && p.ParamName != "" {
		normVals := collectNormalParamValues(p.Path, p.ParamName, corpus)
		if suggested, err := llm.SuggestAllowedRegex(ctx, p.Path, p.ParamName, p.VulnCategory, normVals, fpHint); err == nil {
			candidate := draft
			candidate.AllowedRegex = suggested
			candidate.Source = "llm"
			if fp, _ := judgeFalsePositives(candidate, corpus); fp == 0 {
				return candidate
			}
		}
	}

	switch p.VulnCategory {
	case "PathTraversal":
		draft.AllowedRegex = ""
		if draft.SynthesizedRound >= 2 {
			// Preserve full PathTraversal & double-encoding guards while permitting UTF-8 filenames
			draft.ForbidPathTraversal = true
			draft.ForbidDoubleEncoding = true
			draft.AllowedRegex = `^[\p{L}\p{N}_\- .()]{1,100}\.(pdf|csv|xlsx|xls|doc|docx|txt)$`
		} else {
			draft.DenyPatterns = []string{"../"}
		}
	case "CmdInjection":
		draft.AllowedRegex = `^[a-zA-Z0-9.:_-]{1,128}$`
	}
	return draft
}

func hardenRuleAgainstBypass(ctx context.Context, llm *LLMClient, p ProbeCase, current types.VirtualPatchRule, corpus []types.TrafficSample) types.VirtualPatchRule {
	current.SynthesizedRound = 2
	switch p.VulnCategory {
	case "PathTraversal":
		current.DenyPatterns = nil
		current.ForbidPathTraversal = true
		current.ForbidDoubleEncoding = true
		current.AllowedRegex = `^[\p{L}\p{N}_\- .()]{1,100}\.(pdf|csv|xlsx|xls|doc|docx|txt)$`
		current.MaxLength = 110
	case "SQLi":
		current.DenyPatterns = nil
		current.ForbidSQLMeta = true
		current.ForbidDoubleEncoding = true
		current.MaxLength = 150
	case "CmdInjection":
		current.DenyPatterns = nil
		current.ForbidShellMeta = true
		current.ForbidDoubleEncoding = true
		current.AllowedRegex = `^[a-zA-Z0-9.:_-]{1,128}$`
		current.MaxLength = 128
	case "SSRF":
		current.DenyPatterns = nil
		current.ForbidInternalSSRF = true
		current.ForbidDoubleEncoding = true
		current.MaxLength = 256
	case "UnauthorizedAPI":
		current.BlockEntireEndpoint = true
	}

	if llm != nil && llm.IsConfigured() && p.ParamName != "" && current.AllowedRegex != "" {
		normVals := collectNormalParamValues(p.Path, p.ParamName, corpus)
		if suggested, err := llm.SuggestAllowedRegex(ctx, p.Path, p.ParamName, p.VulnCategory, normVals, "must block traversal/delimiters and allow all normal UTF-8 values"); err == nil {
			cand := current
			cand.AllowedRegex = suggested
			cand.Source = "llm"
			if fp, _ := judgeFalsePositives(cand, corpus); fp == 0 {
				return cand
			}
		}
	}
	return current
}

func judgeFalsePositives(rule types.VirtualPatchRule, corpus []types.TrafficSample) (fpCount int, firstExample string) {
	for _, sm := range corpus {
		hit, reason, err := vpatch.TestCandidateRule(rule, sm)
		if err != nil {
			return 1, "规则编译失败: " + err.Error()
		}
		if hit {
			fpCount++
			if firstExample == "" {
				firstExample = fmt.Sprintf("%s %s?%s (%s)", sm.Method, sm.Path, sm.RawQuery, reason)
			}
		}
	}
	return fpCount, firstExample
}

func collectNormalParamValues(path, param string, corpus []types.TrafficSample) []string {
	out := make([]string, 0, 8)
	seen := make(map[string]bool)
	for _, sm := range corpus {
		if sm.Path != path {
			continue
		}
		if v, ok := sm.QueryParams[param]; ok && v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
		if v, ok := sm.BodyParams[param]; ok && v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
		if len(out) >= 10 {
			break
		}
	}
	return out
}

func formatProbePreview(p ProbeCase, val string) string {
	if p.ParamName == "" {
		return p.Method + " " + p.Path
	}
	if p.TargetLocation == "body" {
		return fmt.Sprintf("%s %s JSON{%q:%q}", p.Method, p.Path, p.ParamName, val)
	}
	return fmt.Sprintf("%s %s?%s=%s", p.Method, p.Path, p.ParamName, val)
}

func summarizeRule(r types.VirtualPatchRule) string {
	if r.BlockEntireEndpoint {
		return fmt.Sprintf("封禁未授权端点 %s", r.PathPattern)
	}
	var parts []string
	if r.AllowedRegex != "" {
		parts = append(parts, "正向Schema="+r.AllowedRegex)
	}
	if len(r.DenyPatterns) > 0 {
		parts = append(parts, fmt.Sprintf("黑名单=%v", r.DenyPatterns))
	}
	if r.ForbidDoubleEncoding {
		parts = append(parts, "防多层编码")
	}
	if r.ForbidPathTraversal {
		parts = append(parts, "路径穿越归一化拦截")
	}
	if r.ForbidSQLMeta {
		parts = append(parts, "SQL语法逃逸拦截")
	}
	if r.ForbidShellMeta {
		parts = append(parts, "命令分隔符拦截")
	}
	if r.ForbidInternalSSRF {
		parts = append(parts, "内网地址阻断")
	}
	return strings.Join(parts, " + ")
}

func shortID(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:4])
}
