package vpatch

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"bluegate/internal/types"
)

type compiledRule struct {
	raw        types.VirtualPatchRule
	pathRegex  *regexp.Regexp
	allowRegex *regexp.Regexp
	hitCounter *atomic.Int64
	shadowHits *atomic.Int64
}

type ruleSnapshot struct {
	rules []*compiledRule
}

// Engine evaluates endpoint-scoped virtual patches using lock-free atomic snapshots
// and multi-layer canonicalization so encoding variations cannot bypass parameter schemas.
type Engine struct {
	mu          sync.Mutex
	active      atomic.Pointer[ruleSnapshot]
	persistPath string
}

func NewEngine(persistDir string) *Engine {
	e := &Engine{}
	e.active.Store(&ruleSnapshot{rules: nil})
	if persistDir != "" {
		_ = os.MkdirAll(persistDir, 0o755)
		e.persistPath = filepath.Join(persistDir, "virtual_patches.json")
		e.loadFromDisk()
	}
	return e
}

// UpsertRules compiles and atomically hot-swaps virtual patch rules in memory (0 downtime).
func (e *Engine) UpsertRules(incoming []types.VirtualPatchRule) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	cur := e.active.Load()
	byID := make(map[string]*compiledRule)
	order := make([]string, 0)
	if cur != nil {
		for _, cr := range cur.rules {
			byID[cr.raw.ID] = cr
			order = append(order, cr.raw.ID)
		}
	}

	for _, r := range incoming {
		cr, err := compileOne(r)
		if err != nil {
			return fmt.Errorf("compile rule %s: %w", r.ID, err)
		}
		if prev, exists := byID[r.ID]; exists {
			cr.hitCounter.Store(prev.hitCounter.Load())
			cr.shadowHits.Store(prev.shadowHits.Load())
		} else {
			order = append(order, r.ID)
		}
		byID[r.ID] = cr
	}

	nextList := make([]*compiledRule, 0, len(order))
	for _, id := range order {
		if cr, ok := byID[id]; ok {
			nextList = append(nextList, cr)
		}
	}

	e.active.Store(&ruleSnapshot{rules: nextList})
	e.saveToDiskLocked(nextList)
	return nil
}

// SetRuleMode switches an existing rule between "shadow" and "enforce" mode atomically.
func (e *Engine) SetRuleMode(ruleID string, mode types.EnforcementMode) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	cur := e.active.Load()
	if cur == nil {
		return false
	}
	found := false
	nextList := make([]*compiledRule, 0, len(cur.rules))
	for _, cr := range cur.rules {
		copyRaw := cr.raw
		if copyRaw.ID == ruleID {
			copyRaw.Mode = mode
			found = true
		}
		recompiled, err := compileOne(copyRaw)
		if err != nil {
			return false
		}
		recompiled.hitCounter.Store(cr.hitCounter.Load())
		recompiled.shadowHits.Store(cr.shadowHits.Load())
		nextList = append(nextList, recompiled)
	}
	if !found {
		return false
	}
	e.active.Store(&ruleSnapshot{rules: nextList})
	e.saveToDiskLocked(nextList)
	return true
}

// DeleteRule removes a virtual patch by ID.
func (e *Engine) DeleteRule(ruleID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.active.Load()
	if cur == nil {
		return false
	}
	nextList := make([]*compiledRule, 0, len(cur.rules))
	removed := false
	for _, cr := range cur.rules {
		if cr.raw.ID == ruleID {
			removed = true
			continue
		}
		nextList = append(nextList, cr)
	}
	if removed {
		e.active.Store(&ruleSnapshot{rules: nextList})
		e.saveToDiskLocked(nextList)
	}
	return removed
}

// ListRules returns all active and shadow virtual patch rules with live hit counts.
func (e *Engine) ListRules() []types.VirtualPatchRule {
	snap := e.active.Load()
	if snap == nil {
		return nil
	}
	out := make([]types.VirtualPatchRule, 0, len(snap.rules))
	for _, cr := range snap.rules {
		r := cr.raw
		r.HitCount = cr.hitCounter.Load()
		r.ShadowHitCount = cr.shadowHits.Load()
		out = append(out, r)
	}
	return out
}

// Counts returns the number of enforce vs shadow rules.
func (e *Engine) Counts() (enforce int, shadow int) {
	snap := e.active.Load()
	if snap == nil {
		return 0, 0
	}
	for _, cr := range snap.rules {
		if cr.raw.Mode == types.ModeEnforce {
			enforce++
		} else {
			shadow++
		}
	}
	return enforce, shadow
}

// EvaluateRequest checks an HTTP request against the active virtual patch snapshot.
func (e *Engine) EvaluateRequest(method, path string, queryParams, bodyParams, headers map[string]string, rawBody string) (blocked bool, shadowHit bool, matched *types.VirtualPatchRule, detail string) {
	snap := e.active.Load()
	if snap == nil || len(snap.rules) == 0 {
		return false, false, nil, ""
	}
	return evaluateAgainstCompiled(snap.rules, method, path, queryParams, bodyParams, headers, rawBody, true)
}

// TestCandidateRule evaluates a single candidate rule against a TrafficSample without mutating live counters.
// Used by the Offline Normal-Traffic Zero-False-Positive Judge.
func TestCandidateRule(rule types.VirtualPatchRule, sm types.TrafficSample) (triggered bool, reason string, err error) {
	cr, err := compileOne(rule)
	if err != nil {
		return false, "", err
	}
	cr.raw.Mode = types.ModeEnforce
	b, _, _, det := evaluateAgainstCompiled([]*compiledRule{cr}, sm.Method, sm.Path, sm.QueryParams, sm.BodyParams, sm.Headers, sm.BodyPreview, false)
	return b, det, nil
}

func evaluateAgainstCompiled(rules []*compiledRule, method, path string, queryParams, bodyParams, headers map[string]string, rawBody string, countHits bool) (blocked bool, shadowHit bool, matched *types.VirtualPatchRule, detail string) {
	normPath, pathDecodeDepth := canonicalize(path)

	for _, cr := range rules {
		r := &cr.raw
		if !matchMethod(r.Methods, method) || !matchPath(cr, path, normPath) {
			continue
		}

		// Endpoint-wide closure (e.g. closing exposed legacy debug APIs)
		if r.BlockEntireEndpoint {
			return finalizeHit(cr, "接口已由虚拟补丁整体收敛封禁", countHits)
		}

		val, exists := extractTargetValue(r.TargetLocation, r.ParamName, path, queryParams, bodyParams, headers, rawBody)
		if !exists || val == "" {
			continue
		}

		normVal, decodeDepth := canonicalize(val)
		if pathDecodeDepth > decodeDepth {
			decodeDepth = pathDecodeDepth
		}

		if r.MaxLength > 0 && len(normVal) > r.MaxLength {
			return finalizeHit(cr, fmt.Sprintf("参数 %s 长度 %d 超过上限 %d", r.ParamName, len(normVal), r.MaxLength), countHits)
		}

		if r.ForbidDoubleEncoding && decodeDepth >= 2 {
			return finalizeHit(cr, fmt.Sprintf("参数 %s 检出多层嵌套编码变形 (depth=%d)", r.ParamName, decodeDepth), countHits)
		}

		if r.ForbidPathTraversal && hasPathTraversalSemantic(normVal) {
			return finalizeHit(cr, fmt.Sprintf("参数 %s 归一化后命中路径穿越特征", r.ParamName), countHits)
		}

		if r.ForbidSQLMeta && hasSQLStructureAnomaly(normVal) {
			return finalizeHit(cr, fmt.Sprintf("参数 %s 归一化后命中 SQL 语法结构逃逸", r.ParamName), countHits)
		}

		if r.ForbidShellMeta && hasCommandDelimiterSemantic(normVal) {
			return finalizeHit(cr, fmt.Sprintf("参数 %s 归一化后命中命令分隔符特征", r.ParamName), countHits)
		}

		if r.ForbidInternalSSRF && hasInternalNetworkTarget(normVal) {
			return finalizeHit(cr, fmt.Sprintf("参数 %s 指向受限内网或元数据地址", r.ParamName), countHits)
		}

		for _, dp := range r.DenyPatterns {
			if dp != "" && strings.Contains(strings.ToLower(normVal), strings.ToLower(dp)) {
				return finalizeHit(cr, fmt.Sprintf("参数 %s 命中受限特征 %q", r.ParamName, dp), countHits)
			}
		}

		if cr.allowRegex != nil && !cr.allowRegex.MatchString(normVal) {
			return finalizeHit(cr, fmt.Sprintf("参数 %s 不符合正向白名单 Schema %s", r.ParamName, r.AllowedRegex), countHits)
		}
	}

	return false, false, nil, ""
}

func finalizeHit(cr *compiledRule, detail string, countHits bool) (bool, bool, *types.VirtualPatchRule, string) {
	ruleCopy := cr.raw
	if cr.raw.Mode == types.ModeEnforce {
		if countHits {
			cr.hitCounter.Add(1)
			ruleCopy.HitCount = cr.hitCounter.Load()
		}
		return true, false, &ruleCopy, detail
	}
	if countHits {
		cr.shadowHits.Add(1)
		ruleCopy.ShadowHitCount = cr.shadowHits.Load()
	}
	return false, true, &ruleCopy, detail
}

// ExportModSecurity translates active virtual patches into standard ModSecurity / Coraza SecRule format.
func (e *Engine) ExportModSecurity() string {
	rules := e.ListRules()
	if len(rules) == 0 {
		return "# 当前暂无已生成的虚拟补丁规则\n"
	}
	var sb strings.Builder
	sb.WriteString("# BlueGate 自动生成的零误报虚拟补丁规则集 (兼容 ModSecurity / Coraza)\n\n")
	baseID := 990001
	for i, r := range rules {
		action := "deny,status:404"
		if r.Mode == types.ModeShadow {
			action = "pass,log"
		}
		sb.WriteString(fmt.Sprintf("# [%s] %s (0.00%% FP, 校验正常样本=%d)\n", r.ID, r.Name, r.VerifiedNormalCount))
		if r.BlockEntireEndpoint {
			sb.WriteString(fmt.Sprintf("SecRule REQUEST_URI \"@beginsWith %s\" \"id:%d,phase:1,%s,t:urlDecodeUni,msg:'%s'\"\n\n",
				r.PathPattern, baseID+i, action, r.Name))
			continue
		}
		targetVar := "ARGS:" + r.ParamName
		if r.TargetLocation == "header" {
			targetVar = "REQUEST_HEADERS:" + r.ParamName
		}
		if r.AllowedRegex != "" {
			sb.WriteString(fmt.Sprintf("SecRule REQUEST_URI \"@beginsWith %s\" \"id:%d,phase:2,%s,chain,t:urlDecodeUni,msg:'%s'\"\n",
				r.PathPattern, baseID+i, action, r.Name))
			sb.WriteString(fmt.Sprintf("    SecRule %s \"!@rx %s\" \"t:urlDecodeUni\"\n\n", targetVar, r.AllowedRegex))
		} else {
			sb.WriteString(fmt.Sprintf("SecRule REQUEST_URI \"@beginsWith %s\" \"id:%d,phase:2,%s,t:urlDecodeUni,msg:'%s'\"\n\n",
				r.PathPattern, baseID+i, action, r.Name))
		}
	}
	return sb.String()
}

func compileOne(r types.VirtualPatchRule) (*compiledRule, error) {
	cr := &compiledRule{
		raw:        r,
		hitCounter: &atomic.Int64{},
		shadowHits: &atomic.Int64{},
	}
	if r.PathMatchType == "regex" && r.PathPattern != "" {
		re, err := regexp.Compile(r.PathPattern)
		if err != nil {
			return nil, err
		}
		cr.pathRegex = re
	}
	if r.AllowedRegex != "" {
		re, err := regexp.Compile(r.AllowedRegex)
		if err != nil {
			return nil, err
		}
		cr.allowRegex = re
	}
	return cr, nil
}

func matchMethod(allowed []string, method string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, m := range allowed {
		if strings.EqualFold(m, method) || m == "*" {
			return true
		}
	}
	return false
}

func matchPath(cr *compiledRule, rawPath, normPath string) bool {
	pat := cr.raw.PathPattern
	if pat == "" {
		return true
	}
	switch cr.raw.PathMatchType {
	case "prefix":
		return strings.HasPrefix(rawPath, pat) || strings.HasPrefix(normPath, pat)
	case "regex":
		if cr.pathRegex != nil {
			return cr.pathRegex.MatchString(rawPath) || cr.pathRegex.MatchString(normPath)
		}
		return false
	default: // exact
		return rawPath == pat || normPath == pat
	}
}

func extractTargetValue(loc, name, path string, queryParams, bodyParams, headers map[string]string, rawBody string) (string, bool) {
	switch loc {
	case "query":
		v, ok := queryParams[name]
		return v, ok
	case "body":
		if name == "" {
			return rawBody, rawBody != ""
		}
		v, ok := bodyParams[name]
		return v, ok
	case "header":
		v, ok := headers[strings.ToLower(name)]
		return v, ok
	case "path":
		return path, true
	default:
		if v, ok := queryParams[name]; ok {
			return v, true
		}
		if v, ok := bodyParams[name]; ok {
			return v, true
		}
		return "", false
	}
}

// canonicalize performs bounded recursive percent-decoding and null-byte/slash normalization
// to defeat multi-layer encoding variations while tracking encoding depth.
func canonicalize(input string) (normalized string, decodeRounds int) {
	cur := input
	for i := 0; i < 4; i++ {
		if !strings.Contains(cur, "%") {
			break
		}
		unescaped, err := url.QueryUnescape(strings.ReplaceAll(cur, "+", "%2B"))
		if err != nil || unescaped == cur {
			break
		}
		cur = unescaped
		decodeRounds++
	}
	cur = strings.ReplaceAll(cur, "\x00", "")
	cur = strings.ReplaceAll(cur, "\\", "/")
	return cur, decodeRounds
}

func hasPathTraversalSemantic(norm string) bool {
	lower := strings.ToLower(norm)
	if strings.Contains(lower, "../") || strings.Contains(lower, "..;/") || strings.HasSuffix(lower, "/..") || lower == ".." {
		return true
	}
	if strings.HasPrefix(lower, "/etc/") || strings.HasPrefix(lower, "/proc/") || strings.HasPrefix(lower, "/var/") || strings.HasPrefix(lower, "/") {
		return true
	}
	return false
}

func hasSQLStructureAnomaly(norm string) bool {
	lower := strings.ToLower(norm)
	// Strip inline SQL block comments used to split keywords
	for strings.Contains(lower, "/*") && strings.Contains(lower, "*/") {
		s := strings.Index(lower, "/*")
		e := strings.Index(lower[s:], "*/")
		if e < 0 {
			break
		}
		lower = lower[:s] + " " + lower[s+e+2:]
	}
	structuralTokens := []string{
		" union select ", "' or ", "\" or ", "' and ", "\" and ", "1=1", "'1'='1", "sleep(", "benchmark(",
		"information_schema", ";--", "'--", "\"--", "waitfor delay",
	}
	padded := " " + strings.Join(strings.Fields(lower), " ") + " "
	for _, tok := range structuralTokens {
		if strings.Contains(padded, tok) || strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func hasCommandDelimiterSemantic(norm string) bool {
	delims := []string{";", "|", "&&", "||", "`", "$(", "\n", "\r"}
	for _, d := range delims {
		if strings.Contains(norm, d) {
			return true
		}
	}
	return false
}

func hasInternalNetworkTarget(norm string) bool {
	u, err := url.Parse(strings.TrimSpace(norm))
	if err != nil || u.Host == "" {
		return true
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return true
	}
	host := u.Hostname()
	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".internal") || strings.HasSuffix(lowerHost, ".local") {
		return true
	}
	// Block numeric/hex single-integer IP encodings (e.g. 0x7f000001 or 2130706433)
	if strings.HasPrefix(lowerHost, "0x") || isAllDigits(lowerHost) {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return true
		}
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (e *Engine) saveToDiskLocked(list []*compiledRule) {
	if e.persistPath == "" {
		return
	}
	raw := make([]types.VirtualPatchRule, 0, len(list))
	for _, cr := range list {
		r := cr.raw
		r.HitCount = cr.hitCounter.Load()
		r.ShadowHitCount = cr.shadowHits.Load()
		raw = append(raw, r)
	}
	if b, err := json.MarshalIndent(raw, "", "  "); err == nil {
		_ = os.WriteFile(e.persistPath, b, 0o644)
	}
}

func (e *Engine) loadFromDisk() {
	if e.persistPath == "" {
		return
	}
	b, err := os.ReadFile(e.persistPath)
	if err != nil {
		return
	}
	var saved []types.VirtualPatchRule
	if json.Unmarshal(b, &saved) == nil && len(saved) > 0 {
		_ = e.UpsertRules(saved)
	}
}
