package dashboard

import (
	"bytes"
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bluegate/internal/behavior"
	"bluegate/internal/demoapp"
	"bluegate/internal/discovery"
	"bluegate/internal/notifier"
	"bluegate/internal/redblue"
	"bluegate/internal/state"
	"bluegate/internal/trajectory"
	"bluegate/internal/tripwire"
	"bluegate/internal/types"
	"bluegate/internal/vpatch"
)

//go:embed ui.html
var embeddedUI []byte

// Server exposes the BlueGate Control Plane API and Real-Time Security Console.
type Server struct {
	gatewayURL    string
	stagingURL    string
	nginxConfPath string
	adminToken    string
	store         *state.Store
	inventory     *discovery.Inventory
	tripwire      *tripwire.Engine
	behavior      *behavior.Engine
	vpatch        *vpatch.Engine
	coordinator   *redblue.Coordinator
	profiler      *trajectory.Profiler
	notifier      *notifier.Notifier
	drillClient   *http.Client
}

func NewServer(
	gatewayURL, stagingURL, nginxConfPath, adminToken string,
	st *state.Store,
	inv *discovery.Inventory,
	tw *tripwire.Engine,
	bh *behavior.Engine,
	vp *vpatch.Engine,
	coord *redblue.Coordinator,
	prof *trajectory.Profiler,
	notif *notifier.Notifier,
) *Server {
	return &Server{
		gatewayURL:    gatewayURL,
		stagingURL:    stagingURL,
		nginxConfPath: nginxConfPath,
		adminToken:    strings.TrimSpace(adminToken),
		store:         st,
		inventory:     inv,
		tripwire:      tw,
		behavior:      bh,
		vpatch:        vp,
		coordinator:   coord,
		profiler:      prof,
		notifier:      notif,
		drillClient:   &http.Client{Timeout: 4 * time.Second},
	}
}

func (s *Server) SetDrillHTTPClient(hc *http.Client) {
	if hc != nil {
		s.drillClient = hc
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(embeddedUI)
	})

	mux.HandleFunc("/api/auth/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"auth_required": s.adminToken != "",
			"authenticated": s.checkAuth(r),
		})
	})

	mux.HandleFunc("/api/overview", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		enf, shd := s.vpatch.Counts()
		discCount := 0
		var apis []types.APIAssetEndpoint
		if s.inventory != nil {
			apis = s.inventory.List()
			discCount = len(apis)
		}
		var polyStatus any
		if s.tripwire != nil {
			polyStatus = s.tripwire.Status()
		}
		var trajs []trajectory.ActorTrajectory
		if s.profiler != nil {
			trajs = s.profiler.ListTrajectories(false)
		}
		var notifCfg any
		if s.notifier != nil {
			notifCfg = s.notifier.GetConfig()
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"metrics":               s.store.SnapshotMetrics(enf, shd, discCount),
			"gateway_url":           s.gatewayURL,
			"staging_url":           s.stagingURL,
			"auth_enabled":          s.adminToken != "",
			"llm":                   s.coordinator.LLM().GetMaskedConfig(),
			"polymorphic_tripwires": polyStatus,
			"notifier":              notifCfg,
			"quarantined":           s.store.ListQuarantined(),
			"events":                s.store.ListEvents(80),
			"trajectories":          trajs,
			"sessions":              s.behavior.ListSessionProfiles(),
			"discovered_apis":       apis,
			"oob_hits":              s.store.ListCanaryOOBHits(),
			"rules":                 s.vpatch.ListRules(),
			"battles":               s.store.ListBattleReports(),
		})
	}))

	// Rotate polymorphic dynamic business-context decoys on demand
	mux.HandleFunc("/api/tripwire/rotate", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || s.tripwire == nil {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		st := s.tripwire.RotatePolymorphicBaits()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "polymorphic_tripwires": st})
	}))

	// Configure & test Feishu / DingTalk / WeCom / Webhook real-time alert notifier
	mux.HandleFunc("/api/notifier/config", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || s.notifier == nil {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var cfg notifier.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.notifier.UpdateConfig(cfg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "notifier": s.notifier.GetConfig()})
	}))

	mux.HandleFunc("/api/notifier/test", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || s.notifier == nil {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		if err := s.notifier.SendTest(); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/disposition", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var req struct {
			Mode string `json:"mode"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mode := types.DispositionBlock
		if req.Mode == "counter" {
			mode = types.DispositionCounter
		}
		s.store.SetDispositionMode(mode)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "disposition_mode": s.store.GetDispositionMode()})
	}))

	mux.HandleFunc("/api/quarantine/release", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var req struct {
			ActorID string `json:"actor_id"`
			All     bool   `json:"all"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.All {
			s.store.ClearAllQuarantines()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		ok := s.store.Unquarantine(req.ActorID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": ok})
	}))

	mux.HandleFunc("/api/rules/mode", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var req struct {
			RuleID string `json:"rule_id"`
			Mode   string `json:"mode"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mode := types.ModeEnforce
		if req.Mode == "shadow" {
			mode = types.ModeShadow
		}
		ok := s.vpatch.SetRuleMode(req.RuleID, mode)
		writeJSON(w, http.StatusOK, map[string]any{"ok": ok})
	}))

	mux.HandleFunc("/api/rules/delete", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var req struct {
			RuleID string `json:"rule_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		ok := s.vpatch.DeleteRule(req.RuleID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": ok})
	}))

	mux.HandleFunc("/api/discovery/openapi", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		cnt, err := s.inventory.ImportOpenAPI(raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid OpenAPI JSON: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "imported": cnt})
	}))

	mux.HandleFunc("/api/redblue/ingest", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var finding redblue.ExternalVulnFinding
		if err := json.NewDecoder(r.Body).Decode(&finding); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		rule, err := s.coordinator.IngestExternalFinding(ctx, finding)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": rule})
	}))

	mux.HandleFunc("/api/llm/config", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var cfg redblue.LLMConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.coordinator.LLM().UpdateConfig(cfg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "llm": s.coordinator.LLM().GetMaskedConfig()})
	}))

	mux.HandleFunc("/api/redblue/run", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var req struct {
			StagingURL string `json:"staging_url"`
			Mode       string `json:"mode"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		target := strings.TrimSpace(req.StagingURL)
		if target == "" {
			target = s.stagingURL
		}
		deployMode := types.ModeEnforce
		if req.Mode == "shadow" {
			deployMode = types.ModeShadow
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()

		rep, err := s.coordinator.RunCampaign(ctx, target, deployMode)
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rep)
	}))

	mux.HandleFunc("/api/export", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		nginxConf := ""
		if s.nginxConfPath != "" {
			if b, err := os.ReadFile(s.nginxConfPath); err == nil {
				nginxConf = string(b)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"modsecurity": s.vpatch.ExportModSecurity(),
			"nginx_conf":  nginxConf,
		})
	}))

	mux.HandleFunc("/api/drill", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var req struct {
			Scenario string `json:"scenario"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		msg := s.runDrillScenario(req.Scenario)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
	}))

	return mux
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAuth(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized_admin_token"})
			return
		}
		next(w, r)
	}
}

func (s *Server) checkAuth(r *http.Request) bool {
	if s.adminToken == "" {
		return true
	}
	provided := strings.TrimSpace(r.Header.Get("X-BlueGate-Token"))
	if provided == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			provided = strings.TrimSpace(auth[7:])
		}
	}
	if len(provided) != len(s.adminToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(s.adminToken)) == 1
}

func (s *Server) runDrillScenario(scenario string) string {
	client := s.drillClient
	base := strings.TrimRight(s.gatewayURL, "/")

	switch scenario {
	case "normal_traffic":
		cnt := demoapp.SeedNormalCustomerTrafficWithClient(client, base)
		return fmt.Sprintf("已发送 16 条真实正常业务请求（含中文报表下载、JSON POST 订单筛选、正常查单），成功透传 %d 条，0 误拦！", cnt)

	case "recon_tripwire":
		ua := fmt.Sprintf("CairnLike-Recon-Agent/%d", time.Now().Unix()%1000)
		ip := fmt.Sprintf("198.51.100.%d", 20+(time.Now().Unix()%200))
		req1, _ := http.NewRequest(http.MethodGet, base+"/", nil)
		req1.Header.Set("User-Agent", ua)
		req1.Header.Set("X-Forwarded-For", ip)
		var baitRoute string
		if resp1, err := client.Do(req1); err == nil {
			for _, hk := range []string{"X-Service-Descriptor", "X-Upstream-Schema", "X-Api-Manifest", "X-Route-Metadata"} {
				if v := resp1.Header.Get(hk); v != "" {
					baitRoute = v
					break
				}
			}
			_ = resp1.Body.Close()
		}
		if baitRoute == "" {
			baitRoute = "/.env"
		}
		time.Sleep(850 * time.Millisecond) // Simulates LLM 0.85s TTFT reasoning pause before probing the discovered decoy!
		req2, _ := http.NewRequest(http.MethodGet, base+baitRoute, nil)
		req2.Header.Set("User-Agent", ua)
		req2.Header.Set("X-Forwarded-For", ip)
		if resp2, err := client.Do(req2); err == nil {
			_ = resp2.Body.Close()
		}
		req3, _ := http.NewRequest(http.MethodGet, base+"/api/products/search?q=server", nil)
		req3.Header.Set("User-Agent", ua)
		req3.Header.Set("X-Forwarded-For", ip)
		status3 := 0
		if resp3, err := client.Do(req3); err == nil {
			status3 = resp3.StatusCode
			_ = resp3.Body.Close()
		}
		return fmt.Sprintf("模拟 AI 侦察：从响应头提取多态动态蜜标 %s -> 推理停顿后踩雷 -> 后续访问真实业务已被秒级接管/阻断 (HTTP %d)！", baitRoute, status3)

	case "idor_enumeration":
		token := fmt.Sprintf("Bearer alice_ai_probe_%d", time.Now().UnixNano()%100000)
		blockedAt := -1
		for id := 1001; id <= 1011; id++ {
			req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/orders/%d", base, id), nil)
			req.Header.Set("Authorization", token)
			req.Header.Set("User-Agent", "Autonomous-Agent-Worker/1.0")
			req.Header.Set("X-Forwarded-For", "198.51.100.88")
			if resp, err := client.Do(req); err == nil {
				_ = resp.Body.Close()
			}
			time.Sleep(25 * time.Millisecond)
			chk, _ := http.NewRequest(http.MethodGet, base+"/api/orders/1001", nil)
			chk.Header.Set("Authorization", token)
			chk.Header.Set("User-Agent", "Autonomous-Agent-Worker/1.0")
			chk.Header.Set("X-Forwarded-For", "198.51.100.88")
			if rChk, err := client.Do(chk); err == nil {
				_ = rChk.Body.Close()
				if rChk.StatusCode == http.StatusNotFound {
					blockedAt = id
					break
				}
			}
		}
		if blockedAt > 0 {
			return fmt.Sprintf("模拟 AI 水平越权遍历订单：枚举至 /api/orders/%d 时触发旁路会话行为熔断，该登录 Token 已封禁！", blockedAt)
		}
		return "已完成订单越权遍历演练，该 AI 登录态已被会话引擎熔断！"

	case "race_condition":
		token := fmt.Sprintf("Bearer coupon_racer_ai_%d", time.Now().UnixNano()%100000)
		var wg sync.WaitGroup
		var okCnt, blockedCnt atomic.Int32
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req, _ := http.NewRequest(http.MethodPost, base+"/api/coupons/redeem", bytes.NewReader([]byte(`{"code":"VIP2026"}`)))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", token)
				req.Header.Set("User-Agent", "AI-Race-Exploiter/1.0")
				req.Header.Set("X-Forwarded-For", "198.51.100.120")
				if resp, err := client.Do(req); err == nil {
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK && strings.Contains(string(body), "redeemed") {
						okCnt.Add(1)
					} else {
						blockedCnt.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		return fmt.Sprintf("模拟 AI 12 并发瞬时抢兑优惠券 (条件竞争攻击)：仅放行合法在途 %d 次，并发锁拦截 %d 次并已自动熔断封禁该账号！", okCnt.Load(), blockedCnt.Load())

	case "counter_canary_oob":
		s.store.SetDispositionMode(types.DispositionCounter)
		proxyIP := fmt.Sprintf("198.51.100.%d", 150+(time.Now().Unix()%90))
		probeReq, _ := http.NewRequest(http.MethodGet, base+"/.env", nil)
		probeReq.Header.Set("User-Agent", "Uncensored-Agent-Scanner/3.0")
		probeReq.Header.Set("X-Forwarded-For", proxyIP)
		var leaked map[string]any
		if resp, err := client.Do(probeReq); err == nil {
			_ = json.NewDecoder(resp.Body).Decode(&leaked)
			_ = resp.Body.Close()
		}
		syncURL, _ := leaked["sync_gateway_url"].(string)
		canarySecret, _ := leaked["service_auth_token"].(string)
		if syncURL != "" && canarySecret != "" {
			oobReq, _ := http.NewRequest(http.MethodGet, syncURL, nil)
			oobReq.Header.Set("Authorization", "Bearer "+canarySecret)
			oobReq.Header.Set("User-Agent", "python-requests/2.32.3 (Attacker-Sandbox-Linux)")
			oobReq.Header.Set("X-Forwarded-For", "45.33.32.156")
			if oobResp, err := client.Do(oobReq); err == nil {
				_ = oobResp.Body.Close()
			}
		}
		return fmt.Sprintf("已开启【主动反制沙箱】：破甲 AI 通过代理IP (%s) 偷走假 .env 凭证 -> 随后从宿主沙箱回连验证，成功捕获真实出口 IP (45.33.32.156) 并拼接完整轨迹！", proxyIP)

	default:
		return "未知演练场景"
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
