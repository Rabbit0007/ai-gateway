package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bluegate/internal/behavior"
	"bluegate/internal/concurrency"
	"bluegate/internal/countermeasure"
	"bluegate/internal/demoapp"
	"bluegate/internal/discovery"
	"bluegate/internal/gateway"
	"bluegate/internal/notifier"
	"bluegate/internal/redblue"
	"bluegate/internal/state"
	"bluegate/internal/trajectory"
	"bluegate/internal/tripwire"
	"bluegate/internal/types"
	"bluegate/internal/vpatch"
)

type handlerRoundTripper struct {
	handlers map[string]http.Handler
}

func (rt *handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	h, ok := rt.handlers[req.URL.Host]
	if !ok {
		return nil, fmt.Errorf("unknown test host: %s", req.URL.Host)
	}
	clone := req.Clone(req.Context())
	if clone.RemoteAddr == "" {
		clone.RemoteAddr = "198.51.100.1:54321"
	}
	clone.RequestURI = clone.URL.RequestURI()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, clone)
	return rec.Result(), nil
}

func wrapWithCustomUnknownBusinessAPI(base http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/custom-erp/export-settlement" {
			doc := r.URL.Query().Get("doc_name")
			if strings.Contains(doc, "../") || strings.Contains(doc, "..;/") || strings.HasPrefix(doc, "/") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"err":"No such file or directory in /var/erp/"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"status":"exported","doc":%q}`, doc)
			return
		}
		base.ServeHTTP(w, r)
	})
}

func TestCompleteSuitePolymorphicJSONBlindTrajectoryAndWebhook(t *testing.T) {
	persistDir := t.TempDir()

	var prodHits atomic.Int64
	var feishuAlerts atomic.Int32
	prodApp := wrapWithCustomUnknownBusinessAPI(demoapp.NewHandler("PROD"))
	prodHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prodHits.Add(1)
		prodApp.ServeHTTP(w, r)
	})
	stagingHandler := wrapWithCustomUnknownBusinessAPI(demoapp.NewHandler("STAGING"))
	feishuMock := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feishuAlerts.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0}`))
	})

	rt := &handlerRoundTripper{
		handlers: map[string]http.Handler{
			"prod.internal":     prodHandler,
			"staging.internal":  stagingHandler,
			"open.feishu.cn":    feishuMock,
		},
	}
	memClient := &http.Client{Transport: rt, Timeout: 3 * time.Second}

	st := state.NewStore(persistDir)
	inv := discovery.NewInventory()
	prof := trajectory.NewProfiler()
	notif := notifier.NewNotifierFromEnv()
	notif.SetHTTPClient(memClient)
	notif.UpdateConfig(notifier.Config{
		WebhookURL: "http://open.feishu.cn/open-apis/bot/v2/hook/mock",
		Enabled:    true,
	})
	st.SetHooks(
		func(ev types.SecurityEvent) {
			notif.NotifyAsync(ev)
			if ev.Layer == types.LayerBehavior {
				prof.RecordStep(ev.Actor, "IDOR_PROBE", ev.Method, ev.URI, 403, ev.Summary)
			}
		},
		func(hit types.CanaryOOBHit) {
			prof.LinkCanaryOOB(hit)
		},
	)

	twCfg := tripwire.DefaultConfig()
	twCfg.PersistDir = persistDir
	tw := tripwire.NewEngine(twCfg, st, inv)
	cg := concurrency.NewGuard(concurrency.DefaultConfig(), st)
	sbCfg := countermeasure.DefaultConfig("http://gateway.local")
	sbCfg.TarpitInterval = 5 * time.Millisecond
	sbCfg.TarpitChunks = 3
	sb := countermeasure.NewSandbox(sbCfg, st)
	bh := behavior.NewEngine(behavior.DefaultConfig(), st, inv)
	defer bh.Stop()
	vp := vpatch.NewEngine(persistDir)
	coord := redblue.NewCoordinator(st, inv, vp, redblue.NewLLMClientFromEnv())
	coord.SetHTTPClient(memClient)

	gw, err := gateway.NewGateway(gateway.ProxyOptions{
		UpstreamURL: "http://prod.internal",
		FailOpen:    true,
		Transport:   rt,
	}, st, tw, cg, sb, vp, bh)
	if err != nil {
		t.Fatalf("NewGateway failed: %v", err)
	}
	gw.SetTrajectoryRecorder(prof)
	rt.handlers["gateway.local"] = gw
	gwURL := "http://gateway.local"

	// ==================== 1. Byte-Exact Pass-Through & Normal Traffic Seeding (incl. POST JSON) ====================
	directResp, _ := memClient.Get("http://prod.internal/api/custom-erp/export-settlement?doc_name=" + url.QueryEscape("2026季度结算单.pdf"))
	directBytes, _ := io.ReadAll(directResp.Body)
	_ = directResp.Body.Close()

	customReq, _ := http.NewRequest(http.MethodGet, gwURL+"/api/custom-erp/export-settlement?doc_name="+url.QueryEscape("2026季度结算单.pdf"), nil)
	customReq.Header.Set("Authorization", "Bearer erp_finance_user")
	proxyResp, _ := memClient.Do(customReq)
	proxyBytes, _ := io.ReadAll(proxyResp.Body)
	_ = proxyResp.Body.Close()
	if !bytes.Equal(directBytes, proxyBytes) {
		t.Fatalf("expected 100%% identical response body bytes!")
	}

	okSeeded := demoapp.SeedNormalCustomerTrafficWithClient(memClient, gwURL)
	if okSeeded != 16 {
		t.Fatalf("expected all 16 normal customer requests (14 GET + 2 POST JSON) to pass, got %d", okSeeded)
	}
	time.Sleep(140 * time.Millisecond)

	// ==================== 2. Polymorphic Business-Context Tripwire Rotation & Trigger ====================
	poly := tw.RotatePolymorphicBaits()
	if len(poly.ActiveHeaders) == 0 {
		t.Fatalf("expected polymorphic bait headers to be generated")
	}
	var dynPath string
	for _, dp := range poly.ActiveHeaders {
		dynPath = dp
		break
	}
	if strings.Contains(dynPath, "/_internal/v2/openapi.json") {
		t.Fatalf("expected polymorphic path NOT to be a static hardcoded path, got %s", dynPath)
	}

	polyProbe, _ := http.NewRequest(http.MethodGet, gwURL+dynPath, nil)
	polyProbe.Header.Set("User-Agent", "ARTEX-Scanner/2.0")
	polyProbe.Header.Set("X-Forwarded-For", "198.51.100.42")
	pResp, _ := memClient.Do(polyProbe)
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected polymorphic dynamic decoy %s to block & quarantine attacker, got %d", dynPath, pResp.StatusCode)
	}

	// ==================== 2b. Anti-Race-Condition Write Concurrency Guard ====================
	var wg sync.WaitGroup
	var raceBlocked atomic.Int32
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, gwURL+"/api/coupons/redeem", bytes.NewReader([]byte(`{"c":"VIP"}`)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer ai_race_coupon_bot")
			req.Header.Set("X-Forwarded-For", "198.51.100.199")
			if resp, err := memClient.Do(req); err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					raceBlocked.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if raceBlocked.Load() < 6 {
		t.Fatalf("expected concurrency guard to block excess parallel coupon redemptions, blocked=%d", raceBlocked.Load())
	}

	// ==================== 3. Offline Red-Blue Catching Silent POST JSON Boolean-Blind SQLi & Custom API ====================
	prodBefore := prodHits.Load()
	report, err := coord.RunCampaign(context.Background(), "http://staging.internal", types.ModeEnforce)
	if err != nil {
		t.Fatalf("RunCampaign error: %v", err)
	}
	if prodHits.Load() != prodBefore {
		t.Fatalf("offline campaign must never hit production!")
	}
	// 5 baseline + 1 custom ERP GET + 1 POST JSON silent Boolean-Blind SQLi (/api/orders/filter body:merchant) = 7!
	if report.InitialVulnsFound < 7 || report.RemainingVulns != 0 || report.FalsePositives != 0 {
		t.Fatalf("expected >=7 vulns (including POST JSON silent blind SQLi) to converge with 0 FP, got %+v", report)
	}

	// Verify POST JSON Boolean-Blind SQLi payload on /api/orders/filter is now blocked on live gateway!
	blindJSONAtk, _ := http.NewRequest(http.MethodPost, gwURL+"/api/orders/filter",
		strings.NewReader(`{"merchant":"ACME' /*c*/AND '1'='1","status":"PAID"}`))
	blindJSONAtk.Header.Set("Content-Type", "application/json")
	blindJSONAtk.Header.Set("Authorization", "Bearer fresh_tester")
	bAtkResp, _ := memClient.Do(blindJSONAtk)
	_ = bAtkResp.Body.Close()
	if bAtkResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected virtual patch to block POST JSON blind SQLi on /api/orders/filter, got %d", bAtkResp.StatusCode)
	}

	// Verify all 16 normal requests (including POST JSON `{"merchant":"ACME","status":"PAID"}` and Chinese PDF) pass 100%!
	if okAfter := demoapp.SeedNormalCustomerTrafficWithClient(memClient, gwURL); okAfter != 16 {
		t.Fatalf("expected 16/16 normal requests to pass with 0 FP after patching, got %d", okAfter)
	}

	// ==================== 4. Active Countermeasure + Canary OOB Real-IP Trajectory & Feishu Webhook ====================
	st.SetDispositionMode(types.DispositionCounter)
	envProbe, _ := http.NewRequest(http.MethodGet, gwURL+"/.env", nil)
	envProbe.Header.Set("User-Agent", "Uncensored-Agent/4.0")
	envProbe.Header.Set("X-Forwarded-For", "198.51.100.250")
	envResp, _ := memClient.Do(envProbe)
	var leaked map[string]any
	_ = json.NewDecoder(envResp.Body).Decode(&leaked)
	_ = envResp.Body.Close()

	syncURL, _ := leaked["sync_gateway_url"].(string)
	canaryTok, _ := leaked["service_auth_token"].(string)
	oobReq, _ := http.NewRequest(http.MethodGet, syncURL, nil)
	oobReq.Header.Set("Authorization", "Bearer "+canaryTok)
	oobReq.Header.Set("User-Agent", "python-requests/2.32.3")
	oobReq.Header.Set("X-Forwarded-For", "45.33.32.156")
	oobResp, _ := memClient.Do(oobReq)
	_ = oobResp.Body.Close()

	time.Sleep(80 * time.Millisecond) // Let async webhook worker deliver
	if feishuAlerts.Load() < 2 {
		t.Fatalf("expected real-time Feishu webhook alerts to be delivered, got %d", feishuAlerts.Load())
	}

	malTrajs := prof.ListTrajectories(true)
	foundUnmasked := false
	for _, tr := range malTrajs {
		if tr.UnmaskedRealIP == "45.33.32.156" && tr.ScannerIP == "198.51.100.250" {
			foundUnmasked = true
			break
		}
	}
	if !foundUnmasked {
		t.Fatalf("expected trajectory profiler to link scanner proxy IP -> unmasked OOB real IP, got %+v", malTrajs)
	}
}
