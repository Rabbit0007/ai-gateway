package dashboard_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bluegate/internal/behavior"
	"bluegate/internal/dashboard"
	"bluegate/internal/demoapp"
	"bluegate/internal/discovery"
	"bluegate/internal/notifier"
	"bluegate/internal/redblue"
	"bluegate/internal/state"
	"bluegate/internal/trajectory"
	"bluegate/internal/tripwire"
	"bluegate/internal/vpatch"
)

type localRT struct {
	h http.Handler
}

func (l *localRT) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	clone := req.Clone(req.Context())
	clone.RequestURI = clone.URL.RequestURI()
	l.h.ServeHTTP(rec, clone)
	return rec.Result(), nil
}

func TestDashboardAuthPolymorphicOpenAPIIngestAndExport(t *testing.T) {
	st := state.NewStore("")
	inv := discovery.NewInventory()
	tw := tripwire.NewEngine(tripwire.DefaultConfig(), st, inv)
	bh := behavior.NewEngine(behavior.DefaultConfig(), st, inv)
	defer bh.Stop()
	vp := vpatch.NewEngine("")
	coord := redblue.NewCoordinator(st, inv, vp, redblue.NewLLMClientFromEnv())
	coord.SetHTTPClient(&http.Client{Transport: &localRT{h: demoapp.NewHandler("STAGING")}})
	prof := trajectory.NewProfiler()
	notif := notifier.NewNotifierFromEnv()

	adminSecret := "bg_prod_secret_token_99"
	srv := dashboard.NewServer("http://gateway.local", "http://staging.local", "../../deploy/nginx-sidecar.conf", adminSecret, st, inv, tw, bh, vp, coord, prof, notif)
	h := srv.Handler()

	// 1. Unauthenticated access rejected
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without admin token, got %d", recUnauth.Code)
	}

	// 2. Polymorphic tripwire rotation
	reqRot := httptest.NewRequest(http.MethodPost, "/api/tripwire/rotate", nil)
	reqRot.Header.Set("X-BlueGate-Token", adminSecret)
	recRot := httptest.NewRecorder()
	h.ServeHTTP(recRot, reqRot)
	if recRot.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/tripwire/rotate, got %d", recRot.Code)
	}

	// 3. OpenAPI import + external vuln ingestion
	openAPIDoc := `{"paths":{"/api/v2/invoices/export":{"get":{"parameters":[{"name":"file","in":"query"}]}}}}`
	reqOA := httptest.NewRequest(http.MethodPost, "/api/discovery/openapi", strings.NewReader(openAPIDoc))
	reqOA.Header.Set("X-BlueGate-Token", adminSecret)
	recOA := httptest.NewRecorder()
	h.ServeHTTP(recOA, reqOA)
	if recOA.Code != http.StatusOK || inv.Count() != 1 {
		t.Fatalf("expected OpenAPI import 200 and count=1, got code=%d count=%d", recOA.Code, inv.Count())
	}

	ingBody, _ := json.Marshal(map[string]any{
		"vuln_category":   "PathTraversal",
		"method":          "GET",
		"path":            "/api/v2/invoices/export",
		"param_name":      "file",
		"target_location": "query",
	})
	reqIng := httptest.NewRequest(http.MethodPost, "/api/redblue/ingest", bytes.NewReader(ingBody))
	reqIng.Header.Set("X-BlueGate-Token", adminSecret)
	recIng := httptest.NewRecorder()
	h.ServeHTTP(recIng, reqIng)
	if recIng.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/redblue/ingest, got %d: %s", recIng.Code, recIng.Body.String())
	}
}
