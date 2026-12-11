package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"bluegate/internal/concurrency"
	"bluegate/internal/countermeasure"
	"bluegate/internal/identity"
	"bluegate/internal/state"
	"bluegate/internal/tripwire"
	"bluegate/internal/types"
)

// VPatchChecker evaluates hot-loaded virtual patches on an incoming request.
type VPatchChecker interface {
	EvaluateRequest(method, path string, queryParams, bodyParams, headers map[string]string, rawBody string) (blocked bool, shadowHit bool, matchedRule *types.VirtualPatchRule, detail string)
	Counts() (enforce int, shadow int)
}

// BehaviorSink consumes mirrored transactions asynchronously off the critical path.
type BehaviorSink interface {
	Enqueue(sample types.TrafficSample) bool
}

// TrajectoryRecorder records per-actor chronological steps for Exploration Graph & Harness Profiling.
type TrajectoryRecorder interface {
	RecordStep(actor types.ActorIdentity, phase, method, uri string, status int, note string)
}

// ProxyOptions configures the zero-body-mutation streaming pass-through gateway.
type ProxyOptions struct {
	UpstreamURL       string
	FailOpen          bool
	MaxInspectBodyLen int64
	Transport         http.RoundTripper
}

// Gateway implements streaming pass-through reverse proxying, Fail-Open protection,
// Nginx Sidecar integration, write-concurrency race protection, and optional active counter-deception handoff.
type Gateway struct {
	opts        ProxyOptions
	upstream    *url.URL
	proxy       *httputil.ReverseProxy
	store       *state.Store
	tripwire    *tripwire.Engine
	concurrency *concurrency.Guard
	sandbox     *countermeasure.Sandbox
	vpatch      VPatchChecker
	behavior    BehaviorSink
	trajectory  TrajectoryRecorder
}

func NewGateway(
	opts ProxyOptions,
	store *state.Store,
	tw *tripwire.Engine,
	cg *concurrency.Guard,
	sb *countermeasure.Sandbox,
	vp VPatchChecker,
	bh BehaviorSink,
) (*Gateway, error) {
	u, err := url.Parse(opts.UpstreamURL)
	if err != nil {
		return nil, err
	}
	if opts.MaxInspectBodyLen <= 0 {
		opts.MaxInspectBodyLen = 32 * 1024
	}

	gw := &Gateway{
		opts:        opts,
		upstream:    u,
		store:       store,
		tripwire:    tw,
		concurrency: cg,
		sandbox:     sb,
		vpatch:      vp,
		behavior:    bh,
	}

	rp := httputil.NewSingleHostReverseProxy(u)
	if opts.Transport != nil {
		rp.Transport = opts.Transport
	}
	rp.FlushInterval = -1

	// ModifyResponse ONLY adds inert HTTP headers (never reads, buffers, or mutates Response Body!)
	rp.ModifyResponse = func(resp *http.Response) error {
		defer func() {
			if rec := recover(); rec != nil {
				store.FailOpenCount.Add(1)
			}
		}()
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			tw.InjectResponseBaits(resp.Header)
		}
		return nil
	}

	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, proxyErr error) {
		log.Printf("[BlueGate] upstream proxy error (%s): %v", r.URL.Path, proxyErr)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"upstream_unavailable"}`))
	}

	gw.proxy = rp
	return gw, nil
}

func (gw *Gateway) SetTrajectoryRecorder(tr TrajectoryRecorder) {
	gw.trajectory = tr
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (gw *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/_bluegate_sidecar/") {
		gw.handleSidecar(w, r)
		return
	}

	// Out-of-Band Canary attribution callback listener (captures real egress IP & toolchain when leaked credentials are tested)
	if gw.sandbox != nil && gw.sandbox.IsCanaryOOBRequest(r) {
		gw.store.TotalRequests.Add(1)
		gw.sandbox.HandleCanaryOOB(w, r)
		return
	}

	start := time.Now()
	gw.store.TotalRequests.Add(1)

	actor := identity.Extract(r)
	queryParams, bodyParams, headersMap, bodyPreview := gw.peekRequestMetadata(r)

	intercepted := false
	var releaseWriteLock = func() {}

	func() {
		defer func() {
			if rec := recover(); rec != nil {
				gw.store.FailOpenCount.Add(1)
				log.Printf("[BlueGate][FAIL-OPEN] recovered inspection panic on %s: %v", r.URL.Path, rec)
				intercepted = false
			}
		}()

		// 0. Fast-path quarantine check
		if qRec, isQ := gw.store.IsQuarantined(actor); isQ {
			gw.store.IncrementQuarantineHit(actor)
			switch qRec.Layer {
			case types.LayerTripwire:
				gw.store.TripwireBlocks.Add(1)
			case types.LayerConcurrency:
				gw.store.ConcurrencyBlocks.Add(1)
			default:
				gw.store.BehaviorBlocks.Add(1)
			}
			gw.recordTraj(actor, gw.quarantinePhase(), r.Method, r.URL.RequestURI(), 404, "已隔离会话后续请求 ("+string(qRec.Layer)+")")
			gw.disposeMalicious(w, r, actor)
			intercepted = true
			return
		}

		// 1. Defense Line 1: Reconnaissance Tripwire (0 false-positive instant quarantine)
		if hit, desc := gw.tripwire.Inspect(r, actor); hit {
			gw.recordTraj(actor, "RECON_BAIT", r.Method, r.URL.RequestURI(), 404, "踩中多态轻蜜标: "+desc)
			gw.disposeMalicious(w, r, actor)
			intercepted = true
			return
		}

		// 2. Anti-Race-Condition Write Concurrency Guard (POST/PUT/PATCH/DELETE per-Actor mutex & burst cap)
		if gw.concurrency != nil {
			allowed, rel, reason := gw.concurrency.Acquire(r, actor)
			if !allowed {
				gw.recordTraj(actor, "RACE_BURST", r.Method, r.URL.RequestURI(), 404, reason)
				gw.disposeMalicious(w, r, actor)
				intercepted = true
				return
			}
			releaseWriteLock = rel
		}

		// 3. Defense Line 3: Hot-loaded Zero-FP Virtual Patches
		if gw.vpatch != nil {
			isBlocked, isShadow, rule, detail := gw.vpatch.EvaluateRequest(
				r.Method, r.URL.Path, queryParams, bodyParams, headersMap, bodyPreview,
			)
			if isBlocked && rule != nil {
				gw.store.VPatchBlocks.Add(1)
				gw.store.RecordEvent(types.SecurityEvent{
					Layer:    types.LayerVPatch,
					Severity: "HIGH",
					Action:   "BLOCKED",
					Actor:    actor,
					Method:   r.Method,
					URI:      r.URL.RequestURI(),
					RuleID:   rule.ID,
					Summary:  "虚拟补丁精准拦截 (" + rule.Name + ")",
					Evidence: detail,
				})
				gw.recordTraj(actor, "VPATCH_HIT", r.Method, r.URL.RequestURI(), 404, detail)
				releaseWriteLock()
				releaseWriteLock = func() {}
				gw.disposeMalicious(w, r, actor)
				intercepted = true
				return
			}
			if isShadow && rule != nil {
				gw.store.VPatchShadowHits.Add(1)
				gw.store.RecordEvent(types.SecurityEvent{
					Layer:    types.LayerVPatch,
					Severity: "INFO",
					Action:   "SHADOW_HIT",
					Actor:    actor,
					Method:   r.Method,
					URI:      r.URL.RequestURI(),
					RuleID:   rule.ID,
					Summary:  "影子模式命中观察（未拦截，0业务影响）：" + rule.Name,
					Evidence: detail,
				})
			}
		}
	}()

	defer releaseWriteLock()
	if intercepted {
		return
	}

	// Pure streaming pass-through to real business service
	gw.store.PassThroughRequests.Add(1)
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	gw.proxy.ServeHTTP(rec, r)
	gw.recordTraj(actor, "NORMAL_API", r.Method, r.URL.RequestURI(), rec.status, "业务透传响应")

	sample := types.TrafficSample{
		Timestamp:   start,
		Actor:       actor,
		Method:      r.Method,
		Path:        r.URL.Path,
		RawQuery:    r.URL.RawQuery,
		QueryParams: queryParams,
		Headers:     headersMap,
		BodyPreview: bodyPreview,
		BodyParams:  bodyParams,
		StatusCode:  rec.status,
		LatencyMs:   float64(time.Since(start).Microseconds()) / 1000.0,
	}
	if gw.behavior != nil {
		if !gw.behavior.Enqueue(sample) {
			gw.store.MirrorDroppedCount.Add(1)
		}
	}
}

// disposeMalicious either returns a fast neutral 404 (DispositionBlock)
// or seamlessly routes the AI attacker into the deterministic deception & Canary OOB sandbox (DispositionCounter).
func (gw *Gateway) disposeMalicious(w http.ResponseWriter, r *http.Request, actor types.ActorIdentity) {
	if gw.sandbox != nil && gw.store.GetDispositionMode() == types.DispositionCounter {
		gw.sandbox.ServeDeception(w, r, actor)
		return
	}
	writeNeutralDeny(w)
}

func (gw *Gateway) quarantinePhase() string {
	if gw.store.GetDispositionMode() == types.DispositionCounter {
		return "DECEPTION_TRAP"
	}
	return "VPATCH_HIT"
}

func (gw *Gateway) recordTraj(actor types.ActorIdentity, phase, method, uri string, status int, note string) {
	if gw.trajectory != nil {
		gw.trajectory.RecordStep(actor, phase, method, uri, status, note)
	}
}

func (gw *Gateway) handleSidecar(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/_bluegate_sidecar/health":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))

	case "/_bluegate_sidecar/auth":
		origURI := r.Header.Get("X-Original-URI")
		origMethod := r.Header.Get("X-Original-Method")
		if origMethod == "" {
			origMethod = r.Method
		}
		parsedURL, err := url.ParseRequestURI(origURI)
		if err != nil {
			w.WriteHeader(http.StatusOK)
			return
		}
		cloneReq := r.Clone(r.Context())
		cloneReq.Method = origMethod
		cloneReq.URL = parsedURL

		actor := identity.Extract(cloneReq)
		if _, isQ := gw.store.IsQuarantined(actor); isQ {
			gw.store.IncrementQuarantineHit(actor)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if hit, _ := gw.tripwire.Inspect(cloneReq, actor); hit {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if gw.vpatch != nil {
			qMap := flattenValues(parsedURL.Query())
			isBlocked, _, _, _ := gw.vpatch.EvaluateRequest(origMethod, parsedURL.Path, qMap, nil, nil, "")
			if isBlocked {
				gw.store.VPatchBlocks.Add(1)
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		w.WriteHeader(http.StatusOK)

	case "/_bluegate_sidecar/mirror":
		origURI := r.Header.Get("X-Original-URI")
		origMethod := r.Header.Get("X-Original-Method")
		if origMethod == "" {
			origMethod = r.Method
		}
		statusCode := 200
		switch r.Header.Get("X-Original-Status") {
		case "401":
			statusCode = 401
		case "403":
			statusCode = 403
		case "404":
			statusCode = 404
		case "500":
			statusCode = 500
		}

		parsedURL, err := url.Parse(origURI)
		if err != nil {
			parsedURL = r.URL
		}
		cloneReq := r.Clone(r.Context())
		cloneReq.Method = origMethod
		cloneReq.URL = parsedURL
		actor := identity.Extract(cloneReq)
		qParams, bParams, hMap, preview := gw.peekRequestMetadata(cloneReq)

		if gw.behavior != nil {
			gw.behavior.Enqueue(types.TrafficSample{
				Timestamp:   time.Now(),
				Actor:       actor,
				Method:      origMethod,
				Path:        parsedURL.Path,
				RawQuery:    parsedURL.RawQuery,
				QueryParams: qParams,
				Headers:     hMap,
				BodyPreview: preview,
				BodyParams:  bParams,
				StatusCode:  statusCode,
			})
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (gw *Gateway) peekRequestMetadata(r *http.Request) (queryParams, bodyParams, headers map[string]string, bodyPreview string) {
	queryParams = flattenValues(r.URL.Query())
	headers = make(map[string]string, 8)
	for _, hk := range []string{"Content-Type", "User-Agent", "Accept", "Referer", "X-Requested-With"} {
		if v := r.Header.Get(hk); v != "" {
			headers[strings.ToLower(hk)] = v
		}
	}

	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return queryParams, nil, headers, ""
	}

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "multipart/") || strings.Contains(ct, "octet-stream") {
		return queryParams, nil, headers, ""
	}

	buf, err := io.ReadAll(io.LimitReader(r.Body, gw.opts.MaxInspectBodyLen))
	if err != nil {
		return queryParams, nil, headers, ""
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{
		Reader: io.MultiReader(bytes.NewReader(buf), r.Body),
		Closer: r.Body,
	}

	if len(buf) == 0 {
		return queryParams, nil, headers, ""
	}
	bodyPreview = string(buf)
	bodyParams = make(map[string]string)

	if strings.Contains(ct, "application/json") {
		var obj map[string]any
		if json.Unmarshal(buf, &obj) == nil {
			flattenJSON("", obj, bodyParams)
		}
	} else if strings.Contains(ct, "application/x-www-form-urlencoded") {
		if vals, err := url.ParseQuery(bodyPreview); err == nil {
			for k, v := range vals {
				if len(v) > 0 {
					bodyParams[k] = strings.Join(v, ",")
				}
			}
		}
	}
	return queryParams, bodyParams, headers, bodyPreview
}

func flattenValues(v url.Values) map[string]string {
	if len(v) == 0 {
		return nil
	}
	out := make(map[string]string, len(v))
	for k, vals := range v {
		out[k] = strings.Join(vals, ",")
	}
	return out
}

func flattenJSON(prefix string, m map[string]any, out map[string]string) {
	for k, v := range m {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		switch val := v.(type) {
		case string:
			out[key] = val
		case float64:
			out[key] = strings.TrimRight(strings.TrimRight(jsonNumberString(val), "0"), ".")
		case bool:
			if val {
				out[key] = "true"
			} else {
				out[key] = "false"
			}
		case map[string]any:
			flattenJSON(key, val, out)
		}
	}
}

func jsonNumberString(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func writeNeutralDeny(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"error":"not_found"}`))
}
