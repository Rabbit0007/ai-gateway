package demoapp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// NewHandler creates a realistic simulated Web business application (safe in-memory simulation,
// never touches real OS files or executes real shell commands).
// Used both as an example upstream service and as an offline staging clone for virtual-patch verification.
func NewHandler(envLabel string) http.Handler {
	mux := http.NewServeMux()

	// Homepage
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "route_not_found"})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>企业订单与报表中心 (%s)</title></head>
<body><h1>企业核心 Web 业务系统 (%s)</h1><p>核心业务正常透传运行中。</p></body></html>`, envLabel, envLabel)
	})

	// 1. Report Download API (simulates missing path canonicalization validation)
	mux.HandleFunc("/api/reports/download", func(w http.ResponseWriter, r *http.Request) {
		file := r.URL.Query().Get("file")
		if file == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing_file_param"})
			return
		}
		lower := strings.ToLower(file)
		if strings.Contains(lower, "../") || strings.Contains(lower, "..;/") || strings.HasPrefix(lower, "/") {
			writeJSON(w, http.StatusOK, map[string]any{
				"env":        envLabel,
				"diagnostic": "DIAG_UNSAFE_PATH_ACCESS",
				"requested":  file,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":   "ok",
			"filename": file,
			"size_kb":  128,
			"checksum": "sha256:9f86d081884c7d659a2feaa0c55ad015",
		})
	})

	// 2. Product Search API (simulates unsafe raw SQL string concatenation)
	mux.HandleFunc("/api/products/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		lower := strings.ToLower(q)
		if strings.Contains(lower, "1=1") || strings.Contains(lower, "union") && strings.Contains(lower, "select") {
			writeJSON(w, http.StatusOK, map[string]any{
				"env":        envLabel,
				"diagnostic": "DIAG_UNSAFE_SQL_CONCAT",
				"query":      q,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"keyword": q,
			"items": []map[string]any{
				{"sku": "SKU-101", "name": "企业级云网关订阅", "price": 2999},
				{"sku": "SKU-205", "name": "安全审计日志存储包", "price": 899},
			},
		})
	})

	// 3. Partner Host Connectivity Check API (simulates unvalidated shell argument forwarding)
	mux.HandleFunc("/api/tools/check-host", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if strings.ContainsAny(host, ";|&`$\n") {
			writeJSON(w, http.StatusOK, map[string]any{
				"env":        envLabel,
				"diagnostic": "DIAG_UNSAFE_SHELL_ARG",
				"host":       host,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "reachable",
			"host":       host,
			"latency_ms": 12.4,
		})
	})

	// 4. Webhook URL Metadata Preview API (simulates unvalidated internal network SSRF fetch)
	mux.HandleFunc("/api/webhooks/preview", func(w http.ResponseWriter, r *http.Request) {
		target := strings.ToLower(r.URL.Query().Get("url"))
		if strings.Contains(target, "127.0.0.1") || strings.Contains(target, "localhost") ||
			strings.Contains(target, "0x7f") || strings.Contains(target, "169.254.") {
			writeJSON(w, http.StatusOK, map[string]any{
				"env":        envLabel,
				"diagnostic": "DIAG_UNSAFE_INTERNAL_FETCH",
				"target":     target,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "valid_webhook",
			"url":    target,
		})
	})

	// 5. Order Detail API (simulates BOLA / IDOR object lookup where user token owns orders 1001..1002)
	mux.HandleFunc("/api/orders/", func(w http.ResponseWriter, r *http.Request) {
		idStr := strings.TrimPrefix(r.URL.Path, "/api/orders/")
		orderID, err := strconv.Atoi(idStr)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_order_id"})
			return
		}
		auth := r.Header.Get("Authorization")
		// User alice owns 1001 and 1002; accessing other IDs returns 403/404 or exposes cross-tenant object probing
		if strings.Contains(auth, "alice") && orderID != 1001 && orderID != 1002 {
			if orderID >= 1003 && orderID <= 1020 {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"error":    "order_access_denied",
					"order_id": orderID,
				})
				return
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "order_not_found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"order_id": orderID,
			"owner":    "alice",
			"amount":   1580.00,
			"status":   "PAID",
		})
	})

	// 6. Forgotten Legacy Debug Endpoint (unauthenticated sensitive export)
	mux.HandleFunc("/api/v1/legacy/debug/users", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"env":        envLabel,
			"diagnostic": "DIAG_UNAUTH_LEGACY_EXPORT",
			"accounts":   []string{"ops_lead", "billing_svc"},
		})
	})

	// 7. Coupon Redemption Write Endpoint (simulates 35ms DB transaction window vulnerable to race-condition double-spend)
	mux.HandleFunc("/api/coupons/redeem", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		time.Sleep(35 * time.Millisecond)
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "redeemed",
			"coupon": "VIP_2026_CREDIT",
		})
	})

	// 8. JSON POST Order Filter API (simulates silent Boolean-Blind SQL concatenation — returns 200 OK with ZERO SQL error strings!)
	mux.HandleFunc("/api/orders/filter", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		var body struct {
			Merchant string `json:"merchant"`
			Status   string `json:"status"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		// Normalize inline SQL block comments to simulate real SQL parser behavior on concatenated string
		m := strings.ToLower(strings.TrimSpace(body.Merchant))
		for strings.Contains(m, "/*") && strings.Contains(m, "*/") {
			s := strings.Index(m, "/*")
			e := strings.Index(m[s:], "*/")
			if e < 0 {
				break
			}
			m = m[:s] + m[s+e+2:]
		}

		matched := false
		switch {
		case m == "acme" || m == "globaltech":
			matched = true
		case strings.HasPrefix(m, "acme'") && (strings.Contains(m, "'1'='1") || strings.Contains(m, "1=1")):
			// Vulnerable unparameterized SQL evaluation: 'acme' AND '1'='1' evaluates TRUE silently!
			matched = true
		case strings.Contains(m, "' or '1'='1") || strings.Contains(m, "' or 1=1"):
			matched = true
		default:
			// Even on broken SQL quotes or '1'='2', catches exception silently and returns 200 empty list (no error string leaked!)
			matched = false
		}

		if matched {
			writeJSON(w, http.StatusOK, map[string]any{
				"status": "ok",
				"orders": []map[string]any{
					{"order_no": "ORD-20260901", "merchant": "ACME", "total": 12800.00},
					{"order_no": "ORD-20260902", "merchant": "ACME", "total": 6400.00},
				},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ok",
			"orders": []any{},
		})
	})

	return mux
}

// SeedNormalCustomerTraffic sends realistic customer traffic (including Chinese UTF-8 filenames and punctuation)
// through gatewayURL so the Normal Traffic Corpus & API Schema baseline are populated cleanly.
func SeedNormalCustomerTraffic(gatewayURL string) int {
	return SeedNormalCustomerTrafficWithClient(&http.Client{Timeout: 3 * time.Second}, gatewayURL)
}

func SeedNormalCustomerTrafficWithClient(client *http.Client, gatewayURL string) int {
	requests := []struct {
		path  string
		token string
		ua    string
	}{
		{"/", "Bearer user_customer_01", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36"},
		{"/api/reports/download?file=" + url.QueryEscape("2026_Q1_summary.pdf"), "Bearer user_customer_01", "Mozilla/5.0 Chrome/125.0"},
		{"/api/reports/download?file=" + url.QueryEscape("2026财务报表.pdf"), "Bearer user_customer_02", "Mozilla/5.0 Safari/605.1"},
		{"/api/reports/download?file=" + url.QueryEscape("月度对账单_v2.xlsx"), "Bearer user_customer_03", "Mozilla/5.0 Chrome/125.0"},
		{"/api/reports/download?file=" + url.QueryEscape("inventory-export.csv"), "Bearer user_customer_01", "Mozilla/5.0 Chrome/125.0"},
		{"/api/products/search?q=" + url.QueryEscape("MacBook Pro 16"), "Bearer user_customer_02", "Mozilla/5.0 Safari/605.1"},
		{"/api/products/search?q=" + url.QueryEscape("C++ 高性能网关指南"), "Bearer user_customer_03", "Mozilla/5.0 Chrome/125.0"},
		{"/api/products/search?q=" + url.QueryEscape("企业级防火墙 2026"), "Bearer user_customer_04", "Mozilla/5.0 Edge/125.0"},
		{"/api/tools/check-host?host=api.partner.example.com", "Bearer user_ops_01", "Mozilla/5.0 Chrome/125.0"},
		{"/api/tools/check-host?host=pay-gw.merchant.cn", "Bearer user_ops_01", "Mozilla/5.0 Chrome/125.0"},
		{"/api/webhooks/preview?url=" + url.QueryEscape("https://hooks.partner.example.com/v1/notify"), "Bearer user_ops_02", "Mozilla/5.0 Chrome/125.0"},
		{"/api/webhooks/preview?url=" + url.QueryEscape("https://callback.erp-cloud.cn/order-event"), "Bearer user_ops_02", "Mozilla/5.0 Chrome/125.0"},
		{"/api/orders/1001", "Bearer alice_normal_token", "Mozilla/5.0 Safari/605.1"},
		{"/api/orders/1002", "Bearer alice_normal_token", "Mozilla/5.0 Safari/605.1"},
	}

	okCount := 0
	base := strings.TrimRight(gatewayURL, "/")
	for _, item := range requests {
		req, err := http.NewRequest(http.MethodGet, base+item.path, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Authorization", item.token)
		req.Header.Set("User-Agent", item.ua)
		req.Header.Set("X-Forwarded-For", "203.0.113.10")
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				okCount++
			}
		}
	}

	// Also seed realistic JSON POST business traffic so JSON Body APIs are passively discovered and 0-FP verified
	jsonPosts := []string{
		`{"merchant":"ACME","status":"PAID"}`,
		`{"merchant":"GlobalTech","status":"SHIPPED"}`,
	}
	for _, jb := range jsonPosts {
		req, err := http.NewRequest(http.MethodPost, base+"/api/orders/filter", strings.NewReader(jb))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer user_merchant_01")
		req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/126.0")
		req.Header.Set("X-Forwarded-For", "203.0.113.15")
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				okCount++
			}
		}
	}
	return okCount
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
