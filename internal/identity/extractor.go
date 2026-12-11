package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"sort"
	"strings"

	"bluegate/internal/types"
)

// Extract builds a stable ActorIdentity from an incoming HTTP request.
// Priority:
// 1. Authenticated session identity (Authorization Bearer token, X-API-Key, or session cookies).
//    Binding quarantine to an authenticated token avoids collateral damage on shared NAT/corporate IPs,
//    while instantly stopping authenticated AI agents probing BOLA/IDOR!
// 2. Multi-dimensional client fingerprint (sorted header keys signature + User-Agent + Accept-Language + Client IP).
func Extract(r *http.Request) types.ActorIdentity {
	ip := extractClientIP(r)
	ua := r.Header.Get("User-Agent")
	authRaw := extractAuthCredential(r)

	authHash := ""
	if authRaw != "" {
		authHash = shortHash("auth:" + authRaw)
	}

	// Build structural header fingerprint (resilient to minor query/path changes)
	headerKeys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		kl := strings.ToLower(k)
		// Skip volatile hop-by-hop or per-request trace headers
		if kl == "x-request-id" || kl == "x-forwarded-for" || kl == "x-real-ip" || kl == "content-length" {
			continue
		}
		headerKeys = append(headerKeys, kl)
	}
	sort.Strings(headerKeys)

	fpSeed := strings.Join([]string{
		ip,
		ua,
		r.Header.Get("Accept"),
		r.Header.Get("Accept-Language"),
		r.Header.Get("Accept-Encoding"),
		strings.Join(headerKeys, ","),
	}, "|")
	fp := shortHash("fp:" + fpSeed)

	actorID := "fp_" + fp
	if authHash != "" {
		actorID = "tok_" + authHash
	}

	return types.ActorIdentity{
		ActorID:       actorID,
		AuthTokenHash: authHash,
		Fingerprint:   fp,
		ClientIP:      ip,
		UserAgent:     ua,
	}
}

func extractAuthCredential(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		return auth
	}
	if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
		return "apikey:" + apiKey
	}
	// Check common session cookie names without touching/consuming request body
	sessionCookieNames := []string{"session_id", "sid", "token", "jwt", "JSESSIONID", "auth_token"}
	for _, name := range sessionCookieNames {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			return "cookie:" + name + "=" + c.Value
		}
	}
	return ""
}

func extractClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Original-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
		return xrip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}
