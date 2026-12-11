package discovery

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"bluegate/internal/types"
)

var (
	numSegRe      = regexp.MustCompile(`^\d+$`)
	uuidSegRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	fileExtValRe  = regexp.MustCompile(`(?i)\.(pdf|csv|xlsx|xls|doc|docx|txt|zip|json|xml|png|jpg)$`)
	hostnameValRe = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

type paramRecord struct {
	name     string
	location string
	examples []string
	seenEx   map[string]bool
}

type endpointRecord struct {
	method         string
	samplePath     string
	normalizedPath string
	requiresAuth   bool
	count          int
	params         map[string]*paramRecord
	lastSeen       time.Time
}

// Inventory passively builds a complete API Asset Catalog from mirrored live business traffic
// and optional OpenAPI/Swagger specifications so offline Red-Blue verification automatically covers any real Web business.
type Inventory struct {
	mu        sync.RWMutex
	endpoints map[string]*endpointRecord
}

func NewInventory() *Inventory {
	return &Inventory{
		endpoints: make(map[string]*endpointRecord),
	}
}

// Observe ingests a clean mirrored traffic sample to discover endpoints, parameter locations, and semantic types.
func (inv *Inventory) Observe(sm types.TrafficSample) {
	if sm.StatusCode < 200 || sm.StatusCode >= 400 {
		return
	}
	normPath := normalizePath(sm.Path)
	key := strings.ToUpper(sm.Method) + " " + normPath

	inv.mu.Lock()
	defer inv.mu.Unlock()

	rec, exists := inv.endpoints[key]
	if !exists {
		rec = &endpointRecord{
			method:         strings.ToUpper(sm.Method),
			samplePath:     sm.Path,
			normalizedPath: normPath,
			params:         make(map[string]*paramRecord),
		}
		inv.endpoints[key] = rec
	}
	rec.count++
	rec.lastSeen = sm.Timestamp
	if rec.lastSeen.IsZero() {
		rec.lastSeen = time.Now()
	}
	if sm.Actor.AuthTokenHash != "" {
		rec.requiresAuth = true
	}

	for k, v := range sm.QueryParams {
		recordParam(rec, "query", k, v)
	}
	for k, v := range sm.BodyParams {
		recordParam(rec, "body", k, v)
	}
}

// ImportOpenAPI parses a basic OpenAPI 3.x / Swagger 2.0 JSON document to pre-populate undiscovered routes.
func (inv *Inventory) ImportOpenAPI(rawJSON []byte) (imported int, err error) {
	var doc struct {
		Paths map[string]map[string]struct {
			Parameters []struct {
				Name string `json:"name"`
				In   string `json:"in"`
			} `json:"parameters"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		return 0, err
	}

	inv.mu.Lock()
	defer inv.mu.Unlock()

	for p, methods := range doc.Paths {
		norm := normalizeOpenAPIPath(p)
		for m, op := range methods {
			upperM := strings.ToUpper(m)
			if upperM != "GET" && upperM != "POST" && upperM != "PUT" && upperM != "DELETE" && upperM != "PATCH" {
				continue
			}
			key := upperM + " " + norm
			rec, ok := inv.endpoints[key]
			if !ok {
				rec = &endpointRecord{
					method:         upperM,
					samplePath:     strings.ReplaceAll(p, "{id}", "1001"),
					normalizedPath: norm,
					params:         make(map[string]*paramRecord),
					lastSeen:       time.Now(),
				}
				inv.endpoints[key] = rec
				imported++
			}
			for _, param := range op.Parameters {
				if param.In == "query" && param.Name != "" {
					recordParam(rec, "query", param.Name, "")
				}
			}
		}
	}
	return imported, nil
}

// List returns all discovered API assets sorted by observation count descending.
func (inv *Inventory) List() []types.APIAssetEndpoint {
	inv.mu.RLock()
	defer inv.mu.RUnlock()

	out := make([]types.APIAssetEndpoint, 0, len(inv.endpoints))
	for key, rec := range inv.endpoints {
		params := make([]types.DiscoveredParam, 0, len(rec.params))
		for _, pr := range rec.params {
			exCopy := make([]string, len(pr.examples))
			copy(exCopy, pr.examples)
			params = append(params, types.DiscoveredParam{
				Name:         pr.name,
				Location:     pr.location,
				InferredType: inferParamSemantic(pr.name, pr.examples),
				Examples:     exCopy,
			})
		}
		sort.Slice(params, func(i, j int) bool { return params[i].Name < params[j].Name })
		out = append(out, types.APIAssetEndpoint{
			Key:            key,
			Method:         rec.method,
			SamplePath:     rec.samplePath,
			NormalizedPath: rec.normalizedPath,
			RequiresAuth:   rec.requiresAuth,
			ObservedCount:  rec.count,
			Params:         params,
			LastSeen:       rec.lastSeen,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ObservedCount != out[j].ObservedCount {
			return out[i].ObservedCount > out[j].ObservedCount
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func (inv *Inventory) Count() int {
	inv.mu.RLock()
	defer inv.mu.RUnlock()
	return len(inv.endpoints)
}

func recordParam(rec *endpointRecord, loc, name, val string) {
	if name == "" {
		return
	}
	pk := loc + ":" + name
	pr, ok := rec.params[pk]
	if !ok {
		pr = &paramRecord{
			name:     name,
			location: loc,
			seenEx:   make(map[string]bool),
		}
		rec.params[pk] = pr
	}
	if val != "" && !pr.seenEx[val] && len(pr.examples) < 6 {
		pr.seenEx[val] = true
		pr.examples = append(pr.examples, val)
	}
}

// inferParamSemantic classifies a real business parameter by its name and observed traffic values
// so the offline verifier knows which boundary tests (PathTraversal, SSRF, CmdInjection, SQLi) apply!
func inferParamSemantic(name string, examples []string) string {
	ln := strings.ToLower(name)
	for _, ex := range examples {
		if u, err := url.Parse(ex); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			return "url"
		}
		if fileExtValRe.MatchString(ex) {
			return "filename"
		}
		if hostnameValRe.MatchString(ex) && !strings.Contains(ex, " ") {
			if strings.Contains(ln, "host") || strings.Contains(ln, "domain") || strings.Contains(ln, "target") || strings.Contains(ln, "ip") {
				return "hostname"
			}
		}
	}

	switch {
	case strings.Contains(ln, "url") || strings.Contains(ln, "uri") || strings.Contains(ln, "webhook") || strings.Contains(ln, "callback") || strings.Contains(ln, "redirect"):
		return "url"
	case strings.Contains(ln, "file") || strings.Contains(ln, "path") || strings.Contains(ln, "doc") || strings.Contains(ln, "report") || strings.Contains(ln, "template"):
		return "filename"
	case strings.Contains(ln, "host") || strings.Contains(ln, "ip") || strings.Contains(ln, "addr") || strings.Contains(ln, "ping"):
		return "hostname"
	case strings.HasSuffix(ln, "id") || ln == "page" || ln == "limit" || ln == "size":
		allNum := len(examples) > 0
		for _, ex := range examples {
			if !numSegRe.MatchString(ex) {
				allNum = false
				break
			}
		}
		if allNum {
			return "numeric_id"
		}
	}
	return "text"
}

func normalizePath(path string) string {
	parts := strings.Split(path, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if numSegRe.MatchString(p) || uuidSegRe.MatchString(p) {
			out = append(out, "{id}")
		} else {
			out = append(out, p)
		}
	}
	return "/" + strings.Join(out, "/")
}

func normalizeOpenAPIPath(path string) string {
	parts := strings.Split(path, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}") {
			out = append(out, "{id}")
		} else {
			out = append(out, p)
		}
	}
	return "/" + strings.Join(out, "/")
}
