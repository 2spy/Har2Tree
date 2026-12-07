package jsfilter

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/2spy/Har2Tree/internal/correlate"
	"github.com/2spy/Har2Tree/internal/har"
)

// CandidateJS represents a raw JavaScript response captured in a HAR file.
type CandidateJS struct {
	URL  string
	Host string
	Size int64
	Body string
}

// Snippet is a compact context window around a matched symbol/endpoint in a JS file.
type Snippet struct {
	Reason  string `json:"reason"`
	Context string `json:"context"`
}

// Hint represents a high-signal JS file linked to the API flow in @tree.
type Hint struct {
	ID       string    `json:"id"`
	URL      string    `json:"url"`
	Size     int64     `json:"size"`
	Score    int       `json:"score"`
	Reasons  []string  `json:"reasons"`
	Snippets []Snippet `json:"snippets,omitempty"`
}

var vendorJSNameSubstrings = []string{
	"jquery", "react-dom", "react.production", "react.development",
	"vue.runtime", "vue.global", "angular", "lodash", "underscore",
	"moment", "dayjs", "polyfill", "core-js", "regenerator",
	"webpack-runtime", "chunk-vendors", "vendors~", "vendor.",
	"bootstrap", "tailwind", "fontawesome", "lucide", "swiper", "slick",
	"gsap", "three.min", "chart.min", "d3.min", "lottie",
	"gtag", "gtm.js", "fbevents", "analytics.js", "hotjar", "clarity",
	"sentry", "datadog", "newrelic", "onetrust", "otbanner", "didomi",
	"cookielaw", "criteo", "taboola", "outbrain", "intercom", "zendesk",
	"klaviyo", "braze", "abtasty", "kameleoon", "contentsquare",
	"maps.googleapis", "recaptcha", "hcaptcha",
}

var genericIgnoreTerms = map[string]bool{
	"id": true, "type": true, "name": true, "data": true, "value": true,
	"status": true, "state": true, "code": true, "error": true, "message": true,
	"index": true, "main": true, "app": true, "api": true, "v1": true, "v2": true,
	"json": true, "text": true, "html": true, "true": true, "false": true,
	"default": true, "method": true, "action": true, "event": true, "events": true,
	"collect": true, "config": true, "options": true, "params": true, "query": true,
	"origin": true, "referer": true, "content-type": true, "accept": true,
	"x-requested-with": true, "user-agent": true, "cookie": true,
}

// IsJavaScriptEntry returns true if the HAR entry is a JS response worth inspecting.
func IsJavaScriptEntry(e har.Entry) bool {
	if e.Response.Status < 200 || e.Response.Status >= 300 {
		return false
	}
	u, err := url.Parse(e.Request.URL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	ext := strings.ToLower(path.Ext(u.Path))
	mime := strings.ToLower(strings.TrimSpace(strings.Split(e.Response.Content.MimeType, ";")[0]))
	isJS := ext == ".js" || ext == ".mjs" ||
		mime == "application/javascript" ||
		mime == "text/javascript" ||
		mime == "application/x-javascript" ||
		mime == "application/ecmascript"
	if !isJS {
		return false
	}

	lowURL := strings.ToLower(u.Hostname() + u.Path)
	for _, v := range vendorJSNameSubstrings {
		if strings.Contains(lowURL, v) {
			return false
		}
	}
	return true
}

// ExtractHints correlates candidate JS files against the kept API tree (endpoints, custom headers,
// opaque field names, and signing/request primitives) and returns only high-signal JS files with compact snippets.
func ExtractHints(tree *correlate.Tree, candidates []CandidateJS, maxFiles int, dumpDir string) ([]correlate.JSHint, error) {
	if len(candidates) == 0 || len(tree.Nodes) == 0 {
		return nil, nil
	}
	if maxFiles <= 0 {
		maxFiles = 8
	}

	// Build target signal sets from the compiled @tree.
	primaryDomains := make(map[string]bool)
	for _, h := range tree.Hosts {
		primaryDomains[har.RootDomain(h)] = true
	}

	apiPaths := extractNotablePaths(tree.Nodes)
	customHeaders := extractNotableHeaders(tree.Nodes)
	opaqueFields := extractNotableOpaqueKeys(tree.Opaques)

	type scored struct {
		cand CandidateJS
		hint correlate.JSHint
	}
	seenURL := make(map[string]bool)
	var results []scored

	for _, c := range candidates {
		if c.Body == "" || seenURL[c.URL] {
			continue
		}
		seenURL[c.URL] = true

		// Skip huge third-party bundles that are not on any host's root domain.
		onPrimary := primaryDomains[har.RootDomain(c.Host)]
		if !onPrimary && len(c.Body) > 600*1024 {
			continue
		}

		score := 0
		var reasons []string
		var snippets []correlate.JSSnippet
		addedReason := make(map[string]bool)
		addMatch := func(points int, reason, needle string) {
			if addedReason[reason] {
				return
			}
			addedReason[reason] = true
			score += points
			reasons = append(reasons, reason)
			if len(snippets) < 4 {
				if ctx := extractContext(c.Body, needle, 180); ctx != "" {
					snippets = append(snippets, correlate.JSSnippet{Reason: reason, Context: ctx})
				}
			}
		}

		// 1. Exact API path references (highest signal)
		for _, p := range apiPaths {
			if strings.Contains(c.Body, p) {
				addMatch(10, "path:"+p, p)
			}
		}

		// 2. Opaque field names referenced in JS
		for _, field := range opaqueFields {
			if strings.Contains(c.Body, field) {
				addMatch(8, "opaque:"+field, field)
			}
		}

		// 3. Custom request headers referenced in JS
		for _, hdr := range customHeaders {
			if containsFold(c.Body, hdr) {
				addMatch(6, "hdr:"+hdr, hdr)
			}
		}

		// 4. Crypto / signing / request-building primitives (only boost if already linked or on primary domain)
		cryptoSignals := []string{"crypto.subtle", "SubtleCrypto", "HMAC", "SHA-256", "createHmac", "setRequestHeader"}
		if score > 0 || onPrimary {
			for _, sig := range cryptoSignals {
				if strings.Contains(c.Body, sig) {
					pts := 4
					if score == 0 {
						pts = 2 // don't surface random generic scripts on crypto alone unless strong
					}
					addMatch(pts, "api:"+sig, sig)
				}
			}
		}

		if onPrimary && score > 0 {
			score += 3
		}

		// Require meaningful relevance (at least one API path, opaque field, or custom header match).
		if score < 6 {
			continue
		}

		results = append(results, scored{
			cand: c,
			hint: correlate.JSHint{
				URL:      c.URL,
				Size:     c.Size,
				Score:    score,
				Reasons:  reasons,
				Snippets: snippets,
			},
		})
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].hint.Score != results[j].hint.Score {
			return results[i].hint.Score > results[j].hint.Score
		}
		return results[i].hint.URL < results[j].hint.URL
	})

	if len(results) > maxFiles {
		results = results[:maxFiles]
	}

	if dumpDir != "" && len(results) > 0 {
		if err := os.MkdirAll(dumpDir, 0o755); err != nil {
			return nil, fmt.Errorf("create js-dir: %w", err)
		}
	}

	hints := make([]correlate.JSHint, 0, len(results))
	for i, r := range results {
		r.hint.ID = fmt.Sprintf("J%d", i+1)
		if dumpDir != "" {
			fname := safeJSFilename(r.hint.ID, r.cand.URL)
			if err := os.WriteFile(filepath.Join(dumpDir, fname), []byte(r.cand.Body), 0o644); err != nil {
				return nil, fmt.Errorf("write js dump %s: %w", fname, err)
			}
		}
		hints = append(hints, r.hint)
	}
	return hints, nil
}

func extractNotablePaths(nodes []*correlate.Node) []string {
	seen := make(map[string]bool)
	var out []string
	for _, n := range nodes {
		p := strings.TrimSpace(n.Path)
		if len(p) < 5 || p == "/" {
			continue
		}
		// Keep API-like or mutating paths (skip huge SEO HTML product slugs)
		isAPI := n.Method != "GET" || strings.Contains(strings.ToLower(n.MimeType), "json") ||
			strings.Contains(p, "/api/") || strings.Contains(p, "/v1/") || strings.Contains(p, "/v2/") ||
			strings.Contains(p, "/graphql") || strings.Contains(p, "/livewire/") || strings.Contains(p, "/magewire/") ||
			strings.Contains(p, "/auth") || strings.Contains(p, "/login") || strings.Contains(p, "/checkout") ||
			strings.Contains(p, "/cart")
		if !isAPI {
			continue
		}
		// Also extract the last 2 path segments for relative fetch() calls (e.g. "/api/login" or "livewire/message")
		candidates := []string{p}
		parts := strings.Split(strings.Trim(p, "/"), "/")
		if len(parts) >= 2 {
			tail := strings.Join(parts[len(parts)-2:], "/")
			if len(tail) >= 8 {
				candidates = append(candidates, tail)
			}
		}
		for _, c := range candidates {
			if !seen[c] && len(c) >= 6 && len(c) <= 80 {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	sort.Strings(out)
	return out
}

func extractNotableHeaders(nodes []*correlate.Node) []string {
	seen := make(map[string]bool)
	var out []string
	for _, n := range nodes {
		for _, h := range n.Headers {
			l := strings.ToLower(h.Name)
			if genericIgnoreTerms[l] || strings.HasPrefix(l, "sec-") || strings.HasPrefix(l, "accept") ||
				strings.HasPrefix(l, ":") || l == "host" || l == "connection" || l == "content-length" ||
				l == "cache-control" || l == "pragma" || l == "priority" || l == "upgrade-insecure-requests" ||
				l == "x-forwarded-for" || l == "x-real-ip" || l == "dnt" {
				continue
			}
			if strings.HasPrefix(l, "x-") || l == "authorization" || strings.Contains(l, "token") || strings.Contains(l, "csrf") {
				if !seen[l] && len(l) >= 5 {
					seen[l] = true
					out = append(out, l)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func extractNotableOpaqueKeys(opaques []correlate.OpaqueRecord) []string {
	seen := make(map[string]bool)
	var out []string
	for _, op := range opaques {
		last := op.Location
		if idx := strings.LastIndex(last, "."); idx >= 0 {
			last = last[idx+1:]
		}
		if idx := strings.Index(last, "["); idx >= 0 {
			last = last[:idx]
		}
		l := strings.ToLower(strings.TrimSpace(last))
		if len(l) < 4 || genericIgnoreTerms[l] {
			continue
		}
		if !seen[last] {
			seen[last] = true
			out = append(out, last)
		}
	}
	sort.Strings(out)
	return out
}

func containsFold(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

func extractContext(body, needle string, radius int) string {
	idx := strings.Index(body, needle)
	if idx < 0 {
		idx = strings.Index(strings.ToLower(body), strings.ToLower(needle))
	}
	if idx < 0 {
		return ""
	}
	start := idx - radius
	if start < 0 {
		start = 0
	}
	end := idx + len(needle) + radius
	if end > len(body) {
		end = len(body)
	}
	chunk := body[start:end]
	chunk = strings.ReplaceAll(chunk, "\r", " ")
	chunk = strings.ReplaceAll(chunk, "\n", " ")
	chunk = strings.ReplaceAll(chunk, "\t", " ")
	// Collapse excessive whitespace
	for strings.Contains(chunk, "  ") {
		chunk = strings.ReplaceAll(chunk, "  ", " ")
	}
	return strings.TrimSpace(chunk)
}

func safeJSFilename(id, rawURL string) string {
	u, err := url.Parse(rawURL)
	base := "script.js"
	if err == nil {
		b := path.Base(u.Path)
		if b != "" && b != "/" && b != "." {
			base = b
		}
	}
	var clean strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			clean.WriteRune(r)
		} else {
			clean.WriteByte('_')
		}
	}
	name := clean.String()
	if !strings.HasSuffix(strings.ToLower(name), ".js") && !strings.HasSuffix(strings.ToLower(name), ".mjs") {
		name += ".js"
	}
	if len(name) > 64 {
		name = name[:60] + ".js"
	}
	return id + "_" + name
}
