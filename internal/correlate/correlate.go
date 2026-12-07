package correlate

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/2spy/Har2Tree/internal/har"
)

type SourceRef struct {
	NodeID string // e.g. "R1"
	Kind   string // "cookie", "hdr", "json", "html", "html_json", "redirect"
	Path   string // e.g. "sid", "data.csrf", "location"
}

func (s SourceRef) Tag() string {
	return fmt.Sprintf("{{EXT:%s.%s[%s]}}", s.NodeID, s.Kind, s.Path)
}

type InputRecord struct {
	Tag    string
	Type   string
	SeenIn []string
}

type OpaqueRecord struct {
	Location string
	Meta     string
}

type OutputRecord struct {
	Kind string
	Path string
	Tag  string
}

type JSSnippet struct {
	Reason  string `json:"reason"`
	Context string `json:"context"`
}

type JSHint struct {
	ID       string      `json:"id"`
	URL      string      `json:"url"`
	Size     int64       `json:"size"`
	Score    int         `json:"score"`
	Reasons  []string    `json:"reasons"`
	Snippets []JSSnippet `json:"snippets,omitempty"`
}

type Node struct {
	ID            string
	Index         int
	StartedAt     string
	DurationMS    int
	Method        string
	HTTPVersion   string
	Host          string
	HostAlias     string
	Path          string
	RawURL        string
	Status        int
	MimeType      string
	ResponseBytes int64
	Parents       []string

	// Exact headers (preserved order, sanitized values)
	HeaderOrder []string
	Headers     []har.NameValue
	Cookies     []har.NameValue
	Query       []har.NameValue

	ReqBodyKind string // "", "json", "form", "text"
	ReqBody     string
	ResBodyKind string // "", "json", "text"
	ResBody     string
	RedirectTo  string

	Outputs []OutputRecord
}

type Tree struct {
	SourceFile string
	Stats      har.StreamStats
	Hosts      []string // ordered list; index i -> Hi
	HostIndex  map[string]string
	Inputs     []*InputRecord
	Opaques    []OpaqueRecord
	Nodes      []*Node
	JSHints    []JSHint `json:"js_hints,omitempty"`
}

type EngineOptions struct {
	KeepTrackingCookies bool
}

type Engine struct {
	tree                *Tree
	keepTrackingCookies bool
	seenValues          map[string]SourceRef
	cookieOrigin        map[string]SourceRef
	redirectURL         map[string]string // target URL -> source NodeID

	// Subtree deduplication: sha256(canonical JSON) -> first reference path (e.g. "R18.req.serverMemo.config")
	seenReqSubtree map[string]string
	seenResSubtree map[string]string

	inputByRaw map[string]*InputRecord
	inputCount map[string]int
	tokByRaw   map[string]string
	tokCount   int
}

func NewEngine(sourceFile string) *Engine {
	return NewEngineWithOptions(sourceFile, EngineOptions{})
}

func NewEngineWithOptions(sourceFile string, opts EngineOptions) *Engine {
	return &Engine{
		tree: &Tree{
			SourceFile: sourceFile,
			HostIndex:  make(map[string]string),
		},
		keepTrackingCookies: opts.KeepTrackingCookies,
		seenValues:          make(map[string]SourceRef),
		cookieOrigin:        make(map[string]SourceRef),
		redirectURL:         make(map[string]string),
		seenReqSubtree:      make(map[string]string),
		seenResSubtree:      make(map[string]string),
		inputByRaw:          make(map[string]*InputRecord),
		inputCount:          make(map[string]int),
		tokByRaw:            make(map[string]string),
	}
}

func (e *Engine) Result(stats har.StreamStats) *Tree {
	e.tree.Stats = stats
	return e.tree
}

var (
	reHTMLInput1     = regexp.MustCompile(`(?i)<input\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*\bvalue\s*=\s*["']([^"']{6,512})["']`)
	reHTMLInput2     = regexp.MustCompile(`(?i)<input\b[^>]*\bvalue\s*=\s*["']([^"']{6,512})["'][^>]*\bname\s*=\s*["']([^"']+)["']`)
	reHTMLMeta       = regexp.MustCompile(`(?i)<meta\b[^>]*\bname\s*=\s*["']([^"']*(?:csrf|xsrf|token)[^"']*)["'][^>]*\bcontent\s*=\s*["']([^"']{6,512})["']`)
	reWireInitial1   = regexp.MustCompile(`(?i)wire:initial-data\s*=\s*"([^"]{20,})"`)
	reWireInitial2   = regexp.MustCompile(`(?i)wire:initial-data\s*=\s*'([^']{20,})'`)
	reScriptJSON     = regexp.MustCompile(`(?is)<script\b[^>]*(?:id\s*=\s*["']__NEXT_DATA__["']|type\s*=\s*["']application/json["'])[^>]*>(.*?)</script>`)
	reInlineTokenKV  = regexp.MustCompile(`(?i)["']((?:form_key|csrf_?token|xsrf_?token|authenticity_token|checksum|nonce|signin_token))["']\s*:\s*["']([A-Za-z0-9+/=_\-]{8,128})["']`)
)

var boilerplateHeaders = map[string]bool{
	"host":                      true,
	"connection":                true,
	"content-length":            true,
	"accept":                    true,
	"accept-encoding":           true,
	"accept-language":           true,
	"user-agent":                true,
	"cache-control":             true,
	"pragma":                    true,
	"priority":                  true,
	"upgrade-insecure-requests": true,
	"te":                        true,
	"dnt":                       true,
	"origin":                    true,
	"referer":                   true,
	"content-type":              true,
	"cookie":                    true,
}

func isBoilerplateHeader(lowerName string) bool {
	if boilerplateHeaders[lowerName] {
		return true
	}
	if strings.HasPrefix(lowerName, "sec-") || strings.HasPrefix(lowerName, ":") {
		return true
	}
	return false
}

// AddEntry processes one kept HAR entry in chronological order.
func (e *Engine) AddEntry(entry har.Entry) {
	u, err := url.Parse(entry.Request.URL)
	if err != nil {
		return
	}
	nodeNum := len(e.tree.Nodes) + 1
	nodeID := fmt.Sprintf("R%d", nodeNum)

	host := strings.ToLower(u.Hostname())
	hostAlias, ok := e.tree.HostIndex[host]
	if !ok {
		hostAlias = fmt.Sprintf("H%d", len(e.tree.Hosts))
		e.tree.Hosts = append(e.tree.Hosts, host)
		e.tree.HostIndex[host] = hostAlias
	}

	parentSet := make(map[string]struct{})
	addParent := func(pid string) {
		if pid != "" && pid != nodeID {
			parentSet[pid] = struct{}{}
		}
	}

	if srcID, ok := e.redirectURL[entry.Request.URL]; ok {
		addParent(srcID)
	}

	httpVer := har.NormalizeHTTPVersion(entry.Request.HTTPVersion)
	if httpVer == "" {
		httpVer = har.NormalizeHTTPVersion(entry.Response.HTTPVersion)
	}

	node := &Node{
		ID:            nodeID,
		Index:         nodeNum,
		StartedAt:     entry.StartedDateTime,
		DurationMS:    int(entry.Time),
		Method:        strings.ToUpper(entry.Request.Method),
		HTTPVersion:   httpVer,
		Host:          host,
		HostAlias:     hostAlias,
		Path:          u.Path,
		RawURL:        entry.Request.URL,
		Status:        entry.Response.Status,
		MimeType:      strings.TrimSpace(strings.Split(entry.Response.Content.MimeType, ";")[0]),
		ResponseBytes: entry.Response.Content.Size,
	}
	if node.Path == "" {
		node.Path = "/"
	}

	// 1. Query parameters
	if len(entry.Request.QueryString) > 0 {
		for _, q := range entry.Request.QueryString {
			val := e.resolveRequestValue(nodeID, "query."+q.Name, q.Name, q.Value, addParent)
			node.Query = append(node.Query, har.NameValue{Name: q.Name, Value: val})
		}
	} else if u.RawQuery != "" {
		for _, part := range strings.Split(u.RawQuery, "&") {
			if part == "" {
				continue
			}
			k, v, _ := strings.Cut(part, "=")
			dk, _ := url.QueryUnescape(k)
			dv, _ := url.QueryUnescape(v)
			val := e.resolveRequestValue(nodeID, "query."+dk, dk, dv, addParent)
			node.Query = append(node.Query, har.NameValue{Name: dk, Value: val})
		}
	}

	// 2. Request headers (preserving exact order including H2 pseudo-headers) + cookies
	cookieSeen := make(map[string]bool)
	for _, h := range entry.Request.Headers {
		lname := strings.ToLower(h.Name)
		node.HeaderOrder = append(node.HeaderOrder, lname)

		if lname == "cookie" {
			for _, pair := range strings.Split(h.Value, ";") {
				pair = strings.TrimSpace(pair)
				if pair == "" {
					continue
				}
				ck, cv, ok := strings.Cut(pair, "=")
				if !ok {
					continue
				}
				ck = strings.TrimSpace(ck)
				cv = strings.TrimSpace(cv)
				if cookieSeen[ck] {
					continue
				}
				cookieSeen[ck] = true
				if !e.keepTrackingCookies && IsTrackingCookie(ck) {
					continue
				}
				resolved := e.resolveCookieValue(nodeID, ck, cv, addParent)
				node.Cookies = append(node.Cookies, har.NameValue{Name: ck, Value: resolved})
			}
			continue
		}

		val := h.Value
		switch {
		case IsIPHeader(lname):
			val = e.sanitizeIPHeader(nodeID, lname, h.Value)
		case !isBoilerplateHeader(lname):
			val = e.resolveRequestValue(nodeID, "hdr."+lname, lname, h.Value, addParent)
		case lname == "referer":
			val = e.sanitizeURL(h.Value)
		}
		node.Headers = append(node.Headers, har.NameValue{Name: lname, Value: val})
	}

	// Fallback if HAR stored cookies only in entry.Request.Cookies
	if len(node.Cookies) == 0 && len(entry.Request.Cookies) > 0 {
		for _, c := range entry.Request.Cookies {
			if cookieSeen[c.Name] {
				continue
			}
			cookieSeen[c.Name] = true
			if !e.keepTrackingCookies && IsTrackingCookie(c.Name) {
				continue
			}
			resolved := e.resolveCookieValue(nodeID, c.Name, c.Value, addParent)
			node.Cookies = append(node.Cookies, har.NameValue{Name: c.Name, Value: resolved})
		}
	}

	// 3. Request body (with smart JSON subtree deduplication so important trailing keys stay intact)
	if entry.Request.PostData != nil {
		pd := entry.Request.PostData
		mime := strings.ToLower(pd.MimeType)
		raw := strings.TrimSpace(pd.Text)
		switch {
		case strings.Contains(mime, "json") || (strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[")):
			var parsed any
			if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
				sanitized := e.walkRequestJSON(nodeID, "req", parsed, addParent, 0)
				if b, err := json.Marshal(sanitized); err == nil {
					node.ReqBodyKind = "json"
					node.ReqBody = truncateString(string(b), 6000)
				}
			} else if raw != "" {
				node.ReqBodyKind = "text"
				node.ReqBody = truncateString(raw, 400)
			}
		case strings.Contains(mime, "x-www-form-urlencoded") || len(pd.Params) > 0:
			var pairs []string
			if len(pd.Params) > 0 {
				for _, p := range pd.Params {
					v := e.resolveRequestValue(nodeID, "form."+p.Name, p.Name, p.Value, addParent)
					pairs = append(pairs, p.Name+"="+v)
				}
			} else if raw != "" {
				for _, part := range strings.Split(raw, "&") {
					if part == "" {
						continue
					}
					k, v, _ := strings.Cut(part, "=")
					dk, _ := url.QueryUnescape(k)
					dv, _ := url.QueryUnescape(v)
					rv := e.resolveRequestValue(nodeID, "form."+dk, dk, dv, addParent)
					pairs = append(pairs, dk+"="+rv)
				}
			}
			if len(pairs) > 0 {
				node.ReqBodyKind = "form"
				node.ReqBody = truncateString(strings.Join(pairs, "&"), 1600)
			}
		case raw != "":
			node.ReqBodyKind = "text"
			node.ReqBody = truncateString(raw, 400)
		}
	}

	if len(parentSet) > 0 {
		for p := range parentSet {
			node.Parents = append(node.Parents, p)
		}
		sort.Slice(node.Parents, func(i, j int) bool {
			ni, _ := strconv.Atoi(strings.TrimPrefix(node.Parents[i], "R"))
			nj, _ := strconv.Atoi(strings.TrimPrefix(node.Parents[j], "R"))
			return ni < nj
		})
	}

	// 4. Index response outputs for downstream correlation & compact response preview.
	e.processResponse(node, entry)

	e.tree.Nodes = append(e.tree.Nodes, node)
}

func (e *Engine) sanitizeIPHeader(nodeID, hdrName, raw string) string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if IsValidIP(trimmed) {
			out = append(out, e.registerInput("ip", trimmed, nodeID+".hdr."+hdrName))
		} else if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return strings.Join(out, ", ")
}

func (e *Engine) resolveCookieValue(nodeID, name, rawVal string, addParent func(string)) string {
	// 1. Prefer exact cookie lineage by cookie name first (prevents matching plain words like "default").
	if ref, ok := e.cookieOrigin[name]; ok && ref.NodeID != nodeID {
		addParent(ref.NodeID)
		return ref.Tag()
	}
	// 2. Otherwise check value index only if the value looks like a real correlatable token.
	if IsCorrelatableValue(name, rawVal) {
		if ref, ok := e.lookupValue(rawVal); ok && ref.NodeID != nodeID {
			addParent(ref.NodeID)
			return ref.Tag()
		}
	}
	if len(rawVal) >= 12 {
		return e.tokenTag(name, rawVal)
	}
	return rawVal
}

func (e *Engine) resolveRequestValue(nodeID, loc, keyHint, rawVal string, addParent func(string)) string {
	val := strings.TrimSpace(rawVal)
	if val == "" {
		return ""
	}

	if strings.HasPrefix(val, "Bearer ") || strings.HasPrefix(val, "bearer ") {
		inner := strings.TrimSpace(val[7:])
		resolved := e.resolveRequestValue(nodeID, loc, keyHint, inner, addParent)
		return "Bearer " + resolved
	}

	// 1. Exact/encoded match from a previous response (only for correlatable tokens/IDs).
	if IsCorrelatableValue(keyHint, val) {
		if ref, ok := e.lookupValue(val); ok && ref.NodeID != nodeID {
			addParent(ref.NodeID)
			return ref.Tag()
		}
	}

	// 2. PII / user input?
	if piiType, ok := DetectPIIType(keyHint, val); ok {
		return e.registerInput(piiType, val, nodeID+"."+loc)
	}

	// 3. Client-generated standard format?
	if genKind, ok := DetectGenerated(val); ok {
		return fmt.Sprintf("{{GEN:%s}}", genKind)
	}

	// 4. High-entropy opaque client-side value?
	if opaque, meta := IsLikelyOpaque(keyHint, val); opaque {
		e.tree.Opaques = append(e.tree.Opaques, OpaqueRecord{
			Location: nodeID + "." + loc,
			Meta:     meta,
		})
		return fmt.Sprintf("{{OPAQUE:%s}}", meta)
	}

	return truncateString(val, 140)
}

func (e *Engine) walkRequestJSON(nodeID, path string, v any, addParent func(string), depth int) any {
	if depth > 8 {
		return "{{TRUNCATED}}"
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			childPath := path + "." + k
			out[k] = e.walkRequestJSON(nodeID, childPath, x[k], addParent, depth+1)
		}
		// Deduplicate large repeated JSON subtrees across requests (e.g. serverMemo.config)
		if depth >= 1 && depth <= 3 {
			if b, err := json.Marshal(out); err == nil && len(b) >= 180 {
				sig := hashBytes(b)
				if prevRef, ok := e.seenReqSubtree[sig]; ok {
					return fmt.Sprintf("{{SAME:%s}}", prevRef)
				}
				e.seenReqSubtree[sig] = nodeID + "." + path
			}
		}
		return out
	case []any:
		limit := len(x)
		truncated := 0
		if limit > 3 {
			truncated = limit - 3
			limit = 3
		}
		out := make([]any, 0, limit+1)
		for i := 0; i < limit; i++ {
			out = append(out, e.walkRequestJSON(nodeID, fmt.Sprintf("%s[%d]", path, i), x[i], addParent, depth+1))
		}
		if truncated > 0 {
			out = append(out, fmt.Sprintf("...+%d items", truncated))
		}
		return out
	case string:
		keyHint := path
		if idx := strings.LastIndex(path, "."); idx >= 0 {
			keyHint = path[idx+1:]
		}
		return e.resolveRequestValue(nodeID, path, keyHint, x, addParent)
	case float64:
		if x == float64(int64(x)) {
			s := strconv.FormatInt(int64(x), 10)
			if genKind, ok := DetectGenerated(s); ok {
				return fmt.Sprintf("{{GEN:%s}}", genKind)
			}
		}
		return x
	default:
		return x
	}
}

func (e *Engine) processResponse(node *Node, entry har.Entry) {
	seenOut := make(map[string]bool)
	addOutput := func(kind, path, tag string) {
		key := kind + "|" + path + "|" + tag
		if seenOut[key] || len(node.Outputs) >= 16 {
			return
		}
		seenOut[key] = true
		node.Outputs = append(node.Outputs, OutputRecord{Kind: kind, Path: path, Tag: tag})
	}

	// 1. Set-Cookie & response headers
	for _, h := range entry.Response.Headers {
		lname := strings.ToLower(h.Name)
		if lname == "set-cookie" {
			firstPart := strings.Split(h.Value, ";")[0]
			ck, cv, ok := strings.Cut(strings.TrimSpace(firstPart), "=")
			if !ok {
				continue
			}
			ck = strings.TrimSpace(ck)
			cv = strings.TrimSpace(cv)
			if ck == "" || cv == "" || strings.EqualFold(cv, "deleted") {
				continue
			}
			if !e.keepTrackingCookies && IsTrackingCookie(ck) {
				continue
			}
			ref := SourceRef{NodeID: node.ID, Kind: "cookie", Path: ck}
			e.cookieOrigin[ck] = ref
			if IsCorrelatableValue(ck, cv) {
				e.indexValue(cv, ref)
			}
			addOutput("cookie", ck, e.tokenTag(ck, cv))
			continue
		}

		if lname == "location" && h.Value != "" {
			abs := resolveRedirect(node.RawURL, h.Value)
			node.RedirectTo = e.sanitizeURL(abs)
			e.redirectURL[abs] = node.ID
			if ru, err := url.Parse(abs); err == nil && ru.RawQuery != "" {
				for _, part := range strings.Split(ru.RawQuery, "&") {
					k, v, ok := strings.Cut(part, "=")
					if !ok {
						continue
					}
					dk, _ := url.QueryUnescape(k)
					dv, _ := url.QueryUnescape(v)
					if IsCorrelatableValue(dk, dv) {
						ref := SourceRef{NodeID: node.ID, Kind: "redirect", Path: dk}
						e.indexValue(dv, ref)
						addOutput("redirect", dk, e.tokenTag(dk, dv))
					}
				}
			}
			continue
		}

		if containsAny(lname, "csrf", "xsrf", "token", "nonce", "session", "authorization", "request-id", "correlation") && IsCorrelatableValue(lname, h.Value) {
			ref := SourceRef{NodeID: node.ID, Kind: "hdr", Path: lname}
			e.indexValue(h.Value, ref)
			addOutput("hdr", lname, e.tokenTag(lname, h.Value))
		}
	}

	// 2. Response body
	body := har.DecodeContentText(entry.Response.Content)
	if body == "" {
		return
	}
	trimmed := strings.TrimSpace(body)
	mime := strings.ToLower(node.MimeType)

	if strings.Contains(mime, "json") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			indexedCount := 0
			sanitized := e.walkResponseJSON(node, "res", parsed, 0, &indexedCount, addOutput)
			if b, err := json.Marshal(sanitized); err == nil {
				node.ResBodyKind = "json"
				node.ResBody = truncateString(string(b), 2800)
			}
			return
		}
	}

	if strings.Contains(mime, "html") || strings.HasPrefix(strings.ToLower(trimmed), "<!doctype") || strings.HasPrefix(strings.ToLower(trimmed), "<html") {
		e.extractHTMLTokens(node, trimmed, addOutput)
		return
	}
}

func (e *Engine) walkResponseJSON(node *Node, path string, v any, depth int, indexedCount *int, addOutput func(kind, path, tag string)) any {
	if depth > 6 {
		return "{{TRUNCATED}}"
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		limit := len(keys)
		more := 0
		if limit > 25 {
			more = limit - 25
			limit = 25
		}
		for i := 0; i < limit; i++ {
			k := keys[i]
			childPath := k
			if path != "" && path != "res" {
				childPath = path + "." + k
			}
			out[k] = e.walkResponseJSON(node, childPath, x[k], depth+1, indexedCount, addOutput)
		}
		if more > 0 {
			out["__more_keys"] = more
		}
		if depth >= 1 && depth <= 3 {
			if b, err := json.Marshal(out); err == nil && len(b) >= 180 {
				sig := hashBytes(b)
				if prevRef, ok := e.seenResSubtree[sig]; ok {
					return fmt.Sprintf("{{SAME:%s}}", prevRef)
				}
				e.seenResSubtree[sig] = node.ID + ".res." + path
			}
		}
		return out
	case []any:
		limit := len(x)
		more := 0
		if limit > 2 {
			more = limit - 2
			limit = 2
		}
		out := make([]any, 0, limit+1)
		for i := 0; i < limit; i++ {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			out = append(out, e.walkResponseJSON(node, childPath, x[i], depth+1, indexedCount, addOutput))
		}
		if more > 0 {
			out = append(out, fmt.Sprintf("...+%d items", more))
		}
		return out
	case string:
		keyHint := path
		if idx := strings.LastIndex(path, "."); idx >= 0 {
			keyHint = path[idx+1:]
		}
		// Index embedded HTML/wire attributes inside JSON effects.html (e.g. Livewire/Hyva responses!)
		if keyHint == "html" && len(x) >= 40 && strings.Contains(x, "wire:initial-data") {
			e.extractWireJSONFromHTML(node, x, "json_html", addOutput)
		}
		if *indexedCount < 150 && IsCorrelatableValue(keyHint, x) {
			e.indexValue(x, SourceRef{NodeID: node.ID, Kind: "json", Path: path})
			*indexedCount++
		}
		if piiType, ok := DetectPIIType(keyHint, x); ok {
			return e.registerInput(piiType, x, node.ID+".res."+path)
		}
		if opaque, _ := IsLikelyOpaque(keyHint, x); opaque {
			tag := e.tokenTag(keyHint, x)
			addOutput("json", path, tag)
			return tag
		}
		return truncateString(x, 80)
	default:
		return x
	}
}

func (e *Engine) extractHTMLTokens(node *Node, htmlText string, addOutput func(kind, path, tag string)) {
	// 1. <input name=... value=...> and <meta name=... content=...>
	addSimple := func(name, val string) {
		lname := strings.ToLower(name)
		if !containsAny(lname, "csrf", "xsrf", "token", "nonce", "state", "authenticity", "requestverification", "viewstate", "execution", "session", "form_key") {
			return
		}
		if !IsCorrelatableValue(name, val) {
			return
		}
		ref := SourceRef{NodeID: node.ID, Kind: "html", Path: name}
		e.indexValue(val, ref)
		addOutput("html", name, e.tokenTag(name, val))
	}
	for _, m := range reHTMLInput1.FindAllStringSubmatch(htmlText, 50) {
		addSimple(m[1], m[2])
	}
	for _, m := range reHTMLInput2.FindAllStringSubmatch(htmlText, 50) {
		addSimple(m[2], m[1])
	}
	for _, m := range reHTMLMeta.FindAllStringSubmatch(htmlText, 20) {
		addSimple(m[1], m[2])
	}

	// 2. Livewire / Hyva wire:initial-data="..." embedded JSON
	e.extractWireJSONFromHTML(node, htmlText, "html_json", addOutput)

	// 3. __NEXT_DATA__ / <script type="application/json">
	for i, m := range reScriptJSON.FindAllStringSubmatch(htmlText, 10) {
		raw := strings.TrimSpace(m[1])
		if len(raw) < 2 || len(raw) > 512*1024 {
			continue
		}
		var parsed any
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
			indexed := 0
			e.indexEmbeddedJSON(node, fmt.Sprintf("script%d", i), "html_json", parsed, 0, &indexed, addOutput)
		}
	}

	// 4. Inline JS token assignments ("form_key":"...", "checksum":"...")
	for _, m := range reInlineTokenKV.FindAllStringSubmatch(htmlText, 30) {
		k, v := m[1], m[2]
		if IsCorrelatableValue(k, v) {
			ref := SourceRef{NodeID: node.ID, Kind: "html", Path: k}
			e.indexValue(v, ref)
			addOutput("html", k, e.tokenTag(k, v))
		}
	}
}

func (e *Engine) extractWireJSONFromHTML(node *Node, htmlText, kind string, addOutput func(kind, path, tag string)) {
	matches := append(reWireInitial1.FindAllStringSubmatch(htmlText, 25), reWireInitial2.FindAllStringSubmatch(htmlText, 25)...)
	for i, m := range matches {
		decoded := html.UnescapeString(m[1])
		var parsed any
		if err := json.Unmarshal([]byte(decoded), &parsed); err != nil {
			continue
		}
		prefix := fmt.Sprintf("wire%d", i)
		if obj, ok := parsed.(map[string]any); ok {
			if fp, ok := obj["fingerprint"].(map[string]any); ok {
				if name, ok := fp["name"].(string); ok && name != "" {
					prefix = "wire:" + name
				}
			}
		}
		indexed := 0
		e.indexEmbeddedJSON(node, prefix, kind, parsed, 0, &indexed, addOutput)
	}
}

func (e *Engine) indexEmbeddedJSON(node *Node, path, kind string, v any, depth int, indexed *int, addOutput func(kind, path, tag string)) {
	if depth > 10 || *indexed >= 250 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			cp := path + "." + k
			e.indexEmbeddedJSON(node, cp, kind, child, depth+1, indexed, addOutput)
		}
	case []any:
		limit := len(x)
		if limit > 6 {
			limit = 6
		}
		for i := 0; i < limit; i++ {
			e.indexEmbeddedJSON(node, fmt.Sprintf("%s[%d]", path, i), kind, x[i], depth+1, indexed, addOutput)
		}
	case string:
		keyHint := path
		if idx := strings.LastIndex(path, "."); idx >= 0 {
			keyHint = path[idx+1:]
		}
		if IsCorrelatableValue(keyHint, x) {
			e.indexValue(x, SourceRef{NodeID: node.ID, Kind: kind, Path: path})
			*indexed++
			if opaque, _ := IsLikelyOpaque(keyHint, x); opaque {
				addOutput(kind, path, e.tokenTag(keyHint, x))
			}
		}
	}
}

func (e *Engine) indexValue(val string, ref SourceRef) {
	if len(val) < 6 || len(val) > 4096 {
		return
	}
	e.seenValues[val] = ref
	if unesc, err := url.QueryUnescape(val); err == nil && unesc != val && len(unesc) >= 6 {
		e.seenValues[unesc] = ref
	}
}

func (e *Engine) lookupValue(val string) (SourceRef, bool) {
	if len(val) < 6 {
		return SourceRef{}, false
	}
	if ref, ok := e.seenValues[val]; ok {
		return ref, true
	}
	if unesc, err := url.QueryUnescape(val); err == nil && unesc != val {
		if ref, ok := e.seenValues[unesc]; ok {
			return ref, true
		}
	}
	if dec, err := base64.StdEncoding.DecodeString(val); err == nil && len(dec) >= 6 {
		if ref, ok := e.seenValues[string(dec)]; ok {
			return ref, true
		}
	}
	return SourceRef{}, false
}

func (e *Engine) registerInput(piiType, rawVal, seenLoc string) string {
	if rec, ok := e.inputByRaw[rawVal]; ok {
		if len(rec.SeenIn) < 5 {
			rec.SeenIn = append(rec.SeenIn, seenLoc)
		}
		return rec.Tag
	}
	e.inputCount[piiType]++
	tag := fmt.Sprintf("{{IN:%s_%d}}", piiType, e.inputCount[piiType])
	rec := &InputRecord{
		Tag:    tag,
		Type:   piiType,
		SeenIn: []string{seenLoc},
	}
	e.inputByRaw[rawVal] = rec
	e.tree.Inputs = append(e.tree.Inputs, rec)
	return tag
}

func (e *Engine) tokenTag(hint, rawVal string) string {
	if tag, ok := e.tokByRaw[rawVal]; ok {
		return tag
	}
	e.tokCount++
	cleanHint := sanitizeHint(hint)
	if cleanHint == "" {
		cleanHint = "tok"
	}
	tag := fmt.Sprintf("{{TOK:%s_%d}}", cleanHint, e.tokCount)
	e.tokByRaw[rawVal] = tag
	return tag
}

func (e *Engine) sanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return truncateString(raw, 120)
	}
	if u.RawQuery == "" {
		return truncateString(raw, 160)
	}
	q := u.Query()
	for k, vals := range q {
		for i, v := range vals {
			if piiType, ok := DetectPIIType(k, v); ok {
				vals[i] = e.registerInput(piiType, v, "url."+k)
			} else if len(v) >= 24 && ShannonEntropy(v) >= 3.6 {
				vals[i] = e.tokenTag(k, v)
			}
		}
		q[k] = vals
	}
	u.RawQuery = q.Encode()
	return truncateString(u.String(), 200)
}

func resolveRedirect(baseURL, loc string) string {
	bu, err := url.Parse(baseURL)
	if err != nil {
		return loc
	}
	lu, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	return bu.ResolveReference(lu).String()
}

func sanitizeHint(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 12; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "...(truncated)"
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:12])
}
