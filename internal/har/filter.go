package har

import (
	"net/url"
	"path"
	"strings"
)

type FilterOptions struct {
	AllowHosts          []string // optional substring/suffix allowlist of hostnames
	KeepOptions         bool     // keep HTTP OPTIONS requests
	KeepFailed          bool     // keep status == 0 entries
	KeepAssets          bool     // disable static asset dropping
	KeepNoise           bool     // disable analytics/tracker dropping
	KeepTrackingCookies bool     // keep _ga, _fbp, etc. in .htree cookie output
}

type FilterDecision int

const (
	DecisionKeep FilterDecision = iota
	DecisionDropAsset
	DecisionDropNoise
	DecisionDropFailed
	DecisionDropHost
)

var staticExtensions = map[string]struct{}{
	".js": {}, ".mjs": {}, ".cjs": {}, ".css": {}, ".map": {},
	".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".webp": {}, ".svg": {}, ".ico": {}, ".avif": {}, ".bmp": {},
	".woff": {}, ".woff2": {}, ".ttf": {}, ".otf": {}, ".eot": {},
	".mp4": {}, ".webm": {}, ".mp3": {}, ".wav": {}, ".ogg": {}, ".m4a": {}, ".m4v": {},
	".wasm": {}, ".pdf": {}, ".zip": {},
}

var noisyHostSubstrings = []string{
	"google-analytics.com",
	"analytics.google.com",
	"googletagmanager.com",
	"doubleclick.net",
	"googlesyndication.com",
	"googleadservices.com",
	"update.googleapis.com",
	"clientservices.googleapis.com",
	"content-autofill.googleapis.com",
	"optimizationguide-pa.googleapis.com",
	"safebrowsing",
	"gvt1.com",
	"fonts.googleapis.com",
	"fonts.gstatic.com",
	"connect.facebook.net",
	"facebook.com/tr",
	"hotjar.com",
	"hotjar.io",
	"segment.io",
	"segment.com",
	"sentry.io",
	"browser-intake-datadoghq",
	"datadoghq.com",
	"newrelic.com",
	"nr-data.net",
	"clarity.ms",
	"analytics.tiktok.com",
	"tiktokw.us",
	"skeepers.io",
	"bat.bing.com",
	"criteo.com",
	"criteo.net",
	"taboola.com",
	"outbrain.com",
	"intercom.io",
	"amplitude.com",
	"mixpanel.com",
	"optimizely.com",
	"launchdarkly.com",
	"cookielaw.org",
	"onetrust.com",
	"adsrvr.org",
	"snapchat.com",
	"sc-static.net",
	"pinterest.com",
	"pinimg.com",
	"fullstory.com",
	"heap-api.com",
	"heapanalytics.com",
	"quantserve.com",
	"scorecardresearch.com",
	"bugsnag.com",
	"rollbar.com",
	"contentsquare.net",
	"abtasty.com",
	"kameleoon.eu",
	"kameleoon.com",
	"didomi.io",
	"trustcommander.net",
	"commander1.com",
	"privacy-center.org",
	"dynatrace.com",
	"appdynamics.com",
	"braze.com",
	"braze.eu",
	"klaviyo.com",
	"omnisnippet1.com",
	"yottaa.com",
	"cdn.jsdelivr.net",
	"unpkg.com",
	"cdnjs.cloudflare.com",
	// Chrome background & Google Ads/GTM telemetry endpoints
	"accounts.google.com/listaccounts",
	"www.google.com/async/",
	"www.google.com/ccm/collect",
	"www.google.com/pagead/",
	"www.google.com/pcs/",
	"google.fr/pagead/",
	"maps.googleapis.com/maps/api/mapsjs/gen_204",
	".a.run.app/g/collect",
	".a.run.app/events",
}

var noisyPathSubstrings = []string{
	"/ccm/collect",
	"/rmkt/collect",
	"/g/collect",
	"/j/collect",
	"/r/collect",
	"/gen_204",
	"/pagead/1p-",
}

func ClassifyEntry(e Entry, opts FilterOptions) FilterDecision {
	if !opts.KeepFailed && e.Response.Status == 0 {
		return DecisionDropFailed
	}

	u, err := url.Parse(e.Request.URL)
	if err != nil || u.Host == "" {
		return DecisionDropFailed
	}
	host := strings.ToLower(u.Hostname())
	lowerPath := strings.ToLower(u.Path)

	if len(opts.AllowHosts) > 0 {
		matched := false
		for _, allowed := range opts.AllowHosts {
			a := strings.ToLower(strings.TrimSpace(allowed))
			if a == "" {
				continue
			}
			if host == a || strings.HasSuffix(host, "."+a) || strings.Contains(host, a) {
				matched = true
				break
			}
		}
		if !matched {
			return DecisionDropHost
		}
	}

	method := strings.ToUpper(strings.TrimSpace(e.Request.Method))
	if method == "OPTIONS" && !opts.KeepOptions {
		return DecisionDropNoise
	}

	if !opts.KeepNoise {
		fullHostPath := host + lowerPath
		for _, noisy := range noisyHostSubstrings {
			if strings.Contains(fullHostPath, noisy) {
				return DecisionDropNoise
			}
		}
		for _, np := range noisyPathSubstrings {
			if strings.Contains(lowerPath, np) {
				return DecisionDropNoise
			}
		}
		// Generic Google Cloud Run / GTM server-side tracking collector
		if strings.HasSuffix(host, ".a.run.app") && (strings.Contains(lowerPath, "collect") || strings.Contains(lowerPath, "event")) {
			return DecisionDropNoise
		}
	}

	if !opts.KeepAssets {
		isRedirect := e.Response.Status >= 300 && e.Response.Status < 400 && (e.Response.RedirectURL != "" || HasHeader(e.Response.Headers, "location"))

		// Always drop pure static media/styles/scripts (CDNs frequently attach Set-Cookie to .svg/.js/.png).
		if !isRedirect {
			ext := strings.ToLower(path.Ext(u.Path))
			if _, ok := staticExtensions[ext]; ok {
				return DecisionDropAsset
			}
			if isStaticMime(e.Response.Content.MimeType) {
				return DecisionDropAsset
			}
		}
	}

	return DecisionKeep
}

// NormalizeHTTPVersion normalizes HAR httpVersion values into short tokens (h1.0, h1.1, h2, h3).
func NormalizeHTTPVersion(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	switch {
	case s == "" || s == "unknown":
		return ""
	case strings.Contains(s, "3") || s == "h3" || strings.Contains(s, "quic"):
		return "h3"
	case strings.Contains(s, "2") || s == "h2":
		return "h2"
	case strings.Contains(s, "1.1"):
		return "h1.1"
	case strings.Contains(s, "1.0"):
		return "h1.0"
	default:
		return s
	}
}

func isStaticMime(mime string) bool {
	m := strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0]))
	if m == "" {
		return false
	}
	if strings.HasPrefix(m, "image/") ||
		strings.HasPrefix(m, "font/") ||
		strings.HasPrefix(m, "audio/") ||
		strings.HasPrefix(m, "video/") {
		return true
	}
	switch m {
	case "text/css",
		"text/javascript",
		"application/javascript",
		"application/x-javascript",
		"application/ecmascript",
		"application/font-woff",
		"application/font-woff2",
		"application/vnd.ms-fontobject",
		"application/wasm",
		"application/octet-stream":
		return true
	}
	return false
}

func HasHeader(headers []NameValue, name string) bool {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

// RootDomain extracts a best-effort registrable root domain (e.g. api.shop.example.com -> example.com).
func RootDomain(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	// Handle common 2-label public suffixes like .co.uk, .com.au, .co.jp, .com.br
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	switch last2 {
	case "co.uk", "org.uk", "com.au", "net.au", "co.jp", "com.br", "com.mx", "co.nz", "co.kr":
		if len(parts) >= 3 {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// DetectPrimaryDomain streams a HAR file and identifies the dominant application root domain
// (weighting mutating/JSON/HTML requests higher than passive background traffic).
func DetectPrimaryDomain(harPath string, baseOpts FilterOptions) (string, error) {
	opts := baseOpts
	opts.AllowHosts = nil
	scores := make(map[string]int)

	err := StreamEntries(harPath, func(_ int, e Entry) error {
		if ClassifyEntry(e, opts) != DecisionKeep {
			return nil
		}
		u, err := url.Parse(e.Request.URL)
		if err != nil || u.Hostname() == "" {
			return nil
		}
		rd := RootDomain(u.Hostname())
		if rd == "" {
			return nil
		}
		w := 1
		m := strings.ToUpper(e.Request.Method)
		if m == "POST" || m == "PUT" || m == "PATCH" || m == "DELETE" {
			w += 3
		}
		mime := strings.ToLower(e.Response.Content.MimeType)
		if strings.Contains(mime, "json") || strings.Contains(mime, "html") {
			w += 2
		}
		scores[rd] += w
		return nil
	})
	if err != nil {
		return "", err
	}

	bestDomain := ""
	bestScore := 0
	for d, s := range scores {
		if s > bestScore || (s == bestScore && d < bestDomain) {
			bestDomain = d
			bestScore = s
		}
	}
	return bestDomain, nil
}
