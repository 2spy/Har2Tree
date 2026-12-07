package htree

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/2spy/Har2Tree/internal/correlate"
	"github.com/2spy/Har2Tree/internal/har"
)

type headerProfile struct {
	ID      string
	Headers []har.NameValue // delta relative to base_headers
	FullMap map[string]string
}

var baseHeaderKeys = []string{
	"user-agent",
	"accept-encoding",
	"accept-language",
	"sec-ch-ua",
	"sec-ch-ua-mobile",
	"sec-ch-ua-platform",
}

var profileCandidateHeaders = map[string]bool{
	"user-agent":                true,
	"accept":                    true,
	"accept-language":           true,
	"accept-encoding":           true,
	"sec-ch-ua":                 true,
	"sec-ch-ua-mobile":          true,
	"sec-ch-ua-platform":        true,
	"sec-fetch-site":            true,
	"sec-fetch-mode":            true,
	"sec-fetch-dest":            true,
	"sec-fetch-user":            true,
	"upgrade-insecure-requests": true,
	"dnt":                       true,
	"priority":                  true,
	"te":                        true,
}

// Encode writes the compact, AI-optimized HTREE/2 representation to w.
func Encode(w io.Writer, tree *correlate.Tree) error {
	baseHeaders, baseMap := computeBaseHeaders(tree.Nodes)
	profiles, nodeProfile := buildHeaderProfiles(tree.Nodes, baseMap)

	var b strings.Builder

	// 1. Header & metadata
	b.WriteString("# HTREE/2\n")
	fmt.Fprintf(&b, "@meta source=%q total_entries=%d kept=%d dropped_assets=%d dropped_noise=%d dropped_failed=%d dropped_host=%d hosts=%d\n",
		tree.SourceFile,
		tree.Stats.TotalEntries,
		tree.Stats.Kept,
		tree.Stats.DroppedAssets,
		tree.Stats.DroppedNoise,
		tree.Stats.DroppedFailed,
		tree.Stats.DroppedHost,
		len(tree.Hosts),
	)

	// 2. Host aliases
	if len(tree.Hosts) > 0 {
		b.WriteString("@hosts")
		for i, h := range tree.Hosts {
			fmt.Fprintf(&b, " H%d=%s", i, h)
		}
		b.WriteString("\n")
	}

	// 3. Global session base headers (deduplicated once for the whole capture)
	if len(baseHeaders) > 0 {
		b.WriteString("\n@base_headers\n")
		for _, h := range baseHeaders {
			fmt.Fprintf(&b, "  %s: %s\n", h.Name, h.Value)
		}
	}

	// 4. Compact header profiles (only store delta over @base_headers)
	if len(profiles) > 0 {
		b.WriteString("\n")
		for _, p := range profiles {
			fmt.Fprintf(&b, "@profile %s extends=@base_headers\n", p.ID)
			for _, h := range p.Headers {
				fmt.Fprintf(&b, "  %s: %s\n", h.Name, h.Value)
			}
		}
	}

	// 5. Redacted user inputs
	if len(tree.Inputs) > 0 {
		b.WriteString("\n@inputs\n")
		for _, in := range tree.Inputs {
			fmt.Fprintf(&b, "  %s type=%s seen_in=[%s]\n", in.Tag, in.Type, strings.Join(in.SeenIn, ","))
		}
	}

	// 6. Dependency tree nodes (with per-host cookie jar delta compression)
	b.WriteString("\n@tree\n")
	type hostCookies struct {
		nodeID string
		values map[string]string
	}
	lastCookiesByHost := make(map[string]hostCookies)

	for _, n := range tree.Nodes {
		parentStr := ""
		if len(n.Parents) > 0 {
			parentStr = fmt.Sprintf(" parent=[%s]", strings.Join(n.Parents, ","))
		}
		protoStr := ""
		if n.HTTPVersion != "" {
			protoStr = fmt.Sprintf(" [%s]", n.HTTPVersion)
		}
		mime := n.MimeType
		if mime == "" {
			mime = "-"
		}
		fmt.Fprintf(&b, "%s %s %s%s%s -> %d (%dms, %s, %dB)%s\n",
			n.ID, n.Method, n.HostAlias, n.Path, protoStr, n.Status, n.DurationMS, mime, n.ResponseBytes, parentStr)

		p := nodeProfile[n.ID]
		if p != nil {
			fmt.Fprintf(&b, "  profile=%s order=[%s]\n", p.ID, strings.Join(n.HeaderOrder, ","))
		} else if len(n.HeaderOrder) > 0 {
			fmt.Fprintf(&b, "  order=[%s]\n", strings.Join(n.HeaderOrder, ","))
		}

		if len(n.Query) > 0 {
			b.WriteString("  query:\n")
			for _, q := range n.Query {
				fmt.Fprintf(&b, "    %s: %s\n", q.Name, q.Value)
			}
		}

		// Only emit delta headers not identically covered by the node's resolved profile.
		var delta []har.NameValue
		for _, h := range n.Headers {
			if h.Name == "host" || h.Name == "content-length" || h.Name == "connection" || strings.HasPrefix(h.Name, ":") {
				continue
			}
			if p != nil {
				if pv, ok := p.FullMap[h.Name]; ok && pv == h.Value {
					continue
				}
			}
			delta = append(delta, h)
		}
		if len(delta) > 0 {
			b.WriteString("  hdr+:\n")
			for _, h := range delta {
				fmt.Fprintf(&b, "    %s: %s\n", h.Name, h.Value)
			}
		}

		// Cookie jar delta per host
		if len(n.Cookies) > 0 {
			curMap := make(map[string]string, len(n.Cookies))
			for _, c := range n.Cookies {
				curMap[c.Name] = c.Value
			}
			prev, hasPrev := lastCookiesByHost[n.HostAlias]
			if !hasPrev {
				b.WriteString("  cookie:\n")
				for _, c := range n.Cookies {
					fmt.Fprintf(&b, "    %s: %s\n", c.Name, c.Value)
				}
			} else {
				var changed []har.NameValue
				var removed []string
				for _, c := range n.Cookies {
					if pv, ok := prev.values[c.Name]; !ok || pv != c.Value {
						changed = append(changed, c)
					}
				}
				for pk := range prev.values {
					if _, ok := curMap[pk]; !ok {
						removed = append(removed, pk)
					}
				}
				sort.Strings(removed)
				if len(changed) == 0 && len(removed) == 0 {
					fmt.Fprintf(&b, "  cookie=same(%s)\n", prev.nodeID)
				} else {
					fmt.Fprintf(&b, "  cookie+(vs %s):\n", prev.nodeID)
					for _, c := range changed {
						fmt.Fprintf(&b, "    %s: %s\n", c.Name, c.Value)
					}
					if len(removed) > 0 {
						fmt.Fprintf(&b, "    -removed: [%s]\n", strings.Join(removed, ","))
					}
				}
			}
			lastCookiesByHost[n.HostAlias] = hostCookies{nodeID: n.ID, values: curMap}
		}

		if n.ReqBody != "" {
			fmt.Fprintf(&b, "  req.%s: %s\n", n.ReqBodyKind, singleLine(n.ReqBody))
		}
		if n.RedirectTo != "" {
			fmt.Fprintf(&b, "  redirect: %s\n", n.RedirectTo)
		}
		if n.ResBody != "" {
			fmt.Fprintf(&b, "  res.%s: %s\n", n.ResBodyKind, singleLine(n.ResBody))
		}
		if len(n.Outputs) > 0 {
			b.WriteString("  out:\n")
			for _, out := range n.Outputs {
				fmt.Fprintf(&b, "    %s.%s[%s] = %s\n", n.ID, out.Kind, out.Path, out.Tag)
			}
		}
		b.WriteString("\n")
	}

	// 7. Opaque values summary
	if len(tree.Opaques) > 0 {
		b.WriteString("@opaque_summary\n")
		seen := make(map[string]bool)
		for _, op := range tree.Opaques {
			key := op.Location + "|" + op.Meta
			if seen[key] {
				continue
			}
			seen[key] = true
			fmt.Fprintf(&b, "  %s: %s (not in prior responses -> likely client-side JS/crypto)\n", op.Location, op.Meta)
		}
	}

	// 8. Relevant JS hints (optional, enabled via -with-js)
	if len(tree.JSHints) > 0 {
		b.WriteString("\n@js_hints\n")
		for _, j := range tree.JSHints {
			fmt.Fprintf(&b, "%s %s (%dB, score=%d) matches=[%s]\n", j.ID, j.URL, j.Size, j.Score, strings.Join(j.Reasons, ","))
			for _, sn := range j.Snippets {
				fmt.Fprintf(&b, "  snippet[%s]: %s\n", sn.Reason, singleLine(sn.Context))
			}
		}
	}

	_, err := io.WriteString(w, sanitizeUTF8Text(b.String()))
	return err
}

func sanitizeUTF8Text(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for _, r := range s {
		if r == '\n' || (r >= 0x20 && r != 0x7f && r != '\uFFFD') {
			out.WriteRune(r)
		}
	}
	return out.String()
}

func computeBaseHeaders(nodes []*correlate.Node) ([]har.NameValue, map[string]string) {
	counts := make(map[string]map[string]int)
	for _, n := range nodes {
		for _, h := range n.Headers {
			if counts[h.Name] == nil {
				counts[h.Name] = make(map[string]int)
			}
			counts[h.Name][h.Value]++
		}
	}

	var base []har.NameValue
	baseMap := make(map[string]string)
	for _, k := range baseHeaderKeys {
		vals := counts[k]
		if len(vals) == 0 {
			continue
		}
		bestVal := ""
		bestCount := 0
		for v, c := range vals {
			if c > bestCount || (c == bestCount && v < bestVal) {
				bestVal = v
				bestCount = c
			}
		}
		if bestCount > 0 {
			base = append(base, har.NameValue{Name: k, Value: bestVal})
			baseMap[k] = bestVal
		}
	}
	return base, baseMap
}

func buildHeaderProfiles(nodes []*correlate.Node, baseMap map[string]string) ([]*headerProfile, map[string]*headerProfile) {
	bySig := make(map[string]*headerProfile)
	var profiles []*headerProfile
	nodeProfile := make(map[string]*headerProfile, len(nodes))

	for _, n := range nodes {
		var cand []har.NameValue
		for _, h := range n.Headers {
			if profileCandidateHeaders[h.Name] {
				cand = append(cand, h)
			}
		}
		if len(cand) == 0 {
			continue
		}
		sorted := make([]har.NameValue, len(cand))
		copy(sorted, cand)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

		hasher := sha256.New()
		for _, h := range sorted {
			hasher.Write([]byte(h.Name))
			hasher.Write([]byte{0})
			hasher.Write([]byte(h.Value))
			hasher.Write([]byte{'\n'})
		}
		sig := hex.EncodeToString(hasher.Sum(nil))

		p, ok := bySig[sig]
		if !ok {
			fullMap := make(map[string]string, len(sorted))
			var delta []har.NameValue
			for _, h := range sorted {
				fullMap[h.Name] = h.Value
				if bv, inBase := baseMap[h.Name]; inBase && bv == h.Value {
					continue
				}
				delta = append(delta, h)
			}
			// Mark explicitly removed base headers if absent on this profile
			for _, bk := range baseHeaderKeys {
				if _, inBase := baseMap[bk]; inBase {
					if _, present := fullMap[bk]; !present {
						delta = append(delta, har.NameValue{Name: "-" + bk, Value: "(omitted)"})
					}
				}
			}
			p = &headerProfile{
				ID:      fmt.Sprintf("P%d", len(profiles)),
				Headers: delta,
				FullMap: fullMap,
			}
			bySig[sig] = p
			profiles = append(profiles, p)
		}
		nodeProfile[n.ID] = p
	}
	return profiles, nodeProfile
}

func singleLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || r == '\uFFFD':
			// Strip control bytes (including NUL) and invalid UTF-8 so .htree is always clean UTF-8 text.
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
