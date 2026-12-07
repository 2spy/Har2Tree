package jsfilter_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/2spy/Har2Tree/internal/correlate"
	"github.com/2spy/Har2Tree/internal/har"
	"github.com/2spy/Har2Tree/internal/jsfilter"
)

func TestVendorFilteredAndRelevantJSKept(t *testing.T) {
	vendorEntry := har.Entry{
		Request:  har.Request{Method: "GET", URL: "https://cdn.example.com/jquery-3.7.1.min.js"},
		Response: har.Response{Status: 200, Content: har.Content{MimeType: "application/javascript"}},
	}
	if jsfilter.IsJavaScriptEntry(vendorEntry) {
		t.Fatalf("expected vendor jquery bundle to be filtered out")
	}

	appEntry := har.Entry{
		Request:  har.Request{Method: "GET", URL: "https://app.example.com/assets/checkout.js"},
		Response: har.Response{Status: 200, Content: har.Content{MimeType: "application/javascript"}},
	}
	if !jsfilter.IsJavaScriptEntry(appEntry) {
		t.Fatalf("expected first-party checkout.js to be accepted as JS candidate")
	}

	tree := &correlate.Tree{
		Hosts: []string{"api.example.com"},
		Nodes: []*correlate.Node{
			{
				ID:       "R1",
				Method:   "POST",
				Path:     "/api/v1/checkout/submit",
				MimeType: "application/json",
				Headers:  []har.NameValue{{Name: "x-csrf-token", Value: "{{EXT:R0.cookie[csrf]}}"}},
			},
		},
		Opaques: []correlate.OpaqueRecord{
			{Location: "R1.req.client_sig", Meta: "len=64,charset=hex,H=3.91"},
		},
	}

	candidates := []jsfilter.CandidateJS{
		{
			URL:  "https://app.example.com/assets/theme.js",
			Host: "app.example.com",
			Size: 200,
			Body: "document.querySelector('.menu').classList.toggle('open');",
		},
		{
			URL:  "https://app.example.com/assets/checkout.js",
			Host: "app.example.com",
			Size: 320,
			Body: `async function submitOrder(p){ const client_sig = await crypto.subtle.digest("SHA-256", p); return fetch("/api/v1/checkout/submit", {headers: {"x-csrf-token": tok}, body: JSON.stringify({client_sig})}); }`,
		},
	}

	tmpDir := t.TempDir()
	hints, err := jsfilter.ExtractHints(tree, candidates, 5, tmpDir)
	if err != nil {
		t.Fatalf("ExtractHints failed: %v", err)
	}
	if len(hints) != 1 {
		t.Fatalf("expected exactly 1 high-signal JS hint (skipping theme.js), got %d: %+v", len(hints), hints)
	}
	if hints[0].ID != "J1" || !strings.HasSuffix(hints[0].URL, "checkout.js") {
		t.Fatalf("unexpected hint: %+v", hints[0])
	}
	if len(hints[0].Snippets) == 0 {
		t.Fatalf("expected extracted context snippets")
	}

	// Verify file dump worked
	dumped := filepath.Join(tmpDir, "J1_checkout.js")
	if _, err := os.Stat(dumped); err != nil {
		t.Fatalf("expected dumped JS at %s: %v", dumped, err)
	}
}
