package htree_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/2spy/Har2Tree/internal/correlate"
	"github.com/2spy/Har2Tree/internal/har"
	"github.com/2spy/Har2Tree/internal/htree"
)

const sampleHAR = `{
  "log": {
    "version": "1.2",
    "entries": [
      {
        "startedDateTime": "2026-12-07T02:00:00Z",
        "time": 12.5,
        "request": {
          "method": "GET",
          "url": "https://cdn.example.com/logo.png",
          "headers": []
        },
        "response": {
          "status": 200,
          "headers": [],
          "content": { "size": 4096, "mimeType": "image/png" }
        }
      },
      {
        "startedDateTime": "2026-12-07T02:00:01Z",
        "time": 45.0,
        "request": {
          "method": "GET",
          "url": "https://auth.example.com/login",
          "httpVersion": "HTTP/2.0",
          "headers": [
            {"name": ":method", "value": "GET"},
            {"name": "host", "value": "auth.example.com"},
            {"name": "user-agent", "value": "Mozilla/5.0 TestChrome/131"},
            {"name": "accept", "value": "text/html"}
          ]
        },
        "response": {
          "status": 200,
          "headers": [
            {"name": "Set-Cookie", "value": "sid=sess_abc987654321; Path=/; HttpOnly"}
          ],
          "content": {
            "size": 128,
            "mimeType": "text/html",
            "text": "<form><input type=\"hidden\" name=\"csrf_token\" value=\"csrf_tok_9988776655\"></form>"
          }
        }
      },
      {
        "startedDateTime": "2026-12-07T02:00:02Z",
        "time": 130.0,
        "request": {
          "method": "POST",
          "url": "https://auth.example.com/api/login",
          "httpVersion": "HTTP/2.0",
          "headers": [
            {"name": "host", "value": "auth.example.com"},
            {"name": "user-agent", "value": "Mozilla/5.0 TestChrome/131"},
            {"name": "accept", "value": "application/json"},
            {"name": "x-csrf-token", "value": "csrf_tok_9988776655"},
            {"name": "x-request-id", "value": "550e8400-e29b-41d4-a716-446655440000"},
            {"name": "x-forwarded-for", "value": "92.184.100.50"},
            {"name": "cookie", "value": "sid=sess_abc987654321; _ga=GA1.2.123456789.1700000000"}
          ],
          "postData": {
            "mimeType": "application/json",
            "text": "{\"email\":\"alice@example.com\",\"password\":\"SuperSecret123!\",\"ts\":1733536802000,\"client_sig\":\"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90\"}"
          }
        },
        "response": {
          "status": 200,
          "headers": [],
          "content": {
            "size": 84,
            "mimeType": "application/json",
            "text": "{\"ok\":true,\"access_token\":\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789\"}"
          }
        }
      }
    ]
  }
}`

func TestEndToEndHTree(t *testing.T) {
	eng := correlate.NewEngine("sample.har")
	var stats har.StreamStats
	opts := har.FilterOptions{}

	err := har.StreamEntriesFromReader(strings.NewReader(sampleHAR), func(_ int, e har.Entry) error {
		stats.TotalEntries++
		switch har.ClassifyEntry(e, opts) {
		case har.DecisionKeep:
			stats.Kept++
			eng.AddEntry(e)
		case har.DecisionDropAsset:
			stats.DroppedAssets++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamEntriesFromReader failed: %v", err)
	}
	if stats.Kept != 2 || stats.DroppedAssets != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	var buf bytes.Buffer
	if err := htree.Encode(&buf, eng.Result(stats)); err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	out := buf.String()

	// Verify PII & IPs & tracking cookies are never leaked.
	for _, secret := range []string{"alice@example.com", "SuperSecret123!", "sess_abc987654321", "csrf_tok_9988776655", "92.184.100.50", "_ga:"} {
		if strings.Contains(out, secret) {
			t.Errorf("output leaked raw secret/token %q:\n%s", secret, out)
		}
	}

	// Verify deterministic links, generated tags, opaque tags, HTTP version, base headers, and parent edges.
	expectedSnippets := []string{
		"# HTREE/2",
		"@base_headers",
		"[h2]",
		"parent=[R1]",
		"{{EXT:R1.html[csrf_token]}}",
		"{{EXT:R1.cookie[sid]}}",
		"{{GEN:uuid4}}",
		"{{GEN:unix_ms}}",
		"{{IN:email_1}}",
		"{{IN:password_1}}",
		"{{IN:ip_1}}",
		"{{OPAQUE:len=64,charset=hex",
		"@opaque_summary",
	}
	for _, want := range expectedSnippets {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in output:\n%s", want, out)
		}
	}
}
