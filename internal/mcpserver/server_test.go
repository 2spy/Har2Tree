package mcpserver_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/2spy/Har2Tree/internal/mcpserver"
)

func TestMCPInitializeListAndParse(t *testing.T) {
	tmp := t.TempDir()
	harPath := filepath.Join(tmp, "mini.har")
	sample := `{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-07T00:00:00Z","time":25,"request":{"method":"POST","url":"https://api.example.com/v1/login","httpVersion":"HTTP/2.0","headers":[{"name":"host","value":"api.example.com"},{"name":"user-agent","value":"Chrome/131"}],"postData":{"mimeType":"application/json","text":"{\"email\":\"bob@example.com\"}"}},"response":{"status":200,"headers":[],"content":{"size":16,"mimeType":"application/json","text":"{\"ok\":true}"}}}]}}`
	if err := os.WriteFile(harPath, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}

	callArgs, _ := json.Marshal(map[string]any{
		"name": "har2tree_parse",
		"arguments": map[string]any{
			"har_path": harPath,
		},
	})
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":` + string(callArgs) + `}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := mcpserver.ServeStdio(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `"har2tree"`) {
		t.Errorf("initialize response missing serverInfo: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"har2tree_parse"`) || !strings.Contains(lines[1], `"har2tree_js"`) || !strings.Contains(lines[1], `"har2tree_validate"`) {
		t.Errorf("tools/list missing expected tools: %s", lines[1])
	}
	if !strings.Contains(lines[2], `# HTREE/2`) || !strings.Contains(lines[2], `{{IN:email_1}}`) {
		t.Errorf("tools/call output missing HTREE/2 content: %s", lines[2])
	}
	if strings.Contains(lines[2], `bob@example.com`) {
		t.Errorf("tools/call leaked raw email: %s", lines[2])
	}
}
