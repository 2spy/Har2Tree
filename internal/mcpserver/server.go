package mcpserver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/2spy/Har2Tree/internal/blocks"
	"github.com/2spy/Har2Tree/internal/correlate"
	"github.com/2spy/Har2Tree/internal/har"
	"github.com/2spy/Har2Tree/internal/htree"
	"github.com/2spy/Har2Tree/internal/jsfilter"
)

const (
	ServerName    = "har2tree"
	ServerVersion = "1.2.0"
	maxInlineText = 120 * 1024 // return full .htree inline up to 120 KB; write & summarize if larger
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// ServeStdio runs the newline-delimited JSON-RPC 2.0 MCP server over r/w.
func ServeStdio(r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}

		// JSON-RPC notifications have no id and require no response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}

		resp := handleRequest(req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func handleRequest(req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		proto := "2024-11-05"
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if err := json.Unmarshal(req.Params, &p); err == nil && p.ProtocolVersion != "" {
			proto = p.ProtocolVersion
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    ServerName,
					"version": ServerVersion,
				},
			},
		}

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolDefinitions()},
		}

	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tool call params: " + err.Error()},
			}
		}
		res := executeTool(params.Name, params.Arguments)
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: res}

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "har2tree_parse",
			"description": "Compile a raw .har HTTP capture into a compact, AI-optimized HTREE/2 dependency graph (exact HTTP versions, header wire order, cookie/token/HTML correlations, PII & IP redaction, and optional high-signal JS hints). Always call this instead of reading raw .har files.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"har_path": map[string]any{
						"type":        "string",
						"description": "Absolute path to the .har capture file.",
					},
					"auto_host": map[string]any{
						"type":        "boolean",
						"description": "Auto-detect and keep only the dominant application root domain (default: true unless hosts is set).",
						"default":     true,
					},
					"hosts": map[string]any{
						"type":        "string",
						"description": "Optional comma-separated host allowlist (overrides auto_host).",
					},
					"with_js": map[string]any{
						"type":        "boolean",
						"description": "Include high-signal non-vendor JS snippets (@js_hints) matched against kept API routes and opaque fields (default: false).",
						"default":     false,
					},
					"js_dir": map[string]any{
						"type":        "string",
						"description": "Optional directory path to export matched high-signal JS files.",
					},
					"max_entries": map[string]any{
						"type":        "integer",
						"description": "Optional maximum number of kept requests (0 = unlimited).",
					},
					"out_path": map[string]any{
						"type":        "string",
						"description": "Optional path to save the compiled .htree file on disk.",
					},
				},
				"required": []string{"har_path"},
			},
		},
		{
			"name":        "har2tree_js",
			"description": "Extract only high-signal, non-vendor JavaScript files and targeted context snippets linked to the API endpoints, custom headers, and opaque fields of a .har capture.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"har_path": map[string]any{
						"type":        "string",
						"description": "Absolute path to the .har capture file.",
					},
					"auto_host": map[string]any{
						"type":        "boolean",
						"description": "Auto-detect dominant primary domain (default: true unless hosts is set).",
						"default":     true,
					},
					"hosts": map[string]any{
						"type":        "string",
						"description": "Optional comma-separated host allowlist.",
					},
					"js_dir": map[string]any{
						"type":        "string",
						"description": "Optional directory path to dump matched JS files.",
					},
					"max_js": map[string]any{
						"type":        "integer",
						"description": "Maximum number of matched JS files to return (default: 8).",
						"default":     8,
					},
				},
				"required": []string{"har_path"},
			},
		},
		{
			"name":        "har2tree_validate",
			"description": "Deterministically validate an hblocks/1 JSON block decomposition against a .har capture to verify zero hallucinated node refs, inputs, outputs, or omitted opaque fields.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"har_path": map[string]any{
						"type":        "string",
						"description": "Absolute path to the source .har file.",
					},
					"blocks_json": map[string]any{
						"type":        "string",
						"description": "Either raw hblocks/1 JSON text or an absolute path to a blocks .json file.",
					},
					"auto_host": map[string]any{
						"type":        "boolean",
						"description": "Match the auto_host flag used during har2tree_parse (default: true unless hosts is set).",
						"default":     true,
					},
					"hosts": map[string]any{
						"type":        "string",
						"description": "Optional comma-separated host allowlist matching har2tree_parse.",
					},
				},
				"required": []string{"har_path", "blocks_json"},
			},
		},
	}
}

func executeTool(name string, rawArgs json.RawMessage) toolResult {
	switch name {
	case "har2tree_parse":
		return callParse(rawArgs)
	case "har2tree_js":
		return callJS(rawArgs)
	case "har2tree_validate":
		return callValidate(rawArgs)
	default:
		return errResult("unknown tool: " + name)
	}
}

type parseArgs struct {
	HARPath    string `json:"har_path"`
	AutoHost   *bool  `json:"auto_host"`
	Hosts      string `json:"hosts"`
	WithJS     bool   `json:"with_js"`
	JSDir      string `json:"js_dir"`
	MaxEntries int    `json:"max_entries"`
	OutPath    string `json:"out_path"`
}

func callParse(raw json.RawMessage) toolResult {
	var a parseArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return errResult("invalid arguments: " + err.Error())
	}
	if strings.TrimSpace(a.HARPath) == "" {
		return errResult("har_path is required")
	}

	autoHost := true
	if a.AutoHost != nil {
		autoHost = *a.AutoHost
	}
	tree, inSize, err := compileForMCP(a.HARPath, autoHost, a.Hosts, a.WithJS || a.JSDir != "", a.JSDir, 8, a.MaxEntries)
	if err != nil {
		return errResult(err.Error())
	}

	var buf bytes.Buffer
	if err := htree.Encode(&buf, tree); err != nil {
		return errResult("encode htree: " + err.Error())
	}
	text := buf.String()

	outPath := strings.TrimSpace(a.OutPath)
	if outPath == "" && len(text) > maxInlineText {
		base := strings.TrimSuffix(filepath.Base(a.HARPath), ".har")
		outPath = filepath.Join(filepath.Dir(a.HARPath), "htree", base+".htree")
	}
	if outPath != "" {
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return errResult("create output dir: " + err.Error())
		}
		if err := os.WriteFile(outPath, []byte(text), 0o644); err != nil {
			return errResult("write out_path: " + err.Error())
		}
	}

	summary := fmt.Sprintf("Compiled %s (%.2f MB) -> %.1f KB | %d/%d entries kept | %d inputs redacted | %d opaque fields | %d js hints",
		filepath.Base(a.HARPath),
		float64(inSize)/(1024*1024),
		float64(len(text))/1024.0,
		tree.Stats.Kept,
		tree.Stats.TotalEntries,
		len(tree.Inputs),
		len(tree.Opaques),
		len(tree.JSHints),
	)
	if outPath != "" {
		summary += fmt.Sprintf("\nSaved to: %s", outPath)
	}

	if len(text) > maxInlineText {
		return okResult(summary + "\n\n(File exceeded inline display cap; read the saved .htree file directly. First 2000 chars preview:)\n\n" + text[:2000])
	}
	return okResult(summary + "\n\n" + text)
}

type jsArgs struct {
	HARPath  string `json:"har_path"`
	AutoHost *bool  `json:"auto_host"`
	Hosts    string `json:"hosts"`
	JSDir    string `json:"js_dir"`
	MaxJS    int    `json:"max_js"`
}

func callJS(raw json.RawMessage) toolResult {
	var a jsArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return errResult("invalid arguments: " + err.Error())
	}
	if strings.TrimSpace(a.HARPath) == "" {
		return errResult("har_path is required")
	}
	autoHost := true
	if a.AutoHost != nil {
		autoHost = *a.AutoHost
	}
	if a.MaxJS <= 0 {
		a.MaxJS = 8
	}

	tree, _, err := compileForMCP(a.HARPath, autoHost, a.Hosts, true, a.JSDir, a.MaxJS, 0)
	if err != nil {
		return errResult(err.Error())
	}

	if len(tree.JSHints) == 0 {
		return okResult("No high-signal non-vendor JS files matched the kept API flow.")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Matched %d high-signal JS files for %s:\n\n", len(tree.JSHints), filepath.Base(a.HARPath))
	for _, j := range tree.JSHints {
		fmt.Fprintf(&b, "%s %s (%dB, score=%d) matches=[%s]\n", j.ID, j.URL, j.Size, j.Score, strings.Join(j.Reasons, ","))
		for _, sn := range j.Snippets {
			fmt.Fprintf(&b, "  snippet[%s]: %s\n", sn.Reason, sn.Context)
		}
	}
	if a.JSDir != "" {
		fmt.Fprintf(&b, "\nExported matched JS files to: %s\n", a.JSDir)
	}
	return okResult(b.String())
}

type validateArgs struct {
	HARPath    string `json:"har_path"`
	BlocksJSON string `json:"blocks_json"`
	AutoHost   *bool  `json:"auto_host"`
	Hosts      string `json:"hosts"`
}

func callValidate(raw json.RawMessage) toolResult {
	var a validateArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return errResult("invalid arguments: " + err.Error())
	}
	if strings.TrimSpace(a.HARPath) == "" || strings.TrimSpace(a.BlocksJSON) == "" {
		return errResult("har_path and blocks_json are required")
	}
	autoHost := true
	if a.AutoHost != nil {
		autoHost = *a.AutoHost
	}

	rawBlocks := strings.TrimSpace(a.BlocksJSON)
	if !strings.HasPrefix(rawBlocks, "{") {
		data, err := os.ReadFile(rawBlocks)
		if err != nil {
			return errResult("read blocks file: " + err.Error())
		}
		rawBlocks = string(data)
	}

	var set blocks.BlockSet
	if err := json.Unmarshal([]byte(rawBlocks), &set); err != nil {
		return errResult("invalid blocks JSON: " + err.Error())
	}

	tree, _, err := compileForMCP(a.HARPath, autoHost, a.Hosts, false, "", 0, 0)
	if err != nil {
		return errResult(err.Error())
	}
	rep := blocks.Validate(tree, &set)
	out, _ := json.MarshalIndent(rep, "", "  ")
	return toolResult{
		Content: []toolContent{{Type: "text", Text: string(out)}},
		IsError: !rep.Valid,
	}
}

func compileForMCP(harPath string, autoHost bool, hosts string, withJS bool, jsDir string, maxJS int, maxEntries int) (*correlate.Tree, int64, error) {
	info, err := os.Stat(harPath)
	if err != nil {
		return nil, 0, err
	}

	opts := har.FilterOptions{}
	if strings.TrimSpace(hosts) != "" {
		for _, h := range strings.Split(hosts, ",") {
			if h = strings.TrimSpace(h); h != "" {
				opts.AllowHosts = append(opts.AllowHosts, h)
			}
		}
	} else if autoHost {
		primary, err := har.DetectPrimaryDomain(harPath, opts)
		if err != nil {
			return nil, 0, fmt.Errorf("auto-host scan: %w", err)
		}
		if primary != "" {
			opts.AllowHosts = []string{primary}
		}
	}

	engine := correlate.NewEngine(filepath.Base(harPath))
	var stats har.StreamStats
	var jsCandidates []jsfilter.CandidateJS

	err = har.StreamEntries(harPath, func(_ int, e har.Entry) error {
		stats.TotalEntries++
		if withJS && jsfilter.IsJavaScriptEntry(e) {
			if body := har.DecodeContentText(e.Response.Content); body != "" {
				host := ""
				if u, perr := url.Parse(e.Request.URL); perr == nil {
					host = strings.ToLower(u.Hostname())
				}
				jsCandidates = append(jsCandidates, jsfilter.CandidateJS{
					URL:  e.Request.URL,
					Host: host,
					Size: e.Response.Content.Size,
					Body: body,
				})
			}
		}
		switch har.ClassifyEntry(e, opts) {
		case har.DecisionDropAsset:
			stats.DroppedAssets++
		case har.DecisionDropNoise:
			stats.DroppedNoise++
		case har.DecisionDropFailed:
			stats.DroppedFailed++
		case har.DecisionDropHost:
			stats.DroppedHost++
		case har.DecisionKeep:
			if maxEntries > 0 && stats.Kept >= maxEntries {
				return nil
			}
			stats.Kept++
			engine.AddEntry(e)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	tree := engine.Result(stats)
	if withJS {
		hints, err := jsfilter.ExtractHints(tree, jsCandidates, maxJS, strings.TrimSpace(jsDir))
		if err != nil {
			return nil, 0, err
		}
		tree.JSHints = hints
	}
	return tree, info.Size(), nil
}

func okResult(text string) toolResult {
	return toolResult{Content: []toolContent{{Type: "text", Text: text}}}
}

func errResult(msg string) toolResult {
	return toolResult{Content: []toolContent{{Type: "text", Text: "error: " + msg}}, IsError: true}
}
