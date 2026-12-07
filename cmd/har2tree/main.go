package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/2spy/Har2Tree/internal/blocks"
	"github.com/2spy/Har2Tree/internal/correlate"
	"github.com/2spy/Har2Tree/internal/har"
	"github.com/2spy/Har2Tree/internal/htree"
	"github.com/2spy/Har2Tree/internal/jsfilter"
	"github.com/2spy/Har2Tree/internal/mcpserver"
)

const appVersion = "1.2.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "parse", "compile":
		runParse(os.Args[2:])
	case "js":
		runJS(os.Args[2:])
	case "blocks":
		runBlocks(os.Args[2:])
	case "validate":
		runValidate(os.Args[2:])
	case "mcp":
		if err := mcpserver.ServeStdio(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "har2tree mcp error: %v\n", err)
			os.Exit(1)
		}
	case "version", "-v", "--version":
		fmt.Printf("har2tree v%s (HTREE/2, %s)\n", appVersion, blocks.FormatVersion)
	case "help", "-h", "--help":
		usage()
	default:
		if !strings.HasPrefix(os.Args[1], "-") {
			runParse(os.Args[1:])
			return
		}
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `Har2Tree v%s — compile raw .har captures into compact, AI-optimized .htree flow graphs & reusable workflow blocks

Usage:
  har2tree parse <input.har> [flags]       Compile .har -> .htree (or .htree.json)
  har2tree js <input.har> [flags]          Extract only high-signal API/signing JS files & snippets
  har2tree blocks <input.har> [flags]      Generate & validate reusable blocks via DeepSeek/OpenAI/Ollama
  har2tree validate <blocks.json> [flags]  Deterministically validate blocks against a .har or .htree.json
  har2tree mcp                             Start MCP stdio server (for Gemini/Antigravity & Claude Code)
  har2tree version                         Print version

Common filter flags (parse / js / blocks / validate):
  -hosts string            Comma-separated host allowlist (e.g. "api.example.com,auth.example.com")
  -auto-host               Auto-detect and keep only the dominant primary root domain
  -max int                 Maximum kept entries (0 = unlimited)
  -with-js                 Include high-signal JS hints (@js_hints) linked to kept endpoints & opaque fields
  -js-dir string           Optional directory to dump the matched non-vendor JS files
  -max-js int              Maximum high-signal JS files to include (default: 8)
  -keep-options            Keep HTTP OPTIONS requests
  -keep-assets             Keep static assets (.js, .css, images, fonts)
  -keep-noise              Keep analytics/telemetry hosts
  -keep-failed             Keep status=0 failed/aborted entries
  -keep-tracking-cookies   Keep analytics/consent cookies (_ga, _fbp, etc.)

Output flags (parse):
  -o string                Output file path (default: stdout, or auto file when -out-dir is set)
  -out-dir string          Directory where <basename>.htree will be written
  -format string           Output format: "htree" (default) or "json"

LLM flags (blocks):
  -provider string         LLM provider: "deepseek" (default), "openai", "ollama", or "custom"
  -model string            Override default model (e.g. deepseek-chat, gpt-4.1-mini, qwen2.5-coder:14b)
  -base-url string         Custom OpenAI-compatible chat completions URL
  -retries int             Validation self-repair retries (default: 2)
  -o string                Output blocks JSON file (default: stdout)

Validate flags:
  -har string              Source .har file to compile and validate against
  -ir string               Pre-compiled .htree.json file to validate against
`, appVersion)
}

type commonFilterFlags struct {
	hosts               *string
	autoHost            *bool
	maxKept             *int
	withJS              *bool
	jsDir               *string
	maxJS               *int
	keepOptions         *bool
	keepAssets          *bool
	keepNoise           *bool
	keepFailed          *bool
	keepTrackingCookies *bool
}

func registerFilterFlags(fs *flag.FlagSet) commonFilterFlags {
	return commonFilterFlags{
		hosts:               fs.String("hosts", "", "comma-separated allowed host substrings"),
		autoHost:            fs.Bool("auto-host", false, "auto-detect dominant primary root domain"),
		maxKept:             fs.Int("max", 0, "max kept entries (0 = unlimited)"),
		withJS:              fs.Bool("with-js", false, "include high-signal JS hints (@js_hints) without vendor noise"),
		jsDir:               fs.String("js-dir", "", "optional directory to export matched high-signal JS files"),
		maxJS:               fs.Int("max-js", 8, "maximum matched JS files to include"),
		keepOptions:         fs.Bool("keep-options", false, "keep OPTIONS requests"),
		keepAssets:          fs.Bool("keep-assets", false, "keep static assets"),
		keepNoise:           fs.Bool("keep-noise", false, "keep noisy analytics hosts"),
		keepFailed:          fs.Bool("keep-failed", false, "keep status=0 entries"),
		keepTrackingCookies: fs.Bool("keep-tracking-cookies", false, "keep analytics/consent cookies"),
	}
}

func compileHAR(inputPath string, cf commonFilterFlags) (*correlate.Tree, os.FileInfo, error) {
	inInfo, err := os.Stat(inputPath)
	if err != nil {
		return nil, nil, err
	}

	opts := har.FilterOptions{
		KeepOptions:         *cf.keepOptions,
		KeepAssets:          *cf.keepAssets,
		KeepNoise:           *cf.keepNoise,
		KeepFailed:          *cf.keepFailed,
		KeepTrackingCookies: *cf.keepTrackingCookies,
	}
	if strings.TrimSpace(*cf.hosts) != "" {
		for _, h := range strings.Split(*cf.hosts, ",") {
			if h = strings.TrimSpace(h); h != "" {
				opts.AllowHosts = append(opts.AllowHosts, h)
			}
		}
	} else if *cf.autoHost {
		primary, err := har.DetectPrimaryDomain(inputPath, opts)
		if err != nil {
			return nil, nil, fmt.Errorf("auto-host scan: %w", err)
		}
		if primary != "" {
			opts.AllowHosts = []string{primary}
		}
	}

	engine := correlate.NewEngineWithOptions(filepath.Base(inputPath), correlate.EngineOptions{
		KeepTrackingCookies: *cf.keepTrackingCookies,
	})
	var stats har.StreamStats
	collectJS := *cf.withJS || strings.TrimSpace(*cf.jsDir) != ""
	var jsCandidates []jsfilter.CandidateJS

	err = har.StreamEntries(inputPath, func(_ int, e har.Entry) error {
		stats.TotalEntries++
		if collectJS && jsfilter.IsJavaScriptEntry(e) {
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
			return nil
		case har.DecisionDropNoise:
			stats.DroppedNoise++
			return nil
		case har.DecisionDropFailed:
			stats.DroppedFailed++
			return nil
		case har.DecisionDropHost:
			stats.DroppedHost++
			return nil
		case har.DecisionKeep:
			if *cf.maxKept > 0 && stats.Kept >= *cf.maxKept {
				return nil
			}
			stats.Kept++
			engine.AddEntry(e)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	tree := engine.Result(stats)
	if collectJS {
		hints, err := jsfilter.ExtractHints(tree, jsCandidates, *cf.maxJS, strings.TrimSpace(*cf.jsDir))
		if err != nil {
			return nil, nil, err
		}
		tree.JSHints = hints
	}
	return tree, inInfo, nil
}

func runParse(args []string) {
	fs := flag.NewFlagSet("parse", flag.ExitOnError)
	outPath := fs.String("o", "", "output file path")
	outDir := fs.String("out-dir", "", "output directory")
	format := fs.String("format", "htree", "output format: htree or json")
	cf := registerFilterFlags(fs)

	inputPath, flagArgs := splitPositional(args)
	if err := fs.Parse(flagArgs); err != nil {
		os.Exit(2)
	}
	if inputPath == "" && fs.NArg() > 0 {
		inputPath = fs.Arg(0)
	}
	if inputPath == "" {
		fmt.Fprintln(os.Stderr, "error: missing input HAR path")
		usage()
		os.Exit(2)
	}

	start := time.Now()
	tree, inInfo, err := compileHAR(inputPath, cf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error compiling %s: %v\n", inputPath, err)
		os.Exit(1)
	}

	dest := *outPath
	if dest == "" && *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "error creating out-dir: %v\n", err)
			os.Exit(1)
		}
		base := strings.TrimSuffix(filepath.Base(inputPath), ".har")
		ext := ".htree"
		if *format == "json" {
			ext = ".htree.json"
		}
		dest = filepath.Join(*outDir, base+ext)
	}

	outFile, cleanup, err := openOutput(dest)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer cleanup()

	switch strings.ToLower(*format) {
	case "htree":
		if err := htree.Encode(outFile, tree); err != nil {
			fmt.Fprintf(os.Stderr, "error encoding htree: %v\n", err)
			os.Exit(1)
		}
	case "json":
		enc := json.NewEncoder(outFile)
		enc.SetIndent("", "  ")
		if err := enc.Encode(tree); err != nil {
			fmt.Fprintf(os.Stderr, "error encoding json: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "error: unknown format %q (expected htree or json)\n", *format)
		os.Exit(2)
	}

	elapsed := time.Since(start)
	if dest != "" {
		outInfo, _ := os.Stat(dest)
		var outSize int64
		if outInfo != nil {
			outSize = outInfo.Size()
		}
		ratio := 0.0
		if outSize > 0 {
			ratio = float64(inInfo.Size()) / float64(outSize)
		}
		fmt.Fprintf(os.Stderr, "Har2Tree: %s (%.2f MB) -> %s (%.1f KB) [%.0fx smaller] | %d/%d entries kept | %d inputs redacted | %d opaque fields | %d js hints | %s\n",
			filepath.Base(inputPath),
			float64(inInfo.Size())/(1024*1024),
			dest,
			float64(outSize)/1024.0,
			ratio,
			tree.Stats.Kept,
			tree.Stats.TotalEntries,
			len(tree.Inputs),
			len(tree.Opaques),
			len(tree.JSHints),
			elapsed.Round(time.Millisecond),
		)
	}
}

func runJS(args []string) {
	fs := flag.NewFlagSet("js", flag.ExitOnError)
	outPath := fs.String("o", "", "output JSON file (default: human-readable summary to stdout)")
	format := fs.String("format", "text", "output format: text or json")
	cf := registerFilterFlags(fs)

	inputPath, flagArgs := splitPositional(args)
	if err := fs.Parse(flagArgs); err != nil {
		os.Exit(2)
	}
	if inputPath == "" && fs.NArg() > 0 {
		inputPath = fs.Arg(0)
	}
	if inputPath == "" {
		fmt.Fprintln(os.Stderr, "error: missing input HAR path")
		os.Exit(2)
	}

	// Always enable JS extraction in `har2tree js`
	trueVal := true
	cf.withJS = &trueVal

	tree, _, err := compileHAR(inputPath, cf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error analyzing %s: %v\n", inputPath, err)
		os.Exit(1)
	}

	outFile, cleanup, err := openOutput(*outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer cleanup()

	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(outFile)
		enc.SetIndent("", "  ")
		if err := enc.Encode(tree.JSHints); err != nil {
			fmt.Fprintf(os.Stderr, "error encoding json: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if len(tree.JSHints) == 0 {
		fmt.Fprintln(outFile, "No high-signal non-vendor JS files matched the kept API flow.")
		return
	}
	for _, j := range tree.JSHints {
		fmt.Fprintf(outFile, "%s %s (%dB, score=%d) matches=[%s]\n", j.ID, j.URL, j.Size, j.Score, strings.Join(j.Reasons, ","))
		for _, sn := range j.Snippets {
			fmt.Fprintf(outFile, "  snippet[%s]: %s\n", sn.Reason, sn.Context)
		}
	}
	if *cf.jsDir != "" {
		fmt.Fprintf(os.Stderr, "Exported %d matched JS files to %s\n", len(tree.JSHints), *cf.jsDir)
	}
}

func runBlocks(args []string) {
	fs := flag.NewFlagSet("blocks", flag.ExitOnError)
	outPath := fs.String("o", "", "output blocks JSON file")
	provider := fs.String("provider", "deepseek", "LLM provider: deepseek, openai, ollama, custom")
	model := fs.String("model", "", "override model name")
	baseURL := fs.String("base-url", "", "custom OpenAI-compatible chat completions URL")
	retries := fs.Int("retries", 2, "validation self-repair retries")
	cf := registerFilterFlags(fs)

	inputPath, flagArgs := splitPositional(args)
	if err := fs.Parse(flagArgs); err != nil {
		os.Exit(2)
	}
	if inputPath == "" && fs.NArg() > 0 {
		inputPath = fs.Arg(0)
	}
	if inputPath == "" {
		fmt.Fprintln(os.Stderr, "error: missing input HAR path")
		os.Exit(2)
	}

	tree, _, err := compileHAR(inputPath, cf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error compiling %s: %v\n", inputPath, err)
		os.Exit(1)
	}

	var buf bytes.Buffer
	if err := htree.Encode(&buf, tree); err != nil {
		fmt.Fprintf(os.Stderr, "error encoding htree: %v\n", err)
		os.Exit(1)
	}

	set, rep, err := blocks.GenerateBlocks(context.Background(), blocks.LLMConfig{
		Provider: *provider,
		BaseURL:  *baseURL,
		Model:    *model,
		Retries:  *retries,
	}, tree, buf.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error generating blocks: %v\n", err)
		os.Exit(1)
	}

	outFile, cleanup, err := openOutput(*outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer cleanup()

	enc := json.NewEncoder(outFile)
	enc.SetIndent("", "  ")
	if err := enc.Encode(set); err != nil {
		fmt.Fprintf(os.Stderr, "error writing blocks json: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stderr, "Har2Tree blocks: %d blocks | valid=%v | coverage=%d/%d (%.0f%%)\n",
		len(set.Blocks), rep.Valid, rep.CoveredNodes, rep.TotalNodes, rep.CoverageRatio*100)
	if !rep.Valid {
		for _, e := range rep.Errors {
			fmt.Fprintf(os.Stderr, "  validation error: %s\n", e)
		}
		os.Exit(1)
	}
}

func runValidate(args []string) {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	harPath := fs.String("har", "", "source .har file")
	irPath := fs.String("ir", "", "pre-compiled .htree.json file")
	cf := registerFilterFlags(fs)

	blocksPath, flagArgs := splitPositional(args)
	if err := fs.Parse(flagArgs); err != nil {
		os.Exit(2)
	}
	if blocksPath == "" && fs.NArg() > 0 {
		blocksPath = fs.Arg(0)
	}
	if blocksPath == "" || (*harPath == "" && *irPath == "") {
		fmt.Fprintln(os.Stderr, "error: usage: har2tree validate <blocks.json> -har <input.har> | -ir <tree.htree.json>")
		os.Exit(2)
	}

	rawBlocks, err := os.ReadFile(blocksPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading %s: %v\n", blocksPath, err)
		os.Exit(1)
	}
	var set blocks.BlockSet
	if err := json.Unmarshal(rawBlocks, &set); err != nil {
		fmt.Fprintf(os.Stderr, "error decoding blocks JSON: %v\n", err)
		os.Exit(1)
	}

	var tree *correlate.Tree
	if *irPath != "" {
		rawIR, err := os.ReadFile(*irPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading %s: %v\n", *irPath, err)
			os.Exit(1)
		}
		var t correlate.Tree
		if err := json.Unmarshal(rawIR, &t); err != nil {
			fmt.Fprintf(os.Stderr, "error decoding IR JSON: %v\n", err)
			os.Exit(1)
		}
		tree = &t
	} else {
		tree, _, err = compileHAR(*harPath, cf)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error compiling %s: %v\n", *harPath, err)
			os.Exit(1)
		}
	}

	rep := blocks.Validate(tree, &set)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	if !rep.Valid {
		os.Exit(1)
	}
}

func openOutput(dest string) (*os.File, func(), error) {
	if dest == "" {
		return os.Stdout, func() {}, nil
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return nil, nil, fmt.Errorf("create output directory: %w", err)
	}
	f, err := os.Create(dest)
	if err != nil {
		return nil, nil, fmt.Errorf("create %s: %w", dest, err)
	}
	return f, func() { _ = f.Close() }, nil
}

func splitPositional(args []string) (string, []string) {
	var pos string
	var flags []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && isValueFlag(a) && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else if pos == "" {
			pos = a
		} else {
			flags = append(flags, a)
		}
	}
	return pos, flags
}

func isValueFlag(a string) bool {
	switch a {
	case "-o", "--o", "-out-dir", "--out-dir", "-format", "--format",
		"-hosts", "--hosts", "-max", "--max", "-js-dir", "--js-dir", "-max-js", "--max-js",
		"-provider", "--provider", "-model", "--model", "-base-url", "--base-url", "-retries", "--retries",
		"-har", "--har", "-ir", "--ir":
		return true
	}
	return false
}
