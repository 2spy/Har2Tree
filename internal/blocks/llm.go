package blocks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/2spy/Har2Tree/internal/correlate"
)

type LLMConfig struct {
	Provider string // "deepseek", "openai", "ollama", or "custom"
	BaseURL  string
	Model    string
	APIKey   string
	Retries  int
	Timeout  time.Duration
}

// ResolveDefaults fills provider defaults (DeepSeek, OpenAI, Ollama) and reads API keys from env.
func ResolveDefaults(cfg LLMConfig) (LLMConfig, error) {
	if cfg.Provider == "" {
		cfg.Provider = "deepseek"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 120 * time.Second
	}
	if cfg.Retries < 0 {
		cfg.Retries = 0
	}

	switch strings.ToLower(cfg.Provider) {
	case "deepseek":
		if cfg.BaseURL == "" {
			cfg.BaseURL = "https://api.deepseek.com/v1/chat/completions"
		}
		if cfg.Model == "" {
			cfg.Model = "deepseek-chat"
		}
		if cfg.APIKey == "" {
			cfg.APIKey = os.Getenv("DEEPSEEK_API_KEY")
		}
		if cfg.APIKey == "" {
			return cfg, fmt.Errorf("missing DEEPSEEK_API_KEY environment variable")
		}
	case "openai":
		if cfg.BaseURL == "" {
			cfg.BaseURL = "https://api.openai.com/v1/chat/completions"
		}
		if cfg.Model == "" {
			cfg.Model = "gpt-4.1-mini"
		}
		if cfg.APIKey == "" {
			cfg.APIKey = os.Getenv("OPENAI_API_KEY")
		}
		if cfg.APIKey == "" {
			return cfg, fmt.Errorf("missing OPENAI_API_KEY environment variable")
		}
	case "ollama":
		if cfg.BaseURL == "" {
			cfg.BaseURL = "http://127.0.0.1:11434/v1/chat/completions"
		}
		if cfg.Model == "" {
			cfg.Model = "qwen2.5-coder:14b"
		}
	case "custom":
		if cfg.BaseURL == "" || cfg.Model == "" {
			return cfg, fmt.Errorf("provider=custom requires -base-url and -model")
		}
	default:
		return cfg, fmt.Errorf("unsupported provider %q (expected deepseek, openai, ollama, or custom)", cfg.Provider)
	}
	return cfg, nil
}

const systemPrompt = `You are a strict HTTP workflow compiler.
Given a compact .htree file compiled from an HTTP capture, decompose the requests into reusable, typed semantic workflow blocks (e.g. auth.login, catalog.check, cart.add, checkout.step, account.profile).

Return ONLY valid JSON matching this exact schema (no markdown fences, no prose):
{
  "version": "hblocks/1",
  "source": "<source filename>",
  "blocks": [
    {
      "name": "domain.action",
      "description": "concise summary of what this block does",
      "refs": ["R1", "R2"],
      "inputs": [{"name": "email", "source": "{{IN:email_1}}"}],
      "outputs": [{"name": "sid", "from": "R1.cookie[sid]"}],
      "generated": [{"target": "R2.hdr.x-request-id", "generator": "uuid4"}],
      "opaques": [{"target": "R2.req.client_sig", "meta": "len=64,charset=hex,H=3.91", "action": "REQUIRES_CLIENT_INSPECTION"}],
      "success": ["R2.status == 200"],
      "errors": {"401": "invalid credentials", "429": "rate limited"}
    }
  ]
}

Hard rules:
1. Only reference node IDs (R1..Rn) that exist in @tree.
2. Only reference {{IN:...}} tags that exist in @inputs.
3. Every item listed in @opaque_summary whose node appears in a block's refs MUST be listed in that block's "opaques" array with the exact same target string. Never omit or invent opaque fields.
4. Every output's "from" must start with a node ID present in that block's "refs".`

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model          string          `json:"model"`
	Messages       []chatMessage   `json:"messages"`
	Temperature    float64         `json:"temperature"`
	ResponseFormat *responseFormat `json:"response_format,omitempty"`
}

type responseFormat struct {
	Type string `json:"type"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// GenerateBlocks calls an OpenAI-compatible endpoint (DeepSeek, OpenAI, Ollama) and runs
// a deterministic validation + self-repair loop against tree.
func GenerateBlocks(ctx context.Context, cfg LLMConfig, tree *correlate.Tree, htreeText string) (*BlockSet, ValidationReport, error) {
	resolved, err := ResolveDefaults(cfg)
	if err != nil {
		return nil, ValidationReport{}, err
	}

	messages := []chatMessage{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: "Decompose this .htree into reusable JSON blocks:\n\n" + htreeText},
	}

	client := &http.Client{Timeout: resolved.Timeout}
	attempts := resolved.Retries + 1

	var lastSet *BlockSet
	var lastRep ValidationReport

	for attempt := 1; attempt <= attempts; attempt++ {
		raw, err := callChatCompletion(ctx, client, resolved, messages)
		if err != nil {
			return nil, ValidationReport{}, fmt.Errorf("llm attempt %d: %w", attempt, err)
		}

		cleaned := stripCodeFences(raw)
		var set BlockSet
		if err := json.Unmarshal([]byte(cleaned), &set); err != nil {
			if attempt == attempts {
				return nil, ValidationReport{}, fmt.Errorf("invalid JSON from model after %d attempts: %w", attempts, err)
			}
			messages = append(messages,
				chatMessage{Role: "assistant", Content: raw},
				chatMessage{Role: "user", Content: fmt.Sprintf("Your output was not valid JSON (%v). Return ONLY valid JSON matching the schema.", err)},
			)
			continue
		}
		if set.Version == "" {
			set.Version = FormatVersion
		}
		if set.Source == "" {
			set.Source = tree.SourceFile
		}

		rep := Validate(tree, &set)
		lastSet = &set
		lastRep = rep
		if rep.Valid {
			return &set, rep, nil
		}
		if attempt == attempts {
			return lastSet, lastRep, nil
		}

		messages = append(messages,
			chatMessage{Role: "assistant", Content: raw},
			chatMessage{
				Role: "user",
				Content: "Deterministic validation failed with these exact errors:\n- " +
					strings.Join(rep.Errors, "\n- ") +
					"\n\nFix every listed error and return ONLY the corrected JSON.",
			},
		)
	}
	return lastSet, lastRep, nil
}

func callChatCompletion(ctx context.Context, client *http.Client, cfg LLMConfig, messages []chatMessage) (string, error) {
	reqBody := chatRequest{
		Model:       cfg.Model,
		Messages:    messages,
		Temperature: 0,
	}
	if strings.ToLower(cfg.Provider) != "ollama" {
		reqBody.ResponseFormat = &responseFormat{Type: "json_object"}
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.BaseURL, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed chatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("decode chat response: %w", err)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return "", fmt.Errorf("api error: %s", parsed.Error.Message)
	}
	if len(parsed.Choices) == 0 {
		return "", fmt.Errorf("empty choices from LLM")
	}
	return parsed.Choices[0].Message.Content, nil
}

func stripCodeFences(s string) string {
	t := strings.TrimSpace(s)
	if strings.HasPrefix(t, "```") {
		if idx := strings.Index(t, "\n"); idx >= 0 {
			t = t[idx+1:]
		}
		if end := strings.LastIndex(t, "```"); end >= 0 {
			t = t[:end]
		}
	}
	return strings.TrimSpace(t)
}
