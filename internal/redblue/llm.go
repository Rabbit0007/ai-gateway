package redblue

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// LLMConfig holds OpenAI-compatible API credentials (supports DeepSeek, Qwen, GPT, Claude proxies).
type LLMConfig struct {
	BaseURL string `json:"base_url"`
	APIKey  string `json:"api_key"`
	Model   string `json:"model"`
}

// LLMClient wraps an OpenAI-compatible chat completion endpoint for synthesizing narrow virtual patch schemas.
type LLMClient struct {
	mu     sync.RWMutex
	cfg    LLMConfig
	client *http.Client
}

func NewLLMClientFromEnv() *LLMClient {
	base := os.Getenv("OPENAI_BASE_URL")
	if base == "" {
		base = "https://api.openai.com/v1"
	}
	model := os.Getenv("OPENAI_MODEL")
	if model == "" {
		model = "deepseek-chat"
	}
	return &LLMClient{
		cfg: LLMConfig{
			BaseURL: strings.TrimRight(base, "/"),
			APIKey:  os.Getenv("OPENAI_API_KEY"),
			Model:   model,
		},
		client: &http.Client{Timeout: 25 * time.Second},
	}
}

func (c *LLMClient) UpdateConfig(cfg LLMConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cfg.BaseURL != "" {
		c.cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	}
	if cfg.Model != "" {
		c.cfg.Model = cfg.Model
	}
	c.cfg.APIKey = strings.TrimSpace(cfg.APIKey)
}

func (c *LLMClient) GetMaskedConfig() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	hasKey := c.cfg.APIKey != ""
	masked := ""
	if hasKey {
		if len(c.cfg.APIKey) > 8 {
			masked = c.cfg.APIKey[:4] + "****" + c.cfg.APIKey[len(c.cfg.APIKey)-4:]
		} else {
			masked = "****"
		}
	}
	return map[string]any{
		"base_url":   c.cfg.BaseURL,
		"model":      c.cfg.Model,
		"configured": hasKey,
		"masked_key": masked,
	}
}

func (c *LLMClient) IsConfigured() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.APIKey != ""
}

// SuggestAllowedRegex asks the configured LLM to synthesize a positive parameter whitelist regex
// that accepts all observed normal business samples while rejecting boundary violation samples.
func (c *LLMClient) SuggestAllowedRegex(ctx context.Context, endpoint, paramName, category string, normalValues []string, rejectNote string) (string, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if cfg.APIKey == "" {
		return "", fmt.Errorf("llm api key not configured")
	}

	prompt := fmt.Sprintf(
		"You are a defensive Web Virtual-Patch engineer. Endpoint: %s, parameter: %s, issue category: %s.\n"+
			"Normal business parameter examples that MUST match (0%% false positives, support UTF-8 if present): %v.\n"+
			"Previous rejection feedback (if any): %s.\n"+
			"Return ONLY a JSON object {\"allowed_regex\": \"^...$\"} compatible with Go RE2 regexp syntax.",
		endpoint, paramName, category, normalValues, rejectNote,
	)

	reqBody := map[string]any{
		"model":       cfg.Model,
		"temperature": 0.1,
		"messages": []map[string]string{
			{"role": "system", "content": "Output valid JSON only with key allowed_regex using Go RE2 syntax."},
			{"role": "user", "content": prompt},
		},
	}
	payload, _ := json.Marshal(reqBody)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.BaseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.APIKey)

	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("llm status %d", resp.StatusCode)
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Choices) == 0 {
		return "", fmt.Errorf("invalid llm response")
	}

	content := strings.TrimSpace(parsed.Choices[0].Message.Content)
	content = strings.TrimPrefix(content, "```json")
	content = strings.TrimPrefix(content, "```")
	content = strings.TrimSuffix(content, "```")

	var out struct {
		AllowedRegex string `json:"allowed_regex"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(content)), &out); err != nil || out.AllowedRegex == "" {
		return "", fmt.Errorf("could not parse allowed_regex")
	}
	return out.AllowedRegex, nil
}
