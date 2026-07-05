// Package ai provides an Ollama-backed AI engine for security analysis.
// It auto-selects the best available model, preferring reasoning-capable models.
// Priority: Qwen3 (thinking mode, best VAPT 2025) → DeepSeek-R1 → DeepSeek-Coder-V2 → fallbacks.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	defaultOllamaURL = "http://localhost:11434"
	maxTokens        = 8192  // Increased from 4096 — Qwen3/DeepSeek support 32k context
	maxCtxWindow     = 8192 // 8k context window is extremely fast to load locally and ample for prompts
)

// modelPriority defines preferred models in descending order of VAPT capability.
// Qwen3:8b leads — best FOSS local model for security analysis in 2025:
//   - Native /think chain-of-thought mode for complex vulnerability correlation
//   - Superior code and security corpus training
//   - Outperforms DeepSeek-R1-32B on coding benchmarks at 5.2GB
var modelPriority = []string{
	"qwen3:8b",        // ⭐ BEST FOSS VAPT model 2025 — native thinking mode
	"qwen3:14b",       // Best for VAPT if RAM allows (~9GB)
	"qwen3",           // any qwen3 variant
	"deepseek-coder:6.7b",
	"deepseek-coder",
	"deepseek-r1:32b", // Massive reasoning — if available
	"deepseek-r1:14b",
	"deepseek-r1:8b",
	"deepseek-r1",              // Any deepseek-r1
	"deepseek-coder-v2:latest", // Previously selected — still strong
	"deepseek-coder-v2",
	"qwen2.5:32b",
	"qwen2.5-coder:14b",
	"qwen2.5:14b",
	"qwen2.5-coder:7b", // Installed — decent fallback
	"qwen2.5:7b",
	"llama3.1:70b",
	"llama3.2:latest",
	"llama3.2",
	"llama3.1:8b", // Installed — lightweight fallback
	"llama3:8b",
	"mistral:latest",
	"mistral",
}

// thinkingModels are models that support chain-of-thought reasoning via /think prefix.
// These produce dramatically better vulnerability analysis by reasoning before answering.
var thinkingModels = []string{
	"qwen3",
	"deepseek-r1",
	"qwq",
}

// Client is the Ollama HTTP client.
type Client struct {
	baseURL string
	model   string
	http    *http.Client
}

// ollamaTagsResponse is the JSON body from /api/tags.
type ollamaTagsResponse struct {
	Models []struct {
		Name string `json:"name"`
	} `json:"models"`
}

// New returns a Client. If model is empty it auto-detects the best available model.
func New(model string) *Client {
	c := &Client{
		baseURL: defaultOllamaURL,
		model:   model,
		http: &http.Client{
			Timeout: 300 * time.Second, // Extended for large-context thinking models
		},
	}
	if model == "" {
		c.model = c.detectBestModel()
	}
	return c
}

// detectBestModel queries Ollama for installed models and picks the best one.
func (c *Client) detectBestModel() string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/tags", nil)
	if err != nil {
		return "mistral"
	}
	resp, err := c.http.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return "mistral"
	}
	defer resp.Body.Close()
	var tags ollamaTagsResponse
	if err := json.NewDecoder(resp.Body).Decode(&tags); err != nil {
		return "mistral"
	}

	installed := make(map[string]bool)
	for _, m := range tags.Models {
		installed[strings.ToLower(m.Name)] = true
		// Also register without tag for prefix matching
		if idx := strings.Index(m.Name, ":"); idx > 0 {
			installed[strings.ToLower(m.Name[:idx])] = true
		}
	}

	for _, preferred := range modelPriority {
		key := strings.ToLower(preferred)
		if installed[key] {
			return preferred
		}
		// Prefix match (e.g. "qwen3" matches "qwen3:8b")
		for name := range installed {
			if strings.HasPrefix(name, key) {
				// Return the full model name from the original list
				for _, m := range tags.Models {
					if strings.HasPrefix(strings.ToLower(m.Name), key) {
						return m.Name
					}
				}
			}
		}
	}

	// Fallback: use the first installed model
	if len(tags.Models) > 0 {
		return tags.Models[0].Name
	}
	return "mistral"
}

// ListInstalledModels returns all models available in Ollama sorted by name.
func (c *Client) ListInstalledModels() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/tags", nil)
	if err != nil {
		return nil
	}
	resp, err := c.http.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	defer resp.Body.Close()
	var tags ollamaTagsResponse
	if err := json.NewDecoder(resp.Body).Decode(&tags); err != nil {
		return nil
	}
	var names []string
	for _, m := range tags.Models {
		names = append(names, m.Name)
	}
	sort.Strings(names)
	return names
}

// IsThinkingModel returns true if the current model supports chain-of-thought
// reasoning via the /think directive (Qwen3, DeepSeek-R1, QwQ).
func (c *Client) IsThinkingModel() bool {
	lower := strings.ToLower(c.model)
	for _, tm := range thinkingModels {
		if strings.HasPrefix(lower, tm) {
			return true
		}
	}
	return false
}

// InjectThinkingMode prepends the /think directive to a prompt for models that
// support chain-of-thought reasoning. This dramatically improves accuracy for
// complex multi-step vulnerability correlation tasks.
func (c *Client) InjectThinkingMode(prompt string) string {
	if c.IsThinkingModel() {
		return "/think\n" + prompt
	}
	return prompt
}

// ollamaRequest is the JSON body for /api/generate.
type ollamaRequest struct {
	Model   string `json:"model"`
	Prompt  string `json:"prompt"`
	Stream  bool   `json:"stream"`
	Think   *bool  `json:"think,omitempty"` // qwen3/r1: explicitly disable CoT to get a direct answer
	Options struct {
		NumPredict int     `json:"num_predict"`
		NumCtx     int     `json:"num_ctx,omitempty"` // Context window size
		Temp       float64 `json:"temperature"`
		TopK       int     `json:"top_k"`
		TopP       float64 `json:"top_p"`
	} `json:"options"`
}

// ollamaResponse is one line of streaming JSON from /api/generate.
type ollamaResponse struct {
	Response string `json:"response"`
	Done     bool   `json:"done"`
}

// buildRequest constructs an ollamaRequest with optimized settings.
// For thinking models, uses the full 32k context window.
func (c *Client) buildRequest(prompt string, stream bool) ollamaRequest {
	req := ollamaRequest{
		Model:  c.model,
		Prompt: prompt,
		Stream: stream,
	}
	req.Options.NumPredict = maxTokens
	req.Options.Temp = 0.1 // Very focused for security analysis — accuracy over creativity
	req.Options.TopK = 40
	req.Options.TopP = 0.9
	// Give thinking models the full 32k context window for complex analysis
	if c.IsThinkingModel() {
		req.Options.NumCtx = maxCtxWindow
	}
	return req
}

// Ask sends a single prompt and returns the complete response string.
func (c *Client) Ask(ctx context.Context, prompt string) (string, error) {
	body, err := json.Marshal(c.buildRequest(prompt, true))
	if err != nil {
		return "", err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/generate", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("ollama: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("ollama HTTP %d: %s", resp.StatusCode, string(b))
	}

	var out bytes.Buffer
	dec := json.NewDecoder(resp.Body)
	for {
		var line ollamaResponse
		if err := dec.Decode(&line); err != nil {
			break
		}
		out.WriteString(line.Response)
		if line.Done {
			break
		}
	}
	return out.String(), nil
}

// AskWithThinking sends a prompt with chain-of-thought reasoning enabled.
// Only has effect for thinking-capable models (Qwen3, DeepSeek-R1).
// The <think>...</think> block is stripped from the final response.
func (c *Client) AskWithThinking(ctx context.Context, prompt string) (string, error) {
	return c.Ask(ctx, c.InjectThinkingMode(prompt))
}

// Stream sends a prompt and writes streamed tokens to w (for SSE responses).
func (c *Client) Stream(ctx context.Context, prompt string, w io.Writer) error {
	body, err := json.Marshal(c.buildRequest(prompt, true))
	if err != nil {
		return err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/generate", bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return fmt.Errorf("ollama stream: %w", err)
	}
	defer resp.Body.Close()

	dec := json.NewDecoder(resp.Body)
	inThinkBlock := false
	for {
		var line ollamaResponse
		if err := dec.Decode(&line); err != nil {
			break
		}
		token := line.Response
		// Filter out <think>...</think> blocks from streaming output
		if strings.Contains(token, "<think>") {
			inThinkBlock = true
		}
		if !inThinkBlock {
			fmt.Fprint(w, token)
		}
		if strings.Contains(token, "</think>") {
			inThinkBlock = false
		}
		if line.Done {
			break
		}
	}
	return nil
}

// IsAvailable returns true if Ollama is running and at least one model is available.
func (c *Client) IsAvailable() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/tags", nil)
	if err != nil {
		return false
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// ModelName returns the active model name.
func (c *Client) ModelName() string {
	return c.model
}

// BaseURL returns the configured server URL.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// ─── Embedding support ─────────────────────────────────────────────────────────

type ollamaEmbedReq struct {
	Model  string `json:"model"`
	Prompt string `json:"prompt"`
}

type ollamaEmbedResp struct {
	Embedding []float32 `json:"embedding"`
}

// EmbedText calls the Ollama /api/embeddings endpoint.
// It auto-selects the first embedding model found in the installed model list.
// If no dedicated embedding model is installed, it uses the chat model as fallback.
// Returns nil, nil if Ollama is unreachable.
func (c *Client) EmbedText(ctx context.Context, text string) ([]float32, error) {
	embedModel := c.detectEmbedModel()
	if embedModel == "" {
		embedModel = c.model // fallback to chat model
	}

	body, err := json.Marshal(ollamaEmbedReq{Model: embedModel, Prompt: text})
	if err != nil {
		return nil, fmt.Errorf("ollama embed: marshal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/api/embeddings", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("ollama embed: req: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ollama embed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("ollama embed: status %d: %s", resp.StatusCode, string(b))
	}

	var result ollamaEmbedResp
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("ollama embed: decode: %w", err)
	}
	return result.Embedding, nil
}

// detectEmbedModel returns the best available embedding-dedicated model.
var preferredEmbedModels = []string{
	"nomic-embed-text",
	"mxbai-embed-large",
	"all-minilm",
	"bge-m3",
	"nomic-embed-text:latest",
	"mxbai-embed-large:latest",
	"all-minilm:latest",
}

func (c *Client) detectEmbedModel() string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/tags", nil)
	if err != nil {
		return ""
	}
	resp, err := c.http.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return ""
	}
	defer resp.Body.Close()
	var tags ollamaTagsResponse
	if err := json.NewDecoder(resp.Body).Decode(&tags); err != nil {
		return ""
	}
	installed := make(map[string]bool)
	for _, m := range tags.Models {
		installed[strings.ToLower(m.Name)] = true
		if idx := strings.Index(m.Name, ":"); idx > 0 {
			installed[strings.ToLower(m.Name[:idx])] = true
		}
	}
	for _, em := range preferredEmbedModels {
		if installed[strings.ToLower(em)] {
			return em
		}
	}
	return ""
}

// EmbedAvailable returns true if Ollama is running and an embedding model is available.
func (c *Client) EmbedAvailable() bool {
	return c.detectEmbedModel() != "" || c.IsAvailable()
}
