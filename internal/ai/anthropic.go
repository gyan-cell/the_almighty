// Anthropic Messages API client.
// Endpoint: POST https://api.anthropic.com/v1/messages
// Model: claude-sonnet-4-20250514
// Uses raw net/http. No external SDK.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const (
	anthropicEndpoint = "https://api.anthropic.com/v1/messages"
	anthropicVersion  = "2023-06-01"
	anthropicModel    = "claude-sonnet-4-20250514"

	// Anti-hallucination system prompt — injected on every call.
	ragSystemPrompt = `You are a security analysis assistant integrated into an automated recon pipeline.
You must ONLY reason using the context provided below. 
If the context does not contain enough information to answer, respond with exactly: INSUFFICIENT CONTEXT
Do not use any knowledge not present in the provided context chunks.
Do not speculate, infer beyond the evidence, or draw on training data outside the provided context.
Your task is to identify likely vulnerability hypotheses based solely on the provided findings.
Return a JSON array of objects, each with fields:
  "hypothesis": string — the vulnerability hypothesis
  "severity": string — one of: critical, high, medium, low
  "evidence": string — direct quote or reference from the context
  "confidence": number — 0.0 to 1.0

Output ONLY valid JSON. No markdown, no prose outside the array.`
)

var anthropicHTTPClient = &http.Client{Timeout: 90 * time.Second}

// AnthropicMessage is one message in the Messages API.
type AnthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicRequest struct {
	Model     string             `json:"model"`
	MaxTokens int                `json:"max_tokens"`
	System    string             `json:"system"`
	Messages  []AnthropicMessage `json:"messages"`
}

// AnthropicResponse is the parsed Messages API response.
type AnthropicResponse struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Model      string `json:"model"`
	StopReason string `json:"stop_reason"`
	Usage      struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

type anthropicErrorResp struct {
	Type  string `json:"type"`
	Error struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

// CallAnthropic sends messages to the Anthropic Messages API.
// Returns an error if ANTHROPIC_API_KEY is not set.
func CallAnthropic(ctx context.Context, messages []AnthropicMessage) (*AnthropicResponse, error) {
	apiKey := os.Getenv("ANTHROPIC_API_KEY")
	if apiKey == "" {
		return nil, fmt.Errorf("anthropic: ANTHROPIC_API_KEY not set")
	}

	reqBody := anthropicRequest{
		Model:     anthropicModel,
		MaxTokens: 2048,
		System:    ragSystemPrompt,
		Messages:  messages,
	}
	data, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("anthropic: marshal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, anthropicEndpoint, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("anthropic: create req: %w", err)
	}
	req.Header.Set("x-api-key", apiKey)
	req.Header.Set("anthropic-version", anthropicVersion)
	req.Header.Set("Content-Type", "application/json")

	resp, err := anthropicHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("anthropic: request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		var e anthropicErrorResp
		_ = json.Unmarshal(body, &e)
		return nil, fmt.Errorf("anthropic: status %d: %s — %s",
			resp.StatusCode, e.Error.Type, e.Error.Message)
	}

	var result AnthropicResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("anthropic: decode: %w", err)
	}
	return &result, nil
}

// AnthropicAvailable returns true if ANTHROPIC_API_KEY is configured.
func AnthropicAvailable() bool {
	return os.Getenv("ANTHROPIC_API_KEY") != ""
}

// VulnHypothesis is one item from the LLM's JSON array output.
type VulnHypothesis struct {
	Hypothesis string  `json:"hypothesis"`
	Severity   string  `json:"severity"`
	Evidence   string  `json:"evidence"`
	Confidence float64 `json:"confidence"`
}

// ParseHypotheses parses the LLM response text into structured hypotheses.
func ParseHypotheses(text string) ([]VulnHypothesis, bool) {
	if text == "INSUFFICIENT CONTEXT" {
		return nil, false
	}
	// Strip markdown code fences if present
	text = stripMarkdown(text)
	var hyps []VulnHypothesis
	if err := json.Unmarshal([]byte(text), &hyps); err != nil {
		return nil, false
	}
	return hyps, true
}

func stripMarkdown(s string) string {
	s = bytes.NewBuffer([]byte(s)).String()
	// Remove ```json ... ``` wrappers
	if idx := indexOf(s, "```"); idx >= 0 {
		s = s[idx+3:]
		if s2 := indexOf(s, "json"); s2 == 0 {
			s = s[4:]
		}
	}
	if idx := indexOf(s, "```"); idx >= 0 {
		s = s[:idx]
	}
	return s
}

func indexOf(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
