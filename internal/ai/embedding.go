// Package ai — embedding abstraction.
// Priority: Ollama local embedding model → OpenAI text-embedding-3-small
// Use EmbedText() which auto-selects based on what's available.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"
)

const (
	openAIEmbeddingEndpoint = "https://api.openai.com/v1/embeddings"
	openAIEmbeddingModel    = "text-embedding-3-small"
)

var embeddingHTTPClient = &http.Client{Timeout: 30 * time.Second}

// EmbedText returns a float32 embedding vector for text.
// Selection order:
//  1. Ollama local embedding model (nomic-embed-text, mxbai-embed-large, all-minilm…)
//  2. OpenAI text-embedding-3-small (requires OPENAI_API_KEY)
//
// Returns an error only if both are unavailable.
func EmbedText(ctx context.Context, text string) ([]float32, error) {
	// 1. Try local Ollama embedding
	if defaultClient.IsAvailable() {
		vec, err := defaultClient.EmbedText(ctx, text)
		if err == nil && len(vec) > 0 {
			return vec, nil
		}
		// Ollama available but embedding failed — fall through to OpenAI
	}

	// 2. Try OpenAI
	if apiKey := os.Getenv("OPENAI_API_KEY"); apiKey != "" {
		return openAIEmbed(ctx, text, apiKey)
	}

	return nil, fmt.Errorf("embedding: no embedding backend available (Ollama not running, OPENAI_API_KEY not set)")
}

// EmbeddingAvailable returns true if any embedding backend is configured.
func EmbeddingAvailable() bool {
	if defaultClient.IsAvailable() {
		return true
	}
	return os.Getenv("OPENAI_API_KEY") != ""
}

// openAIEmbed calls OpenAI's embedding API.
func openAIEmbed(ctx context.Context, text, apiKey string) ([]float32, error) {
	body, err := json.Marshal(map[string]string{
		"model": openAIEmbeddingModel,
		"input": text,
	})
	if err != nil {
		return nil, fmt.Errorf("openai embed: marshal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, openAIEmbeddingEndpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("openai embed: req: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := embeddingHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("openai embed: request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct{ Message string } `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&e)
		return nil, fmt.Errorf("openai embed: status %d: %s", resp.StatusCode, e.Error.Message)
	}

	var result struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("openai embed: decode: %w", err)
	}
	if len(result.Data) == 0 {
		return nil, fmt.Errorf("openai embed: empty response")
	}
	return result.Data[0].Embedding, nil
}
