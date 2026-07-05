// local_analyze.go — local AI analysis using Ollama.
// Mirrors the Anthropic path with the same anti-hallucination prompt and
// structured output, but uses the locally-running Ollama instance.
// No API keys, no network calls outside localhost.
package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"the_almighty/internal/logger"
)

// ─── Local RAG analysis ───────────────────────────────────────────────────────

const localSystemPrompt = `You are a security analysis assistant.
Analyze the provided reconnaissance findings and return ONLY a JSON array.
Each element must have these exact fields:
  "hypothesis": string  — the vulnerability hypothesis
  "severity": string   — one of: critical, high, medium, low, info
  "evidence": string   — direct reference to the finding(s) that support this
  "confidence": number — between 0.0 and 1.0

Rules:
- Only reason about findings explicitly listed below. Do not add external knowledge.
- If the findings are insufficient to form a hypothesis, output an empty array: []
- Output ONLY valid JSON. No markdown fences, no prose.`

// LocalAnalyzeFindings sends reconnaissance findings to the local Ollama
// instance and returns structured vulnerability hypotheses.
// It is the local equivalent of the Anthropic RAG path.
func LocalAnalyzeFindings(ctx context.Context, target string, docs []Document, query string, topK int) ([]VulnHypothesis, error) {
	if !defaultClient.IsAvailable() {
		return nil, fmt.Errorf("local_analyze: Ollama is not running at %s", defaultClient.baseURL)
	}

	// Retrieve relevant context via TF-IDF
	relevant := Retrieve(query, docs, topK)
	if len(relevant) == 0 {
		logger.Info("local_analyze: no relevant context for query, skipping")
		return nil, nil
	}

	// Build the prompt
	prompt := buildLocalPrompt(target, query, relevant)

	resp, err := defaultClient.Ask(ctx, prompt)
	if err != nil {
		return nil, fmt.Errorf("local_analyze: ollama: %w", err)
	}

	resp = strings.TrimSpace(resp)
	if resp == "" || resp == "[]" {
		return nil, nil
	}

	// Strip <think>...</think> blocks emitted by reasoning models (deepseek-r1, etc.)
	resp = stripThinkBlocks(resp)

	// Strip markdown code fences if present
	resp = stripMarkdown(resp)

	var hyps []VulnHypothesis
	if err := json.Unmarshal([]byte(resp), &hyps); err != nil {
		// Try to extract a JSON array substring
		if extracted := extractJSONArray(resp); extracted != "" {
			if err2 := json.Unmarshal([]byte(extracted), &hyps); err2 != nil {
				logger.Warn("local_analyze: failed to parse LLM output: %v\nOutput: %.200s", err, resp)
				return nil, nil
			}
		} else {
			logger.Warn("local_analyze: no JSON array found in LLM output. %.200s", resp)
			return nil, nil
		}
	}

	// Filter by confidence gate
	const minConfidence = 0.5
	var out []VulnHypothesis
	for _, h := range hyps {
		if h.Confidence >= minConfidence {
			out = append(out, h)
		} else {
			logger.Info("local_analyze: low-confidence hypothesis (%.2f) skipped: %s", h.Confidence, h.Hypothesis)
		}
	}
	return out, nil
}

// ─── Ollama embeddings ────────────────────────────────────────────────────────

// OllamaEmbedModels is the list of embedding models to try, in order of preference.
// These are models specifically designed for embedding (not generation).
var OllamaEmbedModels = []string{
	"nomic-embed-text",
	"mxbai-embed-large",
	"all-minilm",
	"nomic-embed-text:latest",
}

// OllamaEmbedText calls the Ollama /api/embeddings endpoint.
// It auto-selects the first available embedding model.
// Falls back gracefully to nil if no embedding model is installed.
func OllamaEmbedText(ctx context.Context, text string) ([]float32, error) {
	return defaultClient.EmbedText(ctx, text)
}

// ─── Corpus builder ────────────────────────────────────────────────────────────

// BuildDocCorpus converts a slice of any string-representable findings
// into a Document corpus for TF-IDF retrieval.
func BuildDocCorpus(items []struct {
	ID      string
	Content string
	Source  string
}) []Document {
	docs := make([]Document, 0, len(items))
	for _, item := range items {
		docs = append(docs, Document{
			ID:      item.ID,
			Content: item.Content,
			Source:  item.Source,
		})
	}
	return docs
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func buildLocalPrompt(target, query string, relevant []ScoredDocument) string {
	var sb strings.Builder
	sb.WriteString(localSystemPrompt)
	sb.WriteString("\n\n")
	sb.WriteString("## Target\n")
	sb.WriteString(target)
	sb.WriteString("\n\n")
	sb.WriteString("## Reconnaissance Findings\n\n")

	for i, doc := range relevant {
		sb.WriteString(fmt.Sprintf("### Finding %d (relevance: %.2f)\n", i+1, doc.Score))
		sb.WriteString("Source: ")
		sb.WriteString(doc.Source)
		sb.WriteString("\n")
		content := doc.Content
		if len(content) > 500 {
			content = content[:500] + "…"
		}
		sb.WriteString(content)
		sb.WriteString("\n\n")
	}

	sb.WriteString("## Analysis Request\n")
	sb.WriteString(query)
	sb.WriteString("\n\n## Response (JSON array only):\n")
	return sb.String()
}

// stripThinkBlocks removes <think>...</think> reasoning blocks emitted by
// DeepSeek-R1 and other chain-of-thought models.
func stripThinkBlocks(s string) string {
	for {
		start := strings.Index(s, "<think>")
		if start < 0 {
			break
		}
		end := strings.Index(s, "</think>")
		if end < 0 {
			s = s[:start]
			break
		}
		s = s[:start] + s[end+len("</think>"):]
	}
	return strings.TrimSpace(s)
}

// extractJSONArray attempts to extract a [...] block from a larger string.
func extractJSONArray(s string) string {
	start := strings.Index(s, "[")
	if start < 0 {
		return ""
	}
	end := strings.LastIndex(s, "]")
	if end < start {
		return ""
	}
	return s[start : end+1]
}
