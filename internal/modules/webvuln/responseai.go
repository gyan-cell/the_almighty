package webvuln

import (
	"context"
	"strings"
	"time"

	"the_almighty/internal/ai"
	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// analyzeResponses passes verbose errors and unusual responses through the LLM
// for security-relevant information extraction. Optional — skipped when AI is
// off or target is local. Never creates findings on LLM output alone; only
// enriches existing info_leak/verbose_error findings with suggested vectors.
func analyzeResponses(ctx context.Context, findings []types.Finding) []types.Finding {
	client := ai.GetClient()
	if !client.IsAvailable() {
		return findings
	}

	for i := range findings {
		f := &findings[i]
		if f.Type != "verbose_error" && f.Type != "info_leak" {
			continue
		}
		body, _ := f.Meta["body"].(string)
		if body == "" {
			if ev, ok := f.Meta["evidence"].(string); ok {
				body = ev
			}
		}
		if len(body) < 80 || isLocalTarget(f.Value) {
			continue
		}
		if _, done := f.Meta["ai_analysis"]; done {
			continue
		}

		insight := aiAnalyzeResponse(ctx, client, f.Value, body)
		if insight == "" {
			continue
		}
		if f.Meta == nil {
			f.Meta = map[string]any{}
		}
		f.Meta["ai_analysis"] = insight
		logger.Info("webvuln: AI response analysis for %s at %s", f.Type, f.Value)
	}
	return findings
}

func aiAnalyzeResponse(ctx context.Context, client *ai.Client, url, body string) string {
	if len(body) > 4000 {
		body = body[:4000]
	}
	prompt := "Authorized penetration test. Analyze this HTTP response body for security-relevant information only.\n" +
		"Report: leaked internals (paths, versions, stack traces), suggested attack vectors, misconfig hints.\n" +
		"Be concise (max 5 bullet points). No markdown headers.\n\n" +
		"URL: " + url + "\n\nResponse body:\n" + body

	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, err := client.Ask(cctx, prompt)
	if err != nil || strings.TrimSpace(out) == "" {
		return ""
	}
	return strings.TrimSpace(out)
}
