package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"the_almighty/internal/logger"
)

// Default singleton client — lazily initialized with auto model detection.
var defaultClient *Client

func init() {
	defaultClient = New("") // Empty string triggers auto-detection
}

// GetClient returns the package-level client.
func GetClient() *Client {
	return defaultClient
}

// SetModel overrides the model used by the default client.
func SetModel(model string) {
	if model == "" {
		defaultClient = New("") // Re-auto-detect
	} else {
		defaultClient = New(model)
	}
}

// SetOllama overrides both the Ollama server URL and model.
// Either parameter may be empty — empty string keeps the default.
func SetOllama(baseURL, model string) {
	c := New(model) // auto-detect if model is ""
	if baseURL != "" {
		c.baseURL = baseURL
	}
	defaultClient = c
}

// ─── JS Findings Summary (kept for AnalyzeRawJS) ──────────────────────────────

// JSFindingSummary is a simplified view of a JS finding passed to the AI.
type JSFindingSummary struct {
	Type            string `json:"type"`
	Value           string `json:"value"`
	File            string `json:"file"`
	ContextEndpoint string `json:"context_endpoint,omitempty"`
}

// ─── Consolidated Job Analysis ────────────────────────────────────────────────

// SecretContext carries a credential and its endpoint context for AI analysis.
type SecretContext struct {
	Type     string `json:"type"`
	Value    string `json:"value"`
	File     string `json:"file"`
	Endpoint string `json:"endpoint,omitempty"`
}

// AnalyzeJobFindings is the SINGLE consolidated AI analysis for an entire scan.
// Uses thinking mode for Qwen3/DeepSeek-R1 to deeply reason about attack chains
// before producing structured JSON output.
func AnalyzeJobFindings(
	ctx context.Context,
	target string,
	observations []ObsSummary,
	secrets []SecretContext,
	endpoints []string,
	fuzzHits []string,
	nucleiHits []NucleiHit,
) *JobAnalysis {
	if !defaultClient.IsAvailable() {
		return nil
	}

	var sb strings.Builder
	sb.WriteString("You are an elite penetration tester and bug bounty hunter with 15 years experience. ")
	sb.WriteString("Analyze the following reconnaissance data for target: **")
	sb.WriteString(target)
	sb.WriteString("**\n\n")

	// Secrets with endpoint context — highest priority for the AI
	if len(secrets) > 0 {
		sb.WriteString("## EXPOSED CREDENTIALS (CRITICAL — VERIFY THESE FIRST)\n")
		for i, s := range secrets {
			if i >= 150 {
				sb.WriteString(fmt.Sprintf("... and %d more secrets\n", len(secrets)-150))
				break
			}
			sb.WriteString(fmt.Sprintf("- [%s] `%s`", s.Type, s.Value))
			if s.Endpoint != "" {
				sb.WriteString(fmt.Sprintf(" — found near endpoint: `%s`", s.Endpoint))
			}
			sb.WriteString(fmt.Sprintf(" (in file: %s)\n", s.File))
		}
		sb.WriteString("\n")
	}

	// Nuclei confirmed findings — with evidence
	if len(nucleiHits) > 0 {
		sb.WriteString("## NUCLEI CONFIRMED VULNERABILITIES\n")
		for i, h := range nucleiHits {
			if i >= 150 {
				break
			}
			sb.WriteString(fmt.Sprintf("- [%s] %s → %s\n", strings.ToUpper(h.Severity), h.Description, h.URL))
			if h.TemplateID != "" {
				sb.WriteString(fmt.Sprintf("  Template: %s\n", h.TemplateID))
			}
			if len(h.ExtractedResults) > 0 {
				sb.WriteString(fmt.Sprintf("  Extracted: %s\n", strings.Join(h.ExtractedResults, ", ")))
			}
		}
		sb.WriteString("\n")
	}

	// Top observations
	if len(observations) > 0 {
		sb.WriteString("## TOP RULE-BASED OBSERVATIONS\n")
		for i, o := range observations {
			if i >= 150 {
				break
			}
			sb.WriteString(fmt.Sprintf("- [%s] %s (asset: %s)\n", strings.ToUpper(o.Severity), o.Title, o.Asset))
			if o.Why != "" {
				sb.WriteString(fmt.Sprintf("  Reason: %s\n", o.Why))
			}
		}
		sb.WriteString("\n")
	}

	// Interesting endpoints
	if len(endpoints) > 0 {
		sb.WriteString("## DISCOVERED API ENDPOINTS\n")
		interesting := filterInterestingEndpoints(endpoints, 150)
		for _, ep := range interesting {
			sb.WriteString(fmt.Sprintf("- %s\n", ep))
		}
		sb.WriteString("\n")
	}

	// Fuzz hits
	if len(fuzzHits) > 0 {
		sb.WriteString("## FUZZER HITS (ACCESSIBLE PATHS)\n")
		for i, h := range fuzzHits {
			if i >= 150 {
				break
			}
			sb.WriteString(fmt.Sprintf("- %s\n", h))
		}
		sb.WriteString("\n")
	}

	// Dynamic SearXNG Threat Intel Integration
	var threatIntelQuery string
	if len(nucleiHits) > 0 {
		firstHit := nucleiHits[0]
		if firstHit.TemplateID != "" {
			threatIntelQuery = fmt.Sprintf("exploit proof of concept %s vulnerability bug bounty CVE", firstHit.TemplateID)
		} else {
			threatIntelQuery = fmt.Sprintf("exploit proof of concept for %s vulnerability bug bounty", firstHit.Description)
		}
	} else if len(secrets) > 0 {
		firstSec := secrets[0]
		threatIntelQuery = fmt.Sprintf("impact of exposed %s bug bounty report exploitation", firstSec.Type)
	}

	if threatIntelQuery != "" {
		logger.Info("ai: querying SearXNG for threat intel: %s", threatIntelQuery)
		// Set a strict 4-second timeout for the threat intel web query to keep the AI engine fast
		searchCtx, searchCancel := context.WithTimeout(ctx, 4*time.Second)
		searchRes, err := SearchWeb(searchCtx, threatIntelQuery, 1)
		searchCancel()
		if err == nil && searchRes != "" {
			sb.WriteString("## EXTERNAL THREAT INTELLIGENCE (SEARXNG)\n")
			sb.WriteString("Use this to enrich PoC commands and severity assessments.\n")
			sb.WriteString(searchRes)
			sb.WriteString("\n")
		}
	}

	sb.WriteString(`## YOUR TASK
Produce a JSON object with this EXACT structure (no markdown, no code blocks, ONLY raw JSON):
{
  "attack_chains": [
    {
      "title": "concise chain name",
      "steps": ["step 1: ...", "step 2: ...", "step 3: ..."],
      "assets": ["url or file involved"],
      "severity": "critical|high|medium",
      "impact": "what attacker achieves"
    }
  ],
  "endpoint_vulnerabilities": [
    {
      "endpoint": "exact url or path",
      "vulnerabilities": ["vuln 1", "vuln 2"],
      "exposed_data": ["data 1", "data 2"]
    }
  ],
  "exploit_pocs": [
    {
      "title": "short poc name",
      "finding_ref": "attack chain title or nuclei finding it exploits",
      "tool": "curl|python|bash|nuclei",
      "command": "exact runnable command or script",
      "description": "what this PoC demonstrates",
      "severity": "critical|high|medium"
    }
  ],
  "owasp_mapping": [
    {
      "category": "A01:2021 – Broken Access Control",
      "finding_refs": ["finding title 1", "finding title 2"],
      "cvss_score": 8.1,
      "remediation": "specific fix recommendation"
    }
  ],
  "manual_checklist": [
    {
      "priority": 1,
      "category": "auth|injection|logic|exposure|config",
      "description": "what to test",
      "target": "specific URL or endpoint",
      "method": "GET|POST|etc",
      "notes": "payload hints, edge cases",
      "done": false
    }
  ],
  "top_target": "the single most exploitable URL/file right now",
  "false_positives": ["observation titles that are likely false positives"],
  "key_insight": "one sentence capturing the most dangerous finding",
  "overall_risk": 1-10,
  "risk_justification": "brief explanation of the risk score",
  "executive_summary": "A comprehensive 2-3 paragraph markdown summary. Synthesize all findings into a cohesive narrative. Be highly detailed and specific."
}

Rules:
- Identify up to 3 attack chains that CHAIN findings across modules
- exploit_pocs: generate 2-3 working PoC commands (curl, python requests, or nuclei) for the top findings. Use exact URLs from the data. Include actual credential values if found.
- owasp_mapping: map every attack chain and nuclei finding to the correct OWASP Top 10 2021 category
- manual_checklist: produce 5-8 prioritized test cases with specific endpoints and payload hints
- overall_risk 8-10 only if there are confirmed credentials or critical nuclei hits
- Output ONLY valid JSON, nothing else`)

	// Use thinking mode for complex security reasoning (Qwen3, DeepSeek-R1)
	prompt := defaultClient.InjectThinkingMode(sb.String())
	resp, err := defaultClient.Ask(ctx, prompt)
	if err != nil {
		return nil
	}

	// Strip think blocks before JSON extraction
	resp = stripThinkBlocks(resp)

	// Extract JSON from response (model may wrap in markdown)
	jsonStr := extractJSON(resp)
	if jsonStr == "" {
		return nil
	}

	var analysis JobAnalysis
	if err := json.Unmarshal([]byte(jsonStr), &analysis); err != nil {
		return nil
	}
	analysis.Model = defaultClient.ModelName()
	return &analysis
}

// NucleiHit is an enriched nuclei finding passed to the AI.
// Contains more context than a plain string for better AI reasoning.
type NucleiHit struct {
	TemplateID       string   `json:"template_id"`
	Description      string   `json:"description"`
	Severity         string   `json:"severity"`
	URL              string   `json:"url"`
	ExtractedResults []string `json:"extracted_results,omitempty"`
}

// ObsSummary is a minimal view of an observation for the consolidated AI analysis.
type ObsSummary struct {
	Title    string
	Asset    string
	Severity string
	Why      string
}

// filterInterestingEndpoints picks endpoints with API patterns first.
func filterInterestingEndpoints(endpoints []string, max int) []string {
	priority := []string{"/api/", "/v1/", "/v2/", "/admin/", "/auth/", "/user/", "/graphql", "/internal/", "/debug", "/.env", "/.git", "/swagger", "/actuator", "/login", "/reset", "/upload", "/webhook"}
	seen := map[string]bool{}
	var out []string

	// Priority pass
	for _, ep := range endpoints {
		if len(out) >= max {
			break
		}
		low := strings.ToLower(ep)
		for _, p := range priority {
			if strings.Contains(low, p) && !seen[ep] {
				seen[ep] = true
				out = append(out, ep)
				break
			}
		}
	}
	// Fill remainder
	for _, ep := range endpoints {
		if len(out) >= max {
			break
		}
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	return out
}

// ─── Raw JS Deep Analysis (gated on secrets found) ────────────────────────────

// AnalyzeRawJS performs deep per-file JS analysis.
// ONLY called when the file already has at least one confirmed secret (confidence gate).
func AnalyzeRawJS(ctx context.Context, target string, filename string, content string, rollingContext string) []AIInsight {
	if !defaultClient.IsAvailable() {
		return nil
	}

	const maxLen = 20000
	if len(content) > maxLen {
		content = content[:maxLen] + "\n... (truncated)"
	}

	// Inject line numbers into the content so the AI can reference them
	lines := strings.Split(content, "\n")
	var contentWithLines strings.Builder
	for i, l := range lines {
		contentWithLines.WriteString(fmt.Sprintf("%d: %s\n", i+1, l))
	}

	var sb strings.Builder
	sb.WriteString("You are a senior bug bounty hunter examining raw JS source code from target: ")
	sb.WriteString(target)
	if rollingContext != "" {
		sb.WriteString("\n\nPREVIOUSLY DISCOVERED CONTEXT (chain attacks against this):\n")
		sb.WriteString(rollingContext)
	}
	sb.WriteString("\n\nFile: " + filename + "\n")
	sb.WriteString("=== JS SOURCE (WITH LINE NUMBERS) ===\n")
	sb.WriteString(contentWithLines.String())
	sb.WriteString(`
=================
This file already contains confirmed secrets. Find what ELSE is in here:
1. Additional hardcoded credentials or tokens
2. Hidden API endpoints and their authentication patterns
3. Business logic flaws (admin checks, role bypasses, debug flags)
4. Anything that chains with the credentials already found

CRITICAL INSTRUCTION: When reporting a finding, your "reasoning" MUST explicitly state the exact value/credential found and the exact line number where it exists in the source provided (e.g., 'Found hardcoded token "XYZ123" at line 42').

Return a JSON array of up to 3 findings (ONLY raw JSON array):
[{"title":"...","confidence_score":0-100,"reasoning":"...","assets":["` + filename + `"],"suggested_tests":["..."],"severity":"critical|high|medium","category":"secret|idor|hidden_api|logic_flaw"}]
Output ONLY the JSON array.`)

	resp, err := defaultClient.AskWithThinking(ctx, sb.String())
	if err != nil {
		return nil
	}
	resp = stripThinkBlocks(resp)
	return parseInsightsFromResponse(resp)
}

// ─── API Endpoint Analysis ─────────────────────────────────────────────────────

// AnalyzeAPIEndpoints identifies the most dangerous endpoints from a list.
func AnalyzeAPIEndpoints(ctx context.Context, target string, endpoints []string) []AIInsight {
	if !defaultClient.IsAvailable() {
		return nil
	}
	if len(endpoints) == 0 {
		return nil
	}

	limit := 100
	if len(endpoints) < limit {
		limit = len(endpoints)
	}

	var sb strings.Builder
	sb.WriteString("You are a senior bug bounty hunter. Target: ")
	sb.WriteString(target)
	sb.WriteString("\n\nAPI endpoints discovered:\n")
	for i, ep := range endpoints[:limit] {
		sb.WriteString(fmt.Sprintf("[%d] %s\n", i+1, ep))
	}
	sb.WriteString(`
Identify up to 3 endpoints that are prime targets for IDOR, BOLA, or broken access control.
Focus on: numeric IDs, /admin/, /internal/, /user/, /account/, /order/ patterns.
Return ONLY a JSON array:
[{"title":"...","confidence_score":0-100,"reasoning":"...","assets":["ENDPOINT_URL"],"suggested_tests":["..."],"severity":"high|medium","category":"hidden_api|idor"}]`)

	resp, err := defaultClient.AskWithThinking(ctx, sb.String())
	if err != nil {
		return nil
	}
	resp = stripThinkBlocks(resp)
	return parseInsightsFromResponse(resp)
}

// ─── Nuclei Tag Suggestion ─────────────────────────────────────────────────────

// SuggestNucleiTags asks the AI what Nuclei template tags to run given context.
func SuggestNucleiTags(ctx context.Context, jsFindings []string, fuzzHits []string) []string {
	if !defaultClient.IsAvailable() || (len(jsFindings) == 0 && len(fuzzHits) == 0) {
		return nil
	}

	prompt := fmt.Sprintf(`You are a bug bounty automation engineer.
Given these reconnaissance findings, suggest the best Nuclei template tags to run.

JS Findings (types): %s
Fuzz Hits (paths): %s

Return a JSON array of Nuclei tag strings ONLY. Example: ["panel","admin","ssrf","cors"]
Choose from: panel, admin, login, redirect, cors, graphql, api, token, jwt, exposure, misconfig, sqli, xss, ssrf, lfi, takeover, cve, default-login, debug, rce, idor, xxe, ssti, upload, deserialize, log4j
Output ONLY the JSON array.`,
		strings.Join(jsFindings, ", "),
		strings.Join(fuzzHits, ", "))

	resp, err := defaultClient.Ask(ctx, prompt)
	if err != nil {
		return nil
	}
	resp = stripThinkBlocks(resp)

	start := strings.Index(resp, "[")
	end := strings.LastIndex(resp, "]")
	if start < 0 || end < 0 || end <= start {
		return nil
	}
	var tags []string
	if err := json.Unmarshal([]byte(resp[start:end+1]), &tags); err != nil {
		return nil
	}
	return tags
}

// ─── RAG Chat Helpers ─────────────────────────────────────────────────────────

// parseInsightsFromResponse extracts AIInsight objects from a raw AI response.
func parseInsightsFromResponse(resp string) []AIInsight {
	jsonStr := extractJSON(resp)
	if jsonStr == "" {
		return nil
	}
	// Ensure it's an array
	if !strings.HasPrefix(strings.TrimSpace(jsonStr), "[") {
		jsonStr = "[" + jsonStr + "]"
	}
	var insights []AIInsight
	if err := json.Unmarshal([]byte(jsonStr), &insights); err != nil {
		return nil
	}
	return insights
}

// extractJSON finds a JSON object or array in a response string.
// Handles models that wrap output in markdown code blocks.
func extractJSON(resp string) string {
	// Strip markdown code blocks
	resp = strings.ReplaceAll(resp, "```json", "")
	resp = strings.ReplaceAll(resp, "```", "")

	// Try to find array first
	if start := strings.Index(resp, "["); start >= 0 {
		if end := strings.LastIndex(resp, "]"); end > start {
			return resp[start : end+1]
		}
	}
	// Try object
	if start := strings.Index(resp, "{"); start >= 0 {
		if end := strings.LastIndex(resp, "}"); end > start {
			return resp[start : end+1]
		}
	}
	return ""
}
