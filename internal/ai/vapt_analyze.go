// vapt_analyze.go — VAPT-specific AI analysis functions.
// Provides active testing guidance, authentication flow analysis,
// context-aware payload generation, and exploitability ranking.
// Uses thinking mode (Qwen3/DeepSeek-R1) for all complex reasoning tasks.
package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"the_almighty/internal/logger"
)

// ─── Authentication Flow Analysis ─────────────────────────────────────────────

// AuthFlowCandidate describes a potential authentication bypass target.
type AuthFlowCandidate struct {
	Endpoint   string   `json:"endpoint"`
	Method     string   `json:"method"`
	Hypothesis string   `json:"hypothesis"` // e.g. "JWT alg:none bypass"
	TestSteps  []string `json:"test_steps"`
	Severity   string   `json:"severity"`
	Confidence int      `json:"confidence"` // 0-100
}

// AnalyzeAuthenticationFlows identifies authentication bypass opportunities
// from discovered endpoints and HTTP response headers.
func AnalyzeAuthenticationFlows(ctx context.Context, target string, endpoints []string, headers map[string]string) []AuthFlowCandidate {
	if !defaultClient.IsAvailable() || len(endpoints) == 0 {
		return nil
	}

	limit := 80
	if len(endpoints) < limit {
		limit = len(endpoints)
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("You are an expert penetration tester analyzing authentication flows for: %s\n\n", target))

	sb.WriteString("## Discovered Endpoints\n")
	for i, ep := range endpoints[:limit] {
		sb.WriteString(fmt.Sprintf("[%d] %s\n", i+1, ep))
	}

	if len(headers) > 0 {
		sb.WriteString("\n## HTTP Response Headers (from target)\n")
		for k, v := range headers {
			sb.WriteString(fmt.Sprintf("  %s: %s\n", k, v))
		}
	}

	sb.WriteString(`
## Analysis Task
Identify authentication bypass vulnerabilities. Focus on:
1. JWT weaknesses (alg:none, weak secrets, missing validation)
2. OAuth misconfigurations (open redirect, state parameter bypass)
3. Session fixation / cookie tampering opportunities
4. Broken object-level authorization (BOLA/IDOR on user IDs)
5. Password reset flow vulnerabilities
6. Multi-factor authentication bypass

Return ONLY a JSON array:
[{
  "endpoint": "exact URL",
  "method": "GET|POST|etc",
  "hypothesis": "specific attack hypothesis",
  "test_steps": ["step 1", "step 2"],
  "severity": "critical|high|medium",
  "confidence": 0-100
}]
Max 5 candidates. Output ONLY the JSON array.`)

	resp, err := defaultClient.AskWithThinking(ctx, sb.String())
	if err != nil {
		logger.Warn("vapt_analyze: auth flow analysis failed: %v", err)
		return nil
	}
	resp = stripThinkBlocks(resp)

	jsonStr := extractJSON(resp)
	if jsonStr == "" {
		return nil
	}
	if !strings.HasPrefix(strings.TrimSpace(jsonStr), "[") {
		jsonStr = "[" + jsonStr + "]"
	}
	var candidates []AuthFlowCandidate
	if err := json.Unmarshal([]byte(jsonStr), &candidates); err != nil {
		logger.Warn("vapt_analyze: failed to parse auth candidates: %v", err)
		return nil
	}
	return candidates
}

// ─── Context-Aware Payload Generation ─────────────────────────────────────────

// PayloadSet contains targeted payloads for a specific vulnerability type and endpoint.
type PayloadSet struct {
	VulnType  string   `json:"vuln_type"` // sqli|xss|ssrf|lfi|ssti|xxe|cmd
	Endpoint  string   `json:"endpoint"`
	Parameter string   `json:"parameter"`
	Payloads  []string `json:"payloads"`
	Notes     string   `json:"notes"`
}

// GenerateContextualPayloads generates targeted payloads for a specific endpoint
// based on its context (technology stack, parameter names, response patterns).
func GenerateContextualPayloads(ctx context.Context, target string, endpoint string, parameter string, vulnType string, context string) *PayloadSet {
	if !defaultClient.IsAvailable() {
		return nil
	}

	prompt := fmt.Sprintf(`You are an expert penetration tester generating targeted payloads.

Target: %s
Endpoint: %s
Parameter: %s
Vulnerability Type: %s
Context/Notes: %s

Generate 8-10 targeted payloads for this specific endpoint and parameter.
Payloads must be context-aware — adapt for the technology stack implied by the URL/parameter names.
For SQL injection: include both error-based and blind payloads.
For XSS: include DOM-based, reflected, and stored variants.
For SSRF: target internal services (169.254.169.254, localhost, internal IPs).

Return ONLY a JSON object:
{
  "vuln_type": "%s",
  "endpoint": "%s",
  "parameter": "%s",
  "payloads": ["payload1", "payload2", ...],
  "notes": "technology-specific notes and bypass techniques"
}
Output ONLY raw JSON.`,
		target, endpoint, parameter, vulnType, context,
		vulnType, endpoint, parameter)

	resp, err := defaultClient.AskWithThinking(ctx, prompt)
	if err != nil {
		return nil
	}
	resp = stripThinkBlocks(resp)

	jsonStr := extractJSON(resp)
	if jsonStr == "" {
		return nil
	}
	var ps PayloadSet
	if err := json.Unmarshal([]byte(jsonStr), &ps); err != nil {
		return nil
	}
	return &ps
}

// ─── HTTP Response Anomaly Detection ──────────────────────────────────────────

// ResponseAnomaly describes a security-relevant anomaly in HTTP responses.
type ResponseAnomaly struct {
	Endpoint    string `json:"endpoint"`
	AnomalyType string `json:"anomaly_type"` // e.g. "information_disclosure", "error_leakage"
	Evidence    string `json:"evidence"`
	Impact      string `json:"impact"`
	Severity    string `json:"severity"`
}

// RequestResponsePair represents an HTTP request/response pair for analysis.
type RequestResponsePair struct {
	URL          string            `json:"url"`
	Method       string            `json:"method"`
	StatusCode   int               `json:"status_code"`
	RequestBody  string            `json:"request_body,omitempty"`
	ResponseBody string            `json:"response_body,omitempty"` // truncated to 1000 chars
	Headers      map[string]string `json:"headers,omitempty"`
}

// AnalyzeHTTPResponses detects security anomalies in HTTP response data.
func AnalyzeHTTPResponses(ctx context.Context, target string, pairs []RequestResponsePair) []ResponseAnomaly {
	if !defaultClient.IsAvailable() || len(pairs) == 0 {
		return nil
	}

	limit := 20
	if len(pairs) < limit {
		limit = len(pairs)
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("You are a security analyst reviewing HTTP responses from: %s\n\n", target))
	sb.WriteString("## HTTP Request/Response Pairs\n\n")

	for i, p := range pairs[:limit] {
		sb.WriteString(fmt.Sprintf("### Request %d: %s %s (HTTP %d)\n", i+1, p.Method, p.URL, p.StatusCode))
		if p.RequestBody != "" {
			body := p.RequestBody
			if len(body) > 500 {
				body = body[:500] + "..."
			}
			sb.WriteString(fmt.Sprintf("Request Body: %s\n", body))
		}
		if p.ResponseBody != "" {
			body := p.ResponseBody
			if len(body) > 800 {
				body = body[:800] + "..."
			}
			sb.WriteString(fmt.Sprintf("Response: %s\n", body))
		}
		sb.WriteString("\n")
	}

	sb.WriteString(`## Task
Identify security anomalies in these responses:
1. Stack traces or internal error messages revealing technology/paths
2. Sensitive data in responses (credentials, PII, internal IPs)
3. Inconsistent authorization (same data returned regardless of auth state)
4. Verbose error messages useful for enumeration
5. Unexpected redirects indicating open redirect or SSRF

Return ONLY a JSON array:
[{
  "endpoint": "url",
  "anomaly_type": "type",
  "evidence": "exact text from response that is suspicious",
  "impact": "what attacker learns/gains",
  "severity": "high|medium|low"
}]
Output ONLY the JSON array.`)

	resp, err := defaultClient.Ask(ctx, sb.String())
	if err != nil {
		return nil
	}
	resp = stripThinkBlocks(resp)

	jsonStr := extractJSON(resp)
	if jsonStr == "" {
		return nil
	}
	if !strings.HasPrefix(strings.TrimSpace(jsonStr), "[") {
		jsonStr = "[" + jsonStr + "]"
	}
	var anomalies []ResponseAnomaly
	if err := json.Unmarshal([]byte(jsonStr), &anomalies); err != nil {
		return nil
	}
	return anomalies
}

// ─── Exploitability Ranking ────────────────────────────────────────────────────

// ExploitabilityScore ranks a finding by its real-world exploitability.
type ExploitabilityScore struct {
	FindingTitle  string   `json:"finding_title"`
	Score         int      `json:"score"` // 1-10
	Rationale     string   `json:"rationale"`
	Prerequisites []string `json:"prerequisites"`  // what attacker needs
	EstimatedTime string   `json:"estimated_time"` // "5 mins", "1 hour"
	SkillRequired string   `json:"skill_required"` // beginner|intermediate|expert
}

// RankByExploitability takes a list of finding titles + context and returns
// them ranked by real-world exploitability (ease × impact).
func RankByExploitability(ctx context.Context, target string, findings []string) []ExploitabilityScore {
	if !defaultClient.IsAvailable() || len(findings) == 0 {
		return nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("You are a senior penetration tester ranking vulnerabilities by exploitability for: %s\n\n", target))
	sb.WriteString("## Findings to Rank\n")
	for i, f := range findings {
		sb.WriteString(fmt.Sprintf("[%d] %s\n", i+1, f))
	}
	sb.WriteString(`
## Task
Rank each finding by exploitability score (ease × impact).
Score 10 = trivially exploitable with critical impact (e.g., default creds on admin panel).
Score 1 = theoretical only, requires many prerequisites.

Return ONLY a JSON array sorted by score descending:
[{
  "finding_title": "exact finding title from the list",
  "score": 1-10,
  "rationale": "why this score",
  "prerequisites": ["what attacker needs"],
  "estimated_time": "time to exploit",
  "skill_required": "beginner|intermediate|expert"
}]
Output ONLY the JSON array.`)

	resp, err := defaultClient.Ask(ctx, sb.String())
	if err != nil {
		return nil
	}
	resp = stripThinkBlocks(resp)

	jsonStr := extractJSON(resp)
	if jsonStr == "" {
		return nil
	}
	if !strings.HasPrefix(strings.TrimSpace(jsonStr), "[") {
		jsonStr = "[" + jsonStr + "]"
	}
	var scores []ExploitabilityScore
	if err := json.Unmarshal([]byte(jsonStr), &scores); err != nil {
		return nil
	}
	return scores
}

// ─── Manual Test Checklist Generation ─────────────────────────────────────────

// SuggestManualTests generates a prioritized manual pentest checklist from a JobAnalysis.
// This is called after AnalyzeJobFindings to produce actionable next steps.
func SuggestManualTests(ctx context.Context, target string, analysis *JobAnalysis) []ChecklistItem {
	if !defaultClient.IsAvailable() || analysis == nil {
		return nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("You are a penetration tester creating a manual test checklist for: %s\n\n", target))
	sb.WriteString("## AI Analysis Summary\n")
	sb.WriteString(fmt.Sprintf("Overall Risk: %d/10 — %s\n", analysis.OverallRisk, analysis.RiskJustification))
	sb.WriteString(fmt.Sprintf("Key Insight: %s\n\n", analysis.KeyInsight))

	if len(analysis.AttackChains) > 0 {
		sb.WriteString("## Attack Chains Identified\n")
		for _, chain := range analysis.AttackChains {
			sb.WriteString(fmt.Sprintf("- [%s] %s\n", strings.ToUpper(chain.Severity), chain.Title))
		}
		sb.WriteString("\n")
	}

	if analysis.TopTarget != "" {
		sb.WriteString(fmt.Sprintf("## Top Priority Target: %s\n\n", analysis.TopTarget))
	}

	sb.WriteString(`## Task
Generate a prioritized manual penetration testing checklist.
Each item must have a specific endpoint, exact HTTP method, and payload hints.
Priority 1 = test immediately, Priority 5 = low priority.
Categories: auth, injection, logic, exposure, config

Return ONLY a JSON array:
[{
  "priority": 1-5,
  "category": "auth|injection|logic|exposure|config",
  "description": "specific test description",
  "target": "exact URL to test",
  "method": "HTTP method",
  "notes": "specific payloads, headers, or edge cases to try",
  "done": false
}]
Produce 8-10 items. Output ONLY the JSON array.`)

	resp, err := defaultClient.AskWithThinking(ctx, sb.String())
	if err != nil {
		return nil
	}
	resp = stripThinkBlocks(resp)

	jsonStr := extractJSON(resp)
	if jsonStr == "" {
		return nil
	}
	if !strings.HasPrefix(strings.TrimSpace(jsonStr), "[") {
		jsonStr = "[" + jsonStr + "]"
	}
	var items []ChecklistItem
	if err := json.Unmarshal([]byte(jsonStr), &items); err != nil {
		logger.Warn("vapt_analyze: failed to parse manual checklist: %v", err)
		return nil
	}
	return items
}
