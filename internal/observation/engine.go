// Package observation correlates findings from multiple recon modules into
// high-signal, deduplicated, scored security observations.
package observation

import (
	"context"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"the_almighty/internal/ai"
	"the_almighty/internal/logger"
	"the_almighty/internal/modules/semgrep"
	"the_almighty/internal/storage"
	"the_almighty/internal/vuln"
)

// JSFinding is a simplified view of a jsanalyzer finding.
type JSFinding struct {
	Type            string
	Value           string
	File            string
	ContextEndpoint string // API endpoint co-located with this secret
}

// FuzzHit is a simplified view of a fuzzer hit.
type FuzzHit struct {
	URL      string
	Path     string
	Status   int
	Request  string
	Response string
}

// Input is all data fed into the observation engine.
type Input struct {
	JobID           string
	Target          string
	JSFindings      []JSFinding
	SemgrepFindings []semgrep.SemgrepFinding
	NucleiFindings  []vuln.Finding
	FuzzHits        []FuzzHit
	AllEndpoints    []string
	TechStack       []string
}

// Run processes all input data and returns a deduplicated, scored, AI-analyzed
// list of Observations sorted by Score descending.
func Run(ctx context.Context, in Input) []Observation {
	var obs []Observation

	// ─── 1. Secrets from JS ────────────────────────────────────────────────────
	for _, f := range in.JSFindings {
		var sev string
		switch {
		case highSeverityJSTypes[f.Type]:
			sev = "high"
		case medSeverityJSTypes[f.Type]:
			sev = "medium"
		default:
			continue // Not a secret/sensitive type
		}

		score := ScoreEndpoint(f.File, []string{f.Type}, nil, nil, nil)
		// Build evidence: include the API endpoint context where the secret lives
		evidence := []Evidence{{
			Source:         "jsanalyzer",
			Type:           f.Type,
			Value:          f.Value,
			File:           f.File,
			SourceEndpoint: f.ContextEndpoint,
		}}
		// If we have an endpoint context, add it as a second evidence entry
		// so the UI shows both the credential and the endpoint that uses it
		if f.ContextEndpoint != "" {
			evidence = append(evidence, Evidence{
				Source: "jsanalyzer",
				Type:   "endpoint_context",
				Value:  f.ContextEndpoint,
				File:   f.File,
			})
		}

		title := fmt.Sprintf("Sensitive %s found in JavaScript", humanizeType(f.Type))
		asset := f.File
		if f.ContextEndpoint != "" {
			asset = f.ContextEndpoint // Show the endpoint as the primary asset
		}

		obs = append(obs, Observation{
			ID:            makeID(f.Type, f.Value, f.File),
			JobID:         in.JobID,
			Title:         title,
			Asset:         asset,
			Evidence:      evidence,
			WhyItMatters:  whyMatters(f.Type),
			SuggestedTest: suggestedTest(f.Type, f.Value),
			Confidence:    confidenceFor(f.Type),
			Score:         score.Score,
			Severity:      sev,
			Tags:          []string{"secret", "js", f.Type},
			CreatedAt:     time.Now(),
		})
	}

	// ─── 2. Hidden APIs / Endpoints from JS ────────────────────────────────────
	// Only flag endpoints that are genuinely high-signal (admin, auth, debug paths)
	apiEndpoints := extractAPIEndpoints(in.JSFindings)
	for _, ep := range apiEndpoints {
		score := ScoreEndpoint(ep, []string{"endpoint"}, extractParamsFromURL(ep), nil, nil)
		// Raise threshold to 20 — only flag endpoints that score on multiple dimensions
		// (e.g., admin path + endpoint + sensitive param). This eliminates /api/health, /api/v1 etc.
		if score.Score < 20 {
			continue
		}
		obs = append(obs, Observation{
			ID:    makeID("hidden_api", ep, in.Target),
			JobID: in.JobID,
			Title: fmt.Sprintf("High-signal hidden endpoint: %s", ep),
			Asset: ep,
			Evidence: []Evidence{{
				Source: "jsanalyzer",
				Type:   "endpoint",
				Value:  ep,
			}},
			WhyItMatters:  fmt.Sprintf("This endpoint (%s) was found in JS source and matches high-risk patterns: %s. Hidden APIs often have weaker authorization.", ep, strings.Join(score.Reasons, ", ")),
			SuggestedTest: fmt.Sprintf("Probe %s with all HTTP methods (GET/POST/PUT/DELETE/PATCH), no auth header, and IDOR payloads. Check response for data leakage.", ep),
			Confidence:    65,
			Score:         score.Score,
			Severity:      "medium",
			Tags:          []string{"hidden_api", "js", "endpoint"},
			CreatedAt:     time.Now(),
		})
	}

	// ─── 3. IDOR Candidates ────────────────────────────────────────────────────
	// Cap to the top 10 best-scored IDOR candidates to prevent observation floods.
	type idorCandidate struct {
		ep    string
		score int
	}
	var idorCandidates []idorCandidate
	for _, ep := range in.AllEndpoints {
		if hasNumericID(ep) {
			score := ScoreEndpoint(ep, nil, extractParamsFromURL(ep), nil, nil)
			idorCandidates = append(idorCandidates, idorCandidate{ep, score.Score})
		}
	}
	sort.Slice(idorCandidates, func(i, j int) bool { return idorCandidates[i].score > idorCandidates[j].score })
	if len(idorCandidates) > 10 {
		logger.Info("observation: capping IDOR candidates at 10 (found %d total)", len(idorCandidates))
		idorCandidates = idorCandidates[:10]
	}
	for _, ic := range idorCandidates {
		score := ScoreEndpoint(ic.ep, nil, extractParamsFromURL(ic.ep), nil, nil)
		obs = append(obs, Observation{
			ID:    makeID("idor", ic.ep, in.Target),
			JobID: in.JobID,
			Title: fmt.Sprintf("IDOR candidate — numeric object ID in path: %s", ic.ep),
			Asset: ic.ep,
			Evidence: []Evidence{{
				Source: "crawler",
				Type:   "endpoint",
				Value:  ic.ep,
			}},
			WhyItMatters:  "Endpoints with numeric IDs are common IDOR targets if the server doesn't enforce per-user authorization. Changing the ID to another user's may expose their data.",
			SuggestedTest: fmt.Sprintf("Authenticate as User A, note the ID in %s. Log in as User B and access User A's ID. If data is returned, it's a confirmed IDOR.", ic.ep),
			Confidence:    55,
			Score:         score.Score + wIDORCandidate,
			Severity:      "medium",
			Tags:          []string{"idor", "authorization"},
			CreatedAt:     time.Now(),
		})
	}

	// ─── 4. Admin / Debug Paths from Fuzz ──────────────────────────────────────
	for _, hit := range in.FuzzHits {
		for _, ap := range adminPaths {
			if strings.Contains(strings.ToLower(hit.Path), ap) {
				sev := "medium"
				if hit.Status == 200 {
					sev = "high"
				}
				// Use the full URL (hit.URL) for scoring and asset details.
				displayURL := hit.URL
				if displayURL == "" {
					displayURL = hit.Path
				}
				score := ScoreEndpoint(displayURL, nil, nil, nil, nil)
				obs = append(obs, Observation{
					ID:    makeID("admin_path", displayURL, in.Target),
					JobID: in.JobID,
					Title: fmt.Sprintf("Admin/sensitive path accessible: %s (HTTP %d)", displayURL, hit.Status),
					Asset: displayURL,
					Evidence: []Evidence{{
						Source:   "fuzz",
						Type:     "path_found",
						Value:    fmt.Sprintf("%s → HTTP %d", displayURL, hit.Status),
						Request:  hit.Request,
						Response: hit.Response,
					}},
					WhyItMatters:  "Admin and management paths may expose privileged functionality, authentication bypass opportunities, or sensitive operational data.",
					SuggestedTest: fmt.Sprintf("Access %s with no auth, with weak/default credentials, and with auth bypass payloads (admin:admin, guest:guest). Check for exposed panels.", displayURL),
					Confidence:    70,
					Score:         score.Score + wAdminPath,
					Severity:      sev,
					Tags:          []string{"admin", "panel", "access-control"},
					CreatedAt:     time.Now(),
				})
				break
			}
		}
	}

	// ─── 5. Semgrep Findings ───────────────────────────────────────────────────
	for _, sf := range in.SemgrepFindings {
		sev := semgrepSeverityToObs(sf.Severity)
		if sev == "info" {
			continue // Skip noisy info
		}
		score := ScoreEndpoint(sf.Path, nil, nil, []string{sf.Severity}, nil)
		obs = append(obs, Observation{
			ID:    makeID("semgrep", sf.Type, sf.Path),
			JobID: in.JobID,
			Title: fmt.Sprintf("Static analysis hit: %s", shortRuleID(sf.Type)),
			Asset: sf.Path,
			Evidence: []Evidence{{
				Source: "semgrep",
				Type:   sf.Type,
				Value:  sf.Value,
				File:   sf.Path,
				Line:   sf.Line,
			}},
			WhyItMatters:  fmt.Sprintf("Semgrep rule '%s' matched risky code pattern. %s", sf.Type, sf.Message),
			SuggestedTest: fmt.Sprintf("Review the code at %s:%d for the pattern identified by rule %s", sf.Path, sf.Line, sf.Type),
			Confidence:    semgrepConfidence(sf.Severity),
			Score:         score.Score,
			Severity:      sev,
			Tags:          []string{"semgrep", "static-analysis", sev},
			CreatedAt:     time.Now(),
		})
	}

	// ─── 6. Nuclei Confirmed Findings ─────────────────────────────────────────
	for _, nf := range in.NucleiFindings {
		sev := strings.ToLower(nf.Severity)
		if sev == "" {
			sev = "info"
		}
		score := ScoreEndpoint(nf.URL, nil, nil, nil, []string{sev})
		confidence := map[string]int{"critical": 90, "high": 85, "medium": 75, "low": 65, "info": 50}[sev]
		obs = append(obs, Observation{
			ID:    makeID("nuclei", nf.TemplateID, nf.URL),
			JobID: in.JobID,
			Title: fmt.Sprintf("[Nuclei] %s — %s", strings.ToUpper(sev), nf.Name),
			Asset: nf.URL,
			Evidence: []Evidence{{
				Source: "nuclei",
				Type:   nf.TemplateID,
				Value:  fmt.Sprintf("%s matched at %s", nf.Name, nf.URL),
				File:   nf.TemplateID,
			}},
			WhyItMatters:  nf.Info.Description,
			SuggestedTest: fmt.Sprintf("Verify and triage the Nuclei match for template '%s' at %s. Check for false positive before reporting.", nf.TemplateID, nf.URL),
			Confidence:    confidence,
			Score:         score.Score,
			Severity:      sev,
			Tags:          append([]string{"nuclei", "confirmed"}, nf.Info.Tags...),
			CreatedAt:     time.Now(),
		})
	}

	// ─── 7. Source Map Exposures ───────────────────────────────────────────────
	for _, f := range in.JSFindings {
		if f.Type == "source_map" || f.Type == "sourcemap_source" {
			obs = append(obs, Observation{
				ID:    makeID("sourcemap", f.Value, f.File),
				JobID: in.JobID,
				Title: "Source map file exposed — original source reconstructable",
				Asset: f.Value,
				Evidence: []Evidence{{
					Source: "jsanalyzer",
					Type:   "source_map",
					Value:  f.Value,
					File:   f.File,
				}},
				WhyItMatters:  "Source maps expose the original unminified source code including comments, developer notes, internal paths, and potentially hidden functionality that isn't visible in the minified bundle.",
				SuggestedTest: fmt.Sprintf("Download %s and reconstruct the original source. Review for hidden APIs, credentials, debug flags, and developer comments.", f.Value),
				Confidence:    85,
				Score:         wSourceMapFound,
				Severity:      "medium",
				Tags:          []string{"source-map", "information-disclosure"},
				CreatedAt:     time.Now(),
			})
			break
		}
	}

	// ─── 8. Correlations: JS Secret + Nuclei on same host ────────────────────
	// IMPORTANT: Correlate by HOST, not by URL, to prevent combinatorial explosion.
	// Max 3 correlation observations total — quality over quantity.
	nucleiByHost := make(map[string]vuln.Finding)
	for _, nf := range in.NucleiFindings {
		h := extractHost(nf.URL)
		if _, exists := nucleiByHost[h]; !exists {
			nucleiByHost[h] = nf // Keep first (highest severity) per host
		}
	}
	corrCount := 0
	corrSeen := make(map[string]bool)
	for _, f := range in.JSFindings {
		if corrCount >= 3 {
			break
		}
		if !highSeverityJSTypes[f.Type] {
			continue
		}
		host := extractHost(f.File)
		if corrSeen[host] {
			continue // Already emitted a correlation for this host
		}
		nf, found := nucleiByHost[host]
		if !found {
			continue
		}
		corrSeen[host] = true
		corrCount++
		obs = append(obs, Observation{
			ID:    makeID("corr_secret_nuclei", host, nf.TemplateID),
			JobID: in.JobID,
			Title: fmt.Sprintf("CRITICAL CORRELATION: %s + Nuclei [%s] on %s", humanizeType(f.Type), nf.Name, host),
			Asset: host,
			Evidence: []Evidence{
				{Source: "jsanalyzer", Type: f.Type, Value: f.Value, File: f.File, SourceEndpoint: f.ContextEndpoint},
				{Source: "nuclei", Type: nf.TemplateID, Value: fmt.Sprintf("%s at %s", nf.Name, nf.URL), File: nf.URL},
			},
			WhyItMatters:  fmt.Sprintf("A hardcoded %s credential was found in JS source AND Nuclei confirmed '%s' on the same host (%s). These chain together: use the credential to authenticate, then exploit the vulnerability.", humanizeType(f.Type), nf.Name, host),
			SuggestedTest: fmt.Sprintf("1. Use the exposed %s to authenticate against %s. 2. Exploit the '%s' vulnerability with an authenticated session. 3. Escalate privileges if possible.", f.Type, host, nf.Name),
			Confidence:    92,
			Score:         wJSSecretHigh + wNucleiHigh + 25,
			Severity:      "critical",
			Tags:          []string{"correlated", "critical-chain", "secret", "nuclei"},
			CreatedAt:     time.Now(),
		})
	}

	// ─── 9. Deduplicate and Sort ───────────────────────────────────────────────
	obs = deduplicate(obs)
	sort.Slice(obs, func(i, j int) bool { return obs[i].Score > obs[j].Score })

	// ─── 10. Single Consolidated AI Analysis Pass ─────────────────────────────
	// Build secret context (credentials + their API endpoint locations)
	var secrets []ai.SecretContext
	for _, f := range in.JSFindings {
		if highSeverityJSTypes[f.Type] || medSeverityJSTypes[f.Type] {
			secrets = append(secrets, ai.SecretContext{
				Type:     f.Type,
				Value:    f.Value,
				File:     f.File,
				Endpoint: f.ContextEndpoint,
			})
		}
	}

	// Build observation summaries for AI
	var obsSummaries []ai.ObsSummary
	for i, o := range obs {
		if i >= 15 {
			break
		}
		obsSummaries = append(obsSummaries, ai.ObsSummary{
			Title:    o.Title,
			Asset:    o.Asset,
			Severity: o.Severity,
			Why:      o.WhyItMatters,
		})
	}

	// Build nuclei hit structs (enriched for AI reasoning)
	var nucleiHits []ai.NucleiHit
	for _, nf := range in.NucleiFindings {
		nucleiHits = append(nucleiHits, ai.NucleiHit{
			TemplateID:       nf.TemplateID,
			Description:      nf.Name,
			Severity:         nf.Severity,
			URL:              nf.URL,
			ExtractedResults: nf.ExtractedResults,
		})
	}

	// Build fuzz hit strings
	var fuzzHits []string
	for _, h := range in.FuzzHits {
		fuzzHits = append(fuzzHits, fmt.Sprintf("%s (HTTP %d)", h.Path, h.Status))
	}

	// Only call AI if there's meaningful data to analyze
	hasData := len(secrets) > 0 || len(nucleiHits) > 0 || len(obs) > 0 || len(in.AllEndpoints) > 0 || len(in.FuzzHits) > 0
	if hasData && ai.GetClient().IsAvailable() {
		// 5 minutes — Qwen3 thinking models need more time for deep analysis
		aiCtx, cancel := context.WithTimeout(ctx, 300*time.Second)
		defer cancel()

		jobAnalysis := ai.AnalyzeJobFindings(aiCtx, in.Target, obsSummaries, secrets, in.AllEndpoints, fuzzHits, nucleiHits)
		if jobAnalysis != nil {
			// Save the full AI analysis as an artifact
			if b, err := json.Marshal(jobAnalysis); err == nil {
				storage.Global.SaveArtifact(in.JobID, "ai_analysis.json", b)
			}

			// Convert AI attack chains into high-value observations
			for _, chain := range jobAnalysis.AttackChains {
				asset := in.Target
				if len(chain.Assets) > 0 {
					asset = chain.Assets[0]
				}
				var evidence []Evidence
				for _, a := range chain.Assets {
					evidence = append(evidence, Evidence{
						Source: "ai",
						Type:   "attack_chain",
						Value:  a,
					})
				}
				stepStr := strings.Join(chain.Steps, " → ")
				obs = append(obs, Observation{
					ID:            makeID("ai_chain", chain.Title, in.Target),
					JobID:         in.JobID,
					Title:         fmt.Sprintf("⚡ [AI Chain] %s", chain.Title),
					Asset:         asset,
					Evidence:      evidence,
					WhyItMatters:  chain.Impact,
					SuggestedTest: stepStr,
					Confidence:    80,
					Score:         aiChainScore(chain.Severity),
					Severity:      chain.Severity,
					Tags:          []string{"ai-generated", "attack-chain", chain.Severity},
					AIWriteup:     fmt.Sprintf("**Attack Chain:** %s\n\n**Steps:**\n%s\n\n**Impact:** %s", chain.Title, formatSteps(chain.Steps), chain.Impact),
					CreatedAt:     time.Now(),
				})
			}

			// Add key insight as a pinned observation if it's meaningful
			if jobAnalysis.KeyInsight != "" {
				obs = append(obs, Observation{
					ID:            makeID("ai_key_insight", jobAnalysis.KeyInsight, in.Target),
					JobID:         in.JobID,
					Title:         fmt.Sprintf("🎯 [AI] %s", jobAnalysis.KeyInsight),
					Asset:         jobAnalysis.TopTarget,
					Evidence:      []Evidence{{Source: "ai", Type: "key_insight", Value: jobAnalysis.KeyInsight}},
					WhyItMatters:  jobAnalysis.RiskJustification,
					SuggestedTest: fmt.Sprintf("Priority target: %s — start manual testing here.", jobAnalysis.TopTarget),
					Confidence:    85,
					Score:         jobAnalysis.OverallRisk * 10,
					Severity:      overallRiskToSeverity(jobAnalysis.OverallRisk),
					Tags:          []string{"ai-generated", "priority", "key-insight"},
					AIWriteup:     fmt.Sprintf("**Risk Score:** %d/10\n\n**Key Insight:** %s\n\n**Justification:** %s", jobAnalysis.OverallRisk, jobAnalysis.KeyInsight, jobAnalysis.RiskJustification),
					CreatedAt:     time.Now(),
				})
			}
		}
	}

	// Final sort by score descending
	sort.Slice(obs, func(i, j int) bool { return obs[i].Score > obs[j].Score })
	return obs
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func makeID(parts ...string) string {
	h := sha1.Sum([]byte(strings.Join(parts, "|")))
	return fmt.Sprintf("%x", h[:8])
}

func humanizeType(t string) string {
	parts := strings.Fields(strings.ReplaceAll(t, "_", " "))
	for i, p := range parts {
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, " ")
}

func whyMatters(t string) string {
	switch {
	case strings.Contains(t, "aws"):
		return "Exposed AWS credentials allow full control of cloud infrastructure: EC2, S3, RDS, Lambda. Typically a critical severity finding."
	case strings.Contains(t, "stripe"):
		return "Exposed Stripe live keys allow unauthorized charges, refunds, and access to payment data."
	case strings.Contains(t, "github"):
		return "GitHub tokens may expose private repos, allow code tampering, and enable supply chain attacks."
	case strings.Contains(t, "password") || strings.Contains(t, "credential"):
		return "Hardcoded passwords indicate insecure coding practices and may allow direct authentication."
	case strings.Contains(t, "jwt"):
		return "Hardcoded or exposed JWTs may allow session hijacking or authentication bypass if the token is still valid."
	case strings.Contains(t, "db") || strings.Contains(t, "database"):
		return "Database connection strings expose credentials and potentially allow direct database access."
	case strings.Contains(t, "key") || strings.Contains(t, "token") || strings.Contains(t, "secret"):
		return "Exposed API keys and tokens allow unauthorized access to third-party services and backend infrastructure."
	default:
		return "Sensitive credential exposure can lead to unauthorized access to backend systems and data."
	}
}

func suggestedTest(t, value string) string {
	switch {
	case strings.Contains(t, "aws_access_key"):
		return "Run: aws sts get-caller-identity --access-key <key> --secret-key <secret> to verify if the key is active (do NOT exploit)."
	case strings.Contains(t, "github_token"):
		return "Send GET https://api.github.com/user with Authorization: token <token> to check if the token is still valid."
	case strings.Contains(t, "stripe"):
		return "Verify the key is active via Stripe's API /v1/balance with the key as Bearer token (read-only verification only)."
	case strings.Contains(t, "jwt"):
		return "Decode the JWT (jwt.io), check expiration and scope, and attempt to use it on authenticated API endpoints."
	case strings.Contains(t, "firebase"):
		return "Test the Firebase URL for unauthenticated read/write access to the realtime database."
	default:
		return "Verify the credential is active by testing it against the relevant service API. Report as informational until validity is confirmed."
	}
}

func confidenceFor(t string) int {
	if highSeverityJSTypes[t] {
		return 85
	}
	if medSeverityJSTypes[t] {
		return 65
	}
	return 50
}

func extractAPIEndpoints(findings []JSFinding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if f.Type != "endpoint" && f.Type != "katana_endpoint" {
			continue
		}
		if !seen[f.Value] {
			seen[f.Value] = true
			out = append(out, f.Value)
		}
	}
	return out
}

func extractParamsFromURL(url string) []string {
	idx := strings.Index(url, "?")
	if idx < 0 {
		return nil
	}
	query := url[idx+1:]
	var params []string
	for _, part := range strings.Split(query, "&") {
		if kv := strings.SplitN(part, "=", 2); len(kv) > 0 {
			params = append(params, kv[0])
		}
	}
	return params
}

func extractHost(url string) string {
	url = strings.TrimPrefix(url, "https://")
	url = strings.TrimPrefix(url, "http://")
	if idx := strings.Index(url, "/"); idx > 0 {
		return url[:idx]
	}
	return url
}

func semgrepSeverityToObs(sev string) string {
	switch strings.ToLower(sev) {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "info":
		return "info"
	default:
		return "info"
	}
}

func semgrepConfidence(sev string) int {
	switch strings.ToLower(sev) {
	case "error":
		return 75
	case "warning":
		return 60
	default:
		return 45
	}
}

func shortRuleID(ruleID string) string {
	parts := strings.Split(ruleID, ".")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return ruleID
}

func deduplicate(obs []Observation) []Observation {
	seen := map[string]bool{}
	var out []Observation
	for _, o := range obs {
		if !seen[o.ID] {
			seen[o.ID] = true
			out = append(out, o)
		}
	}
	return out
}

func aiChainScore(severity string) int {
	switch severity {
	case "critical":
		return 95
	case "high":
		return 75
	case "medium":
		return 50
	default:
		return 35
	}
}

func overallRiskToSeverity(risk int) string {
	switch {
	case risk >= 8:
		return "critical"
	case risk >= 6:
		return "high"
	case risk >= 4:
		return "medium"
	default:
		return "low"
	}
}

func formatSteps(steps []string) string {
	var sb strings.Builder
	for i, s := range steps {
		sb.WriteString(fmt.Sprintf("%d. %s\n", i+1, s))
	}
	return sb.String()
}
