package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/ai"
	"the_almighty/internal/browser"
	"the_almighty/internal/logger"
	"the_almighty/internal/modules/acunetix"
	"the_almighty/internal/modules/crawler"
	"the_almighty/internal/modules/dorking"
	"the_almighty/internal/modules/fuzz"
	"the_almighty/internal/modules/params"
	"the_almighty/internal/modules/priority"
	"the_almighty/internal/modules/semgrep"
	obsEngine "the_almighty/internal/observation"
	"the_almighty/internal/report"
	"the_almighty/internal/storage"
	"the_almighty/internal/types"
	"the_almighty/internal/vuln"
)

// RunBountyPipeline executes the full bug-bounty reconnaissance pipeline.
func RunBountyPipeline(j types.Job) {
	start := time.Now()
	logger.Info("Bounty pipeline starting for target: %s", j.Target)
	logger.Info("AI Engine: %s | Available: %v", ai.GetClient().ModelName(), ai.GetClient().IsAvailable())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()

	// ── PHASE 1: INPUT PROCESSING ─────────────────────────────────────────────
	logger.Info("━━ PHASE 1: Input Processing ━━")

	var subdomains []types.SubdomainPayload

	if j.Type == "bounty_subs" {
		logger.Info("Running native subdomain enumeration for bounty_subs pipeline")
		subResults := runSubdomain(ctx, j.ID, j.Target)
		for _, mr := range subResults {
			storage.Global.AppendResults(j.ID, []types.ModuleResult{mr})
			if mr.Module == "subdomain" {
				for _, f := range mr.Findings {
					var sc int
					if v, ok := f.Meta["status_code"].(float64); ok {
						sc = int(v)
					} else if v, ok := f.Meta["status_code"].(int); ok {
						sc = v
					}
					ip, _ := f.Meta["ip"].(string)
					scheme, _ := f.Meta["scheme"].(string)
					subdomains = append(subdomains, types.SubdomainPayload{
						Subdomain:  f.Value,
						IP:         ip,
						StatusCode: sc,
						Scheme:     scheme,
					})
				}
			}
		}
	} else if raw, ok := j.Options["subdomains"].(string); ok {
		if err := json.Unmarshal([]byte(raw), &subdomains); err != nil {
			logger.JobError(j.ID, j.Target, "failed to parse subdomains JSON")
			storage.Global.SetStatus(j.ID, "error")
			return
		}
	} else if obj, ok := j.Options["subdomains"].([]interface{}); ok {
		b, _ := json.Marshal(obj)
		_ = json.Unmarshal(b, &subdomains)
	}

	var activeTargets []types.SubdomainPayload
	var aliveURLs []string
	var aliveSubdomains []string

	for _, sub := range subdomains {
		if sub.Scheme != "" && (sub.StatusCode == 200 || sub.StatusCode == 301 || sub.StatusCode == 302 || sub.StatusCode == 403) {
			activeTargets = append(activeTargets, sub)
			u := fmt.Sprintf("%s://%s", sub.Scheme, sub.Subdomain)
			aliveURLs = append(aliveURLs, u)
			aliveSubdomains = append(aliveSubdomains, sub.Subdomain)
		}
	}

	// Add root target if no subdomains given
	if len(activeTargets) == 0 {
		aliveURLs = append(aliveURLs, "https://"+j.Target, "http://"+j.Target)
	}

	storage.SaveLines(j.ID, "alive_urls.txt", aliveURLs)
	storage.SaveLines(j.ID, "alive_subdomains.txt", aliveSubdomains)
	logger.Info("PHASE 1 done — %d active targets", len(activeTargets))

	// ── PHASE 1.5: WHOIS & DNS RECON ──────────────────────────────────────────
	logger.Infra("━━ PHASE 1.5: Target Infrastructure Recon ━━")
	storage.Global.AppendResults(j.ID, []types.ModuleResult{
		runWhois(ctx, j.ID, j.Target),
		runDNSRecon(ctx, j.ID, j.Target),
	})
	logger.Infra("PHASE 1.5 done — WHOIS and deep DNS completed")

	// ── PHASE 2 to 7: PER-SUBDOMAIN PARALLEL EXECUTION ───────────────────────
	logger.Info("━━ PHASE 2-7: Parallel Subdomain Fast-tracking ━━")

	var allURLs []string
	var allNucleiFindings []vuln.Finding
	var urlsWithParams []string
	var highRiskParams []string
	var apiInsights []ai.AIInsight
	var fuzzHitPaths []string
	var fuzzHitsGlobal []obsEngine.FuzzHit
	var graphNodes []storage.SurfaceNode

	var mu sync.Mutex
	var jsContextMu sync.Mutex
	rollingContext := ""

	var wg sync.WaitGroup
	// Limit concurrency to 5 complete subdomain pipelines to prevent OOM
	sem := make(chan struct{}, 5)

	// ── Pipeline heartbeat: log every 30s so you can see the scan is alive ────
	heartbeatStop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeatStop:
				return
			case <-ticker.C:
				mu.Lock()
				nURLs := len(allURLs)
				nNuclei := len(allNucleiFindings)
				mu.Unlock()
				logger.Info("[HEARTBEAT] pipeline alive — %d endpoints, %d nuclei findings so far", nURLs, nNuclei)
			}
		}
	}()

	for _, sub := range activeTargets {
		wg.Add(1)
		sem <- struct{}{}
		go func(target types.SubdomainPayload) {
			defer wg.Done()
			defer func() { <-sem }()

			u := fmt.Sprintf("%s://%s", target.Scheme, target.Subdomain)
			logger.Info("[subdomain] starting pipeline for %s", u)

			// 1. CRAWLER — static crawl (no timeout needed, uses external binaries)
			subURLs := crawler.Run(ctx, []string{u})

			// JS render crawl with a strict per-subdomain timeout so a hung Chrome
			// tab never blocks the whole pipeline.
			renderCtx, renderCancel := context.WithTimeout(ctx, 30*time.Second)
			if rendered := crawler.RenderCrawl(renderCtx, []string{u}, 20); len(rendered) > 0 {
				subURLs = append(subURLs, rendered...)
				logger.Info("[subdomain] %s — render crawl added %d URLs", u, len(rendered))
			} else {
				logger.Info("[subdomain] %s — render crawl returned 0 (timeout or unavailable), continuing", u)
			}
			renderCancel()

			// LLM browser agent: reasoning-driven navigation harvests real XHR/API surface
			agentCtx, agentCancel := context.WithTimeout(ctx, 45*time.Second)
			agentResult := browser.NavigateSmart(agentCtx, u, 15, nil)
			agentCancel()
			if len(agentResult.XHREndpoints) > 0 {
				subURLs = append(subURLs, agentResult.XHREndpoints...)
				logger.Info("[subdomain] %s — LLM agent harvested %d XHR endpoints", u, len(agentResult.XHREndpoints))
			}

			// Graceful degradation: if all crawlers returned nothing, use the base URL
			if len(subURLs) == 0 {
				subURLs = []string{u}
				logger.Info("[subdomain] %s — no URLs from crawlers, using base URL only", u)
			}

			mu.Lock()
			allURLs = append(allURLs, subURLs...)
			mu.Unlock()

			crawlerFindings := []types.Finding{}
			for _, ep := range subURLs {
				crawlerFindings = append(crawlerFindings, types.Finding{Type: "endpoint", Value: ep})
			}
			storage.Global.AppendResults(j.ID, []types.ModuleResult{{Module: "crawler", Target: u, Findings: crawlerFindings}})

			// Update persistent attack surface graph for this subdomain
			var nodes []storage.SurfaceNode
			for _, ep := range subURLs {
				nodes = append(nodes, storage.SurfaceNode{
					Domain: j.Target,
					URL:    ep,
					Method: "GET",
				})
			}
			mu.Lock()
			graphNodes = append(graphNodes, nodes...)
			mu.Unlock()

			// 2. JS COLLECTION & AI SCANNING
			var jsURLs []string
			jsKeywords := []string{"api", "auth", "admin", "config", "env", "internal", "v1", "v2", "graphql"}
			for _, ep := range subURLs {
				uLow := strings.ToLower(ep)
				if strings.Contains(uLow, ".js") || strings.Contains(uLow, "/js/") {
					jsURLs = append(jsURLs, ep)
					continue
				}
				for _, kw := range jsKeywords {
					if strings.Contains(uLow, kw) {
						jsURLs = append(jsURLs, ep)
						break
					}
				}
			}

			// Download and AI Analyze JS sequentially for this target
			downloadAndAnalyzeJS(ctx, j.ID, u, jsURLs, &jsContextMu, &rollingContext, &mu, &apiInsights)

			// Extracted static features from JS via jsanalyzer logic
			jsResults := runJSAnalyze(ctx, j.ID, target.Subdomain, jsURLs)
			storage.Global.AppendResults(j.ID, []types.ModuleResult{jsResults})

			// 3. STATISTICAL PARAMS
			subWithParams := params.Extract(subURLs)
			subHighRisk := params.GetHighRisk(subWithParams)
			mu.Lock()
			urlsWithParams = append(urlsWithParams, subWithParams...)
			highRiskParams = append(highRiskParams, subHighRisk...)
			mu.Unlock()

			paramFindings := []types.Finding{}
			for _, p := range subHighRisk {
				paramFindings = append(paramFindings, types.Finding{Type: "high_risk_param", Value: p})
			}
			storage.Global.AppendResults(j.ID, []types.ModuleResult{{Module: "params", Target: u, Findings: paramFindings}})

			// 4. DEEP RECON MODULES & DORKING
			apiResult := runAPIDiscovery(ctx, j.ID, u, []string{u})
			dorkingResult := dorking.Run(ctx, j.ID, u)
			storage.Global.AppendResults(j.ID, []types.ModuleResult{
				runRobotSitemap(ctx, j.ID, u, []string{u}),
				runBackupCheck(ctx, j.ID, u, []string{u}),
				runHeaders(ctx, j.ID, u, []string{u}),
				apiResult,
				dorkingResult,
			})

			var mappedEndpoints []string
			for _, f := range apiResult.Findings {
				if f.Type == "api_endpoint" {
					detail, _ := f.Meta["detail"].(string)
					mappedEndpoints = append(mappedEndpoints, fmt.Sprintf("%s at %s", detail, f.Value))
				}
			}
			if len(mappedEndpoints) > 0 {
				insights := ai.AnalyzeAPIEndpoints(ctx, u, mappedEndpoints)
				mu.Lock()
				apiInsights = append(apiInsights, insights...)
				mu.Unlock()
			}

			// 5. FUZZING
			fuzzFindings := []types.Finding{}
			var localFuzzPaths []string
			var localFuzzHits []obsEngine.FuzzHit
			hits := fuzz.Fuzz(ctx, u, nil)
			for _, h := range hits {
				fullURL := u + h.Path
				fuzzFindings = append(fuzzFindings, types.Finding{
					Type:  "path_found",
					Value: fullURL,
					Meta: map[string]any{
						"status":   h.Status,
						"size":     h.Size,
						"url":      u,
						"request":  h.Request,
						"response": h.Response,
					},
				})
				localFuzzPaths = append(localFuzzPaths, h.Path)
				localFuzzHits = append(localFuzzHits, obsEngine.FuzzHit{
					URL:      fullURL,
					Path:     h.Path,
					Status:   h.Status,
					Request:  h.Request,
					Response: h.Response,
				})
			}
			storage.Global.AppendResults(j.ID, []types.ModuleResult{{Module: "fuzz", Target: u, Findings: fuzzFindings}})
			mu.Lock()
			fuzzHitPaths = append(fuzzHitPaths, localFuzzPaths...)
			fuzzHitsGlobal = append(fuzzHitsGlobal, localFuzzHits...)
			mu.Unlock()

			// 6. NUCLEI — per-subdomain timeout (5 min max) so one slow target
			// cannot stall all remaining subdomains.
			nucleiCtx, nucleiCancel := context.WithTimeout(ctx, 5*time.Minute)
			aiNucleiTags := ai.SuggestNucleiTags(nucleiCtx, []string{"js"}, localFuzzPaths)
			findings, err := vuln.RunSmart(nucleiCtx, u, []string{"js"}, localFuzzPaths, aiNucleiTags)
			nucleiCancel()
			if err != nil && nucleiCtx.Err() != nil {
				logger.Warn("nuclei timeout on %s after 5min — keeping %d partial findings", u, len(findings))
			} else if err != nil {
				logger.Warn("nuclei failed on %s: %v", u, err)
			}
			if len(findings) > 0 {
				mu.Lock()
				allNucleiFindings = append(allNucleiFindings, findings...)
				mu.Unlock()
			}
			logger.Info("[subdomain] %s — pipeline complete: %d URLs, %d nuclei", u, len(subURLs), len(findings))
		}(sub)
	}
	wg.Wait()
	close(heartbeatStop)

	// Persist the full attack surface graph for this scan.
	graphDiff := storage.GraphDiff(j.Target, graphNodes)
	if graphDiff.NewTotal > 0 {
		logger.Info("attack graph: %d NEW endpoints since last scan for %s (prioritised)", graphDiff.NewTotal, j.Target)
	}
	if len(graphDiff.AuthDrop) > 0 {
		logger.Warn("attack graph: %d endpoints DROPPED auth requirement (potential bypass!) for %s", len(graphDiff.AuthDrop), j.Target)
	}
	if graphJSON, err := storage.GraphExport(j.Target); err == nil {
		storage.Global.SaveArtifact(j.ID, "attack_surface_graph.json", graphJSON)
	}
	storage.SaveLines(j.ID, "all_urls.txt", allURLs)
	storage.SaveLines(j.ID, "params.txt", urlsWithParams)
	storage.SaveLines(j.ID, "high_risk_params.txt", highRiskParams)

	if b, err := json.MarshalIndent(allNucleiFindings, "", "  "); err == nil {
		storage.Global.SaveArtifact(j.ID, "nuclei_results.json", b)
	}

	// Map allNucleiFindings to types.ModuleResult for UI pipeline
	vulnFindings := []types.Finding{}
	for _, f := range allNucleiFindings {
		vulnFindings = append(vulnFindings, types.Finding{
			Type:  f.Severity,
			Value: f.Name,
			Meta: map[string]any{
				"url":         f.URL,
				"template_id": f.TemplateID,
				"description": f.Info.Description,
				"tags":        f.Info.Tags,
				"matcher":     f.Matcher,
			},
		})
	}
	logger.Info("nuclei: total %d confirmed findings mapped to UI", len(vulnFindings))
	storage.Global.AppendResults(j.ID, []types.ModuleResult{{Module: "vuln", Target: j.Target, Findings: vulnFindings}})

	// ── PHASE 7: WEB VULNERABILITY SCAN ────────────────────────────────────────
	logger.Info("━━ PHASE 7: Web Vulnerability Scan ━━")
	webvulnRes := runWebVuln(ctx, j.ID, j.Target, allURLs, j.Options)
	storage.Global.AppendResults(j.ID, []types.ModuleResult{webvulnRes})
	logger.Info("PHASE 7 done — %d webvuln findings", len(webvulnRes.Findings))

	// ── PHASE 7.5: STATIC ANALYSIS (SEMGREP) ───────────────────────────────────
	logger.Info("━━ PHASE 7.5: Static Analysis (Semgrep) ━━")
	semData, extraEP := semgrep.Run(ctx, j.ID)
	if len(extraEP) > 0 {
		allURLs = append(allURLs, extraEP...)
		storage.SaveLines(j.ID, "all_urls.txt", allURLs)
	}
	semgrepFindings := []types.Finding{}
	for _, f := range semData {
		semgrepFindings = append(semgrepFindings, types.Finding{Type: f.Type, Value: f.Value, Meta: map[string]any{"file": f.Path, "severity": f.Severity, "line": f.Line}})
	}
	storage.Global.AppendResults(j.ID, []types.ModuleResult{{Module: "semgrep", Target: j.Target, Findings: semgrepFindings}})

	if b, err := json.MarshalIndent(semData, "", "  "); err == nil {
		storage.Global.SaveArtifact(j.ID, "semgrep.json", b)
	}
	logger.Info("PHASE 7.5 done — %d semgrep findings", len(semData))

	// ── PHASE 8: PRIORITIZATION ───────────────────────────────────────────────
	logger.Info("━━ PHASE 8: Priority Scoring ━━")

	scores := make(map[string]types.PriorityScore)
	paramSet := make(map[string]bool)
	for _, p := range urlsWithParams {
		paramSet[p] = true
	}
	hrParamSet := make(map[string]bool)
	for _, p := range highRiskParams {
		hrParamSet[p] = true
	}

	for _, sub := range activeTargets {
		u := fmt.Sprintf("%s://%s", sub.Scheme, sub.Subdomain)
		var siteFindings []vuln.Finding
		for _, f := range allNucleiFindings {
			if strings.HasPrefix(f.URL, u) {
				siteFindings = append(siteFindings, f)
			}
		}
		info := priority.TargetInfo{
			URL:            u,
			Subdomain:      sub,
			HasParams:      paramSet[u],
			HasHighRisk:    hrParamSet[u],
			SemgrepCount:   len(semData),
			NucleiFindings: siteFindings,
		}
		scores[u] = priority.Score(info)
	}

	highPriority := priority.FilterHighPriority(scores, 30)
	storage.SaveLines(j.ID, "high_priority_targets.txt", highPriority)
	if b, err := json.MarshalIndent(scores, "", "  "); err == nil {
		storage.Global.SaveArtifact(j.ID, "priority_scores.json", b)
	}

	priorityFindings := []types.Finding{}
	for target, pScore := range scores {
		priorityFindings = append(priorityFindings, types.Finding{Type: "target_score", Value: target, Meta: map[string]any{"score": pScore.Score, "reasons": pScore.Reasons}})
	}
	storage.Global.AppendResults(j.ID, []types.ModuleResult{{Module: "priority", Target: "global", Findings: priorityFindings}})

	logger.Info("PHASE 8 done — %d high-priority targets", len(highPriority))

	// ── PHASE 9: OBSERVATION ENGINE ───────────────────────────────────────────
	logger.Info("━━ PHASE 9: Observation Engine ━━")

	// Build JS findings for observation engine
	jsFindings := buildJSFindingsForObs(j.ID)

	obsInput := obsEngine.Input{
		JobID:           j.ID,
		Target:          j.Target,
		JSFindings:      jsFindings,
		SemgrepFindings: semData,
		NucleiFindings:  allNucleiFindings,
		FuzzHits:        fuzzHitsGlobal,
		AllEndpoints:    allURLs,
		TechStack:       collectTechStack(j.ID),
	}

	observations := obsEngine.Run(ctx, obsInput)
	logger.Info("PHASE 9 done — %d observations generated", len(observations))

	// Convert observation engine types to storage types
	var typeObs []types.Observation
	for _, o := range observations {
		var evs []types.Evidence
		for _, e := range o.Evidence {
			evs = append(evs, types.Evidence{
				Source:         e.Source,
				Type:           e.Type,
				Value:          e.Value,
				File:           e.File,
				Line:           e.Line,
				SourceEndpoint: e.SourceEndpoint,
			})
		}
		typeObs = append(typeObs, types.Observation{
			ID:            o.ID,
			JobID:         o.JobID,
			Title:         o.Title,
			Asset:         o.Asset,
			Evidence:      evs,
			WhyItMatters:  o.WhyItMatters,
			SuggestedTest: o.SuggestedTest,
			Confidence:    o.Confidence,
			Severity:      o.Severity,
			Score:         o.Score,
			Tags:          o.Tags,
			AIWriteup:     o.AIWriteup,
			CreatedAt:     o.CreatedAt,
		})
	}

	// Add AI API insights as observations
	for i, ins := range apiInsights {
		typeObs = append(typeObs, types.Observation{
			ID:            fmt.Sprintf("api-obs-%s-%d", j.ID, i),
			JobID:         j.ID,
			Title:         ins.Title,
			Asset:         strings.Join(ins.Assets, ", "),
			WhyItMatters:  ins.Reasoning,
			SuggestedTest: strings.Join(ins.SuggestedTests, "; "),
			Confidence:    ins.ConfidenceScore,
			Severity:      ins.Severity,
			Score:         ins.ConfidenceScore,
		})
	}

	if err := storage.Global.SaveObservations(j.ID, typeObs); err != nil {
		logger.Warn("failed to save observations: %v", err)
	}

	// ── PHASE 10: REPORT GENERATION ───────────────────────────────────────────
	logger.Info("━━ PHASE 10: Report Generation ━━")

	mdReport := report.GenerateMarkdown(j.ID, j.Target, typeObs)
	storage.Global.SaveArtifact(j.ID, "report.md", mdReport)

	jsonReport := report.GenerateJSON(j.ID, j.Target, typeObs)
	storage.Global.SaveArtifact(j.ID, "report.json", jsonReport)

	htmlReport := report.GenerateHTML(j.ID, j.Target, typeObs)
	storage.Global.SaveArtifact(j.ID, "report.html", htmlReport)

	logger.Info("PHASE 10 done — Reports saved (md, json, html)")

	// ── PHASE 11: ACUNETIX — Feed discovered targets into Acunetix ────────────
	if acunetix.IsConfigured() {
		logger.Info("━━ PHASE 11: Acunetix Integration ━━")
		runAcunetixPhase(context.Background(), j.ID, j.Target, aliveURLs)
		logger.Info("PHASE 11 done — Acunetix scans queued")
	}

	// ── DONE ─────────────────────────────────────────────────────────────────
	storage.Global.SetStatus(j.ID, "done")
	logger.JobDone(j.ID, j.Target, len(allNucleiFindings)+len(semData)+len(observations), time.Since(start))
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func downloadAndAnalyzeJS(ctx context.Context, jobID string, target string, urls []string, jsContextMu *sync.Mutex, rollingContext *string, mu *sync.Mutex, globalInsights *[]ai.AIInsight) {
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	client := &http.Client{Timeout: 10 * time.Second}

	for _, u := range urls {
		wg.Add(1)
		sem <- struct{}{}
		go func(jsURL string) {
			defer wg.Done()
			defer func() { <-sem }()

			req, err := http.NewRequestWithContext(ctx, "GET", jsURL, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode == 200 {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
				if len(body) > 0 {
					parsed, _ := url.Parse(jsURL)
					fname := filepath.Base(parsed.Path)
					if fname == "" || fname == "/" {
						fname = "index.js"
					}
					storage.Global.SaveArtifact(jobID, "js_files/"+parsed.Host+"/"+fname, body)

					// Gate: only run expensive AI analysis on JS files that contain detected secrets
					if jsBodyContainsSecret(string(body)) {
						jsContextMu.Lock()
						currentCtx := *rollingContext
						jsContextMu.Unlock()

						insights := ai.AnalyzeRawJS(ctx, target, jsURL, string(body), currentCtx)
						if len(insights) > 0 {
							mu.Lock()
							*globalInsights = append(*globalInsights, insights...)
							mu.Unlock()

							jsContextMu.Lock()
							for _, ins := range insights {
								*rollingContext += fmt.Sprintf("- [%s] %s: %s\n", ins.Severity, ins.Title, ins.Reasoning)
							}
							jsContextMu.Unlock()
						}
					}
				}
			}
		}(u)
	}
	wg.Wait()
}

// buildJSFindingsForObs converts stored jsanalyzer results to obsEngine.JSFinding.
func buildJSFindingsForObs(jobID string) []obsEngine.JSFinding {
	if storage.Global == nil {
		return nil
	}
	rec, ok := storage.Global.Get(jobID)
	if !ok {
		return nil
	}
	var out []obsEngine.JSFinding
	for _, r := range rec.Results {
		if r.Module == "jsanalyzer" {
			for _, f := range r.Findings {
				file := ""
				contextEP := ""
				if f.Meta != nil {
					if v, ok := f.Meta["file"].(string); ok {
						file = v
					}
					if v, ok := f.Meta["context_endpoint"].(string); ok {
						contextEP = v
					}
				}
				out = append(out, obsEngine.JSFinding{
					Type: f.Type, Value: f.Value, File: file,
					ContextEndpoint: contextEP,
				})
			}
		}
	}
	return out
}

// collectTechStack extracts detected tech stack from httpprobe results.
func collectTechStack(jobID string) []string {
	if storage.Global == nil {
		return nil
	}
	rec, ok := storage.Global.Get(jobID)
	if !ok {
		return nil
	}
	techSet := map[string]bool{}
	for _, r := range rec.Results {
		if r.Module == "httpprobe" {
			for _, f := range r.Findings {
				if f.Meta != nil {
					if techs, ok := f.Meta["tech"].([]interface{}); ok {
						for _, t := range techs {
							if s, ok := t.(string); ok {
								techSet[s] = true
							}
						}
					}
				}
			}
		}
	}
	var out []string
	for t := range techSet {
		out = append(out, t)
	}
	return out
}

// jsBodyContainsSecret returns true if the JS content contains patterns indicating
// a credential or API key is present. This gates expensive AI LLM analysis.
func jsBodyContainsSecret(body string) bool {
	secretSignals := []string{
		"AKIA",                 // AWS access key prefix
		"sk_live_",             // Stripe live key
		"ghp_", "gho_", "ghs_", // GitHub tokens
		"xox",                       // Slack tokens
		"-----BEGIN",                // PEM keys
		"eyJ",                       // JWT
		"AIza",                      // Google API key
		"SG.",                       // SendGrid
		"://",                       // DB connection strings
		"password", "passwd", "pwd", // Hardcoded passwords (lowercase check)
		"api_key", "apikey", "api-key",
		"secret_key", "client_secret",
		"access_token", "auth_token",
	}
	bodyLow := strings.ToLower(body)
	for _, signal := range secretSignals {
		if strings.Contains(bodyLow, strings.ToLower(signal)) {
			return true
		}
	}
	return false
}
