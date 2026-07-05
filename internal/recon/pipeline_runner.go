package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"the_almighty/internal/ai"
	"the_almighty/internal/logger"
	"the_almighty/internal/modules/asn"
	"the_almighty/internal/modules/emailharvest"
	"the_almighty/internal/modules/githubdork"
	"the_almighty/internal/modules/httpprobe"
	"the_almighty/internal/modules/s3enum"
	"the_almighty/internal/modules/sast"
	"the_almighty/internal/modules/shodan"
	"the_almighty/internal/modules/subdomain"
	"the_almighty/internal/modules/vhost"
	"the_almighty/internal/modules/wayback"
	"the_almighty/internal/pipeline"
	"the_almighty/internal/storage"
	"the_almighty/internal/types"
)

// RunReconPipeline runs the full new recon pipeline as a job type.
// Results are written to storage progressively so the UI can stream them.
func RunReconPipeline(j types.Job) {
	start := time.Now()
	logger.JobStart(j.ID, j.Target, j.Type)
	storage.Global.SetStatus(j.ID, "running")

	// Options from job
	shodanKey := optStr(j.Options, "shodan_key")
	githubToken := optStr(j.Options, "github_token")
	skipPassive := optBool(j.Options, "skip_passive")
	skipActive := optBool(j.Options, "skip_active")
	skipSAST := optBool(j.Options, "skip_sast")
	sourceDir := optStr(j.Options, "source_dir")
	runAI := optBool(j.Options, "ai_analyze")

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Minute)
	defer cancel()

	var allPipelineFindings []pipeline.Finding

	// ── Phase 1: Passive ────────────────────────────────────────────────────────
	if !skipPassive {
		logger.Info("recon_pipeline[%s]: Phase 1 — Passive Recon", j.Target)
		passiveFindings := runPassivePhase(ctx, j.ID, j.Target, shodanKey, githubToken)
		allPipelineFindings = append(allPipelineFindings, passiveFindings...)
		savePipelineFindings(j.ID, "passive_recon", passiveFindings)
		logger.Info("recon_pipeline[%s]: passive complete — %d findings", j.Target, len(passiveFindings))
	}

	// ── Phase 2: Active ─────────────────────────────────────────────────────────
	if !skipActive {
		logger.Info("recon_pipeline[%s]: Phase 2 — Active Recon", j.Target)
		subdomains := extractSubdomainTargets(allPipelineFindings)
		activeFindings := runActivePhase(ctx, j.ID, j.Target, subdomains)
		allPipelineFindings = append(allPipelineFindings, activeFindings...)
		savePipelineFindings(j.ID, "active_recon", activeFindings)
		logger.Info("recon_pipeline[%s]: active complete — %d findings", j.Target, len(activeFindings))
	}

	// ── Phase 3: SAST ───────────────────────────────────────────────────────────
	if !skipSAST && sourceDir != "" {
		logger.Info("recon_pipeline[%s]: Phase 3 — SAST (%s)", j.Target, sourceDir)
		sastFindings := runSASTPhase(ctx, j.ID, sourceDir)
		allPipelineFindings = append(allPipelineFindings, sastFindings...)
		savePipelineFindings(j.ID, "sast", sastFindings)
		logger.Info("recon_pipeline[%s]: sast complete — %d findings", j.Target, len(sastFindings))
	}

	// ── Phase 4: AI Analysis ────────────────────────────────────────────────────
	if runAI && len(allPipelineFindings) > 0 {
		logger.Info("recon_pipeline[%s]: Phase 4 — AI Analysis", j.Target)
		aiFindings := runAIPhase(ctx, j.Target, allPipelineFindings)
		savePipelineFindings(j.ID, "ai_analysis", aiFindings)
		logger.Info("recon_pipeline[%s]: AI analysis complete — %d hypotheses", j.Target, len(aiFindings))
	}

	// ── Final report artifact ───────────────────────────────────────────────────
	report := pipeline.Aggregate(j.Target, start, allPipelineFindings)
	if b, err := json.MarshalIndent(report, "", "  "); err == nil {
		storage.Global.SaveArtifact(j.ID, "recon_pipeline_report.json", b)
	}

	storage.Global.SetStatus(j.ID, "done")
	logger.JobDone(j.ID, j.Target, len(allPipelineFindings), time.Since(start))
}

// ─── Phase runners ─────────────────────────────────────────────────────────────

func runPassivePhase(ctx context.Context, jobID, target, shodanKey, githubToken string) []pipeline.Finding {
	var findings []pipeline.Finding

	// 1. Subdomain enumeration
	logger.Info("  [passive] subdomain enumeration...")
	subs := subdomain.Run(ctx, target)
	for _, s := range subs {
		logger.SubdomainFound(s.Subdomain, s.IP, "recon_pipeline")
		findings = append(findings, pipeline.MakeFinding(
			"passive", "subdomain", s.Subdomain, pipeline.SevInfo,
			"Subdomain: "+s.Subdomain,
			fmt.Sprintf("IP: %s | Source: %s", s.IP, s.Source),
			pipeline.SubdomainFinding{Subdomain: s.Subdomain, IPs: []string{s.IP}, Source: s.Source},
		))
	}

	// 2. ASN lookup
	logger.Info("  [passive] ASN lookup...")
	if asnInfo, err := asn.Lookup(ctx, target, ""); err == nil && asnInfo != nil {
		findings = append(findings, pipeline.MakeFinding(
			"passive", "asn", target, pipeline.SevInfo,
			fmt.Sprintf("ASN: %s | Org: %s", asnInfo.ASN, asnInfo.Org),
			fmt.Sprintf("Country: %s | Route: %s", asnInfo.Country, asnInfo.Route),
			asnInfo,
		))
	}

	// 3. Wayback / Common Crawl
	logger.Info("  [passive] wayback/commoncrawl...")
	wscanner := &wayback.Scanner{Domain: target, Limit: 10000}
	if wf, err := wscanner.Run(ctx); err == nil {
		findings = append(findings, wf...)
	}

	// 4. GitHub dorking
	if githubToken != "" {
		logger.Info("  [passive] github dorking...")
		gs := &githubdork.Scanner{Target: target, Token: githubToken}
		if gf, err := gs.Run(ctx); err == nil {
			findings = append(findings, gf...)
		}
	}

	// 5. Shodan
	if shodanKey != "" {
		logger.Info("  [passive] shodan lookup...")
		if results, err := shodan.Search(ctx, fmt.Sprintf("hostname:%s", target), shodanKey, 1); err == nil {
			for _, m := range results.Matches {
				for _, p := range m.Ports {
					findings = append(findings, pipeline.MakeFinding(
						"passive", "port", m.IP, pipeline.SevInfo,
						fmt.Sprintf("Shodan: port %d open on %s", p, m.IP),
						fmt.Sprintf("Org: %s | ASN: %s", m.Org, m.ASN),
						pipeline.PortFinding{Host: m.IP, Port: p},
					))
				}
			}
		}
	}

	// 6. Email harvesting
	logger.Info("  [passive] email harvesting...")
	emailResults, _ := emailharvest.HarvestFromURL(ctx, "https://"+target)
	for _, er := range emailResults {
		findings = append(findings, pipeline.MakeFinding(
			"passive", "email", er.Email, pipeline.SevInfo,
			"Email: "+er.Email,
			"Harvested from "+target,
			map[string]string{"email": er.Email, "source": er.Source},
		))
	}

	return findings
}

func runActivePhase(ctx context.Context, jobID, target string, knownSubs []string) []pipeline.Finding {
	var findings []pipeline.Finding

	// 1. HTTP probe all subdomains
	if len(knownSubs) > 0 {
		logger.Info("  [active] HTTP probing %d hosts...", len(knownSubs))
		var urls []string
		for _, s := range knownSubs {
			urls = append(urls, "https://"+s, "http://"+s)
		}
		results := httpprobe.ProbeAll(ctx, urls, 30)
		for _, r := range results {
			sev := pipeline.SevInfo
			if r.StatusCode >= 500 {
				sev = pipeline.SevMedium
			}
			findings = append(findings, pipeline.MakeFinding(
				"active", "http_probe", r.URL, sev,
				fmt.Sprintf("HTTP %d: %s", r.StatusCode, r.Title),
				fmt.Sprintf("Tech: %v | WAF: %s | Server: %s", r.Technologies, r.WAF, r.Server),
				r,
			))
		}
	}

	// 2. VHost brute-force
	logger.Info("  [active] vhost brute-force...")
	ips := resolveToIPs(target)
	if len(ips) > 0 {
		vs := &vhost.Scanner{IPs: ips, Domain: target, Concurrency: 20}
		if vf, err := vs.Run(ctx); err == nil {
			findings = append(findings, vf...)
		}
	}

	// 3. Cloud bucket enumeration
	logger.Info("  [active] cloud bucket enumeration...")
	s3s := &s3enum.Scanner{Target: target, Concurrency: 30}
	if sf, err := s3s.Run(ctx); err == nil {
		findings = append(findings, sf...)
	}

	return findings
}

func runSASTPhase(ctx context.Context, jobID, sourceDir string) []pipeline.Finding {
	var findings []pipeline.Finding

	logger.Info("  [sast] AST scanner...")
	astScanner := &sast.ASTScanner{Dir: sourceDir}
	if af, err := astScanner.Run(ctx); err == nil {
		findings = append(findings, af...)
	}

	logger.Info("  [sast] secret scanner...")
	secretScanner := &sast.SecretScanner{Dir: sourceDir}
	if sf, err := secretScanner.Run(ctx); err == nil {
		findings = append(findings, sf...)
	}

	logger.Info("  [sast] gitleaks...")
	glScanner := &sast.GitleaksScanner{Dir: sourceDir}
	if gf, err := glScanner.Run(ctx); err == nil {
		findings = append(findings, gf...)
	}

	logger.Info("  [sast] govulncheck...")
	gvScanner := &sast.GovulncheckScanner{Dir: sourceDir}
	if gvf, err := gvScanner.Run(ctx); err == nil {
		findings = append(findings, gvf...)
	}

	return findings
}

func runAIPhase(ctx context.Context, target string, findings []pipeline.Finding) []pipeline.Finding {
	client := ai.GetClient()
	if !client.IsAvailable() {
		logger.Warn("recon_pipeline: AI phase skipped — Ollama not running")
		return nil
	}

	var docs []ai.Document
	for i, f := range findings {
		docs = append(docs, ai.Document{
			ID:      fmt.Sprintf("f%d", i),
			Content: fmt.Sprintf("[%s] %s — %s", f.Type, f.Title, f.Description),
			Source:  fmt.Sprintf("%s:%s", f.Phase, f.Target),
		})
	}

	queries := []string{
		"Identify injection vulnerabilities: SQL injection, command injection, SSRF, path traversal",
		"Identify exposed credentials, API keys, or sensitive data",
		"Identify infrastructure misconfigurations and attack surface weaknesses",
		"Identify attack chains that combine multiple findings for privilege escalation or RCE",
	}

	seen := map[string]struct{}{}
	var out []pipeline.Finding

	for _, q := range queries {
		hyps, err := ai.LocalAnalyzeFindings(ctx, target, docs, q, 6)
		if err != nil {
			logger.Warn("recon_pipeline: AI query failed: %v", err)
			continue
		}
		for _, h := range hyps {
			if _, dup := seen[h.Hypothesis]; dup {
				continue
			}
			seen[h.Hypothesis] = struct{}{}
			out = append(out, pipeline.MakeFinding(
				"ai_analysis", "vuln_hypothesis", target,
				pipeline.Severity(h.Severity),
				h.Hypothesis,
				h.Evidence,
				h,
			))
		}
	}
	return out
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

// savePipelineFindings converts pipeline.Finding → types.ModuleResult and persists to storage.
func savePipelineFindings(jobID, module string, findings []pipeline.Finding) {
	if len(findings) == 0 {
		return
	}
	var tf []types.Finding
	for _, f := range findings {
		meta := map[string]any{
			"phase":       f.Phase,
			"severity":    string(f.Severity),
			"description": f.Description,
		}
		// Encode the typed evidence as meta
		if f.Evidence != nil {
			if b, err := json.Marshal(f.Evidence); err == nil {
				var m map[string]any
				if json.Unmarshal(b, &m) == nil {
					for k, v := range m {
						meta[k] = v
					}
				}
			}
		}
		tf = append(tf, types.Finding{
			Type:  f.Type,
			Value: f.Target,
			Meta:  meta,
		})
	}
	storage.Global.AppendResults(jobID, []types.ModuleResult{
		{Module: module, Findings: tf},
	})
}

func extractSubdomainTargets(findings []pipeline.Finding) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, f := range findings {
		if f.Type == "subdomain" {
			if _, dup := seen[f.Target]; !dup {
				seen[f.Target] = struct{}{}
				out = append(out, f.Target)
			}
		}
	}
	return out
}

func resolveToIPs(domain string) []string {
	addrs, err := net.LookupHost(domain)
	if err != nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, a := range addrs {
		if _, dup := seen[a]; !dup {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

func optStr(opts map[string]any, key string) string {
	if opts == nil {
		return ""
	}
	if v, ok := opts[key].(string); ok {
		return v
	}
	return ""
}

func optBool(opts map[string]any, key string) bool {
	if opts == nil {
		return false
	}
	if v, ok := opts[key].(bool); ok {
		return v
	}
	return false
}
