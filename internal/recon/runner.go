package recon

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"the_almighty/internal/httpengine"
	"the_almighty/internal/logger"
	"the_almighty/internal/modules/acunetix"
	"the_almighty/internal/modules/dorking"
	"the_almighty/internal/modules/subdomain"
	"the_almighty/internal/storage"
	"the_almighty/internal/types"
)

// configureAuth sets up authenticated scanning for this job from its options:
//   - auth_cookie:  raw Cookie header value
//   - auth_header:  "Name: value" header
//   - auth_bearer:  bearer token (→ Authorization: Bearer …)
//   - login_url + login_user/login_pass (+ optional *_field): form login,
//     whose session cookie is captured into the shared jar.
func configureAuth(ctx context.Context, j types.Job) context.Context {
	if j.Options == nil {
		return ctx
	}
	headers := map[string]string{}
	if c, ok := j.Options["auth_cookie"].(string); ok && c != "" {
		headers["Cookie"] = strings.TrimPrefix(strings.TrimSpace(c), "Cookie: ")
	}
	if h, ok := j.Options["auth_header"].(string); ok && h != "" {
		if i := strings.Index(h, ":"); i > 0 {
			headers[strings.TrimSpace(h[:i])] = strings.TrimSpace(h[i+1:])
		}
	}
	if b, ok := j.Options["auth_bearer"].(string); ok && b != "" {
		headers["Authorization"] = "Bearer " + b
	}

	if lu, _ := j.Options["login_url"].(string); lu != "" {
		uf := strOpt(j.Options, "login_user_field", "username")
		pf := strOpt(j.Options, "login_pass_field", "password")
		user, _ := j.Options["login_user"].(string)
		pass, _ := j.Options["login_pass"].(string)
		if cookie, err := httpengine.FormLogin(ctx, lu, uf, pf, user, pass, nil); err != nil {
			logger.Warn("auth: form login failed: %v", err)
		} else {
			if cookie != "" {
				headers["Cookie"] = cookie
			}
			logger.Info("auth: form login to %s succeeded", lu)
		}
	}

	if len(headers) == 0 {
		return ctx
	}
	logger.Info("authenticated scanning enabled for job %s", j.ID)
	return httpengine.WithAuth(ctx, headers)
}

func strOpt(m map[string]any, k, def string) string {
	if v, ok := m[k].(string); ok && v != "" {
		return v
	}
	return def
}

func numOpt(m map[string]any, k string) (float64, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[k].(type) {
	case float64:
		return v, true
	case int:
		return float64(v), true
	case string:
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f, true
		}
	}
	return 0, false
}

func Run(j types.Job) {
	start := time.Now()
	logger.JobStart(j.ID, j.Target, j.Type)
	storage.Global.SetStatus(j.ID, "running")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
	defer cancel()

	// Authenticated scanning: session auth + IAST scan-id are carried in the
	// job's context (per-job, never shared between concurrent jobs).
	ctx = configureAuth(ctx, j)
	ctx = httpengine.WithScanID(ctx, j.ID)

	// Scope guard: restrict all scan traffic to the target's registrable domain
	// (its subdomains included), plus any explicit extra scope. Out-of-scope
	// links/redirects surfaced by crawling are refused. Disable with no_scope.
	if noScope, _ := j.Options["no_scope"].(bool); !noScope {
		scope := []string{j.Target}
		scope = append(scope, optStrings(j.Options["scope_hosts"])...)
		ctx = httpengine.WithScope(ctx, scope)
	}
	// Optional per-host throttle for safe scanning of production targets.
	if rps, ok := numOpt(j.Options, "rate_limit_rps"); ok && rps > 0 {
		httpengine.SetRateLimit(0, time.Duration(float64(time.Second)/rps))
	}
	if conc, ok := numOpt(j.Options, "max_conc_per_host"); ok && conc > 0 {
		httpengine.SetRateLimit(int(conc), 0)
	}

	switch j.Type {
	case "full":
		logger.Info("full recon pipeline starting for %s", j.Target)

		// 1. WHOIS lookup
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runWhois(ctx, j.ID, j.Target),
		})

		// 2. DNS deep recon
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runDNSRecon(ctx, j.ID, j.Target),
		})

		// 3. Passive subdomain enumeration
		subResults := runSubdomain(ctx, j.ID, j.Target)
		for _, r := range subResults {
			storage.Global.AppendResults(j.ID, []types.ModuleResult{r})
		}

		// Extract live subdomain list for downstream modules
		var allSubs []subdomain.Result
		if len(subResults) > 0 {
			for _, f := range subResults[0].Findings {
				ip, _ := f.Meta["ip"].(string)
				src, _ := f.Meta["source"].(string)
				sc, _ := f.Meta["status_code"].(int)
				st, _ := f.Meta["status_text"].(string)
				scheme, _ := f.Meta["scheme"].(string)
				allSubs = append(allSubs, subdomain.Result{
					Subdomain:  f.Value,
					IP:         ip,
					Source:     src,
					StatusCode: sc,
					StatusText: st,
					Scheme:     scheme,
				})
			}
		}

		// 4. Port scan on root target
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runPortScan(ctx, j.ID, j.Target),
		})

		// 5. HTTP probe on root target + all live subs
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runHTTPProbe(ctx, j.ID, j.Target, allSubs),
		})

		// 6. Robots.txt / Sitemap.xml
		liveURLs := collectLiveURLs(j.Target, allSubs)
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runRobotSitemap(ctx, j.ID, j.Target, liveURLs),
		})

		// 7. Backup & config file checker
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runBackupCheck(ctx, j.ID, j.Target, liveURLs),
		})

		// 8. Security headers analysis
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runHeaders(ctx, j.ID, j.Target, liveURLs),
		})

		// 9. API discovery
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runAPIDiscovery(ctx, j.ID, j.Target, liveURLs),
		})

		// 10. Directory fuzzing on root target
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runFuzz(ctx, j.ID, j.Target),
		})

		// 11. Katana JS analysis on root target + all live subs
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runJSAnalyze(ctx, j.ID, j.Target, liveURLs),
		})

		// 12. Nuclei on root target
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runNuclei(ctx, j.ID, j.Target, nil),
		})

		// 13. Nuclei on every live subdomain
		if len(allSubs) > 0 {
			storage.Global.AppendResults(j.ID, []types.ModuleResult{
				runNucleiOnSubdomains(ctx, j.ID, allSubs, nil),
			})
		} else {
			storage.Global.AppendResults(j.ID, []types.ModuleResult{{
				Module:   "vuln_subdomains",
				Target:   j.Target,
				Findings: []types.Finding{},
			}})
		}

		// 14. Manual Web Vulnerability Scanners
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runWebVuln(ctx, j.ID, j.Target, liveURLs, j.Options),
		})

		// 15. Acunetix — create target group + launch full scans
		if acunetix.IsConfigured() {
			runAcunetixPhase(ctx, j.ID, j.Target, liveURLs)
		} else {
			storage.Global.AppendResults(j.ID, []types.ModuleResult{{
				Module:   "acunetix",
				Target:   j.Target,
				Findings: []types.Finding{},
			}})
		}

	case "subdomain":
		subResults := runSubdomain(ctx, j.ID, j.Target)
		for _, r := range subResults {
			storage.Global.AppendResults(j.ID, []types.ModuleResult{r})
		}
		// After enumeration: send every live subdomain to Acunetix as its own target,
		// grouped under one new group named after this job.
		if acunetix.IsConfigured() {
			liveURLs := buildLiveURLsFromSubResults(subResults)
			runAcunetixPhase(ctx, j.ID, j.Target, liveURLs)
		}
	case "portscan":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runPortScan(ctx, j.ID, j.Target),
		})
	case "httpprobe":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runHTTPProbe(ctx, j.ID, j.Target, nil),
		})
	case "fuzz":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runFuzz(ctx, j.ID, j.Target),
		})
	case "jsanalyze":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runJSAnalyze(ctx, j.ID, j.Target, nil),
		})
	case "vuln":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runNuclei(ctx, j.ID, j.Target, nil),
		})
	case "webvuln":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runWebVuln(ctx, j.ID, j.Target, nil, j.Options),
		})
	case "whois":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runWhois(ctx, j.ID, j.Target),
		})
	case "dnsrecon":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runDNSRecon(ctx, j.ID, j.Target),
		})
	case "headers":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runHeaders(ctx, j.ID, j.Target, nil),
		})
	case "robotsitemap":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runRobotSitemap(ctx, j.ID, j.Target, nil),
		})
	case "backupcheck":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runBackupCheck(ctx, j.ID, j.Target, nil),
		})
	case "apidiscovery":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			runAPIDiscovery(ctx, j.ID, j.Target, nil),
		})
	case "dorking":
		storage.Global.AppendResults(j.ID, []types.ModuleResult{
			dorking.Run(ctx, j.ID, j.Target),
		})
	case "acunetix":
		// Standalone job: launch Acunetix scans for targets supplied via options.
		// options.targets — JSON array of URLs, or falls back to just the root target.
		targets := extractJobTargets(j)
		runAcunetixPhase(ctx, j.ID, j.Target, targets)
	case "bounty", "bounty_subs":
		RunBountyPipeline(j)
		return // RunBountyPipeline manages its own results/status tracking
	case "recon_pipeline":
		RunReconPipeline(j)
		return // RunReconPipeline manages its own status
	case "sast":
		// Source-only static analysis: reuse the pipeline but skip passive/active
		// recon so only the SAST phase runs (needs options.source_dir).
		if j.Options == nil {
			j.Options = map[string]any{}
		}
		j.Options["skip_passive"] = true
		j.Options["skip_active"] = true
		RunReconPipeline(j)
		return
	default:
		logger.JobError(j.ID, j.Target, "unknown job type: "+j.Type)
		storage.Global.SetStatus(j.ID, "error")
		return
	}

	storage.Global.SetStatus(j.ID, "done")
	rec, _ := storage.Global.Get(j.ID)
	total := 0
	for _, r := range rec.Results {
		total += len(r.Findings)
	}
	logger.JobDone(j.ID, j.Target, total, time.Since(start))
}

// collectLiveURLs builds URLs for the root target + all live subdomains.
// Dead subdomains (StatusCode == 0) are strictly excluded.
// Each live subdomain is added using its confirmed working scheme.
// The root domain is always included with both schemes.
func collectLiveURLs(root string, subs []subdomain.Result) []string {
	seen := map[string]bool{}
	var urls []string
	push := func(u string) {
		if u != "" && !seen[u] {
			seen[u] = true
			urls = append(urls, u)
		}
	}
	// Always include the root with both schemes
	push("https://" + root)
	push("http://" + root)
	for _, s := range subs {
		if s.StatusCode == 0 {
			continue // dead — skip entirely
		}
		// Use the scheme that was confirmed working during HTTP probing
		scheme := s.Scheme
		if scheme == "" {
			scheme = "https"
		}
		push(scheme + "://" + s.Subdomain)
	}
	return urls
}

// runAcunetixPhase sends all live targets to Acunetix and persists the result.
func runAcunetixPhase(ctx context.Context, jobID, rootDomain string, targetURLs []string) {
	logger.Info("acunetix[%s]: launching full scan for %d targets", jobID, len(targetURLs))
	result, err := acunetix.Run(jobID, rootDomain, targetURLs)
	if err != nil {
		logger.Warn("acunetix[%s]: integration error: %v", jobID, err)
		storage.Global.AppendResults(jobID, []types.ModuleResult{{
			Module:   "acunetix",
			Target:   rootDomain,
			Findings: []types.Finding{{Type: "error", Value: err.Error()}},
		}})
		return
	}
	if result == nil {
		return
	}

	var findings []types.Finding
	findings = append(findings, types.Finding{
		Type:  "group",
		Value: result.GroupID,
		Meta:  map[string]any{"url": result.GroupURL},
	})
	for _, sr := range result.Scans {
		f := types.Finding{
			Type:  "scan_launched",
			Value: sr.Target,
			Meta: map[string]any{
				"target_id": sr.TargetID,
				"scan_id":   sr.ScanID,
				"group_id":  sr.GroupID,
			},
		}
		if sr.Error != "" {
			f.Type = "scan_error"
			f.Meta["error"] = sr.Error
		}
		findings = append(findings, f)
	}
	storage.Global.AppendResults(jobID, []types.ModuleResult{{
		Module:   "acunetix",
		Target:   rootDomain,
		Findings: findings,
	}})
	logger.Info("acunetix[%s]: ✔ %d scans launched — group %s", jobID, len(result.Scans), result.GroupURL)
}

// buildLiveURLsFromSubResults extracts live subdomain URLs from a subdomain
// scan's ModuleResult list so they can be fed directly into Acunetix.
//
// Rules:
//   - Only subdomains with a non-zero status_code are included (dead = skip).
//   - The confirmed working scheme from HTTP probing is used.
//   - Deduplication is enforced across the full URL.
func buildLiveURLsFromSubResults(results []types.ModuleResult) []string {
	seen := map[string]bool{}
	var urls []string
	add := func(u string) {
		if u != "" && !seen[u] {
			seen[u] = true
			urls = append(urls, u)
		}
	}
	for _, mr := range results {
		if mr.Module != "subdomain" {
			continue
		}
		for _, f := range mr.Findings {
			if f.Type != "subdomain" {
				continue
			}
			// Resolve status_code — may be int or float64 after JSON round-trip
			var sc int
			switch v := f.Meta["status_code"].(type) {
			case int:
				sc = v
			case float64:
				sc = int(v)
			}
			if sc == 0 {
				continue // unreachable — exclude from Acunetix
			}
			scheme, _ := f.Meta["scheme"].(string)
			if scheme == "" {
				scheme = "https"
			}
			add(scheme + "://" + f.Value)
		}
	}
	return urls
}

// extractJobTargets reads the "targets" option from a job (array of URLs)
// or falls back to the root target domain.
func extractJobTargets(j types.Job) []string {
	if j.Options != nil {
		if raw, ok := j.Options["targets"].([]interface{}); ok {
			var out []string
			for _, v := range raw {
				if s, ok := v.(string); ok && s != "" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
		if s, ok := j.Options["targets"].(string); ok && s != "" {
			return []string{s}
		}
	}
	return []string{fmt.Sprintf("https://%s", j.Target)}
}
