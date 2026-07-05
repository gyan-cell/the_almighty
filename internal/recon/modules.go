package recon

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/modules/apidiscovery"
	"the_almighty/internal/modules/backupcheck"
	"the_almighty/internal/modules/crawler"
	"the_almighty/internal/modules/dnsrecon"
	"the_almighty/internal/modules/fuzz"
	"the_almighty/internal/modules/headers"
	"the_almighty/internal/modules/httpprobe"
	"the_almighty/internal/modules/jsanalyzer"
	"the_almighty/internal/modules/portscan"
	"the_almighty/internal/modules/robotsitemap"
	"the_almighty/internal/modules/subdomain"
	"the_almighty/internal/modules/webvuln"
	whoismod "the_almighty/internal/modules/whois"
	"the_almighty/internal/storage"
	"the_almighty/internal/types"
	"the_almighty/internal/vuln"
)

// ── Subdomain ─────────────────────────────────────────────────────────────────

func runSubdomain(ctx context.Context, jobID, target string) []types.ModuleResult {
	logger.ModuleStart("subdomain", target)
	start := time.Now()

	subs := subdomain.Run(ctx, target)

	// Sort by status code: live first (200 before 3xx before others), unreachable last
	sort.Slice(subs, func(i, j int) bool {
		si, sj := subs[i].StatusCode, subs[j].StatusCode
		if si == sj {
			return subs[i].Subdomain < subs[j].Subdomain
		}
		if si == 0 {
			return false
		}
		if sj == 0 {
			return true
		}
		return si < sj
	})
	var lines []string
	for _, s := range subs {
		lines = append(lines, s.Subdomain)
	}
	_ = storage.SaveLines(jobID, "subdomains.txt", lines)
	_ = storage.SaveResult(jobID, "subdomains", subs)
	logger.ModuleDone("subdomain", target, len(subs), time.Since(start))

	main := types.ModuleResult{Module: "subdomain", Target: target}
	for _, s := range subs {
		main.Findings = append(main.Findings, types.Finding{
			Type:  "subdomain",
			Value: s.Subdomain,
			Meta: map[string]any{
				"ip":          s.IP,
				"source":      s.Source,
				"status_code": s.StatusCode,
				"status_text": s.StatusText,
				"scheme":      s.Scheme,
			},
		})
	}

	// Per-status-code buckets for UI tab filtering
	groups := make(map[int][]subdomain.Result)
	for _, s := range subs {
		groups[s.StatusCode] = append(groups[s.StatusCode], s)
	}
	all := []types.ModuleResult{main}
	for code, group := range groups {
		label := fmt.Sprintf("subdomain_%d", code)
		if code == 0 {
			label = "subdomain_unreachable"
		}
		mr := types.ModuleResult{Module: label, Target: target}
		for _, s := range group {
			mr.Findings = append(mr.Findings, types.Finding{
				Type:  "subdomain",
				Value: s.Subdomain,
				Meta:  map[string]any{"ip": s.IP, "source": s.Source},
			})
		}
		all = append(all, mr)
	}
	return all
}

// ── Port scan ─────────────────────────────────────────────────────────────────

func runPortScan(ctx context.Context, jobID, target string) types.ModuleResult {
	logger.ModuleStart("portscan", target)
	start := time.Now()
	ports := portscan.Scan(ctx, target, nil)
	_ = storage.SaveResult(jobID, "portscan", ports)
	logger.ModuleDone("portscan", target, len(ports), time.Since(start))

	mr := types.ModuleResult{Module: "portscan", Target: target}
	for _, p := range ports {
		mr.Findings = append(mr.Findings, types.Finding{
			Type:  "open_port",
			Value: fmt.Sprintf("%d/%s", p.Port, p.Service),
			Meta:  map[string]any{"banner": p.Banner},
		})
	}
	return mr
}

// ── HTTP probe ────────────────────────────────────────────────────────────────

func runHTTPProbe(ctx context.Context, jobID, target string, subs []subdomain.Result) types.ModuleResult {
	logger.ModuleStart("httpprobe", target)
	start := time.Now()

	var urls []string
	for _, base := range []string{target, "www." + target} {
		urls = append(urls, "https://"+base, "http://"+base)
	}
	for _, s := range subs {
		if s.StatusCode != 0 {
			urls = append(urls, "https://"+s.Subdomain, "http://"+s.Subdomain)
		}
	}
	probes := httpprobe.ProbeAll(ctx, urls, 30)
	_ = storage.SaveResult(jobID, "httpprobe", probes)
	logger.ModuleDone("httpprobe", target, len(probes), time.Since(start))

	mr := types.ModuleResult{Module: "httpprobe", Target: target}
	for _, p := range probes {
		if p == nil {
			continue
		}
		mr.Findings = append(mr.Findings, types.Finding{
			Type:  "http_service",
			Value: p.URL,
			Meta: map[string]any{
				"status_code": p.StatusCode,
				"status":      fmt.Sprintf("%d", p.StatusCode),
				"title":       p.Title,
				"server":      p.Server,
				"tech":        p.Technologies,
				"waf":         p.WAF,
			},
		})
	}
	return mr
}

// ── Fuzz ──────────────────────────────────────────────────────────────────────

func runFuzz(ctx context.Context, jobID, target string) types.ModuleResult {
	logger.ModuleStart("fuzz", target)
	start := time.Now()
	hits := fuzz.Fuzz(ctx, "https://"+target, nil)
	_ = storage.SaveResult(jobID, "fuzz", hits)
	logger.ModuleDone("fuzz", target, len(hits), time.Since(start))

	mr := types.ModuleResult{Module: "fuzz", Target: target}
	for _, h := range hits {
		mr.Findings = append(mr.Findings, types.Finding{
			Type:  "path_found",
			Value: h.Path,
			Meta:  map[string]any{"status": h.Status, "size": h.Size},
		})
	}
	return mr
}

// ── JS / Katana analyzer ──────────────────────────────────────────────────────

func runJSAnalyze(ctx context.Context, jobID, target string, extraURLs []string) types.ModuleResult {
	logger.ModuleStart("jsanalyzer", target)
	start := time.Now()

	targets := []string{"https://" + target, "http://" + target}
	targets = append(targets, extraURLs...)
	seen := map[string]bool{}
	var uniq []string
	for _, u := range targets {
		if !seen[u] {
			seen[u] = true
			uniq = append(uniq, u)
		}
	}

	findings := jsanalyzer.Analyze(ctx, jobID, uniq)
	_ = storage.SaveResult(jobID, "jsanalyzer", findings)
	logger.ModuleDone("jsanalyzer", target, len(findings), time.Since(start))

	mr := types.ModuleResult{Module: "jsanalyzer", Target: target}
	for _, f := range findings {
		meta := map[string]any{"file": f.File}
		if f.Line > 0 {
			meta["line"] = f.Line
		}
		if f.ContextEndpoint != "" {
			meta["context_endpoint"] = f.ContextEndpoint
		}
		mr.Findings = append(mr.Findings, types.Finding{
			Type:  f.Type,
			Value: f.Value,
			Meta:  meta,
		})
	}
	return mr
}

// ── Nuclei ────────────────────────────────────────────────────────────────────

func runNuclei(ctx context.Context, jobID, target string, tags []string) types.ModuleResult {
	logger.ModuleStart("vuln", target)
	start := time.Now()
	findings, err := vuln.Run(ctx, "https://"+target, tags)
	if err != nil {
		logger.ModuleError("vuln", target, err.Error())
	}
	_ = storage.SaveResult(jobID, "vuln", findings)
	logger.ModuleDone("vuln", target, len(findings), time.Since(start))
	return nucleiToMR("vuln", target, findings)
}

func runNucleiOnSubdomains(ctx context.Context, jobID string, subs []subdomain.Result, tags []string) types.ModuleResult {
	mr := types.ModuleResult{Module: "vuln_subdomains", Target: "subdomains"}
	var mu sync.Mutex
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup

	// Count live hosts up front so each goroutine can report N/total progress
	// (same live sub-progress treatment as the webvuln scanners).
	total := 0
	for _, s := range subs {
		if s.StatusCode != 0 {
			total++
		}
	}
	var doneCount int64

	for _, s := range subs {
		if s.StatusCode == 0 {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(sub subdomain.Result) {
			defer wg.Done()
			defer func() { <-sem }()
			st := time.Now()
			// Use the scheme that was confirmed working during HTTP probing.
			// Default to https if not set (passive-only results with no probe data).
			scheme := sub.Scheme
			if scheme == "" {
				scheme = "https"
			}
			targetURL := scheme + "://" + sub.Subdomain
			findings, err := vuln.Run(ctx, targetURL, tags)
			n := atomic.AddInt64(&doneCount, 1)
			if err != nil {
				logger.ModuleError("vuln_subdomains", sub.Subdomain, err.Error())
				logger.ScanStep("vuln_subdomains", sub.Subdomain, int(n), total, 0, time.Since(st))
				return
			}
			logger.ScanStep("vuln_subdomains", sub.Subdomain, int(n), total, len(findings), time.Since(st))
			subMR := nucleiToMR("vuln_subdomains", sub.Subdomain, findings)
			mu.Lock()
			mr.Findings = append(mr.Findings, subMR.Findings...)
			mu.Unlock()
		}(s)
	}
	wg.Wait()
	return mr
}

func nucleiToMR(module, target string, findings []vuln.Finding) types.ModuleResult {
	mr := types.ModuleResult{Module: module, Target: target}
	for _, f := range findings {
		mr.Findings = append(mr.Findings, types.Finding{
			Type:  f.Severity,
			Value: f.Name,
			Meta: map[string]any{
				"template_id": f.TemplateID,
				"url":         f.URL,
				"matcher":     f.Matcher,
				"description": f.Info.Description,
				"tags":        f.Info.Tags,
			},
		})
	}
	return mr
}

// ── Web Vulnerability Manual Scanners ────────────────────────────────────────

func runWebVuln(ctx context.Context, jobID, target string, extraURLs []string, opts map[string]any) types.ModuleResult {
	targets := []string{"https://" + target, "http://" + target}
	targets = append(targets, extraURLs...)

	// Wrap RenderCrawl with a timeout to prevent Chrome hangs
	renderCtx, renderCancel := context.WithTimeout(ctx, 45*time.Second)
	if rendered := crawler.RenderCrawl(renderCtx, []string{"https://" + target, "http://" + target}, 40); len(rendered) > 0 {
		targets = append(targets, rendered...)
		logger.Info("webvuln: JS-render crawl added %d endpoints", len(rendered))
	}
	renderCancel()

	seen := map[string]bool{}
	var uniq []string
	for _, u := range targets {
		if !seen[u] {
			seen[u] = true
			uniq = append(uniq, u)
		}
	}

	// Wrap webvuln.Run with a 15-minute protective timeout
	vulnCtx, vulnCancel := context.WithTimeout(ctx, 15*time.Minute)
	defer vulnCancel()

	res := webvuln.Run(vulnCtx, jobID, target, uniq)

	// Custom payload engine — fire user payloads / selected libraries across all
	// surfaces when requested via job options.
	if custom, sets, encs := payloadOpts(opts); len(custom) > 0 || len(sets) > 0 {
		// Wrap with a 5-minute timeout
		payloadCtx, payloadCancel := context.WithTimeout(ctx, 5*time.Minute)
		pf := webvuln.RunPayloads(payloadCtx, uniq, custom, sets, encs)
		payloadCancel()
		for i := range pf {
			pf[i] = webvuln.Enrich(pf[i])
		}
		res.Findings = append(res.Findings, pf...)
		logger.Info("webvuln: custom payloads produced %d findings", len(pf))
	}

	_ = storage.SaveResult(jobID, "webvuln", res)
	return res
}

// payloadOpts extracts custom payloads, library names, and encodings from job
// options (each accepts a []any, []string, or comma/newline-separated string).
func payloadOpts(opts map[string]any) (custom, sets, encs []string) {
	if opts == nil {
		return nil, nil, nil
	}
	return optStrings(opts["custom_payloads"]), optStrings(opts["payload_sets"]), optStrings(opts["payload_encodings"])
}

func optStrings(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if t == "" {
			return nil
		}
		f := func(r rune) bool { return r == ',' || r == '\n' }
		var out []string
		for _, s := range strings.FieldsFunc(t, f) {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// ── WHOIS ─────────────────────────────────────────────────────────────────────

func runWhois(ctx context.Context, jobID, target string) types.ModuleResult {
	logger.ModuleStart("whois", target)
	start := time.Now()
	result, err := whoismod.Lookup(ctx, target)
	if err != nil {
		logger.ModuleError("whois", target, err.Error())
		return types.ModuleResult{Module: "whois", Target: target}
	}
	_ = storage.SaveResult(jobID, "whois", result)
	logger.ModuleDone("whois", target, 1, time.Since(start))

	mr := types.ModuleResult{Module: "whois", Target: target}
	var findings []types.Finding
	if result.Registrar != "" {
		findings = append(findings, types.Finding{Type: "registrar", Value: result.Registrar})
	}
	if result.CreatedDate != "" {
		findings = append(findings, types.Finding{Type: "created_date", Value: result.CreatedDate})
	}
	if result.ExpiryDate != "" {
		findings = append(findings, types.Finding{Type: "expiry_date", Value: result.ExpiryDate})
	}
	if result.RegistrantOrg != "" {
		findings = append(findings, types.Finding{Type: "registrant_org", Value: result.RegistrantOrg})
	}
	if result.RegistrantEmail != "" {
		findings = append(findings, types.Finding{Type: "registrant_email", Value: result.RegistrantEmail})
	}
	if result.Country != "" {
		findings = append(findings, types.Finding{Type: "country", Value: result.Country})
	}
	if result.DNSSEC != "" {
		findings = append(findings, types.Finding{Type: "dnssec", Value: result.DNSSEC})
	}
	for _, ns := range result.Nameservers {
		findings = append(findings, types.Finding{Type: "nameserver", Value: ns})
	}
	for _, st := range result.Status {
		findings = append(findings, types.Finding{Type: "domain_status", Value: st})
	}
	mr.Findings = findings
	return mr
}

// ── DNS Deep Recon ────────────────────────────────────────────────────────────

func runDNSRecon(ctx context.Context, jobID, target string) types.ModuleResult {
	logger.ModuleStart("dnsrecon", target)
	start := time.Now()
	result := dnsrecon.Run(ctx, target)
	_ = storage.SaveResult(jobID, "dnsrecon", result)

	mr := types.ModuleResult{Module: "dnsrecon", Target: target}
	for _, r := range result.ARecords {
		mr.Findings = append(mr.Findings, types.Finding{Type: "A", Value: r.Value, Meta: map[string]any{"name": r.Name}})
	}
	for _, r := range result.AAAARecords {
		mr.Findings = append(mr.Findings, types.Finding{Type: "AAAA", Value: r.Value, Meta: map[string]any{"name": r.Name}})
	}
	for _, r := range result.MXRecords {
		mr.Findings = append(mr.Findings, types.Finding{Type: "MX", Value: r.Value})
	}
	for _, r := range result.NSRecords {
		mr.Findings = append(mr.Findings, types.Finding{Type: "NS", Value: r.Value})
	}
	for _, r := range result.TXTRecords {
		mr.Findings = append(mr.Findings, types.Finding{Type: "TXT", Value: r.Value, Meta: map[string]any{"name": r.Name}})
	}
	for _, r := range result.SRVRecords {
		mr.Findings = append(mr.Findings, types.Finding{Type: "SRV", Value: r.Value, Meta: map[string]any{"name": r.Name}})
	}
	for _, r := range result.PTRRecords {
		mr.Findings = append(mr.Findings, types.Finding{Type: "PTR", Value: r.Value, Meta: map[string]any{"name": r.Name}})
	}
	if result.SPFRecord != "" {
		mr.Findings = append(mr.Findings, types.Finding{Type: "SPF", Value: result.SPFRecord})
	}
	if result.DMARCRecord != "" {
		mr.Findings = append(mr.Findings, types.Finding{Type: "DMARC", Value: result.DMARCRecord})
	}
	if result.DKIMRecord != "" {
		mr.Findings = append(mr.Findings, types.Finding{Type: "DKIM", Value: result.DKIMRecord})
	}
	if result.ZoneTransferOK {
		for _, zt := range result.ZoneTransfer {
			mr.Findings = append(mr.Findings, types.Finding{Type: "zone_transfer", Value: zt})
		}
	}
	logger.ModuleDone("dnsrecon", target, len(mr.Findings), time.Since(start))
	return mr
}

// ── Security Headers ──────────────────────────────────────────────────────────

func runHeaders(ctx context.Context, jobID, target string, urls []string) types.ModuleResult {
	logger.ModuleStart("headers", target)
	start := time.Now()

	targets := []string{"https://" + target, "http://" + target}
	targets = append(targets, urls...)
	seen := map[string]bool{}
	var uniq []string
	for _, u := range targets {
		if !seen[u] {
			seen[u] = true
			uniq = append(uniq, u)
		}
	}

	results := headers.Analyze(ctx, uniq)
	_ = storage.SaveResult(jobID, "headers", results)

	mr := types.ModuleResult{Module: "headers", Target: target}
	for _, hr := range results {
		for _, f := range hr.Findings {
			mr.Findings = append(mr.Findings, types.Finding{
				Type:  f.Type,
				Value: f.Header,
				Meta: map[string]any{
					"url":      hr.URL,
					"severity": f.Severity,
					"detail":   f.Detail,
					"value":    f.Value,
				},
			})
		}
	}
	logger.ModuleDone("headers", target, len(mr.Findings), time.Since(start))
	return mr
}

// ── Robots.txt / Sitemap.xml ──────────────────────────────────────────────────

func runRobotSitemap(ctx context.Context, jobID, target string, urls []string) types.ModuleResult {
	logger.ModuleStart("robotsitemap", target)
	start := time.Now()

	targets := []string{"https://" + target, "http://" + target}
	targets = append(targets, urls...)
	seen := map[string]bool{}
	var uniq []string
	for _, u := range targets {
		if !seen[u] {
			seen[u] = true
			uniq = append(uniq, u)
		}
	}

	result := robotsitemap.Run(ctx, uniq)
	_ = storage.SaveResult(jobID, "robotsitemap", result)

	mr := types.ModuleResult{Module: "robotsitemap", Target: target}
	for _, p := range result.DisallowedPaths {
		mr.Findings = append(mr.Findings, types.Finding{Type: "disallowed_path", Value: p, Meta: map[string]any{"source": "robots.txt"}})
	}
	for _, f := range result.Findings {
		mr.Findings = append(mr.Findings, types.Finding{Type: f.Type, Value: f.Value, Meta: map[string]any{"source": f.Source}})
	}
	for _, u := range result.SitemapURLs {
		mr.Findings = append(mr.Findings, types.Finding{Type: "sitemap_url", Value: u, Meta: map[string]any{"source": "sitemap.xml"}})
	}
	logger.ModuleDone("robotsitemap", target, len(mr.Findings), time.Since(start))
	return mr
}

// ── Backup & Config Check ─────────────────────────────────────────────────────

func runBackupCheck(ctx context.Context, jobID, target string, urls []string) types.ModuleResult {
	logger.ModuleStart("backupcheck", target)
	start := time.Now()

	targets := []string{"https://" + target}
	targets = append(targets, urls...)
	seen := map[string]bool{}
	var uniq []string
	for _, u := range targets {
		if !seen[u] {
			seen[u] = true
			uniq = append(uniq, u)
		}
	}

	findings := backupcheck.Run(ctx, uniq)
	_ = storage.SaveResult(jobID, "backupcheck", findings)

	mr := types.ModuleResult{Module: "backupcheck", Target: target}
	for _, f := range findings {
		mr.Findings = append(mr.Findings, types.Finding{
			Type:  f.Category,
			Value: f.Path,
			Meta: map[string]any{
				"url":      f.URL,
				"status":   f.Status,
				"severity": f.Severity,
				"detail":   f.Detail,
			},
		})
	}
	logger.ModuleDone("backupcheck", target, len(mr.Findings), time.Since(start))
	return mr
}

// ── API Discovery ─────────────────────────────────────────────────────────────

func runAPIDiscovery(ctx context.Context, jobID, target string, urls []string) types.ModuleResult {
	logger.ModuleStart("apidiscovery", target)
	start := time.Now()

	targets := []string{"https://" + target, "http://" + target}
	targets = append(targets, urls...)
	seen := map[string]bool{}
	var uniq []string
	for _, u := range targets {
		// Only probe base URLs, not deep paths
		base := u
		if idx := strings.Index(u[8:], "/"); idx > 0 {
			base = u[:8+idx]
		}
		if !seen[base] {
			seen[base] = true
			uniq = append(uniq, base)
		}
	}

	findings := apidiscovery.Run(ctx, uniq)
	_ = storage.SaveResult(jobID, "apidiscovery", findings)

	mr := types.ModuleResult{Module: "apidiscovery", Target: target}
	for _, f := range findings {
		mr.Findings = append(mr.Findings, types.Finding{
			Type:  f.Type,
			Value: f.URL,
			Meta: map[string]any{
				"severity": f.Severity,
				"detail":   f.Detail,
			},
		})
	}
	logger.ModuleDone("apidiscovery", target, len(mr.Findings), time.Since(start))
	return mr
}
