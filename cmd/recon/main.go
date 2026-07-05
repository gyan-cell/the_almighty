// Command recon is the unified CLI for the the_almighty security recon pipeline.
// It wires all phases together with cobra flags and errgroup concurrency.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"

	"the_almighty/internal/ai"
	"the_almighty/internal/modules/asn"
	"the_almighty/internal/modules/emailharvest"
	"the_almighty/internal/modules/githubdork"
	"the_almighty/internal/modules/httpprobe"
	"the_almighty/internal/modules/s3enum"
	"the_almighty/internal/modules/sast"
	"the_almighty/internal/modules/screenshot"
	"the_almighty/internal/modules/shodan"
	"the_almighty/internal/modules/subdomain"
	"the_almighty/internal/modules/subdomain/permute"
	"the_almighty/internal/modules/vhost"
	"the_almighty/internal/modules/wayback"
	"the_almighty/internal/pipeline"
)

func main() {
	if err := rootCmd().Execute(); err != nil {
		log.Fatal(err)
	}
}

func rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "recon",
		Short: "the_almighty recon — production-grade security reconnaissance pipeline",
		Long: `the_almighty recon

Phases:
  passive    WHOIS, DNS, CT logs, passive subdomain sources, Wayback, Shodan, GitHub dorks
  active     Subdomain brute-force + permutation, vhost, HTTP probe, port scan, S3 enum, screenshots
  sast       AST analysis, secret scanning, gitleaks, govulncheck, binary hardening

All phases run concurrently. Results are aggregated into a unified JSON report.`,
	}
	root.AddCommand(scanCmd(), sastCmd(), analyzeCmd())
	return root
}

// ─── scan command ─────────────────────────────────────────────────────────────

func scanCmd() *cobra.Command {
	var (
		domain      string
		output      string
		timeout     int
		concurrency int
		shodanKey   string
		githubToken string
		hunterKey   string
		ipinfoToken string
		screenshots bool
		screensDir  string
		wordlist    string
		noPassive   bool
		noActive    bool
	)

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Run full passive + active recon against a domain",
		Example: `  recon scan -d example.com -o report.json
  recon scan -d example.com --shodan-key $KEY --github-token $TOKEN
  recon scan -d example.com --screenshots --screens-dir ./screens`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if domain == "" {
				return fmt.Errorf("--domain is required")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
			defer cancel()

			start := time.Now()
			log.Printf("[recon] Starting scan for %s (timeout: %ds)", domain, timeout)

			// ── Phase 1: Passive ─────────────────────────────────────────────
			var passiveFindings []pipeline.Finding
			if !noPassive {
				log.Println("[recon] Phase 1: Passive recon...")
				pf, err := runPassive(ctx, domain, shodanKey, githubToken, hunterKey, ipinfoToken)
				if err != nil {
					log.Printf("[recon] passive phase error: %v", err)
				}
				passiveFindings = pf
				log.Printf("[recon] Phase 1 complete: %d findings", len(passiveFindings))
			}

			// Extract discovered subdomains from Phase 1
			subdomainsDiscovered := extractSubdomains(passiveFindings)
			log.Printf("[recon] Discovered %d unique subdomains from passive phase", len(subdomainsDiscovered))

			// ── Phase 2: Active ──────────────────────────────────────────────
			var activeFindings []pipeline.Finding
			if !noActive {
				log.Println("[recon] Phase 2: Active recon...")
				af, err := runActive(ctx, domain, subdomainsDiscovered, wordlist, concurrency, screenshots, screensDir)
				if err != nil {
					log.Printf("[recon] active phase error: %v", err)
				}
				activeFindings = af
				log.Printf("[recon] Phase 2 complete: %d findings", len(activeFindings))
			}

			// ── Aggregate ────────────────────────────────────────────────────
			all := append(passiveFindings, activeFindings...)
			report := pipeline.Aggregate(domain, start, all)

			return writeReport(report, output)
		},
	}

	cmd.Flags().StringVarP(&domain, "domain", "d", "", "Target domain (required)")
	cmd.Flags().StringVarP(&output, "output", "o", "recon_report.json", "Output JSON report path")
	cmd.Flags().IntVarP(&timeout, "timeout", "t", 600, "Global timeout in seconds")
	cmd.Flags().IntVar(&concurrency, "concurrency", 50, "Concurrency for active scans")
	cmd.Flags().StringVar(&shodanKey, "shodan-key", os.Getenv("SHODAN_API_KEY"), "Shodan API key")
	cmd.Flags().StringVar(&githubToken, "github-token", os.Getenv("GITHUB_TOKEN"), "GitHub PAT for code search")
	cmd.Flags().StringVar(&hunterKey, "hunter-key", os.Getenv("HUNTER_API_KEY"), "Hunter.io API key")
	cmd.Flags().StringVar(&ipinfoToken, "ipinfo-token", os.Getenv("IPINFO_TOKEN"), "IPInfo.io token")
	cmd.Flags().BoolVar(&screenshots, "screenshots", false, "Capture screenshots of live hosts")
	cmd.Flags().StringVar(&screensDir, "screens-dir", "screenshots", "Directory to save screenshots")
	cmd.Flags().StringVar(&wordlist, "wordlist", "", "Path to subdomain wordlist (uses built-in if empty)")
	cmd.Flags().BoolVar(&noPassive, "no-passive", false, "Skip passive recon phase")
	cmd.Flags().BoolVar(&noActive, "no-active", false, "Skip active recon phase")

	return cmd
}

// ─── sast command ────────────────────────────────────────────────────────────

func sastCmd() *cobra.Command {
	var (
		sourceDir string
		binaries  []string
		output    string
		timeout   int
	)

	cmd := &cobra.Command{
		Use:   "sast",
		Short: "Run static analysis on Go source code and/or binaries",
		Example: `  recon sast --source ./myapp --output sast_report.json
  recon sast --source ./myapp --binary ./myapp/bin/server`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
			defer cancel()

			start := time.Now()
			log.Println("[recon] Running SAST analysis...")

			findings, err := runSAST(ctx, sourceDir, binaries)
			if err != nil {
				return fmt.Errorf("sast: %w", err)
			}

			report := pipeline.Aggregate("sast:"+sourceDir, start, findings)
			return writeReport(report, output)
		},
	}

	cmd.Flags().StringVarP(&sourceDir, "source", "s", ".", "Path to Go source directory")
	cmd.Flags().StringSliceVarP(&binaries, "binary", "b", nil, "Path(s) to binary files for hardening checks")
	cmd.Flags().StringVarP(&output, "output", "o", "sast_report.json", "Output JSON report path")
	cmd.Flags().IntVarP(&timeout, "timeout", "t", 120, "Timeout in seconds")

	return cmd
}

// ─── analyze command (AI RAG) ─────────────────────────────────────────────────

func analyzeCmd() *cobra.Command {
	var (
		reportFile  string
		output      string
		useCloud    bool
		ollamaURL   string
		ollamaModel string
	)

	cmd := &cobra.Command{
		Use:   "analyze",
		Short: "Run AI RAG analysis on an existing JSON report",
		Long: `Analyze a recon JSON report using local Ollama (default) or cloud AI.

Default: uses the local Ollama instance at http://localhost:11434.
         Auto-selects the best installed model (deepseek-coder-v2, qwen2.5, llama3...).

Cloud:   use --cloud to send to Anthropic claude-sonnet-4-20250514.
         Requires ANTHROPIC_API_KEY environment variable.`,
		Example: `  # Local (default — no API key needed)
  recon analyze --report recon_report.json

  # Cloud (Anthropic)
  recon analyze --report recon_report.json --cloud

  # Custom Ollama server / model
  recon analyze --report recon_report.json --ollama-url http://myserver:11434 --model deepseek-r1`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
			defer cancel()

			data, err := os.ReadFile(reportFile)
			if err != nil {
				return fmt.Errorf("analyze: read report: %w", err)
			}
			var report pipeline.ReconResult
			if err := json.Unmarshal(data, &report); err != nil {
				return fmt.Errorf("analyze: decode report: %w", err)
			}

			// Override Ollama URL/model if provided
			if ollamaURL != "" || ollamaModel != "" {
				ai.SetOllama(ollamaURL, ollamaModel)
			}

			var findings []pipeline.Finding
			if useCloud {
				log.Println("[ai] Using cloud AI (Anthropic)...")
				findings, err = runCloudAnalysis(ctx, &report)
			} else {
				log.Println("[ai] Using local AI (Ollama)...")
				findings, err = runLocalAnalysis(ctx, &report)
			}
			if err != nil {
				log.Printf("[ai] analysis error: %v", err)
			} else {
				report.Findings = append(report.Findings, findings...)
			}
			return writeReport(&report, output)
		},
	}

	cmd.Flags().StringVarP(&reportFile, "report", "r", "recon_report.json", "Input JSON report to analyze")
	cmd.Flags().StringVarP(&output, "output", "o", "analyzed_report.json", "Output JSON report path")
	cmd.Flags().BoolVar(&useCloud, "cloud", false, "Use Anthropic cloud AI instead of local Ollama")
	cmd.Flags().StringVar(&ollamaURL, "ollama-url", "", "Ollama base URL (default: http://localhost:11434)")
	cmd.Flags().StringVar(&ollamaModel, "model", "", "Ollama model override (default: auto-detect)")

	return cmd
}

// ─── Phase runners ────────────────────────────────────────────────────────────

func runPassive(ctx context.Context, domain, shodanKey, githubToken, hunterKey, ipinfoToken string) ([]pipeline.Finding, error) {
	eg, ctx := errgroup.WithContext(ctx)
	resultsCh := make(chan []pipeline.Finding, 8)

	// Subdomain enumeration (existing module — Run() does passive + brute-force internally)
	eg.Go(func() error {
		log.Println("[passive] subdomain enumeration...")
		subs := subdomain.Run(ctx, domain)
		var findings []pipeline.Finding
		for _, s := range subs {
			findings = append(findings, pipeline.MakeFinding(
				"passive", "subdomain", s.Subdomain, pipeline.SevInfo,
				"Subdomain: "+s.Subdomain,
				"Source: "+s.Source,
				pipeline.SubdomainFinding{Subdomain: s.Subdomain, IPs: []string{s.IP}, Source: s.Source},
			))
		}
		resultsCh <- findings
		return nil
	})

	// Wayback + Common Crawl
	eg.Go(func() error {
		log.Println("[passive] wayback/commoncrawl...")
		s := &wayback.Scanner{Domain: domain, Limit: 20000}
		f, err := s.Run(ctx)
		if err != nil {
			log.Printf("[passive] wayback: %v", err)
			return nil
		}
		resultsCh <- f
		return nil
	})

	// GitHub dorking
	eg.Go(func() error {
		log.Println("[passive] github dorking...")
		s := &githubdork.Scanner{Target: domain, Token: githubToken}
		f, err := s.Run(ctx)
		if err != nil {
			log.Printf("[passive] githubdork: %v", err)
			return nil
		}
		resultsCh <- f
		return nil
	})

	// Shodan
	eg.Go(func() error {
		if shodanKey == "" {
			log.Println("[passive] shodan: no API key — skipping")
			return nil
		}
		log.Println("[passive] shodan search...")
		results, err := shodan.Search(ctx, fmt.Sprintf("hostname:%s", domain), shodanKey, 1)
		if err != nil {
			log.Printf("[passive] shodan: %v", err)
			return nil
		}
		var findings []pipeline.Finding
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
		resultsCh <- findings
		return nil
	})

	// Wait for all goroutines to finish, then close the channel
	go func() {
		_ = eg.Wait()
		close(resultsCh)
	}()

	var all []pipeline.Finding
	for batch := range resultsCh {
		all = append(all, batch...)
	}
	return all, eg.Wait()
}

func runActive(ctx context.Context, domain string, knownSubdomains []string, wordlistPath string, concurrency int, captureScreens bool, screensDir string) ([]pipeline.Finding, error) {
	// Generate permutations
	permuted := permute.Generate(knownSubdomains)
	permuted = append(permuted, permute.GenerateFromDomain(domain)...)
	log.Printf("[active] generated %d subdomain permutations", len(permuted))

	// Resolve permutation candidates via direct DNS lookup
	var candidates []string
	{
		allCandidates := dedupe(append(knownSubdomains, permuted...))
		log.Printf("[active] resolving %d permutation candidates via DNS...", len(allCandidates))
		// Use net.DefaultResolver to check each candidate quickly
		candidates = resolveSubdomains(ctx, allCandidates)
		log.Printf("[active] %d candidates resolved", len(candidates))
	}

	eg, ctx := errgroup.WithContext(ctx)
	resultsCh := make(chan []pipeline.Finding, 6)

	// HTTP probe all discovered subdomains
	eg.Go(func() error {
		log.Println("[active] HTTP probing...")
		var urls []string
		for _, s := range candidates {
			urls = append(urls, "https://"+s, "http://"+s)
		}
		results := httpprobe.ProbeAll(ctx, urls, concurrency)
		var findings []pipeline.Finding
		for _, r := range results {
			findings = append(findings, pipeline.MakeFinding(
				"active", "http_probe", r.URL, pipeline.SevInfo,
				fmt.Sprintf("HTTP %d: %s", r.StatusCode, r.Title),
				fmt.Sprintf("Tech: %v | WAF: %s", r.Technologies, r.WAF),
				r,
			))
		}
		resultsCh <- findings
		return nil
	})

	// VHost brute-force on discovered IPs
	eg.Go(func() error {
		log.Println("[active] vhost brute-force...")
		ips := extractIPs(knownSubdomains, domain)
		if len(ips) == 0 {
			return nil
		}
		s := &vhost.Scanner{IPs: ips, Domain: domain, Concurrency: concurrency}
		f, err := s.Run(ctx)
		if err != nil {
			log.Printf("[active] vhost: %v", err)
			return nil
		}
		resultsCh <- f
		return nil
	})

	// S3 / cloud bucket enumeration
	eg.Go(func() error {
		log.Println("[active] cloud bucket enumeration...")
		s := &s3enum.Scanner{Target: domain, Concurrency: concurrency}
		f, err := s.Run(ctx)
		if err != nil {
			log.Printf("[active] s3enum: %v", err)
			return nil
		}
		resultsCh <- f
		return nil
	})

	// Screenshots
	if captureScreens {
		eg.Go(func() error {
			log.Println("[active] capturing screenshots...")
			var liveURLs []string
			for _, sub := range candidates {
				liveURLs = append(liveURLs, "https://"+sub)
			}
			s := &screenshot.Scanner{URLs: liveURLs, OutDir: screensDir}
			f, err := s.Run(ctx)
			if err != nil {
				log.Printf("[active] screenshot: %v", err)
				return nil
			}
			resultsCh <- f
			return nil
		})
	}

	go func() {
		_ = eg.Wait()
		close(resultsCh)
	}()

	var all []pipeline.Finding
	for batch := range resultsCh {
		all = append(all, batch...)
	}
	return all, eg.Wait()
}

func runSAST(ctx context.Context, sourceDir string, binaries []string) ([]pipeline.Finding, error) {
	eg, ctx := errgroup.WithContext(ctx)
	resultsCh := make(chan []pipeline.Finding, 5)

	// AST scanner
	if sourceDir != "" {
		eg.Go(func() error {
			log.Println("[sast] AST analysis...")
			s := &sast.ASTScanner{Dir: sourceDir}
			f, err := s.Run(ctx)
			if err != nil {
				log.Printf("[sast] ast: %v", err)
				return nil
			}
			resultsCh <- f
			return nil
		})

		// Secret scanner
		eg.Go(func() error {
			log.Println("[sast] secret scanning...")
			s := &sast.SecretScanner{Dir: sourceDir}
			f, err := s.Run(ctx)
			if err != nil {
				log.Printf("[sast] secrets: %v", err)
				return nil
			}
			resultsCh <- f
			return nil
		})

		// gitleaks
		eg.Go(func() error {
			log.Println("[sast] gitleaks...")
			s := &sast.GitleaksScanner{Dir: sourceDir}
			f, err := s.Run(ctx)
			if err != nil {
				log.Printf("[sast] gitleaks: %v", err)
				return nil
			}
			resultsCh <- f
			return nil
		})

		// govulncheck
		eg.Go(func() error {
			log.Println("[sast] govulncheck...")
			s := &sast.GovulncheckScanner{Dir: sourceDir}
			f, err := s.Run(ctx)
			if err != nil {
				log.Printf("[sast] govulncheck: %v", err)
				return nil
			}
			resultsCh <- f
			return nil
		})
	}

	// Binary hardening
	if len(binaries) > 0 {
		eg.Go(func() error {
			log.Println("[sast] binary hardening...")
			s := &sast.HardeningScanner{Binaries: binaries}
			f, err := s.Run(ctx)
			if err != nil {
				log.Printf("[sast] hardening: %v", err)
				return nil
			}
			resultsCh <- f
			return nil
		})
	}

	go func() {
		_ = eg.Wait()
		close(resultsCh)
	}()

	var all []pipeline.Finding
	for batch := range resultsCh {
		all = append(all, batch...)
	}
	return all, eg.Wait()
}

func runAIAnalysis(ctx context.Context, report *pipeline.ReconResult) ([]pipeline.Finding, error) {
	if !ai.AnthropicAvailable() {
		log.Println("[ai] ANTHROPIC_API_KEY not set — using local Ollama fallback")
		return runLocalAnalysis(ctx, report)
	}

	const minScore = 0.75
	var newFindings []pipeline.Finding

	for i, f := range report.Findings {
		if i >= 20 { // limit AI calls to top 20 findings
			break
		}
		queryText := fmt.Sprintf("Type: %s\nTarget: %s\nTitle: %s\nDescription: %s",
			f.Type, f.Target, f.Title, f.Description)

		// Build context from other findings (simple keyword match — Qdrant optional)
		contextChunks := buildLocalContext(queryText, report.Findings, 5, minScore)
		if len(contextChunks) == 0 {
			log.Printf("[ai] no context above %.2f for: %s — skipping", minScore, f.Title)
			continue
		}

		prompt := buildRAGPrompt(queryText, contextChunks)
		resp, err := ai.CallAnthropic(ctx, []ai.AnthropicMessage{
			{Role: "user", Content: prompt},
		})
		if err != nil {
			log.Printf("[ai] anthropic error: %v", err)
			continue
		}
		if len(resp.Content) == 0 {
			continue
		}
		text := resp.Content[0].Text
		hyps, ok := ai.ParseHypotheses(text)
		if !ok {
			continue
		}
		for _, h := range hyps {
			if h.Confidence < minScore {
				log.Printf("[ai] hypothesis confidence %.2f < %.2f — skipping: %s",
					h.Confidence, minScore, h.Hypothesis)
				continue
			}
			newFindings = append(newFindings, pipeline.MakeFinding(
				"ai_rag", "vuln_hypothesis", f.Target,
				pipeline.Severity(h.Severity),
				h.Hypothesis,
				h.Evidence,
				h,
			))
		}
	}
	return newFindings, nil
}

func runLocalAnalysis(ctx context.Context, report *pipeline.ReconResult) ([]pipeline.Finding, error) {
	client := ai.GetClient()
	if !client.IsAvailable() {
		return nil, fmt.Errorf("local AI: Ollama is not running — start it with: ollama serve")
	}
	log.Printf("[ai] Ollama model: %s", client.ModelName())

	// Build document corpus from all findings
	var docs []ai.Document
	for i, f := range report.Findings {
		docs = append(docs, ai.Document{
			ID:      fmt.Sprintf("f%d", i),
			Content: fmt.Sprintf("[%s] %s — %s", f.Type, f.Title, f.Description),
			Source:  fmt.Sprintf("%s:%s", f.Phase, f.Target),
		})
	}

	if len(docs) == 0 {
		return nil, fmt.Errorf("local AI: report has no findings to analyze")
	}

	// Group findings by type for focused analysis queries
	queries := []string{
		"Identify injection vulnerabilities: SQL injection, command injection, SSRF, XSS, XXE",
		"Identify authentication and authorization weaknesses: exposed tokens, weak auth, missing MFA",
		"Identify exposed sensitive data: secrets, credentials, PII, internal endpoints",
		"Identify infrastructure misconfigurations: open ports, exposed admin panels, public cloud buckets",
		"Identify attack chains: how multiple findings can be combined to escalate privilege or achieve RCE",
	}

	var allHyps []ai.VulnHypothesis
	seen := map[string]struct{}{}

	for _, query := range queries {
		hyps, err := ai.LocalAnalyzeFindings(ctx, report.Target, docs, query, 8)
		if err != nil {
			log.Printf("[ai] query failed: %q: %v", query[:40], err)
			continue
		}
		for _, h := range hyps {
			key := h.Hypothesis
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				allHyps = append(allHyps, h)
			}
		}
		log.Printf("[ai] %q → %d hypotheses", query[:40], len(hyps))
	}

	log.Printf("[ai] local analysis complete: %d unique hypotheses", len(allHyps))

	var findings []pipeline.Finding
	for _, h := range allHyps {
		findings = append(findings, pipeline.MakeFinding(
			"ai_rag", "vuln_hypothesis", report.Target,
			pipeline.Severity(h.Severity),
			h.Hypothesis,
			h.Evidence,
			h,
		))
	}
	return findings, nil
}

func runCloudAnalysis(ctx context.Context, report *pipeline.ReconResult) ([]pipeline.Finding, error) {
	if !ai.AnthropicAvailable() {
		return nil, fmt.Errorf("cloud AI: ANTHROPIC_API_KEY not set")
	}
	return runAIAnalysis(ctx, report)
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func extractSubdomains(findings []pipeline.Finding) []string {
	seen := map[string]struct{}{}
	var subs []string
	for _, f := range findings {
		if f.Type == "subdomain" {
			if _, dup := seen[f.Target]; !dup {
				seen[f.Target] = struct{}{}
				subs = append(subs, f.Target)
			}
		}
	}
	return subs
}

func extractIPs(subs []string, domain string) []string {
	// Resolve each subdomain to get its IP address for vhost scanning
	var ips []string
	seen := map[string]struct{}{}
	for _, sub := range subs {
		addrs, err := net.LookupHost(sub)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if _, dup := seen[addr]; !dup {
				seen[addr] = struct{}{}
				ips = append(ips, addr)
			}
		}
	}
	return ips
}

// resolveSubdomains filters a list of candidates to those that resolve in DNS.
func resolveSubdomains(ctx context.Context, candidates []string) []string {
	var mu sync.Mutex
	var resolved []string
	sem := make(chan struct{}, 50)
	var wg sync.WaitGroup
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		},
	}
	for _, sub := range candidates {
		select {
		case <-ctx.Done():
			break
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(s string) {
			defer wg.Done()
			defer func() { <-sem }()
			ctxT, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			if _, err := resolver.LookupHost(ctxT, s); err == nil {
				mu.Lock()
				resolved = append(resolved, s)
				mu.Unlock()
			}
		}(sub)
	}
	wg.Wait()
	return resolved
}

// Ensure asn and emailharvest packages are used (scanner wiring stubs).
// These are wired conditionally in extended run configurations.
var _ = asn.Lookup
var _ = emailharvest.HarvestFromURL

func dedupe(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return out
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func buildLocalContext(query string, findings []pipeline.Finding, topK int, minScore float64) []string {
	// Simple keyword overlap scoring as a fallback when Qdrant is not configured.
	queryWords := strings.Fields(strings.ToLower(query))
	type scored struct {
		text  string
		score float64
	}
	var candidates []scored
	for _, f := range findings {
		text := fmt.Sprintf("%s %s %s", f.Type, f.Target, f.Title)
		textLower := strings.ToLower(text)
		var hits float64
		for _, w := range queryWords {
			if len(w) > 3 && strings.Contains(textLower, w) {
				hits++
			}
		}
		if hits == 0 {
			continue
		}
		score := hits / float64(len(queryWords))
		if score >= minScore {
			candidates = append(candidates, scored{text: text, score: score})
		}
	}
	// Sort descending by score
	for i := 0; i < len(candidates)-1; i++ {
		for j := i + 1; j < len(candidates); j++ {
			if candidates[j].score > candidates[i].score {
				candidates[i], candidates[j] = candidates[j], candidates[i]
			}
		}
	}
	var out []string
	for i, c := range candidates {
		if i >= topK {
			break
		}
		out = append(out, fmt.Sprintf("[score:%.2f] %s", c.score, c.text))
	}
	return out
}

func buildRAGPrompt(query string, contextChunks []string) string {
	var sb strings.Builder
	sb.WriteString("## Retrieved Context Chunks\n\n")
	for i, chunk := range contextChunks {
		sb.WriteString(fmt.Sprintf("### Chunk %d\n%s\n\n", i+1, chunk))
	}
	sb.WriteString("## Finding to Analyze\n\n")
	sb.WriteString(query)
	return sb.String()
}

func writeReport(report *pipeline.ReconResult, path string) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	if path == "" || path == "-" {
		fmt.Println(string(data))
		return nil
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("write report %s: %w", path, err)
	}
	log.Printf("[recon] Report written → %s (%d bytes, %d findings)",
		path, len(data), len(report.Findings))
	return nil
}
