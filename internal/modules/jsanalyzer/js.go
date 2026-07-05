// Package jsanalyzer crawls targets for JS files, downloads and scans them
// for secrets, endpoints, and interesting patterns.
// Uses katana in plain URL mode (no -json flag). Falls back to page scraping + path guessing.
package jsanalyzer

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/httpengine"
	"the_almighty/internal/logger"
	"the_almighty/internal/storage"
	"the_almighty/internal/types"
)

// ── Types ─────────────────────────────────────────────────────────────────────

// Finding is a single JS intelligence finding.
// ContextEndpoint is the nearest API endpoint found in the same JS file near the secret.
type Finding struct {
	Type            string `json:"type"`
	Value           string `json:"value"`
	File            string `json:"file"`
	Line            int    `json:"line,omitempty"`             // 1-based line number where the finding was found
	ContextEndpoint string `json:"context_endpoint,omitempty"` // API endpoint co-located with this secret
}

// ── HTTP client ───────────────────────────────────────────────────────────────

var jsClient = &http.Client{
	Timeout: 20 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 20,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

// ── Katana crawler ────────────────────────────────────────────────────────────

// crawlWithKatana runs katana in plain URL-per-line mode.
func crawlWithKatana(ctx context.Context, targetURL string) (jsURLs []string, endpoints []string, err error) {
	katanaPath := types.FindBinary("katana")
	if katanaPath == "" {
		return nil, nil, fmt.Errorf("katana not found in PATH or ~/go/bin")
	}
	logger.Info("jsanalyzer: running katana on %s", targetURL)

	args := []string{
		"-u", targetURL,
		"-js-crawl",
		"-known-files", "all",
		"-depth", "3",
		"-concurrency", "5",
		"-rate-limit", "20",
		"-timeout", "10",
		"-silent",
		"-no-color",
		"-extension-filter", "png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,css,zip,tar,gz,mp4,mp3,pdf",
	}
	cmd := exec.CommandContext(ctx, katanaPath, args...)
	stdout, err2 := cmd.StdoutPipe()
	if err2 != nil {
		return nil, nil, err2
	}
	stderr, _ := cmd.StderrPipe()
	if err2 = cmd.Start(); err2 != nil {
		return nil, nil, fmt.Errorf("starting katana: %w", err2)
	}
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			t := strings.TrimSpace(sc.Text())
			if t != "" {
				logger.Info("katana stderr: %s", t)
			}
		}
	}()

	jsSet := map[string]bool{}
	epSet := map[string]bool{}
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "http") {
			continue
		}
		if isJSURL(line) {
			if !jsSet[line] {
				jsSet[line] = true
				jsURLs = append(jsURLs, line)
				logger.Info("katana JS: %s", line)
			}
		} else {
			if !epSet[line] {
				epSet[line] = true
				endpoints = append(endpoints, line)
			}
		}
	}
	_ = cmd.Wait()
	logger.Info("katana: done — %d JS files, %d endpoints on %s", len(jsURLs), len(endpoints), targetURL)
	return jsURLs, endpoints, nil
}

func isJSURL(u string) bool {
	lower := strings.ToLower(u)
	if idx := strings.Index(lower, "?"); idx > 0 {
		lower = lower[:idx]
	}
	return strings.HasSuffix(lower, ".js") ||
		strings.Contains(lower, "/js/") ||
		strings.Contains(lower, "/javascript/") ||
		strings.Contains(lower, "/static/js")
}

// ── Fallback: HTML scraping + common path guessing ────────────────────────────

var scriptSrcRe = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)

func extractJSFromPage(ctx context.Context, baseURL string) []string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	httpengine.InjectIPHeaders(req)
	resp, err := jsClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 3*1024*1024))

	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range scriptSrcRe.FindAllStringSubmatch(string(body), -1) {
		if len(m) < 2 {
			continue
		}
		src := strings.TrimSpace(m[1])
		if src == "" || strings.HasPrefix(src, "data:") {
			continue
		}
		ref, err := url.Parse(src)
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref).String()
		if !seen[abs] {
			seen[abs] = true
			out = append(out, abs)
			logger.Info("jsanalyzer: found in HTML  %s", abs)
		}
	}
	return out
}

var commonJSPaths = []string{
	"/main.js", "/app.js", "/bundle.js", "/index.js",
	"/chunk-vendors.js", "/vendor.js", "/vendors.js",
	"/static/js/main.js", "/static/js/bundle.js",
	"/assets/index.js", "/assets/main.js",
	"/js/app.js", "/js/main.js", "/js/bundle.js",
	"/dist/main.js", "/dist/bundle.js", "/dist/app.js",
	"/build/main.js", "/build/bundle.js",
	"/runtime.js", "/runtime-main.js",
	"/polyfills.js", "/webpack.js", "/webpack-runtime.js",
}

func guessJSURLs(ctx context.Context, baseURL string) []string {
	baseURL = strings.TrimRight(baseURL, "/")
	var mu sync.Mutex
	var found []string
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup
	for _, path := range commonJSPaths {
		wg.Add(1)
		sem <- struct{}{}
		go func(p string) {
			defer wg.Done()
			defer func() { <-sem }()
			u := baseURL + p
			req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
			resp, err := jsClient.Do(req)
			if err != nil {
				return
			}
			resp.Body.Close()
			if resp.StatusCode == 200 {
				logger.Info("jsanalyzer: guessed JS  %s", u)
				mu.Lock()
				found = append(found, u)
				mu.Unlock()
			}
		}(path)
	}
	wg.Wait()
	return found
}

// ── Analyze entry point ───────────────────────────────────────────────────────

func Analyze(ctx context.Context, jobID string, targets []string) []Finding {
	var allJSURLs []string
	var allEndpoints []string
	jsSeen := map[string]bool{}
	epSeen := map[string]bool{}

	addJS := func(u string) {
		if !jsSeen[u] {
			jsSeen[u] = true
			allJSURLs = append(allJSURLs, u)
		}
	}
	addEP := func(u string) {
		if !epSeen[u] {
			epSeen[u] = true
			allEndpoints = append(allEndpoints, u)
		}
	}

	for _, target := range targets {
		jsURLs, endpoints, err := crawlWithKatana(ctx, target)
		if err != nil {
			logger.Warn("jsanalyzer: katana unavailable (%v), using fallback for %s", err, target)
			for _, u := range extractJSFromPage(ctx, target) {
				addJS(u)
			}
			for _, u := range guessJSURLs(ctx, target) {
				addJS(u)
			}
		} else {
			for _, u := range jsURLs {
				addJS(u)
			}
			for _, u := range endpoints {
				addEP(u)
			}
		}
	}

	logger.Info("jsanalyzer: total %d JS files to download and scan", len(allJSURLs))

	var mu sync.Mutex
	var allFindings []Finding
	findSeen := map[string]bool{}

	addFinding := func(f Finding) {
		key := f.Type + "|" + f.Value + "|" + f.File
		mu.Lock()
		defer mu.Unlock()
		if !findSeen[key] {
			findSeen[key] = true
			allFindings = append(allFindings, f)
		}
	}

	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup
	for _, jsURL := range allJSURLs {
		wg.Add(1)
		sem <- struct{}{}
		go func(u string) {
			defer wg.Done()
			defer func() { <-sem }()
			for _, f := range downloadAndScan(ctx, jobID, u) {
				addFinding(f)
			}
		}(jsURL)
	}
	wg.Wait()

	for _, ep := range allEndpoints {
		addFinding(Finding{Type: "katana_endpoint", Value: ep, File: "katana"})
	}

	logger.Info("jsanalyzer: %d total findings", len(allFindings))
	return allFindings
}

// ── JS download + scan ────────────────────────────────────────────────────────

// endpointRe extracts API path patterns from JS content
var endpointRe = regexp.MustCompile(`["` + "`" + `](\/?(?:api|v[0-9]+|graphql|rest|internal|admin|user|auth|_)[a-zA-Z0-9/_\-\.?=&%#]{2,})[` + `"` + "`" + `]`)

func downloadAndScan(ctx context.Context, jobID, jsURL string) []Finding {
	logger.JSAnalyzeStart(jsURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jsURL, nil)
	if err != nil {
		logger.JSAnalyzeFail(jsURL, err.Error())
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if u, e := url.Parse(jsURL); e == nil {
		req.Header.Set("Referer", u.Scheme+"://"+u.Host)
	}
	httpengine.InjectIPHeaders(req)

	resp, err := jsClient.Do(req)
	if err != nil {
		logger.JSAnalyzeFail(jsURL, err.Error())
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		logger.JSAnalyzeFail(jsURL, fmt.Sprintf("HTTP %d", resp.StatusCode))
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		logger.JSAnalyzeFail(jsURL, err.Error())
		return nil
	}
	if len(body) == 0 {
		logger.JSAnalyzeFail(jsURL, "empty body")
		return nil
	}

	logger.Info("jsanalyzer: downloaded %s (%d bytes)", jsURL, len(body))

	content := string(body)
	// Pre-compute line start offsets for fast line-number lookups
	lines := strings.Split(content, "\n")
	lineOffsets := make([]int, len(lines))
	off := 0
	for i, l := range lines {
		lineOffsets[i] = off
		off += len(l) + 1
	}
	findLineNumber := func(pos int) int {
		for i := len(lineOffsets) - 1; i >= 0; i-- {
			if pos >= lineOffsets[i] {
				return i + 1 // 1-based
			}
		}
		return 1
	}

	// Save the downloaded JS to SQLite artifacts
	parsedURL, _ := url.Parse(jsURL)
	if parsedURL != nil && parsedURL.Host != "" {
		fileName := filepath.Base(parsedURL.Path)
		if fileName == "" || fileName == "/" {
			fileName = "index.js"
		} else if !strings.HasSuffix(fileName, ".js") {
			fileName += ".js"
		}
		hash := fmt.Sprintf("%x", len(jsURL))
		artifactName := fmt.Sprintf("js/%s/%s_%s", parsedURL.Host, hash, fileName)
		if storage.Global != nil {
			storage.Global.SaveArtifact(jobID, artifactName, body)
		}
	}

	// Pre-extract all API endpoints from this file to use as context for secrets
	var fileEndpoints []string
	for _, m := range endpointRe.FindAllStringSubmatch(content, -1) {
		if len(m) > 1 && len(m[1]) > 3 {
			fileEndpoints = append(fileEndpoints, m[1])
		}
	}
	// Pick the most interesting endpoint for context (prefer /api/ paths)
	contextEndpoint := pickBestEndpoint(fileEndpoints)

	var findings []Finding
	extURLCount := 0
	endpointCount := 0

	for _, p := range patterns {
		if p.name == "external_url" && extURLCount >= 30 {
			continue
		}
		if p.name == "endpoint" && endpointCount >= 100 {
			continue
		}

		type matchWithPos struct {
			val string
			pos int
		}
		var matches []matchWithPos
		if p.group == 0 {
			for _, idx := range p.re.FindAllStringIndex(content, -1) {
				matches = append(matches, matchWithPos{val: content[idx[0]:idx[1]], pos: idx[0]})
			}
		} else {
			for _, idx := range p.re.FindAllStringSubmatchIndex(content, -1) {
				if len(idx) > p.group*2+1 {
					start, end := idx[p.group*2], idx[p.group*2+1]
					if start >= 0 && end >= 0 {
						matches = append(matches, matchWithPos{val: content[start:end], pos: start})
					}
				}
			}
		}

		for _, m := range matches {
			val := strings.TrimSpace(m.val)
			if val == "" || isPlaceholder(val) {
				continue
			}
			if p.name == "external_url" {
				lower := strings.ToLower(val)
				if strings.Contains(lower, "cdn.") || strings.Contains(lower, "fonts.google") ||
					strings.Contains(lower, "w3.org") || strings.Contains(lower, "schema.org") ||
					strings.Contains(lower, "jsdelivr") || strings.Contains(lower, "cloudflare") {
					continue
				}
				extURLCount++
			}
			if p.name == "endpoint" {
				endpointCount++
			}
			display := val
			if p.redact && len(display) > 40 {
				display = display[:40] + "…[redacted]"
			}
			lineNum := findLineNumber(m.pos)
			logger.JSFinding(p.name, display, fmt.Sprintf("%s:%d", jsURL, lineNum))

			f := Finding{Type: p.name, Value: display, File: jsURL, Line: lineNum}
			if sensitivePatternNames[p.name] && contextEndpoint != "" {
				f.ContextEndpoint = contextEndpoint
			}
			findings = append(findings, f)
		}
	}

	// Shannon Entropy for high-randomness base64 strings not caught by regex
	base64Matches := regexp.MustCompile(`(?i)["']([A-Za-z0-9+/]{25,}={0,2})["']`).FindAllStringSubmatch(content, -1)
	for _, m := range base64Matches {
		val := m[1]
		if getShannonEntropy(val) >= 4.5 && !isPlaceholder(val) {
			display := val
			if len(display) > 40 {
				display = display[:40] + "…[redacted]"
			}
			logger.JSFinding("shannon_secret", display, jsURL)
			findings = append(findings, Finding{
				Type:            "shannon_secret",
				Value:           display,
				File:            jsURL,
				ContextEndpoint: contextEndpoint,
			})
		}
	}

	if sm := extractSourceMapURL(content, jsURL); sm != "" {
		logger.JSFinding("source_map", sm, jsURL)
		findings = append(findings, Finding{Type: "source_map", Value: sm, File: jsURL})
		findings = append(findings, scanSourceMap(ctx, sm)...)
	}

	logger.Info("jsanalyzer: %d findings in %s", len(findings), jsURL)
	return findings
}

// pickBestEndpoint selects the most meaningful endpoint from a list for use as context.
// Prefers /api/, /v1/, /auth/ paths. Returns empty string if list is empty.
func pickBestEndpoint(endpoints []string) string {
	priority := []string{"/api/", "/v1/", "/v2/", "/auth/", "/user/", "/admin/", "/internal/"}
	for _, pref := range priority {
		for _, ep := range endpoints {
			if strings.Contains(ep, pref) {
				return ep
			}
		}
	}
	if len(endpoints) > 0 {
		return endpoints[0]
	}
	return ""
}

// ── Source map ────────────────────────────────────────────────────────────────

var sourceMapURLRe = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s]+)`)

func extractSourceMapURL(content, jsURL string) string {
	m := sourceMapURLRe.FindStringSubmatch(content)
	if len(m) < 2 {
		return ""
	}
	smPath := m[1]
	if strings.HasPrefix(smPath, "data:") {
		return ""
	}
	if strings.HasPrefix(smPath, "http") {
		return smPath
	}
	base, err := url.Parse(jsURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(smPath)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

func scanSourceMap(ctx context.Context, smURL string) []Finding {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, smURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
	resp, err := jsClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	var sm struct {
		Sources []string `json:"sources"`
	}
	if err := json.Unmarshal(body, &sm); err != nil {
		return nil
	}
	var findings []Finding
	for _, src := range sm.Sources {
		if src != "" && !strings.HasPrefix(src, "webpack:///_") {
			logger.JSFinding("sourcemap_source", src, smURL)
			findings = append(findings, Finding{Type: "sourcemap_source", Value: src, File: smURL})
		}
	}
	return findings
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func isPlaceholder(s string) bool {
	lower := strings.ToLower(s)
	for _, p := range []string{
		"your_", "example", "changeme", "placeholder", "xxx", "todo", "fixme",
		"xxxxxxxx", "00000000", "12345678", "<your", "insert_", "replace_",
	} {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func DedupeFindings(in []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range in {
		k := f.Type + "|" + f.Value
		if !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	return out
}

func getShannonEntropy(data string) float64 {
	if len(data) == 0 {
		return 0
	}
	m := make(map[rune]int)
	for _, r := range data {
		m[r]++
	}
	var entropy float64
	for _, count := range m {
		p := float64(count) / float64(len(data))
		entropy -= p * math.Log2(p)
	}
	return entropy
}
