package fuzz

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/httpengine"
	"the_almighty/internal/logger"
)

//go:embed wordlists/common.txt
var embeddedWordlist []byte

type Hit struct {
	Path                string `json:"path"`
	Status              int    `json:"status"`
	Size                int64  `json:"size"`
	FourOhThreeBypassed bool   `json:"403_bypassed,omitempty"`
	BypassMethod        string `json:"bypass_method,omitempty"`
	Request             string `json:"request,omitempty"`
	Response            string `json:"response,omitempty"`
}

// LoadWordlist returns paths from the embedded common.txt.
func LoadWordlist() []string {
	var paths []string
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(embeddedWordlist))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "/") {
			line = "/" + line
		}
		if !seen[line] {
			seen[line] = true
			paths = append(paths, line)
		}
	}
	return paths
}

// Fuzz runs directory brute-forcing against baseURL.
// If paths is nil the embedded wordlist is used.
// For each hit that returns 403, 401, or 301, it tries 403-bypass techniques.
// It also establishes a soft-404 baseline to filter false positives.
func Fuzz(ctx context.Context, baseURL string, paths []string) []Hit {
	if len(paths) == 0 {
		paths = LoadWordlist()
	}
	baseURL = strings.TrimRight(baseURL, "/")
	logger.FuzzStart(baseURL, len(paths))

	// ── Soft-404 baseline ─────────────────────────────────────────────────────
	// Request a path that almost certainly doesn't exist to capture the "not found"
	// response fingerprint. Paths returning a body that matches this baseline
	// are soft-404s and will be filtered out.
	baselineURL := fmt.Sprintf("%s/definitely-does-not-exist-xyz9q3p", baseURL)
	baselineSize, baselineBody := probeBaseline(ctx, baselineURL)

	var mu sync.Mutex
	var hits []Hit
	sem := make(chan struct{}, 25) // 25 concurrent — much faster than before
	var wg sync.WaitGroup

	for _, path := range paths {
		select {
		case <-ctx.Done():
			goto done
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(p string) {
			defer wg.Done()
			defer func() { <-sem }()

			targetURL := fmt.Sprintf("%s%s", baseURL, p)
			resp, err := httpengine.Execute(ctx, httpengine.JSONRequest{
				Method:  "GET",
				URL:     targetURL,
				Headers: map[string]string{"Connection": "close"}, // don't follow redirects
			})
			if err != nil {
				return
			}
			body := resp.Body
			status := resp.Status

			// Filter hard 404s and bad requests
			if status == http.StatusNotFound || status == http.StatusBadRequest {
				return
			}

			// Soft-404 filter: if body is very similar to the baseline, skip
			if isSoft404(body, baselineSize, baselineBody) {
				return
			}

			hit := Hit{
				Path:     p,
				Status:   status,
				Size:     int64(len(body)),
				Request:  resp.RawRequest,
				Response: resp.RawResponse,
			}

			// ── 403 Bypass attempts ───────────────────────────────────────────
			if status == http.StatusForbidden || status == http.StatusUnauthorized || status == http.StatusMovedPermanently {
				if bypassed, bypassStatus, bypassMethod := try403Bypass(ctx, baseURL, p); bypassed {
					hit.FourOhThreeBypassed = true
					hit.BypassMethod = bypassMethod
					hit.Status = bypassStatus
					logger.Info("fuzz: 403 BYPASSED %s [%s] → %d", p, bypassMethod, bypassStatus)
				}
			}

			logger.FuzzHit(p, status, int64(len(body)))
			mu.Lock()
			hits = append(hits, hit)
			mu.Unlock()
		}(path)
	}
done:
	wg.Wait()
	logger.Info("fuzz: %d hits on %s", len(hits), baseURL)
	return hits
}

// ── 403 Bypass ────────────────────────────────────────────────────────────────

// bypassTechnique defines a 403 bypass method.
type bypassTechnique struct {
	name    string
	pathFn  func(p string) string // path transformation
	headers map[string]string     // extra headers
}

var bypassTechniques = []bypassTechnique{
	// Path rewrite tricks
	{name: "double-slash", pathFn: func(p string) string { return "/" + p }},
	{name: "trailing-slash", pathFn: func(p string) string { return p + "/" }},
	{name: "double-slash-prefix", pathFn: func(p string) string { return "//" + strings.TrimPrefix(p, "/") }},
	{name: "dot-slash", pathFn: func(p string) string {
		return "/." + p
	}},
	{name: "semicolon", pathFn: func(p string) string { return p + ";/" }},
	{name: "dot-dot-slash", pathFn: func(p string) string {
		return strings.TrimRight(p, "/") + "/../" + lastSegment(p)
	}},
	{name: "url-encoded-slash", pathFn: func(p string) string {
		return strings.ReplaceAll(p, "/", "%2f")
	}},
	{name: "uppercase", pathFn: func(p string) string { return strings.ToUpper(p) }},
	// Header-based bypasses
	{name: "x-original-url", pathFn: func(p string) string { return "/" },
		headers: map[string]string{"X-Original-URL": "{{PATH}}"}},
	{name: "x-rewrite-url", pathFn: func(p string) string { return "/" },
		headers: map[string]string{"X-Rewrite-URL": "{{PATH}}"}},
	{name: "x-forwarded-for-127", pathFn: func(p string) string { return p },
		headers: map[string]string{"X-Forwarded-For": "127.0.0.1"}},
	{name: "x-custom-ip-127", pathFn: func(p string) string { return p },
		headers: map[string]string{"X-Custom-IP-Authorization": "127.0.0.1"}},
	{name: "x-real-ip-127", pathFn: func(p string) string { return p },
		headers: map[string]string{"X-Real-IP": "127.0.0.1"}},
}

func try403Bypass(ctx context.Context, baseURL, path string) (bool, int, string) {
	client := &http.Client{
		Timeout: 6 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, tech := range bypassTechniques {
		altPath := tech.pathFn(path)
		targetURL := baseURL + altPath

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
		for k, v := range tech.headers {
			if v == "{{PATH}}" {
				v = path
			}
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		// Bypass is a success if we got 200 or 302 instead of 403/401
		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusFound {
			return true, resp.StatusCode, tech.name
		}
	}
	return false, 0, ""
}

// ── Soft-404 detection ────────────────────────────────────────────────────────

func probeBaseline(ctx context.Context, url string) (int64, []byte) {
	tCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := httpengine.Get(tCtx, httpengine.NoRedirect, url, nil)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return int64(len(body)), body
}

// isSoft404 returns true if the response body is suspiciously similar to the
// known "not-found" baseline — indicating a soft 404.
func isSoft404(body []byte, baselineSize int64, baselineBody []byte) bool {
	if baselineSize == 0 || len(baselineBody) == 0 {
		return false
	}
	bodySize := int64(len(body))

	// If sizes are within 10% of each other, likely same page (soft 404)
	if baselineSize > 0 {
		diff := bodySize - baselineSize
		if diff < 0 {
			diff = -diff
		}
		if float64(diff)/float64(baselineSize) < 0.10 {
			// Also spot-check first 200 bytes of content
			a := baselineBody
			b := body
			if len(a) > 200 {
				a = a[:200]
			}
			if len(b) > 200 {
				b = b[:200]
			}
			if bytes.Equal(a, b) {
				return true
			}
		}
	}
	return false
}

// lastSegment returns the last URL path segment.
func lastSegment(p string) string {
	p = strings.TrimRight(p, "/")
	idx := strings.LastIndex(p, "/")
	if idx < 0 {
		return p
	}
	return p[idx+1:]
}
