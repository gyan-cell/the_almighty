package webvuln

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/chromedp"

	"the_almighty/internal/browser"
	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// ─────────────────────────────────────────────────────────────────────────────
// CSP analysis (A05 / CWE-693) — header parsing, no browser needed.
// ─────────────────────────────────────────────────────────────────────────────

type cspScanner struct{}

func NewCSPScanner() Scanner       { return &cspScanner{} }
func (s *cspScanner) Name() string { return "csp_weakness" }

func (s *cspScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

	for _, h := range distinctHosts(endpoints) {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			r := wvReq(ctx, "GET", host, "", "")
			if r == nil {
				return
			}
			ct := strings.ToLower(r.Get("Content-Type"))
			if ct != "" && !strings.Contains(ct, "html") {
				return
			}
			csp := r.Get("Content-Security-Policy")
			var issues []string
			sev := "medium"
			if csp == "" {
				if r.Get("Content-Security-Policy-Report-Only") != "" {
					issues = append(issues, "CSP is report-only (not enforced)")
					sev = "low"
				} else {
					issues = append(issues, "no Content-Security-Policy header")
				}
			} else {
				issues = analyzeCSP(csp)
			}
			if len(issues) == 0 {
				return
			}
			mu.Lock()
			findings = append(findings, types.Finding{
				Type:  "csp_weakness",
				Value: host,
				Meta: map[string]any{
					"csp":      csp,
					"issues":   strings.Join(issues, "; "),
					"severity": sev,
					"note":     "Content-Security-Policy is missing or weakens XSS mitigation",
				},
			})
			mu.Unlock()
			logger.Info("webvuln: CSP weakness at %s — %s", host, strings.Join(issues, "; "))
		}(h)
	}
	wg.Wait()
	return findings
}

func analyzeCSP(csp string) []string {
	low := strings.ToLower(csp)
	var issues []string
	scriptCtx := low
	if i := strings.Index(low, "script-src"); i != -1 {
		scriptCtx = low[i:]
		if j := strings.Index(scriptCtx, ";"); j != -1 {
			scriptCtx = scriptCtx[:j]
		}
	}
	if strings.Contains(scriptCtx, "'unsafe-inline'") {
		issues = append(issues, "script-src allows 'unsafe-inline'")
	}
	if strings.Contains(scriptCtx, "'unsafe-eval'") {
		issues = append(issues, "script-src allows 'unsafe-eval'")
	}
	if strings.Contains(scriptCtx, " *") || strings.Contains(scriptCtx, "src *") || strings.Contains(scriptCtx, "http:") {
		issues = append(issues, "script-src uses a wildcard / insecure source")
	}
	if strings.Contains(scriptCtx, "data:") {
		issues = append(issues, "script-src allows data: URIs")
	}
	if !strings.Contains(low, "object-src") {
		issues = append(issues, "missing object-src (plugin XSS)")
	}
	if !strings.Contains(low, "base-uri") {
		issues = append(issues, "missing base-uri (base-tag injection)")
	}
	return issues
}

// ─────────────────────────────────────────────────────────────────────────────
// Prototype pollution (A03 / CWE-1321) — headless-confirmed: pollute via query
// vectors, then verify Object.prototype actually carries the polluted property.
// ─────────────────────────────────────────────────────────────────────────────

type protoPollutionScanner struct{}

func NewProtoPollutionScanner() Scanner       { return &protoPollutionScanner{} }
func (s *protoPollutionScanner) Name() string { return "proto_pollution" }

func (s *protoPollutionScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	if !browser.Available() {
		return nil
	}
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)

	for _, ep := range endpoints {
		u, err := url.Parse(ep)
		if err != nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(endpoint string, u *url.URL) {
			defer wg.Done()
			defer func() { <-sem }()

			token := "pp" + cmdiMarker()
			val := "polluted" + cmdiMarker()
			vectors := []string{
				"__proto__[" + token + "]=" + val,
				"constructor[prototype][" + token + "]=" + val,
			}
			for _, vec := range vectors {
				nav := endpoint
				if strings.Contains(nav, "?") {
					nav += "&" + vec
				} else {
					nav += "?" + vec
				}
				// Also expose via hash for client-side gadgets reading location.hash.
				nav += "#" + vec
				if confirmProtoPollution(ctx, nav, token, val) {
					mu.Lock()
					findings = append(findings, types.Finding{
						Type:  "proto_pollution",
						Value: endpoint,
						Meta: map[string]any{
							"vector":   vec,
							"property": token,
							"severity": "high",
							"note":     "Object.prototype polluted in the browser — client-side prototype pollution confirmed",
						},
					})
					mu.Unlock()
					logger.Info("webvuln: prototype pollution confirmed at %s", endpoint)
					return
				}
			}
		}(ep, u)
	}
	wg.Wait()
	return findings
}

func confirmProtoPollution(ctx context.Context, navURL, token, val string) bool {
	polluted := false
	check := fmt.Sprintf("(Object.prototype['%s']==='%s')", token, val)
	_ = browser.WithTab(ctx, 12*time.Second, func(runCtx context.Context) error {
		return chromedp.Run(runCtx,
			chromedp.Navigate(navURL),
			chromedp.Sleep(1200*time.Millisecond),
			chromedp.Evaluate(check, &polluted),
		)
	})
	return polluted
}

// ─────────────────────────────────────────────────────────────────────────────
// Client-Side Template Injection (A03 / CWE-1336) — headless-confirmed: inject a
// template expression, render, and verify it evaluated (e.g. {{7*7}} → 49).
// ─────────────────────────────────────────────────────────────────────────────

type cstiScanner struct{}

func NewCSTIScanner() Scanner       { return &cstiScanner{} }
func (s *cstiScanner) Name() string { return "csti" }

var cstiVectors = []struct{ payload, expect string }{
	{"{{7*7}}", "49"},
	{"${7*7}", "49"},
	{"{{7*'7'}}", "7777777"},
	{"{{constructor.constructor('return 1+1')()}}", "2"},
}

func (s *cstiScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	if !browser.Available() {
		return nil
	}
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)

	for _, ep := range endpoints {
		u, err := url.Parse(ep)
		if err != nil || len(u.Query()) == 0 {
			continue
		}
		for param := range u.Query() {
			wg.Add(1)
			sem <- struct{}{}
			go func(endpoint string, u *url.URL, param string) {
				defer wg.Done()
				defer func() { <-sem }()
				for _, v := range cstiVectors {
					navURL := buildFuzzedURL(u, param, v.payload)
					if confirmCSTI(ctx, navURL, v.payload, v.expect) {
						mu.Lock()
						findings = append(findings, types.Finding{
							Type:  "csti",
							Value: endpoint,
							Meta: map[string]any{
								"parameter": param,
								"payload":   v.payload,
								"expected":  v.expect,
								"severity":  "high",
								"note":      "client-side template expression evaluated in the browser — CSTI (often → XSS)",
							},
						})
						mu.Unlock()
						logger.Info("webvuln: CSTI confirmed at %s param=%s", endpoint, param)
						return
					}
				}
			}(ep, u, param)
		}
	}
	wg.Wait()
	return findings
}

func confirmCSTI(ctx context.Context, navURL, payload, expect string) bool {
	var text string
	_ = browser.WithTab(ctx, 12*time.Second, func(runCtx context.Context) error {
		return chromedp.Run(runCtx,
			chromedp.Navigate(navURL),
			chromedp.Sleep(1200*time.Millisecond),
			chromedp.Evaluate("document.body && document.body.innerText || ''", &text),
		)
	})
	// Evaluated iff the expected result appears AND the raw template does not.
	return strings.Contains(text, expect) && !strings.Contains(text, payload)
}
