// Package headers analyzes HTTP response headers for security misconfigurations.
package headers

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
)

type Finding struct {
	Type     string `json:"type"`
	Header   string `json:"header"`
	Value    string `json:"value,omitempty"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

type HostResult struct {
	URL        string            `json:"url"`
	Findings   []Finding         `json:"findings"`
	AllHeaders map[string]string `json:"all_headers,omitempty"`
}

var client = &http.Client{
	Timeout: 10 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 5,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

// securityHeaders defines what to check and expected values.
var securityHeaders = []struct {
	Name     string
	Required bool
	Severity string
	Check    func(value string) (bool, string)
}{
	{
		Name: "Strict-Transport-Security", Required: true, Severity: "high",
		Check: func(v string) (bool, string) {
			if v == "" {
				return false, "HSTS header missing — site is vulnerable to SSL stripping attacks"
			}
			if !strings.Contains(strings.ToLower(v), "max-age") {
				return false, "HSTS header present but missing max-age directive"
			}
			return true, "HSTS configured: " + v
		},
	},
	{
		Name: "Content-Security-Policy", Required: true, Severity: "medium",
		Check: func(v string) (bool, string) {
			if v == "" {
				return false, "CSP header missing — site vulnerable to XSS and data injection attacks"
			}
			if strings.Contains(v, "unsafe-inline") {
				return false, "CSP allows unsafe-inline which weakens XSS protection"
			}
			if strings.Contains(v, "unsafe-eval") {
				return false, "CSP allows unsafe-eval which weakens XSS protection"
			}
			return true, "CSP configured"
		},
	},
	{
		Name: "X-Frame-Options", Required: true, Severity: "medium",
		Check: func(v string) (bool, string) {
			if v == "" {
				return false, "X-Frame-Options missing — site may be vulnerable to clickjacking"
			}
			upper := strings.ToUpper(v)
			if upper != "DENY" && upper != "SAMEORIGIN" {
				return false, "X-Frame-Options has unexpected value: " + v
			}
			return true, "X-Frame-Options: " + v
		},
	},
	{
		Name: "X-Content-Type-Options", Required: true, Severity: "low",
		Check: func(v string) (bool, string) {
			if v == "" {
				return false, "X-Content-Type-Options missing — browser may MIME-sniff responses"
			}
			if strings.ToLower(v) != "nosniff" {
				return false, "X-Content-Type-Options should be 'nosniff', got: " + v
			}
			return true, "X-Content-Type-Options: nosniff"
		},
	},
	{
		Name: "X-XSS-Protection", Required: false, Severity: "info",
		Check: func(v string) (bool, string) {
			if v == "" {
				return true, "X-XSS-Protection not set (deprecated header, CSP is preferred)"
			}
			return true, "X-XSS-Protection: " + v
		},
	},
	{
		Name: "Referrer-Policy", Required: true, Severity: "low",
		Check: func(v string) (bool, string) {
			if v == "" {
				return false, "Referrer-Policy missing — may leak sensitive URL paths to third parties"
			}
			return true, "Referrer-Policy: " + v
		},
	},
	{
		Name: "Permissions-Policy", Required: false, Severity: "info",
		Check: func(v string) (bool, string) {
			if v == "" {
				return false, "Permissions-Policy missing — browser features not restricted"
			}
			return true, "Permissions-Policy configured"
		},
	},
	{
		Name: "Access-Control-Allow-Origin", Required: false, Severity: "high",
		Check: func(v string) (bool, string) {
			if v == "*" {
				return false, "CORS wildcard (*) — any origin can read responses"
			}
			if v == "" {
				return true, "No CORS header (good unless API needs it)"
			}
			return true, "CORS origin: " + v
		},
	},
	{
		Name: "Server", Required: false, Severity: "info",
		Check: func(v string) (bool, string) {
			if v == "" {
				return true, "Server header not exposed (good)"
			}
			lower := strings.ToLower(v)
			if strings.Contains(lower, "/") {
				return false, "Server header exposes version: " + v
			}
			return true, "Server: " + v
		},
	},
	{
		Name: "X-Powered-By", Required: false, Severity: "low",
		Check: func(v string) (bool, string) {
			if v == "" {
				return true, "X-Powered-By not exposed (good)"
			}
			return false, "X-Powered-By exposes technology: " + v
		},
	},
}

func Analyze(ctx context.Context, targets []string) []HostResult {
	var results []HostResult
	var mu sync.Mutex
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup

	for _, target := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t string) {
			defer wg.Done()
			defer func() { <-sem }()
			hr := analyzeOne(ctx, t)
			mu.Lock()
			results = append(results, hr)
			mu.Unlock()
		}(target)
	}
	wg.Wait()

	total := 0
	for _, r := range results {
		total += len(r.Findings)
	}
	logger.Info("headers: analyzed %d targets, %d findings", len(targets), total)
	return results
}

func analyzeOne(ctx context.Context, targetURL string) HostResult {
	hr := HostResult{URL: targetURL, AllHeaders: make(map[string]string)}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		hr.Findings = append(hr.Findings, Finding{
			Type: "error", Header: "request", Severity: "info",
			Detail: fmt.Sprintf("Failed to create request: %v", err),
		})
		return hr
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")

	resp, err := client.Do(req)
	if err != nil {
		hr.Findings = append(hr.Findings, Finding{
			Type: "error", Header: "connection", Severity: "info",
			Detail: fmt.Sprintf("Connection failed: %v", err),
		})
		return hr
	}
	defer resp.Body.Close()

	// Store all headers
	for k, v := range resp.Header {
		hr.AllHeaders[k] = strings.Join(v, "; ")
	}

	// Check security headers
	for _, sh := range securityHeaders {
		val := resp.Header.Get(sh.Name)
		ok, detail := sh.Check(val)
		if !ok {
			hr.Findings = append(hr.Findings, Finding{
				Type:     "missing_header",
				Header:   sh.Name,
				Value:    val,
				Severity: sh.Severity,
				Detail:   detail,
			})
			logger.Info("headers: %s — %s: %s", targetURL, sh.Name, detail)
		}
	}

	// Check cookies for security flags
	for _, cookie := range resp.Cookies() {
		issues := []string{}
		if !cookie.Secure {
			issues = append(issues, "missing Secure flag")
		}
		if !cookie.HttpOnly {
			issues = append(issues, "missing HttpOnly flag")
		}
		if cookie.SameSite == 0 {
			issues = append(issues, "missing SameSite attribute")
		}
		if len(issues) > 0 {
			hr.Findings = append(hr.Findings, Finding{
				Type:     "insecure_cookie",
				Header:   "Set-Cookie",
				Value:    cookie.Name,
				Severity: "medium",
				Detail:   fmt.Sprintf("Cookie '%s': %s", cookie.Name, strings.Join(issues, ", ")),
			})
		}
	}

	return hr
}
