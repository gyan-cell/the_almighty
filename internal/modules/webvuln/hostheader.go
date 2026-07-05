package webvuln

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// hostHeaderScanner detects Host Header Injection vulnerabilities.
// Findings indicate: password reset poisoning, cache poisoning, SSRF via Host.
type hostHeaderScanner struct{}

func NewHostHeaderScanner() Scanner       { return &hostHeaderScanner{} }
func (s *hostHeaderScanner) Name() string { return "host_header" }

// hostHeaderTests defines which headers to inject and what to look for.
type hostHeaderTest struct {
	headerName  string
	headerValue string
	note        string
}

var hostHeaderTests = []hostHeaderTest{
	// Direct Host header manipulation
	{"Host", "evil.com", "direct-host-injection"},
	{"Host", "evil.com:80", "host-with-port"},
	// X-Forwarded-Host (most common proxy header)
	{"X-Forwarded-Host", "evil.com", "x-forwarded-host"},
	{"X-Forwarded-Host", "evil.com:443", "x-forwarded-host-ssl"},
	// Less common but effective
	{"X-Host", "evil.com", "x-host"},
	{"X-Forwarded-Server", "evil.com", "x-forwarded-server"},
	{"X-HTTP-Host-Override", "evil.com", "x-http-host-override"},
	{"Forwarded", "host=evil.com", "forwarded-host"},
	// Cache poisoning via X-Original-URL
	{"X-Original-URL", "/admin", "x-original-url-privesc"},
	{"X-Rewrite-URL", "/admin", "x-rewrite-url-privesc"},
	// Protocol override
	{"X-Forwarded-Proto", "https", "x-forwarded-proto"},
	// Password reset poisoning specifically
	{"X-Forwarded-Host", "evil.com", "password-reset-probe"},
}

const hostInjectionMarker = "evil.com"

// passwordResetPaths are endpoints likely to reflect the host in password reset links.
var passwordResetPaths = []string{
	"/forgot-password", "/reset-password", "/password/reset",
	"/auth/reset", "/user/reset", "/account/reset",
	"/api/auth/reset", "/api/users/reset",
}

func (s *hostHeaderScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	processEndpoint := func(endpoint string) {
		defer wg.Done()
		defer func() { <-sem }()

		u, err := url.Parse(endpoint)
		if err != nil {
			return
		}
		originalHost := u.Hostname()

		for _, test := range hostHeaderTests {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
			if err != nil {
				continue
			}

			// Set the injection header
			if test.headerName == "Host" {
				req.Host = test.headerValue
			} else {
				req.Header.Set(test.headerName, test.headerValue)
			}

			resp, err := client.Do(req)
			if err != nil {
				continue
			}

			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
			resp.Body.Close()
			if readErr != nil {
				continue
			}
			bodyStr := string(body)
			bodyLow := strings.ToLower(bodyStr)

			// Check for reflection of the injected host in:
			// 1. Response headers (Location, Link, Set-Cookie)
			// 2. Response body (href, src, action, links)
			reflected := false
			evidence := ""

			// Headers
			for _, hdr := range []string{"Location", "Link", "Refresh", "Set-Cookie"} {
				v := resp.Header.Get(hdr)
				if strings.Contains(strings.ToLower(v), hostInjectionMarker) {
					reflected = true
					evidence = hdr + ": " + v
					break
				}
			}

			// Body
			if !reflected {
				for _, marker := range []string{
					"href=\"https://evil.com", "href='https://evil.com",
					"action=\"https://evil.com", "src=\"https://evil.com",
					"https://evil.com", "http://evil.com",
					"//evil.com",
				} {
					if strings.Contains(bodyLow, strings.ToLower(marker)) {
						reflected = true
						// Find window around match
						idx := strings.Index(bodyLow, strings.ToLower(marker))
						start := idx - 20
						if start < 0 {
							start = 0
						}
						end := idx + len(marker) + 40
						if end > len(bodyStr) {
							end = len(bodyStr)
						}
						evidence = "body: " + bodyStr[start:end]
						break
					}
				}
			}

			// Check if original host is missing from body but evil.com is present (cache test)
			if !reflected && strings.Contains(bodyLow, "evil.com") &&
				!strings.Contains(bodyLow, originalHost) {
				reflected = true
				evidence = "host replaced in body — potential cache poisoning"
			}

			if reflected {
				mu.Lock()
				findings = append(findings, types.Finding{
					Type:  "host_header_injection",
					Value: endpoint,
					Meta: map[string]any{
						"header":   test.headerName,
						"value":    test.headerValue,
						"note":     test.note,
						"evidence": evidence,
						"status":   resp.StatusCode,
						"severity": "high",
					},
				})
				mu.Unlock()
				logger.Info("webvuln: Host Header Injection at %s [%s: %s] evidence=%s",
					endpoint, test.headerName, test.headerValue, evidence)
				break
			}
		}
	}

	// Scan provided endpoints
	for _, ep := range endpoints {
		wg.Add(1)
		sem <- struct{}{}
		go processEndpoint(ep)
	}

	// Also probe password reset paths derived from the first endpoint's base URL
	if len(endpoints) > 0 {
		u, err := url.Parse(endpoints[0])
		if err == nil {
			base := u.Scheme + "://" + u.Host
			for _, path := range passwordResetPaths {
				resetURL := base + path
				wg.Add(1)
				sem <- struct{}{}
				go func(ep string) {
					defer wg.Done()
					defer func() { <-sem }()
					// Quick HEAD check first
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
					if err != nil {
						return
					}
					req.Header.Set("X-Forwarded-Host", "evil.com")
					resp, err := client.Do(req)
					if err != nil {
						return
					}
					body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
					resp.Body.Close()
					bodyLow := strings.ToLower(string(body))
					if strings.Contains(bodyLow, hostInjectionMarker) {
						mu.Lock()
						findings = append(findings, types.Finding{
							Type:  "host_header_injection",
							Value: ep,
							Meta: map[string]any{
								"header":   "X-Forwarded-Host",
								"value":    "evil.com",
								"note":     "password-reset-poisoning",
								"evidence": "evil.com reflected in password reset endpoint",
								"severity": "critical",
							},
						})
						mu.Unlock()
						logger.Info("webvuln: Password Reset Poisoning at %s", ep)
					}
				}(resetURL)
			}
		}
	}

	wg.Wait()
	return findings
}
