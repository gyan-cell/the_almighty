package webvuln

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

type corsScanner struct{}

func NewCORSScanner() Scanner       { return &corsScanner{} }
func (s *corsScanner) Name() string { return "cors" }

// corsMisconfigType describes what kind of CORS issue was detected.
type corsMisc struct {
	origin string
	issue  string
}

func (s *corsScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 15)

	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, ep := range endpoints {
		wg.Add(1)
		sem <- struct{}{}
		go func(endpoint string) {
			defer wg.Done()
			defer func() { <-sem }()

			u, err := url.Parse(endpoint)
			if err != nil {
				return
			}
			host := u.Hostname()
			if host == "" {
				return
			}

			// Build the list of test origins for this specific endpoint
			testOrigins := buildCORSOrigins(host, endpoint)

			for _, t := range testOrigins {
				acao, acac, vary := probeCORS(ctx, client, endpoint, t.origin)

				vuln := false
				issue := ""

				switch {
				case (acao == t.origin || acao == "*") && acac == "true":
					vuln = true
					issue = "reflects origin with credentials: " + t.issue
				case acao == "null" && acac == "true":
					vuln = true
					issue = "null-origin with credentials"
				case acao == t.origin && t.issue == "arbitrary-origin":
					vuln = true
					issue = "arbitrary origin reflected (no credentials, but CORS bypass possible)"
				case acao == "*":
					// Wildcard alone is only dangerous with credentials flag
					// but worth noting for APIs
					if acac == "true" {
						vuln = true
						issue = "wildcard ACAO with credentials (misconfiguration)"
					}
				}

				if vuln {
					mu.Lock()
					findings = append(findings, types.Finding{
						Type:  "cors_misconfig",
						Value: endpoint,
						Meta: map[string]any{
							"test_origin":                      t.origin,
							"access-control-allow-origin":      acao,
							"access-control-allow-credentials": acac,
							"vary":                             vary,
							"issue":                            issue,
						},
					})
					mu.Unlock()
					logger.Info("webvuln: CORS misconfig at %s — %s", endpoint, issue)
					break // one finding per endpoint is enough
				}
			}
		}(ep)
	}

	wg.Wait()
	return findings
}

// buildCORSOrigins generates the test origins specific to this endpoint's host.
func buildCORSOrigins(host, endpoint string) []corsMisc {
	// Extract root domain (last two labels)
	parts := strings.Split(host, ".")
	root := host
	if len(parts) >= 2 {
		root = parts[len(parts)-2] + "." + parts[len(parts)-1]
	}

	return []corsMisc{
		// Classic evil.com reflection
		{"https://evil.com", "arbitrary-origin"},
		// Subdomain trust: evil.{root}
		{"https://evil." + root, "subdomain-trust"},
		// Prefix match bypass: {root}.evil.com
		{"https://" + root + ".evil.com", "prefix-match-bypass"},
		// Null origin (sandbox iframes, file://)
		{"null", "null-origin"},
		// The actual origin with added chars
		{"https://" + host + ".evil.com", "suffix-bypass"},
		// HTTP version of the origin (https → http downgrade trust)
		{"http://" + host, "http-downgrade"},
	}
}

// probeCORS sends an OPTIONS (falling back to GET) with an Origin header and
// returns (ACAO header, ACAC header, Vary header).
func probeCORS(ctx context.Context, client *http.Client, endpoint, origin string) (acao, acac, vary string) {
	sendReq := func(method string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "GET")
		req.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type")
		return client.Do(req)
	}

	resp, err := sendReq(http.MethodOptions)
	if err != nil || resp.StatusCode >= 500 {
		resp, err = sendReq(http.MethodGet)
		if err != nil {
			return "", "", ""
		}
	}
	defer resp.Body.Close()

	return resp.Header.Get("Access-Control-Allow-Origin"),
		resp.Header.Get("Access-Control-Allow-Credentials"),
		resp.Header.Get("Vary")
}
