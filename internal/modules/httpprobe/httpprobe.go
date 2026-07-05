// Package httpprobe probes HTTP/HTTPS targets for status codes, page titles,
// redirect chains, technology fingerprints, and WAF signatures.
// Pure stdlib — no external dependencies.
package httpprobe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

// Result holds the probe output for a single URL.
type Result struct {
	URL          string            `json:"url"`
	FinalURL     string            `json:"final_url,omitempty"`
	StatusCode   int               `json:"status_code"`
	Title        string            `json:"title,omitempty"`
	Server       string            `json:"server,omitempty"`
	ContentType  string            `json:"content_type,omitempty"`
	BodySHA256   string            `json:"body_sha256"`
	BodyLength   int               `json:"body_length"`
	Technologies []string          `json:"technologies,omitempty"`
	WAF          string            `json:"waf,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Redirects    []string          `json:"redirects,omitempty"`
}

var titleRE = regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)

// ─── Technology fingerprints ──────────────────────────────────────────────────

type techSig struct {
	Name    string
	Headers map[string]string // header-name → contains
	Body    []string          // body contains
	Cookie  []string          // cookie name contains
}

var techSignatures = []techSig{
	{Name: "WordPress", Body: []string{"/wp-content/", "/wp-includes/"}},
	{Name: "Drupal", Body: []string{"Drupal.settings", "sites/all/modules"}},
	{Name: "Joomla", Body: []string{"/components/com_", "Joomla!"}},
	{Name: "Laravel", Cookie: []string{"laravel_session"}, Headers: map[string]string{"X-Powered-By": ""}},
	{Name: "Django", Cookie: []string{"csrftoken", "sessionid"}, Headers: map[string]string{"X-Frame-Options": "DENY"}},
	{Name: "Rails", Headers: map[string]string{"X-Content-Type-Options": ""}, Cookie: []string{"_rails_session"}},
	{Name: "Express/Node.js", Headers: map[string]string{"X-Powered-By": "Express"}},
	{Name: "ASP.NET", Headers: map[string]string{"X-AspNet-Version": "", "X-Powered-By": "ASP.NET"}, Cookie: []string{"ASP.NET_SessionId", "ASPXAUTH"}},
	{Name: "PHP", Headers: map[string]string{"X-Powered-By": "PHP"}},
	{Name: "Nginx", Headers: map[string]string{"Server": "nginx"}},
	{Name: "Apache", Headers: map[string]string{"Server": "Apache"}},
	{Name: "IIS", Headers: map[string]string{"Server": "Microsoft-IIS"}},
	{Name: "Cloudflare", Headers: map[string]string{"CF-RAY": "", "Server": "cloudflare"}},
	{Name: "AWS CloudFront", Headers: map[string]string{"X-Amz-Cf-Id": "", "Via": "CloudFront"}},
	{Name: "Varnish", Headers: map[string]string{"X-Varnish": "", "Via": "varnish"}},
	{Name: "React", Body: []string{"__REACT_DEVTOOLS", "react-root", "data-reactroot"}},
	{Name: "Next.js", Body: []string{"__NEXT_DATA__", "_next/static"}},
	{Name: "Vue.js", Body: []string{"__vue__", "data-v-"}},
	{Name: "Angular", Body: []string{"ng-version=", "ng-app"}},
	{Name: "Bootstrap", Body: []string{"bootstrap.min.css", "bootstrap.min.js"}},
	{Name: "jQuery", Body: []string{"jquery.min.js", "jquery-"}},
	{Name: "GraphQL", Body: []string{"/graphql", "__schema"}},
	{Name: "Swagger/OpenAPI", Body: []string{"swagger-ui", "openapi", "api-docs"}},
	{Name: "Kubernetes Dashboard", Body: []string{"kubernetes-dashboard", "kube-system"}},
	{Name: "Elasticsearch", Body: []string{"\"cluster_name\"", "\"tagline\" : \"You Know, for Search\""}},
	{Name: "Kibana", Body: []string{"kibana-nav-logo", "kbn-injected-metadata"}},
	{Name: "Grafana", Body: []string{"grafana", "\"grafanaBootData\""}},
}

// ─── WAF signatures ────────────────────────────────────────────────────────────

type wafSig struct {
	Name    string
	Headers map[string]string // header → contains value (empty = header exists)
	Cookies []string          // cookie name contains
}

var wafSignatures = []wafSig{
	{Name: "Cloudflare", Headers: map[string]string{"CF-RAY": "", "Server": "cloudflare"}},
	{Name: "AWS WAF", Headers: map[string]string{"X-Amzn-RequestId": "", "X-Amz-Cf-Id": ""}},
	{Name: "Akamai", Headers: map[string]string{"X-Check-Cacheable": "", "Akamai-Cache-Status": ""}},
	{Name: "Imperva/Incapsula", Cookies: []string{"incap_ses_", "visid_incap_"}, Headers: map[string]string{"X-Iinfo": ""}},
	{Name: "F5 BIG-IP ASM", Cookies: []string{"TS0", "BIGipServer"}},
	{Name: "Sucuri", Headers: map[string]string{"X-Sucuri-ID": "", "Server": "Sucuri/Cloudproxy"}},
	{Name: "Barracuda", Cookies: []string{"barra_counter_session", "BNI__BARRACUDA_LB_COOKIE"}},
	{Name: "ModSecurity", Headers: map[string]string{"Server": "Mod_Security"}},
	{Name: "Fastly", Headers: map[string]string{"X-Served-By": "cache-", "X-Cache": ""}},
}

// ─── Core probe ───────────────────────────────────────────────────────────────

// Probe fetches a URL and returns a full Result.
func Probe(ctx context.Context, rawURL string) (*Result, error) {
	var redirects []string
	client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirects = append(redirects, req.URL.String())
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("httpprobe: req: %w", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (the-almighty-recon/1.0)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("httpprobe: fetch: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	h := sha256.Sum256(body)
	bodyStr := string(body)

	result := &Result{
		URL:         rawURL,
		FinalURL:    resp.Request.URL.String(),
		StatusCode:  resp.StatusCode,
		BodySHA256:  fmt.Sprintf("%x", h[:]),
		BodyLength:  len(body),
		ContentType: resp.Header.Get("Content-Type"),
		Server:      resp.Header.Get("Server"),
		Redirects:   redirects,
		Headers:     make(map[string]string),
	}

	// Store interesting headers
	for _, h := range []string{
		"Server", "X-Powered-By", "X-Frame-Options", "X-Content-Type-Options",
		"Strict-Transport-Security", "Content-Security-Policy", "X-AspNet-Version",
		"CF-RAY", "X-Amz-Cf-Id", "X-Cache", "Via", "Set-Cookie",
	} {
		if v := resp.Header.Get(h); v != "" {
			result.Headers[h] = v
		}
	}

	// Title
	if m := titleRE.FindStringSubmatch(bodyStr); len(m) > 1 {
		result.Title = strings.TrimSpace(m[1])
	}

	// Technology detection
	cookieStr := resp.Header.Get("Set-Cookie")
	for _, sig := range techSignatures {
		matched := false
		for hdr, val := range sig.Headers {
			rv := resp.Header.Get(hdr)
			if rv != "" && (val == "" || strings.Contains(strings.ToLower(rv), strings.ToLower(val))) {
				matched = true
				break
			}
		}
		if !matched {
			for _, pattern := range sig.Body {
				if strings.Contains(bodyStr, pattern) {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, ck := range sig.Cookie {
				if strings.Contains(cookieStr, ck) {
					matched = true
					break
				}
			}
		}
		if matched {
			result.Technologies = append(result.Technologies, sig.Name)
		}
	}

	// WAF detection
	for _, waf := range wafSignatures {
		matched := false
		for hdr, val := range waf.Headers {
			rv := resp.Header.Get(hdr)
			if rv != "" && (val == "" || strings.Contains(strings.ToLower(rv), strings.ToLower(val))) {
				matched = true
				break
			}
		}
		if !matched {
			for _, ck := range waf.Cookies {
				if strings.Contains(cookieStr, ck) {
					matched = true
					break
				}
			}
		}
		if matched {
			result.WAF = waf.Name
			break
		}
	}

	logger.Info("httpprobe: %s → %d len=%d tech=%v waf=%s",
		rawURL, result.StatusCode, result.BodyLength, result.Technologies, result.WAF)
	return result, nil
}

// ProbeAll probes a list of URLs concurrently.
func ProbeAll(ctx context.Context, urls []string, concurrency int) []*Result {
	if concurrency <= 0 {
		concurrency = 20
	}
	sem := make(chan struct{}, concurrency)
	results := make([]*Result, len(urls))
	done := make(chan struct{}, len(urls))

	for i, u := range urls {
		go func(idx int, url string) {
			sem <- struct{}{}
			defer func() { <-sem; done <- struct{}{} }()
			r, err := Probe(ctx, url)
			if err != nil {
				logger.Warn("httpprobe: %s: %v", url, err)
				return
			}
			results[idx] = r
		}(i, u)
	}
	for range urls {
		<-done
	}
	// Compact nils
	var out []*Result
	for _, r := range results {
		if r != nil {
			out = append(out, r)
		}
	}
	return out
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// Scanner implements pipeline.Scanner for HTTP probing of discovered subdomains.
type Scanner struct {
	Subdomains  []string
	Concurrency int
}

func (s *Scanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	var urls []string
	for _, sub := range s.Subdomains {
		urls = append(urls, "https://"+sub, "http://"+sub)
	}

	results := ProbeAll(ctx, urls, s.Concurrency)
	var findings []pipeline.Finding
	for _, r := range results {
		sev := pipeline.SevInfo
		if r.WAF != "" {
			sev = pipeline.SevLow
		}
		findings = append(findings, pipeline.MakeFinding(
			"active", "http_probe", r.URL, sev,
			fmt.Sprintf("HTTP %d: %s", r.StatusCode, r.Title),
			fmt.Sprintf("Tech: %v | WAF: %s | Server: %s", r.Technologies, r.WAF, r.Server),
			r,
		))
	}
	return findings, nil
}
