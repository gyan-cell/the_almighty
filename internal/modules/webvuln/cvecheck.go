package webvuln

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/httpengine"
	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// cveScanner performs Acunetix-style version/banner-based vulnerability checks:
// it fingerprints the server stack from response headers and matches the
// detected product + version against a table of known CVEs. Maps to OWASP
// A06:2021 — Vulnerable and Outdated Components.
type cveScanner struct{}

func NewCVEScanner() Scanner       { return &cveScanner{} }
func (s *cveScanner) Name() string { return "vulnerable_component" }

// productRe pulls "<product>/<version>" pairs from banner headers, e.g.
// "Apache/2.4.49 (Unix)" or "nginx/1.18.0".
var productRe = regexp.MustCompile(`(?i)([a-z][a-z0-9_+\-]*?)/(\d+(?:\.\d+){1,3})`)

// cveRule matches a product whose version satisfies a predicate.
type cveRule struct {
	product  string // lowercase product token as it appears in banners
	match    func(v version) bool
	cve      string
	severity string
	desc     string
}

// cveRules is a curated set of high-signal, header-detectable CVEs.
var cveRules = []cveRule{
	{"apache", func(v version) bool { return v.eq(2, 4, 49) }, "CVE-2021-41773", "critical", "Apache httpd 2.4.49 path traversal & RCE"},
	{"apache", func(v version) bool { return v.eq(2, 4, 50) }, "CVE-2021-42013", "critical", "Apache httpd 2.4.50 path traversal & RCE"},
	{"apache", func(v version) bool { return v.lt(2, 4, 54) }, "CVE-2022-31813", "high", "Apache httpd < 2.4.54 X-Forwarded-For auth bypass"},
	{"nginx", func(v version) bool { return v.lt(1, 21, 0) }, "CVE-2021-23017", "high", "nginx < 1.21.0 DNS resolver off-by-one heap write"},
	{"openssh", func(v version) bool { return v.lt(7, 7, 0) }, "CVE-2018-15473", "medium", "OpenSSH < 7.7 username enumeration"},
	{"php", func(v version) bool { return v.lt(7, 4, 0) }, "EOL-PHP7", "high", "PHP < 7.4 is end-of-life and unpatched"},
	{"php", func(v version) bool { return v.ge(8, 1, 0) && v.lt(8, 1, 13) }, "CVE-2022-31631", "high", "PHP 8.1.x < 8.1.13 PDO::quote SQLite overflow"},
	{"jetty", func(v version) bool { return v.lt(9, 4, 41) }, "CVE-2021-28164", "medium", "Eclipse Jetty < 9.4.41 protected resource disclosure"},
	{"tomcat", func(v version) bool { return v.lt(9, 0, 43) }, "CVE-2021-25122", "high", "Apache Tomcat < 9.0.43 h2c request mix-up info disclosure"},
}

// bannerHeaders are response headers that commonly leak product/version.
var bannerHeaders = []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-Generator", "Via"}

func (s *cveScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	// One probe per distinct host:scheme — banners don't vary per path.
	seen := map[string]bool{}
	var hosts []string
	for _, ep := range endpoints {
		if i := strings.Index(ep, "://"); i != -1 {
			if j := strings.Index(ep[i+3:], "/"); j != -1 {
				ep = ep[:i+3+j]
			}
		}
		if !seen[ep] {
			seen[ep] = true
			hosts = append(hosts, ep)
		}
	}

	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()

			banners := grabBanners(ctx, host)
			for hdr, val := range banners {
				for _, m := range productRe.FindAllStringSubmatch(val, -1) {
					product := strings.ToLower(m[1])
					ver, ok := parseVersion(m[2])
					if !ok {
						continue
					}
					for _, rule := range cveRules {
						if rule.product == product && rule.match(ver) {
							mu.Lock()
							findings = append(findings, types.Finding{
								Type:  "vulnerable_component",
								Value: host,
								Meta: map[string]any{
									"product":  product,
									"version":  m[2],
									"cve":      rule.cve,
									"header":   hdr,
									"banner":   val,
									"severity": rule.severity,
									"note":     rule.desc,
								},
							})
							mu.Unlock()
							logger.Info("webvuln: vulnerable component %s/%s [%s] at %s",
								product, m[2], rule.cve, host)
						}
					}
				}
			}
		}(h)
	}
	wg.Wait()
	return findings
}

// grabBanners returns the values of known fingerprint headers for a host.
func grabBanners(ctx context.Context, host string) map[string]string {
	tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	resp, err := httpengine.Get(tCtx, httpengine.Default, host, nil)
	if err != nil {
		return nil
	}
	resp.Body.Close()
	out := map[string]string{}
	for _, h := range bannerHeaders {
		if v := resp.Header.Get(h); v != "" {
			out[h] = v
		}
	}
	return out
}

// ── version comparison ──────────────────────────────────────────────────────

type version struct{ a, b, c int }

func parseVersion(s string) (version, bool) {
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return version{}, false
	}
	num := func(i int) int {
		if i >= len(parts) {
			return 0
		}
		n, _ := strconv.Atoi(parts[i])
		return n
	}
	return version{num(0), num(1), num(2)}, true
}

func (v version) cmp(a, b, c int) int {
	for _, p := range [][2]int{{v.a, a}, {v.b, b}, {v.c, c}} {
		if p[0] != p[1] {
			if p[0] < p[1] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func (v version) lt(a, b, c int) bool { return v.cmp(a, b, c) < 0 }
func (v version) ge(a, b, c int) bool { return v.cmp(a, b, c) >= 0 }
func (v version) eq(a, b, c int) bool { return v.cmp(a, b, c) == 0 }
