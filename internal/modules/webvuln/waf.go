package webvuln

import (
	"context"
	"strings"
	"sync"

	"the_almighty/internal/httpengine"
	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// wafScanner fingerprints a Web Application Firewall and whether it actively
// blocks attack payloads — informs the operator to enable adaptive encodings.
type wafScanner struct{}

func NewWAFScanner() Scanner       { return &wafScanner{} }
func (s *wafScanner) Name() string { return "waf" }

type wafSig struct {
	vendor string
	header string // header key to look for (lowercased)
	val    string // substring in that header value (or any value if header is "*")
	body   string // substring in body
}

var wafSignatures = []wafSig{
	{"Cloudflare", "cf-ray", "", ""},
	{"Cloudflare", "server", "cloudflare", ""},
	{"Akamai", "server", "akamaighost", ""},
	{"Imperva Incapsula", "x-iinfo", "", ""},
	{"Imperva Incapsula", "*", "", "incapsula"},
	{"Sucuri", "x-sucuri-id", "", ""},
	{"Sucuri", "server", "sucuri", ""},
	{"AWS WAF", "*", "", "aws waf"},
	{"F5 BIG-IP ASM", "server", "big-ip", ""},
	{"F5 BIG-IP ASM", "*", "", "the requested url was rejected"},
	{"ModSecurity", "server", "mod_security", ""},
	{"ModSecurity", "*", "", "mod_security"},
	{"Wordfence", "*", "", "wordfence"},
	{"Barracuda", "*", "", "barra"},
	{"FortiWeb", "*", "", "fortiweb"},
}

// wafProbe is an obviously-malicious request a WAF should react to.
const wafProbe = "?wafx=%3Cscript%3Ealert(1)%3C/script%3E%27%20OR%20%271%27=%271"

func (s *wafScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

	hosts := distinctHosts(endpoints)
	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()

			baseline := wvReq(ctx, "GET", host, "", "")
			probe := wvReq(ctx, "GET", host+wafProbe, "", "")
			if baseline == nil && probe == nil {
				return
			}

			vendor := identifyWAF(baseline, probe)
			blocking := false
			if probe != nil {
				switch probe.Status {
				case 403, 406, 419, 429, 501, 999:
					if baseline == nil || baseline.Status < 400 {
						blocking = true
					}
				}
			}
			if vendor == "" && !blocking {
				return
			}
			if vendor == "" {
				vendor = "generic (behaviour-based)"
			}

			mu.Lock()
			findings = append(findings, types.Finding{
				Type:  "waf_detected",
				Value: host,
				Meta: map[string]any{
					"vendor":   vendor,
					"blocking": blocking,
					"severity": "info",
					"note":     "WAF present — enable payload encodings (url/double-url/base64) for evasion coverage",
				},
			})
			mu.Unlock()
			logger.Info("webvuln: WAF detected at %s vendor=%s blocking=%v", host, vendor, blocking)
		}(h)
	}
	wg.Wait()
	return findings
}

func identifyWAF(resps ...*httpengine.Response) string {
	for _, r := range resps {
		if r == nil {
			continue
		}
		bodyLow := strings.ToLower(string(r.Body))
		for _, sig := range wafSignatures {
			if sig.body != "" && strings.Contains(bodyLow, sig.body) {
				return sig.vendor
			}
			if sig.header != "" && sig.header != "*" {
				v := strings.ToLower(r.Get(canonicalHeader(sig.header)))
				if v != "" && (sig.val == "" || strings.Contains(v, sig.val)) {
					return sig.vendor
				}
			}
		}
	}
	return ""
}

func canonicalHeader(k string) string {
	parts := strings.Split(k, "-")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "-")
}

// distinctHosts reduces endpoints to one URL per scheme://host.
func distinctHosts(endpoints []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, ep := range endpoints {
		h := ep
		if i := strings.Index(ep, "://"); i != -1 {
			if j := strings.Index(ep[i+3:], "/"); j != -1 {
				h = ep[:i+3+j]
			}
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}
