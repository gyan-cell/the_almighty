package webvuln

import (
	"context"
	"regexp"
	"strings"
	"sync"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// infoLeakScanner implements OWASP WSTG-INFO-05 (Review Web Page Content for
// Information Leakage): sensitive HTML comments, exposed JS source maps, and
// inline secrets / sensitive routes hardcoded in the page.
type infoLeakScanner struct{}

func NewInfoLeakScanner() Scanner       { return &infoLeakScanner{} }
func (s *infoLeakScanner) Name() string { return "info_leak" }

var (
	htmlCommentRe = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	scriptSrcRe   = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+\.js)(?:\?[^"']*)?["']`)
	srcMapRe      = regexp.MustCompile(`(?i)sourceMappingURL=([^\s"'*]+)`)
	commentKeywds = []string{"password", "passwd", "todo", "fixme", "secret", "api key", "apikey",
		"api_key", "internal", "debug", "username", "admin", "backdoor", "select ", "insert ",
		"http://10.", "http://192.168", "http://localhost", "bug", "hack", "remove this", "private key"}
	inlineSecretRe = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"google_api_key", regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)},
		{"aws_access_key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
		{"slack_token", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z\-]{10,}`)},
		{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+`)},
		{"sensitive_route", regexp.MustCompile(`(?i)["'](/(?:admin|internal|debug|api/internal|backoffice|_admin|hidden)[A-Za-z0-9/_-]*)["']`)},
	}
)

func (s *infoLeakScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	report := func(f types.Finding) { mu.Lock(); findings = append(findings, f); mu.Unlock() }

	for _, ep := range endpoints {
		wg.Add(1)
		sem <- struct{}{}
		go func(endpoint string) {
			defer wg.Done()
			defer func() { <-sem }()
			r := wvReq(ctx, "GET", endpoint, "", "")
			if r == nil {
				return
			}
			body := string(r.Body)

			// 1. Sensitive HTML comments.
			for _, m := range htmlCommentRe.FindAllStringSubmatch(body, -1) {
				c := strings.TrimSpace(m[1])
				lc := strings.ToLower(c)
				for _, kw := range commentKeywds {
					if strings.Contains(lc, kw) {
						report(types.Finding{Type: "info_leak", Value: endpoint, Meta: map[string]any{
							"kind": "html-comment", "wstg": "WSTG-INFO-05", "severity": "low",
							"evidence": truncate(c, 200), "keyword": kw,
							"note": "sensitive data left in an HTML comment",
						}})
						break
					}
				}
			}

			// 2. Inline secrets / sensitive routes.
			for _, sec := range inlineSecretRe {
				if mm := sec.re.FindString(body); mm != "" {
					sev := "high"
					if sec.name == "sensitive_route" {
						sev = "low"
					}
					report(types.Finding{Type: "info_leak", Value: endpoint, Meta: map[string]any{
						"kind": sec.name, "wstg": "WSTG-INFO-05", "severity": sev,
						"evidence": truncate(mm, 80),
						"note":     "secret / sensitive value hardcoded in page source",
					}})
				}
			}

			// 3. Exposed JS source maps (readable original source in prod).
			maps := map[string]bool{}
			if m := srcMapRe.FindStringSubmatch(body); len(m) == 2 {
				maps[resolveRef(endpoint, m[1])] = true
			}
			for _, m := range scriptSrcRe.FindAllStringSubmatch(body, -1) {
				maps[resolveRef(endpoint, m[1])+".map"] = true
			}
			for mapURL := range maps {
				if !strings.HasSuffix(mapURL, ".map") {
					continue
				}
				mr := wvReq(ctx, "GET", mapURL, "", "")
				if mr != nil && mr.Status == 200 && strings.Contains(string(mr.Body), "\"sources\"") {
					report(types.Finding{Type: "info_leak", Value: mapURL, Meta: map[string]any{
						"kind": "source-map", "wstg": "WSTG-INFO-05", "severity": "low",
						"note": "JavaScript source map exposed — original source readable",
					}})
				}
			}
			logger.Info("webvuln: info-leak checked %s", endpoint)
		}(ep)
	}
	wg.Wait()
	return findings
}

// resolveRef resolves a possibly-relative reference against a base URL.
func resolveRef(base, ref string) string {
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		return ref
	}
	i := strings.Index(base, "://")
	if i == -1 {
		return ref
	}
	host := base[:i+3]
	rest := base[i+3:]
	if j := strings.Index(rest, "/"); j != -1 {
		host += rest[:j]
	} else {
		host += rest
	}
	if strings.HasPrefix(ref, "/") {
		return host + ref
	}
	return host + "/" + ref
}
