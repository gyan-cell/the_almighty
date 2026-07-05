package webvuln

import (
	"context"
	"strings"
	"sync"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// metafilesScanner implements OWASP WSTG-INFO-03 (Review Webserver Metafiles).
// It pulls robots.txt, sitemap.xml, security.txt, humans.txt and common
// .well-known resources, surfacing disclosed paths and metadata.
type metafilesScanner struct{}

func NewMetafilesScanner() Scanner       { return &metafilesScanner{} }
func (s *metafilesScanner) Name() string { return "metafiles" }

var wellKnownPaths = []string{
	"/.well-known/security.txt", "/security.txt", "/humans.txt", "/robots.txt", "/sitemap.xml",
	"/.well-known/change-password", "/.well-known/openid-configuration",
	"/.well-known/assetlinks.json", "/.well-known/apple-app-site-association",
	"/.well-known/ai.txt", "/.well-known/dnt-policy.txt",
}

func (s *metafilesScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	report := func(f types.Finding) { mu.Lock(); findings = append(findings, f); mu.Unlock() }

	for _, h := range distinctHosts(endpoints) {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()

			// Catch-all detection: a server that 200s a random path serves the same
			// page for everything, so a bare 200 proves nothing. Only content-
			// validated metafiles (robots/sitemap/security.txt) are trusted then.
			catchAll := false
			var baseBody string
			if b := wvReq(ctx, "GET", host+"/nonexistent-"+cmdiMarker(), "", ""); b != nil && b.Status < 400 {
				catchAll = true
				baseBody = string(b.Body)
			}

			for _, p := range wellKnownPaths {
				r := wvReq(ctx, "GET", host+p, "", "")
				if r == nil || r.Status >= 400 {
					continue
				}
				body := string(r.Body)
				// Skip bare-200 "present" reports when the server 200s everything
				// (unless this file's body differs from the catch-all page).
				bareCheck := strings.HasSuffix(p, "humans.txt") || strings.Contains(p, "/.well-known/")
				if catchAll && bareCheck && body == baseBody {
					continue
				}
				switch {
				case strings.HasSuffix(p, "robots.txt"):
					var dis []string
					for _, ln := range strings.Split(body, "\n") {
						ln = strings.TrimSpace(ln)
						if strings.HasPrefix(strings.ToLower(ln), "disallow:") {
							if v := strings.TrimSpace(ln[len("disallow:"):]); v != "" && v != "/" {
								dis = append(dis, v)
							}
						}
					}
					if len(dis) > 0 {
						report(types.Finding{Type: "metafile", Value: host + p, Meta: map[string]any{
							"kind": "robots-disallow", "wstg": "WSTG-INFO-03", "severity": "info",
							"paths": strings.Join(dis, ", "),
							"note":  "robots.txt discloses paths the owner hid from crawlers — review them as attack surface",
						}})
					}
				case strings.HasSuffix(p, "sitemap.xml"):
					if strings.Contains(body, "<urlset") || strings.Contains(body, "<sitemapindex") {
						report(types.Finding{Type: "metafile", Value: host + p, Meta: map[string]any{
							"kind": "sitemap", "wstg": "WSTG-INFO-03", "severity": "info",
							"locs": strings.Count(body, "<loc>"),
							"note": "sitemap.xml exposes the site's URL inventory",
						}})
					}
				case strings.HasSuffix(p, "security.txt"):
					if strings.Contains(strings.ToLower(body), "contact") {
						report(types.Finding{Type: "metafile", Value: host + p, Meta: map[string]any{
							"kind": "security.txt", "wstg": "WSTG-INFO-03", "severity": "info",
							"detail": truncate(body, 200),
							"note":   "security.txt present (disclosure policy / contacts)",
						}})
					}
				case strings.HasSuffix(p, "humans.txt"):
					report(types.Finding{Type: "metafile", Value: host + p, Meta: map[string]any{
						"kind": "humans.txt", "wstg": "WSTG-INFO-03", "severity": "info",
						"detail": truncate(body, 160),
					}})
				default: // .well-known resource present
					report(types.Finding{Type: "metafile", Value: host + p, Meta: map[string]any{
						"kind": "well-known", "wstg": "WSTG-INFO-03", "severity": "info",
						"note": ".well-known resource exposed",
					}})
				}
			}
			logger.Info("webvuln: metafiles checked for %s", host)
		}(h)
	}
	wg.Wait()
	return findings
}
