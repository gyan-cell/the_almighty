package webvuln

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/httpengine"
	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// Second WSTG batch: INFO-08/09 framework & CMS fingerprint, CONF-02/03/05
// platform/files/admin, CONF-10 subdomain takeover, SESS-04/05 session-in-URL +
// CSRF, ATHN-05 cache, INPV-04/15 HPP + CRLF, CRYP-01 weak TLS.

// catchAllBaseline detects a server that 200s every path (SPA / catch-all), so a
// bare 200 on a probe proves nothing. Returns (isCatchAll, baselineBody).
func catchAllBaseline(ctx context.Context, host string) (bool, string) {
	if b := wvReq(ctx, "GET", host+"/zz"+cmdiMarker(), "", ""); b != nil && b.Status < 400 {
		return true, string(b.Body)
	}
	return false, ""
}

// distinctEndpointsWithParams returns endpoints that actually carry query params.
func endpointsWithQuery(endpoints []string) []string {
	var out []string
	for _, ep := range endpoints {
		if u, err := url.Parse(ep); err == nil && len(u.Query()) > 0 {
			out = append(out, ep)
		}
	}
	return out
}

// ── INFO-08: framework fingerprint (headers / cookies / meta) ───────────────

type frameworkScanner struct{}

func NewFrameworkScanner() Scanner       { return &frameworkScanner{} }
func (s *frameworkScanner) Name() string { return "framework" }

var cookieFrameworks = map[string]string{
	"phpsessid": "PHP", "jsessionid": "Java/JSP", "asp.net_sessionid": "ASP.NET",
	"ci_session": "CodeIgniter", "laravel_session": "Laravel", "connect.sid": "Express/Node",
	"csrftoken": "Django", "_rails": "Ruby on Rails", "symfony": "Symfony",
}
var metaGenRe = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)

func (s *frameworkScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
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
			var tech []string
			if v := r.Get("X-Powered-By"); v != "" {
				tech = append(tech, v)
			}
			if v := r.Get("X-AspNet-Version"); v != "" {
				tech = append(tech, "ASP.NET "+v)
			}
			if v := r.Get("X-Generator"); v != "" {
				tech = append(tech, v)
			}
			for _, sc := range r.Header["Set-Cookie"] {
				name := strings.ToLower(strings.SplitN(sc, "=", 2)[0])
				if fw, ok := cookieFrameworks[strings.TrimSpace(name)]; ok {
					tech = append(tech, fw)
				}
			}
			if m := metaGenRe.FindStringSubmatch(string(r.Body)); len(m) == 2 {
				tech = append(tech, m[1])
			}
			if len(tech) == 0 {
				return
			}
			mu.Lock()
			findings = append(findings, types.Finding{Type: "framework", Value: host, Meta: map[string]any{
				"tech": strings.Join(dedup(tech), ", "), "wstg": "WSTG-INFO-08", "severity": "info",
				"note": "web application framework / technology disclosed",
			}})
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	return findings
}

// ── INFO-09: CMS fingerprint (WordPress / Joomla / Drupal) ──────────────────

type cmsScanner struct{}

func NewCMSScanner() Scanner       { return &cmsScanner{} }
func (s *cmsScanner) Name() string { return "cms" }

func (s *cmsScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)

	for _, h := range distinctHosts(endpoints) {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			root := wvReq(ctx, "GET", host, "", "")
			body := ""
			if root != nil {
				body = strings.ToLower(string(root.Body))
			}
			cms := ""
			switch {
			case strings.Contains(body, "wp-content") || strings.Contains(body, "wp-includes"):
				cms = "WordPress"
			case strings.Contains(body, "/sites/default/files") || (root != nil && root.Get("X-Generator") != "" && strings.Contains(strings.ToLower(root.Get("X-Generator")), "drupal")):
				cms = "Drupal"
			case strings.Contains(body, "joomla") || strings.Contains(body, "/media/jui/"):
				cms = "Joomla"
			}
			if cms == "" {
				// path probe with content validation
				if w := wvReq(ctx, "GET", host+"/wp-login.php", "", ""); w != nil && w.Status == 200 && strings.Contains(strings.ToLower(string(w.Body)), "wordpress") {
					cms = "WordPress"
				}
			}
			if cms == "" {
				return
			}
			mu.Lock()
			findings = append(findings, types.Finding{Type: "cms", Value: host, Meta: map[string]any{
				"cms": cms, "wstg": "WSTG-INFO-09", "severity": "info",
				"note": cms + " detected — enumerate plugins/versions for known CVEs",
			}})
			mu.Unlock()
			logger.Info("webvuln: CMS %s at %s", cms, host)
		}(h)
	}
	wg.Wait()
	return findings
}

// ── CONF-05: admin interfaces · CONF-02/03: platform/source files ───────────

type exposureScanner struct{}

func NewExposureScanner() Scanner       { return &exposureScanner{} }
func (s *exposureScanner) Name() string { return "exposure" }

var adminPaths = []string{"/admin", "/admin/login", "/administrator", "/manager/html",
	"/phpmyadmin", "/wp-admin/", "/cpanel", "/console", "/jenkins/", "/.git/config",
	"/server-status", "/server-info", "/actuator", "/actuator/env", "/swagger-ui/"}

// sensitive files with a content validator so we never flag a catch-all page.
var sensitiveFiles = []struct {
	path     string
	validate func(string) bool
	severity string
	kind     string
}{
	{"/.git/config", func(b string) bool { return strings.Contains(b, "[core]") }, "high", "git-repo"},
	{"/.env", func(b string) bool {
		return regexp.MustCompile(`(?i)(APP_|DB_|SECRET|API_|AWS_)[A-Z_]+=`).MatchString(b)
	}, "high", "env-file"},
	{"/phpinfo.php", func(b string) bool { return strings.Contains(b, "PHP Version") }, "medium", "phpinfo"},
	{"/info.php", func(b string) bool { return strings.Contains(b, "PHP Version") }, "medium", "phpinfo"},
	{"/server-status", func(b string) bool {
		return strings.Contains(b, "Apache Server Status") || strings.Contains(b, "Server uptime")
	}, "medium", "server-status"},
	{"/web.config", func(b string) bool { return strings.Contains(b, "<configuration") }, "medium", "web.config"},
	{"/WEB-INF/web.xml", func(b string) bool { return strings.Contains(b, "<web-app") }, "high", "web.xml"},
	{"/.svn/entries", func(b string) bool {
		return strings.Contains(b, "svn") || regexp.MustCompile(`^\d+`).MatchString(strings.TrimSpace(b))
	}, "medium", "svn-repo"},
	{"/.DS_Store", func(b string) bool { return strings.Contains(b, "Bud1") }, "low", "ds-store"},
	{"/.aws/credentials", func(b string) bool { return strings.Contains(b, "aws_access_key_id") }, "high", "aws-creds"},
}

func (s *exposureScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	report := func(f types.Finding) { mu.Lock(); findings = append(findings, f); mu.Unlock() }

	for _, h := range distinctHosts(endpoints) {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			catchAll, base := catchAllBaseline(ctx, host)

			for _, f := range sensitiveFiles {
				r := wvReq(ctx, "GET", host+f.path, "", "")
				if r == nil || r.Status != 200 {
					continue
				}
				body := string(r.Body)
				if catchAll && body == base {
					continue
				}
				if f.validate(body) {
					report(types.Finding{Type: "file_disclosure", Value: host + f.path, Meta: map[string]any{
						"kind": f.kind, "wstg": "WSTG-CONF-02/03", "severity": f.severity,
						"note": "sensitive file exposed", "evidence": truncate(strings.TrimSpace(body), 120),
					}})
				}
			}

			for _, p := range adminPaths {
				if strings.HasPrefix(p, "/.git") {
					continue // handled above
				}
				r := wvReq(ctx, "GET", host+p, "", "")
				if r == nil {
					continue
				}
				// 200 (and not catch-all), 401 or 403 all indicate the interface exists.
				exists := (r.Status == 401 || r.Status == 403)
				if r.Status == 200 && !(catchAll && string(r.Body) == base) {
					exists = true
				}
				if exists {
					report(types.Finding{Type: "admin_interface", Value: host + p, Meta: map[string]any{
						"status": r.Status, "wstg": "WSTG-CONF-05", "severity": "low",
						"note": "administrative / management interface reachable",
					}})
				}
			}
			logger.Info("webvuln: exposure checks done for %s", host)
		}(h)
	}
	wg.Wait()
	return findings
}

// ── SESS-04: session token exposed in URL ───────────────────────────────────

type sessionURLScanner struct{}

func NewSessionURLScanner() Scanner       { return &sessionURLScanner{} }
func (s *sessionURLScanner) Name() string { return "session_in_url" }

var sessionParamRe = regexp.MustCompile(`(?i)^(jsessionid|phpsessid|sessionid|sessid|sid|session|auth|token|access_token|api_key|apikey)$`)

func (s *sessionURLScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	seen := map[string]bool{}
	for _, ep := range endpoints {
		u, err := url.Parse(ep)
		if err != nil {
			continue
		}
		for name := range u.Query() {
			if sessionParamRe.MatchString(name) {
				key := u.Path + "|" + name
				if seen[key] {
					continue
				}
				seen[key] = true
				findings = append(findings, types.Finding{Type: "session_in_url", Value: ep, Meta: map[string]any{
					"parameter": name, "wstg": "WSTG-SESS-04", "severity": "medium",
					"note": "session token / credential passed in URL — leaks via logs, Referer, history",
				}})
			}
		}
	}
	return findings
}

// ── SESS-05: CSRF (state-changing form without a token) ─────────────────────

type csrfScanner struct{}

func NewCSRFScanner() Scanner       { return &csrfScanner{} }
func (s *csrfScanner) Name() string { return "csrf" }

var stateChangeInputRe = regexp.MustCompile(`(?i)name=["'](password|email|amount|transfer|new_password|role|is_admin|recipient|address|delete)["']`)

func (s *csrfScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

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
			cookieHasSameSite := false
			for _, sc := range r.Header["Set-Cookie"] {
				if strings.Contains(strings.ToLower(sc), "samesite") {
					cookieHasSameSite = true
				}
			}
			for _, form := range formRe.FindAllString(string(r.Body), -1) {
				lf := strings.ToLower(form)
				if !strings.Contains(lf, "method=\"post\"") && !strings.Contains(lf, "method='post'") {
					continue
				}
				if !stateChangeInputRe.MatchString(form) {
					continue
				}
				if csrfNameRe.MatchString(form) || cookieHasSameSite {
					continue // has a token or SameSite protection
				}
				mu.Lock()
				findings = append(findings, types.Finding{Type: "csrf", Value: endpoint, Meta: map[string]any{
					"wstg": "WSTG-SESS-05", "severity": "medium", "confidence": "tentative",
					"note": "state-changing POST form has no anti-CSRF token and cookies lack SameSite",
				}})
				mu.Unlock()
				return
			}
		}(ep)
	}
	wg.Wait()
	return findings
}

// ── ATHN-05: browser cache weakness on auth pages ───────────────────────────

type cacheScanner struct{}

func NewCacheScanner() Scanner       { return &cacheScanner{} }
func (s *cacheScanner) Name() string { return "cache_control" }

func (s *cacheScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

	for _, ep := range endpoints {
		low := strings.ToLower(ep)
		if !strings.Contains(low, "login") && !strings.Contains(low, "account") && !strings.Contains(low, "signin") && !strings.Contains(low, "auth") {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(endpoint string) {
			defer wg.Done()
			defer func() { <-sem }()
			r := wvReq(ctx, "GET", endpoint, "", "")
			if r == nil || r.Status >= 400 {
				return
			}
			if !pwInputRe.MatchString(string(r.Body)) {
				return // only care about pages with a password field
			}
			cc := strings.ToLower(r.Get("Cache-Control"))
			if strings.Contains(cc, "no-store") {
				return
			}
			mu.Lock()
			findings = append(findings, types.Finding{Type: "cache_weakness", Value: endpoint, Meta: map[string]any{
				"cache_control": r.Get("Cache-Control"), "wstg": "WSTG-ATHN-05", "severity": "low",
				"note": "auth page cacheable (no Cache-Control: no-store) — credentials may persist in browser cache",
			}})
			mu.Unlock()
		}(ep)
	}
	wg.Wait()
	return findings
}

// ── INPV-15: CRLF / HTTP response splitting ─────────────────────────────────

type crlfScanner struct{}

func NewCRLFScanner() Scanner       { return &crlfScanner{} }
func (s *crlfScanner) Name() string { return "crlf" }

func (s *crlfScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	marker := "Crlf" + cmdiMarker()

	for _, ep := range endpointsWithQuery(endpoints) {
		u, err := url.Parse(ep)
		if err != nil {
			continue
		}
		for param := range u.Query() {
			wg.Add(1)
			sem <- struct{}{}
			go func(u *url.URL, param string) {
				defer wg.Done()
				defer func() { <-sem }()
				// Inject CRLF + a new header (raw, so it isn't re-encoded).
				nav := rawQueryURL(u, param, "%0d%0aX-"+marker+"%3a%20injected")
				tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
				defer cancel()
				resp, err := httpengine.Get(tCtx, httpengine.Default, nav, nil)
				if err != nil {
					return
				}
				injected := resp.Header.Get("X-" + marker)
				resp.Body.Close()
				if injected == "injected" {
					mu.Lock()
					findings = append(findings, types.Finding{Type: "crlf", Value: nav, Meta: map[string]any{
						"parameter": param, "wstg": "WSTG-INPV-15", "severity": "high",
						"note": "CRLF injection — attacker-controlled HTTP response header (response splitting)",
					}})
					mu.Unlock()
				}
			}(u, param)
		}
	}
	wg.Wait()
	return findings
}

// rawQueryURL replaces param's value with rawVal WITHOUT re-encoding (other
// params keep their encoded form).
func rawQueryURL(u *url.URL, param, rawVal string) string {
	var parts []string
	for k, vals := range u.Query() {
		if k == param {
			continue
		}
		for _, v := range vals {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	parts = append(parts, url.QueryEscape(param)+"="+rawVal)
	u2 := *u
	u2.RawQuery = strings.Join(parts, "&")
	return u2.String()
}

// ── CRYP-01: weak TLS protocol versions ─────────────────────────────────────

type tlsScanner struct{}

func NewTLSScanner() Scanner       { return &tlsScanner{} }
func (s *tlsScanner) Name() string { return "weak_tls" }

func (s *tlsScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)

	for _, h := range distinctHosts(endpoints) {
		if !strings.HasPrefix(h, "https://") {
			continue
		}
		u, err := url.Parse(h)
		if err != nil {
			continue
		}
		addr := u.Hostname() + ":" + portOr(u, "443")
		wg.Add(1)
		sem <- struct{}{}
		go func(addr, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			var weak []string
			//nolint:staticcheck // intentionally probing whether the target still negotiates the broken SSLv3/TLS1.0/1.1 protocols
			for name, ver := range map[string]uint16{"SSLv3": tls.VersionSSL30, "TLS1.0": tls.VersionTLS10, "TLS1.1": tls.VersionTLS11} {
				d := net.Dialer{Timeout: 6 * time.Second}
				c, err := tls.DialWithDialer(&d, "tcp", addr, &tls.Config{
					InsecureSkipVerify: true, MinVersion: ver, MaxVersion: ver, //nolint:gosec
				})
				if err == nil {
					weak = append(weak, name)
					c.Close()
				}
			}
			if len(weak) == 0 {
				return
			}
			mu.Lock()
			findings = append(findings, types.Finding{Type: "weak_tls", Value: host, Meta: map[string]any{
				"protocols": strings.Join(weak, ", "), "wstg": "WSTG-CRYP-01", "severity": "medium",
				"note": "outdated TLS/SSL protocol versions accepted",
			}})
			mu.Unlock()
			logger.Info("webvuln: weak TLS at %s: %s", host, strings.Join(weak, ","))
		}(addr, h)
	}
	wg.Wait()
	return findings
}

func portOr(u *url.URL, def string) string {
	if p := u.Port(); p != "" {
		return p
	}
	return def
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
