package webvuln

import (
	"context"
	"strings"
	"sync"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// This file implements the automatable checks from the OWASP Web Security Testing
// Guide (WSTG v4.x §4) that weren't already covered by dedicated scanners:
//   CONF-06 HTTP methods · CONF-07/CLNT-09 security headers + clickjacking ·
//   CONF-08 cross-domain policy · SESS-02 cookie attributes ·
//   ERRH + INFO-08/09 verbose errors / framework fingerprint ·
//   INPV LDAP / XPath / SSI injection.

// ── CONF-06: HTTP methods (PUT/DELETE/TRACE/CONNECT/PATCH) ───────────────────

type httpMethodsScanner struct{}

func NewHTTPMethodsScanner() Scanner       { return &httpMethodsScanner{} }
func (s *httpMethodsScanner) Name() string { return "http_methods" }

var dangerousMethods = []string{"PUT", "DELETE", "CONNECT", "TRACE", "PATCH"}

func (s *httpMethodsScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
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

			allow := ""
			if r := wvReq(ctx, "OPTIONS", host, "", ""); r != nil {
				allow = r.Get("Allow")
			}
			var found []string
			au := strings.ToUpper(allow)
			for _, m := range dangerousMethods {
				if strings.Contains(au, m) {
					found = append(found, m)
				}
			}
			// Cross-Site Tracing: confirm TRACE actively (read-only, safe).
			if r := wvReq(ctx, "TRACE", host, "", ""); r != nil && r.Status == 200 &&
				strings.Contains(strings.ToUpper(string(r.Body)), "TRACE /") {
				if !contains(found, "TRACE") {
					found = append(found, "TRACE")
				}
			}
			if len(found) == 0 {
				return
			}
			mu.Lock()
			findings = append(findings, types.Finding{Type: "http_method", Value: host, Meta: map[string]any{
				"methods": strings.Join(found, ", "), "allow": allow, "wstg": "WSTG-CONF-06",
				"severity": "medium", "note": "dangerous HTTP methods enabled (write / cross-site tracing)",
			}})
			mu.Unlock()
			logger.Info("webvuln: dangerous HTTP methods at %s: %s", host, strings.Join(found, ","))
		}(h)
	}
	wg.Wait()
	return findings
}

// ── CONF-07 + CLNT clickjacking: missing security headers ───────────────────

type secHeaderScanner struct{}

func NewSecHeaderScanner() Scanner       { return &secHeaderScanner{} }
func (s *secHeaderScanner) Name() string { return "security_headers" }

func (s *secHeaderScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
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
			r := wvReq(ctx, "GET", host, "", "")
			if r == nil {
				return
			}
			ct := strings.ToLower(r.Get("Content-Type"))
			if ct != "" && !strings.Contains(ct, "html") {
				return
			}
			csp := strings.ToLower(r.Get("Content-Security-Policy"))

			// Clickjacking: no X-Frame-Options AND no CSP frame-ancestors.
			if r.Get("X-Frame-Options") == "" && !strings.Contains(csp, "frame-ancestors") {
				report(types.Finding{Type: "security_header_missing", Value: host, Meta: map[string]any{
					"header": "X-Frame-Options / frame-ancestors", "wstg": "WSTG-CLNT-09",
					"severity": "medium", "note": "clickjacking — page can be framed (no anti-framing header)",
				}})
			}
			if strings.HasPrefix(host, "https://") && r.Get("Strict-Transport-Security") == "" {
				report(types.Finding{Type: "security_header_missing", Value: host, Meta: map[string]any{
					"header": "Strict-Transport-Security", "wstg": "WSTG-CONF-07",
					"severity": "medium", "note": "HSTS missing — TLS downgrade / SSL-strip risk",
				}})
			}
			if !strings.EqualFold(r.Get("X-Content-Type-Options"), "nosniff") {
				report(types.Finding{Type: "security_header_missing", Value: host, Meta: map[string]any{
					"header": "X-Content-Type-Options", "wstg": "WSTG-CONF-07",
					"severity": "low", "note": "MIME-sniffing not disabled (nosniff missing)",
				}})
			}
			logger.Info("webvuln: security headers checked %s", host)
		}(h)
	}
	wg.Wait()
	return findings
}

// ── SESS-02: cookie attributes (HttpOnly / Secure / SameSite) ────────────────

type cookieScanner struct{}

func NewCookieScanner() Scanner       { return &cookieScanner{} }
func (s *cookieScanner) Name() string { return "cookie_attributes" }

func (s *cookieScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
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
			https := strings.HasPrefix(host, "https://")
			for _, sc := range r.Header["Set-Cookie"] {
				low := strings.ToLower(sc)
				name := sc
				if i := strings.Index(sc, "="); i != -1 {
					name = sc[:i]
				}
				var missing []string
				if !strings.Contains(low, "httponly") {
					missing = append(missing, "HttpOnly")
				}
				if https && !strings.Contains(low, "secure") {
					missing = append(missing, "Secure")
				}
				if !strings.Contains(low, "samesite") {
					missing = append(missing, "SameSite")
				}
				if len(missing) == 0 {
					continue
				}
				mu.Lock()
				findings = append(findings, types.Finding{Type: "cookie_attribute", Value: host, Meta: map[string]any{
					"cookie": strings.TrimSpace(name), "missing": strings.Join(missing, ", "),
					"wstg": "WSTG-SESS-02", "severity": "low",
					"note": "session cookie missing protective attributes",
				}})
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	return findings
}

// ── CONF-08: cross-domain policy files ──────────────────────────────────────

type crossDomainScanner struct{}

func NewCrossDomainScanner() Scanner       { return &crossDomainScanner{} }
func (s *crossDomainScanner) Name() string { return "crossdomain_policy" }

func (s *crossDomainScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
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
			for _, p := range []string{"/crossdomain.xml", "/clientaccesspolicy.xml"} {
				r := wvReq(ctx, "GET", host+p, "", "")
				if r == nil || r.Status >= 400 {
					continue
				}
				body := strings.ToLower(string(r.Body))
				if !strings.Contains(body, "cross-domain-policy") && !strings.Contains(body, "access-policy") {
					continue
				}
				if strings.Contains(body, `domain="*"`) || strings.Contains(body, `uri="*"`) {
					mu.Lock()
					findings = append(findings, types.Finding{Type: "crossdomain_policy", Value: host + p, Meta: map[string]any{
						"wstg": "WSTG-CONF-08", "severity": "medium",
						"note": "permissive cross-domain policy (wildcard) — allows any origin Flash/Silverlight access",
					}})
					mu.Unlock()
				}
			}
		}(h)
	}
	wg.Wait()
	return findings
}

// ── ERRH + INFO-08/09: verbose errors / framework fingerprint ───────────────

type verboseErrorScanner struct{}

func NewVerboseErrorScanner() Scanner       { return &verboseErrorScanner{} }
func (s *verboseErrorScanner) Name() string { return "verbose_error" }

// errorSignatures map a distinctive stack/error string to the framework it leaks.
var frameworkErrorSigs = map[string]string{
	"traceback (most recent call last)": "Python",
	"django.":                           "Django",
	"werkzeug":                          "Flask/Werkzeug",
	"at java.":                          "Java",
	"org.springframework":               "Spring",
	"javax.servlet":                     "Java Servlet",
	"system.web.":                       "ASP.NET",
	"microsoft .net":                    "ASP.NET",
	"on line ":                          "PHP",
	"fatal error:":                      "PHP",
	"stack trace:":                      "generic",
	"referenceerror:":                   "Node.js",
	"at object.<anonymous>":             "Node.js",
	"ruby":                              "Ruby",
	"actioncontroller":                  "Rails",
	"laravel":                           "Laravel",
}

var errorTriggerPayloads = []string{`'`, `"`, `\`, `%00`, `[]`, `'"><`, `../../../`}

func (s *verboseErrorScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	scanInjectable(ctx, endpoints, func(ctx context.Context, endpoint string, pt injPoint) {
		if pt.Surface != "query" && pt.Surface != "form" && pt.Surface != "json" {
			return
		}
		for _, p := range errorTriggerPayloads {
			r, err := sendInjected(ctx, endpoint, pt, p)
			if err != nil || r == nil {
				continue
			}
			low := strings.ToLower(string(r.Body))
			for sig, fw := range frameworkErrorSigs {
				if strings.Contains(low, sig) {
					mu.Lock()
					findings = append(findings, types.Finding{Type: "verbose_error", Value: endpoint, Meta: map[string]any{
						"parameter": pt.Name, "surface": pt.Surface, "payload": p, "framework": fw,
						"signature": sig, "wstg": "WSTG-ERRH-01", "severity": "low",
						"note": "verbose error / stack trace leaks framework details (" + fw + ")",
					}})
					mu.Unlock()
					logger.Info("webvuln: verbose error (%s) at %s %s=%s", fw, endpoint, pt.Surface, pt.Name)
					return
				}
			}
		}
	})
	return findings
}

// ── INPV: LDAP / XPath injection (error-based, multi-surface) ───────────────

type ldapXpathScanner struct{}

func NewLDAPXPathScanner() Scanner       { return &ldapXpathScanner{} }
func (s *ldapXpathScanner) Name() string { return "ldap_xpath" }

var ldapXpathPayloads = []string{`*)(uid=*))(|(uid=*`, `*)(|(objectclass=*`, `admin*)((|userPassword=*)`,
	`' or '1'='1`, `'] | //user/*[contains(*,'`, `count(//*)`, `x' or 1=1 or 'x'='y`}

var ldapXpathErrors = map[string]string{
	"invalid dn syntax":                      "ldap_injection",
	"javax.naming":                           "ldap_injection",
	"com.sun.jndi.ldap":                      "ldap_injection",
	"ldap_search":                            "ldap_injection",
	"supplied argument is not a valid ldap":  "ldap_injection",
	"xpathexception":                         "xpath_injection",
	"unclosed token":                         "xpath_injection",
	"xpath":                                  "xpath_injection",
	"expression must evaluate to a node-set": "xpath_injection",
	"system.xml.xpath":                       "xpath_injection",
}

func (s *ldapXpathScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	scanInjectable(ctx, endpoints, func(ctx context.Context, endpoint string, pt injPoint) {
		for _, p := range ldapXpathPayloads {
			r, err := sendInjected(ctx, endpoint, pt, p)
			if err != nil || r == nil {
				continue
			}
			low := strings.ToLower(string(r.Body))
			for sig, typ := range ldapXpathErrors {
				if strings.Contains(low, sig) {
					mu.Lock()
					findings = append(findings, types.Finding{Type: typ, Value: endpoint, Meta: map[string]any{
						"parameter": pt.Name, "surface": pt.Surface, "payload": p,
						"signature": sig, "wstg": "WSTG-INPV-06/07",
						"note": "injection error signature for " + typ,
					}})
					mu.Unlock()
					logger.Info("webvuln: %s at %s %s=%s", typ, endpoint, pt.Surface, pt.Name)
					return
				}
			}
		}
	})
	return findings
}

// ── INPV: Server-Side Includes injection ────────────────────────────────────

type ssiScanner struct{}

func NewSSIScanner() Scanner       { return &ssiScanner{} }
func (s *ssiScanner) Name() string { return "ssi" }

func (s *ssiScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	scanInjectable(ctx, endpoints, func(ctx context.Context, endpoint string, pt injPoint) {
		if pt.Surface != "query" && pt.Surface != "form" && pt.Surface != "json" {
			return
		}
		payload := `<!--#echo var="DATE_LOCAL"-->`
		r, err := sendInjected(ctx, endpoint, pt, payload)
		if err != nil || r == nil {
			return
		}
		body := string(r.Body)
		// Confirmed if the directive is NOT echoed raw but a date/time appeared
		// (the server processed the SSI directive).
		if strings.Contains(body, payload) {
			return
		}
		low := strings.ToLower(body)
		if strings.Contains(low, " 202") || strings.Contains(low, "gmt") || strings.Contains(low, " utc") ||
			strings.Contains(low, "monday") || strings.Contains(low, "tuesday") || strings.Contains(low, "edt") {
			mu.Lock()
			findings = append(findings, types.Finding{Type: "ssi", Value: endpoint, Meta: map[string]any{
				"parameter": pt.Name, "surface": pt.Surface, "payload": payload,
				"wstg": "WSTG-INPV-08", "severity": "high",
				"note": "Server-Side Include directive evaluated (SSI injection)",
			}})
			mu.Unlock()
			logger.Info("webvuln: SSI injection at %s %s=%s", endpoint, pt.Surface, pt.Name)
		}
	})
	return findings
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
