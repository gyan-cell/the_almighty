package webvuln

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/httpengine"
	"the_almighty/internal/types"
)

// authScanner performs Acunetix-style authentication testing against login
// surfaces: it locates login forms, then checks for default/weak credentials,
// missing brute-force protection, and insecure transport/markup. Maps to
// OWASP A07:2021 — Identification and Authentication Failures.
type authScanner struct{}

func NewAuthScanner() Scanner       { return &authScanner{} }
func (s *authScanner) Name() string { return "weak_auth" }

// loginPathHints identify endpoints likely to host authentication.
var loginPathHints = []string{
	"login", "signin", "sign-in", "log-in", "auth", "admin",
	"session", "account/login", "user/login", "wp-login",
}

// defaultCreds is a small, well-known default/weak credential set.
var defaultCreds = []struct{ user, pass string }{
	{"admin", "admin"},
	{"admin", "password"},
	{"admin", "admin123"},
	{"administrator", "administrator"},
	{"root", "root"},
	{"test", "test"},
}

var (
	formRe         = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	actionRe       = regexp.MustCompile(`(?i)action\s*=\s*["']([^"']*)["']`)
	pwInputRe      = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']password["'][^>]*>`)
	inputNameRe    = regexp.MustCompile(`(?i)<input[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>`)
	inputTypeRe    = regexp.MustCompile(`(?i)type\s*=\s*["']([^"']+)["']`)
	csrfNameRe     = regexp.MustCompile(`(?i)(csrf|token|authenticity|_token|nonce)`)
	autoCompleteRe = regexp.MustCompile(`(?i)autocomplete\s*=\s*["']off["']`)
	loginErrorRe   = regexp.MustCompile(`(?i)(invalid|incorrect|failed|wrong|denied|try again|bad credentials)`)
)

// loginForm describes a parsed authentication form.
type loginForm struct {
	action     string
	userField  string
	passField  string
	hasCSRF    bool
	noAutoComp bool
}

func (s *authScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)

	report := func(f types.Finding) {
		mu.Lock()
		findings = append(findings, f)
		mu.Unlock()
	}

	// Build a deduped candidate set: endpoints that look like login pages, plus
	// common login paths derived from each distinct base URL.
	candidates := loginCandidates(endpoints)

	for _, ep := range candidates {
		wg.Add(1)
		sem <- struct{}{}
		go func(endpoint string) {
			defer wg.Done()
			defer func() { <-sem }()
			s.scanOne(ctx, endpoint, report)
		}(ep)
	}
	wg.Wait()
	return findings
}

func (s *authScanner) scanOne(ctx context.Context, endpoint string, report func(types.Finding)) {
	body, ok := httpGetBody(ctx, endpoint)
	if !ok {
		return
	}
	form, found := parseLoginForm(body)
	if !found {
		return
	}

	actionURL := resolveAction(endpoint, form.action)

	// 1. Insecure transport — login form served over plain HTTP.
	if strings.HasPrefix(strings.ToLower(endpoint), "http://") {
		report(types.Finding{
			Type:  "weak_auth",
			Value: endpoint,
			Meta: map[string]any{
				"issue":    "login-over-http",
				"note":     "credentials submitted over unencrypted HTTP",
				"severity": "high",
			},
		})
	}

	// 2. Markup hygiene — missing CSRF token / password autocomplete enabled.
	if !form.hasCSRF {
		report(types.Finding{
			Type:  "weak_auth",
			Value: endpoint,
			Meta: map[string]any{
				"issue":    "no-csrf-token",
				"note":     "login form has no anti-CSRF token field",
				"severity": "medium",
			},
		})
	}

	// 3. Brute-force exposure — repeated bad logins with no lockout/throttle.
	if exposed := bruteForceExposed(ctx, actionURL, form); exposed {
		report(types.Finding{
			Type:  "weak_auth",
			Value: actionURL,
			Meta: map[string]any{
				"issue":    "no-bruteforce-protection",
				"note":     "multiple failed logins accepted with no rate-limit, lockout, or CAPTCHA",
				"severity": "high",
			},
		})
	}

	// 4. Default/weak credentials.
	if user, pass, ok := tryDefaultCreds(ctx, actionURL, form); ok {
		report(types.Finding{
			Type:  "weak_auth",
			Value: actionURL,
			Meta: map[string]any{
				"issue":    "default-credentials",
				"username": user,
				"password": pass,
				"note":     "login succeeded with default/weak credentials",
				"severity": "critical",
			},
		})
	}
}

// ── Login form discovery ────────────────────────────────────────────────────

func loginCandidates(endpoints []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(u string) {
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}

	bases := map[string]bool{}
	for _, ep := range endpoints {
		lp := strings.ToLower(ep)
		for _, hint := range loginPathHints {
			if strings.Contains(lp, hint) {
				add(ep)
				break
			}
		}
		if u, err := url.Parse(ep); err == nil && u.Host != "" {
			bases[u.Scheme+"://"+u.Host] = true
		}
	}
	for base := range bases {
		for _, p := range []string{"/login", "/signin", "/admin", "/admin/login", "/user/login", "/wp-login.php"} {
			add(base + p)
		}
	}
	return out
}

// parseLoginForm extracts the first form that contains a password input.
func parseLoginForm(body string) (loginForm, bool) {
	for _, form := range formRe.FindAllString(body, -1) {
		if !pwInputRe.MatchString(form) {
			continue
		}
		lf := loginForm{
			hasCSRF:    false,
			noAutoComp: autoCompleteRe.MatchString(form),
		}
		if m := actionRe.FindStringSubmatch(form); len(m) == 2 {
			lf.action = m[1]
		}
		// Classify each named input.
		for _, in := range inputNameRe.FindAllString(form, -1) {
			name := inputNameRe.FindStringSubmatch(in)
			if len(name) != 2 {
				continue
			}
			typ := ""
			if tm := inputTypeRe.FindStringSubmatch(in); len(tm) == 2 {
				typ = strings.ToLower(tm[1])
			}
			switch {
			case typ == "password":
				lf.passField = name[1]
			case csrfNameRe.MatchString(name[1]):
				lf.hasCSRF = true
			case lf.userField == "" && (typ == "text" || typ == "email" || typ == ""):
				lf.userField = name[1]
			}
		}
		if lf.passField == "" {
			continue
		}
		if lf.userField == "" {
			lf.userField = "username"
		}
		return lf, true
	}
	return loginForm{}, false
}

func resolveAction(pageURL, action string) string {
	if action == "" {
		return pageURL
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return pageURL
	}
	ref, err := url.Parse(action)
	if err != nil {
		return pageURL
	}
	return base.ResolveReference(ref).String()
}

// ── Credential / brute-force probing ────────────────────────────────────────

// submitLogin posts credentials and returns (statusCode, body, setCookie).
func submitLogin(ctx context.Context, actionURL string, f loginForm, user, pass string) (int, string, string) {
	form := url.Values{f.userField: {user}, f.passField: {pass}}.Encode()
	tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	resp, err := httpengine.Execute(tCtx, httpengine.JSONRequest{
		Method:  http.MethodPost,
		URL:     actionURL,
		RawBody: form,
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
	})
	if err != nil {
		return 0, "", ""
	}
	cookie := ""
	if v, ok := resp.Header["Set-Cookie"]; ok && len(v) > 0 {
		cookie = strings.Join(v, "; ")
	}
	return resp.Status, string(resp.Body), cookie
}

// loginLooksSuccessful heuristically distinguishes an authenticated response
// from a rejected one: a session cookie or redirect, and no error keywords.
func loginLooksSuccessful(status int, body, cookie string) bool {
	if loginErrorRe.MatchString(body) {
		return false
	}
	hasSession := regexp.MustCompile(`(?i)(session|sess|sid|auth|token|jwt)`).MatchString(cookie)
	if (status == 301 || status == 302 || status == 303) && hasSession {
		return true
	}
	if status == 200 && hasSession {
		return true
	}
	return false
}

func tryDefaultCreds(ctx context.Context, actionURL string, f loginForm) (string, string, bool) {
	// Establish a known-bad baseline with random credentials.
	badStatus, badBody, badCookie := submitLogin(ctx, actionURL, f, "zzx_nouser_9182", "zzx_nopass_4471")
	badSuccess := loginLooksSuccessful(badStatus, badBody, badCookie)
	if badSuccess {
		return "", "", false // every login "succeeds" → unreliable signal
	}

	for _, c := range defaultCreds {
		status, body, cookie := submitLogin(ctx, actionURL, f, c.user, c.pass)
		if loginLooksSuccessful(status, body, cookie) {
			return c.user, c.pass, true
		}
	}
	return "", "", false
}

// bruteForceExposed sends several wrong logins and reports true if none are
// throttled (429), locked out, or challenged with a CAPTCHA.
func bruteForceExposed(ctx context.Context, actionURL string, f loginForm) bool {
	const attempts = 6
	throttled := false
	for i := 0; i < attempts; i++ {
		status, body, _ := submitLogin(ctx, actionURL, f, "bf_probe_user", "bf_probe_pass")
		bodyLow := strings.ToLower(body)
		if status == http.StatusTooManyRequests ||
			strings.Contains(bodyLow, "captcha") ||
			strings.Contains(bodyLow, "too many") ||
			strings.Contains(bodyLow, "locked") ||
			strings.Contains(bodyLow, "rate limit") {
			throttled = true
			break
		}
	}
	return !throttled
}

// httpGetBody fetches a page body (HTML only) for form parsing.
func httpGetBody(ctx context.Context, rawURL string) (string, bool) {
	tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	resp, err := httpengine.Get(tCtx, httpengine.Default, rawURL, nil)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") &&
		resp.Header.Get("Content-Type") != "" {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", false
	}
	return string(body), true
}
