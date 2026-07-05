package webvuln

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"the_almighty/internal/browser"
	"the_almighty/internal/types"
)

// firstHTTP extracts the first http:// URL from s, stopping at whitespace/quote.
func firstHTTP(s string) string {
	i := strings.Index(s, "http://")
	if i == -1 {
		return ""
	}
	end := strings.IndexAny(s[i:], " \"'`)>;\n")
	if end == -1 {
		return s[i:]
	}
	return s[i : i+end]
}

func testCtx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

// TestSQLiErrorDetection: a server that leaks a SQL error on a quote payload is
// detected, while a clean server is not (no false positive).
func TestSQLiErrorDetection(t *testing.T) {
	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), "'") {
			w.Write([]byte("You have an error in your SQL syntax near '''"))
			return
		}
		w.Write([]byte("ok"))
	}))
	defer vuln.Close()

	if fs := NewSQLiScanner().Scan(testCtx(t), []string{vuln.URL + "/item?id=1"}); len(fs) == 0 {
		t.Fatal("expected SQLi error-based finding, got none")
	}

	clean := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("hello world"))
	}))
	defer clean.Close()
	if got := NewSQLiScanner().Scan(testCtx(t), []string{clean.URL + "/item?id=1"}); len(got) != 0 {
		t.Fatalf("false positive: clean server flagged %d times", len(got))
	}
}

// TestXSSReflectedDetection: a server reflecting the raw payload is detected.
func TestXSSReflectedDetection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<div>" + r.URL.Query().Get("q") + "</div>"))
	}))
	defer srv.Close()

	if fs := NewXSSScanner().Scan(testCtx(t), []string{srv.URL + "/search?q=hi"}); len(fs) == 0 {
		t.Fatal("expected reflected XSS finding, got none")
	}
}

// TestCmdInjectionOutputDetection: a server that "executes" the injected echo
// (returns the marker only) is flagged; one that reflects input verbatim is not.
func TestCmdInjectionOutputDetection(t *testing.T) {
	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("host")
		if i := strings.Index(v, "echo "); i != -1 {
			marker := strings.TrimRight(v[i+len("echo "):], "`)'\";\n ")
			w.Write([]byte("PING result: " + marker))
			return
		}
		w.Write([]byte("PING result"))
	}))
	defer vuln.Close()

	if fs := NewCmdInjectionScanner().Scan(testCtx(t), []string{vuln.URL + "/ping?host=1"}); len(fs) == 0 {
		t.Fatal("expected command injection finding, got none")
	}

	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("you sent: " + r.URL.Query().Get("host")))
	}))
	defer echo.Close()
	if got := NewCmdInjectionScanner().Scan(testCtx(t), []string{echo.URL + "/ping?host=1"}); len(got) != 0 {
		t.Fatalf("false positive: verbatim-reflection server flagged %d times", len(got))
	}
}

// TestOOBManagerCorrelation: a callback to a token's URL is correlated back to
// the exact class/param it was minted for (the AcuMonitor technique).
func TestOOBManagerCorrelation(t *testing.T) {
	m := defaultOOB()
	if !m.Ready() {
		t.Skip("OOB listener unavailable in this environment")
	}
	token, cbURL, ok := m.Register("ssrf", "http://x/t?a=1", "a", "query")
	if !ok {
		t.Fatal("Register failed")
	}
	resp, err := http.Get(cbURL)
	if err != nil {
		t.Fatalf("callback GET: %v", err)
	}
	resp.Body.Close()

	hit, got := m.Collect(token, 2*time.Second)
	if !got || hit.Token != token {
		t.Fatalf("callback not correlated (got=%v token=%q)", got, hit.Token)
	}
	if md, ok := m.Meta(token); !ok || md.Class != "ssrf" || md.Param != "a" {
		t.Fatalf("bad correlation meta: %+v", md)
	}
}

// TestAcuMonitorBlindDetection: a server that performs SSRF on any URL it
// receives triggers an out-of-band callback the scanner correlates into a
// finding — a blind bug invisible in the direct HTTP response.
func TestAcuMonitorBlindDetection(t *testing.T) {
	if !defaultOOB().Ready() {
		t.Skip("OOB listener unavailable in this environment")
	}
	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		var blob strings.Builder
		for _, vs := range r.Form { // Form merges query + POST body
			for _, v := range vs {
				blob.WriteString(v + "\n")
			}
		}
		if u := firstHTTP(blob.String()); u != "" {
			if cb, err := http.Get(u); err == nil { // simulate server-side fetch
				cb.Body.Close()
			}
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer vuln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	fs := NewAcuMonitorScanner().Scan(ctx, []string{vuln.URL + "/fetch?url=x"})
	if len(fs) == 0 {
		t.Fatal("expected blind OOB finding, got none")
	}
}

// TestAuthDefaultCreds: a login form that accepts admin/admin (sets a session
// cookie) is flagged; correct rejection sets no session.
func TestAuthDefaultCreds(t *testing.T) {
	const loginHTML = `<html><body><form action="/dologin" method="post">
		<input type="text" name="username">
		<input type="password" name="password">
		<input type="hidden" name="csrf_token" value="x">
		</form></body></html>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.PostForm.Get("username") == "admin" && r.PostForm.Get("password") == "admin" {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok"})
				w.WriteHeader(200)
				io.WriteString(w, "welcome dashboard")
				return
			}
			w.WriteHeader(200)
			io.WriteString(w, "invalid credentials")
			return
		}
		io.WriteString(w, loginHTML)
	}))
	defer srv.Close()

	fs := NewAuthScanner().Scan(testCtx(t), []string{srv.URL + "/login"})
	hitDefault := false
	for _, f := range fs {
		if f.Type == "weak_auth" && f.Meta["issue"] == "default-credentials" {
			hitDefault = true
		}
	}
	if !hitDefault {
		t.Fatalf("expected default-credentials finding, got %d findings: %+v", len(fs), fs)
	}
}

// TestCVEVersionMatch: an Apache 2.4.49 banner is matched to CVE-2021-41773;
// a patched version is not.
func TestCVEVersionMatch(t *testing.T) {
	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49 (Unix)")
		io.WriteString(w, "ok")
	}))
	defer vuln.Close()
	fs := NewCVEScanner().Scan(testCtx(t), []string{vuln.URL + "/"})
	if len(fs) == 0 || fs[0].Meta["cve"] != "CVE-2021-41773" {
		t.Fatalf("expected CVE-2021-41773, got %+v", fs)
	}

	patched := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.58 (Unix)")
		io.WriteString(w, "ok")
	}))
	defer patched.Close()
	if got := NewCVEScanner().Scan(testCtx(t), []string{patched.URL + "/"}); len(got) != 0 {
		t.Fatalf("false positive on patched Apache: %+v", got)
	}
}

// TestVersionCompare guards the version predicate helpers.
func TestVersionCompare(t *testing.T) {
	v, _ := parseVersion("1.18.0")
	if !v.lt(1, 21, 0) {
		t.Error("1.18.0 should be < 1.21.0")
	}
	if v.ge(1, 21, 0) {
		t.Error("1.18.0 should not be >= 1.21.0")
	}
	w, _ := parseVersion("2.4.49")
	if !w.eq(2, 4, 49) {
		t.Error("2.4.49 should eq 2.4.49")
	}
}

// TestXSSMultiSurface: reflection in a POST form body (not the query string) is
// detected — proving the multi-surface injection engine works.
func TestXSSMultiSurface(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			io.WriteString(w, "<div>"+r.PostForm.Get("q")+"</div>")
			return
		}
		io.WriteString(w, "<div>ok</div>") // GET/query: no reflection
	}))
	defer srv.Close()

	fs := NewXSSScanner().Scan(testCtx(t), []string{srv.URL + "/search?q=hi"})
	form := false
	for _, f := range fs {
		if f.Meta["surface"] == "form" {
			form = true
		}
	}
	if !form {
		t.Fatalf("expected XSS via POST form surface, got %+v", fs)
	}
}

// TestNoSQLiDetection: a Mongo error provoked by an injection payload is flagged.
func TestNoSQLiDetection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if strings.ContainsAny(r.URL.RawQuery, "'\"") || strings.Contains(r.URL.RawQuery, "%24") {
			io.WriteString(w, "MongoError: cast to ObjectId failed for value")
			return
		}
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	if fs := NewNoSQLiScanner().Scan(testCtx(t), []string{srv.URL + "/u?id=1"}); len(fs) == 0 {
		t.Fatal("expected NoSQLi finding, got none")
	}
}

// TestGraphQLIntrospection: an endpoint that answers introspection is flagged.
func TestGraphQLIntrospection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/graphql" {
			io.WriteString(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}`)
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	if fs := NewGraphQLScanner().Scan(testCtx(t), []string{srv.URL + "/app?x=1"}); len(fs) == 0 {
		t.Fatal("expected GraphQL introspection finding, got none")
	}
}

func makeJWT(secret string, payload map[string]any) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pb, _ := json.Marshal(payload)
	p := base64.RawURLEncoding.EncodeToString(pb)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(h + "." + p))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return h + "." + p + "." + sig
}

// TestJWTWeakSecret: a token signed with a wordlist secret is cracked + flagged.
func TestJWTWeakSecret(t *testing.T) {
	tok := makeJWT("secret", map[string]any{"user": "admin"}) // no exp → also no-expiry
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"token":"`+tok+`"}`)
	}))
	defer srv.Close()

	fs := NewJWTScanner().Scan(testCtx(t), []string{srv.URL + "/login"})
	cracked := false
	for _, f := range fs {
		if f.Meta["issue"] == "weak-hmac-secret" {
			cracked = true
		}
	}
	if !cracked {
		t.Fatalf("expected weak-hmac-secret finding, got %+v", fs)
	}
}

// TestXXEInBand: a server that resolves the external entity (returns passwd
// contents) is flagged.
func TestXXEInBand(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "file:///etc/passwd") {
			io.WriteString(w, "parsed: root:x:0:0:root:/root:/bin/bash")
			return
		}
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	if fs := NewXXEScanner().Scan(testCtx(t), []string{srv.URL + "/upload"}); len(fs) == 0 {
		t.Fatal("expected XXE in-band finding, got none")
	}
}

// TestDOMXSSExecution: headless Chrome confirms reflected XSS by actual JS
// execution. Skips if a browser can't start in this environment.
func TestDOMXSSExecution(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if !browser.Available() {
		t.Skip("headless Chrome unavailable in this environment")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><body><div>"+r.URL.Query().Get("q")+"</div></body></html>")
	}))
	defer srv.Close()

	fs := NewDOMXSSScanner().Scan(ctx, []string{srv.URL + "/p?q=hi"})
	if len(fs) == 0 {
		t.Fatal("expected execution-confirmed dom_xss finding, got none")
	}
}

// TestRunPayloads: a custom payload reflected in the response is flagged by the
// Intruder-style payload engine.
func TestRunPayloads(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<div>"+r.URL.Query().Get("q")+"</div>")
	}))
	defer srv.Close()

	fs := RunPayloads(testCtx(t), []string{srv.URL + "/p?q=1"},
		[]string{"PWNEDmarker9"}, nil, nil)
	hit := false
	for _, f := range fs {
		if f.Type == "custom_payload" && f.Meta["signal"] == "reflected" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("expected reflected custom_payload finding, got %+v", fs)
	}
}

// TestPayloadSetsAndEncodings: built-in sets load and encoders expand variants.
func TestPayloadSetsAndEncodings(t *testing.T) {
	base := gatherPayloads(nil, []string{"sqli", "xss"})
	if len(base) == 0 {
		t.Fatal("built-in payload sets empty")
	}
	enc := expandEncodings([]string{"<x>"}, []string{"url", "base64"})
	if len(enc) < 3 { // raw + url + base64
		t.Fatalf("encoders did not expand: %v", enc)
	}
}

// TestSSTIDetection: a server that EVALUATES the template (returns 667453) is
// flagged; a server that merely reflects input raw is NOT (the FP bug fix).
func TestSSTIDetection(t *testing.T) {
	evalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tpl := r.URL.Query().Get("tpl")
		if strings.Contains(tpl, "811*823") {
			io.WriteString(w, "<html>out: 667453</html>") // engine evaluated it
			return
		}
		io.WriteString(w, "<html>out: "+tpl+"</html>")
	}))
	defer evalSrv.Close()
	if fs := NewSSTIScanner().Scan(testCtx(t), []string{evalSrv.URL + "/r?tpl=1"}); len(fs) == 0 {
		t.Fatal("expected SSTI finding on evaluating server")
	}

	// Reflect-only server (no evaluation) must produce ZERO SSTI findings.
	reflectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<div>"+r.URL.Query().Get("q")+"</div>")
	}))
	defer reflectSrv.Close()
	if fs := NewSSTIScanner().Scan(testCtx(t), []string{reflectSrv.URL + "/s?q=1"}); len(fs) != 0 {
		t.Fatalf("SSTI false positive on reflect-only server: %+v", fs)
	}
}

// TestMetafiles (WSTG-INFO-03): robots/security.txt disclosure is reported.
func TestMetafiles(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "User-agent: *\nDisallow: /admin\nDisallow: /backup\n")
	})
	mux.HandleFunc("/.well-known/security.txt", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "Contact: mailto:sec@example.com\n")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	fs := NewMetafilesScanner().Scan(testCtx(t), []string{srv.URL + "/p?x=1"})
	robots := false
	for _, f := range fs {
		if f.Meta["kind"] == "robots-disallow" {
			robots = true
		}
	}
	if !robots {
		t.Fatalf("expected robots-disallow metafile finding, got %+v", fs)
	}
}

// TestInfoLeak (WSTG-INFO-05): HTML comment secret + exposed source map.
func TestInfoLeak(t *testing.T) {
	apikey := "AIza" + strings.Repeat("a", 35)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<html><!-- TODO: remove admin password=hunter2 --><script src="/app.js"></script>`+
			`<script>var k="`+apikey+`"</script></html>`)
	})
	mux.HandleFunc("/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"version":3,"sources":["/src/index.js"]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	fs := NewInfoLeakScanner().Scan(testCtx(t), []string{srv.URL + "/"})
	kinds := map[string]bool{}
	for _, f := range fs {
		kinds[f.Meta["kind"].(string)] = true
	}
	if !kinds["html-comment"] || !kinds["source-map"] {
		t.Fatalf("expected html-comment + source-map findings, got %v (%+v)", kinds, fs)
	}
}

// TestFingerprint (WSTG-INFO-02): server identified from the Server banner.
func TestFingerprint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	fs := NewFingerprintScanner().Scan(testCtx(t), []string{srv.URL + "/"})
	if len(fs) == 0 || !strings.Contains(fs[0].Meta["server"].(string), "nginx") {
		t.Fatalf("expected nginx fingerprint, got %+v", fs)
	}
}

// TestSecurityHeaders (WSTG-CONF-07/CLNT-09): missing headers flagged; present = clean.
func TestSecurityHeaders(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html>x</html>")
	}))
	defer bad.Close()
	if fs := NewSecHeaderScanner().Scan(testCtx(t), []string{bad.URL + "/"}); len(fs) == 0 {
		t.Fatal("expected missing-security-header findings")
	}

	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		io.WriteString(w, "<html>x</html>")
	}))
	defer good.Close()
	if fs := NewSecHeaderScanner().Scan(testCtx(t), []string{good.URL + "/"}); len(fs) != 0 {
		t.Fatalf("false positive on hardened headers: %+v", fs)
	}
}

// TestCookieAttributes (WSTG-SESS-02).
func TestCookieAttributes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "1"}) // no HttpOnly/SameSite
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	fs := NewCookieScanner().Scan(testCtx(t), []string{srv.URL + "/"})
	if len(fs) == 0 || !strings.Contains(fs[0].Meta["missing"].(string), "HttpOnly") {
		t.Fatalf("expected cookie HttpOnly finding, got %+v", fs)
	}
}

// TestHTTPMethods (WSTG-CONF-06).
func TestHTTPMethods(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, POST, PUT, DELETE, OPTIONS")
		}
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	fs := NewHTTPMethodsScanner().Scan(testCtx(t), []string{srv.URL + "/"})
	if len(fs) == 0 || !strings.Contains(fs[0].Meta["methods"].(string), "PUT") {
		t.Fatalf("expected dangerous-method finding, got %+v", fs)
	}
}

// TestVerboseError (WSTG-ERRH): framework stack trace leaked.
func TestVerboseError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "%27") || strings.Contains(r.URL.Query().Get("id"), "'") {
			io.WriteString(w, "Fatal error: Uncaught exception in /var/www/db.php on line 42")
			return
		}
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	fs := NewVerboseErrorScanner().Scan(testCtx(t), []string{srv.URL + "/x?id=1"})
	if len(fs) == 0 {
		t.Fatalf("expected verbose_error finding, got %+v", fs)
	}
}

// TestFramework (WSTG-INFO-08).
func TestFramework(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/7.4.3")
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	fs := NewFrameworkScanner().Scan(testCtx(t), []string{srv.URL + "/"})
	if len(fs) == 0 || !strings.Contains(fs[0].Meta["tech"].(string), "PHP") {
		t.Fatalf("expected framework finding, got %+v", fs)
	}
}

// TestExposure (WSTG-CONF-02/03): exposed .git with content validation; 404s clean.
func TestExposure(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[core]\n\trepositoryformatversion = 0\n")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	fs := NewExposureScanner().Scan(testCtx(t), []string{srv.URL + "/p"})
	git := false
	for _, f := range fs {
		if f.Meta["kind"] == "git-repo" {
			git = true
		}
	}
	if !git {
		t.Fatalf("expected git-repo file_disclosure, got %+v", fs)
	}
}

// TestSessionInURL (WSTG-SESS-04).
func TestSessionInURL(t *testing.T) {
	fs := NewSessionURLScanner().Scan(testCtx(t), []string{"https://x.com/a?sid=abc123&foo=1"})
	if len(fs) == 0 || fs[0].Meta["parameter"] != "sid" {
		t.Fatalf("expected session_in_url for sid, got %+v", fs)
	}
}

// TestCSRF (WSTG-SESS-05): token-less state-changing form flagged; protected = clean.
func TestCSRF(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<form method="post"><input type="password" name="password"></form>`)
	}))
	defer bad.Close()
	if fs := NewCSRFScanner().Scan(testCtx(t), []string{bad.URL + "/"}); len(fs) == 0 {
		t.Fatal("expected CSRF finding on token-less form")
	}

	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<form method="post"><input name="csrf_token" type="hidden"><input type="password" name="password"></form>`)
	}))
	defer good.Close()
	if fs := NewCSRFScanner().Scan(testCtx(t), []string{good.URL + "/"}); len(fs) != 0 {
		t.Fatalf("CSRF false positive on token-protected form: %+v", fs)
	}
}

// TestEnrichTagsOWASP: every classified finding gets owasp/cwe/severity/confidence.
func TestEnrichTagsOWASP(t *testing.T) {
	want := map[string]string{
		"sqli": "A03:2021-Injection",
		"cmdi": "A03:2021-Injection",
		"ssrf": "A10:2021-SSRF",
		"idor": "A01:2021-Broken-Access-Control",
	}
	for typ, owasp := range want {
		f := enrich(types.Finding{Type: typ})
		if f.Meta["owasp"] != owasp {
			t.Errorf("%s: owasp=%v want %s", typ, f.Meta["owasp"], owasp)
		}
		for _, k := range []string{"cwe", "severity", "confidence"} {
			if f.Meta[k] == nil {
				t.Errorf("%s: missing %s", typ, k)
			}
		}
	}
}

// TestRequestSmuggling timing detection.
func TestRequestSmuggling(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start listener: %v", err)
	}
	defer l.Close()

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				req := string(buf[:n])
				// If it's the timing probe, sleep to trigger timeout
				if strings.Contains(req, "Content-Length: 4") && strings.Contains(req, "Transfer-Encoding: chunked") {
					time.Sleep(5100 * time.Millisecond)
				} else if strings.Contains(req, "Content-Length: 6") && strings.Contains(req, "Transfer-Encoding: chunked") {
					time.Sleep(5100 * time.Millisecond)
				}
				c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			}(conn)
		}
	}()

	addr := "http://" + l.Addr().String()
	fs := NewRequestSmugglingScanner().Scan(testCtx(t), []string{addr})
	if len(fs) == 0 {
		t.Fatalf("expected request smuggling finding, got 0")
	}
	if fs[0].Type != "request_smuggling" {
		t.Fatalf("expected request_smuggling finding type, got %s", fs[0].Type)
	}
}

func TestSemanticHints(t *testing.T) {
	if got := semanticHints("redirect_url"); len(got) < 2 {
		t.Fatalf("redirect_url hints=%v want ssrf+open_redirect", got)
	}
	if !paramMatchesClass("template_name", "ssti") {
		t.Fatal("template_name should match ssti")
	}
	if isDestructive("1; DROP TABLE users--") {
		// good
	} else {
		t.Fatal("DROP TABLE should be destructive")
	}
}

func TestConfidenceGates(t *testing.T) {
	sqli := applyConfidenceGates(enrich(types.Finding{
		Type: "sqli",
		Meta: map[string]any{"type": "error-based"},
	}))
	if sqli.Meta["confidence_level"] != LevelHighConfidence {
		t.Fatalf("sqli error-based: got %v", sqli.Meta["confidence_level"])
	}
	idor := applyConfidenceGates(enrich(types.Finding{Type: "idor"}))
	if idor.Meta["confidence_level"] != LevelLowConfidence {
		t.Fatalf("idor: got %v", idor.Meta["confidence_level"])
	}
}

func TestExploitChains(t *testing.T) {
	fs := []types.Finding{
		{Type: "idor", Value: "https://example.com/u?id=1"},
		{Type: "info_leak", Value: "https://example.com/debug"},
	}
	chains := correlateChains(fs)
	if len(chains) == 0 {
		t.Fatal("expected IDOR+info_leak chain")
	}
	if chains[0].Type != "exploit_chain" {
		t.Fatalf("got type %s", chains[0].Type)
	}
}

func TestDiffSignal(t *testing.T) {
	base := ResponseFP{Status: 200, BodyLen: 1000, BodyHash: "aaa", HeaderHash: "bbb"}
	mut := ResponseFP{Status: 500, BodyLen: 1000, BodyHash: "aaa", HeaderHash: "bbb"}
	sig, _ := DiffSignal(base, mut)
	if sig != "status-change" {
		t.Fatalf("want status-change got %s", sig)
	}
}
