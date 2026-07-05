package crawler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestRenderCrawl verifies the headless crawler discovers a JS-injected link, an
// XHR/fetch endpoint, and a form — none of which a static crawler would see.
// Skips if a browser can't start.
func TestRenderCrawl(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>
		<form action="/submit"><input name="email"><input name="pw" type="password"></form>
		<script>
		  fetch('/api/data');
		  var a=document.createElement('a'); a.href='/spa-route'; a.textContent='x';
		  document.body.appendChild(a);
		</script></body></html>`))
	})
	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	out := RenderCrawl(ctx, []string{srv.URL + "/"}, 10)
	if out == nil {
		t.Skip("headless Chrome unavailable in this environment")
	}

	joined := strings.Join(out, "\n")
	for _, want := range []string{"/spa-route", "/api/data", "/submit?email=1"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected discovered %q, got:\n%s", want, joined)
		}
	}
}
