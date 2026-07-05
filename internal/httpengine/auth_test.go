package httpengine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestAuthHeaderApplied: SetAuth headers reach the server on every request.
func TestAuthHeaderApplied(t *testing.T) {
	var gotCookie, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotAuth = r.Header.Get("Authorization")
	}))
	defer srv.Close()

	base, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	authCtx := WithAuth(base, map[string]string{"Cookie": "sid=abc123", "Authorization": "Bearer tok"})

	if _, err := Execute(authCtx, JSONRequest{Method: http.MethodGet, URL: srv.URL}); err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if gotCookie != "sid=abc123" {
		t.Errorf("Cookie not applied: %q", gotCookie)
	}
	if gotAuth != "Bearer tok" {
		t.Errorf("Authorization not applied: %q", gotAuth)
	}

	// A plain context (no auth) must NOT carry another job's auth — proves
	// per-job isolation (no global bleed).
	gotCookie = ""
	if _, err := Execute(base, JSONRequest{Method: http.MethodGet, URL: srv.URL}); err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if gotCookie != "" {
		t.Errorf("auth leaked into unauthenticated context: %q", gotCookie)
	}
}
