package httpengine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestScopeBlocksOutOfScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	// Scope restricted to example.com — the httptest host (127.0.0.1) is out.
	ctx := WithScope(context.Background(), []string{"https://example.com"})
	if _, err := Get(ctx, Default, srv.URL, nil); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("expected ErrOutOfScope, got %v", err)
	}

	// Unrestricted context allows it.
	if _, err := Get(context.Background(), Default, srv.URL, nil); err != nil {
		t.Fatalf("in-scope request failed: %v", err)
	}
}

func TestRegistrableDomainInScope(t *testing.T) {
	ctx := WithScope(context.Background(), []string{"https://example.com"})
	if !inScope(ctx, "https://api.example.com/x") {
		t.Error("subdomain should be in scope")
	}
	if inScope(ctx, "https://evil.com/x") {
		t.Error("foreign domain should be out of scope")
	}
}
