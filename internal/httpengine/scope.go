package httpengine

import (
	"context"
	"errors"
	"net/url"
	"strings"
)

// ErrOutOfScope is returned when a request targets a host outside the job's
// allowed scope. Scanners treat it like any other error and skip the request —
// this prevents the scanner from ever touching third-party / out-of-scope hosts
// (legal + safety guard) even when a crawl surfaces external links/redirects.
var ErrOutOfScope = errors.New("httpengine: target out of scope")

type scopeKey int

const scopeCtxKey scopeKey = 0

// WithScope returns a context whose requests are restricted to the registrable
// domains of the given targets (their subdomains are in scope too). An empty
// target list leaves scope unrestricted.
func WithScope(ctx context.Context, targets []string) context.Context {
	roots := map[string]bool{}
	for _, t := range targets {
		if h := hostOf(t); h != "" {
			roots[registrableDomain(h)] = true
		}
	}
	if len(roots) == 0 {
		return ctx
	}
	return context.WithValue(ctx, scopeCtxKey, roots)
}

// inScope reports whether rawURL is allowed by ctx's scope (true if no scope set).
func inScope(ctx context.Context, rawURL string) bool {
	if ctx == nil {
		return true
	}
	roots, ok := ctx.Value(scopeCtxKey).(map[string]bool)
	if !ok || len(roots) == 0 {
		return true
	}
	h := hostOf(rawURL)
	if h == "" {
		return false
	}
	return roots[registrableDomain(h)]
}

func hostOf(raw string) string {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// registrableDomain returns the last two labels (approx eTLD+1).
func registrableDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}
