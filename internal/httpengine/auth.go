package httpengine

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Authenticated scanning is CONTEXT-SCOPED (not global) so concurrent jobs never
// share each other's session/auth. Inject auth into the job's context once; every
// request built from that context (or a child of it) carries it automatically.

type ctxKey int

const (
	authKey ctxKey = iota
	scanIDKey
)

// WithAuth returns a context carrying the given auth headers (Cookie /
// Authorization / custom). Applied to every request built from this context.
func WithAuth(ctx context.Context, headers map[string]string) context.Context {
	clean := map[string]string{}
	for k, v := range headers {
		if k != "" && v != "" {
			clean[k] = v
		}
	}
	if len(clean) == 0 {
		return ctx
	}
	return context.WithValue(ctx, authKey, clean)
}

// WithScanID tags requests from this context with X-AScan-Job so a grey-box IAST
// agent on the target can attribute sink hits back to this scan.
func WithScanID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, scanIDKey, id)
}

// AuthFromContext returns the auth headers carried by ctx (may be nil).
func AuthFromContext(ctx context.Context) map[string]string {
	if ctx == nil {
		return nil
	}
	if v, ok := ctx.Value(authKey).(map[string]string); ok {
		return v
	}
	return nil
}

// ScanIDFromContext returns the scan id carried by ctx.
func ScanIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(scanIDKey).(string); ok {
		return v
	}
	return ""
}

// HasAuth reports whether ctx carries auth headers.
func HasAuth(ctx context.Context) bool { return len(AuthFromContext(ctx)) > 0 }

// applyAuth sets the context's auth + scan-id headers on req (overriding the
// randomized ones). Reads from req.Context() so it's automatically per-job.
func applyAuth(req *http.Request) {
	ctx := req.Context()
	for k, v := range AuthFromContext(ctx) {
		req.Header.Set(k, v)
	}
	if id := ScanIDFromContext(ctx); id != "" {
		req.Header.Set("X-AScan-Job", id)
	}
}

// FormLogin performs a form-based login and returns the resulting Cookie header
// value, which the caller folds into the job's auth headers (so the session is
// context-scoped, not dependent on a shared cookie jar).
func FormLogin(ctx context.Context, loginURL, userField, passField, user, pass string, extra map[string]string) (string, error) {
	form := make([]string, 0, 2+len(extra))
	form = append(form, userField+"="+url.QueryEscape(user), passField+"="+url.QueryEscape(pass))
	for k, v := range extra {
		form = append(form, url.QueryEscape(k)+"="+url.QueryEscape(v))
	}
	resp, err := Execute(ctx, JSONRequest{
		Method:  http.MethodPost,
		URL:     loginURL,
		RawBody: strings.Join(form, "&"),
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
	})
	if err != nil {
		return "", fmt.Errorf("login request failed: %w", err)
	}
	if resp.Status >= 400 {
		return "", fmt.Errorf("login returned HTTP %d", resp.Status)
	}
	// Build a Cookie header from the Set-Cookie pairs the login returned.
	var pairs []string
	for _, sc := range resp.Header["Set-Cookie"] {
		if i := strings.Index(sc, ";"); i != -1 {
			sc = sc[:i]
		}
		if strings.Contains(sc, "=") {
			pairs = append(pairs, strings.TrimSpace(sc))
		}
	}
	return strings.Join(pairs, "; "), nil
}
