package webvuln

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/httpengine"
)

// injPoint is one fuzzable location in a request. Surface ∈
// query | path | header | cookie | form | json. This is what lifts the scanner
// from "GET query only" to the full attack surface Burp/Acunetix/ZAP cover.
type injPoint struct {
	Surface string
	Name    string // query/form/json/header/cookie key, or path-segment index
}

// injectableHeaders are request headers commonly reflected, logged, or trusted —
// worth fuzzing for reflected XSS, SQLi (via logging sinks), and injection.
var injectableHeaders = []string{
	"User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host",
	"X-Api-Version", "Origin",
}

// injectionPoints enumerates every fuzzable point for an endpoint: each query
// param, each path segment, a curated header set, and — when the endpoint has
// parameters to mirror — POST form and JSON body points using the same names.
func injectionPoints(u *url.URL) []injPoint {
	var pts []injPoint

	names := queryNames(u)
	for _, n := range names {
		pts = append(pts, injPoint{"query", n})
	}

	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		if s != "" {
			pts = append(pts, injPoint{"path", strconv.Itoa(i)})
		}
	}

	for _, h := range injectableHeaders {
		pts = append(pts, injPoint{"header", h})
	}

	// Mirror discovered params into POST form + JSON body — most modern apps
	// accept input there, not via the query string.
	for _, n := range names {
		pts = append(pts, injPoint{"form", n})
		pts = append(pts, injPoint{"json", n})
	}

	return pts
}

func queryNames(u *url.URL) []string {
	var out []string
	for n := range u.Query() {
		out = append(out, n)
	}
	return out
}

// injectedRequest builds the request that places payload at point p.
func injectedRequest(baseURL string, p injPoint, payload string) (httpengine.JSONRequest, bool) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return httpengine.JSONRequest{}, false
	}
	jr := httpengine.JSONRequest{Method: "GET", URL: baseURL}
	switch p.Surface {
	case "query":
		jr.URL = buildFuzzedURL(u, p.Name, payload)
	case "path":
		jr.URL = injectPathSegment(u, p.Name, payload)
	case "header":
		jr.Headers = map[string]string{p.Name: payload}
	case "cookie":
		jr.Headers = map[string]string{"Cookie": p.Name + "=" + payload}
	case "form":
		jr.Method = "POST"
		jr.Headers = map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
		jr.RawBody = formBody(u, p.Name, payload)
	case "json":
		jr.Method = "POST"
		jr.Headers = map[string]string{"Content-Type": "application/json"}
		jr.RawBody = jsonBody(u, p.Name, payload)
	}
	return jr, true
}

// InjectedRequest is the exported builder used by the replay/repeater endpoint:
// reconstruct the exact request that placed payload at (surface,name) on endpoint.
func InjectedRequest(endpoint, surface, name, payload string) (httpengine.JSONRequest, bool) {
	if surface == "" {
		return httpengine.JSONRequest{Method: "GET", URL: endpoint}, true
	}
	return injectedRequest(endpoint, injPoint{Surface: surface, Name: name}, payload)
}

// sendInjected places payload at the given injection point and returns the response.
func sendInjected(ctx context.Context, baseURL string, p injPoint, payload string) (*httpengine.Response, error) {
	jr, ok := injectedRequest(baseURL, p, payload)
	if !ok {
		return nil, errInvalidURL
	}
	tCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return httpengine.Execute(tCtx, jr)
}

var errInvalidURL = url.InvalidHostError("")

// timedInject sends an injected request and returns how long it took. A timeout
// that exceeds the budget still counts (the response genuinely hung).
func timedInject(ctx context.Context, baseURL string, p injPoint, payload string, timeout time.Duration) (time.Duration, bool) {
	jr, ok := injectedRequest(baseURL, p, payload)
	if !ok {
		return 0, false
	}
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	_, err := httpengine.Execute(tCtx, jr)
	elapsed := time.Since(start)
	if err != nil {
		if elapsed >= timeout-200*time.Millisecond {
			return elapsed, true
		}
		return 0, false
	}
	return elapsed, true
}

// timeConfirmedInject confirms a time-based blind injection at any surface:
// the benign baseline must be fast, and the delay must reproduce on a 2nd hit.
func timeConfirmedInject(ctx context.Context, baseURL string, p injPoint, benign, attack string, delay time.Duration) bool {
	const margin = 1500 * time.Millisecond
	base, ok := timedInject(ctx, baseURL, p, benign, delay+5*time.Second)
	if !ok || base >= delay-margin {
		return false
	}
	thr := base + delay - margin
	e1, ok := timedInject(ctx, baseURL, p, attack, delay+8*time.Second)
	if !ok || e1 < thr {
		return false
	}
	e2, ok := timedInject(ctx, baseURL, p, attack, delay+8*time.Second)
	return ok && e2 >= thr
}

// timeSurface reports whether time-based blind testing is worthwhile on a surface.
func timeSurface(s string) bool { return s == "query" || s == "form" || s == "json" }

// injectPathSegment replaces path segment idx with payload.
func injectPathSegment(u *url.URL, idxStr, payload string) string {
	idx, err := strconv.Atoi(idxStr)
	if err != nil {
		return u.String()
	}
	segs := strings.Split(u.Path, "/")
	if idx < 0 || idx >= len(segs) {
		return u.String()
	}
	out := append([]string(nil), segs...)
	out[idx] = payload
	u2 := *u
	u2.RawPath = ""
	u2.Path = strings.Join(out, "/")
	return u2.String()
}

// formBody renders a urlencoded body seeded with the endpoint's params, with
// Name overridden by payload.
func formBody(u *url.URL, name, payload string) string {
	v := url.Values{}
	for k, vals := range u.Query() {
		if len(vals) > 0 {
			v.Set(k, vals[0])
		}
	}
	v.Set(name, payload)
	return v.Encode()
}

// jsonBody renders a JSON body seeded with the endpoint's params, with Name
// overridden by payload.
func jsonBody(u *url.URL, name, payload string) string {
	obj := map[string]any{}
	for k, vals := range u.Query() {
		if len(vals) > 0 {
			obj[k] = vals[0]
		}
	}
	obj[name] = payload
	b, err := json.Marshal(obj)
	if err != nil {
		return `{"` + name + `":"` + payload + `"}`
	}
	return string(b)
}

// scanInjectable runs probe for every injection point of every endpoint with
// bounded concurrency — the shared driver for all multi-surface scanners.
func scanInjectable(ctx context.Context, endpoints []string, probe func(ctx context.Context, endpoint string, p injPoint)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	for _, ep := range endpoints {
		u, err := url.Parse(ep)
		if err != nil {
			continue
		}
		for _, p := range injectionPoints(u) {
			wg.Add(1)
			sem <- struct{}{}
			go func(endpoint string, pt injPoint) {
				defer wg.Done()
				defer func() { <-sem }()
				probe(ctx, endpoint, pt)
			}(ep, p)
		}
	}
	wg.Wait()
}
