package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"the_almighty/internal/httpengine"
	"the_almighty/internal/modules/webvuln"
)

// handleReplay re-sends the exact request that produced a finding and returns the
// full raw request + response — a Burp-repeater-style HTTP inspector for the UI.
// POST /api/replay  {endpoint, surface, parameter, payload}
func handleReplay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		Endpoint  string `json:"endpoint"`
		Surface   string `json:"surface"`
		Parameter string `json:"parameter"`
		Payload   string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Endpoint == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	jr, ok := webvuln.InjectedRequest(in.Endpoint, in.Surface, in.Parameter, in.Payload)
	if !ok {
		jr = httpengine.JSONRequest{Method: "GET", URL: in.Endpoint}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var body io.Reader
	if jr.RawBody != "" {
		body = strings.NewReader(jr.RawBody)
	}
	req, err := http.NewRequestWithContext(ctx, jr.Method, jr.URL, body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	httpengine.SetRandomHeaders(req) // same UA / IP-spoof / auth headers the scan used
	for k, v := range jr.Headers {
		req.Header.Set(k, v)
	}

	// Raw request dump.
	reqDump := req.Method + " " + req.URL.RequestURI() + " HTTP/1.1\r\nHost: " + req.URL.Host + "\r\n" +
		dumpHeaders(req.Header) + "\r\n" + jr.RawBody

	start := time.Now()
	resp, err := httpengine.Default.Do(req)
	if err != nil {
		writeJSON(w, map[string]any{"request": reqDump, "error": err.Error()})
		return
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	resp.Body.Close()

	respDump := resp.Proto + " " + resp.Status + "\r\n" + dumpHeaders(resp.Header)

	writeJSON(w, map[string]any{
		"request":          reqDump,
		"response_status":  resp.StatusCode,
		"response_headers": respDump,
		"response_body":    string(respBody),
		"elapsed_ms":       time.Since(start).Milliseconds(),
	})
}

func dumpHeaders(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + ": " + strings.Join(h[k], ", ") + "\r\n")
	}
	return b.String()
}
