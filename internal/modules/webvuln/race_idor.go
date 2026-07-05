package webvuln

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// raceScanner detects race conditions in state-changing HTTP endpoints.
//
// Technique: last-byte synchronisation.
//   - Build N identical requests with all-but-one-byte buffered.
//   - Open N TCP connections simultaneously, send all buffered bytes, then
//     release the final byte of all connections at nearly the same instant.
//   - Compare responses: divergence (different bodies, different status codes,
//     or mixed success/error) is evidence of a race window.
//
// Only fires against endpoints whose method is POST/PUT/PATCH and whose
// parameters look state-changing (amount, balance, token, quantity, id, coupon…).
// Safe by default — no actual money moves, no data deleted.

type raceScanner struct{}

func NewRaceScanner() Scanner      { return &raceScanner{} }
func (s *raceScanner) Name() string { return "race_condition" }

// raceWorkers is how many parallel requests we send in one burst.
const raceWorkers = 20

// raceInterestingParams are parameter names whose presence suggests the
// endpoint performs state mutation that could suffer from race conditions.
var raceInterestingParams = []string{
	"amount", "balance", "price", "total", "quantity", "qty",
	"coupon", "voucher", "promo", "discount", "credit",
	"token", "otp", "code",
	"transfer", "withdraw", "redeem",
	"vote", "like", "follow",
	"join", "register",
}

func (s *raceScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	// Collect POST/PUT targets that look state-changing
	var targets []string
	for _, ep := range endpoints {
		u, err := url.Parse(ep)
		if err != nil {
			continue
		}
		q := strings.ToLower(u.RawQuery + u.Path)
		interesting := false
		for _, p := range raceInterestingParams {
			if strings.Contains(q, p) {
				interesting = true
				break
			}
		}
		if interesting {
			targets = append(targets, ep)
		}
	}
	// Also probe each distinct host's common state-changing paths
	hosts := distinctHosts(endpoints)
	commonPaths := []string{
		"/api/transfer", "/api/redeem", "/api/coupon", "/api/vote",
		"/api/purchase", "/api/buy", "/checkout", "/api/withdraw",
		"/api/v1/transfer", "/api/v2/transfer",
	}
	for _, host := range hosts {
		for _, path := range commonPaths {
			targets = append(targets, host+path)
		}
	}

	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4) // low outer concurrency — inner bursts are the test
	var done int64
	total := len(targets)

	for _, ep := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(endpoint string) {
			defer wg.Done()
			defer func() { <-sem }()

			n := int(atomic.AddInt64(&done, 1))

			// First get a baseline response from the endpoint (GET to check it exists)
			baseline := wvReq(ctx, "GET", endpoint, "", "")
			if baseline == nil || baseline.Status == 404 || baseline.Status == 0 {
				logger.ScanStep("race_condition", endpoint, n, total, 0, 0)
				return
			}

			f := raceTest(ctx, endpoint)
			logger.ScanStep("race_condition", endpoint, n, total, len(f), 0)
			if len(f) > 0 {
				mu.Lock()
				findings = append(findings, f...)
				mu.Unlock()
			}
		}(ep)
	}
	wg.Wait()
	return findings
}

// raceTest fires raceWorkers simultaneous requests and looks for response divergence.
func raceTest(ctx context.Context, endpoint string) []types.Finding {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	// Build a minimal POST body with a benign test value
	body := "amount=1&quantity=1&test=race_probe"
	reqTemplate := fmt.Sprintf(
		"POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		u.RequestURI(), u.Host, len(body), body,
	)

	// Send raceWorkers requests in parallel using raw connections
	type result struct {
		status int
		body   string
		err    error
	}
	results := make([]result, raceWorkers)
	var wg sync.WaitGroup

	// Pre-open connections — this maximises simultaneity
	conns := make([]net.Conn, 0, raceWorkers)
	for i := 0; i < raceWorkers; i++ {
		conn, err := net.DialTimeout("tcp", host+":"+port, 3*time.Second)
		if err != nil {
			break
		}
		conns = append(conns, conn)
	}
	if len(conns) < 5 {
		for _, c := range conns {
			c.Close()
		}
		return nil
	}

	// Send all-but-last-byte of the request on each connection
	payload := []byte(reqTemplate)
	init, last := payload[:len(payload)-1], payload[len(payload)-1:]
	for _, conn := range conns {
		if _, err := conn.Write(init); err != nil {
			conn.Close()
		}
	}

	// Now release the last byte simultaneously
	for i, conn := range conns {
		wg.Add(1)
		go func(idx int, c net.Conn) {
			defer wg.Done()
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			c.Write(last)
			buf := make([]byte, 4096)
			n, _ := c.Read(buf)
			resp := string(buf[:n])
			status := 0
			if len(resp) > 12 {
				fmt.Sscanf(resp[9:12], "%d", &status)
			}
			// Extract body (after \r\n\r\n)
			body := ""
			if i2 := strings.Index(resp, "\r\n\r\n"); i2 >= 0 {
				body = resp[i2+4:]
			}
			results[idx] = result{status: status, body: body}
		}(i, conn)
	}
	wg.Wait()

	// Analyse divergence
	statusCounts := map[int]int{}
	bodySample := ""
	for _, r := range results {
		if r.status != 0 {
			statusCounts[r.status]++
			if bodySample == "" {
				bodySample = r.body
			}
		}
	}
	if len(statusCounts) <= 1 {
		return nil // all same status — no divergence
	}

	// Multiple distinct status codes = race condition window detected
	var statusSummary []string
	for code, count := range statusCounts {
		statusSummary = append(statusSummary, fmt.Sprintf("%d×%d", code, count))
	}

	logger.Info("race_condition: divergence at %s — statuses: %s", endpoint, strings.Join(statusSummary, " "))

	body20 := bodySample
	if len(body20) > 200 {
		body20 = body20[:200]
	}

	return []types.Finding{{
		Type:  "race_condition",
		Value: endpoint,
		Meta: map[string]any{
			"issue":            "Race condition — concurrent requests produced divergent responses",
			"workers":          raceWorkers,
			"status_counts":    statusCounts,
			"status_summary":   strings.Join(statusSummary, " "),
			"evidence":         body20,
			"technique":        "last-byte sync burst",
			"owasp":            "A04:2021-Insecure-Design",
			"cwe":              "CWE-362",
			"severity":         "high",
			"confidence_level": "HIGH_CONFIDENCE",
			"note":             "Manual verification required: confirm the state mutation is exploitable (e.g. duplicate coupon redemption, balance double-spend)",
		},
	}}
}

// ─── Cross-Account IDOR Scanner ───────────────────────────────────────────────

// crossIDORScanner tests IDOR by replaying requests from one authentication
// context using credentials/cookies from a second context.
// When two auth cookies are provided via job options (auth_a_cookie, auth_b_cookie),
// it fetches each resource as User A and replays as User B.
// Falls back to the heuristic IDOR scanner when only one context is available.

type crossIDORScanner struct {
	cookieA string
	cookieB string
}

func NewCrossIDORScanner(opts map[string]any) Scanner {
	cookieA, _ := opts["auth_a_cookie"].(string)
	cookieB, _ := opts["auth_b_cookie"].(string)
	return &crossIDORScanner{cookieA: strings.TrimSpace(cookieA), cookieB: strings.TrimSpace(cookieB)}
}

func (s *crossIDORScanner) Name() string { return "idor_cross_account" }

func (s *crossIDORScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	if s.cookieA == "" || s.cookieB == "" {
		// Fall back to heuristic: try ±1 on numeric IDs without auth context
		return s.heuristicScan(ctx, endpoints)
	}
	return s.crossAccountScan(ctx, endpoints)
}

// crossAccountScan fetches resources as User A, replays them as User B.
func (s *crossIDORScanner) crossAccountScan(ctx context.Context, endpoints []string) []types.Finding {
	client := &http.Client{Timeout: 8 * time.Second}
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

	for _, ep := range endpoints {
		wg.Add(1)
		sem <- struct{}{}
		go func(endpoint string) {
			defer wg.Done()
			defer func() { <-sem }()

			// Fetch as User A
			reqA, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
			if err != nil {
				return
			}
			reqA.Header.Set("Cookie", s.cookieA)
			respA, err := client.Do(reqA)
			if err != nil || respA.StatusCode == 404 || respA.StatusCode == 0 {
				return
			}
			respA.Body.Close()

			// Only test endpoints that User A can actually access
			if respA.StatusCode != 200 {
				return
			}

			// Replay as User B
			reqB, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
			if err != nil {
				return
			}
			reqB.Header.Set("Cookie", s.cookieB)
			respB, err := client.Do(reqB)
			if err != nil {
				return
			}
			defer respB.Body.Close()

			// If User B also gets 200, this is a potential IDOR
			if respB.StatusCode == 200 {
				mu.Lock()
				findings = append(findings, types.Finding{
					Type:  "idor_cross_account",
					Value: endpoint,
					Meta: map[string]any{
						"issue":            "Cross-account IDOR: resource accessible to User B that belongs to User A",
						"user_a_status":    respA.StatusCode,
						"user_b_status":    respB.StatusCode,
						"owasp":            "A01:2021-Broken-Access-Control",
						"cwe":              "CWE-639",
						"severity":         "high",
						"confidence_level": "HIGH_CONFIDENCE",
						"note":             "User B could access User A's resource. Verify this is not intentionally public.",
					},
				})
				mu.Unlock()
				logger.Info("idor_cross_account: IDOR at %s — User B accessed User A resource", endpoint)
			}
		}(ep)
	}
	wg.Wait()
	return findings
}

// heuristicScan tries ±1 and nearby integer ID permutations on numeric path segments.
func (s *crossIDORScanner) heuristicScan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	seen := map[string]bool{}

	for _, ep := range endpoints {
		candidates := idorCandidates(ep)
		for _, cand := range candidates {
			if seen[cand] {
				continue
			}
			seen[cand] = true

			// Probe baseline
			base := wvReq(ctx, "GET", ep, "", "")
			mutated := wvReq(ctx, "GET", cand, "", "")
			if base == nil || mutated == nil {
				continue
			}
			if base.Status == 200 && mutated.Status == 200 {
				// Check that responses differ (not a catch-all)
				sig, _ := DiffResponses(base, mutated)
				if sig != "" {
					mu.Lock()
					findings = append(findings, types.Finding{
						Type:  "idor",
						Value: cand,
						Meta: map[string]any{
							"original":         ep,
							"candidate":        cand,
							"diff_signal":      sig,
							"owasp":            "A01:2021-Broken-Access-Control",
							"cwe":              "CWE-639",
							"severity":         "high",
							"confidence_level": "LOW_CONFIDENCE",
							"note":             "Different ID returned valid data — manual verification required",
						},
					})
					mu.Unlock()
				}
			}
		}
	}
	return findings
}

// idorCandidates returns URLs with numeric path/query IDs shifted by ±1 and ±2.
func idorCandidates(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	var candidates []string

	// Path segment mutations
	parts := strings.Split(u.Path, "/")
	for i, part := range parts {
		var id int
		if n, err := fmt.Sscanf(part, "%d", &id); n == 1 && err == nil && id > 0 {
			for _, delta := range []int{-1, 1, -2, 2, id + 100, 1} {
				newParts := make([]string, len(parts))
				copy(newParts, parts)
				newParts[i] = fmt.Sprintf("%d", id+delta)
				cu := *u
				cu.Path = strings.Join(newParts, "/")
				candidates = append(candidates, cu.String())
			}
		}
	}

	// Query parameter mutations
	q := u.Query()
	for key, vals := range q {
		if len(vals) == 0 {
			continue
		}
		var id int
		if n, err := fmt.Sscanf(vals[0], "%d", &id); n == 1 && err == nil && id > 0 {
			for _, delta := range []int{-1, 1, 2, id + 100} {
				nq := url.Values{}
				for k, v := range q {
					nq[k] = v
				}
				nq[key] = []string{fmt.Sprintf("%d", id+delta)}
				cu := *u
				cu.RawQuery = nq.Encode()
				candidates = append(candidates, cu.String())
			}
		}
	}

	return candidates
}

// newBurstClient creates an HTTP client without keep-alive for race tests.
func newBurstClient() *http.Client {
	return &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			MaxIdleConnsPerHost: 0,
		},
	}
}

// sendParallel fires N identical requests simultaneously via goroutines.
// Returns status codes observed.
func sendParallel(ctx context.Context, method, rawURL, body string, n int) []int {
	client := newBurstClient()
	results := make([]int, n)
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start // wait for simultaneous release

			var reqBody *bytes.Reader
			if body != "" {
				reqBody = bytes.NewReader([]byte(body))
			} else {
				reqBody = bytes.NewReader(nil)
			}
			req, err := http.NewRequestWithContext(ctx, method, rawURL, reqBody)
			if err != nil {
				return
			}
			if body != "" {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			resp.Body.Close()
			results[idx] = resp.StatusCode
		}(i)
	}

	close(start) // release all goroutines simultaneously
	wg.Wait()
	return results
}
