package webvuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// idorScanner actively detects Insecure Direct Object Reference vulnerabilities.
// It identifies numeric and UUID parameters, makes baseline requests, then probes
// adjacent IDs to detect unauthorized data access based on response differences.
type idorScanner struct{}

func NewIDORScanner() Scanner       { return &idorScanner{} }
func (s *idorScanner) Name() string { return "idor" }

// idorIDRegex matches numeric IDs and UUIDs in parameter values.
var (
	idorNumericRe = regexp.MustCompile(`^\d+$`)
	idorUUIDRe    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	idorPathIDRe  = regexp.MustCompile(`/([\d]+)(?:/|$|\?)`)
)

// idorClient does NOT follow redirects so we can detect auth changes.
var idorClient = &http.Client{
	Timeout: 8 * time.Second,
	CheckRedirect: func(r *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func (s *idorScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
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

			u, err := url.Parse(endpoint)
			if err != nil {
				return
			}

			// ── Query parameter IDOR ──────────────────────────────────────────
			params := u.Query()
			for param, vals := range params {
				if len(vals) == 0 {
					continue
				}
				val := vals[0]

				switch {
				case idorNumericRe.MatchString(val):
					baseID, _ := strconv.ParseInt(val, 10, 64)
					testIDORNumeric(ctx, endpoint, u, param, baseID, &mu, &findings)

				case idorUUIDRe.MatchString(val):
					testIDORFlag(ctx, endpoint, u, param, val, &mu, &findings)
				}
			}

			// ── Path segment IDOR ─────────────────────────────────────────────
			testIDORPath(ctx, endpoint, u, &mu, &findings)
		}(ep)
	}

	wg.Wait()
	return findings
}

// testIDORNumeric probes ID-1, ID+1, ID+100, ID-100, 0, 1, 99999, and a random
// unlikely ID to establish a "not found" baseline, then confirms differences.
func testIDORNumeric(ctx context.Context, endpoint string, u *url.URL, param string, baseID int64, mu *sync.Mutex, findings *[]types.Finding) {
	baseline := fetchIDOR(ctx, endpoint)
	if baseline == nil {
		return
	}

	// "Not found" baseline — use an unlikely ID
	notFoundID := int64(999999999)
	notFound := fetchIDOR(ctx, buildFuzzedURL(u, param, fmt.Sprintf("%d", notFoundID)))

	probeIDs := []int64{baseID - 1, baseID + 1, baseID + 100, baseID - 100, 1, 0}

	for _, probeID := range probeIDs {
		if probeID < 0 || probeID == baseID {
			continue
		}
		probeURL := buildFuzzedURL(u, param, fmt.Sprintf("%d", probeID))
		probeResp := fetchIDOR(ctx, probeURL)
		if probeResp == nil {
			continue
		}

		// IDOR if: status is 200, response is meaningfully different from notFound,
		// and body contains user-identifiable data patterns.
		if probeResp.status == http.StatusOK &&
			(notFound == nil || probeResp.status != notFound.status || probeResp.bodyLen > 100) &&
			containsUserData(probeResp.body) &&
			bodyDiffers(baseline.body, probeResp.body) {

			mu.Lock()
			*findings = append(*findings, types.Finding{
				Type:  "idor",
				Value: probeURL,
				Meta: map[string]any{
					"parameter": param,
					"base_id":   baseID,
					"probe_id":  probeID,
					"type":      "numeric-id-enumeration",
					"status":    probeResp.status,
					"body_len":  probeResp.bodyLen,
					"evidence":  truncate(probeResp.body, 150),
					"severity":  "high",
					"note":      "Unauthorized data access — verify manually",
				},
			})
			mu.Unlock()
			logger.Info("webvuln: IDOR (numeric) at %s param=%s base=%d probe=%d",
				endpoint, param, baseID, probeID)
			return
		}
	}
}

// testIDORFlag checks if a UUID/GUID param is an object reference that can be
// predicted or if the response leaks object ownership signals.
func testIDORFlag(ctx context.Context, endpoint string, u *url.URL, param, val string, mu *sync.Mutex, findings *[]types.Finding) {
	// Flag the parameter for manual testing — UUIDs are harder to enumerate
	// but we still check if the endpoint returns user data without auth checks.
	baseline := fetchIDOR(ctx, endpoint)
	if baseline == nil {
		return
	}

	if baseline.status == http.StatusOK && containsUserData(baseline.body) {
		mu.Lock()
		*findings = append(*findings, types.Finding{
			Type:  "idor",
			Value: endpoint,
			Meta: map[string]any{
				"parameter": param,
				"value":     val,
				"type":      "uuid-object-reference",
				"status":    baseline.status,
				"evidence":  truncate(baseline.body, 150),
				"severity":  "medium",
				"note":      "UUID parameter returns user data — verify auth enforcement manually",
			},
		})
		mu.Unlock()
		logger.Info("webvuln: IDOR (UUID) flagged at %s param=%s", endpoint, param)
	}
}

// testIDORPath detects numeric IDs in URL path segments and probes them.
func testIDORPath(ctx context.Context, endpoint string, u *url.URL, mu *sync.Mutex, findings *[]types.Finding) {
	matches := idorPathIDRe.FindAllStringSubmatchIndex(u.Path, -1)
	if len(matches) == 0 {
		return
	}

	for _, match := range matches {
		idStr := u.Path[match[2]:match[3]]
		baseID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			continue
		}

		baseline := fetchIDOR(ctx, endpoint)
		if baseline == nil {
			continue
		}

		// Probe adjacent IDs in path
		for _, delta := range []int64{1, -1, 2, -2, 100} {
			probeID := baseID + delta
			if probeID <= 0 {
				continue
			}
			probeURL := strings.Replace(endpoint, "/"+idStr, "/"+fmt.Sprintf("%d", probeID), 1)
			probeResp := fetchIDOR(ctx, probeURL)
			if probeResp == nil {
				continue
			}

			if probeResp.status == http.StatusOK &&
				containsUserData(probeResp.body) &&
				bodyDiffers(baseline.body, probeResp.body) {

				mu.Lock()
				*findings = append(*findings, types.Finding{
					Type:  "idor",
					Value: probeURL,
					Meta: map[string]any{
						"segment":  idStr,
						"probe_id": probeID,
						"type":     "path-id-enumeration",
						"status":   probeResp.status,
						"evidence": truncate(probeResp.body, 150),
						"severity": "high",
						"note":     "Path ID enumeration — different user's data returned",
					},
				})
				mu.Unlock()
				logger.Info("webvuln: IDOR (path) at %s id=%s probe=%d", endpoint, idStr, probeID)
				return
			}
		}
	}
}

// ── Helpers ───────────────────────────────────────────────────────────────────

type idorResponse struct {
	status  int
	body    string
	bodyLen int
}

func fetchIDOR(ctx context.Context, rawURL string) *idorResponse {
	tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(tCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")

	resp, err := idorClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	return &idorResponse{
		status:  resp.StatusCode,
		body:    string(body),
		bodyLen: len(body),
	}
}

// containsUserData checks if a response body looks like it contains PII or
// user-identifiable data — a signal that IDOR returned real user data.
func containsUserData(body string) bool {
	if len(body) < 20 {
		return false
	}
	bodyLow := strings.ToLower(body)
	signals := []string{
		"email", "username", "user_id", "userid", "name",
		"phone", "address", "credit_card", "ssn", "dob",
		"password", "token", "api_key", "created_at",
		"\"id\":", "\"user\":", "\"account\":",
	}
	count := 0
	for _, sig := range signals {
		if strings.Contains(bodyLow, sig) {
			count++
			if count >= 2 {
				return true
			}
		}
	}
	// Also check if it's valid JSON with meaningful content
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(body), &obj); err == nil && len(obj) >= 3 {
		return true
	}
	return false
}

// bodyDiffers returns true if the two bodies are meaningfully different
// (differ by more than 5% in length and content).
func bodyDiffers(a, b string) bool {
	if a == b {
		return false
	}
	la, lb := len(a), len(b)
	if la == 0 || lb == 0 {
		return true
	}
	if a == b {
		return false
	}
	diff := abs(la - lb)
	larger := max(la, lb)
	// Different content or >5% length difference
	return float64(diff)/float64(larger) > 0.05 || a[:min(50, la)] != b[:min(50, lb)]
}
