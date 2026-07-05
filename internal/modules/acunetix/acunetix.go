package acunetix

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
)

// FullScanProfileID is Acunetix's built-in "Full Scan" profile UUID.
const FullScanProfileID = "11111111-1111-1111-1111-111111111111"

// Config holds the runtime Acunetix connection settings.
// Call Configure() once (e.g. from the web API handler or pipeline init).
var (
	mu     sync.RWMutex
	config Config
)

// Config holds credentials + endpoint for one Acunetix instance.
type Config struct {
	BaseURL string // e.g. "https://localhost:3443"
	APIKey  string // X-Auth header value
}

// Configure stores the Acunetix connection settings globally.
func Configure(c Config) {
	mu.Lock()
	config = c
	mu.Unlock()
}

// GetConfig returns the currently configured settings.
func GetConfig() Config {
	mu.RLock()
	defer mu.RUnlock()
	return config
}

// IsConfigured returns true when a non-empty BaseURL and APIKey are set.
func IsConfigured() bool {
	c := GetConfig()
	return c.BaseURL != "" && c.APIKey != ""
}

// ──────────────────────────────────────────────────────────────────────────────
// Result types
// ──────────────────────────────────────────────────────────────────────────────

// ScanResult is the outcome of one target being registered and scanned.
type ScanResult struct {
	Target   string `json:"target"`
	TargetID string `json:"target_id"`
	ScanID   string `json:"scan_id"`
	GroupID  string `json:"group_id"`
	Error    string `json:"error,omitempty"`
}

// RunResult aggregates what happened across all targets for a job.
type RunResult struct {
	GroupID  string       `json:"group_id"`
	GroupURL string       `json:"group_url"`
	Scans    []ScanResult `json:"scans"`
}

// ──────────────────────────────────────────────────────────────────────────────
// Main entry point
// ──────────────────────────────────────────────────────────────────────────────

// Run is the primary entry point called from the recon pipeline.
// It:
//  1. Creates a target group named after the job (jobID + root domain)
//  2. Creates one Acunetix target per discovered URL
//  3. Assigns all targets to the group
//  4. Launches a Full Scan for every target
//
// Concurrency is bounded to 5 simultaneous target-creations.
func Run(jobID, rootDomain string, targetURLs []string) (*RunResult, error) {
	cfg := GetConfig()
	if !IsConfigured() {
		return nil, fmt.Errorf("acunetix not configured — call acunetix.Configure() first")
	}

	if len(targetURLs) == 0 {
		logger.Info("acunetix[%s]: no targets supplied — skipping", jobID)
		return nil, nil
	}

	client := newHTTPClient()

	// ── 1. Create target group ────────────────────────────────────────────────
	groupName := fmt.Sprintf("%s | %s", rootDomain, jobID[:8])
	groupID, err := createTargetGroup(client, cfg, groupName,
		fmt.Sprintf("Auto-created by The Almighty for job %s", jobID))
	if err != nil {
		return nil, fmt.Errorf("create target group: %w", err)
	}
	logger.Info("acunetix[%s]: group created id=%s", jobID, groupID)

	// ── 2. Create targets + assign to group + launch scans (parallel) ─────────
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup
	resultsMu := sync.Mutex{}
	results := make([]ScanResult, 0, len(targetURLs))

	for _, rawURL := range targetURLs {
		u := normalizeURL(rawURL)
		if u == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(url string) {
			defer wg.Done()
			defer func() { <-sem }()

			sr := ScanResult{Target: url}

			// Create target
			targetID, err := createTarget(client, cfg, url, rootDomain)
			if err != nil {
				sr.Error = fmt.Sprintf("create target: %v", err)
				logger.Warn("acunetix[%s]: create target %s: %v", jobID, url, err)
				resultsMu.Lock()
				results = append(results, sr)
				resultsMu.Unlock()
				return
			}
			sr.TargetID = targetID
			sr.GroupID = groupID

			// Assign to group
			if err := assignTargetToGroup(client, cfg, groupID, targetID); err != nil {
				logger.Warn("acunetix[%s]: assign group %s: %v", jobID, url, err)
				// non-fatal — scan can still proceed
			}

			// Launch scan
			scanID, err := launchScan(client, cfg, targetID, FullScanProfileID)
			if err != nil {
				sr.Error = fmt.Sprintf("launch scan: %v", err)
				logger.Warn("acunetix[%s]: launch scan %s: %v", jobID, url, err)
			} else {
				sr.ScanID = scanID
				logger.Info("acunetix[%s]: scan started target=%s scan_id=%s", jobID, url, scanID)
			}

			resultsMu.Lock()
			results = append(results, sr)
			resultsMu.Unlock()
		}(u)
	}
	wg.Wait()

	groupURL := fmt.Sprintf("%s/#/targets?group=%s", cfg.BaseURL, groupID)
	logger.Info("acunetix[%s]: %d targets queued → %s", jobID, len(results), groupURL)

	return &RunResult{
		GroupID:  groupID,
		GroupURL: groupURL,
		Scans:    results,
	}, nil
}

// ──────────────────────────────────────────────────────────────────────────────
// API helpers
// ──────────────────────────────────────────────────────────────────────────────

func createTargetGroup(c *http.Client, cfg Config, name, desc string) (string, error) {
	body := map[string]string{"name": name, "description": desc}
	var resp struct {
		GroupID string `json:"group_id"`
	}
	if err := apiPost(c, cfg, "/api/v1/target_groups", body, &resp); err != nil {
		return "", err
	}
	if resp.GroupID == "" {
		return "", fmt.Errorf("empty group_id returned")
	}
	return resp.GroupID, nil
}

func createTarget(c *http.Client, cfg Config, address, description string) (string, error) {
	body := map[string]any{
		"address":     address,
		"description": description,
		"type":        "default",
		"criticality": 10,
	}
	var resp struct {
		TargetID string `json:"target_id"`
	}
	if err := apiPost(c, cfg, "/api/v1/targets", body, &resp); err != nil {
		return "", err
	}
	if resp.TargetID == "" {
		return "", fmt.Errorf("empty target_id returned")
	}
	return resp.TargetID, nil
}

func assignTargetToGroup(c *http.Client, cfg Config, groupID, targetID string) error {
	body := map[string]any{
		"target_id_list": []string{targetID},
	}
	return apiPost(c, cfg, fmt.Sprintf("/api/v1/target_groups/%s/targets", groupID), body, nil)
}

func launchScan(c *http.Client, cfg Config, targetID, profileID string) (string, error) {
	body := map[string]any{
		"target_id":   targetID,
		"profile_id":  profileID,
		"incremental": false,
		"schedule": map[string]any{
			"disable":        false,
			"start_date":     nil,
			"time_sensitive": false,
		},
		"user_authorized_to_scan": "yes",
	}

	rawBody, err := json.Marshal(body)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequest("POST", cfg.BaseURL+"/api/v1/scans", bytes.NewReader(rawBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Auth", cfg.APIKey)

	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body) // drain

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	// Scan ID lives in the Location header, e.g. /api/v1/scans/<uuid>
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("no Location header in response")
	}
	parts := strings.Split(strings.TrimRight(loc, "/"), "/")
	return parts[len(parts)-1], nil
}

// apiPost is a generic JSON POST helper.
func apiPost(c *http.Client, cfg Config, path string, body, out any) error {
	rawBody, err := json.Marshal(body)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", cfg.BaseURL+path, bytes.NewReader(rawBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Auth", cfg.APIKey)

	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(data))
	}

	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// newHTTPClient returns an HTTP client that skips TLS verification
// (Acunetix ships with a self-signed cert by default).
func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		},
	}
}

// normalizeURL ensures the address is a proper http/https URL.
func normalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return raw
	}
	return "https://" + raw
}

// ──────────────────────────────────────────────────────────────────────────────
// Status / query helpers (used by the web API)
// ──────────────────────────────────────────────────────────────────────────────

// GetScanStatus returns the current status of a scan from Acunetix.
func GetScanStatus(scanID string) (string, error) {
	cfg := GetConfig()
	c := newHTTPClient()

	req, err := http.NewRequest("GET", cfg.BaseURL+"/api/v1/scans/"+scanID, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Auth", cfg.APIKey)

	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var result struct {
		CurrentSession struct {
			Status string `json:"status"`
		} `json:"current_session"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	return result.CurrentSession.Status, nil
}

// ListScanProfiles fetches available scan profiles from Acunetix.
func ListScanProfiles() ([]map[string]any, error) {
	cfg := GetConfig()
	c := newHTTPClient()

	req, err := http.NewRequest("GET", cfg.BaseURL+"/api/v1/scan_types", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Auth", cfg.APIKey)

	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result struct {
		ScanTypes []map[string]any `json:"scan_types"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	return result.ScanTypes, nil
}

// Ping verifies connectivity to Acunetix using the configured credentials.
func Ping() error {
	cfg := GetConfig()
	if !IsConfigured() {
		return fmt.Errorf("not configured")
	}
	c := newHTTPClient()
	req, err := http.NewRequest("GET", cfg.BaseURL+"/api/v1/me", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Auth", cfg.APIKey)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode == 401 {
		return fmt.Errorf("invalid API key")
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("acunetix returned HTTP %d", resp.StatusCode)
	}
	return nil
}
