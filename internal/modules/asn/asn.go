// Package asn performs ASN and IP range lookups using the IPInfo.io REST API
// and RIPE stat as a fallback. No external Go dependencies — pure net/http.
package asn

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

// Result holds ASN metadata for a given IP address.
type Result struct {
	IP      string `json:"ip"`
	Org     string `json:"org"`
	ASN     string `json:"asn"`
	Route   string `json:"route"`
	Country string `json:"country"`
	Region  string `json:"region,omitempty"`
	City    string `json:"city,omitempty"`
}

var httpClient = &http.Client{Timeout: 12 * time.Second}

// ipinfoResp mirrors the IPInfo.io /json response.
type ipinfoResp struct {
	IP      string `json:"ip"`
	Org     string `json:"org"` // "AS15169 Google LLC"
	Country string `json:"country"`
	Region  string `json:"region"`
	City    string `json:"city"`
}

// Lookup queries IPInfo.io for ASN/org data for the given IP.
// token is optional (IPInfo free tier = 50k req/month without token).
func Lookup(ctx context.Context, ip, token string) (*Result, error) {
	endpoint := fmt.Sprintf("https://ipinfo.io/%s/json", ip)
	if token != "" {
		endpoint += "?token=" + token
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("asn: create req: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "the-almighty-recon/1.0")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("asn: ipinfo request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		return lookupRIPE(ctx, ip)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("asn: ipinfo status %d", resp.StatusCode)
	}

	var info ipinfoResp
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, fmt.Errorf("asn: decode: %w", err)
	}

	result := &Result{
		IP:      info.IP,
		Org:     info.Org,
		Country: info.Country,
		Region:  info.Region,
		City:    info.City,
	}

	// Org field format: "AS15169 Google LLC"
	parts := strings.SplitN(info.Org, " ", 2)
	if len(parts) >= 1 && strings.HasPrefix(parts[0], "AS") {
		result.ASN = parts[0]
	}
	if len(parts) >= 2 {
		result.Org = parts[1]
	}

	logger.Info("asn: %s → ASN=%s org=%s country=%s", ip, result.ASN, result.Org, result.Country)
	return result, nil
}

// lookupRIPE is a fallback that queries the RIPE stat API.
func lookupRIPE(ctx context.Context, ip string) (*Result, error) {
	endpoint := fmt.Sprintf("https://stat.ripe.net/data/prefix-overview/data.json?resource=%s", ip)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("asn: ripe req: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("asn: ripe request: %w", err)
	}
	defer resp.Body.Close()

	var ripe struct {
		Data struct {
			Resource string `json:"resource"`
			ASNs     []struct {
				ASN    int    `json:"asn"`
				Holder string `json:"holder"`
			} `json:"asns"`
			Block struct {
				Resource string `json:"resource"`
			} `json:"block"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ripe); err != nil {
		return nil, fmt.Errorf("asn: ripe decode: %w", err)
	}

	result := &Result{IP: ip, Route: ripe.Data.Block.Resource}
	if len(ripe.Data.ASNs) > 0 {
		result.ASN = fmt.Sprintf("AS%d", ripe.Data.ASNs[0].ASN)
		result.Org = ripe.Data.ASNs[0].Holder
	}
	return result, nil
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// Scanner implements pipeline.Scanner for a list of IP addresses.
type Scanner struct {
	IPs   []string
	Token string // IPInfo.io token (optional)
}

func (s *Scanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	var findings []pipeline.Finding
	for _, ip := range s.IPs {
		result, err := Lookup(ctx, ip, s.Token)
		if err != nil {
			logger.Warn("asn: %s: %v", ip, err)
			continue
		}
		findings = append(findings, pipeline.MakeFinding(
			"passive", "asn", ip, pipeline.SevInfo,
			fmt.Sprintf("ASN: %s (%s)", result.ASN, result.Org),
			fmt.Sprintf("Country: %s, Route: %s", result.Country, result.Route),
			result,
		))
	}
	return findings, nil
}
