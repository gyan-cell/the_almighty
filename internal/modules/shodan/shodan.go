// Package shodan queries the Shodan REST API for host intelligence.
// Uses raw net/http — the go-shodan library is unmaintained.
package shodan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

// HostResult is Shodan's /shodan/host/{ip} response.
type HostResult struct {
	IP        string         `json:"ip_str"`
	Org       string         `json:"org"`
	ISP       string         `json:"isp"`
	ASN       string         `json:"asn"`
	Country   string         `json:"country_name"`
	City      string         `json:"city"`
	Hostnames []string       `json:"hostnames"`
	Domains   []string       `json:"domains"`
	OS        string         `json:"os,omitempty"`
	Vulns     []string       `json:"vulns,omitempty"` // CVE IDs Shodan flagged
	Ports     []int          `json:"ports"`
	Services  []ServiceEntry `json:"data"`
}

type ServiceEntry struct {
	Port      int      `json:"port"`
	Transport string   `json:"transport"` // "tcp"/"udp"
	Product   string   `json:"product,omitempty"`
	Version   string   `json:"version,omitempty"`
	Banner    string   `json:"data,omitempty"`
	Timestamp string   `json:"timestamp"`
	CPE       []string `json:"cpe,omitempty"`
	HTTP      *struct {
		Title  string `json:"title,omitempty"`
		Server string `json:"server,omitempty"`
	} `json:"http,omitempty"`
}

// SearchResult is Shodan's /shodan/host/search response.
type SearchResult struct {
	Total   int          `json:"total"`
	Matches []HostResult `json:"matches"`
}

// GetHost returns full host information for a given IP.
func GetHost(ctx context.Context, ip, apiKey string) (*HostResult, error) {
	if apiKey == "" {
		return nil, fmt.Errorf("shodan: SHODAN_API_KEY not set")
	}
	endpoint := fmt.Sprintf("https://api.shodan.io/shodan/host/%s?key=%s", ip, apiKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("shodan: create req: %w", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("shodan: host request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		return nil, fmt.Errorf("shodan: no data for %s", ip)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("shodan: status %d", resp.StatusCode)
	}

	var result HostResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("shodan: decode: %w", err)
	}
	logger.Info("shodan: %s — %d ports, %d vulns", ip, len(result.Ports), len(result.Vulns))
	return &result, nil
}

// Search queries Shodan with a dork expression.
// Query examples:
//
//	hostname:example.com
//	org:"Example Corp"
//	ssl:"example.com" 200
func Search(ctx context.Context, query, apiKey string, page int) (*SearchResult, error) {
	if apiKey == "" {
		return nil, fmt.Errorf("shodan: SHODAN_API_KEY not set")
	}
	endpoint := fmt.Sprintf(
		"https://api.shodan.io/shodan/host/search?key=%s&query=%s&page=%d",
		apiKey, url.QueryEscape(query), page,
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("shodan: search req: %w", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("shodan: search request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("shodan: search status %d", resp.StatusCode)
	}

	var result SearchResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("shodan: search decode: %w", err)
	}
	logger.Info("shodan: query=%q total=%d", query, result.Total)
	return &result, nil
}

// DNSSubdomains queries Shodan's passive DNS for subdomains of a domain (free, no API key).
func DNSSubdomains(ctx context.Context, domain, apiKey string) ([]string, error) {
	endpoint := fmt.Sprintf("https://api.shodan.io/dns/domain/%s?key=%s", domain, apiKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("shodan dns: req: %w", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("shodan dns: request: %w", err)
	}
	defer resp.Body.Close()

	var result struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("shodan dns: decode: %w", err)
	}
	// Shodan returns bare labels ("www", "api") — prepend domain
	var full []string
	for _, sub := range result.Subdomains {
		full = append(full, strings.ToLower(sub)+"."+domain)
	}
	return full, nil
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// Scanner implements pipeline.Scanner for Shodan host lookups on discovered IPs.
type Scanner struct {
	IPs    []string
	APIKey string
}

func (s *Scanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	if s.APIKey == "" {
		logger.Warn("shodan: SHODAN_API_KEY not set — skipping")
		return nil, nil
	}

	var findings []pipeline.Finding
	for _, ip := range s.IPs {
		host, err := GetHost(ctx, ip, s.APIKey)
		if err != nil {
			logger.Warn("shodan: %s: %v", ip, err)
			continue
		}

		// CVEs → high-severity findings
		for _, cve := range host.Vulns {
			findings = append(findings, pipeline.MakeFinding(
				"passive", "vuln", ip, pipeline.SevHigh,
				fmt.Sprintf("Shodan: %s on %s", cve, ip),
				fmt.Sprintf("Shodan flagged CVE %s on %s (%s)", cve, ip, host.Org),
				pipeline.VulnFinding{CVEID: cve, Module: ip, Version: host.OS},
			))
		}

		// Open ports → info findings
		for _, svc := range host.Services {
			title := fmt.Sprintf("Port %d/%s open", svc.Port, svc.Transport)
			if svc.Product != "" {
				title = fmt.Sprintf("Port %d: %s %s", svc.Port, svc.Product, svc.Version)
			}
			findings = append(findings, pipeline.MakeFinding(
				"passive", "port", ip, pipeline.SevInfo,
				title, svc.Banner,
				pipeline.PortFinding{Host: ip, Port: svc.Port, Service: svc.Product, Banner: svc.Banner},
			))
		}
	}
	return findings, nil
}
