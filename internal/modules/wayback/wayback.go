// Package wayback extracts URLs from the Wayback Machine CDX API and
// Common Crawl index. Pure net/http, no external dependencies.
package wayback

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

var httpClient = &http.Client{Timeout: 60 * time.Second}

// URLResult holds a discovered URL and its metadata.
type URLResult struct {
	URL        string `json:"url"`
	StatusCode string `json:"status_code,omitempty"`
	MIMEType   string `json:"mime_type,omitempty"`
	Timestamp  string `json:"timestamp,omitempty"`
	Source     string `json:"source"` // "wayback" or "commoncrawl"
}

// WaybackURLs fetches all archived URLs for *.domain from the Wayback CDX API.
// Limit controls how many URLs to return (0 = use default 50000).
func WaybackURLs(ctx context.Context, domain string, limit int) ([]URLResult, error) {
	if limit <= 0 {
		limit = 50000
	}
	endpoint := fmt.Sprintf(
		"http://web.archive.org/cdx/search/cdx?url=*.%s/*&output=json&fl=original,statuscode,mimetype,timestamp&collapse=urlkey&limit=%d",
		url.QueryEscape(domain), limit,
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("wayback: req: %w", err)
	}
	req.Header.Set("User-Agent", "the-almighty-recon/1.0")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("wayback: request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("wayback: status %d", resp.StatusCode)
	}

	// CDX JSON output: first row is headers ["original","statuscode","mimetype","timestamp"]
	var rows [][]string
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		return nil, fmt.Errorf("wayback: decode: %w", err)
	}

	seen := map[string]struct{}{}
	var results []URLResult
	for i, row := range rows {
		if i == 0 || len(row) < 4 {
			continue // skip header row
		}
		rawURL := row[0]
		if _, dup := seen[rawURL]; dup {
			continue
		}
		seen[rawURL] = struct{}{}
		results = append(results, URLResult{
			URL:        rawURL,
			StatusCode: row[1],
			MIMEType:   row[2],
			Timestamp:  row[3],
			Source:     "wayback",
		})
	}
	logger.Info("wayback: %d unique URLs for %s", len(results), domain)
	return results, nil
}

// CommonCrawlURLs fetches URLs from the most recent Common Crawl index.
func CommonCrawlURLs(ctx context.Context, domain string, limit int) ([]URLResult, error) {
	// Step 1: get latest index
	idxReq, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://index.commoncrawl.org/collinfo.json", nil)
	if err != nil {
		return nil, fmt.Errorf("commoncrawl: index req: %w", err)
	}
	idxResp, err := httpClient.Do(idxReq)
	if err != nil {
		return nil, fmt.Errorf("commoncrawl: index request: %w", err)
	}
	defer idxResp.Body.Close()

	var indexes []struct {
		ID     string `json:"id"`
		CDXAPI string `json:"cdx-api"`
	}
	if err := json.NewDecoder(idxResp.Body).Decode(&indexes); err != nil || len(indexes) == 0 {
		return nil, fmt.Errorf("commoncrawl: no indexes found")
	}
	apiURL := indexes[0].CDXAPI

	// Step 2: query most recent index
	if limit <= 0 {
		limit = 10000
	}
	cdxURL := fmt.Sprintf("%s?url=*.%s&output=json&fl=url,status,mime&limit=%d&collapse=urlkey",
		apiURL, url.QueryEscape(domain), limit)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cdxURL, nil)
	if err != nil {
		return nil, fmt.Errorf("commoncrawl: cdx req: %w", err)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("commoncrawl: cdx request: %w", err)
	}
	defer resp.Body.Close()

	// Common Crawl returns newline-delimited JSON objects
	seen := map[string]struct{}{}
	var results []URLResult
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, 32*1024*1024))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var obj struct {
			URL    string `json:"url"`
			Status string `json:"status"`
			MIME   string `json:"mime"`
		}
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			continue
		}
		if _, dup := seen[obj.URL]; dup {
			continue
		}
		seen[obj.URL] = struct{}{}
		results = append(results, URLResult{
			URL:        obj.URL,
			StatusCode: obj.Status,
			MIMEType:   obj.MIME,
			Source:     "commoncrawl",
		})
	}
	logger.Info("commoncrawl: %d unique URLs for %s", len(results), domain)
	return results, nil
}

// InterestingPaths filters URLs to those with interesting path patterns.
var interestingPatterns = []string{
	"/api/", "/v1/", "/v2/", "/admin/", "/login", "/auth", "/token",
	"/backup", "/.env", "/.git", "/config", "/internal", "/debug",
	"/graphql", "/swagger", "/openapi", "/actuator", "/.well-known",
	"/upload", "/download", "/export", "/import", "/reset", "/secret",
}

func InterestingPaths(urls []URLResult) []URLResult {
	var out []URLResult
	for _, u := range urls {
		lower := strings.ToLower(u.URL)
		for _, pat := range interestingPatterns {
			if strings.Contains(lower, pat) {
				out = append(out, u)
				break
			}
		}
	}
	return out
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// Scanner implements pipeline.Scanner for Wayback + Common Crawl URL extraction.
type Scanner struct {
	Domain string
	Limit  int
}

func (s *Scanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	var all []URLResult

	waybackURLs, err := WaybackURLs(ctx, s.Domain, s.Limit)
	if err != nil {
		logger.Warn("wayback: %v", err)
	} else {
		all = append(all, waybackURLs...)
	}

	ccURLs, err := CommonCrawlURLs(ctx, s.Domain, s.Limit)
	if err != nil {
		logger.Warn("commoncrawl: %v", err)
	} else {
		all = append(all, ccURLs...)
	}

	interesting := InterestingPaths(all)
	var findings []pipeline.Finding
	for _, u := range interesting {
		findings = append(findings, pipeline.MakeFinding(
			"passive", "wayback_url", u.URL, pipeline.SevInfo,
			fmt.Sprintf("Archived URL: %s", u.URL),
			fmt.Sprintf("Source: %s, Status: %s, MIME: %s", u.Source, u.StatusCode, u.MIMEType),
			u,
		))
	}
	logger.Info("wayback scanner: %d total URLs, %d interesting", len(all), len(findings))
	return findings, nil
}
