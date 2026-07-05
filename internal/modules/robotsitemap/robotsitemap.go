// Package robotsitemap fetches and parses robots.txt and sitemap.xml for
// interesting paths, disallowed directories, and all indexed URLs.
package robotsitemap

import (
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
)

type Finding struct {
	Type   string `json:"type"`
	Value  string `json:"value"`
	Source string `json:"source"`
}

type Result struct {
	RobotsFound      bool      `json:"robots_found"`
	SitemapFound     bool      `json:"sitemap_found"`
	DisallowedPaths  []string  `json:"disallowed_paths,omitempty"`
	AllowedPaths     []string  `json:"allowed_paths,omitempty"`
	SitemapURLs      []string  `json:"sitemap_urls,omitempty"`
	SitemapLocations []string  `json:"sitemap_locations,omitempty"`
	CrawlDelay       string    `json:"crawl_delay,omitempty"`
	Findings         []Finding `json:"findings"`
}

var client = &http.Client{
	Timeout: 10 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 5,
	},
}

// interestingPatterns that hint at admin panels, sensitive files, or exposure
var interestingPatterns = []string{
	"admin", "login", "dashboard", "panel", "api", "internal",
	"debug", "config", "backup", "upload", "private", "secret",
	"staging", "test", "dev", "wp-admin", "phpmyadmin", "cgi-bin",
	".env", ".git", "server-status", "server-info", ".htaccess",
	"xmlrpc", "database", "console", "graphql", "swagger",
}

func Run(ctx context.Context, targets []string) *Result {
	result := &Result{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, t := range targets {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()

			// Fetch robots.txt
			robotsURL := strings.TrimRight(target, "/") + "/robots.txt"
			if body, err := fetch(ctx, robotsURL); err == nil && len(body) > 0 {
				mu.Lock()
				result.RobotsFound = true
				parseRobots(body, result)
				mu.Unlock()
				logger.Info("robotsitemap: found robots.txt at %s", robotsURL)
			}

			// Fetch sitemap.xml
			sitemapURL := strings.TrimRight(target, "/") + "/sitemap.xml"
			if body, err := fetch(ctx, sitemapURL); err == nil && len(body) > 0 {
				mu.Lock()
				result.SitemapFound = true
				parseSitemap(body, result)
				mu.Unlock()
				logger.Info("robotsitemap: found sitemap.xml at %s", sitemapURL)
			}

			// Try sitemap_index.xml
			sitemapIdxURL := strings.TrimRight(target, "/") + "/sitemap_index.xml"
			if body, err := fetch(ctx, sitemapIdxURL); err == nil && len(body) > 0 {
				mu.Lock()
				parseSitemap(body, result)
				mu.Unlock()
			}
		}(t)
	}
	wg.Wait()

	// Check disallowed paths for interesting ones
	for _, path := range result.DisallowedPaths {
		pathLower := strings.ToLower(path)
		for _, pattern := range interestingPatterns {
			if strings.Contains(pathLower, pattern) {
				result.Findings = append(result.Findings, Finding{
					Type:   "interesting_disallowed",
					Value:  path,
					Source: "robots.txt",
				})
				break
			}
		}
	}

	logger.Info("robotsitemap: %d disallowed paths, %d sitemap URLs, %d interesting findings",
		len(result.DisallowedPaths), len(result.SitemapURLs), len(result.Findings))
	return result
}

func fetch(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	return string(body), err
}

func parseRobots(body string, result *Result) {
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(strings.ToLower(parts[0]))
		val := strings.TrimSpace(parts[1])
		if val == "" {
			continue
		}
		switch key {
		case "disallow":
			if !seen[val] {
				seen[val] = true
				result.DisallowedPaths = append(result.DisallowedPaths, val)
			}
		case "allow":
			result.AllowedPaths = append(result.AllowedPaths, val)
		case "sitemap":
			result.SitemapLocations = append(result.SitemapLocations, val)
		case "crawl-delay":
			result.CrawlDelay = val
		}
	}
}

type sitemapXML struct {
	XMLName xml.Name     `xml:"urlset"`
	URLs    []sitemapURL `xml:"url"`
}
type sitemapURL struct {
	Loc string `xml:"loc"`
}
type sitemapIndex struct {
	XMLName  xml.Name       `xml:"sitemapindex"`
	Sitemaps []sitemapEntry `xml:"sitemap"`
}
type sitemapEntry struct {
	Loc string `xml:"loc"`
}

func parseSitemap(body string, result *Result) {
	// Try urlset first
	var urlset sitemapXML
	if err := xml.Unmarshal([]byte(body), &urlset); err == nil && len(urlset.URLs) > 0 {
		for _, u := range urlset.URLs {
			if u.Loc != "" {
				result.SitemapURLs = append(result.SitemapURLs, u.Loc)
			}
		}
		return
	}
	// Try sitemap index
	var idx sitemapIndex
	if err := xml.Unmarshal([]byte(body), &idx); err == nil {
		for _, s := range idx.Sitemaps {
			if s.Loc != "" {
				result.SitemapLocations = append(result.SitemapLocations, s.Loc)
			}
		}
	}
}
