package ai

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"the_almighty/internal/logger"
)

var htmlTagRe = regexp.MustCompile(`<[^>]*>`)

// SearchWeb queries the local SearX container and optionally scrapes the top N urls.
func SearchWeb(ctx context.Context, query string, scrapeCount int) (string, error) {
	// Fallback to standard HTML output endpoint since Docker blocks the JSON pipe globally
	apiQuery := fmt.Sprintf("http://127.0.0.1:8081/search?q=%s", url.QueryEscape(query))
	client := &http.Client{Timeout: 6 * time.Second}

	logger.Info("Executing AI Web Query: %s", query)

	req, err := http.NewRequestWithContext(ctx, "GET", apiQuery, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return "", fmt.Errorf("searxng returned %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	html := string(bodyBytes)

	// Naive DOM DOM extraction
	parts := strings.Split(html, `<article class="result`)

	type searchResult struct{ URL, Title, Content string }
	var results []searchResult

	for _, part := range parts[1:] {
		if len(results) >= 5 {
			break
		}

		var r searchResult
		urlMatch := regexp.MustCompile(`href="([^"]+)"`).FindStringSubmatch(part)
		if len(urlMatch) >= 2 {
			r.URL = urlMatch[1]
		}

		titleMatch := regexp.MustCompile(`<h3>.*?<a[^>]*>(.*?)</a>`).FindStringSubmatch(part)
		if len(titleMatch) >= 2 {
			r.Title = htmlTagRe.ReplaceAllString(titleMatch[1], "")
		}

		contentMatch := regexp.MustCompile(`class="content[^>]*>(.*?)</p>`).FindStringSubmatch(part)
		if len(contentMatch) >= 2 {
			r.Content = htmlTagRe.ReplaceAllString(contentMatch[1], "")
		}

		if r.URL != "" && r.Title != "" {
			results = append(results, r)
		}
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("=== INTERNET SEARCH RESULTS for %q ===\n", query))
	for i, r := range results {
		sb.WriteString(fmt.Sprintf("Result %d [%s]\nTitle: %s\nSnippet: %s\n\n", i+1, r.URL, r.Title, r.Content))
	}

	// Scrape detailed pages
	if scrapeCount > 0 {
		sb.WriteString("=== INTERNET DEEP SCRAPE (SOURCES FOR POC) ===\n")
		for i, r := range results {
			if i >= scrapeCount {
				break
			}
			content, err := scrapeURL(ctx, r.URL)
			if err == nil {
				sb.WriteString(fmt.Sprintf("\n--- Extracted Proof-of-Concept Sources from: %s ---\n%s\n", r.URL, content))
			} else {
				sb.WriteString(fmt.Sprintf("\n--- Extracted Proof-of-Concept Sources from: %s ---\nError scraping: %v\n", r.URL, err))
			}
		}
	}
	return sb.String(), nil
}

func scrapeURL(ctx context.Context, target string) (string, error) {
	client := &http.Client{Timeout: 4 * time.Second}
	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		return "", err
	}
	// Act like a browser
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	// Strip out HTML tags effectively
	text := htmlTagRe.ReplaceAllString(string(body), " ")
	text = strings.ReplaceAll(text, "\n\n", "\n")
	text = strings.ReplaceAll(text, "\t", "")

	// Truncate to a safe token payload limit so we don't blow up the context window
	if len(text) > 8000 {
		text = text[:8000]
	}

	return text, nil
}
