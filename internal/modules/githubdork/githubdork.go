// Package githubdork searches GitHub code for exposed secrets and sensitive files
// belonging to or referencing a target. Uses the official GitHub REST API via
// raw net/http (no external SDK needed for the search endpoint).
package githubdork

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

// CodeMatch is a single result from GitHub code search.
type CodeMatch struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	HTMLURL    string `json:"html_url"`
	Repository struct {
		FullName string `json:"full_name"`
		Private  bool   `json:"private"`
	} `json:"repository"`
	Score float64 `json:"score"`
}

// searchResponse is GitHub's /search/code response.
type searchResponse struct {
	TotalCount int         `json:"total_count"`
	Items      []CodeMatch `json:"items"`
}

// dorkQueries are the built-in dork templates.
// %s is replaced with the target (org name, domain, or keyword).
var dorkQueries = []struct {
	Name  string
	Query string
	Sev   pipeline.Severity
}{
	{"Exposed .env file", `filename:.env "%s"`, pipeline.SevCritical},
	{"AWS key in code", `"AKIA" "%s"`, pipeline.SevCritical},
	{"Private key", `"BEGIN RSA PRIVATE KEY" "%s"`, pipeline.SevCritical},
	{"Hardcoded password", `"password" "%s" filename:.env`, pipeline.SevHigh},
	{"API key reference", `"api_key" "%s"`, pipeline.SevHigh},
	{"Database URL", `"DATABASE_URL" "%s"`, pipeline.SevHigh},
	{"JWT secret", `"JWT_SECRET" "%s"`, pipeline.SevHigh},
	{"GitHub PAT", `"ghp_" "%s"`, pipeline.SevCritical},
	{"OpenAI key", `"sk-" "%s"`, pipeline.SevCritical},
	{"Slack token", `"xoxb-" "%s"`, pipeline.SevHigh},
	{"Internal endpoint", `"/internal/" "%s"`, pipeline.SevMedium},
	{"S3 bucket reference", `"s3.amazonaws.com" "%s"`, pipeline.SevMedium},
}

// Search runs all dork queries against GitHub Code Search for the target string.
// target is typically the org name or domain (e.g. "example.com" or "MyCorpName").
// token should be a GitHub PAT for higher rate limits (60 → 1000 req/hour).
func Search(ctx context.Context, target, token string) ([]CodeMatch, error) {
	var all []CodeMatch
	seen := map[string]struct{}{}

	for _, dork := range dorkQueries {
		q := fmt.Sprintf(dork.Query, target)
		matches, err := searchCode(ctx, q, token)
		if err != nil {
			logger.Warn("githubdork: query %q: %v", dork.Name, err)
			continue
		}
		for _, m := range matches {
			key := m.HTMLURL
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				all = append(all, m)
			}
		}
		// GitHub Search API rate limit: 30 req/min unauthenticated, 10/sec authenticated
		select {
		case <-ctx.Done():
			return all, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	logger.Info("githubdork: %d unique matches for target=%q", len(all), target)
	return all, nil
}

func searchCode(ctx context.Context, query, token string) ([]CodeMatch, error) {
	endpoint := fmt.Sprintf(
		"https://api.github.com/search/code?q=%s&per_page=30",
		url.QueryEscape(query),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create req: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "the-almighty-recon/1.0")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusTooManyRequests:
		return nil, fmt.Errorf("rate limited (status %d)", resp.StatusCode)
	case http.StatusUnprocessableEntity:
		return nil, fmt.Errorf("query invalid (422)")
	case http.StatusOK:
		// continue below
	default:
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var result searchResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return result.Items, nil
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// Scanner implements pipeline.Scanner for GitHub dork searches.
type Scanner struct {
	Target string // org name or domain keyword
	Token  string // GitHub PAT (optional, increases rate limit)
}

func (s *Scanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	matches, err := Search(ctx, s.Target, s.Token)
	if err != nil {
		return nil, fmt.Errorf("githubdork: %w", err)
	}

	var findings []pipeline.Finding
	for _, m := range matches {
		sev := pipeline.SevMedium
		lower := strings.ToLower(m.Path)
		if strings.HasSuffix(lower, ".env") ||
			strings.Contains(lower, "secret") ||
			strings.Contains(lower, "key") ||
			strings.Contains(lower, "password") {
			sev = pipeline.SevHigh
		}

		findings = append(findings, pipeline.MakeFinding(
			"passive", "github_dork", m.HTMLURL, sev,
			fmt.Sprintf("GitHub: %s in %s", m.Name, m.Repository.FullName),
			fmt.Sprintf("File: %s | Score: %.2f", m.Path, m.Score),
			m,
		))
	}
	return findings, nil
}
