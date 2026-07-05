// Package emailharvest extracts email addresses from web pages, Hunter.io API,
// and crawled content. Pure stdlib — no external dependencies.
package emailharvest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

var (
	emailRegex = regexp.MustCompile(
		`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`,
	)
	httpClient = &http.Client{Timeout: 15 * time.Second}
)

// EmailResult holds a harvested email with its source.
type EmailResult struct {
	Email      string `json:"email"`
	Source     string `json:"source"`
	FirstName  string `json:"first_name,omitempty"`
	LastName   string `json:"last_name,omitempty"`
	Position   string `json:"position,omitempty"`
	Confidence int    `json:"confidence,omitempty"` // Hunter.io confidence (0-100)
}

// HarvestFromURL fetches a URL and extracts all email addresses from the body.
func HarvestFromURL(ctx context.Context, targetURL string) ([]EmailResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("emailharvest: req: %w", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; the-almighty-recon/1.0)")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("emailharvest: fetch: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024)) // 4MB cap
	if err != nil {
		return nil, fmt.Errorf("emailharvest: read: %w", err)
	}

	raw := emailRegex.FindAllString(string(body), -1)
	seen := map[string]struct{}{}
	var results []EmailResult
	for _, e := range raw {
		e = strings.ToLower(e)
		// Filter obvious false positives (image filenames, generic placeholders)
		if strings.Contains(e, ".png") || strings.Contains(e, ".jpg") ||
			strings.HasPrefix(e, "noreply") || strings.Contains(e, "example.com") {
			continue
		}
		if _, dup := seen[e]; dup {
			continue
		}
		seen[e] = struct{}{}
		results = append(results, EmailResult{Email: e, Source: targetURL})
	}
	return results, nil
}

// HunterIO queries the Hunter.io domain search API for company emails.
// apiKey is required; get a free key at hunter.io (25 req/month free).
func HunterIO(ctx context.Context, domain, apiKey string) ([]EmailResult, error) {
	if apiKey == "" {
		return nil, fmt.Errorf("emailharvest: HUNTER_API_KEY not set")
	}
	endpoint := fmt.Sprintf(
		"https://api.hunter.io/v2/domain-search?domain=%s&api_key=%s&limit=100",
		url.QueryEscape(domain), apiKey,
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("emailharvest: hunter req: %w", err)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("emailharvest: hunter request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("emailharvest: hunter status %d", resp.StatusCode)
	}

	var result struct {
		Data struct {
			Emails []struct {
				Value      string `json:"value"`
				FirstName  string `json:"first_name"`
				LastName   string `json:"last_name"`
				Position   string `json:"position"`
				Confidence int    `json:"confidence"`
			} `json:"emails"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("emailharvest: hunter decode: %w", err)
	}

	var emails []EmailResult
	for _, e := range result.Data.Emails {
		emails = append(emails, EmailResult{
			Email:      strings.ToLower(e.Value),
			Source:     "hunter.io",
			FirstName:  e.FirstName,
			LastName:   e.LastName,
			Position:   e.Position,
			Confidence: e.Confidence,
		})
	}
	logger.Info("emailharvest: hunter.io found %d emails for %s", len(emails), domain)
	return emails, nil
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// Scanner harvests emails from a list of URLs and optionally Hunter.io.
type Scanner struct {
	URLs      []string
	Domain    string
	HunterKey string
}

func (s *Scanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	seen := map[string]struct{}{}
	var findings []pipeline.Finding

	addEmail := func(e EmailResult) {
		if _, dup := seen[e.Email]; dup {
			return
		}
		seen[e.Email] = struct{}{}
		sev := pipeline.SevInfo
		if e.Confidence >= 80 {
			sev = pipeline.SevLow
		}
		findings = append(findings, pipeline.MakeFinding(
			"passive", "email", e.Email, sev,
			fmt.Sprintf("Email: %s", e.Email),
			fmt.Sprintf("Source: %s | %s %s (%s)", e.Source, e.FirstName, e.LastName, e.Position),
			e,
		))
	}

	// Scrape each discovered URL
	for _, u := range s.URLs {
		emails, err := HarvestFromURL(ctx, u)
		if err != nil {
			logger.Warn("emailharvest: %s: %v", u, err)
			continue
		}
		for _, e := range emails {
			addEmail(e)
		}
	}

	// Hunter.io if key provided
	if s.HunterKey != "" && s.Domain != "" {
		emails, err := HunterIO(ctx, s.Domain, s.HunterKey)
		if err != nil {
			logger.Warn("emailharvest: hunter.io: %v", err)
		} else {
			for _, e := range emails {
				addEmail(e)
			}
		}
	}

	logger.Info("emailharvest: %d unique emails discovered", len(findings))
	return findings, nil
}
