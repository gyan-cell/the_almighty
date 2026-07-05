// Package s3enum enumerates cloud storage buckets (AWS S3, GCS, Azure Blob)
// for a target. Uses raw net/http HEAD requests — no AWS SDK needed for
// public-access checks. AWS SDK used only for authenticated listing.
package s3enum

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

var httpClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(r *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// Result holds the status of a discovered bucket.
type Result struct {
	Name     string `json:"name"`
	Provider string `json:"provider"` // "aws", "gcs", "azure"
	URL      string `json:"url"`
	Public   bool   `json:"public"`
	Readable bool   `json:"readable"`
	Writable bool   `json:"writable"`
}

// generateCandidates creates bucket name candidates from a target string.
func generateCandidates(target string) []string {
	// Normalize: lowercase, strip dots/hyphens for base
	base := strings.ToLower(strings.ReplaceAll(target, ".", "-"))
	base = strings.Trim(base, "-")

	// Common variations
	variants := []string{
		base,
		base + "-backup",
		base + "-backups",
		base + "-data",
		base + "-files",
		base + "-assets",
		base + "-static",
		base + "-media",
		base + "-uploads",
		base + "-logs",
		base + "-dev",
		base + "-staging",
		base + "-prod",
		base + "-production",
		base + "-test",
		base + "-qa",
		base + "-internal",
		base + "-private",
		base + "-public",
		base + "-temp",
		base + "-tmp",
		base + "-archive",
		"www-" + base,
		"api-" + base,
		"cdn-" + base,
		"s3-" + base,
		base + ".com", // S3 allows dots
		base + ".net",
		base + ".io",
	}
	// Deduplicate
	seen := map[string]struct{}{}
	var out []string
	for _, v := range variants {
		if _, dup := seen[v]; !dup && len(v) >= 3 && len(v) <= 63 {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

// probeAWS checks if an S3 bucket exists and its access level.
func probeAWS(ctx context.Context, name string) (Result, bool) {
	r := Result{Name: name, Provider: "aws"}

	// Try path-style URL (works for all regions)
	urls := []string{
		fmt.Sprintf("https://%s.s3.amazonaws.com/", name),
		fmt.Sprintf("https://s3.amazonaws.com/%s/", name),
	}

	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		r.URL = u
		switch resp.StatusCode {
		case http.StatusOK:
			r.Public = true
			r.Readable = true
			return r, true
		case http.StatusForbidden:
			// Bucket exists but is private
			r.Public = false
			r.Readable = false
			return r, true
		case http.StatusMovedPermanently, http.StatusTemporaryRedirect:
			// Bucket exists in different region
			r.Public = false
			return r, true
		case http.StatusNotFound:
			continue
		}
	}
	return r, false
}

// probeGCS checks if a Google Cloud Storage bucket exists and is public.
func probeGCS(ctx context.Context, name string) (Result, bool) {
	r := Result{Name: name, Provider: "gcs"}
	u := fmt.Sprintf("https://storage.googleapis.com/%s/", name)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return r, false
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return r, false
	}
	resp.Body.Close()

	r.URL = u
	switch resp.StatusCode {
	case http.StatusOK:
		r.Public = true
		r.Readable = true
		return r, true
	case http.StatusForbidden:
		r.Public = false
		return r, true
	case http.StatusNotFound:
		return r, false
	}
	return r, false
}

// probeAzure checks if an Azure Blob Storage container exists.
func probeAzure(ctx context.Context, name string) (Result, bool) {
	r := Result{Name: name, Provider: "azure"}
	// Azure storage account names: 3-24 chars, alphanumeric only
	azureName := strings.ReplaceAll(name, "-", "")
	if len(azureName) < 3 || len(azureName) > 24 {
		return r, false
	}
	u := fmt.Sprintf("https://%s.blob.core.windows.net/%s/?restype=container&comp=list", azureName, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return r, false
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return r, false
	}
	resp.Body.Close()

	r.URL = u
	switch resp.StatusCode {
	case http.StatusOK:
		r.Public = true
		r.Readable = true
		return r, true
	case http.StatusForbidden, http.StatusUnauthorized:
		r.Public = false
		return r, true
	}
	return r, false
}

// Enumerate checks all generated bucket candidates across AWS, GCS, and Azure.
func Enumerate(ctx context.Context, target string, concurrency int) []Result {
	candidates := generateCandidates(target)
	if concurrency <= 0 {
		concurrency = 20
	}

	type job struct {
		name     string
		provider string
	}
	var jobs []job
	for _, c := range candidates {
		jobs = append(jobs, job{c, "aws"}, job{c, "gcs"}, job{c, "azure"})
	}

	sem := make(chan struct{}, concurrency)
	var mu sync.Mutex
	var results []Result
	var wg sync.WaitGroup

	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(jb job) {
			defer wg.Done()
			defer func() { <-sem }()

			var (
				r  Result
				ok bool
			)
			switch jb.provider {
			case "aws":
				r, ok = probeAWS(ctx, jb.name)
			case "gcs":
				r, ok = probeGCS(ctx, jb.name)
			case "azure":
				r, ok = probeAzure(ctx, jb.name)
			}
			if ok {
				logger.Info("s3enum: FOUND %s [%s] public=%v readable=%v",
					jb.name, jb.provider, r.Public, r.Readable)
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
			}
		}(j)
	}
	wg.Wait()
	return results
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// Scanner implements pipeline.Scanner for cloud storage enumeration.
type Scanner struct {
	Target      string // domain or org name
	Concurrency int
}

func (s *Scanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	results := Enumerate(ctx, s.Target, s.Concurrency)
	var findings []pipeline.Finding

	for _, r := range results {
		sev := pipeline.SevLow
		if r.Readable {
			sev = pipeline.SevHigh
		} else if r.Public {
			sev = pipeline.SevMedium
		}
		title := fmt.Sprintf("Bucket found: %s [%s]", r.Name, r.Provider)
		if r.Readable {
			title = fmt.Sprintf("PUBLIC readable bucket: %s [%s]", r.Name, r.Provider)
		}
		findings = append(findings, pipeline.MakeFinding(
			"active", "bucket", r.URL, sev, title,
			fmt.Sprintf("Public: %v, Readable: %v, Writable: %v", r.Public, r.Readable, r.Writable),
			pipeline.BucketFinding{
				Name:     r.Name,
				Provider: r.Provider,
				Public:   r.Public,
				Readable: r.Readable,
				Writable: r.Writable,
			},
		))
	}
	return findings, nil
}
