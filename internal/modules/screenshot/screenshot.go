// Package screenshot captures full-page screenshots of web targets using
// chromedp (Chrome DevTools Protocol). Falls back gracefully if Chrome is absent.
package screenshot

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chromedp/chromedp"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

// Result holds the output path for a captured screenshot.
type Result struct {
	URL        string `json:"url"`
	OutputPath string `json:"output_path"`
	Error      string `json:"error,omitempty"`
}

// Capture takes a full-page screenshot of targetURL and writes it to outDir.
// Returns the path to the saved PNG file.
func Capture(ctx context.Context, targetURL, outDir string) (string, error) {
	// Create output directory if it doesn't exist
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return "", fmt.Errorf("screenshot: mkdir: %w", err)
	}

	// Derive a safe filename from the URL
	safe := strings.NewReplacer(
		"https://", "", "http://", "",
		"/", "_", ":", "_", "?", "_", "&", "_", "=", "_",
	).Replace(targetURL)
	if len(safe) > 120 {
		safe = safe[:120]
	}
	outPath := filepath.Join(outDir, safe+".png")

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.WindowSize(1280, 900),
		chromedp.UserAgent("Mozilla/5.0 (the-almighty-recon)"),
	)

	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	defer cancelAlloc()

	taskCtx, cancelTask := chromedp.NewContext(allocCtx)
	defer cancelTask()

	taskCtx, cancelTimeout := context.WithTimeout(taskCtx, 30*time.Second)
	defer cancelTimeout()

	var buf []byte
	if err := chromedp.Run(taskCtx,
		chromedp.Navigate(targetURL),
		chromedp.Sleep(2*time.Second),
		chromedp.FullScreenshot(&buf, 85),
	); err != nil {
		return "", fmt.Errorf("screenshot: chromedp: %w", err)
	}

	if err := os.WriteFile(outPath, buf, 0644); err != nil {
		return "", fmt.Errorf("screenshot: write: %w", err)
	}

	logger.Info("screenshot: captured %s → %s (%d bytes)", targetURL, outPath, len(buf))
	return outPath, nil
}

// CaptureAll screenshots all URLs concurrently (max concurrency 3 — Chrome is heavy).
func CaptureAll(ctx context.Context, urls []string, outDir string) []Result {
	sem := make(chan struct{}, 3)
	resultCh := make(chan Result, len(urls))

	for _, u := range urls {
		go func(url string) {
			sem <- struct{}{}
			defer func() { <-sem }()
			path, err := Capture(ctx, url, outDir)
			r := Result{URL: url, OutputPath: path}
			if err != nil {
				r.Error = err.Error()
				logger.Warn("screenshot: %s: %v", url, err)
			}
			resultCh <- r
		}(u)
	}

	results := make([]Result, 0, len(urls))
	for range urls {
		results = append(results, <-resultCh)
	}
	return results
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// Scanner implements pipeline.Scanner for web target screenshots.
type Scanner struct {
	URLs   []string
	OutDir string
}

func (s *Scanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	outDir := s.OutDir
	if outDir == "" {
		outDir = "screenshots"
	}

	results := CaptureAll(ctx, s.URLs, outDir)
	var findings []pipeline.Finding
	for _, r := range results {
		if r.Error != "" {
			continue
		}
		findings = append(findings, pipeline.MakeFinding(
			"active", "screenshot", r.URL, pipeline.SevInfo,
			fmt.Sprintf("Screenshot: %s", r.URL),
			fmt.Sprintf("Saved: %s", r.OutputPath),
			r,
		))
	}
	return findings, nil
}
