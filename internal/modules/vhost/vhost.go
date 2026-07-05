// Package vhost performs virtual host (vhost) brute-forcing. It sends HTTP
// requests with synthetic Host headers to a target IP and detects when the
// server returns a different response, indicating a separate vhost.
package vhost

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

// Result is a confirmed virtual host.
type Result struct {
	IP     string `json:"ip"`
	VHost  string `json:"vhost"`
	Status int    `json:"status"`
	Length int    `json:"length"`
	Title  string `json:"title,omitempty"`
}

var titleRE = regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)

func extractTitle(body string) string {
	if m := titleRE.FindStringSubmatch(body); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// probe sends an HTTP(S) request to ip with Host: vhost and returns
// status, body hash, content length, and page title.
func probe(ctx context.Context, client *http.Client, scheme, ip, vhost string) (status, length int, hash, title string, err error) {
	url := fmt.Sprintf("%s://%s/", scheme, ip)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, "", "", err
	}
	req.Host = vhost
	req.Header.Set("User-Agent", "Mozilla/5.0 (the-almighty-recon)")
	req.Header.Set("Accept", "text/html,*/*")

	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, "", "", err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	h := sha256.Sum256(body)
	return resp.StatusCode, len(body), fmt.Sprintf("%x", h[:8]), extractTitle(string(body)), nil
}

// Brute discovers virtual hosts on a given IP by comparing responses to a baseline.
// scheme is "http" or "https". wordlist is a list of subdomain labels.
// baseDomain is appended to each label to form the Host header.
func Brute(ctx context.Context, ip, scheme, baseDomain string, wordlist []string, concurrency int) ([]Result, error) {
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Get baseline response using the raw IP as Host
	baseStatus, baseLength, baseHash, _, err := probe(ctx, client, scheme, ip, ip)
	if err != nil {
		return nil, fmt.Errorf("vhost: baseline probe failed: %w", err)
	}
	logger.Info("vhost: baseline %s://%s → %d len=%d hash=%s", scheme, ip, baseStatus, baseLength, baseHash)

	sem := make(chan struct{}, concurrency)
	var mu sync.Mutex
	var results []Result
	var wg sync.WaitGroup

	for _, word := range wordlist {
		select {
		case <-ctx.Done():
			break
		default:
		}
		vhost := strings.ToLower(word) + "." + baseDomain
		wg.Add(1)
		sem <- struct{}{}
		go func(vh string) {
			defer wg.Done()
			defer func() { <-sem }()

			status, length, hash, title, err := probe(ctx, client, scheme, ip, vh)
			if err != nil {
				return
			}
			// Different hash AND not same status+length as baseline → likely real vhost
			if hash == baseHash && status == baseStatus {
				return
			}
			// Filter noise: same length ±5% as baseline → likely same page
			lengthDiff := length - baseLength
			if lengthDiff < 0 {
				lengthDiff = -lengthDiff
			}
			if baseLength > 0 && float64(lengthDiff)/float64(baseLength) < 0.05 && hash == baseHash {
				return
			}
			// Filter 404 responses (unless baseline was also not-404)
			if status == 404 && baseStatus == 404 {
				return
			}

			r := Result{IP: ip, VHost: vh, Status: status, Length: length, Title: title}
			logger.Info("vhost: FOUND %s → %s status=%d len=%d title=%q", ip, vh, status, length, title)
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		}(vhost)
	}
	wg.Wait()
	return results, nil
}

// ─── Default wordlist ─────────────────────────────────────────────────────────

// DefaultWordlist is a compact built-in list for when no external wordlist is provided.
var DefaultWordlist = []string{
	"www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
	"qa", "beta", "app", "portal", "dashboard", "internal", "vpn",
	"cdn", "static", "assets", "media", "img", "images", "docs",
	"blog", "shop", "store", "support", "help", "status", "monitor",
	"metrics", "grafana", "kibana", "jenkins", "ci", "git", "gitlab",
	"github", "jira", "confluence", "wiki", "remote", "webmail",
	"smtp", "pop", "imap", "mx", "ns1", "ns2", "new", "old", "v2",
	"legacy", "backup", "secure", "auth", "login", "sso", "iam",
	"s3", "files", "upload", "download", "mobile", "m", "corp",
	"intranet", "extranet", "crm", "erp", "db", "database", "cache",
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// Scanner implements pipeline.Scanner for vhost brute-forcing.
type Scanner struct {
	IPs         []string
	Domain      string
	Wordlist    []string
	Concurrency int
}

func (s *Scanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	wordlist := s.Wordlist
	if len(wordlist) == 0 {
		wordlist = DefaultWordlist
	}
	concurrency := s.Concurrency
	if concurrency <= 0 {
		concurrency = 30
	}

	var findings []pipeline.Finding
	for _, ip := range s.IPs {
		for _, scheme := range []string{"https", "http"} {
			results, err := Brute(ctx, ip, scheme, s.Domain, wordlist, concurrency)
			if err != nil {
				logger.Warn("vhost: %s %s: %v", scheme, ip, err)
				continue
			}
			for _, r := range results {
				findings = append(findings, pipeline.MakeFinding(
					"active", "vhost", r.VHost, pipeline.SevMedium,
					fmt.Sprintf("VHost: %s on %s (HTTP %d)", r.VHost, r.IP, r.Status),
					fmt.Sprintf("Title: %s | Length: %d", r.Title, r.Length),
					pipeline.VHostFinding{
						IP:     r.IP,
						VHost:  r.VHost,
						Status: r.Status,
						Length: r.Length,
						Title:  r.Title,
					},
				))
			}
		}
	}
	return findings, nil
}
