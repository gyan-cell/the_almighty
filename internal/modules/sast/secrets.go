package sast

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

// ─── Shannon entropy ──────────────────────────────────────────────────────────

const (
	base64Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	hexChars    = "0123456789abcdefABCDEF"
	minEntropy  = 3.5 // below this, not interesting
)

func shannonEntropy(s, charset string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]float64)
	valid := 0
	for _, c := range s {
		if strings.ContainsRune(charset, c) {
			freq[c]++
			valid++
		}
	}
	if valid == 0 {
		return 0
	}
	var entropy float64
	for _, count := range freq {
		p := count / float64(valid)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// ─── Secret patterns ──────────────────────────────────────────────────────────

type secretPattern struct {
	ID       string
	Name     string
	Re       *regexp.Regexp
	Severity pipeline.Severity
	// minEntropy: if > 0, the captured group must have entropy >= this value
	MinEntropy float64
	Charset    string
}

var secretPatterns = []secretPattern{
	{
		ID:       "SECRET001",
		Name:     "AWS Access Key",
		Re:       regexp.MustCompile(`(?i)(AKIA[0-9A-Z]{16})`),
		Severity: pipeline.SevCritical,
	},
	{
		ID:         "SECRET002",
		Name:       "AWS Secret Key",
		Re:         regexp.MustCompile(`(?i)(aws_secret_access_key|aws_secret)\s*[=:]\s*["']?([0-9a-zA-Z/+]{40})["']?`),
		Severity:   pipeline.SevCritical,
		MinEntropy: 4.0,
		Charset:    base64Chars,
	},
	{
		ID:       "SECRET003",
		Name:     "GitHub Personal Access Token",
		Re:       regexp.MustCompile(`(ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82})`),
		Severity: pipeline.SevCritical,
	},
	{
		ID:       "SECRET004",
		Name:     "OpenAI API Key",
		Re:       regexp.MustCompile(`(sk-[0-9a-zA-Z]{48,})`),
		Severity: pipeline.SevCritical,
	},
	{
		ID:       "SECRET005",
		Name:     "Anthropic API Key",
		Re:       regexp.MustCompile(`(sk-ant-[0-9a-zA-Z\-_]{90,})`),
		Severity: pipeline.SevCritical,
	},
	{
		ID:       "SECRET006",
		Name:     "Slack Token",
		Re:       regexp.MustCompile(`(xox[baprs]-[0-9a-zA-Z\-]{10,})`),
		Severity: pipeline.SevHigh,
	},
	{
		ID:       "SECRET007",
		Name:     "PEM Private Key",
		Re:       regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`),
		Severity: pipeline.SevCritical,
	},
	{
		ID:         "SECRET008",
		Name:       "Hardcoded Password",
		Re:         regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*["']([^"']{8,})["']`),
		Severity:   pipeline.SevHigh,
		MinEntropy: 2.5,
		Charset:    base64Chars,
	},
	{
		ID:         "SECRET009",
		Name:       "Generic API Key Assignment",
		Re:         regexp.MustCompile(`(?i)(api[_-]?key|apikey|secret[_-]?key)\s*[:=]\s*["']([0-9a-zA-Z\-_]{20,})["']`),
		Severity:   pipeline.SevHigh,
		MinEntropy: 3.0,
		Charset:    base64Chars,
	},
	{
		ID:       "SECRET010",
		Name:     "JWT Secret",
		Re:       regexp.MustCompile(`(?i)(jwt[_-]?secret|jwt[_-]?key)\s*[:=]\s*["']([^"']{16,})["']`),
		Severity: pipeline.SevHigh,
	},
	{
		ID:       "SECRET011",
		Name:     "Database Connection String",
		Re:       regexp.MustCompile(`(?i)(postgres|mysql|mongodb|redis)://[^@\s"']+:[^@\s"']+@[^\s"']+`),
		Severity: pipeline.SevCritical,
	},
	{
		ID:         "SECRET012",
		Name:       "Bearer Token",
		Re:         regexp.MustCompile(`(?i)authorization\s*[:=]\s*["']?bearer\s+([0-9a-zA-Z\-._~+/=]{20,})["']?`),
		Severity:   pipeline.SevHigh,
		MinEntropy: 3.5,
		Charset:    base64Chars,
	},
	{
		ID:       "SECRET013",
		Name:     "Google API Key",
		Re:       regexp.MustCompile(`(AIza[0-9A-Za-z\-_]{35})`),
		Severity: pipeline.SevHigh,
	},
	{
		ID:       "SECRET014",
		Name:     "Stripe Secret Key",
		Re:       regexp.MustCompile(`(sk_live_[0-9a-zA-Z]{24,})`),
		Severity: pipeline.SevCritical,
	},
}

// ─── Core scanner ─────────────────────────────────────────────────────────────

// SecretResult is a found secret with context.
type SecretResult struct {
	File        string            `json:"file"`
	Line        int               `json:"line"`
	PatternID   string            `json:"pattern_id"`
	PatternName string            `json:"pattern_name"`
	Match       string            `json:"match"`
	Entropy     float64           `json:"entropy"`
	Severity    pipeline.Severity `json:"severity"`
}

// ScanFileForSecrets scans a single file's content for secrets.
func ScanFileForSecrets(filePath, content string) []SecretResult {
	lines := strings.Split(content, "\n")
	var results []SecretResult

	for lineNum, line := range lines {
		for _, pat := range secretPatterns {
			matches := pat.Re.FindAllStringSubmatch(line, -1)
			for _, m := range matches {
				if len(m) == 0 {
					continue
				}
				match := m[0]
				// Use last capture group as the secret value for entropy check
				secretVal := match
				if len(m) > 1 {
					secretVal = m[len(m)-1]
				}
				// Entropy gate
				if pat.MinEntropy > 0 && pat.Charset != "" {
					ent := shannonEntropy(secretVal, pat.Charset)
					if ent < pat.MinEntropy {
						continue
					}
					results = append(results, SecretResult{
						File:        filePath,
						Line:        lineNum + 1,
						PatternID:   pat.ID,
						PatternName: pat.Name,
						Match:       truncateSecret(match),
						Entropy:     ent,
						Severity:    pat.Severity,
					})
					continue
				}
				results = append(results, SecretResult{
					File:        filePath,
					Line:        lineNum + 1,
					PatternID:   pat.ID,
					PatternName: pat.Name,
					Match:       truncateSecret(match),
					Entropy:     shannonEntropy(secretVal, base64Chars),
					Severity:    pat.Severity,
				})
			}
		}
	}
	return results
}

// truncateSecret masks the middle of a secret for safe logging.
func truncateSecret(s string) string {
	if len(s) <= 12 {
		return s[:3] + "***"
	}
	return s[:6] + "..." + s[len(s)-4:]
}

// ScanDir walks a directory and scans every text file for secrets.
func ScanDirForSecrets(root string) ([]SecretResult, error) {
	skipExt := map[string]bool{
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
		".pdf": true, ".zip": true, ".tar": true, ".gz": true,
		".exe": true, ".bin": true, ".so": true, ".a": true,
	}

	var all []SecretResult
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if skipExt[ext] {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		findings := ScanFileForSecrets(path, string(content))
		all = append(all, findings...)
		return nil
	})
	return all, err
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// SecretScanner implements pipeline.Scanner for secret detection.
type SecretScanner struct {
	Dir string
}

func (s *SecretScanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	results, err := ScanDirForSecrets(s.Dir)
	if err != nil {
		return nil, fmt.Errorf("secret_scanner: %w", err)
	}
	logger.Info("secret_scanner: %d potential secrets in %s", len(results), s.Dir)

	var findings []pipeline.Finding
	for _, r := range results {
		findings = append(findings, pipeline.MakeFinding(
			"sast", "secret", fmt.Sprintf("%s:%d", r.File, r.Line), r.Severity,
			fmt.Sprintf("[%s] %s", r.PatternID, r.PatternName),
			fmt.Sprintf("Match: %s (entropy: %.2f)", r.Match, r.Entropy),
			pipeline.SecretFinding{
				File:    r.File,
				Line:    r.Line,
				Pattern: r.PatternName,
				Match:   r.Match,
				Entropy: r.Entropy,
			},
		))
	}
	return findings, nil
}
