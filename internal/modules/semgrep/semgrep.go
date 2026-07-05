package semgrep

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"the_almighty/internal/logger"
	"the_almighty/internal/storage"
	"the_almighty/internal/types"
)

// SemgrepFinding is an enhanced finding with line numbers, severity, and context.
type SemgrepFinding struct {
	Type     string `json:"type"`     // rule ID (check_id)
	Value    string `json:"value"`    // matched code snippet
	Path     string `json:"path"`     // file path
	Message  string `json:"message"`  // rule description
	Severity string `json:"severity"` // ERROR|WARNING|INFO
	Line     int    `json:"line"`     // source line number
	RuleID   string `json:"rule_id"`  // full rule ID
	Snippet  string `json:"snippet"`  // code context snippet
}

// semgrepOutput is the full JSON structure returned by semgrep --json.
type semgrepOutput struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		Extra struct {
			Message  string `json:"message"`
			Lines    string `json:"lines"`
			Severity string `json:"severity"`
			Metadata struct {
				Confidence string `json:"confidence"`
				Category   string `json:"category"`
				Impact     string `json:"impact"`
			} `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
	Errors []struct {
		Type    string `json:"type"`
		Message struct {
			Short string `json:"short"`
		} `json:"message"`
	} `json:"errors"`
}

// rulesets defines the semgrep configs to run in order of relevance.
var rulesets = []string{
	"p/javascript",
	"p/secrets",
	"p/owasp-top-ten",
	"p/ci",
	"p/r2c-security-audit",
}

// Run collects all downloaded JS artifacts for jobID, runs Semgrep with
// multiple rulesets, and returns deduplicated, enhanced findings.
func Run(ctx context.Context, jobID string) ([]SemgrepFinding, []string) {
	semgrepPath := types.FindBinary("semgrep")
	if semgrepPath == "" {
		logger.Warn("semgrep: not found in PATH or ~/go/bin — skipping")
		return nil, nil
	}

	artifacts := storage.Global.GetArtifacts(jobID)
	var jsArtifacts []int64

	for _, a := range artifacts {
		ext := strings.ToLower(filepath.Ext(a.Name))
		base := strings.ToLower(filepath.Base(a.Name))
		if ext == ".js" || strings.HasSuffix(base, ".js") {
			jsArtifacts = append(jsArtifacts, a.ID)
		}
	}

	if len(jsArtifacts) == 0 {
		logger.Info("semgrep: no JS artifacts to scan for job %s", jobID)
		return nil, nil
	}

	tmpDir, err := os.MkdirTemp("", "semgrep-run-*")
	if err != nil {
		logger.Warn("semgrep: failed to create tmp dir: %v", err)
		return nil, nil
	}
	defer os.RemoveAll(tmpDir)

	fileCount := 0
	for _, id := range jsArtifacts {
		content, name, err := storage.Global.GetArtifactContent(id)
		if err == nil && len(content) > 0 {
			dest := filepath.Join(tmpDir, sanitizeFilename(name))
			if writeErr := os.WriteFile(dest, content, 0644); writeErr == nil {
				fileCount++
			}
		}
	}

	if fileCount == 0 {
		return nil, nil
	}

	logger.Info("semgrep: scanning %d JS files with %d rulesets", fileCount, len(rulesets))

	args := []string{"scan", "--json", "--no-rewrite-rule-ids", "--quiet"}
	for _, rs := range rulesets {
		args = append(args, "--config="+rs)
	}
	args = append(args, tmpDir)

	cmd := exec.CommandContext(ctx, semgrepPath, args...)
	out, _ := cmd.Output()

	var parsed semgrepOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		logger.Warn("semgrep: failed to parse output: %v", err)
		return nil, nil
	}

	for _, e := range parsed.Errors {
		logger.Warn("semgrep error: %s — %s", e.Type, e.Message.Short)
	}

	seen := map[string]bool{}
	var findings []SemgrepFinding
	var additionalEndpoints []string

	for _, res := range parsed.Results {
		sev := normalizeSeverity(res.Extra.Severity)
		snippet := strings.TrimSpace(res.Extra.Lines)
		if len(snippet) > 200 {
			snippet = snippet[:200] + "…"
		}

		if isEndpointPattern(res.CheckID) {
			if ep := extractEndpointFromSnippet(snippet); ep != "" {
				additionalEndpoints = append(additionalEndpoints, ep)
			}
		}

		key := fmt.Sprintf("%s|%s|%d", res.CheckID, res.Path, res.Start.Line)
		if seen[key] {
			continue
		}
		seen[key] = true

		f := SemgrepFinding{
			Type:     res.CheckID,
			Value:    snippet,
			Path:     res.Path,
			Message:  res.Extra.Message,
			Severity: sev,
			Line:     res.Start.Line,
			RuleID:   res.CheckID,
			Snippet:  snippet,
		}
		findings = append(findings, f)

		logger.Info("semgrep: [%s] %s in %s:%d", sev, shortCheckID(res.CheckID), filepath.Base(res.Path), res.Start.Line)
	}

	logger.Info("semgrep: %d findings across %d files", len(findings), fileCount)
	return findings, dedupeStrings(additionalEndpoints)
}

func normalizeSeverity(s string) string {
	switch strings.ToUpper(s) {
	case "ERROR", "CRITICAL", "HIGH":
		return "ERROR"
	case "WARNING", "WARN", "MEDIUM":
		return "WARNING"
	default:
		return "INFO"
	}
}

func shortCheckID(id string) string {
	parts := strings.Split(id, ".")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return id
}

func isEndpointPattern(checkID string) bool {
	low := strings.ToLower(checkID)
	return strings.Contains(low, "url") ||
		strings.Contains(low, "fetch") ||
		strings.Contains(low, "request") ||
		strings.Contains(low, "axios") ||
		strings.Contains(low, "endpoint")
}

func extractEndpointFromSnippet(snippet string) string {
	for _, line := range strings.Split(snippet, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "/api/") || strings.Contains(line, "/v1/") || strings.Contains(line, "/v2/") {
			start := strings.Index(line, "/")
			if start >= 0 {
				end := start
				for end < len(line) && line[end] != '"' && line[end] != '\'' && line[end] != '`' && line[end] != ' ' {
					end++
				}
				ep := line[start:end]
				if len(ep) > 3 {
					return ep
				}
			}
		}
	}
	return ""
}

func sanitizeFilename(name string) string {
	s := strings.ReplaceAll(name, "/", "_")
	s = strings.ReplaceAll(s, "\\", "_")
	if !strings.HasSuffix(s, ".js") {
		s += ".js"
	}
	return s
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
