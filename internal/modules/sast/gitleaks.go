package sast

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

// GitleaksFinding maps to one item in gitleaks JSON report.
type GitleaksFinding struct {
	RuleID      string `json:"RuleID"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
	Match       string `json:"Match"`
	Secret      string `json:"Secret"`
	Commit      string `json:"Commit,omitempty"`
	Description string `json:"Description"`
	Severity    string `json:"Severity,omitempty"`
}

// RunGitleaks invokes the gitleaks binary against a directory.
// Returns findings parsed from the JSON report.
// If the gitleaks binary is not in PATH, returns nil, nil (graceful skip).
func RunGitleaks(ctx context.Context, dir string) ([]GitleaksFinding, error) {
	gitleaksPath, err := exec.LookPath("gitleaks")
	if err != nil {
		logger.Warn("sast/gitleaks: binary not found in PATH — skipping")
		return nil, nil
	}

	reportFile, err := os.CreateTemp("", "gitleaks-report-*.json")
	if err != nil {
		return nil, fmt.Errorf("gitleaks: tmp report: %w", err)
	}
	reportPath := reportFile.Name()
	reportFile.Close()
	defer os.Remove(reportPath)

	cmd := exec.CommandContext(ctx, gitleaksPath,
		"detect",
		"--source", dir,
		"--report-format", "json",
		"--report-path", reportPath,
		"--no-git",         // scan files directly, not git history
		"--exit-code", "0", // always exit 0 so we can parse the report
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		// gitleaks exits 1 when it finds secrets — that's expected
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() > 1 {
			return nil, fmt.Errorf("gitleaks: %w\n%s", err, stderr.String())
		}
	}

	data, err := os.ReadFile(reportPath)
	if err != nil {
		return nil, fmt.Errorf("gitleaks: read report: %w", err)
	}
	if len(data) == 0 || string(data) == "null" {
		return nil, nil
	}

	var findings []GitleaksFinding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, fmt.Errorf("gitleaks: decode report: %w", err)
	}
	logger.Info("sast/gitleaks: %d findings in %s", len(findings), dir)
	return findings, nil
}

// GitleaksScanner implements pipeline.Scanner.
type GitleaksScanner struct {
	Dir string
}

func (s *GitleaksScanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	findings, err := RunGitleaks(ctx, s.Dir)
	if err != nil {
		return nil, fmt.Errorf("gitleaks_scanner: %w", err)
	}
	var out []pipeline.Finding
	for _, f := range findings {
		sev := pipeline.SevHigh
		if f.RuleID == "generic-api-key" || f.RuleID == "generic-secret" {
			sev = pipeline.SevMedium
		}
		// Mask the secret for safe storage
		masked := f.Secret
		if len(masked) > 8 {
			masked = masked[:4] + "***" + masked[len(masked)-4:]
		}
		out = append(out, pipeline.MakeFinding(
			"sast", "secret", fmt.Sprintf("%s:%d", f.File, f.StartLine), sev,
			fmt.Sprintf("[gitleaks:%s] %s", f.RuleID, f.Description),
			fmt.Sprintf("Match: %s", masked),
			pipeline.SecretFinding{
				File:    f.File,
				Line:    f.StartLine,
				Pattern: f.RuleID,
				Match:   masked,
			},
		))
	}
	return out, nil
}
