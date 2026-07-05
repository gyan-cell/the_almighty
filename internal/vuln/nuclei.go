package vuln

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

type Finding struct {
	TemplateID       string   `json:"template_id"`
	Name             string   `json:"name"`
	Severity         string   `json:"severity"`
	URL              string   `json:"url"`
	Matcher          string   `json:"matcher_name,omitempty"`
	ExtractedResults []string `json:"extracted_results,omitempty"` // actual values pulled from the response
	CVEID            string   `json:"cve_id,omitempty"`
	Info             struct {
		Description string   `json:"description,omitempty"`
		Tags        []string `json:"tags,omitempty"`
	} `json:"info"`
}

type nucleiOutput struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string   `json:"name"`
		Severity       string   `json:"severity"`
		Description    string   `json:"description"`
		Tags           []string `json:"tags"`
		Classification struct {
			CVEID []string `json:"cve-id,omitempty"`
		} `json:"classification,omitempty"`
	} `json:"info"`
	MatcherName      string   `json:"matcher-name"`
	URL              string   `json:"matched-at"`
	ExtractedResults []string `json:"extracted-results,omitempty"`
}

var DefaultTags = []string{
	"cve", "exposed", "misconfig", "default-login",
	"takeover", "xss", "sqli", "ssrf", "lfi", "rce",
	"idor", "cors", "open-redirect", "exposure", "token",
}

// Run executes Nuclei with the specified tags.
func Run(ctx context.Context, target string, tags []string) ([]Finding, error) {
	return runNuclei(ctx, target, tags)
}

// RunSmart executes Nuclei with context-aware template selection.
func RunSmart(ctx context.Context, target string, jsFindingTypes []string, fuzzHitPaths []string, aiTags []string) ([]Finding, error) {
	tags := buildSmartTags(jsFindingTypes, fuzzHitPaths, aiTags)
	logger.Info("nuclei: smart tag selection → %v", tags)
	return runNuclei(ctx, target, tags)
}

// buildSmartTags constructs a deduplicated tag list based on finding context.
func buildSmartTags(jsFindingTypes, fuzzHitPaths, aiTags []string) []string {
	tagSet := map[string]bool{
		"cve": true, "misconfig": true, "exposure": true,
	}

	for _, ft := range jsFindingTypes {
		ft = strings.ToLower(ft)
		switch {
		case strings.Contains(ft, "jwt"):
			tagSet["jwt"] = true
			tagSet["token"] = true
		case strings.Contains(ft, "aws"):
			tagSet["cloud"] = true
			tagSet["exposure"] = true
			tagSet["aws"] = true
		case strings.Contains(ft, "firebase"):
			tagSet["firebase"] = true
			tagSet["cloud"] = true
		case strings.Contains(ft, "s3"):
			tagSet["s3"] = true
			tagSet["cloud"] = true
		case strings.Contains(ft, "github"):
			tagSet["token"] = true
			tagSet["exposure"] = true
		case strings.Contains(ft, "stripe"):
			tagSet["token"] = true
			tagSet["exposure"] = true
		case strings.Contains(ft, "endpoint"):
			tagSet["api"] = true
		case strings.Contains(ft, "source_map"):
			tagSet["exposure"] = true
			tagSet["disclosure"] = true
		case strings.Contains(ft, "hardcoded_password") || strings.Contains(ft, "credential"):
			tagSet["default-login"] = true
			tagSet["exposure"] = true
		}
	}

	for _, path := range fuzzHitPaths {
		pathLow := strings.ToLower(path)
		switch {
		case strings.Contains(pathLow, "/admin") || strings.Contains(pathLow, "/administrator"),
			strings.Contains(pathLow, "/panel"), strings.Contains(pathLow, "/manage"):
			tagSet["panel"] = true
			tagSet["admin"] = true
			tagSet["default-login"] = true
		case strings.Contains(pathLow, "/graphql") || strings.Contains(pathLow, "/graphiql"):
			tagSet["graphql"] = true
		case strings.Contains(pathLow, "redirect") || strings.Contains(pathLow, "return") || strings.Contains(pathLow, "next"):
			tagSet["redirect"] = true
			tagSet["open-redirect"] = true
			tagSet["ssrf"] = true
		case strings.Contains(pathLow, "/api/") || strings.Contains(pathLow, "/v1/") || strings.Contains(pathLow, "/v2/"):
			tagSet["api"] = true
			tagSet["exposure"] = true
		case strings.Contains(pathLow, "/.git") || strings.Contains(pathLow, "/.env"):
			tagSet["exposure"] = true
			tagSet["disclosure"] = true
		case strings.Contains(pathLow, "/swagger") || strings.Contains(pathLow, "/openapi"):
			tagSet["exposure"] = true
			tagSet["api"] = true
		case strings.Contains(pathLow, "/actuator") || strings.Contains(pathLow, "/debug"):
			tagSet["exposure"] = true
			tagSet["misconfig"] = true
		case strings.Contains(pathLow, "/login") || strings.Contains(pathLow, "/signin"):
			tagSet["default-login"] = true
			tagSet["brute-force"] = true
		case strings.Contains(pathLow, "cors") || strings.Contains(pathLow, "origin"):
			tagSet["cors"] = true
		}
	}

	for _, t := range aiTags {
		tagSet[strings.ToLower(t)] = true
	}

	for _, t := range []string{"xss", "sqli", "ssrf", "lfi", "takeover", "rce"} {
		tagSet[t] = true
	}

	var tags []string
	for t := range tagSet {
		tags = append(tags, t)
	}
	return tags
}

func runNuclei(ctx context.Context, target string, tags []string) ([]Finding, error) {
	nucleiPath := types.FindBinary("nuclei")
	if nucleiPath == "" {
		return nil, fmt.Errorf("nuclei not found in PATH or ~/go/bin — install from https://github.com/projectdiscovery/nuclei")
	}
	if len(tags) == 0 {
		tags = DefaultTags
	}
	logger.NucleiStart(target, tags)

	args := []string{
		"-target", target,
		"-tags", strings.Join(tags, ","),
		"-jsonl",
		"-silent", "-no-color",
		"-rate-limit", "100",
		"-bulk-size", "25",
		"-concurrency", "25",
		"-timeout", "10",
		"-retries", "1",
	}
	if td := findTemplatesDir(); td != "" {
		logger.Info("nuclei: using templates dir %s", td)
		args = append(args, "-templates", td)
	}

	cmd := exec.CommandContext(ctx, nucleiPath, args...)
	cmd.Env = os.Environ()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting nuclei: %w", err)
	}
	go func() {
		s := bufio.NewScanner(stderr)
		for s.Scan() {
			logger.Info("nuclei: %s", s.Text())
		}
	}()

	var findings []Finding
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var out nucleiOutput
		if err := json.Unmarshal([]byte(line), &out); err != nil {
			continue
		}
		logger.NucleiFinding(out.Info.Severity, out.Info.Name, out.TemplateID, out.URL)
		cveID := ""
		if len(out.Info.Classification.CVEID) > 0 {
			cveID = out.Info.Classification.CVEID[0]
		}
		findings = append(findings, Finding{
			TemplateID:       out.TemplateID,
			Name:             out.Info.Name,
			Severity:         out.Info.Severity,
			URL:              out.URL,
			Matcher:          out.MatcherName,
			ExtractedResults: out.ExtractedResults,
			CVEID:            cveID,
			Info: struct {
				Description string   `json:"description,omitempty"`
				Tags        []string `json:"tags,omitempty"`
			}{Description: out.Info.Description, Tags: out.Info.Tags},
		})
	}
	if err := cmd.Wait(); err != nil && ctx.Err() != nil {
		return findings, ctx.Err()
	}
	logger.Info("nuclei: done, %d findings for %s", len(findings), target)
	return findings, nil
}

func findTemplatesDir() string {
	for _, c := range []string{
		os.ExpandEnv("$HOME/nuclei-templates"),
		"/opt/nuclei-templates",
		"./templates",
	} {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}
