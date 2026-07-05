package observation

import (
	"fmt"
	"strings"
)

// Weights for scoring components.
const (
	wSensitiveParam = 15
	wJSSecretHigh   = 30
	wJSSecretMed    = 18
	wJSEndpoint     = 8
	wSemgrepError   = 20
	wSemgrepWarn    = 12
	wSemgrepInfo    = 5
	wNucleiCritical = 50
	wNucleiHigh     = 35
	wNucleiMedium   = 20
	wNucleiLow      = 10
	wNucleiInfo     = 5
	wAdminPath      = 20
	wIDORCandidate  = 18
	wDebugEndpoint  = 15
	wGraphQL        = 12
	wSourceMapFound = 10
)

// highSeverityJSTypes is the set of JS finding types considered high severity.
var highSeverityJSTypes = map[string]bool{
	"aws_access_key": true, "aws_secret_key": true, "aws_session_token": true,
	"stripe_live_key": true, "rsa_private_key": true, "pgp_private_key": true,
	"db_connection_string": true, "hardcoded_password": true, "github_token": true,
	"github_token_classic": true, "mantra_credential": true,
}

// medSeverityJSTypes is the set of JS finding types considered medium severity.
var medSeverityJSTypes = map[string]bool{
	"generic_api_key": true, "generic_secret": true, "generic_token": true,
	"google_api_key": true, "google_oauth": true, "jwt": true,
	"slack_token": true, "twilio_auth_token": true, "mantra_object_key": true,
	"mantra_env_assign": true,
}

// sensitiveParams is the set of parameter names that add scoring weight.
var sensitiveParamSet = map[string]bool{
	"redirect": true, "url": true, "next": true, "return": true, "goto": true,
	"file": true, "path": true, "document": true, "include": true, "page": true,
	"id": true, "user_id": true, "uid": true, "account": true, "order_id": true,
	"query": true, "search": true, "q": true, "keyword": true,
	"debug": true, "test": true, "admin": true, "token": true, "key": true,
	"password": true, "passwd": true, "pwd": true, "secret": true,
	"cmd": true, "exec": true, "command": true, "run": true, "shell": true,
}

// adminPaths is a list of path fragments that indicate admin/sensitive areas.
var adminPaths = []string{
	"/admin", "/administrator", "/_admin", "/manage", "/management",
	"/dashboard", "/console", "/control", "/panel", "/cp", "/.git",
	"/.env", "/debug", "/actuator", "/metrics", "/health", "/status",
	"/swagger", "/graphql", "/graphiql", "/api-docs", "/openapi",
}

// ScoreComponent holds one scoring contribution for transparency.
type ScoreComponent struct {
	Name   string
	Weight int
	Why    string
}

// ScoreEndpoint computes a priority score for a URL given enrichment data.
func ScoreEndpoint(
	url string,
	jsTypes []string,
	params []string,
	semgrepSeverities []string,
	nucleiSeverities []string,
) EndpointScore {
	score := 0
	var reasons []string

	add := func(w int, r string) {
		score += w
		reasons = append(reasons, r)
	}

	urlLow := strings.ToLower(url)

	// JS Findings
	for _, t := range jsTypes {
		if highSeverityJSTypes[t] {
			add(wJSSecretHigh, fmt.Sprintf("high-severity JS finding: %s", t))
		} else if medSeverityJSTypes[t] {
			add(wJSSecretMed, fmt.Sprintf("medium-severity JS finding: %s", t))
		} else if t == "endpoint" || t == "katana_endpoint" {
			add(wJSEndpoint, "JS-discovered endpoint")
		} else if t == "source_map" || t == "sourcemap_source" {
			add(wSourceMapFound, "source map / source file exposure")
		}
	}

	// Parameters
	for _, p := range params {
		pLow := strings.ToLower(p)
		if sensitiveParamSet[pLow] {
			add(wSensitiveParam, fmt.Sprintf("sensitive parameter: %s", p))
		}
	}

	// Semgrep
	for _, sev := range semgrepSeverities {
		switch strings.ToLower(sev) {
		case "error", "high":
			add(wSemgrepError, "semgrep ERROR/HIGH finding")
		case "warning", "medium":
			add(wSemgrepWarn, "semgrep WARNING finding")
		case "info", "low":
			add(wSemgrepInfo, "semgrep INFO finding")
		}
	}

	// Nuclei
	for _, sev := range nucleiSeverities {
		switch strings.ToLower(sev) {
		case "critical":
			add(wNucleiCritical, "nuclei CRITICAL finding")
		case "high":
			add(wNucleiHigh, "nuclei HIGH finding")
		case "medium":
			add(wNucleiMedium, "nuclei MEDIUM finding")
		case "low":
			add(wNucleiLow, "nuclei LOW finding")
		case "info", "informational":
			add(wNucleiInfo, "nuclei INFO finding")
		}
	}

	// Admin/Sensitive Path
	for _, ap := range adminPaths {
		if strings.Contains(urlLow, ap) {
			add(wAdminPath, fmt.Sprintf("admin/sensitive path detected: %s", ap))
			break
		}
	}

	// IDOR candidate: numeric IDs in path
	if hasNumericID(url) {
		add(wIDORCandidate, "numeric ID in path — potential IDOR candidate")
	}

	// Debug / diagnostic endpoint
	if strings.Contains(urlLow, "debug") || strings.Contains(urlLow, "test") ||
		strings.Contains(urlLow, "trace") || strings.Contains(urlLow, "actuator") {
		add(wDebugEndpoint, "debug/diagnostic endpoint")
	}

	// GraphQL
	if strings.Contains(urlLow, "graphql") || strings.Contains(urlLow, "graphiql") {
		add(wGraphQL, "GraphQL endpoint detected")
	}

	return EndpointScore{URL: url, Score: score, Reasons: reasons}
}

// hasNumericID returns true if the URL path contains a segment that looks like
// a real object ID (2+ all-digit characters) and is NOT a version segment like /v1/, /v2/.
func hasNumericID(url string) bool {
	// Strip query string and fragment
	if idx := strings.Index(url, "?"); idx > 0 {
		url = url[:idx]
	}
	if idx := strings.Index(url, "#"); idx > 0 {
		url = url[:idx]
	}
	parts := strings.Split(strings.ToLower(url), "/")
	for i, p := range parts {
		if len(p) == 0 {
			continue
		}
		// Skip version segments: v1, v2, v3, api1, etc.
		if len(p) <= 3 && (p[0] == 'v' || p[0] == 'r') {
			isVersionSuffix := true
			for _, c := range p[1:] {
				if c < '0' || c > '9' {
					isVersionSuffix = false
					break
				}
			}
			if isVersionSuffix {
				continue
			}
		}
		// Skip common non-ID numeric segments
		if p == "0" || p == "1" {
			continue
		}
		// Must be 2+ all-digit characters to be considered an ID
		if len(p) < 2 {
			continue
		}
		allDigit := true
		for _, c := range p {
			if c < '0' || c > '9' {
				allDigit = false
				break
			}
		}
		if allDigit {
			// Additional check: the previous segment shouldn't be a version keyword
			if i > 0 {
				prev := strings.ToLower(parts[i-1])
				if prev == "v1" || prev == "v2" || prev == "v3" || prev == "api" {
					continue
				}
			}
			return true
		}
	}
	return false
}
