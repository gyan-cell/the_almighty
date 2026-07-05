package priority

import (
	"strings"
	"the_almighty/internal/types"
	"the_almighty/internal/vuln"
)

type TargetInfo struct {
	URL            string
	Subdomain      types.SubdomainPayload
	HasParams      bool
	HasHighRisk    bool
	SemgrepCount   int
	NucleiFindings []vuln.Finding
}

func Score(t TargetInfo) types.PriorityScore {
	score := 0
	var reasons []string

	// Status codes
	if t.Subdomain.StatusCode == 200 {
		score += 10
		reasons = append(reasons, "Active status code (200)")
	}

	// Paths
	uLower := strings.ToLower(t.URL)
	sensitivePaths := []string{"admin", "api", "auth", "internal"}
	for _, p := range sensitivePaths {
		if strings.Contains(uLower, p) {
			score += 15
			reasons = append(reasons, "Sensitive path detected: "+p)
		}
	}

	// Params
	if t.HasHighRisk {
		score += 25
		reasons = append(reasons, "High risk parameters present")
	} else if t.HasParams {
		score += 5
		reasons = append(reasons, "Parameters present")
	}

	// Semgrep
	if t.SemgrepCount > 0 {
		score += 20
		reasons = append(reasons, "Static analysis flagged vulnerabilities")
	}

	// Nuclei
	for _, f := range t.NucleiFindings {
		if f.Severity == "high" || f.Severity == "critical" {
			score += 30
			reasons = append(reasons, "Critical/High Nuclei severity")
			break
		} else if f.Severity == "medium" {
			score += 10
			reasons = append(reasons, "Medium Nuclei severity")
		}
	}

	return types.PriorityScore{
		Score:   score,
		Reasons: reasons,
	}
}

func FilterHighPriority(scores map[string]types.PriorityScore, threshold int) []string {
	var hp []string
	for u, sc := range scores {
		if sc.Score >= threshold {
			hp = append(hp, u)
		}
	}
	return hp
}
