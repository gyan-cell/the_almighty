package priority

import (
	"testing"
	"the_almighty/internal/types"
	"the_almighty/internal/vuln"
)

func TestScore(t *testing.T) {
	info := TargetInfo{
		URL: "https://example.com/admin/login?id=12",
		Subdomain: types.SubdomainPayload{
			StatusCode: 200,
		},
		HasParams:    true,
		HasHighRisk:  true,
		SemgrepCount: 2,
		NucleiFindings: []vuln.Finding{
			{Severity: "high", Name: "CVE-2021-1234"},
			{Severity: "medium", Name: "Exposed Panel"}, // Skipped max due to high
		},
	}

	score := Score(info)
	// Expect:
	// 200 OK -> +10
	// /admin -> +15
	// HasHighRisk -> +25
	// Semgrep > 0 -> +20
	// Nuclei High -> +30
	// Total = 100

	if score.Score != 100 {
		t.Fatalf("Expected score 100, got %d", score.Score)
	}
}

func TestFilterHighPriority(t *testing.T) {
	scores := map[string]types.PriorityScore{
		"http://low.com":  {Score: 10},
		"http://mid.com":  {Score: 29},
		"http://high.com": {Score: 30},
		"http://max.com":  {Score: 100},
	}

	hp := FilterHighPriority(scores, 30)
	if len(hp) != 2 {
		t.Fatalf("Expected 2 high priority targets, got %d", len(hp))
	}
}
