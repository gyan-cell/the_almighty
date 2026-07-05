package ai

// AIInsight is a structured insight produced by the AI engine from raw findings.
type AIInsight struct {
	Title           string   `json:"title"`
	ConfidenceScore int      `json:"confidence_score"` // 0-100
	Reasoning       string   `json:"reasoning"`
	Assets          []string `json:"assets"`
	SuggestedTests  []string `json:"suggested_tests"`
	Severity        string   `json:"severity"` // critical/high/medium/low/info
	Category        string   `json:"category"` // secret|idor|hidden_api|misconfig|injection
}

// EndpointVuln maps an endpoint to its specific vulnerabilities and exposed data.
type EndpointVuln struct {
	Endpoint        string   `json:"endpoint"`
	Vulnerabilities []string `json:"vulnerabilities"`
	ExposedData     []string `json:"exposed_data"`
}

// AttackChain describes a correlated multi-step attack path.
type AttackChain struct {
	Title    string   `json:"title"`
	Steps    []string `json:"steps"`    // Step-by-step attack path
	Assets   []string `json:"assets"`   // Involved endpoints/files
	Severity string   `json:"severity"` // critical|high|medium
	Impact   string   `json:"impact"`   // What an attacker could achieve
}

// ExploitPoC is a ready-to-use proof-of-concept for a specific finding.
type ExploitPoC struct {
	Title       string `json:"title"`
	FindingRef  string `json:"finding_ref"` // references the attack chain or nuclei hit
	Tool        string `json:"tool"`        // curl|python|bash|nuclei
	Command     string `json:"command"`     // the actual runnable PoC
	Description string `json:"description"`
	Severity    string `json:"severity"`
}

// OWASPEntry maps a finding to an OWASP Top 10 category.
type OWASPEntry struct {
	Category    string   `json:"category"`     // e.g. "A01:2021 – Broken Access Control"
	FindingRefs []string `json:"finding_refs"` // attack chain titles or observation titles
	CVSSScore   float64  `json:"cvss_score"`
	Remediation string   `json:"remediation"`
}

// ChecklistItem is a structured manual pentest step.
type ChecklistItem struct {
	Priority    int    `json:"priority"`    // 1 = highest
	Category    string `json:"category"`    // auth|injection|logic|exposure|config
	Description string `json:"description"` // what to test
	Target      string `json:"target"`      // specific URL/endpoint to test
	Method      string `json:"method"`      // GET/POST/WebSocket etc.
	Notes       string `json:"notes"`       // payload hints, edge cases
	Done        bool   `json:"done"`        // for frontend tracking
}

// JobAnalysis is the single consolidated AI analysis for an entire scan job.
// It replaces the scattered per-observation writeup approach.
type JobAnalysis struct {
	// AttackChains are the top 3 cross-module attack chains the AI identified.
	AttackChains []AttackChain `json:"attack_chains"`
	// EndpointVulnerabilities explicitly maps endpoints to their specific vulnerabilities.
	EndpointVulnerabilities []EndpointVuln `json:"endpoint_vulnerabilities"`
	// TopTarget is the single highest-priority asset to manually test.
	TopTarget string `json:"top_target"`
	// FalsePositives are finding IDs the AI suspects are false positives.
	FalsePositives []string `json:"false_positives"`
	// KeyInsight is a single sentence summary of the most important finding.
	KeyInsight string `json:"key_insight"`
	// OverallRisk is a 1-10 risk score with justification.
	OverallRisk int `json:"overall_risk"`
	// RiskJustification explains the risk score.
	RiskJustification string `json:"risk_justification"`
	// ExecutiveSummary is a detailed markdown summary.
	ExecutiveSummary string `json:"executive_summary"`
	// ExploitPoCs contains ready-to-run exploit commands for top findings.
	ExploitPoCs []ExploitPoC `json:"exploit_pocs"`
	// OWASPMapping maps findings to OWASP Top 10 categories.
	OWASPMapping []OWASPEntry `json:"owasp_mapping"`
	// ManualChecklist is a prioritized list of manual tests to perform.
	ManualChecklist []ChecklistItem `json:"manual_checklist"`
	// Model is the AI model that produced this analysis.
	Model string `json:"model"`
}
