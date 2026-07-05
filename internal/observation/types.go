package observation

import (
	"time"
)

// Observation is a high-signal, deduplicated, scored security finding
// combining data from multiple recon modules.
type Observation struct {
	ID            string     `json:"id"`
	JobID         string     `json:"job_id"`
	Title         string     `json:"title"`
	Asset         string     `json:"asset"`
	Evidence      []Evidence `json:"evidence"`
	WhyItMatters  string     `json:"why_it_matters"`
	SuggestedTest string     `json:"suggested_test"`
	Confidence    int        `json:"confidence"` // 0-100
	Score         int        `json:"score"`      // Priority score for ranking
	Severity      string     `json:"severity"`   // critical|high|medium|low|info
	Tags          []string   `json:"tags"`
	AIWriteup     string     `json:"ai_writeup,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// Evidence is a single piece of data backing an Observation.
type Evidence struct {
	Source         string `json:"source"` // jsanalyzer|semgrep|nuclei|crawler|fuzz
	Type           string `json:"type"`
	Value          string `json:"value"`
	File           string `json:"file,omitempty"`
	Line           int    `json:"line,omitempty"`
	SourceEndpoint string `json:"source_endpoint,omitempty"` // API endpoint where this credential/secret was found
	Request        string `json:"request,omitempty"`
	Response       string `json:"response,omitempty"`
}

// EndpointScore holds the computed score for a single endpoint.
type EndpointScore struct {
	URL     string   `json:"url"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
}
