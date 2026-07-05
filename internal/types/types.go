package types

import "time"

type Job struct {
	ID      string         `json:"id"`
	Target  string         `json:"target"`
	Type    string         `json:"type"`
	Options map[string]any `json:"options,omitempty"`
}

type Finding struct {
	Type  string         `json:"type"`
	Value string         `json:"value"`
	Meta  map[string]any `json:"meta,omitempty"`
}

// MetaString is a helper to safely read a string value from Meta.
func (f Finding) MetaString(key string) string {
	if f.Meta == nil {
		return ""
	}
	if v, ok := f.Meta[key].(string); ok {
		return v
	}
	return ""
}

type ModuleResult struct {
	Module   string    `json:"module"`
	Target   string    `json:"target"`
	Findings []Finding `json:"findings"`
}

type JobRecord struct {
	Job          Job            `json:"job"`
	Status       string         `json:"status"`
	Results      []ModuleResult `json:"results"`
	Observations []Observation  `json:"observations,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

type Artifact struct {
	ID        int64     `json:"id"`
	JobID     string    `json:"job_id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type SubdomainPayload struct {
	Subdomain  string `json:"subdomain"`
	IP         string `json:"ip"`
	StatusCode int    `json:"status_code"`
	Scheme     string `json:"scheme"`
}

type PriorityScore struct {
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
}

// Observation is a high-signal, correlated security finding from the observation engine.
type Observation struct {
	ID            string     `json:"id"`
	JobID         string     `json:"job_id"`
	Title         string     `json:"title"`
	Asset         string     `json:"asset"`
	Evidence      []Evidence `json:"evidence"`
	WhyItMatters  string     `json:"why_it_matters"`
	SuggestedTest string     `json:"suggested_test"`
	Confidence    int        `json:"confidence"`
	Score         int        `json:"score"`
	Severity      string     `json:"severity"`
	Tags          []string   `json:"tags"`
	AIWriteup     string     `json:"ai_writeup,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// Evidence backs an Observation with a specific data point.
type Evidence struct {
	Source         string `json:"source"`
	Type           string `json:"type"`
	Value          string `json:"value"`
	File           string `json:"file,omitempty"`
	Line           int    `json:"line,omitempty"`
	SourceEndpoint string `json:"source_endpoint,omitempty"` // API endpoint where this credential was found
	Request        string `json:"request,omitempty"`
	Response       string `json:"response,omitempty"`
}
