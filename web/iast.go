package web

import (
	"encoding/json"
	"net/http"

	"the_almighty/internal/logger"
	"the_almighty/internal/storage"
	"the_almighty/internal/types"
)

// iastReport is one sink-hit posted by a grey-box IAST agent running on the
// target application (e.g. iast/agent.js). It confirms — server-side — that
// tainted request input reached a dangerous sink, the AcuSensor-style signal a
// black-box scanner cannot produce.
type iastReport struct {
	JobID    string `json:"job_id"`
	Type     string `json:"type"` // command-injection | code-injection | path-traversal | sql-injection
	Sink     string `json:"sink"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Payload  string `json:"payload"`
	Evidence string `json:"evidence"`
}

var iastOWASP = map[string][2]string{
	"command-injection": {"A03:2021-Injection", "CWE-78"},
	"code-injection":    {"A03:2021-Injection", "CWE-94"},
	"path-traversal":    {"A01:2021-Broken-Access-Control", "CWE-22"},
	"sql-injection":     {"A03:2021-Injection", "CWE-89"},
	"deserialization":   {"A08:2021-Software-and-Data-Integrity-Failures", "CWE-502"},
}

func handleIASTReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var rep iastReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil || rep.JobID == "" || rep.Type == "" {
		http.Error(w, "invalid report", http.StatusBadRequest)
		return
	}

	owasp, cwe := "A03:2021-Injection", "CWE-74"
	if m, ok := iastOWASP[rep.Type]; ok {
		owasp, cwe = m[0], m[1]
	}

	value := rep.Sink
	if value == "" {
		value = rep.File
	}

	f := types.Finding{
		Type:  "iast_" + rep.Type,
		Value: value,
		Meta: map[string]any{
			"file":       rep.File,
			"line":       rep.Line,
			"sink":       rep.Sink,
			"payload":    rep.Payload,
			"evidence":   rep.Evidence,
			"severity":   "critical",
			"confidence": "firm",
			"owasp":      owasp,
			"cwe":        cwe,
			"source":     "iast-agent",
			"note":       "grey-box IAST: tainted request input reached a dangerous sink (confirmed server-side)",
		},
	}
	storage.Global.AppendResults(rep.JobID, []types.ModuleResult{{
		Module:   "iast",
		Target:   rep.File,
		Findings: []types.Finding{f},
	}})
	logger.Info("iast: %s sink %q at %s:%d job=%s", rep.Type, rep.Sink, rep.File, rep.Line, rep.JobID)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}
