package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"the_almighty/internal/storage"
)

// handleSARIF exports a job's findings as SARIF 2.1.0 — the standard format
// consumed by GitHub code scanning, CI pipelines, and security dashboards.
// GET /api/sarif?job_id=<id>
func handleSARIF(w http.ResponseWriter, r *http.Request) {
	jobID := r.URL.Query().Get("job_id")
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}
	rec, ok := storage.Global.Get(jobID)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	rules := map[string]map[string]any{}
	var results []map[string]any

	for _, mod := range rec.Results {
		for _, f := range mod.Findings {
			sev := metaString(f.Meta, "severity")
			owasp := metaString(f.Meta, "owasp")
			cwe := metaString(f.Meta, "cwe")

			if _, seen := rules[f.Type]; !seen {
				rules[f.Type] = map[string]any{
					"id":               f.Type,
					"name":             f.Type,
					"shortDescription": map[string]any{"text": f.Type},
					"properties": map[string]any{
						"tags":              compact([]string{mod.Module, owasp, cwe}),
						"security-severity": cvssScore(sev),
					},
				}
			}

			msg := metaString(f.Meta, "note")
			if msg == "" {
				msg = f.Type
			}
			results = append(results, map[string]any{
				"ruleId":  f.Type,
				"level":   sarifLevel(sev),
				"message": map[string]any{"text": fmt.Sprintf("%s — %s", msg, f.Value)},
				"locations": []map[string]any{{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": f.Value},
					},
				}},
				"properties": map[string]any{"owasp": owasp, "cwe": cwe, "module": mod.Module},
			})
		}
	}

	ruleList := make([]map[string]any, 0, len(rules))
	for _, rl := range rules {
		ruleList = append(ruleList, rl)
	}

	sarif := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "the_almighty",
					"informationUri": "https://github.com/",
					"rules":          ruleList,
				},
			},
			"results": results,
		}},
	}

	w.Header().Set("Content-Type", "application/sarif+json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.sarif"`, jobID))
	_ = json.NewEncoder(w).Encode(sarif)
}

func metaString(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

// cvssScore maps a severity label to a GitHub security-severity number.
func cvssScore(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "9.5"
	case "high":
		return "8.0"
	case "medium":
		return "5.5"
	case "low":
		return "3.0"
	default:
		return "1.0"
	}
}

func compact(in []string) []string {
	var out []string
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
