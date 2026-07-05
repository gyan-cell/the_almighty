package web

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/ai"
	"the_almighty/internal/logger"
	"the_almighty/internal/modules/acunetix"
	"the_almighty/internal/queue"
	"the_almighty/internal/report"
	"the_almighty/internal/storage"
	"the_almighty/internal/types"
	"the_almighty/pkg/models"
)

//go:embed static
var staticFiles embed.FS

func Start(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/jobs", handleJobs)
	mux.HandleFunc("/api/job/", handleJob)
	mux.HandleFunc("/api/logs", handleLogs)
	mux.HandleFunc("/api/artifacts", handleArtifacts)
	mux.HandleFunc("/api/observations", handleObservations)
	mux.HandleFunc("/api/ai-analyze", handleAIAnalyze)
	mux.HandleFunc("/api/report", handleReport)
	mux.HandleFunc("/api/ai-status", handleAIStatus)
	mux.HandleFunc("/api/subdomains/download", handleSubdomainDownload)
	mux.HandleFunc("/api/download-module", handleDownloadModule)
	mux.HandleFunc("/api/js-files", handleJSFiles)
	mux.HandleFunc("/api/js-content", handleJSContent)
	mux.HandleFunc("/api/js-endpoints", handleJSEndpoints)
	mux.HandleFunc("/api/job-analysis", handleJobAnalysis)
	mux.HandleFunc("/api/vapt-checklist", handleVAPTChecklist)
	mux.HandleFunc("/api/vapt-payloads", handleVAPTPayloads)
	// Acunetix integration
	mux.HandleFunc("/api/acunetix/configure", handleAcunetixConfigure)
	mux.HandleFunc("/api/acunetix/status", handleAcunetixStatus)
	mux.HandleFunc("/api/acunetix/scan", handleAcunetixScan)
	mux.HandleFunc("/api/acunetix/profiles", handleAcunetixProfiles)
	// IAST (grey-box agent) collector
	mux.HandleFunc("/api/iast/report", handleIASTReport)
	// SARIF export for CI / code-scanning
	mux.HandleFunc("/api/sarif", handleSARIF)
	// Raw HTTP request/response replay (repeater)
	mux.HandleFunc("/api/replay", handleReplay)
	// Continuous monitoring
	mux.HandleFunc("/api/monitors", handleMonitors)
	mux.HandleFunc("/api/monitors/", handleMonitors)
	// Persistent attack surface graph
	mux.HandleFunc("/api/attack-graph", handleAttackGraph)

	staticFS, err := fs.Sub(staticFiles, "static")
	if err != nil {
		return err
	}
	mux.Handle("/", http.FileServer(http.FS(staticFS)))
	logger.Info("server listening on %s", addr)
	return http.ListenAndServe(addr, requestLogger(cors(mux)))
}

// ── Middleware ────────────────────────────────────────────────────────────────

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/logs" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(rw, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			logger.Info("http %s %s  status=%d  elapsed=%s", r.Method, r.URL.Path, rw.status, time.Since(start).Round(time.Millisecond))
		}
	})
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ── /api/logs  (SSE) ──────────────────────────────────────────────────────────

func handleLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := logger.Subscribe()
	defer logger.Unsubscribe(ch)

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case entry, open := <-ch:
			if !open {
				return
			}
			b, _ := json.Marshal(entry)
			fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
		case <-ticker.C:
			// Send keep-alive comment
			fmt.Fprintf(w, ": keepalive\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

// ── /api/jobs ─────────────────────────────────────────────────────────────────

// secretOptionKeys are job-option keys whose values must never be persisted or
// returned through the API.
var secretOptionKeys = map[string]bool{
	"auth_bearer": true, "auth_cookie": true, "auth_header": true,
	"login_pass": true, "shodan_key": true, "github_token": true,
	"hunter_key": true, "ipinfo_token": true,
}

func redactSecrets(opts map[string]any) map[string]any {
	if opts == nil {
		return nil
	}
	out := make(map[string]any, len(opts))
	for k, v := range opts {
		if secretOptionKeys[k] {
			out[k] = "***redacted***"
		} else {
			out[k] = v
		}
	}
	return out
}

func handleJobs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, storage.Global.All())
	case http.MethodPost:
		var req models.CreateJobRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if msg := req.Validate(); msg != "" {
			http.Error(w, msg, http.StatusBadRequest)
			return
		}
		job := types.Job{
			ID:      req.ID,
			Target:  req.Target,
			Type:    req.Type,
			Options: req.Options,
		}
		// Persist a redacted copy (the worker gets the original via the queue) so
		// auth tokens / passwords never leak back through the API or the DB.
		stored := job
		stored.Options = redactSecrets(req.Options)
		storage.Global.Create(stored)
		logger.Info("job queued  id=%s  target=%s  type=%s", job.ID, job.Target, job.Type)
		select {
		case queue.Jobs <- job:
		default:
			http.Error(w, "queue full", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, stored)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ── /api/job/:id ──────────────────────────────────────────────────────────────

func handleJob(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/job/"), "/")
	if id == "" {
		http.Error(w, "missing job id", http.StatusBadRequest)
		return
	}
	rec, ok := storage.Global.Get(id)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, rec)
}

// ── /api/artifacts ────────────────────────────────────────────────────────────

func handleArtifacts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobID := r.URL.Query().Get("job_id")
	if jobID != "" {
		arts := storage.Global.GetArtifacts(jobID)
		writeJSON(w, arts)
		return
	}

	idStr := r.URL.Query().Get("id")
	if idStr != "" {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			http.Error(w, "invalid id", http.StatusBadRequest)
			return
		}
		content, name, err := storage.Global.GetArtifactContent(id)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(content)
		return
	}
	http.Error(w, "missing job_id or id", http.StatusBadRequest)
}

// ── /api/observations ─────────────────────────────────────────────────────────

func handleObservations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobID := r.URL.Query().Get("job_id")
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}
	obs := storage.Global.GetObservations(jobID)
	if obs == nil {
		obs = []types.Observation{} // return empty array, not null
	}
	writeJSON(w, obs)
}

// ── /api/ai-analyze ───────────────────────────────────────────────────────────
// Supports both regular JSON and SSE streaming (pass ?stream=true).

func handleAIAnalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		JobID  string `json:"job_id"`
		Prompt string `json:"prompt"`
		Web    bool   `json:"web"`
		Stream bool   `json:"stream"`
		Model  string `json:"model"` // optional override
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.JobID == "" && req.Prompt == "" {
		http.Error(w, "missing job_id or prompt", http.StatusBadRequest)
		return
	}

	client := ai.GetClient()
	// Allow per-request model override
	if req.Model != "" && req.Model != client.ModelName() {
		ai.SetModel(req.Model)
		client = ai.GetClient()
	}

	if !client.IsAvailable() {
		writeJSON(w, map[string]string{"error": "Ollama not available. Run: ollama serve", "model": client.ModelName()})
		return
	}

	prompt := req.Prompt
	if req.JobID != "" {
		rec, ok := storage.Global.Get(req.JobID)
		if !ok {
			http.Error(w, "job not found", http.StatusNotFound)
			return
		}
		obs := storage.Global.GetObservations(req.JobID)
		if prompt == "" {
			prompt = buildJobSummaryPrompt(rec, obs)
		} else {
			prompt = buildRAGPrompt(rec, obs, prompt)
		}
	}

	if req.Web && req.Prompt != "" {
		searchQuery := req.Prompt
		if len(searchQuery) > 100 {
			searchQuery = searchQuery[:100]
		}
		webContext, err := ai.SearchWeb(r.Context(), searchQuery, 2)
		if err == nil && webContext != "" {
			prompt += "\n\n" + webContext + "\n\nCRITICAL INSTRUCTION: Read the INTERNET SEARCH RESULTS/SOURCES above to synthesize your answer. Cite the source URLs in your Markdown output."
		} else {
			logger.Error("Web Search Failed: %v", err)
		}
	}

	ctx := r.Context()

	// SSE streaming mode — sends tokens in real-time
	if req.Stream {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming not supported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		fmt.Fprintf(w, "data: {\"model\":%q}\n\n", client.ModelName())
		flusher.Flush()
		// Stream tokens via SSE
		tokenWriter := &sseWriter{w: w, flusher: flusher}
		if err := client.Stream(ctx, prompt, tokenWriter); err != nil {
			fmt.Fprintf(w, "data: {\"error\":%q}\n\n", err.Error())
			flusher.Flush()
		}
		fmt.Fprintf(w, "data: {\"done\":true}\n\n")
		flusher.Flush()
		return
	}

	// Regular JSON mode
	resp, err := client.Ask(ctx, prompt)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]string{"response": resp, "model": client.ModelName()})
}

// sseWriter wraps an http.ResponseWriter for streaming individual tokens as SSE events.
type sseWriter struct {
	w       http.ResponseWriter
	flusher http.Flusher
}

func (s *sseWriter) Write(p []byte) (n int, err error) {
	b, _ := json.Marshal(map[string]string{"token": string(p)})
	fmt.Fprintf(s.w, "data: %s\n\n", b)
	s.flusher.Flush()
	return len(p), nil
}

// ── /api/report ───────────────────────────────────────────────────────────────

func handleReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobID := r.URL.Query().Get("job_id")
	format := r.URL.Query().Get("format") // md|json|html
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}
	if format == "" {
		format = "md"
	}

	rec, ok := storage.Global.Get(jobID)
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}
	obs := storage.Global.GetObservations(jobID)

	var content []byte
	var contentType, filename string

	switch format {
	case "json":
		content = report.GenerateJSON(jobID, rec.Job.Target, obs)
		contentType = "application/json"
		filename = "report.json"
	case "html":
		content = report.GenerateHTML(jobID, rec.Job.Target, obs)
		contentType = "text/html"
		filename = "report.html"
	default:
		content = report.GenerateMarkdown(jobID, rec.Job.Target, obs)
		contentType = "text/markdown"
		filename = "report.md"
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Write(content)
}

// ── /api/ai-status ────────────────────────────────────────────────────────────

func handleAIStatus(w http.ResponseWriter, r *http.Request) {
	client := ai.GetClient()
	models := client.ListInstalledModels()
	if models == nil {
		models = []string{}
	}
	writeJSON(w, map[string]any{
		"available":        client.IsAvailable(),
		"model":            client.ModelName(),
		"models":           models,
		"url":              client.BaseURL(),
		"thinking_mode":    client.IsThinkingModel(),
		"vapt_optimized":   true,
		"payloads_enabled": ai.PayloadAvailable(),
		"payload_model":    ai.PayloadModel(),
	})
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func buildJobSummaryPrompt(rec types.JobRecord, obs []types.Observation) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("You are a senior bug bounty hunter and penetration tester reviewing COMPLETE reconnaissance data for target: %s\n\n", rec.Job.Target))
	sb.WriteString("=== COMPLETE SCAN RESULTS ===\n\n")

	// Dump every module's findings
	for _, r := range rec.Results {
		if len(r.Findings) == 0 {
			continue
		}
		sb.WriteString(fmt.Sprintf("── Module: %s (%d findings) ──\n", strings.ToUpper(r.Module), len(r.Findings)))
		limit := 50
		if len(r.Findings) < limit {
			limit = len(r.Findings)
		}
		for i, f := range r.Findings[:limit] {
			sb.WriteString(fmt.Sprintf("  %d. [%s] %s", i+1, f.Type, f.Value))
			if f.Meta != nil {
				for k, v := range f.Meta {
					sb.WriteString(fmt.Sprintf(" | %s=%v", k, v))
				}
			}
			sb.WriteString("\n")
		}
		if len(r.Findings) > limit {
			sb.WriteString(fmt.Sprintf("  ... and %d more findings\n", len(r.Findings)-limit))
		}
		sb.WriteString("\n")
	}

	// Include observations
	if len(obs) > 0 {
		sb.WriteString("=== OBSERVATIONS (Correlated Findings) ===\n")
		for i, o := range obs {
			sb.WriteString(fmt.Sprintf("%d. [%s|score:%d|conf:%d%%] %s\n", i+1, strings.ToUpper(o.Severity), o.Score, o.Confidence, o.Title))
			sb.WriteString(fmt.Sprintf("   Asset: %s\n", o.Asset))
			sb.WriteString(fmt.Sprintf("   Why: %s\n", o.WhyItMatters))
			for _, e := range o.Evidence {
				sb.WriteString(fmt.Sprintf("   Evidence: [%s] %s = %s\n", e.Source, e.Type, e.Value))
			}
		}
		sb.WriteString("\n")
	}

	sb.WriteString(`=== YOUR ANALYSIS TASKS ===
Analyze ALL of the above data comprehensively. For each module's output:
1. Identify the most critical and exploitable findings
2. Cross-correlate findings across modules (e.g., exposed .git + API keys in JS = source code theft chain)
3. Map out complete attack chains from initial access to impact
4. Identify which findings are false positives vs confirmed vulnerabilities
5. Prioritize the top 5 attack vectors that a real attacker would pursue first
6. Note any interesting defensive gaps (missing security headers + exposed endpoints)
7. Suggest specific manual tests, curl commands, or exploitation steps for each finding
8. Rate the overall security posture (1-10) with justification

Be specific, tactical, and actionable. Think like an attacker.`)
	return sb.String()
}

// ── /api/subdomains/download ──────────────────────────────────────────────────

func handleSubdomainDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobID := r.URL.Query().Get("job_id")
	statusFilter := r.URL.Query().Get("status") // "all", "200", "301", "302", "403", "404", "unreachable"
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}
	if statusFilter == "" {
		statusFilter = "all"
	}

	rec, ok := storage.Global.Get(jobID)
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	var lines []string
	for _, result := range rec.Results {
		if result.Module != "subdomain" {
			continue
		}
		for _, f := range result.Findings {
			if f.Type != "subdomain" {
				continue
			}
			sc := 0
			if f.Meta != nil {
				if v, ok := f.Meta["status_code"].(float64); ok {
					sc = int(v)
				} else if v, ok := f.Meta["status_code"].(int); ok {
					sc = v
				}
			}
			switch statusFilter {
			case "all":
				lines = append(lines, f.Value)
			case "unreachable":
				if sc == 0 {
					lines = append(lines, f.Value)
				}
			default:
				filterCode := 0
				_, _ = fmt.Sscanf(statusFilter, "%d", &filterCode)
				if filterCode > 0 && sc == filterCode {
					lines = append(lines, f.Value)
				}
			}
		}
	}

	filename := fmt.Sprintf("subdomains_%s_%s.txt", rec.Job.Target, statusFilter)
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	for _, line := range lines {
		fmt.Fprintf(w, "%s\n", line)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("writeJSON: %v", err)
	}
}

func buildRAGPrompt(rec types.JobRecord, obs []types.Observation, query string) string {
	var sb strings.Builder
	sb.WriteString("You are an elite Bug Bounty Triager and penetration tester. ")
	sb.WriteString("Answer the user's question using ONLY the reconnaissance data below. Do NOT hallucinate.\n\n")

	// ── Priority 1: Secrets with endpoint context ─────────────────────────────
	var secrets []string
	for _, r := range rec.Results {
		if r.Module != "jsanalyzer" {
			continue
		}
		for _, f := range r.Findings {
			if isCredentialType(f.Type) {
				entry := fmt.Sprintf("[%s] `%s` (in: %s", f.Type, f.Value, f.MetaString("file"))
				if ep, ok := f.Meta["context_endpoint"].(string); ok && ep != "" {
					entry += fmt.Sprintf(", near endpoint: %s", ep)
				}
				entry += ")"
				secrets = append(secrets, entry)
			}
		}
	}
	if len(secrets) > 0 {
		sb.WriteString("## EXPOSED CREDENTIALS\n")
		for _, s := range secrets {
			sb.WriteString("- " + s + "\n")
		}
		sb.WriteString("\n")
	}

	// ── Priority 2: High-confidence observations (AI attack chains first) ─────
	sb.WriteString("## KEY OBSERVATIONS (sorted by risk)\n")
	for i, o := range obs {
		if i >= 20 {
			break
		}
		sb.WriteString(fmt.Sprintf("- [%s|score:%d] %s (asset: %s)\n", strings.ToUpper(o.Severity), o.Score, o.Title, o.Asset))
		for _, e := range o.Evidence {
			if e.SourceEndpoint != "" {
				sb.WriteString(fmt.Sprintf("  → Endpoint context: %s\n", e.SourceEndpoint))
			}
		}
	}
	sb.WriteString("\n")

	// ── Priority 3: Nuclei confirmed findings ─────────────────────────────────
	for _, r := range rec.Results {
		if r.Module == "vuln" || r.Module == "vuln_subdomains" {
			if len(r.Findings) > 0 {
				sb.WriteString("## NUCLEI CONFIRMED VULNERABILITIES\n")
				for i, f := range r.Findings {
					if i >= 15 {
						break
					}
					sb.WriteString(fmt.Sprintf("- [%s] %s at %s\n", f.Type, f.Value, f.MetaString("url")))
				}
				sb.WriteString("\n")
			}
		}
	}

	// ── Priority 4: RAG — semantically ranked raw findings for the query ──────
	var docs []ai.Document
	for _, o := range obs {
		ev := ""
		for _, e := range o.Evidence {
			ev += fmt.Sprintf("[%s] %s ", e.Source, e.Value)
			if e.SourceEndpoint != "" {
				ev += fmt.Sprintf("endpoint=%s ", e.SourceEndpoint)
			}
		}
		docs = append(docs, ai.Document{
			ID:      o.ID,
			Content: fmt.Sprintf("%s %s %s", o.Title, o.WhyItMatters, ev),
			Source:  "observation",
		})
	}
	for _, r := range rec.Results {
		for _, f := range r.Findings {
			metaBytes, _ := json.Marshal(f.Meta)
			docs = append(docs, ai.Document{
				ID:      f.Value,
				Content: fmt.Sprintf("type=%s value=%s meta=%s", f.Type, f.Value, string(metaBytes)),
				Source:  r.Module,
			})
		}
	}
	ranked := ai.Retrieve(query, docs, 60)
	if len(ranked) > 0 {
		sb.WriteString("## RELEVANT RAW FINDINGS\n")
		for i, d := range ranked {
			sb.WriteString(fmt.Sprintf("%d. [%s] %s\n", i+1, d.Source, d.Content))
		}
		sb.WriteString("\n")
	}

	sb.WriteString("---\n**User Query:** " + query + "\n\n")
	sb.WriteString("Respond using GitHub Flavored Markdown. Be specific and tactical. Reference exact URLs, file names, and credentials from the data above.")
	return sb.String()
}

// isCredentialType returns true if a finding type is a secret/credential.
func isCredentialType(t string) bool {
	credTypes := map[string]bool{
		"aws_access_key": true, "aws_secret_key": true, "aws_session_token": true,
		"google_api_key": true, "github_token": true, "github_token_classic": true,
		"stripe_live_key": true, "stripe_publishable_key": true,
		"twilio_auth_token": true, "slack_token": true, "slack_webhook": true,
		"generic_api_key": true, "generic_secret": true, "generic_token": true,
		"hardcoded_password": true, "rsa_private_key": true, "jwt": true,
		"db_connection_string": true, "mantra_credential": true, "mantra_object_key": true,
	}
	return credTypes[t]
}

// ── /api/download-module ───────────────────────────────────────────────────

func handleDownloadModule(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobID := r.URL.Query().Get("job_id")
	module := r.URL.Query().Get("module")
	format := r.URL.Query().Get("format") // default json

	if jobID == "" || module == "" {
		http.Error(w, "missing job_id or module", http.StatusBadRequest)
		return
	}

	rec, ok := storage.Global.Get(jobID)
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	var moduleFindings []types.Finding
	for _, res := range rec.Results {
		if strings.EqualFold(res.Module, module) {
			moduleFindings = append(moduleFindings, res.Findings...)
		}
	}

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s_%s.csv"`, jobID, module))
		// generate simple CSV
		w.Write([]byte("Type,Value,Meta\n"))
		for _, f := range moduleFindings {
			metaStr := "{}"
			if f.Meta != nil {
				if b, err := json.Marshal(f.Meta); err == nil {
					metaStr = string(b)
				}
			}
			metaSafe := strings.ReplaceAll(metaStr, "\"", "\"\"")
			row := fmt.Sprintf("%s,%s,\"%s\"\n", f.Type, f.Value, metaSafe)
			w.Write([]byte(row))
		}
		return
	}

	// Default JSON
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s_%s.json"`, jobID, module))
	_ = json.NewEncoder(w).Encode(moduleFindings)
}

// ── /api/js-files ─────────────────────────────────────────────────────────────

func handleJSFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobID := r.URL.Query().Get("job_id")
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}
	arts := storage.Global.GetArtifacts(jobID)
	type jsFileInfo struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	var jsFiles []jsFileInfo
	for _, a := range arts {
		lower := strings.ToLower(a.Name)
		if strings.HasSuffix(lower, ".js") || strings.Contains(lower, "/js/") {
			jsFiles = append(jsFiles, jsFileInfo{ID: a.ID, Name: a.Name})
		}
	}
	writeJSON(w, jsFiles)
}

// ── /api/js-content ───────────────────────────────────────────────────────────

func handleJSContent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	idStr := r.URL.Query().Get("id")
	jobID := r.URL.Query().Get("job_id")
	if idStr == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	content, name, err := storage.Global.GetArtifactContent(id)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	// Collect findings for this file to annotate
	type findingAnnotation struct {
		Line  int    `json:"line"`
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	var annotations []findingAnnotation

	if jobID != "" {
		rec, ok := storage.Global.Get(jobID)
		if ok {
			for _, res := range rec.Results {
				if res.Module != "jsanalyzer" {
					continue
				}
				for _, f := range res.Findings {
					file, _ := f.Meta["file"].(string)
					if file == "" {
						continue
					}
					// Match by filename fragment
					if strings.Contains(file, name) || strings.Contains(name, file) {
						line := 0
						if v, ok := f.Meta["line"].(float64); ok {
							line = int(v)
						} else if v, ok := f.Meta["line"].(int); ok {
							line = v
						}
						annotations = append(annotations, findingAnnotation{
							Line: line, Type: f.Type, Value: f.Value,
						})
					}
				}
			}
		}
	}

	writeJSON(w, map[string]any{
		"name":     name,
		"content":  string(content),
		"findings": annotations,
		"size":     len(content),
	})
}

// ── /api/js-endpoints ─────────────────────────────────────────────────────────

func handleJSEndpoints(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobID := r.URL.Query().Get("job_id")
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}
	rec, ok := storage.Global.Get(jobID)
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	type endpointInfo struct {
		Endpoint string `json:"endpoint"`
		File     string `json:"file"`
		Line     int    `json:"line"`
		Type     string `json:"type"` // endpoint, katana_endpoint, external_url
	}
	seen := map[string]bool{}
	var endpoints []endpointInfo

	for _, res := range rec.Results {
		if res.Module != "jsanalyzer" && res.Module != "crawler" {
			continue
		}
		for _, f := range res.Findings {
			if f.Type != "endpoint" && f.Type != "katana_endpoint" && f.Type != "external_url" && f.Type != "dev_endpoint" && f.Type != "staging_url" {
				continue
			}
			key := f.Type + "|" + f.Value
			if seen[key] {
				continue
			}
			seen[key] = true
			file, _ := f.Meta["file"].(string)
			line := 0
			if v, ok := f.Meta["line"].(float64); ok {
				line = int(v)
			} else if v, ok := f.Meta["line"].(int); ok {
				line = v
			}
			endpoints = append(endpoints, endpointInfo{
				Endpoint: f.Value,
				File:     file,
				Line:     line,
				Type:     f.Type,
			})
		}
	}
	writeJSON(w, endpoints)
}

var (
	analysisMu         sync.Mutex
	analysisInProgress = make(map[string][]chan struct{})
)

// ── /api/job-analysis ─────────────────────────────────────────────────────────

func handleJobAnalysis(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobID := r.URL.Query().Get("job_id")
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}
	forceRegen := r.URL.Query().Get("regen") == "1"

	// Try to find existing artifact first
	if !forceRegen {
		arts := storage.Global.GetArtifacts(jobID)
		for _, a := range arts {
			if a.Name == "ai_analysis.json" {
				content, _, err := storage.Global.GetArtifactContent(a.ID)
				if err == nil {
					w.Header().Set("Content-Type", "application/json")
					w.Write(content)
					return
				}
			}
		}
	}

	// Coordinated Concurrency Check:
	analysisMu.Lock()
	chans, running := analysisInProgress[jobID]
	if running {
		waitChan := make(chan struct{})
		analysisInProgress[jobID] = append(chans, waitChan)
		analysisMu.Unlock()

		select {
		case <-waitChan:
			// The background analysis finished!
			// Load the newly saved artifact and return it
			arts := storage.Global.GetArtifacts(jobID)
			for _, a := range arts {
				if a.Name == "ai_analysis.json" {
					content, _, err := storage.Global.GetArtifactContent(a.ID)
					if err == nil {
						w.Header().Set("Content-Type", "application/json")
						w.Write(content)
						return
					}
				}
			}
			http.Error(w, "AI analysis failed in background", http.StatusInternalServerError)
			return
		case <-r.Context().Done():
			// Client disconnected, exit gracefully but let background task run
			return
		}
	}

	// Register this jobID as running
	analysisInProgress[jobID] = []chan struct{}{}
	analysisMu.Unlock()

	// Ensure we notify all waiters and clean up when we exit this handler
	defer func() {
		analysisMu.Lock()
		chans := analysisInProgress[jobID]
		delete(analysisInProgress, jobID)
		analysisMu.Unlock()

		// Notify all waiting requests
		for _, ch := range chans {
			close(ch)
		}
	}()

	// Artifact missing or regen requested — build it on-demand from stored data
	client := ai.GetClient()
	if !client.IsAvailable() {
		http.Error(w, "AI not available — Ollama not running", http.StatusServiceUnavailable)
		return
	}

	rec, ok := storage.Global.Get(jobID)
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	// Extract data from stored results
	var secrets []ai.SecretContext
	var nucleiHits []ai.NucleiHit
	var fuzzHits []string
	var endpoints []string
	var obsSummaries []ai.ObsSummary

	for _, res := range rec.Results {
		for _, f := range res.Findings {
			switch res.Module {
			case "jsanalyzer":
				if isCredentialType(f.Type) {
					sc := ai.SecretContext{
						Type:  f.Type,
						Value: f.Value,
						File:  f.MetaString("file"),
					}
					if ep, ok := f.Meta["context_endpoint"].(string); ok {
						sc.Endpoint = ep
					}
					secrets = append(secrets, sc)
				}
				if f.Type == "endpoint" || f.Type == "katana_endpoint" {
					endpoints = append(endpoints, f.Value)
				}
			case "vuln", "vuln_subdomains":
				hit := ai.NucleiHit{
					Description: f.Value,
					URL:         f.MetaString("url"),
					Severity:    f.MetaString("severity"),
					TemplateID:  f.MetaString("template_id"),
				}
				if hit.Severity == "" {
					hit.Severity = f.Type
				}
				if er, ok := f.Meta["extracted_results"].([]interface{}); ok {
					for _, v := range er {
						if s, ok := v.(string); ok {
							hit.ExtractedResults = append(hit.ExtractedResults, s)
						}
					}
				}
				nucleiHits = append(nucleiHits, hit)
			case "fuzz":
				if status, ok := f.Meta["status"].(float64); ok {
					fuzzHits = append(fuzzHits, fmt.Sprintf("%s (HTTP %.0f)", f.Value, status))
				}
			case "apidiscovery":
				if f.Type == "endpoint" || f.Type == "katana_endpoint" {
					endpoints = append(endpoints, f.Value)
				}
			}
		}
	}

	// Get observations
	obs := storage.Global.GetObservations(jobID)
	for i, o := range obs {
		if i >= 50 {
			break
		}
		obsSummaries = append(obsSummaries, ai.ObsSummary{
			Title:    o.Title,
			Asset:    o.Asset,
			Severity: o.Severity,
			Why:      o.WhyItMatters,
		})
	}
	logger.Info("job-analysis: regenerating AI analysis for job %s", jobID)
	// Decouple context from r.Context() to prevent cancellation on client abort/refresh
	aiCtx, cancel := context.WithTimeout(context.Background(), 300*time.Second) // 300s for thinking models (Qwen3)
	defer cancel()

	analysis := ai.AnalyzeJobFindings(aiCtx, rec.Job.Target, obsSummaries, secrets, endpoints, fuzzHits, nucleiHits)
	if analysis == nil {
		http.Error(w, "AI analysis failed — model returned empty response", http.StatusInternalServerError)
		return
	}

	// Post-analysis: generate manual checklist if not already populated
	if len(analysis.ManualChecklist) == 0 {
		if checklist := ai.SuggestManualTests(aiCtx, rec.Job.Target, analysis); checklist != nil {
			analysis.ManualChecklist = checklist
		}
	}

	// Persist for future requests
	if b, err := json.Marshal(analysis); err == nil {
		storage.Global.SaveArtifact(jobID, "ai_analysis.json", b)
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	} else {
		http.Error(w, "failed to marshal analysis", http.StatusInternalServerError)
	}
}

// ── /api/vapt-checklist ───────────────────────────────────────────────────────
// Regenerates the manual pentest checklist for a job on demand.

func handleVAPTChecklist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobID := r.URL.Query().Get("job_id")
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}
	rec, ok := storage.Global.Get(jobID)
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	client := ai.GetClient()
	if !client.IsAvailable() {
		http.Error(w, "AI not available", http.StatusServiceUnavailable)
		return
	}

	// Load cached analysis if available
	var analysis *ai.JobAnalysis
	arts := storage.Global.GetArtifacts(jobID)
	for _, a := range arts {
		if a.Name == "ai_analysis.json" {
			if content, _, err := storage.Global.GetArtifactContent(a.ID); err == nil {
				var ja ai.JobAnalysis
				if json.Unmarshal(content, &ja) == nil {
					analysis = &ja
				}
			}
			break
		}
	}

	ctx := r.Context()
	aiCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()

	checklist := ai.SuggestManualTests(aiCtx, rec.Job.Target, analysis)
	if checklist == nil {
		checklist = []ai.ChecklistItem{}
	}
	writeJSON(w, checklist)
}

// ── /api/vapt-payloads ────────────────────────────────────────────────────────
// Generates context-aware payloads for a specific endpoint and vulnerability type.

func handleVAPTPayloads(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Endpoint  string `json:"endpoint"`
		Parameter string `json:"parameter"`
		VulnType  string `json:"vuln_type"`
		Context   string `json:"context"`
		Target    string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Endpoint == "" || req.VulnType == "" {
		http.Error(w, "missing endpoint or vuln_type", http.StatusBadRequest)
		return
	}

	client := ai.GetClient()
	if !client.IsAvailable() {
		http.Error(w, "AI not available", http.StatusServiceUnavailable)
		return
	}

	ctx := r.Context()
	aiCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	ps := ai.GenerateContextualPayloads(aiCtx, req.Target, req.Endpoint, req.Parameter, req.VulnType, req.Context)
	if ps == nil {
		http.Error(w, "payload generation failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, ps)
}

// ── Acunetix Handlers ─────────────────────────────────────────────────────────

func handleAcunetixConfigure(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		BaseURL string `json:"base_url"`
		APIKey  string `json:"api_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	req.BaseURL = strings.TrimRight(req.BaseURL, "/")
	acunetix.Configure(acunetix.Config{
		BaseURL: req.BaseURL,
		APIKey:  req.APIKey,
	})

	if err := acunetix.Ping(); err != nil {
		writeJSON(w, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"success": true})
}

func handleAcunetixStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	configured := acunetix.IsConfigured()
	var errStr string
	if configured {
		if err := acunetix.Ping(); err != nil {
			errStr = err.Error()
		}
	}
	writeJSON(w, map[string]any{
		"configured": configured,
		"ok":         configured && errStr == "",
		"error":      errStr,
		"base_url":   acunetix.GetConfig().BaseURL,
	})
}

func handleAcunetixProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !acunetix.IsConfigured() {
		http.Error(w, "acunetix not configured", http.StatusBadRequest)
		return
	}
	profiles, err := acunetix.ListScanProfiles()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, profiles)
}

func handleAcunetixScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	scanID := r.URL.Query().Get("scan_id")
	if scanID == "" {
		http.Error(w, "missing scan_id", http.StatusBadRequest)
		return
	}
	status, err := acunetix.GetScanStatus(scanID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"scan_id": scanID, "status": status})
}

// ── Continuous Monitoring ──────────────────────────────────────────────────────

// handleMonitors implements CRUD for the continuous monitoring schedule.
//
//	GET    /api/monitors          → list all monitors
//	POST   /api/monitors          → create monitor (body: {target, job_type, interval_hours})
//	DELETE /api/monitors/{id}     → delete monitor
//	PATCH  /api/monitors/{id}     → toggle active (body: {active: bool})
func handleMonitors(w http.ResponseWriter, r *http.Request) {
	if storage.GlobalMonitors == nil {
		http.Error(w, "monitor store not initialised", http.StatusServiceUnavailable)
		return
	}

	// Parse optional ID from path
	id := int64(0)
	if path := strings.TrimPrefix(r.URL.Path, "/api/monitors/"); path != "" && path != "api/monitors" {
		fmt.Sscanf(path, "%d", &id)
	}

	switch r.Method {
	case http.MethodGet:
		monitors, err := storage.GlobalMonitors.List()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if monitors == nil {
			monitors = []*storage.Monitor{}
		}
		writeJSON(w, monitors)

	case http.MethodPost:
		var body struct {
			Target        string `json:"target"`
			JobType       string `json:"job_type"`
			IntervalHours int    `json:"interval_hours"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if body.Target == "" {
			http.Error(w, "target required", http.StatusBadRequest)
			return
		}
		if body.JobType == "" {
			body.JobType = "bounty_subs"
		}
		if body.IntervalHours <= 0 {
			body.IntervalHours = 24
		}
		m, err := storage.GlobalMonitors.Create(body.Target, body.JobType, body.IntervalHours)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, m)

	case http.MethodDelete:
		if id == 0 {
			http.Error(w, "missing monitor id", http.StatusBadRequest)
			return
		}
		if err := storage.GlobalMonitors.Delete(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"deleted": id})

	case http.MethodPatch:
		if id == 0 {
			http.Error(w, "missing monitor id", http.StatusBadRequest)
			return
		}
		var body struct {
			Active bool `json:"active"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if err := storage.GlobalMonitors.SetActive(id, body.Active); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"id": id, "active": body.Active})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ── Attack Surface Graph ──────────────────────────────────────────────────────

// handleAttackGraph returns the persisted attack surface graph for a domain.
//
//	GET /api/attack-graph?domain=example.com
func handleAttackGraph(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	domain := r.URL.Query().Get("domain")
	if domain == "" {
		http.Error(w, "domain required", http.StatusBadRequest)
		return
	}
	data, err := storage.GraphExport(domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

