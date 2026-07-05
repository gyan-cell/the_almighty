package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"the_almighty/internal/ai"
	"the_almighty/internal/storage"
	"the_almighty/internal/types"
)

func TestHandleJobAnalysis_ConcurrencyAndDecoupling(t *testing.T) {
	// Set up SQLite store
	dbPath := "test_web.db"
	defer os.Remove(dbPath)

	if err := storage.Initialize(dbPath); err != nil {
		t.Fatalf("Failed to initialize storage: %v", err)
	}
	defer storage.Close()

	// Seed a test job record
	jobID := "j-test-concurrency"
	target := "example.com"
	storage.Global.Create(types.Job{
		ID:     jobID,
		Target: target,
		Type:   "recon_pipeline",
	})

	// Start a mock Ollama server that simulates deep VAPT analysis delay
	callCount := 0
	var callMu sync.Mutex

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"models": [{"name": "mistral"}]}`))
		case "/api/generate":
			callMu.Lock()
			callCount++
			callMu.Unlock()

			// Sleep to simulate a long analysis query
			time.Sleep(300 * time.Millisecond)

			w.Header().Set("Content-Type", "application/json")
			// Return a JSON structure matching JobAnalysis
			analysisJSON := `{
				"overall_risk": 7,
				"risk_justification": "Mocked test risk score",
				"top_target": "https://example.com",
				"key_insight": "Test insight key",
				"executive_summary": "Test executive summary markdown writeup."
			}`
			// Stream response line by line as Ollama does
			respLine := map[string]interface{}{
				"response": analysisJSON,
				"done":     true,
			}
			b, _ := json.Marshal(respLine)
			w.Write(b)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	// Override AI default client settings
	ai.SetOllama(ts.URL, "mistral")

	// Trigger multiple concurrent requests to handleJobAnalysis for the same jobID
	var wg sync.WaitGroup
	numRequests := 3
	results := make([]string, numRequests)
	errs := make([]error, numRequests)
	startChan := make(chan struct{})

	for i := 0; i < numRequests; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startChan // wait for the start signal to ensure perfect overlap
			req := httptest.NewRequest("GET", fmt.Sprintf("/api/job-analysis?job_id=%s", jobID), nil)
			w := httptest.NewRecorder()

			handleJobAnalysis(w, req)

			resp := w.Result()
			if resp.StatusCode != http.StatusOK {
				errs[idx] = fmt.Errorf("unexpected status code: %d", resp.StatusCode)
				return
			}
			var analysis map[string]interface{}
			if err := json.NewDecoder(resp.Body).Decode(&analysis); err != nil {
				errs[idx] = fmt.Errorf("failed to decode response body: %w", err)
				return
			}
			results[idx] = fmt.Sprintf("%v", analysis["key_insight"])
		}(i)
	}

	close(startChan) // Release all goroutines at once
	wg.Wait()

	// Check if any errors occurred
	for idx, err := range errs {
		if err != nil {
			t.Errorf("Request %d failed: %v", idx, err)
		}
	}

	// Verify all concurrent requests received the same key insight
	for idx, res := range results {
		if res != "Test insight key" {
			t.Errorf("Request %d expected key_insight 'Test insight key', got: %s", idx, res)
		}
	}

	// Crucial assertion: ensure Ollama `/api/generate` was called exactly twice (once for consolidated analysis and once for manual checklist SuggestManualTests),
	// proving that the coordinated waiter pattern successfully deduplicated the concurrent queries!
	callMu.Lock()
	finalCallCount := callCount
	callMu.Unlock()

	if finalCallCount != 2 {
		t.Errorf("Expected Ollama /api/generate to be called exactly 2 times (analysis + checklist), but was called %d times", finalCallCount)
	}
}

func TestHandleJobAnalysis_RequestCancellationDecoupling(t *testing.T) {
	// Set up SQLite store
	dbPath := "test_web_decouple.db"
	defer os.Remove(dbPath)

	if err := storage.Initialize(dbPath); err != nil {
		t.Fatalf("Failed to initialize storage: %v", err)
	}
	defer storage.Close()

	// Seed a test job record
	jobID := "j-test-decouple"
	target := "example.com"
	storage.Global.Create(types.Job{
		ID:     jobID,
		Target: target,
		Type:   "recon_pipeline",
	})

	// Start mock Ollama server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"models": [{"name": "mistral"}]}`))
		case "/api/generate":
			time.Sleep(200 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			analysisJSON := `{"overall_risk": 5, "key_insight": "Decoupled insight key", "executive_summary": "Summary"}`
			respLine := map[string]interface{}{"response": analysisJSON, "done": true}
			b, _ := json.Marshal(respLine)
			w.Write(b)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	// Override AI default client settings
	ai.SetOllama(ts.URL, "mistral")

	// Trigger a request and cancel its context early to simulate a user browser refresh / timeout
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", fmt.Sprintf("/api/job-analysis?job_id=%s&regen=1", jobID), nil).WithContext(ctx)
	w := httptest.NewRecorder()

	// Start a goroutine that will cancel the context after 50ms (before the mock Ollama completes at 200ms)
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	handleJobAnalysis(w, req)

	// Wait for the background job to completely finish (mock Ollama completes at 200ms)
	time.Sleep(300 * time.Millisecond)

	// Verify that the AI analysis was successfully generated and saved to the database as an artifact,
	// even though the initial request was cancelled!
	arts := storage.Global.GetArtifacts(jobID)
	found := false
	for _, a := range arts {
		if a.Name == "ai_analysis.json" {
			found = true
			content, _, err := storage.Global.GetArtifactContent(a.ID)
			if err != nil {
				t.Fatalf("Failed to read artifact content: %v", err)
			}
			var analysis map[string]interface{}
			if err := json.Unmarshal(content, &analysis); err != nil {
				t.Fatalf("Failed to parse saved artifact content: %v", err)
			}
			if analysis["key_insight"] != "Decoupled insight key" {
				t.Errorf("Expected saved key_insight 'Decoupled insight key', got: %s", analysis["key_insight"])
			}
		}
	}

	if !found {
		t.Error("Expected ai_analysis.json artifact to be created, but it was missing!")
	}
}
