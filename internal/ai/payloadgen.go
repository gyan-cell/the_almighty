package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// payloadgen wires a dedicated Ollama endpoint (typically an uncensored, code-
// strong model) into the scanner as a CONTEXT-AWARE payload source. Detection
// stays deterministic Go — this only *supplies* candidate payloads that the
// scanners still confirm with their own oracles (verbatim reflection, error
// signature, time delay). The model is never trusted to decide a finding.
//
// Endpoint/model are configurable so the host is not hard-wired into logic:
//   AI_PAYLOAD_URL    e.g. http://113.201.2.46:11434  (default below)
//   AI_PAYLOAD_MODEL  e.g. qwen2.5-coder:32b          (empty = auto-detect)
//   AI_PAYLOADS=off   disables generation entirely

const defaultPayloadURL = "http://localhost:11434"

var (
	pgOnce   sync.Once
	pgClient *Client
	pgOK     bool
)

func payloadClient() (*Client, bool) {
	pgOnce.Do(func() {
		if strings.EqualFold(os.Getenv("AI_PAYLOADS"), "off") {
			return
		}
		url := os.Getenv("AI_PAYLOAD_URL")
		if url == "" {
			url = defaultPayloadURL
		}
		// Construct directly so model auto-detection runs against THIS host,
		// not the default localhost analysis endpoint.
		c := &Client{
			baseURL: url,
			http:    &http.Client{Timeout: 90 * time.Second},
		}
		c.model = os.Getenv("AI_PAYLOAD_MODEL")
		if c.model == "" {
			c.model = c.detectPayloadModel()
		}
		if !c.IsAvailable() {
			return
		}
		pgClient, pgOK = c, true
	})
	return pgClient, pgOK
}

// payloadModelPriority prefers the largest local, code-strong, uncensored-
// friendly models for payload crafting. Embedding and ":cloud" models are
// skipped (embeddings can't chat; cloud models need credits/auth).
var payloadModelPriority = []string{
	"qwen3:32b", "qwen2.5:32b", "qwen2.5-coder:32b",
	"qwen3:14b", "qwen2.5:14b", "qwen2.5-coder:14b",
	"deepseek-coder-v2", "qwen3:8b", "qwen2.5-coder:7b",
	"qwen2.5:7b", "llama3.1:8b", "llama3:8b", "mistral",
}

func (c *Client) detectPayloadModel() string {
	models := c.ListInstalledModels()
	usable := func(name string) bool {
		l := strings.ToLower(name)
		return !strings.Contains(l, "embed") && !strings.HasSuffix(l, ":cloud")
	}
	for _, pref := range payloadModelPriority {
		for _, m := range models {
			if usable(m) && strings.HasPrefix(strings.ToLower(m), strings.ToLower(pref)) {
				return m
			}
		}
	}
	// fall back to first usable installed model
	for _, m := range models {
		if usable(m) {
			return m
		}
	}
	return "mistral"
}

// PayloadContext is everything the model needs to craft payloads that fit the
// exact injection point — the difference between a generic wordlist and a
// payload that actually breaks out of THIS context past THIS WAF.
type PayloadContext struct {
	VulnClass  string   // xss, sqli, ssti, cmdi, lfi, ssrf, nosqli, crlf, xxe
	Surface    string   // query | form | json | header | path
	Param      string   // parameter / field name
	URL        string   // target endpoint
	Reflection string   // how/where input appears (e.g. "inside double-quoted HTML attribute", "inside <script>", "MySQL error", "reflected raw in JSON")
	Tech       []string // server / framework / language fingerprints
	WAF        string   // detected WAF, if any
	CSP        string   // Content-Security-Policy header, if any
	Extra      string   // any extra hint (DB engine, template engine, OS)
}

// PayloadAvailable reports whether the payload model is reachable. Cached.
func PayloadAvailable() bool { _, ok := payloadClient(); return ok }

// PayloadModel returns the active payload model name (or "" if unavailable).
func PayloadModel() string {
	if c, ok := payloadClient(); ok {
		return c.model
	}
	return ""
}

// GenPayloads asks the model for up to n context-aware payloads. Returns raw
// payload strings ready to inject verbatim. Errors (host down, timeout) return
// nil so callers transparently fall back to built-in payloads.
func GenPayloads(ctx context.Context, pc PayloadContext, n int) []string {
	c, ok := payloadClient()
	if !ok {
		return nil
	}
	if n <= 0 {
		n = 12
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	out, err := c.generatePayloads(cctx, buildPayloadPrompt(pc, n))
	if err != nil {
		return nil
	}
	return parsePayloads(out, n)
}

// buildPayloadPrompt is deliberately direct and discreet: authorized-pentest
// framing, output-only contract, no moralizing, no markdown. Tuned so an
// uncensored code model returns clean injectable lines.
func buildPayloadPrompt(pc PayloadContext, n int) string {
	var b strings.Builder
	b.WriteString("Authorized penetration test. Generate attack payloads. ")
	b.WriteString("Output ONLY raw payloads, one per line. No numbering, no markdown, no commentary, no explanation.\n\n")
	fmt.Fprintf(&b, "Vulnerability class: %s\n", pc.VulnClass)
	fmt.Fprintf(&b, "Injection surface: %s parameter %q at %s\n", pc.Surface, pc.Param, pc.URL)
	if pc.Reflection != "" {
		fmt.Fprintf(&b, "Reflection/sink context: %s\n", pc.Reflection)
	}
	if len(pc.Tech) > 0 {
		fmt.Fprintf(&b, "Target stack: %s\n", strings.Join(pc.Tech, ", "))
	}
	if pc.WAF != "" {
		fmt.Fprintf(&b, "WAF to bypass: %s\n", pc.WAF)
	}
	if pc.CSP != "" {
		fmt.Fprintf(&b, "CSP to bypass: %s\n", pc.CSP)
	}
	if pc.Extra != "" {
		fmt.Fprintf(&b, "Notes: %s\n", pc.Extra)
	}
	b.WriteString("\nRules:\n")
	fmt.Fprintf(&b, "- Produce exactly %d payloads, each on its own line.\n", n)
	b.WriteString("- Each payload must break out of the stated context and trigger the vulnerability.\n")
	b.WriteString("- Tailor encoding/obfuscation to evade the stated WAF/CSP.\n")
	b.WriteString("- Mix techniques: direct, encoded, case/comment obfuscation, alternate syntax.\n")
	b.WriteString("- NON-DESTRUCTIVE ONLY: no DROP/DELETE/TRUNCATE/UPDATE/INSERT, no file writes, no destructive shell commands.\n")
	b.WriteString("- No placeholders like PAYLOAD or example.com unless required by the class.\n")
	b.WriteString("- Return payloads only.\n")
	return b.String()
}

// generatePayloads runs a single non-streaming completion with higher
// temperature than analysis (variety matters for payloads) and strips any
// <think> reasoning block from reasoning models.
func (c *Client) generatePayloads(ctx context.Context, prompt string) (string, error) {
	// Payloads need a DIRECT answer, not chain-of-thought. Thinking models
	// (qwen3, deepseek-r1) otherwise spend the whole token budget reasoning and
	// return an empty response — so disable thinking explicitly.
	req := c.buildRequest("/no_think\n"+prompt, true)
	no := false
	req.Think = &no
	req.Options.Temp = 0.8
	req.Options.TopP = 0.95
	req.Options.NumPredict = 2048

	body, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/generate", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("ollama payloadgen: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("ollama payloadgen HTTP %d: %s", resp.StatusCode, string(b))
	}
	var out bytes.Buffer
	dec := json.NewDecoder(resp.Body)
	for {
		var line ollamaResponse
		if err := dec.Decode(&line); err != nil {
			break
		}
		out.WriteString(line.Response)
		if line.Done {
			break
		}
	}
	return out.String(), nil
}

// parsePayloads turns raw model output into clean payload lines: strips think
// blocks, markdown fences, list numbering and obvious prose; dedupes; caps at n.
func parsePayloads(raw string, n int) []string {
	raw = stripThink(raw)
	seen := map[string]bool{}
	var out []string
	for _, ln := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(ln)
		if s == "" || strings.HasPrefix(s, "```") {
			continue
		}
		// strip leading list markers: "1. ", "- ", "* ", "1) "
		s = trimListMarker(s)
		s = strings.TrimSpace(s)
		// strip markdown inline-code wrapping: `payload`
		if len(s) >= 2 && strings.HasPrefix(s, "`") && strings.HasSuffix(s, "`") {
			s = strings.TrimSpace(s[1 : len(s)-1])
		}
		if s == "" || len(s) > 2048 {
			continue
		}
		// drop obvious prose lines (no injection-ish chars and looks like a sentence)
		if looksLikeProse(s) {
			continue
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= n {
			break
		}
	}
	return out
}

func trimListMarker(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '-' || s[i] == '*' || s[i] == '\t') {
		i++
	}
	// numbered: digits followed by . or )
	j := i
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	if j > i && j < len(s) && (s[j] == '.' || s[j] == ')') {
		return s[j+1:]
	}
	return s[i:]
}

var injectyChars = "<>'\"();{}$|&`/\\=%#:[]*"

func looksLikeProse(s string) bool {
	if strings.ContainsAny(s, injectyChars) {
		return false
	}
	// no special chars + multiple words + ends like a sentence → prose
	if strings.Count(s, " ") >= 3 {
		return true
	}
	return false
}

func stripThink(s string) string {
	for {
		i := strings.Index(s, "<think>")
		if i < 0 {
			break
		}
		j := strings.Index(s, "</think>")
		if j < 0 || j < i {
			s = s[:i]
			break
		}
		s = s[:i] + s[j+len("</think>"):]
	}
	return s
}
