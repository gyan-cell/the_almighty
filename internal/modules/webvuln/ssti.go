package webvuln

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"the_almighty/internal/ai"
	"the_almighty/internal/httpengine"
	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// sstiScanner detects Server-Side Template Injection by injecting math expressions
// and checking if the server evaluates them — e.g. {{7*7}} → 49 in response.
type sstiScanner struct{}

func NewSSTIScanner() Scanner       { return &sstiScanner{} }
func (s *sstiScanner) Name() string { return "ssti" }

// sstiProbe pairs an injected expression with what the server should return if
// the template engine evaluates it.
type sstiProbe struct {
	payload  string
	expected string // what the server returns if vulnerable
	engine   string
}

// Probes use a distinctive product (811*823 = 667453) so the evaluated result is
// vanishingly unlikely to appear by coincidence on a normal page.
var sstiProbes = []sstiProbe{
	{"{{811*823}}", "667453", "jinja2/twig/smarty-v4/pebble"},
	{"{{7*'7'}}", "7777777", "jinja2-strmul"}, // Jinja2 multiplies strings
	{"${811*823}", "667453", "freemarker/spring-el/mako"},
	{"#{811*823}", "667453", "ruby-erb/spring-el"},
	{"<%= 811*823 %>", "667453", "ruby-erb/jsp"},
	{"${\"ssti\"?upper_case}", "SSTI", "freemarker"},
	{"#set($x=811*823)$x", "667453", "velocity"},
	{"{811*823}", "667453", "smarty"},
	{"{{printf \"%d\" (mul 811 823)}}", "667453", "go-template"},
	{"ssti{{811*823}}x", "ssti667453x", "generic-template"},
}

func (s *sstiScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex

	scanInjectable(ctx, endpoints, func(ctx context.Context, endpoint string, pt injPoint) {
		if !timeSurface(pt.Surface) { // SSTI lives in body/query inputs, not headers/path
			return
		}
		probes := append([]sstiProbe(nil), sstiProbes...)
		// AI-assisted SSTI probes for template-engine-specific expressions
		if ai.PayloadAvailable() && paramMatchesClass(pt.Name, "ssti") {
			if base, err := sendInjected(ctx, endpoint, pt, "test"); err == nil && base != nil {
				tech, waf, _ := respTech(base)
				aiLines := aiPayloads(ctx, ai.PayloadContext{
					VulnClass:  "ssti",
					Surface:    pt.Surface,
					Param:      pt.Name,
					URL:        endpoint,
					Reflection: "server-side template injection; math evaluation oracle (811*823=667453)",
					Tech:       tech,
					WAF:        waf,
					Extra:      semanticExtra(pt.Name),
				}, 8)
				for _, line := range filterDestructive(aiLines) {
					probes = append(probes, sstiProbe{payload: line, expected: "667453", engine: "ai-generated"})
				}
			}
		}
		for _, probe := range probes {
			resp, err := sendInjected(ctx, endpoint, pt, probe.payload)
			if err != nil || resp == nil {
				continue
			}
			if hit, evidence := checkSSTIResp(resp, probe); hit {
				mu.Lock()
				findings = append(findings, types.Finding{
					Type:  "ssti",
					Value: endpoint,
					Meta: map[string]any{
						"parameter": pt.Name,
						"surface":   pt.Surface,
						"payload":   probe.payload,
						"expected":  probe.expected,
						"engine":    probe.engine,
						"evidence":  evidence,
						"severity":  "critical",
					},
				})
				mu.Unlock()
				logger.Info("webvuln: SSTI found at %s %s=%s engine=%s", endpoint, pt.Surface, pt.Name, probe.engine)
				return
			}
		}
	})
	return findings
}

func checkSSTIResp(resp *httpengine.Response, probe sstiProbe) (bool, string) {
	if probe.expected == "" {
		return false, "" // no reliable oracle — never flag on non-reflection
	}
	bodyStr := string(resp.Body)

	// Confirmed only if the EVALUATED result is present AND the raw template is
	// NOT — i.e. the engine executed it rather than echoing it back.
	if strings.Contains(bodyStr, probe.expected) && !strings.Contains(bodyStr, probe.payload) {
		// Find context around the match
		idx := strings.Index(bodyStr, probe.expected)
		start := idx - 30
		if start < 0 {
			start = 0
		}
		end := idx + len(probe.expected) + 30
		if end > len(bodyStr) {
			end = len(bodyStr)
		}
		return true, fmt.Sprintf("found %q in: %q", probe.expected, bodyStr[start:end])
	}
	return false, ""
}
