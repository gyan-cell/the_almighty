package webvuln

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/httpengine"
	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// cmdiScanner detects OS Command Injection (OWASP A03, CWE-78) via two methods:
//  1. Output-based — inject `echo <random-marker>` and confirm the marker appears
//     in the response WITHOUT the literal command text (proves the shell ran it).
//  2. Time-based blind — inject `sleep 5`, double-confirmed against a benign
//     baseline to rule out a naturally slow endpoint.
type cmdiScanner struct{}

func NewCmdInjectionScanner() Scanner { return &cmdiScanner{} }
func (s *cmdiScanner) Name() string   { return "cmdi" }

// cmdiEchoSeparators wrap an `echo` command in shell-metacharacter contexts.
// %s is replaced by the echo command.
var cmdiEchoSeparators = []string{
	";%s", "|%s", "||%s", "&&%s", "&%s",
	"`%s`", "$(%s)", "\n%s", "'%s'", "\"%s\"", ";%s;",
}

// cmdiTimeSeparators wrap a blocking `sleep` command for blind detection.
var cmdiTimeSeparators = []string{
	";%s", "|%s", "||%s", "&&%s", "`%s`", "$(%s)", "\n%s",
}

func (s *cmdiScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex

	report := func(f types.Finding) {
		mu.Lock()
		findings = append(findings, f)
		mu.Unlock()
	}

	// ── Output-based across ALL injection surfaces (deterministic, low FP) ──
	scanInjectable(ctx, endpoints, func(ctx context.Context, endpoint string, pt injPoint) {
		marker := cmdiMarker()
		echoCmd := "echo " + marker
		for _, sep := range cmdiEchoSeparators {
			payload := fmt.Sprintf(sep, echoCmd)
			resp, err := sendInjected(ctx, endpoint, pt, payload)
			if err != nil || resp == nil {
				continue
			}
			if cmdiEchoExecutedResp(resp, marker) {
				report(types.Finding{
					Type:  "cmdi",
					Value: endpoint,
					Meta: map[string]any{
						"parameter": pt.Name,
						"surface":   pt.Surface,
						"payload":   payload,
						"type":      "output-based",
						"marker":    marker,
						"note":      "command output reflected — remote code execution",
					},
				})
				logger.Info("webvuln: Command Injection(output) at %s %s=%s", endpoint, pt.Surface, pt.Name)
				return
			}
		}
	})

	// ── Time-based blind (double-confirmed) across query/form/json surfaces ──
	scanInjectable(ctx, endpoints, func(ctx context.Context, endpoint string, p injPoint) {
		if !timeSurface(p.Surface) {
			return
		}
		for _, sep := range cmdiTimeSeparators {
			payload := fmt.Sprintf(sep, "sleep 5")
			if timeConfirmedInject(ctx, endpoint, p, "1", payload, 5*time.Second) {
				report(types.Finding{
					Type:  "cmdi",
					Value: endpoint,
					Meta: map[string]any{
						"parameter": p.Name,
						"surface":   p.Surface,
						"payload":   payload,
						"type":      "time-based-blind",
						"note":      "blind RCE confirmed via response delay",
					},
				})
				logger.Info("webvuln: Command Injection(time-blind) at %s %s=%s", endpoint, p.Surface, p.Name)
				return
			}
		}
	})

	return findings
}

// cmdiMarker returns a random token unlikely to occur naturally in a response.
func cmdiMarker() string {
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	for i := range b {
		b[i] = charset[rand.Intn(len(charset))]
	}
	return "CMDi" + string(b)
}

// cmdiEchoExecutedResp reports true only if the marker appears WITHOUT the
// literal `echo <marker>` text — proving the shell executed echo rather than the
// server reflecting the raw input value back.
func cmdiEchoExecutedResp(resp *httpengine.Response, marker string) bool {
	bodyStr := string(resp.Body)
	if !strings.Contains(bodyStr, marker) {
		return false
	}
	// Raw "echo <marker>" reflected back = plain input reflection, not execution.
	return !strings.Contains(bodyStr, "echo "+marker)
}
