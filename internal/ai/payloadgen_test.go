package ai

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestParsePayloads(t *testing.T) {
	raw := "<think>let me reason about cloudflare bypasses</think>\n" +
		"Here are the payloads:\n" +
		"1. `\"><svg/onload=alert(1)>`\n" +
		"- \"><img src=x onerror=alert(1)>\n" +
		"```\n" +
		"\"><script>alert(1)</script>\n" +
		"```\n" +
		"\"><svg/onload=alert(1)>\n" + // duplicate of #1 after backtick strip
		"this line is plain english prose with no payload\n"

	got := parsePayloads(raw, 12)
	if len(got) == 0 {
		t.Fatal("expected payloads, got none")
	}
	for _, p := range got {
		if strings.HasPrefix(p, "`") || strings.Contains(p, "<think>") || strings.HasPrefix(p, "```") {
			t.Errorf("unclean payload leaked: %q", p)
		}
	}
	// dedupe check
	seen := map[string]bool{}
	for _, p := range got {
		if seen[p] {
			t.Errorf("duplicate payload: %q", p)
		}
		seen[p] = true
	}
	// prose dropped
	for _, p := range got {
		if strings.Contains(p, "plain english prose") {
			t.Errorf("prose not filtered: %q", p)
		}
	}
	if !strings.Contains(strings.Join(got, "\n"), "onload=alert(1)") {
		t.Errorf("expected a real payload in output, got %v", got)
	}
}

// TestLiveGen exercises the real endpoint when AI_PAYLOAD_LIVE=1 is set.
// Skipped by default so CI never depends on the model host.
func TestLiveGen(t *testing.T) {
	if os.Getenv("AI_PAYLOAD_LIVE") != "1" {
		t.Skip("set AI_PAYLOAD_LIVE=1 to run live payload generation test")
	}
	if !PayloadAvailable() {
		t.Skip("payload host unreachable")
	}
	t.Logf("payload model: %s", PayloadModel())
	out := GenPayloads(context.Background(), PayloadContext{
		VulnClass:  "xss",
		Surface:    "query",
		Param:      "q",
		URL:        "https://example.com/search",
		Reflection: "reflected inside a double-quoted HTML attribute value",
		WAF:        "Cloudflare",
	}, 8)
	if len(out) == 0 {
		t.Fatal("no payloads generated")
	}
	for i, p := range out {
		t.Logf("[%d] %s", i, p)
	}
}
