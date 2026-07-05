package webvuln

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"the_almighty/internal/httpengine"
)

// ResponseFP is a normalized fingerprint for differential comparison — the
// black-box IAST approximation: infer internal state changes without agents.
type ResponseFP struct {
	Status     int
	BodyLen    int
	BodyHash   string // SHA256 of normalized body (truncated)
	HeaderHash string // key headers that often leak state
}

var wsRe = regexp.MustCompile(`\s+`)

// normalizeBody strips volatile content so diffs reflect logic changes, not timestamps.
func normalizeBody(body string) string {
	s := strings.ToLower(body)
	for _, pat := range []string{
		`\d{4}-\d{2}-\d{2}[t\s]\d{2}:\d{2}:\d{2}`,
		`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`,
		`csrf[_-]?token[=:]["']?[a-z0-9+/=]+`,
	} {
		re := regexp.MustCompile(pat)
		s = re.ReplaceAllString(s, "")
	}
	return wsRe.ReplaceAllString(s, " ")
}

// Fingerprint builds a comparable fingerprint from an HTTP response.
func Fingerprint(resp *httpengine.Response) ResponseFP {
	if resp == nil {
		return ResponseFP{Status: 0, BodyLen: -1}
	}
	body := normalizeBody(string(resp.Body))
	h := sha256.Sum256([]byte(body))
	hdr := strings.ToLower(resp.Get("Content-Type") + "|" + resp.Get("Set-Cookie") + "|" + resp.Get("Location"))
	hh := sha256.Sum256([]byte(hdr))
	return ResponseFP{
		Status:     resp.Status,
		BodyLen:    len(resp.Body),
		BodyHash:   hex.EncodeToString(h[:8]),
		HeaderHash: hex.EncodeToString(hh[:8]),
	}
}

// DiffSignal classifies how two responses differ. Returns signal name and evidence.
func DiffSignal(base, mutated ResponseFP) (signal, evidence string) {
	if base.BodyLen < 0 || mutated.BodyLen < 0 {
		return "", ""
	}
	if base.Status != mutated.Status {
		return "status-change", fmt.Sprintf("%d→%d", base.Status, mutated.Status)
	}
	if base.BodyHash != mutated.BodyHash {
		larger := max(base.BodyLen, mutated.BodyLen)
		if larger > 0 {
			pct := float64(abs(base.BodyLen-mutated.BodyLen)) / float64(larger) * 100
			if pct > 15 {
				return "body-diff", fmt.Sprintf("body length delta %.0f%%", pct)
			}
		}
		return "content-diff", "normalized body hash changed"
	}
	if base.HeaderHash != mutated.HeaderHash {
		return "header-diff", "response headers changed"
	}
	return "", ""
}

// DiffResponses compares two raw responses using normalized fingerprints.
func DiffResponses(base, mutated *httpengine.Response) (signal, evidence string) {
	return DiffSignal(Fingerprint(base), Fingerprint(mutated))
}
