package webvuln

import (
	"context"
	"net"
	"net/url"
	"strings"
	"sync"

	"the_almighty/internal/ai"
	"the_almighty/internal/httpengine"
	"the_almighty/internal/logger"
)

// AI-assisted payloads. The model SUPPLIES context-aware candidates; the scanner
// still CONFIRMS every hit with its own deterministic oracle (verbatim
// reflection, SQL error signature, time delay). The model never decides a
// finding — so a hallucinated payload simply fails confirmation and is dropped.
// Disabled automatically when the payload host is unreachable.

// per-context singleflight cache: hit the model once per distinct injection
// context per scan, not once per endpoint (which would be thousands of calls).
type aiPGEntry struct {
	once sync.Once
	val  []string
}

var (
	aiPGMu  sync.Mutex
	aiPGMap = map[string]*aiPGEntry{}
)

// aiPayloads returns context-aware payloads for an injection point, or nil when
// AI is unavailable (callers always also run their built-in payloads).
func aiPayloads(ctx context.Context, pc ai.PayloadContext, n int) []string {
	// Never send internal/loopback test targets to an external model, and skip
	// the model call entirely for them (also keeps unit tests offline & fast).
	if isLocalTarget(pc.URL) {
		return nil
	}
	if !ai.PayloadAvailable() {
		return nil
	}
	key := pc.VulnClass + "|" + pc.Param + "|" + pc.Surface + "|" + pc.Reflection + "|" + pc.WAF + "|" + pc.CSP + "|" + strings.Join(pc.Tech, ",")

	aiPGMu.Lock()
	e := aiPGMap[key]
	if e == nil {
		e = &aiPGEntry{}
		aiPGMap[key] = e
	}
	aiPGMu.Unlock()

	e.once.Do(func() {
		e.val = ai.GenPayloads(ctx, pc, n)
		if len(e.val) > 0 {
			refl := pc.Reflection
			if refl == "" {
				refl = pc.Surface
			}
			logger.Info("webvuln: AI made %d %s payloads (%s) via %s", len(e.val), pc.VulnClass, refl, ai.PayloadModel())
		}
	})
	return e.val
}

// isLocalTarget reports whether a URL points at loopback or a private/internal
// address — those must not be exposed to an external payload model.
func isLocalTarget(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return true // unparseable → be safe, skip AI
	}
	host := u.Hostname()
	if host == "" || host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false // a real hostname → allow
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// respTech extracts coarse stack fingerprints, WAF and CSP from a response so
// the model can tailor payloads to the actual target.
func respTech(resp *httpengine.Response) (tech []string, waf, csp string) {
	if resp == nil {
		return nil, "", ""
	}
	add := func(h, label string) {
		if v := resp.Get(h); v != "" {
			tech = append(tech, label+v)
		}
	}
	add("Server", "server:")
	add("X-Powered-By", "powered-by:")
	add("X-AspNet-Version", "aspnet:")
	add("X-Generator", "generator:")
	add("Via", "via:")
	csp = resp.Get("Content-Security-Policy")

	// lightweight WAF fingerprint from headers/cookies
	hay := strings.ToLower(resp.Get("Server") + " " + resp.Get("Set-Cookie") + " " +
		resp.Get("X-CDN") + " " + resp.Get("X-Sucuri-ID") + " " + resp.Get("cf-ray") + " " +
		resp.Get("X-Cache") + " " + resp.Get("X-Akamai-Transformed"))
	for sig, name := range wafSigs {
		if strings.Contains(hay, sig) {
			waf = name
			break
		}
	}
	return tech, waf, csp
}

var wafSigs = map[string]string{
	"cloudflare": "Cloudflare",
	"cf-ray":     "Cloudflare",
	"sucuri":     "Sucuri",
	"incap":      "Imperva Incapsula",
	"akamai":     "Akamai",
	"awselb":     "AWS WAF/ELB",
	"barracuda":  "Barracuda",
	"mod_secur":  "ModSecurity",
	"f5":         "F5 BIG-IP",
	"fortiweb":   "FortiWeb",
}
