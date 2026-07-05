package webvuln

import (
	"the_almighty/internal/httpengine"
	"the_almighty/internal/types"
)

// vulnClass holds OWASP Top 10 (2021) classification metadata for a finding type.
type vulnClass struct {
	owasp      string // OWASP Top 10 2021 category
	cwe        string
	severity   string // default severity if the scanner didn't set one
	confidence string // firm = deterministic detector, tentative = needs manual verify
}

// vulnClassByType maps every webvuln finding type to its OWASP/CWE classification.
// Adding a scanner? Add one row here and every finding it emits is auto-tagged.
var vulnClassByType = map[string]vulnClass{
	"sqli":                    {"A03:2021-Injection", "CWE-89", "critical", "firm"},
	"xss":                     {"A03:2021-Injection", "CWE-79", "high", "firm"},
	"dom_xss":                 {"A03:2021-Injection", "CWE-79", "high", "firm"},
	"cmdi":                    {"A03:2021-Injection", "CWE-78", "critical", "firm"},
	"blind_rce":               {"A03:2021-Injection", "CWE-78", "critical", "firm"},
	"blind_xss":               {"A03:2021-Injection", "CWE-79", "high", "firm"},
	"ssti":                    {"A03:2021-Injection", "CWE-1336", "critical", "firm"},
	"lfi":                     {"A01:2021-Broken-Access-Control", "CWE-22", "high", "firm"},
	"ssrf":                    {"A10:2021-SSRF", "CWE-918", "high", "firm"},
	"cors_misconfig":          {"A05:2021-Security-Misconfiguration", "CWE-942", "medium", "firm"},
	"open_redirect":           {"A01:2021-Broken-Access-Control", "CWE-601", "medium", "firm"},
	"host_header_injection":   {"A05:2021-Security-Misconfiguration", "CWE-644", "high", "tentative"},
	"idor":                    {"A01:2021-Broken-Access-Control", "CWE-639", "high", "tentative"},
	"weak_auth":               {"A07:2021-Identification-and-Authentication-Failures", "CWE-287", "high", "tentative"},
	"vulnerable_component":    {"A06:2021-Vulnerable-and-Outdated-Components", "CWE-1035", "high", "firm"},
	"nosqli":                  {"A03:2021-Injection", "CWE-943", "high", "firm"},
	"xxe":                     {"A05:2021-Security-Misconfiguration", "CWE-611", "critical", "firm"},
	"graphql_introspection":   {"A05:2021-Security-Misconfiguration", "CWE-200", "medium", "firm"},
	"jwt_weakness":            {"A02:2021-Cryptographic-Failures", "CWE-347", "high", "firm"},
	"custom_payload":          {"A03:2021-Injection", "CWE-20", "info", "tentative"},
	"csp_weakness":            {"A05:2021-Security-Misconfiguration", "CWE-693", "medium", "firm"},
	"proto_pollution":         {"A03:2021-Injection", "CWE-1321", "high", "firm"},
	"csti":                    {"A03:2021-Injection", "CWE-1336", "high", "firm"},
	"metafile":                {"A05:2021-Security-Misconfiguration", "CWE-200", "info", "firm"},
	"info_leak":               {"A05:2021-Security-Misconfiguration", "CWE-200", "low", "firm"},
	"server_fingerprint":      {"A05:2021-Security-Misconfiguration", "CWE-200", "info", "firm"},
	"http_method":             {"A05:2021-Security-Misconfiguration", "CWE-650", "medium", "firm"},
	"security_header_missing": {"A05:2021-Security-Misconfiguration", "CWE-693", "low", "firm"},
	"cookie_attribute":        {"A05:2021-Security-Misconfiguration", "CWE-614", "low", "firm"},
	"crossdomain_policy":      {"A05:2021-Security-Misconfiguration", "CWE-942", "medium", "firm"},
	"verbose_error":           {"A05:2021-Security-Misconfiguration", "CWE-209", "low", "firm"},
	"ldap_injection":          {"A03:2021-Injection", "CWE-90", "high", "firm"},
	"xpath_injection":         {"A03:2021-Injection", "CWE-643", "high", "firm"},
	"ssi":                     {"A03:2021-Injection", "CWE-97", "high", "firm"},
	"framework":               {"A05:2021-Security-Misconfiguration", "CWE-200", "info", "firm"},
	"cms":                     {"A06:2021-Vulnerable-and-Outdated-Components", "CWE-1104", "info", "firm"},
	"file_disclosure":         {"A05:2021-Security-Misconfiguration", "CWE-538", "high", "firm"},
	"admin_interface":         {"A05:2021-Security-Misconfiguration", "CWE-419", "low", "firm"},
	"session_in_url":          {"A02:2021-Cryptographic-Failures", "CWE-598", "medium", "firm"},
	"csrf":                    {"A01:2021-Broken-Access-Control", "CWE-352", "medium", "tentative"},
	"cache_weakness":          {"A05:2021-Security-Misconfiguration", "CWE-525", "low", "firm"},
	"crlf":                    {"A03:2021-Injection", "CWE-113", "high", "firm"},
	"weak_tls":                {"A02:2021-Cryptographic-Failures", "CWE-326", "medium", "firm"},
	"request_smuggling":       {"A05:2021-Security-Misconfiguration", "CWE-444", "high", "firm"},
	"waf_detected":            {"A05:2021-Security-Misconfiguration", "CWE-693", "info", "firm"},
	"exploit_chain":           {"A04:2021-Insecure-Design", "CWE-691", "high", "tentative"},
	"attack_surface":          {"A05:2021-Security-Misconfiguration", "CWE-200", "info", "firm"},
}

// Enrich is the exported form of enrich, for callers outside the package (e.g.
// the custom payload runner invoked from the pipeline).
func Enrich(f types.Finding) types.Finding { return enrich(f) }

// enrich annotates a finding's Meta with owasp/cwe/severity/confidence without
// overwriting any value the scanner explicitly set. Applied centrally in Run so
// every scanner — present and future — emits consistent, OWASP-tagged findings.
func enrich(f types.Finding) types.Finding {
	c, ok := vulnClassByType[f.Type]
	if !ok {
		return f
	}
	if f.Meta == nil {
		f.Meta = map[string]any{}
	}
	if _, set := f.Meta["owasp"]; !set {
		f.Meta["owasp"] = c.owasp
	}
	if _, set := f.Meta["cwe"]; !set {
		f.Meta["cwe"] = c.cwe
	}
	if _, set := f.Meta["severity"]; !set {
		f.Meta["severity"] = c.severity
	}
	if _, set := f.Meta["confidence"]; !set {
		f.Meta["confidence"] = c.confidence
	}
	// Validation flag: "firm" findings came from a confirmation method
	// (execution-confirmed, error signature, boolean oracle, OOB callback);
	// "tentative" ones need manual verification (use the Request/Response replay).
	if _, set := f.Meta["verified"]; !set {
		f.Meta["verified"] = f.Meta["confidence"] == "firm"
	}

	// Dynamic raw Request / Response mapping from the fuzzer history cache
	if f.Meta != nil {
		surface, _ := f.Meta["surface"].(string)
		param, _ := f.Meta["parameter"].(string)
		payload, _ := f.Meta["payload"].(string)
		if payload == "" {
			payload, _ = f.Meta["true_payload"].(string)
		}

		jr, ok := InjectedRequest(f.Value, surface, param, payload)
		if ok {
			cacheKey := jr.URL
			if jr.RawBody != "" {
				cacheKey += "|" + jr.RawBody
			}
			if entry, found := httpengine.GetHistory(cacheKey); found {
				f.Meta["request"] = entry.Request
				f.Meta["response"] = entry.Response
			}
		}
	}
	return f
}
