package webvuln

import (
	"fmt"
	"net/url"
	"strings"

	"the_almighty/internal/types"
)

// correlateChains analyzes findings as a graph and emits chain observations
// when combining low-severity bugs creates higher-impact attack paths.
func correlateChains(findings []types.Finding) []types.Finding {
	if len(findings) < 2 {
		return nil
	}

	byHost := map[string][]types.Finding{}
	for _, f := range findings {
		host := hostOf(f.Value)
		byHost[host] = append(byHost[host], f)
	}

	var chains []types.Finding
	for host, fs := range byHost {
		if c := chainIDORLeak(host, fs); c != nil {
			chains = append(chains, *c)
		}
		if c := chainSSRFCloud(host, fs); c != nil {
			chains = append(chains, *c)
		}
		if c := chainSQLiAuth(host, fs); c != nil {
			chains = append(chains, *c)
		}
		if c := chainXSFCookie(host, fs); c != nil {
			chains = append(chains, *c)
		}
	}
	return chains
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		if i := strings.Index(raw, "://"); i != -1 {
			rest := raw[i+3:]
			if j := strings.Index(rest, "/"); j != -1 {
				return rest[:j]
			}
			return rest
		}
		return raw
	}
	return u.Host
}

func hasType(fs []types.Finding, t string) bool {
	for _, f := range fs {
		if f.Type == t {
			return true
		}
	}
	return false
}

func countType(fs []types.Finding, t string) int {
	n := 0
	for _, f := range fs {
		if f.Type == t {
			n++
		}
	}
	return n
}

func chainIDORLeak(host string, fs []types.Finding) *types.Finding {
	if !hasType(fs, "idor") || !hasType(fs, "info_leak") {
		return nil
	}
	return &types.Finding{
		Type:  "exploit_chain",
		Value: host,
		Meta: map[string]any{
			"chain":    "IDOR → info_leak",
			"impact":   "Enumerate object IDs then exfiltrate sensitive data from accessible objects",
			"severity": "high",
			"note":     "Combine IDOR parameter manipulation with leaked internals for targeted data theft",
		},
	}
}

func chainSSRFCloud(host string, fs []types.Finding) *types.Finding {
	if !hasType(fs, "ssrf") {
		return nil
	}
	for _, f := range fs {
		if cloud, _ := f.Meta["cloud"].(string); cloud != "" {
			return &types.Finding{
				Type:  "exploit_chain",
				Value: host,
				Meta: map[string]any{
					"chain":    "SSRF → cloud metadata",
					"impact":   fmt.Sprintf("SSRF reachable cloud IMDS (%s) — potential credential theft", cloud),
					"severity": "critical",
					"note":     "Escalate SSRF to full cloud account compromise via metadata service",
				},
			}
		}
	}
	return nil
}

func chainSQLiAuth(host string, fs []types.Finding) *types.Finding {
	if !hasType(fs, "sqli") || !hasType(fs, "weak_auth") {
		return nil
	}
	return &types.Finding{
		Type:  "exploit_chain",
		Value: host,
		Meta: map[string]any{
			"chain":    "SQLi + weak_auth",
			"impact":   "Database injection behind weak authentication — full data exfiltration risk",
			"severity": "critical",
			"note":     "Bypass or abuse weak auth then leverage confirmed SQLi for database access",
		},
	}
}

func chainXSFCookie(host string, fs []types.Finding) *types.Finding {
	if !hasType(fs, "csrf") || !hasType(fs, "cookie_attribute") {
		return nil
	}
	return &types.Finding{
		Type:  "exploit_chain",
		Value: host,
		Meta: map[string]any{
			"chain":    "CSRF + cookie_misconfig",
			"impact":   "Missing SameSite/HttpOnly on session cookies amplifies CSRF impact",
			"severity": "high",
			"note":     "Session riding via CSRF with cookies accessible to cross-site requests",
		},
	}
}

// buildSurfaceGraph constructs a lightweight attack-surface summary attached to
// findings meta for cross-scan memory (exported in job results).
func buildSurfaceGraph(endpoints []string, findings []types.Finding) map[string]any {
	nodes := map[string]map[string]any{}
	edges := []map[string]string{}

	for _, ep := range endpoints {
		u, err := url.Parse(ep)
		if err != nil {
			continue
		}
		id := "ep:" + ep
		nodes[id] = map[string]any{"type": "endpoint", "url": ep}
		hostID := "host:" + u.Host
		if nodes[hostID] == nil {
			nodes[hostID] = map[string]any{"type": "host", "host": u.Host}
		}
		edges = append(edges, map[string]string{"from": hostID, "to": id, "rel": "serves"})

		for _, p := range injectionPoints(u) {
			pid := fmt.Sprintf("param:%s:%s:%s", ep, p.Surface, p.Name)
			nodes[pid] = map[string]any{"type": "param", "name": p.Name, "surface": p.Surface}
			edges = append(edges, map[string]string{"from": id, "to": pid, "rel": "accepts"})
			for _, hint := range semanticHints(p.Name) {
				edges = append(edges, map[string]string{"from": pid, "to": "class:" + hint, "rel": "suggests"})
			}
		}
	}

	for _, f := range findings {
		fid := "finding:" + f.Type + ":" + f.Value
		nodes[fid] = map[string]any{"type": "finding", "vuln": f.Type, "level": f.MetaString("confidence_level")}
		edges = append(edges, map[string]string{"from": "ep:" + f.Value, "to": fid, "rel": "has_vuln"})
	}

	return map[string]any{
		"nodes":           nodes,
		"edges":           edges,
		"endpoint_count":  len(endpoints),
		"finding_count":   len(findings),
		"chain_count":     countType(findings, "exploit_chain"),
	}
}
