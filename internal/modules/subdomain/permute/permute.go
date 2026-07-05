// Package permute generates subdomain permutations and alterations
// algorithmically — no external binary required. Works as an extension to
// the existing subdomain package's brute-force phase.
package permute

import (
	"fmt"
	"strings"
)

// prefixes and suffixes to prepend/append to each label.
var prefixes = []string{
	"dev", "staging", "stage", "test", "qa", "uat", "prod", "production",
	"api", "api2", "api-v2", "v1", "v2", "v3", "internal", "int",
	"admin", "dashboard", "portal", "panel", "manage", "management",
	"vpn", "mail", "smtp", "pop", "imap", "ftp", "ssh", "sftp",
	"git", "gitlab", "github", "jenkins", "ci", "cd", "build",
	"cdn", "static", "assets", "media", "files", "upload", "download",
	"app", "webapp", "web", "www", "www2", "m", "mobile",
	"old", "new", "legacy", "backup", "bak", "tmp", "temp", "demo",
	"sandbox", "local", "corp", "secure", "auth", "login", "sso",
	"monitor", "metrics", "logs", "kibana", "grafana", "elastic",
	"db", "database", "mysql", "postgres", "redis", "mongo", "cache",
	"beta", "alpha", "preview", "canary", "edge", "origin",
}

var suffixes = []string{
	"-dev", "-staging", "-stage", "-test", "-qa", "-prod", "-api",
	"-v1", "-v2", "-v2", "-old", "-new", "-backup", "-bak", "-internal",
	"-admin", "-beta", "-alpha", "-demo", "-sandbox", "-corp",
	"2", "3", "-2", "-3", "-1",
}

// Generate creates permutations from a list of discovered subdomains.
// For each subdomain, it:
//  1. Prepends all prefixes to the leftmost label
//  2. Appends all suffixes to the leftmost label
//  3. Replaces the leftmost label with each prefix (full substitution)
//
// Returns a deduplicated list of generated candidates (not the originals).
func Generate(subdomains []string) []string {
	seen := map[string]struct{}{}
	var out []string

	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}

	for _, sub := range subdomains {
		sub = strings.ToLower(strings.TrimSpace(sub))
		if sub == "" {
			continue
		}
		parts := strings.SplitN(sub, ".", 2)
		if len(parts) < 2 {
			continue
		}
		label := parts[0]
		parent := parts[1] // everything after the first dot

		// 1. Prepend: prefix-label.parent
		for _, pfx := range prefixes {
			add(fmt.Sprintf("%s-%s.%s", pfx, label, parent))
			add(fmt.Sprintf("%s.%s.%s", pfx, label, parent))
		}

		// 2. Append: label-suffix.parent
		for _, sfx := range suffixes {
			add(fmt.Sprintf("%s%s.%s", label, sfx, parent))
		}

		// 3. Substitute: replace label entirely with prefix
		for _, pfx := range prefixes {
			add(fmt.Sprintf("%s.%s", pfx, parent))
		}
	}

	return out
}

// GenerateFromDomain creates permutations directly from a root domain
// using all prefix substitutions — useful when no subdomains are known yet.
func GenerateFromDomain(domain string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, pfx := range prefixes {
		candidate := fmt.Sprintf("%s.%s", pfx, domain)
		if _, dup := seen[candidate]; !dup {
			seen[candidate] = struct{}{}
			out = append(out, candidate)
		}
	}
	return out
}
