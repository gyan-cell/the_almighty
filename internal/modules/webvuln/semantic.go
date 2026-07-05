package webvuln

import (
	"strings"
)

// semanticRules map parameter-name substrings to vulnerability classes that
// should be prioritized at that injection point. This is the deterministic
// counterpart to LLM payload generation — rule-based, zero latency, safe.
var semanticRules = []struct {
	substrs []string
	classes []string
}{
	{[]string{"template", "tpl", "view", "render", "layout", "theme"}, []string{"ssti", "lfi"}},
	{[]string{"redirect", "url", "callback", "next", "return", "goto", "dest", "target", "link", "uri", "href", "continue"}, []string{"ssrf", "open_redirect"}},
	{[]string{"file", "path", "page", "include", "doc", "document", "folder", "dir", "load", "read"}, []string{"lfi", "ssrf"}},
	{[]string{"cmd", "exec", "command", "ping", "host", "ip", "shell", "run", "process"}, []string{"cmdi", "ssrf"}},
	{[]string{"id", "user_id", "userid", "account", "uid", "order_id", "orderid", "ref", "uuid"}, []string{"idor", "sqli"}},
	{[]string{"search", "q", "query", "keyword", "term", "filter", "sort", "order"}, []string{"sqli", "xss", "nosqli"}},
	{[]string{"email", "mail", "username", "password", "token", "jwt", "session", "auth"}, []string{"sqli", "xss", "nosqli"}},
	{[]string{"amount", "price", "cost", "total", "quantity", "qty", "balance"}, []string{"sqli", "nosqli"}},
	{[]string{"name", "title", "desc", "description", "comment", "message", "body", "content", "text"}, []string{"xss", "ssti", "sqli"}},
}

// semanticHints returns vuln classes suggested by the parameter name.
func semanticHints(param string) []string {
	low := strings.ToLower(param)
	seen := map[string]bool{}
	var out []string
	for _, rule := range semanticRules {
		for _, sub := range rule.substrs {
			if strings.Contains(low, sub) {
				for _, c := range rule.classes {
					if !seen[c] {
						seen[c] = true
						out = append(out, c)
					}
				}
				break
			}
		}
	}
	return out
}

// paramMatchesClass reports whether a parameter name semantically suggests a vuln class.
func paramMatchesClass(param, vulnClass string) bool {
	for _, h := range semanticHints(param) {
		if h == vulnClass {
			return true
		}
	}
	return false
}

// semanticExtra builds a hint string from parameter-name semantics for AI payloads.
func semanticExtra(param string) string {
	hints := semanticHints(param)
	if len(hints) == 0 {
		return ""
	}
	return "parameter name suggests: " + strings.Join(hints, ", ")
}

// filterDestructive removes payloads known to mutate or destroy target state.
// Detection must never DROP TABLE, DELETE rows, or overwrite files.
var destructivePatterns = []string{
	"drop table", "drop database", "truncate table", "delete from",
	"insert into", "update ", "alter table", "create table",
	"rm -rf", "mkfs", "shutdown", "reboot", "halt",
	"expect://", // PHP expect wrapper executes arbitrary commands
}

// filterDestructive returns only safe detection payloads.
func filterDestructive(payloads []string) []string {
	out := make([]string, 0, len(payloads))
	for _, p := range payloads {
		if !isDestructive(p) {
			out = append(out, p)
		}
	}
	return out
}

func isDestructive(payload string) bool {
	low := strings.ToLower(payload)
	for _, pat := range destructivePatterns {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

// mergePayloads dedupes and prepends AI/custom payloads after builtins, filtering destructive.
func mergePayloads(builtin, extra []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" || seen[p] || isDestructive(p) {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, p := range builtin {
		add(p)
	}
	for _, p := range extra {
		add(p)
	}
	return out
}
