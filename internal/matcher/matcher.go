package matcher

import (
	"bytes"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

type MatchType string
type Condition string

const (
	MatchStatus MatchType = "status"
	MatchWord   MatchType = "word"
	MatchRegex  MatchType = "regex"
	MatchHeader MatchType = "header"
	MatchBinary MatchType = "binary"

	CondAnd Condition = "and"
	CondOr  Condition = "or"
)

// Rule defines a single match rule against an HTTP response.
type Rule struct {
	Type      MatchType
	Values    []string
	Condition Condition // "and" | "or" — default "or"
	Negative  bool      // invert result
	compiled  []*regexp.Regexp
}

// Compile pre-compiles regex patterns. Must be called before Match for regex rules.
func (r *Rule) Compile() error {
	if r.Type != MatchRegex {
		return nil
	}
	r.compiled = nil
	for _, v := range r.Values {
		re, err := regexp.Compile(v)
		if err != nil {
			return err
		}
		r.compiled = append(r.compiled, re)
	}
	return nil
}

// Match tests the rule against an HTTP response and its body.
func (r *Rule) Match(resp *http.Response, body []byte) bool {
	cond := r.Condition
	if cond == "" {
		cond = CondOr
	}

	var results []bool

	switch r.Type {
	case MatchStatus:
		for _, v := range r.Values {
			code, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				continue
			}
			results = append(results, resp.StatusCode == code)
		}
	case MatchWord:
		bodyStr := string(body)
		for _, v := range r.Values {
			results = append(results, strings.Contains(bodyStr, v))
		}
	case MatchRegex:
		for _, re := range r.compiled {
			results = append(results, re.Match(body))
		}
	case MatchHeader:
		// Value format: "Header-Name: value"
		for _, v := range r.Values {
			parts := strings.SplitN(v, ":", 2)
			if len(parts) != 2 {
				continue
			}
			hVal := resp.Header.Get(strings.TrimSpace(parts[0]))
			results = append(results, strings.Contains(
				strings.ToLower(hVal),
				strings.ToLower(strings.TrimSpace(parts[1])),
			))
		}
	case MatchBinary:
		for _, v := range r.Values {
			results = append(results, bytes.Contains(body, []byte(v)))
		}
	}

	if len(results) == 0 {
		return false
	}

	var matched bool
	if cond == CondAnd {
		matched = true
		for _, res := range results {
			if !res {
				matched = false
				break
			}
		}
	} else {
		for _, res := range results {
			if res {
				matched = true
				break
			}
		}
	}

	if r.Negative {
		return !matched
	}
	return matched
}

// Check evaluates all rules against a response. All rules must pass (AND between rules).
func Check(rules []Rule, resp *http.Response, body []byte) bool {
	for _, rule := range rules {
		if !rule.Match(resp, body) {
			return false
		}
	}
	return true
}
