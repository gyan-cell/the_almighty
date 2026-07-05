package webvuln

import "net/url"

// buildFuzzedURL replaces the value of targetParam with payload in u's query string.
func buildFuzzedURL(u *url.URL, targetParam, payload string) string {
	q := u.Query()
	for p := range q {
		if p == targetParam {
			q.Set(p, payload)
		}
	}
	fuzzed := *u
	fuzzed.RawQuery = q.Encode()
	return fuzzed.String()
}
