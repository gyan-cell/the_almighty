package params

import (
	"net/url"
)

func Extract(urls []string) []string {
	var withParams []string
	seen := make(map[string]bool)

	for _, u := range urls {
		parsed, err := url.Parse(u)
		if err != nil {
			continue
		}
		if len(parsed.Query()) > 0 {
			if !seen[u] {
				seen[u] = true
				withParams = append(withParams, u)
			}
		}
	}
	return withParams
}

func GetHighRisk(urls []string) []string {
	var highRisk []string
	riskyParams := []string{"id", "user", "account", "token", "redirect"}
	seen := make(map[string]bool)

	for _, u := range urls {
		parsed, err := url.Parse(u)
		if err != nil {
			continue
		}
		q := parsed.Query()
		isRisky := false
		for _, risk := range riskyParams {
			if _, ok := q[risk]; ok {
				isRisky = true
				break
			}
		}
		if isRisky && !seen[u] {
			seen[u] = true
			highRisk = append(highRisk, u)
		}
	}
	return highRisk
}
