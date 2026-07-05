package dorking

import (
	"context"
	"fmt"
	"net/url"
	"the_almighty/internal/types"
)

// Run generates highly targeted Google Dork queries for manual reconnaissance.
// Avoids automated scraping to prevent CAPTCHA blocks, offloading execution to the analyst.
func Run(ctx context.Context, jobID, target string) types.ModuleResult {
	dorks := map[string]string{
		"Config Files":      fmt.Sprintf(`site:%s ext:env OR ext:json OR ext:yml OR ext:config OR ext:bak`, target),
		"Admin Panels":      fmt.Sprintf(`site:%s inurl:admin OR inurl:login OR inurl:dashboard`, target),
		"Directory Listing": fmt.Sprintf(`site:%s intitle:"index of"`, target),
		"Exposed Documents": fmt.Sprintf(`site:%s ext:pdf OR ext:xlsx OR ext:docx OR ext:txt`, target),
		"Database Logs":     fmt.Sprintf(`site:%s ext:sql OR ext:db OR ext:log`, target),
		"Github/Gitlab":     fmt.Sprintf(`site:github.com OR site:gitlab.com "%s"`, target),
		"Subdomains (Raw)":  fmt.Sprintf(`site:*.%s -www`, target),
		"API Endpoints":     fmt.Sprintf(`site:%s inurl:api | inurl:v1 | inurl:v2`, target),
		"Sensitive Params":  fmt.Sprintf(`site:%s inurl:id= OR inurl:user= OR inurl:token=`, target),
	}

	var findings []types.Finding
	for category, query := range dorks {
		// Construct safe URL
		googleURL := fmt.Sprintf("https://www.google.com/search?q=%s", url.QueryEscape(query))
		findings = append(findings, types.Finding{
			Type:  category,
			Value: query,
			Meta: map[string]any{
				"url": googleURL,
			},
		})
	}

	return types.ModuleResult{
		Module:   "dorking",
		Target:   target,
		Findings: findings,
	}
}
