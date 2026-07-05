package models

// CreateJobRequest is the payload for POST /api/jobs.
type CreateJobRequest struct {
	ID      string         `json:"id"`
	Target  string         `json:"target"`
	Type    string         `json:"type"`
	Options map[string]any `json:"options,omitempty"`
}

// APIResponse is a generic JSON envelope for API responses.
type APIResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
	Data    any    `json:"data,omitempty"`
}

// Validate returns an error message if the request is invalid.
func (r *CreateJobRequest) Validate() string {
	if r.Target == "" {
		return "target is required"
	}
	validTypes := map[string]bool{
		"full": true, "subdomain": true, "portscan": true,
		"httpprobe": true, "fuzz": true, "jsanalyze": true, "vuln": true,
		"webvuln": true, "bounty": true, "bounty_subs": true,
		"whois": true, "dnsrecon": true, "headers": true,
		"robotsitemap": true, "backupcheck": true, "apidiscovery": true,
		"dorking": true, "recon_pipeline": true, "sast": true,
		"acunetix": true,
	}
	if !validTypes[r.Type] {
		return "invalid scan type"
	}
	return ""
}
