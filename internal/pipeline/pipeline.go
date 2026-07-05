// Package pipeline defines the shared types and Scanner interface used
// across all recon phases. Every module returns []Finding; the pipeline
// aggregates them into a unified ReconResult JSON report.
package pipeline

import (
	"context"
	"encoding/json"
	"time"
)

// ─── Severity ─────────────────────────────────────────────────────────────────

type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// ─── Core finding ─────────────────────────────────────────────────────────────

// Finding is the universal unit of output from every scanner.
type Finding struct {
	Phase       string          `json:"phase"`
	Type        string          `json:"type"`
	Target      string          `json:"target"`
	Severity    Severity        `json:"severity"`
	Title       string          `json:"title"`
	Description string          `json:"description,omitempty"`
	Evidence    json.RawMessage `json:"evidence,omitempty"`
	Timestamp   time.Time       `json:"timestamp"`
}

// ─── Typed evidence structs (marshalled into Finding.Evidence) ────────────────

type SubdomainFinding struct {
	Subdomain string   `json:"subdomain"`
	IPs       []string `json:"ips,omitempty"`
	Source    string   `json:"source"`
}

type PortFinding struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
}

type VulnFinding struct {
	CVEID       string   `json:"cve_id,omitempty"`
	OSVID       string   `json:"osv_id,omitempty"`
	Module      string   `json:"module"`
	Version     string   `json:"version"`
	FixedAt     string   `json:"fixed_at,omitempty"`
	Description string   `json:"description"`
	References  []string `json:"references,omitempty"`
}

type BinaryFinding struct {
	Binary      string `json:"binary"`
	PIE         bool   `json:"pie"`
	RELRO       string `json:"relro"` // "none", "partial", "full"
	StackCanary bool   `json:"stack_canary"`
	NXStack     bool   `json:"nx_stack"`
	GoVersion   string `json:"go_version,omitempty"`
	Stripped    bool   `json:"stripped"`
}

type SecretFinding struct {
	File    string  `json:"file"`
	Line    int     `json:"line"`
	Pattern string  `json:"pattern"`
	Match   string  `json:"match"`
	Entropy float64 `json:"entropy"`
}

type SASTFinding struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	RuleID   string `json:"rule_id"`
	Message  string `json:"message"`
	Severity string `json:"severity"`
	Snippet  string `json:"snippet,omitempty"`
}

type VHostFinding struct {
	IP     string `json:"ip"`
	VHost  string `json:"vhost"`
	Status int    `json:"status"`
	Length int    `json:"length"`
	Title  string `json:"title,omitempty"`
}

type BucketFinding struct {
	Name     string `json:"name"`
	Provider string `json:"provider"` // "aws", "gcs", "azure"
	Public   bool   `json:"public"`
	Readable bool   `json:"readable"`
	Writable bool   `json:"writable"`
}

// ─── Aggregated report ────────────────────────────────────────────────────────

// ReconResult is the top-level JSON report written at the end of a pipeline run.
type ReconResult struct {
	Target     string             `json:"target"`
	StartedAt  time.Time          `json:"started_at"`
	FinishedAt time.Time          `json:"finished_at"`
	Subdomains []SubdomainFinding `json:"subdomains,omitempty"`
	Ports      []PortFinding      `json:"ports,omitempty"`
	Vulns      []VulnFinding      `json:"vulns,omitempty"`
	Binaries   []BinaryFinding    `json:"binaries,omitempty"`
	Secrets    []SecretFinding    `json:"secrets,omitempty"`
	VHosts     []VHostFinding     `json:"vhosts,omitempty"`
	Buckets    []BucketFinding    `json:"buckets,omitempty"`
	Findings   []Finding          `json:"findings"`
}

// ─── Scanner interface ────────────────────────────────────────────────────────

// Scanner is the single interface every module implements.
type Scanner interface {
	Run(ctx context.Context) ([]Finding, error)
}

// ─── Helper constructors ──────────────────────────────────────────────────────

// MakeFinding creates a Finding with the current timestamp and marshals evidence.
func MakeFinding(phase, typ, target string, sev Severity, title, desc string, evidence any) Finding {
	f := Finding{
		Phase:       phase,
		Type:        typ,
		Target:      target,
		Severity:    sev,
		Title:       title,
		Description: desc,
		Timestamp:   time.Now(),
	}
	if evidence != nil {
		if b, err := json.Marshal(evidence); err == nil {
			f.Evidence = b
		}
	}
	return f
}

// Aggregate merges all findings into a ReconResult, extracting typed slices.
func Aggregate(target string, start time.Time, all []Finding) *ReconResult {
	r := &ReconResult{
		Target:     target,
		StartedAt:  start,
		FinishedAt: time.Now(),
		Findings:   all,
	}
	for _, f := range all {
		if f.Evidence == nil {
			continue
		}
		switch f.Type {
		case "subdomain":
			var e SubdomainFinding
			if json.Unmarshal(f.Evidence, &e) == nil {
				r.Subdomains = append(r.Subdomains, e)
			}
		case "port":
			var e PortFinding
			if json.Unmarshal(f.Evidence, &e) == nil {
				r.Ports = append(r.Ports, e)
			}
		case "vuln":
			var e VulnFinding
			if json.Unmarshal(f.Evidence, &e) == nil {
				r.Vulns = append(r.Vulns, e)
			}
		case "binary_hardening":
			var e BinaryFinding
			if json.Unmarshal(f.Evidence, &e) == nil {
				r.Binaries = append(r.Binaries, e)
			}
		case "secret":
			var e SecretFinding
			if json.Unmarshal(f.Evidence, &e) == nil {
				r.Secrets = append(r.Secrets, e)
			}
		case "vhost":
			var e VHostFinding
			if json.Unmarshal(f.Evidence, &e) == nil {
				r.VHosts = append(r.VHosts, e)
			}
		case "bucket":
			var e BucketFinding
			if json.Unmarshal(f.Evidence, &e) == nil {
				r.Buckets = append(r.Buckets, e)
			}
		}
	}
	return r
}
