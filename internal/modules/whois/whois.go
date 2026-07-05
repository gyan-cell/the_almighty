// Package whois performs WHOIS lookups for domain registration details.
package whois

import (
	"context"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"the_almighty/internal/logger"
)

type Result struct {
	Registrar       string   `json:"registrar,omitempty"`
	Organization    string   `json:"organization,omitempty"`
	CreatedDate     string   `json:"created_date,omitempty"`
	ExpiryDate      string   `json:"expiry_date,omitempty"`
	UpdatedDate     string   `json:"updated_date,omitempty"`
	Nameservers     []string `json:"nameservers,omitempty"`
	Status          []string `json:"status,omitempty"`
	DNSSEC          string   `json:"dnssec,omitempty"`
	RegistrantName  string   `json:"registrant_name,omitempty"`
	RegistrantOrg   string   `json:"registrant_org,omitempty"`
	RegistrantEmail string   `json:"registrant_email,omitempty"`
	AdminEmail      string   `json:"admin_email,omitempty"`
	TechEmail       string   `json:"tech_email,omitempty"`
	Country         string   `json:"country,omitempty"`
	RawText         string   `json:"raw_text,omitempty"`
}

// whoisServers maps TLDs to their WHOIS server.
var whoisServers = map[string]string{
	"com":  "whois.verisign-grs.com",
	"net":  "whois.verisign-grs.com",
	"org":  "whois.pir.org",
	"info": "whois.afilias.net",
	"io":   "whois.nic.io",
	"co":   "whois.nic.co",
	"me":   "whois.nic.me",
	"dev":  "whois.nic.google",
	"app":  "whois.nic.google",
	"xyz":  "whois.nic.xyz",
	"ai":   "whois.nic.ai",
	"tech": "whois.nic.tech",
	"cc":   "ccwhois.verisign-grs.com",
	"tv":   "tvwhois.verisign-grs.com",
	"us":   "whois.nic.us",
	"uk":   "whois.nic.uk",
	"ca":   "whois.cira.ca",
	"de":   "whois.denic.de",
	"fr":   "whois.nic.fr",
	"nl":   "whois.sidn.nl",
	"in":   "whois.registry.in",
	"au":   "whois.auda.org.au",
	"ru":   "whois.tcinet.ru",
	"jp":   "whois.jprs.jp",
	"cn":   "whois.cnnic.cn",
	"br":   "whois.registro.br",
}

func Lookup(ctx context.Context, domain string) (*Result, error) {
	logger.Info("whois: looking up %s", domain)

	tld := extractTLD(domain)
	server, ok := whoisServers[tld]
	if !ok {
		server = "whois.iana.org"
	}

	raw, err := queryWhois(ctx, server, domain)
	if err != nil {
		return nil, fmt.Errorf("whois query failed: %w", err)
	}

	// Some servers (verisign) return a referral — follow it
	if ref := extractReferral(raw); ref != "" {
		if refRaw, err2 := queryWhois(ctx, ref, domain); err2 == nil {
			raw = refRaw
		}
	}

	result := parseWhois(raw)
	result.RawText = raw
	logger.Info("whois: %s — registrar=%s, expires=%s, ns=%d",
		domain, result.Registrar, result.ExpiryDate, len(result.Nameservers))
	return result, nil
}

func queryWhois(ctx context.Context, server, domain string) (string, error) {
	addr := server + ":43"
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(15 * time.Second))
	fmt.Fprintf(conn, "%s\r\n", domain)

	data, err := io.ReadAll(io.LimitReader(conn, 128*1024))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func extractTLD(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return ""
	}
	return strings.ToLower(parts[len(parts)-1])
}

func extractReferral(raw string) string {
	re := regexp.MustCompile(`(?i)Registrar WHOIS Server:\s*(.+)`)
	if m := re.FindStringSubmatch(raw); len(m) > 1 {
		ref := strings.TrimSpace(m[1])
		if ref != "" && !strings.Contains(ref, " ") {
			return ref
		}
	}
	re2 := regexp.MustCompile(`(?i)refer:\s*(.+)`)
	if m := re2.FindStringSubmatch(raw); len(m) > 1 {
		ref := strings.TrimSpace(m[1])
		if ref != "" && !strings.Contains(ref, " ") {
			return ref
		}
	}
	return ""
}

var whoisPatterns = map[string]*regexp.Regexp{
	"registrar":        regexp.MustCompile(`(?i)Registrar:\s*(.+)`),
	"organization":     regexp.MustCompile(`(?i)Registrant Organization:\s*(.+)`),
	"created":          regexp.MustCompile(`(?i)Creat(?:ion|ed) Date:\s*(.+)`),
	"expiry":           regexp.MustCompile(`(?i)(?:Registry Expiry|Expir(?:y|ation)) Date:\s*(.+)`),
	"updated":          regexp.MustCompile(`(?i)Updated Date:\s*(.+)`),
	"nameserver":       regexp.MustCompile(`(?i)Name Server:\s*(.+)`),
	"status":           regexp.MustCompile(`(?i)(?:Domain )?Status:\s*(.+)`),
	"dnssec":           regexp.MustCompile(`(?i)DNSSEC:\s*(.+)`),
	"registrant_name":  regexp.MustCompile(`(?i)Registrant Name:\s*(.+)`),
	"registrant_org":   regexp.MustCompile(`(?i)Registrant Organi[sz]ation:\s*(.+)`),
	"registrant_email": regexp.MustCompile(`(?i)Registrant Email:\s*(.+)`),
	"admin_email":      regexp.MustCompile(`(?i)Admin Email:\s*(.+)`),
	"tech_email":       regexp.MustCompile(`(?i)Tech Email:\s*(.+)`),
	"country":          regexp.MustCompile(`(?i)Registrant Country:\s*(.+)`),
}

func parseWhois(raw string) *Result {
	r := &Result{}
	extract := func(key string) string {
		if re, ok := whoisPatterns[key]; ok {
			if m := re.FindStringSubmatch(raw); len(m) > 1 {
				return strings.TrimSpace(m[1])
			}
		}
		return ""
	}
	extractAll := func(key string) []string {
		re := whoisPatterns[key]
		if re == nil {
			return nil
		}
		var out []string
		seen := map[string]bool{}
		for _, m := range re.FindAllStringSubmatch(raw, -1) {
			if len(m) > 1 {
				v := strings.TrimSpace(m[1])
				vl := strings.ToLower(v)
				if !seen[vl] {
					seen[vl] = true
					out = append(out, v)
				}
			}
		}
		return out
	}

	r.Registrar = extract("registrar")
	r.Organization = extract("organization")
	r.CreatedDate = extract("created")
	r.ExpiryDate = extract("expiry")
	r.UpdatedDate = extract("updated")
	r.Nameservers = extractAll("nameserver")
	r.Status = extractAll("status")
	r.DNSSEC = extract("dnssec")
	r.RegistrantName = extract("registrant_name")
	r.RegistrantOrg = extract("registrant_org")
	r.RegistrantEmail = extract("registrant_email")
	r.AdminEmail = extract("admin_email")
	r.TechEmail = extract("tech_email")
	r.Country = extract("country")
	return r
}
