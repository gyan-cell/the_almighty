// Package subdomain performs passive subdomain enumeration using every
// external data source that doesn't require an API key, followed by a
// fully parallel DNS brute-force phase.
package subdomain

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/modules/subdomain/wordlist"
)

// ── Result ────────────────────────────────────────────────────────────────────

type Result struct {
	Subdomain  string `json:"subdomain"`
	IP         string `json:"ip,omitempty"`
	Source     string `json:"source"`
	StatusCode int    `json:"status_code,omitempty"`
	StatusText string `json:"status_text,omitempty"`
	Scheme     string `json:"scheme,omitempty"` // "https" or "http"
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────

var httpClient = &http.Client{
	Timeout: 25 * time.Second,
	Transport: &http.Transport{
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 10,
	},
}

var probeClient = &http.Client{
	Timeout: 8 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

func getJSON(ctx context.Context, rawURL string, headers map[string]string, out any) error {
	body, err := getRaw(ctx, rawURL, headers)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

func getRaw(ctx context.Context, rawURL string, headers map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine; +https://github.com/)")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("rate limited (429)")
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("forbidden (403)")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
}

// ── Domain validation ─────────────────────────────────────────────────────────

func norm(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	if strings.Contains(s, "@") || strings.Contains(s, " ") || strings.Contains(s, "/") {
		return ""
	}
	return s
}

func isSub(s, target string) bool {
	if s == "" || target == "" {
		return false
	}
	return s == target || strings.HasSuffix(s, "."+target)
}

// directResolver uses 8.8.8.8:53 over UDP directly, completely bypassing the
// LAN router's DNS forwarder so bulk DNS lookups don't flood/crash it.
var directResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: 3 * time.Second}
		return d.DialContext(ctx, "udp", "8.8.8.8:53")
	},
}

func resolve(host string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ips, err := directResolver.LookupHost(ctx, host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	return ips[0]
}

// isWildcard returns true if the domain has a wildcard DNS record.
// It does this by resolving a random UUID subdomain — if it resolves,
// the domain responds to all subdomains (wildcard), so bruteforce results
// will be meaningless noise.
func isWildcard(domain string) (bool, string) {
	random := fmt.Sprintf("probe-zzz-rand-9x7q3.%s", domain)
	ip := resolve(random)
	if ip != "" {
		logger.Info("subdomain: wildcard DNS detected for %s → %s (all brute results will be skipped)", domain, ip)
		return true, ip
	}
	return false, ""
}

// ── Sources ───────────────────────────────────────────────────────────────────

// fromCrtSh queries crt.sh (certificate transparency).
func fromCrtSh(ctx context.Context, domain string) ([]string, error) {
	type entry struct {
		NameValue string `json:"name_value"`
	}
	var entries []entry
	if err := getJSON(ctx,
		fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", url.QueryEscape(domain)),
		nil, &entries); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		for _, line := range strings.FieldsFunc(e.NameValue, func(r rune) bool { return r == '\n' || r == ',' }) {
			if n := norm(strings.TrimSpace(line)); isSub(n, domain) && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// fromCertspotter queries certspotter.com.
func fromCertspotter(ctx context.Context, domain string) ([]string, error) {
	type issuance struct {
		DNSNames []string `json:"dns_names"`
	}
	var entries []issuance
	if err := getJSON(ctx,
		fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain),
		nil, &entries); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		for _, name := range e.DNSNames {
			if n := norm(name); isSub(n, domain) && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// fromAlienVault queries OTX passive DNS.
func fromAlienVault(ctx context.Context, domain string) ([]string, error) {
	var resp struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := getJSON(ctx,
		fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns", domain),
		nil, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range resp.PassiveDNS {
		if n := norm(r.Hostname); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromHackerTarget queries hackertarget.com host search.
func fromHackerTarget(ctx context.Context, domain string) ([]string, error) {
	body, err := getRaw(ctx,
		fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", domain), nil)
	if err != nil {
		return nil, err
	}
	records, err := csv.NewReader(strings.NewReader(string(body))).ReadAll()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rec := range records {
		if len(rec) > 0 {
			if n := norm(rec[0]); isSub(n, domain) {
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// fromJldc queries jldc.me Anubis.
func fromJldc(ctx context.Context, domain string) ([]string, error) {
	var raw []string
	if err := getJSON(ctx,
		fmt.Sprintf("https://jldc.me/anubis/subdomains/%s", domain),
		nil, &raw); err != nil {
		return nil, err
	}
	var out []string
	for _, s := range raw {
		if n := norm(s); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromSubdomainCenter queries api.subdomain.center.
func fromSubdomainCenter(ctx context.Context, domain string) ([]string, error) {
	var raw []string
	if err := getJSON(ctx,
		fmt.Sprintf("https://api.subdomain.center/?domain=%s", domain),
		nil, &raw); err != nil {
		return nil, err
	}
	var out []string
	for _, s := range raw {
		if n := norm(s); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromURLScan queries urlscan.io search API.
func fromURLScan(ctx context.Context, domain string) ([]string, error) {
	type hit struct {
		Page struct {
			Domain string `json:"domain"`
		} `json:"page"`
		Task struct {
			Domain string `json:"domain"`
		} `json:"task"`
	}
	var resp struct {
		Results []hit `json:"results"`
		Total   int   `json:"total"`
	}
	if err := getJSON(ctx,
		fmt.Sprintf("https://urlscan.io/api/v1/search/?q=domain:%s&size=10000", domain),
		nil, &resp); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range resp.Results {
		for _, d := range []string{r.Page.Domain, r.Task.Domain} {
			if n := norm(d); isSub(n, domain) && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// fromVirusTotal queries the VT UI subdomains endpoint (no key needed).
func fromVirusTotal(ctx context.Context, domain string) ([]string, error) {
	var resp struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := getJSON(ctx,
		fmt.Sprintf("https://www.virustotal.com/ui/domains/%s/subdomains?limit=1000", domain),
		map[string]string{
			"X-Tool":                 "vt-ui-main",
			"X-VT-Anti-Abuse-Header": "MTY1NjA5Nzk1NjAtWkc5dWRDQmlaU0JsZG1scy0xNjgzNDI2MDY4Ljc2MQ==",
			"Accept":                 "application/json",
		}, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, d := range resp.Data {
		if n := norm(d.ID); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromDNSDumpster scrapes dnsdumpster.com (HTML + CSRF).
func fromDNSDumpster(ctx context.Context, domain string) ([]string, error) {
	// First fetch to get CSRF token from cookies
	homeReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://dnsdumpster.com/", nil)
	if err != nil {
		return nil, err
	}
	homeReq.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
	homeResp, err := httpClient.Do(homeReq)
	if err != nil {
		return nil, err
	}
	homeResp.Body.Close()
	var csrfToken string
	for _, c := range homeResp.Cookies() {
		if strings.ToLower(c.Name) == "csrftoken" {
			csrfToken = c.Value
			break
		}
	}
	if csrfToken == "" {
		// fallback: parse from body
		csrfToken = "fetchFromPage"
	}
	// POST search
	formData := fmt.Sprintf("csrfmiddlewaretoken=%s&targetip=%s&user=free",
		url.QueryEscape(csrfToken), url.QueryEscape(domain))
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://dnsdumpster.com/", strings.NewReader(formData))
	if err != nil {
		return nil, err
	}
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Referer", "https://dnsdumpster.com/")
	postReq.Header.Set("Cookie", "csrftoken="+csrfToken)
	postReq.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
	postResp, err := httpClient.Do(postReq)
	if err != nil {
		return nil, err
	}
	defer postResp.Body.Close()
	body, _ := io.ReadAll(postResp.Body)
	// Extract hostnames from the HTML table
	re := regexp.MustCompile(`<td class="col-md-4">([\w\.\-]+\.` + regexp.QuoteMeta(domain) + `)`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(string(body), -1) {
		if len(m) > 1 {
			if n := norm(m[1]); isSub(n, domain) {
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// fromMerkleMap queries the Merklemap streaming API.
func fromMerkleMap(ctx context.Context, domain string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("https://api.merklemap.com/search?query=%s&stream=true", domain), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out []string
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// each line: {"domain":"sub.example.com","..."}
		var obj struct {
			Domain string `json:"domain"`
		}
		if err := json.Unmarshal([]byte(line), &obj); err == nil {
			if n := norm(obj.Domain); isSub(n, domain) {
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// fromShodan queries the shodan DNS domain endpoint (no auth for limited results).
func fromShodan(ctx context.Context, domain string) ([]string, error) {
	var resp struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := getJSON(ctx,
		fmt.Sprintf("https://api.shodan.io/dns/domain/%s", domain), nil, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, sub := range resp.Subdomains {
		full := norm(sub + "." + domain)
		if isSub(full, domain) {
			out = append(out, full)
		}
	}
	return out, nil
}

// fromRapidDNS queries rapiddns.io.
func fromRapidDNS(ctx context.Context, domain string) ([]string, error) {
	body, err := getRaw(ctx,
		fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1#result", domain), nil)
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile(`<td>([\w\.\-]+\.` + regexp.QuoteMeta(domain) + `)</td>`)
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllStringSubmatch(string(body), -1) {
		if len(m) > 1 {
			if n := norm(m[1]); isSub(n, domain) && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// fromWebArchive queries the Wayback Machine CDX API.
func fromWebArchive(ctx context.Context, domain string) ([]string, error) {
	body, err := getRaw(ctx,
		fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s&output=text&fl=original&collapse=urlkey&limit=50000", domain),
		nil)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		u, err := url.Parse(line)
		if err != nil {
			continue
		}
		if n := norm(u.Hostname()); isSub(n, domain) && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// fromThreatCrowd queries the threatcrowd.org API.
func fromThreatCrowd(ctx context.Context, domain string) ([]string, error) {
	var resp struct {
		Subdomains []string `json:"subdomains"`
		Votes      int      `json:"votes"`
	}
	if err := getJSON(ctx,
		fmt.Sprintf("https://www.threatcrowd.org/searchApi/v2/domain/report/?domain=%s", domain),
		nil, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, s := range resp.Subdomains {
		if n := norm(s); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromThreatMiner queries threatminer.org API.
func fromThreatMiner(ctx context.Context, domain string) ([]string, error) {
	var resp struct {
		StatusCode    string   `json:"status_code"`
		StatusMessage string   `json:"status_message"`
		Results       []string `json:"results"`
	}
	if err := getJSON(ctx,
		fmt.Sprintf("https://api.threatminer.org/v2/domain.php?q=%s&rt=5", domain),
		nil, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, s := range resp.Results {
		if n := norm(s); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromSiteDossier queries sitedossier.com.
func fromSiteDossier(ctx context.Context, domain string) ([]string, error) {
	body, err := getRaw(ctx,
		fmt.Sprintf("http://www.sitedossier.com/parentdomain/%s", domain), nil)
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile(`<a href="/site/([\w\.\-]+)">`)
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllStringSubmatch(string(body), -1) {
		if len(m) > 1 {
			if n := norm(m[1]); isSub(n, domain) && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// fromChaos queries ProjectDiscovery's public chaos dataset.
func fromChaos(ctx context.Context, domain string) ([]string, error) {
	type program struct {
		Name    string   `json:"name"`
		Domains []string `json:"domains"`
	}
	type root struct {
		Programs []program `json:"programs"`
	}
	var r root
	if err := getJSON(ctx,
		"https://raw.githubusercontent.com/projectdiscovery/public-bugbounty-programs/main/chaos-bugbounty-list.json",
		nil, &r); err != nil {
		return nil, err
	}
	// find which program the domain belongs to
	var programName string
	for _, p := range r.Programs {
		for _, d := range p.Domains {
			if norm(d) == norm(domain) {
				programName = p.Name
				break
			}
		}
		if programName != "" {
			break
		}
	}
	if programName == "" {
		return nil, nil // domain not in bug-bounty programs list — not an error
	}
	// fetch the chaos index
	type chaosEntry struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	var index []chaosEntry
	if err := getJSON(ctx, "https://chaos-data.projectdiscovery.io/index.json", nil, &index); err != nil {
		return nil, err
	}
	for _, entry := range index {
		if !strings.EqualFold(entry.Name, programName) {
			continue
		}
		zipBody, err := getRaw(ctx, entry.URL, nil)
		if err != nil {
			return nil, err
		}
		zr, err := zip.NewReader(bytes.NewReader(zipBody), int64(len(zipBody)))
		if err != nil {
			return nil, err
		}
		var out []string
		for _, f := range zr.File {
			if norm(strings.TrimSuffix(f.Name, ".txt")) != norm(domain) {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(rc)
			for sc.Scan() {
				if n := norm(sc.Text()); n != "" && isSub(n, domain) {
					out = append(out, n)
				}
			}
			rc.Close()
		}
		return out, nil
	}
	return nil, nil
}

// fromBugBountyData queries rix4uni's BugBountyData repo.
func fromBugBountyData(ctx context.Context, domain string) ([]string, error) {
	body, err := getRaw(ctx,
		fmt.Sprintf("https://raw.githubusercontent.com/rix4uni/BugBountyData/refs/heads/main/data/%s.txt", domain),
		nil)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		if n := norm(line); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromC99 queries c99.nl subdomain finder (free tier).
func fromC99(ctx context.Context, domain string) ([]string, error) {
	var resp struct {
		Subdomains []struct {
			Subdomain string `json:"subdomain"`
		} `json:"subdomains"`
		Success bool `json:"success"`
	}
	if err := getJSON(ctx,
		fmt.Sprintf("https://subdomainfinder.c99.nl/api?key=free&domain=%s", domain),
		nil, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, s := range resp.Subdomains {
		if n := norm(s.Subdomain); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromSonar queries the sonar FDNS dataset via commoncrawl-style API.
func fromSonar(ctx context.Context, domain string) ([]string, error) {
	body, err := getRaw(ctx,
		fmt.Sprintf("https://sonar.omnisint.io/subdomains/%s", domain), nil)
	if err != nil {
		return nil, err
	}
	var raw []string
	if err := json.Unmarshal(body, &raw); err != nil {
		// may return raw lines
		var out []string
		for _, line := range strings.Split(string(body), "\n") {
			if n := norm(strings.Trim(line, `"`)); isSub(n, domain) {
				out = append(out, n)
			}
		}
		return out, nil
	}
	var out []string
	for _, s := range raw {
		if n := norm(s); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromCommoncrawl queries commoncrawl index API for subdomains.
func fromCommoncrawl(ctx context.Context, domain string) ([]string, error) {
	// Get current index name first
	var indexes []struct {
		ID     string `json:"id"`
		CDXAPI string `json:"cdx-api"`
	}
	body, err := getRaw(ctx, "https://index.commoncrawl.org/collinfo.json", nil)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, &indexes); err != nil || len(indexes) == 0 {
		return nil, fmt.Errorf("no indexes")
	}
	// Use the most recent index
	apiURL := indexes[0].CDXAPI
	if apiURL == "" {
		return nil, fmt.Errorf("no CDX API URL")
	}
	cdxURL := fmt.Sprintf("%s?url=*.%s&output=json&fl=url&limit=50000&collapse=urlkey", apiURL, domain)
	cdxBody, err := getRaw(ctx, cdxURL, nil)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(cdxBody), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var obj struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(line), &obj) != nil {
			continue
		}
		u, err := url.Parse(obj.URL)
		if err != nil {
			continue
		}
		if n := norm(u.Hostname()); isSub(n, domain) && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// fromLeakix queries leakix.net for passive DNS.
func fromLeakix(ctx context.Context, domain string) ([]string, error) {
	var resp []struct {
		Subdomain string `json:"subdomain"`
	}
	if err := getJSON(ctx,
		fmt.Sprintf("https://leakix.net/api/subdomains/%s", domain),
		map[string]string{"api-key": "", "Accept": "application/json"},
		&resp); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range resp {
		if n := norm(r.Subdomain); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromFullHunt queries fullhunt.io free API.
func fromFullHunt(ctx context.Context, domain string) ([]string, error) {
	var resp struct {
		Hosts []string `json:"hosts"`
	}
	if err := getJSON(ctx,
		fmt.Sprintf("https://fullhunt.io/api/v1/domain/%s/subdomains", domain),
		nil, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, h := range resp.Hosts {
		if n := norm(h); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// fromBevigil queries bevigil.com OSINT data.
func fromBevigil(ctx context.Context, domain string) ([]string, error) {
	body, err := getRaw(ctx,
		fmt.Sprintf("https://osint.bevigil.com/api/%s/subdomains/", domain), nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, s := range resp.Subdomains {
		if n := norm(s); isSub(n, domain) {
			out = append(out, n)
		}
	}
	return out, nil
}

// ── Source registry ────────────────────────────────────────────────────────────

type source struct {
	name string
	fn   func(ctx context.Context, domain string) ([]string, error)
}

var sources = []source{
	{"crt.sh", fromCrtSh},
	{"certspotter", fromCertspotter},
	{"alienvault", fromAlienVault},
	{"hackertarget", fromHackerTarget},
	{"jldc", fromJldc},
	{"subdomaincenter", fromSubdomainCenter},
	{"urlscan", fromURLScan},
	{"virustotal", fromVirusTotal},
	{"dnsdumpster", fromDNSDumpster},
	{"merklemap", fromMerkleMap},
	{"rapiddns", fromRapidDNS},
	{"webarchive", fromWebArchive},
	{"threatcrowd", fromThreatCrowd},
	{"threatminer", fromThreatMiner},
	{"sonar", fromSonar},
	{"commoncrawl", fromCommoncrawl},
	{"sitedossier", fromSiteDossier},
	{"chaos", fromChaos},
	{"bugbountydata", fromBugBountyData},
	{"shodan", fromShodan},
	{"c99", fromC99},
	{"leakix", fromLeakix},
	{"fullhunt", fromFullHunt},
	{"bevigil", fromBevigil},
}

// ── Main Run ──────────────────────────────────────────────────────────────────

// Run performs full passive subdomain enumeration + HTTP probing.
func Run(ctx context.Context, target string) []Result {
	target = norm(target)
	var mu sync.Mutex
	seen := map[string]bool{}
	var raw []Result

	// add is the single write-point for all phases — deduplicates and resolves DNS.
	add := func(sub, src string) {
		sub = norm(sub)
		if sub == "" || !isSub(sub, target) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if seen[sub] {
			return
		}
		seen[sub] = true
		ip := resolve(sub)
		logger.SubdomainFound(sub, ip, src)
		raw = append(raw, Result{Subdomain: sub, IP: ip, Source: src})
	}

	// ── Phase 1: all passive sources in parallel ──────────────────────────────
	logger.Info("subdomain: querying %d passive sources for %s", len(sources), target)

	var wg sync.WaitGroup
	sem := make(chan struct{}, 4) // don't hammer all sources simultaneously

	for _, s := range sources {
		wg.Add(1)
		sem <- struct{}{}
		go func(s source) {
			defer wg.Done()
			defer func() { <-sem }()
			logger.SubdomainSourceStart(s.name, target)
			subs, err := s.fn(ctx, target)
			if err != nil {
				logger.Warn("subdomain/%s: %v", s.name, err)
				logger.SubdomainSourceDone(s.name, target, 0)
				return
			}
			logger.SubdomainSourceDone(s.name, target, len(subs))
			for _, sub := range subs {
				add(sub, s.name)
			}
		}(s)
	}
	wg.Wait()
	logger.Info("subdomain: passive done — %d unique subdomains for %s", len(raw), target)

	// ── Phase 2: DNS brute-force ──────────────────────────────────────────────
	// Check for wildcard DNS first — if found, skip bruteforce entirely to avoid
	// flooding results with meaningless wildcard resolutions.
	wildcard, wildcardIP := isWildcard(target)
	if wildcard {
		logger.Warn("subdomain: wildcard detected (IP=%s) — skipping DNS bruteforce for %s", wildcardIP, target)
	} else {
		// Concurrency 50 → direct DNS to 8.8.8.8, safe for local network.
		prefixes := wordlist.Load()
		logger.BruteforceStart(len(prefixes), target)

		bruteSem := make(chan struct{}, 50)
		var bruteWg sync.WaitGroup

		for _, prefix := range prefixes {
			if ctx.Err() != nil {
				break
			}
			bruteWg.Add(1)
			bruteSem <- struct{}{}
			go func(candidate string) {
				defer bruteWg.Done()
				defer func() { <-bruteSem }()
				if ctx.Err() != nil {
					return
				}
				if ip := resolve(candidate); ip != "" {
					logger.BruteforceHit(candidate, ip)
					add(candidate, "bruteforce")
				}
			}(prefix + "." + target)
		}
		bruteWg.Wait()
		logger.Info("subdomain: bruteforce done — %d unique total for %s", len(raw), target)
	}

	// ── Phase 2.5: Permutation enumeration ───────────────────────────────────
	// For each already-found subdomain, probe common mutation prefixes.
	// E.g. api.target.com → dev-api.target.com, staging-api.target.com, etc.
	permPrefixes := []string{
		"dev", "staging", "stage", "test", "prod", "uat", "qa",
		"api", "api2", "admin", "portal", "app", "web", "cdn",
		"mail", "smtp", "vpn", "remote", "git", "jenkins", "ci",
		"beta", "new", "old", "backup", "bak", "legacy",
	}
	permSuffixes := []string{"dev", "staging", "test", "prod", "old", "new", "bak"}

	// snapshot current subs to permute from
	mu.Lock()
	baseSubs := make([]string, 0, len(raw))
	for _, r := range raw {
		baseSubs = append(baseSubs, r.Subdomain)
	}
	mu.Unlock()

	if len(baseSubs) > 0 && !wildcard {
		permSem := make(chan struct{}, 50)
		var permWg sync.WaitGroup
		for _, base := range baseSubs {
			// strip the root domain to get just the sub-prefix
			subPrefix := strings.TrimSuffix(base, "."+target)
			if subPrefix == base {
				continue // wasn't a proper subdomain
			}
			for _, pPfx := range permPrefixes {
				for _, candidate := range []string{
					pPfx + "-" + subPrefix + "." + target,
					pPfx + "." + subPrefix + "." + target,
					subPrefix + "-" + pPfx + "." + target,
				} {
					permWg.Add(1)
					permSem <- struct{}{}
					go func(c string) {
						defer permWg.Done()
						defer func() { <-permSem }()
						if ip := resolve(c); ip != "" {
							logger.BruteforceHit(c, ip)
							add(c, "permutation")
						}
					}(candidate)
				}
			}
			for _, pSfx := range permSuffixes {
				candidate := subPrefix + "-" + pSfx + "." + target
				permWg.Add(1)
				permSem <- struct{}{}
				go func(c string) {
					defer permWg.Done()
					defer func() { <-permSem }()
					if ip := resolve(c); ip != "" {
						logger.BruteforceHit(c, ip)
						add(c, "permutation")
					}
				}(candidate)
			}
		}
		permWg.Wait()
		logger.Info("subdomain: permutation done — %d unique total for %s", len(raw), target)
	}

	// ── Phase 3: HTTP probe all discovered subdomains ─────────────────────────
	logger.Info("subdomain: HTTP probing %d subdomains for %s", len(raw), target)
	return probeAll(ctx, raw)
}

// ── HTTP probing ──────────────────────────────────────────────────────────────

func probeAll(ctx context.Context, results []Result) []Result {
	sem := make(chan struct{}, 6) // reduced from 10 to ease router load
	var wg sync.WaitGroup
	out := make([]Result, len(results))
	copy(out, results)
	for i := range out {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			code, text, scheme := probeHTTP(ctx, out[idx].Subdomain)
			out[idx].StatusCode = code
			out[idx].StatusText = text
			out[idx].Scheme = scheme
			logger.SubdomainProbe(out[idx].Subdomain, code)
		}(i)
	}
	wg.Wait()
	return out
}

// probeHTTP returns (statusCode, statusText, workingScheme).
// workingScheme is "https" or "http" — whichever responded first — or "" if
// the host is unreachable. This is stored on Result.Scheme so downstream
// modules (e.g. nuclei) use the correct protocol.
func probeHTTP(ctx context.Context, sub string) (int, string, string) {
	for _, scheme := range []string{"https", "http"} {
		req, err := http.NewRequestWithContext(ctx,
			http.MethodGet, fmt.Sprintf("%s://%s", scheme, sub), nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
		resp, err := probeClient.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		return resp.StatusCode, http.StatusText(resp.StatusCode), scheme
	}
	return 0, "unreachable", ""
}
