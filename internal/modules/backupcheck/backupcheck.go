// Package backupcheck probes for common backup, config, and exposed files.
package backupcheck

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
)

type Finding struct {
	URL      string `json:"url"`
	Path     string `json:"path"`
	Status   int    `json:"status"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

var client = &http.Client{
	Timeout: 8 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 10,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type checkPath struct {
	Path, Category, Severity, Detail string
}

var paths = []checkPath{
	{".git/HEAD", "vcs", "critical", "Git HEAD exposed — source code leak"},
	{".git/config", "vcs", "critical", "Git config — may contain credentials"},
	{".git/index", "vcs", "critical", "Git index — repo directory listing"},
	{".gitignore", "vcs", "low", "Gitignore — reveals file structure"},
	{".svn/entries", "vcs", "high", "SVN entries exposed"},
	{".svn/wc.db", "vcs", "high", "SVN database exposed"},
	{".env", "config", "critical", "Env file — may contain secrets"},
	{".env.bak", "config", "critical", "Env backup exposed"},
	{".env.local", "config", "critical", "Local env exposed"},
	{".env.production", "config", "critical", "Prod env exposed"},
	{".env.example", "config", "low", "Env example — reveals var names"},
	{"config.yml", "config", "high", "YAML config exposed"},
	{"config.yaml", "config", "high", "YAML config exposed"},
	{"config.json", "config", "high", "JSON config exposed"},
	{"wp-config.php", "config", "critical", "WP config — DB creds"},
	{"wp-config.php.bak", "config", "critical", "WP config backup"},
	{"web.config", "config", "high", "IIS web.config exposed"},
	{".htaccess", "config", "medium", "Apache .htaccess exposed"},
	{".htpasswd", "config", "critical", ".htpasswd — password hashes"},
	{"docker-compose.yml", "config", "high", "Docker Compose exposed"},
	{"Dockerfile", "config", "medium", "Dockerfile — build process"},
	{"backup.sql", "database", "critical", "SQL backup exposed"},
	{"database.sql", "database", "critical", "DB dump exposed"},
	{"dump.sql", "database", "critical", "SQL dump exposed"},
	{"backup.zip", "backup", "critical", "Backup archive exposed"},
	{"backup.tar.gz", "backup", "critical", "Backup archive exposed"},
	{".DS_Store", "os", "low", "macOS .DS_Store — dir contents"},
	{"server-status", "server", "high", "Apache server-status exposed"},
	{"server-info", "server", "high", "Apache server-info exposed"},
	{"phpinfo.php", "server", "high", "phpinfo() — server config"},
	{"elmah.axd", "server", "high", "ELMAH error log (.NET)"},
	{"trace.axd", "server", "high", "ASP.NET trace exposed"},
	{".well-known/security.txt", "info", "info", "Security.txt found"},
	{"crossdomain.xml", "info", "low", "Flash crossdomain.xml"},
	{"package.json", "config", "low", "Node deps exposed"},
	{"composer.json", "config", "low", "PHP deps exposed"},
	{"requirements.txt", "config", "low", "Python deps exposed"},
	{".idea/workspace.xml", "ide", "medium", "JetBrains IDE exposed"},
	{".vscode/settings.json", "ide", "low", "VS Code settings exposed"},
}

func Run(ctx context.Context, targets []string) []Finding {
	var findings []Finding
	var mu sync.Mutex
	sem := make(chan struct{}, 15)
	var wg sync.WaitGroup

	for _, target := range targets {
		base := strings.TrimRight(target, "/")
		for _, cp := range paths {
			wg.Add(1)
			sem <- struct{}{}
			go func(b string, c checkPath) {
				defer wg.Done()
				defer func() { <-sem }()
				full := b + "/" + c.Path
				code := probe(ctx, full)
				if code == 200 || code == 403 {
					sev := c.Severity
					det := c.Detail
					if code == 403 {
						sev = "info"
						det += " (403 — exists but denied)"
					}
					mu.Lock()
					findings = append(findings, Finding{
						URL: full, Path: "/" + c.Path,
						Status: code, Category: c.Category,
						Severity: sev, Detail: det,
					})
					mu.Unlock()
					logger.Info("backupcheck: FOUND %s [%d]", full, code)
				}
			}(base, cp)
		}
	}
	wg.Wait()
	logger.Info("backupcheck: %d exposed files found", len(findings))
	return findings
}

func probe(ctx context.Context, url string) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func FormatSummary(findings []Finding) string {
	c, h, m, l := 0, 0, 0, 0
	for _, f := range findings {
		switch f.Severity {
		case "critical":
			c++
		case "high":
			h++
		case "medium":
			m++
		case "low":
			l++
		}
	}
	return fmt.Sprintf("%d critical, %d high, %d medium, %d low", c, h, m, l)
}
