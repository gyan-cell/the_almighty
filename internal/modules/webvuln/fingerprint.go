package webvuln

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// fingerprintScanner implements OWASP WSTG-INFO-02 (Fingerprint Web Server):
// banner grab + malformed-request default-error-page + header-order heuristic to
// identify the server even when the Server header is obscured.
type fingerprintScanner struct{}

func NewFingerprintScanner() Scanner       { return &fingerprintScanner{} }
func (s *fingerprintScanner) Name() string { return "server_fingerprint" }

var serverSignatures = []string{"apache", "nginx", "microsoft-iis", "lighttpd",
	"openresty", "jetty", "tomcat", "coyote", "gunicorn", "kestrel", "caddy", "litespeed"}

func (s *fingerprintScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)

	for _, h := range distinctHosts(endpoints) {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()

			u, err := url.Parse(host)
			if err != nil || u.Host == "" {
				return
			}
			port := u.Port()
			if port == "" {
				if u.Scheme == "https" {
					port = "443"
				} else {
					port = "80"
				}
			}

			normal := rawHTTP(ctx, u.Scheme, u.Hostname(), port, "GET / HTTP/1.1")
			malformed := rawHTTP(ctx, u.Scheme, u.Hostname(), port, "GET / CLAUS/9.9")

			server := headerValue(normal, "server")
			method := "banner"
			if server == "" {
				server = headerValue(malformed, "server")
				if server != "" {
					method = "malformed-error"
				}
			}
			// Body / error-page signature when the Server header is obscured.
			if server == "" {
				low := strings.ToLower(normal + malformed)
				for _, sig := range serverSignatures {
					if strings.Contains(low, sig) {
						server = sig + " (from error page)"
						method = "default-error-page"
						break
					}
				}
			}
			order := headerOrder(normal)
			if server == "" {
				if g := guessByHeaderOrder(order); g != "" {
					server = g
					method = "header-order"
				}
			}
			if server == "" {
				return
			}

			mu.Lock()
			findings = append(findings, types.Finding{
				Type:  "server_fingerprint",
				Value: host,
				Meta: map[string]any{
					"server":       server,
					"method":       method,
					"wstg":         "WSTG-INFO-02",
					"header_order": strings.Join(order, ", "),
					"severity":     "info",
					"note":         "web server identified — check for version-specific CVEs",
				},
			})
			mu.Unlock()
			logger.Info("webvuln: server fingerprint %s -> %s (%s)", host, server, method)
		}(h)
	}
	wg.Wait()
	return findings
}

// rawHTTP opens a socket and sends a raw request line, returning the raw response.
func rawHTTP(ctx context.Context, scheme, host, port, reqLine string) string {
	addr := host + ":" + port
	d := net.Dialer{Timeout: 8 * time.Second}
	var conn net.Conn
	var err error
	if scheme == "https" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	fmt.Fprintf(conn, "%s\r\nHost: %s\r\nConnection: close\r\n\r\n", reqLine, host)
	buf, _ := io.ReadAll(io.LimitReader(conn, 64*1024))
	return string(buf)
}

func headerValue(raw, key string) string {
	for _, ln := range strings.Split(raw, "\n") {
		if i := strings.Index(ln, ":"); i != -1 && strings.EqualFold(strings.TrimSpace(ln[:i]), key) {
			return strings.TrimSpace(ln[i+1:])
		}
		if strings.TrimSpace(ln) == "" {
			break // end of headers
		}
	}
	return ""
}

func headerOrder(raw string) []string {
	var out []string
	for _, ln := range strings.Split(raw, "\n") {
		if strings.HasPrefix(ln, "HTTP/") {
			continue
		}
		if i := strings.Index(ln, ":"); i != -1 {
			out = append(out, strings.TrimSpace(ln[:i]))
		} else if strings.TrimSpace(ln) == "" {
			break
		}
	}
	return out
}

// guessByHeaderOrder applies the WSTG header-ordering heuristic.
func guessByHeaderOrder(order []string) string {
	if len(order) < 2 {
		return ""
	}
	lc := make([]string, len(order))
	for i, h := range order {
		lc[i] = strings.ToLower(h)
	}
	// Apache emits Date before Server; nginx emits Server before Date.
	di, si := indexOf(lc, "date"), indexOf(lc, "server")
	if si >= 0 && di >= 0 {
		if si < di {
			return "nginx-like (header order)"
		}
		return "apache-like (header order)"
	}
	return ""
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}
