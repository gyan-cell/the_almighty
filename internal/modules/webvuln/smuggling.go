package webvuln

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"sync"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

type requestSmugglingScanner struct{}

func NewRequestSmugglingScanner() Scanner       { return &requestSmugglingScanner{} }
func (s *requestSmugglingScanner) Name() string { return "request_smuggling" }

func (s *requestSmugglingScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
	var findings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5) // keep concurrency low for connection timing tests

	for _, ep := range distinctHosts(endpoints) {
		wg.Add(1)
		sem <- struct{}{}
		go func(endpoint string) {
			defer wg.Done()
			defer func() { <-sem }()

			u, err := url.Parse(endpoint)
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

			// 1. Establish baseline timing
			baselineStart := time.Now()
			_ = rawHTTPWithTimeout(ctx, u.Scheme, u.Hostname(), port, fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.RequestURI(), u.Host), 2*time.Second)
			baselineDuration := time.Since(baselineStart)

			// If baseline is already slow or fails, we might still check, but we need to compare timings.
			// Let's set a maximum baseline threshold: if baseline > 3 seconds, target is too slow or unstable, skip timing test.
			if baselineDuration > 3*time.Second {
				return
			}

			// 2. Perform CL.TE Timing Scan
			// Target payload for CL.TE:
			// Content-Length: 4, Transfer-Encoding: chunked
			// Body:
			// 1\r\n
			// A\r\n
			// X
			clteBody := "1\r\nA\r\nX"
			clteReq := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n%s", u.RequestURI(), u.Host, clteBody)
			
			clteStart := time.Now()
			_ = rawHTTPWithTimeout(ctx, u.Scheme, u.Hostname(), port, clteReq, 6*time.Second)
			clteDuration := time.Since(clteStart)

			if clteDuration >= 5*time.Second && clteDuration > baselineDuration+3*time.Second {
				mu.Lock()
				findings = append(findings, types.Finding{
					Type:  "request_smuggling",
					Value: endpoint,
					Meta: map[string]any{
						"issue":             "CL.TE HTTP Request Smuggling detected via differential timeout",
						"baseline_duration": baselineDuration.String(),
						"exploit_duration":  clteDuration.String(),
						"type":              "CL.TE",
					},
				})
				mu.Unlock()
				logger.Info("webvuln: HTTP Request Smuggling (CL.TE) at %s", endpoint)
				return // found one, no need to run TE.CL on the same endpoint
			}

			// 3. Perform TE.CL Timing Scan
			// Target payload for TE.CL:
			// Transfer-Encoding: chunked, Content-Length: 6
			// Body:
			// 0\r\n
			// \r\n
			// X
			teclBody := "0\r\n\r\nX"
			teclReq := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n%s", u.RequestURI(), u.Host, teclBody)

			teclStart := time.Now()
			_ = rawHTTPWithTimeout(ctx, u.Scheme, u.Hostname(), port, teclReq, 6*time.Second)
			teclDuration := time.Since(teclStart)

			if teclDuration >= 5*time.Second && teclDuration > baselineDuration+3*time.Second {
				mu.Lock()
				findings = append(findings, types.Finding{
					Type:  "request_smuggling",
					Value: endpoint,
					Meta: map[string]any{
						"issue":             "TE.CL HTTP Request Smuggling detected via differential timeout",
						"baseline_duration": baselineDuration.String(),
						"exploit_duration":  teclDuration.String(),
						"type":              "TE.CL",
					},
				})
				mu.Unlock()
				logger.Info("webvuln: HTTP Request Smuggling (TE.CL) at %s", endpoint)
			}

		}(ep)
	}

	wg.Wait()
	return findings
}

func rawHTTPWithTimeout(ctx context.Context, scheme, host, port, rawReq string, timeout time.Duration) string {
	addr := host + ":" + port
	d := net.Dialer{Timeout: timeout}
	
	// Always connect TCP with context support first.
	tcpConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return ""
	}
	
	var conn net.Conn = tcpConn
	if scheme == "https" {
		tlsConn := tls.Client(tcpConn, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         host,
		})
		// Set deadline before running handshake to prevent handshake hang
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.Handshake(); err != nil {
			tcpConn.Close()
			return ""
		}
		conn = tlsConn
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	
	// Write the exact raw request block
	_, _ = fmt.Fprint(conn, rawReq)
	
	// Read response
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	return string(buf[:n])
}
