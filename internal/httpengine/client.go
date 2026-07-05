package httpengine

import (
	"context"
	"crypto/tls"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"time"
)

// Default is the shared client with redirect following + TLS skip.
var Default = newClient(true)

// NoRedirect is a client that never follows redirects.
var NoRedirect = newClient(false)

func newClient(followRedirects bool) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        300,
		MaxIdleConnsPerHost: 50,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	c := &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
	}
	// Cookie jar so a login session (Set-Cookie) persists across requests —
	// the basis of authenticated scanning.
	if jar, err := cookiejar.New(nil); err == nil {
		c.Jar = jar
	}
	if !followRedirects {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		}
	}
	return c
}

// Get performs a GET request using the provided client. headers may be nil.
func Get(ctx context.Context, client *http.Client, url string, headers map[string]string) (*http.Response, error) {
	if !inScope(ctx, url) {
		return nil, ErrOutOfScope
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	SetRandomHeaders(req)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	hl := limiterFor(req.URL.Host)
	if err := hl.acquire(ctx); err != nil {
		return nil, err
	}
	defer hl.release()
	return client.Do(req)
}

var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
	"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
}

// randomPublicIP generates a random-looking public IP for header injection.
func randomPublicIP() string {
	// Avoid private ranges (10.x, 172.16-31.x, 192.168.x)
	first := []int{1, 2, 3, 5, 8, 12, 13, 14, 15, 17, 18, 19, 20, 23, 24, 25, 27, 31, 32, 33,
		34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 54,
		55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74,
		75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94,
		95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111,
		112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 128,
		129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144,
		145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160,
		161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 173, 174, 175, 176, 177,
		178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 193, 194,
		195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210,
		211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223}
	return fmt.Sprintf("%d.%d.%d.%d", first[rand.Intn(len(first))], rand.Intn(256), rand.Intn(256), 1+rand.Intn(254))
}

// SetRandomHeaders sets a random UA, browser accept headers, and IP spoofing
// headers (X-Forwarded-For, X-Real-IP, etc.) to bypass IP-based rate limits.
func SetRandomHeaders(req *http.Request) {
	req.Header.Set("User-Agent", userAgents[rand.Intn(len(userAgents))])
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Connection", "keep-alive")
	InjectIPHeaders(req)
	applyAuth(req) // authenticated-scan headers (Cookie / Authorization / custom)
}

// InjectIPHeaders adds X-Forwarded-For and related headers with a random
// public IP to every request. Call this on any http.Request to bypass
// IP-based rate limiting and WAF restrictions.
func InjectIPHeaders(req *http.Request) {
	ip := randomPublicIP()
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("X-Originating-IP", ip)
	req.Header.Set("Forwarded", fmt.Sprintf("for=%s", ip))
	req.Header.Set("CF-Connecting-IP", ip)
	req.Header.Set("True-Client-IP", ip)
}
