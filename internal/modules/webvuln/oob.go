package webvuln

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
)

// OOBManager implements the out-of-band detection technique Acunetix calls
// AcuMonitor: a single callback listener correlates blind vulnerabilities.
// Each injection carries a unique token; when the target dereferences the
// payload (renders an injected <script src>, runs an injected `curl`, follows an
// SSRF URL, …) it hits our listener and we correlate the token back to the exact
// endpoint / parameter / vulnerability class that fired it.
//
// This catches blind/stored bugs that produce NO observable change in the direct
// HTTP response — the class of vulnerability signature scanners miss entirely.
type OOBManager struct {
	host string // outbound host:port the target should call back to
	port uint16

	mu    sync.Mutex
	meta  map[string]tokenMeta // token -> what we injected
	hits  map[string]OOBHit    // token -> first callback observed
	ready bool
}

// tokenMeta records what a token was injected as, for correlation on callback.
type tokenMeta struct {
	Class    string // blind_xss | blind_rce | ssrf | host_header_injection
	Endpoint string
	Param    string
	Surface  string // query | header | post-form
}

// OOBHit is a single callback received on the listener.
type OOBHit struct {
	Token      string
	RemoteAddr string
	Path       string
	UserAgent  string
	At         time.Time
}

var (
	defaultOOBOnce sync.Once
	defaultOOBMgr  *OOBManager
)

// defaultOOB lazily starts the process-wide OOB listener and manager.
// Set OOB_CALLBACK_URL (e.g. interactsh URL) to use external OOB infrastructure
// instead of the local listener — equivalent to AcuMonitor with your own server.
func defaultOOB() *OOBManager {
	defaultOOBOnce.Do(func() {
		m := &OOBManager{
			meta: map[string]tokenMeta{},
			hits: map[string]OOBHit{},
		}
		if ext := strings.TrimSpace(os.Getenv("OOB_CALLBACK_URL")); ext != "" {
			m.host = strings.TrimPrefix(strings.TrimPrefix(ext, "http://"), "https://")
			m.host = strings.TrimSuffix(m.host, "/")
			m.ready = true
			defaultOOBMgr = m
			logger.Info("oob: external callback host configured (%s)", m.host)
			return
		}
		l, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			logger.Warn("oob: failed to start listener: %v", err)
			defaultOOBMgr = m // unstarted; Register returns ok=false
			return
		}
		m.port = uint16(l.Addr().(*net.TCPAddr).Port)
		m.host = fmt.Sprintf("%s:%d", outboundIP(), m.port)
		m.ready = true

		mux := http.NewServeMux()
		mux.HandleFunc("/", m.handle)
		go (&http.Server{Handler: mux}).Serve(l) //nolint:errcheck

		defaultOOBMgr = m
		logger.Info("oob: AcuMonitor-style listener started on %s", m.host)
	})
	return defaultOOBMgr
}

func (m *OOBManager) handle(w http.ResponseWriter, r *http.Request) {
	// Token is the first path segment; payloads may append more path/query.
	token := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)[0]
	if token != "" {
		m.mu.Lock()
		if _, seen := m.hits[token]; !seen {
			m.hits[token] = OOBHit{
				Token:      token,
				RemoteAddr: r.RemoteAddr,
				Path:       r.URL.RequestURI(),
				UserAgent:  r.UserAgent(),
				At:         time.Now(),
			}
		}
		m.mu.Unlock()
	}
	// 1x1 gif keeps injected <img>/<script> happy and avoids noisy errors.
	w.Header().Set("Content-Type", "image/gif")
	w.WriteHeader(http.StatusOK)
}

// Ready reports whether the listener is live.
func (m *OOBManager) Ready() bool { return m != nil && m.ready }

// Register mints a unique token + callback URL for one injection and records its
// correlation metadata. Returns ok=false if the listener never started.
func (m *OOBManager) Register(class, endpoint, param, surface string) (token, callbackURL string, ok bool) {
	if !m.Ready() {
		return "", "", false
	}
	token = newOOBToken()
	m.mu.Lock()
	m.meta[token] = tokenMeta{Class: class, Endpoint: endpoint, Param: param, Surface: surface}
	m.mu.Unlock()
	// Scheme-relative-friendly: http://host:port/token
	callbackURL = fmt.Sprintf("http://%s/%s", m.host, token)
	return token, callbackURL, true
}

// Host returns the callback host:port (for payloads that build their own URL).
func (m *OOBManager) Host() string { return m.host }

// Meta returns the correlation metadata for a token.
func (m *OOBManager) Meta(token string) (tokenMeta, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	md, ok := m.meta[token]
	return md, ok
}

// Collect waits up to `wait` for a callback on `token`, polling the hit store.
func (m *OOBManager) Collect(token string, wait time.Duration) (OOBHit, bool) {
	deadline := time.Now().Add(wait)
	for {
		m.mu.Lock()
		h, ok := m.hits[token]
		m.mu.Unlock()
		if ok {
			return h, true
		}
		if time.Now().After(deadline) {
			return OOBHit{}, false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func newOOBToken() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "am" + hex.EncodeToString(b)
}

// outboundIP returns the machine's non-loopback IPv4 used in callback URLs.
func outboundIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				return ip4.String()
			}
		}
	}
	return "127.0.0.1"
}
