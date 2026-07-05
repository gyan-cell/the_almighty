package logger

import (
	"bufio"
	"fmt"
	"os"
	"sync"
	"time"
)

// ── ANSI colors ───────────────────────────────────────────────────────────────
const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	cyan   = "\033[36m"
	green  = "\033[32m"
	yellow = "\033[33m"
	red    = "\033[31m"
	blue   = "\033[34m"
	purple = "\033[35m"
	white  = "\033[37m"
	gray   = "\033[90m"
)

// ── SSE fan-out ring ──────────────────────────────────────────────────────────

// LogEntry is sent over SSE to the browser.
type LogEntry struct {
	T     string `json:"t"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

var (
	ringMu sync.RWMutex
	ring   []LogEntry

	subMu       sync.Mutex
	subscribers []chan LogEntry
)

// Subscribe returns a channel that receives all future log entries plus the last 300.
func Subscribe() chan LogEntry {
	ch := make(chan LogEntry, 512)
	subMu.Lock()
	subscribers = append(subscribers, ch)
	subMu.Unlock()
	// replay history
	ringMu.RLock()
	for _, e := range ring {
		select {
		case ch <- e:
		default:
		}
	}
	ringMu.RUnlock()
	return ch
}

// Unsubscribe closes and removes the channel.
func Unsubscribe(ch chan LogEntry) {
	subMu.Lock()
	defer subMu.Unlock()
	for i, s := range subscribers {
		if s == ch {
			subscribers = append(subscribers[:i], subscribers[i+1:]...)
			close(ch)
			return
		}
	}
}

func publish(level, msg string) {
	e := LogEntry{T: time.Now().Format("15:04:05.000"), Level: level, Msg: msg}
	ringMu.Lock()
	ring = append(ring, e)
	if len(ring) > 300 {
		ring = ring[len(ring)-300:]
	}
	ringMu.Unlock()

	subMu.Lock()
	for _, ch := range subscribers {
		select {
		case ch <- e:
		default: // never block
		}
	}
	subMu.Unlock()
}

// ── Buffered terminal sink ────────────────────────────────────────────────────
//
// Terminal lines are written through a buffered writer and flushed on a 200ms
// ticker instead of issuing one write(2) syscall per log line. Under heavy
// scanning (thousands of lines) this batches stdout I/O so the scanner is not
// throttled by terminal writes. SSE delivery to the UI is unaffected — publish()
// fans out immediately, so the browser still sees every line in real time.
// High-signal events (errors, job lifecycle) force an immediate flush so they
// never sit in the buffer.
var (
	outMu sync.Mutex
	out   = bufio.NewWriterSize(os.Stdout, 32*1024)
)

func init() {
	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		for range t.C {
			flush()
		}
	}()
}

func flush() {
	outMu.Lock()
	out.Flush()
	outMu.Unlock()
}

// Flush drains any buffered terminal output. Call before a short-lived process
// exits so trailing log lines are not lost in the 200ms flush window.
func Flush() { flush() }

// term writes one pre-formatted line to the buffered terminal sink.
func term(line string) {
	outMu.Lock()
	out.WriteString(line)
	outMu.Unlock()
}

// ── Internal helpers ──────────────────────────────────────────────────────────

func ts() string { return gray + time.Now().Format("15:04:05.000") + reset }

func tag(color, label string) string {
	return color + bold + "[" + label + "]" + reset
}

func emit(level, color, label, msg string) {
	term(fmt.Sprintf("%s %s  %s\n", ts(), tag(color, label), msg))
	publish(level, msg)
}

// ── Job lifecycle ─────────────────────────────────────────────────────────────

func JobStart(id, target, jobType string) {
	m := fmt.Sprintf("id=%s  target=%s  type=%s", id, target, jobType)
	term(fmt.Sprintf("%s %s  %s\n", ts(), tag(cyan, "JOB START "), bold+cyan+m+reset))
	publish("job", "JOB START  "+m)
	flush()
}

func JobDone(id, target string, total int, elapsed time.Duration) {
	m := fmt.Sprintf("id=%s  target=%s  findings=%d  elapsed=%s", id, target, total, elapsed.Round(time.Millisecond))
	term(fmt.Sprintf("%s %s  %s\n", ts(), tag(green, "JOB DONE  "), bold+green+m+reset))
	publish("job", "JOB DONE   "+m)
	flush()
}

func JobError(id, target, errMsg string) {
	m := fmt.Sprintf("id=%s  target=%s  error=%s", id, target, errMsg)
	term(fmt.Sprintf("%s %s  %s\n", ts(), tag(red, "JOB ERROR "), red+m+reset))
	publish("error", "JOB ERROR  "+m)
	flush()
}

// ── Module lifecycle ──────────────────────────────────────────────────────────

// Module lifecycle events use a machine-parseable prefix in the PUBLISHED message
// ("[start]/[done]/[fail] <module> target=<t> ...") so the web UI can build a
// live step tracker, while the terminal still gets the pretty colored label.

func ModuleStart(module, target string) {
	term(fmt.Sprintf("%s %s  target=%s\n", ts(), tag(blue, fmt.Sprintf("%-12s", "> "+module)), target))
	publish("module", fmt.Sprintf("[start] %s  target=%s", module, target))
	flush()
}

func ModuleDone(module, target string, count int, elapsed time.Duration) {
	term(fmt.Sprintf("%s %s  target=%s  results=%d  elapsed=%s\n",
		ts(), tag(green, fmt.Sprintf("%-12s", "= "+module)), target, count, elapsed.Round(time.Millisecond)))
	publish("module", fmt.Sprintf("[done] %s  target=%s  results=%d  elapsed=%s", module, target, count, elapsed.Round(time.Millisecond)))
	flush()
}

func ModuleError(module, target, errMsg string) {
	term(fmt.Sprintf("%s %s  target=%s  error=%s\n", ts(), tag(red, fmt.Sprintf("%-12s", "x "+module)), target, errMsg))
	publish("error", fmt.Sprintf("[fail] %s  target=%s  error=%s", module, target, errMsg))
	flush()
}

// ScanStep reports the completion of one sub-scanner inside a composite module
// (e.g. each of the 40 webvuln scanners). It publishes a machine-parseable
// progress line at level "scanner" so the UI can render live sub-progress
// (done/total) on the parent pipeline stage, plus a readable terminal line.
// done is the running count of finished scanners; total is how many there are.
func ScanStep(parent, name string, done, total, results int, elapsed time.Duration) {
	term(fmt.Sprintf("%s %s  %-26s  %d/%d  results=%d  elapsed=%s\n",
		ts(), tag(purple, "scan        "), parent+"/"+name, done, total, results, elapsed.Round(time.Millisecond)))
	publish("scanner", fmt.Sprintf("[scan] %s name=%s done=%d total=%d results=%d elapsed=%s",
		parent, name, done, total, results, elapsed.Round(time.Millisecond)))
}

// ── Subdomain ─────────────────────────────────────────────────────────────────

func SubdomainSourceStart(source, domain string) {
	emit("subdomain", blue, "src         ", fmt.Sprintf("%-18s  querying %s", source, domain))
}

func SubdomainSourceDone(source, domain string, count int) {
	emit("subdomain", green, "src         ", fmt.Sprintf("%-18s  domain=%s  found=%d", source, domain, count))
}

func SubdomainFound(sub, ip, source string) {
	emit("found", purple, "subdomain   ", fmt.Sprintf("%s  ip=%s  src=%s", sub, ip, source))
}

func SubdomainProbe(sub string, code int) {
	color := green
	if code == 0 {
		color = gray
	} else if code >= 400 && code < 500 {
		color = yellow
	} else if code >= 500 {
		color = red
	}
	msg := fmt.Sprintf("%s  status=%d", sub, code)
	term(fmt.Sprintf("%s %s  %s  status=%s%d%s\n", ts(), tag(gray, "probe       "), sub, color+bold, code, reset))
	publish("probe", msg)
}

func BruteforceStart(total int, domain string) {
	emit("bruteforce", blue, "bruteforce  ", fmt.Sprintf("domain=%s  wordlist=%d prefixes", domain, total))
}

func BruteforceHit(sub, ip string) {
	emit("found", green, "brute hit   ", fmt.Sprintf("%s  ip=%s", sub, ip))
}

// ── Port scan ─────────────────────────────────────────────────────────────────

func PortScanStart(host string, total int) {
	emit("portscan", blue, "portscan    ", fmt.Sprintf("host=%s  scanning=%d ports", host, total))
}

func PortOpen(host string, port int, service, banner string) {
	extra := ""
	if banner != "" {
		if len(banner) > 60 {
			banner = banner[:60] + "…"
		}
		extra = fmt.Sprintf("  banner=%q", banner)
	}
	emit("portscan", green, "open port   ", fmt.Sprintf("host=%s  port=%d  service=%s%s", host, port, service, extra))
}

// ── HTTP probe ────────────────────────────────────────────────────────────────

func HTTPProbeStart(url string) {
	emit("httpprobe", blue, "httpprobe   ", "probing "+url)
}

func HTTPProbeResult(url string, status int, title, server string, tech []string) {
	emit("httpprobe", green, "httpprobe   ",
		fmt.Sprintf("%s  status=%d  server=%q  tech=%v  title=%q", url, status, server, tech, title))
}

func HTTPProbeFail(url, reason string) {
	emit("httpprobe", gray, "httpprobe   ", fmt.Sprintf("%s  skipped: %s", url, reason))
}

// ── Fuzz ──────────────────────────────────────────────────────────────────────

func FuzzStart(baseURL string, total int) {
	emit("fuzz", blue, "fuzz        ", fmt.Sprintf("target=%s  paths=%d", baseURL, total))
}

func FuzzHit(path string, status int, size int64) {
	emit("fuzz", green, "fuzz hit    ", fmt.Sprintf("%s  status=%d  size=%d", path, status, size))
}

// ── Crawler ───────────────────────────────────────────────────────────────────

func CrawlerLog(tool, url string) {
	if len(url) > 120 {
		url = url[:120] + "..."
	}
	emit("info", cyan, "crawler     ", fmt.Sprintf("[%s] %s", tool, url))
}

// ── JS Analyzer ───────────────────────────────────────────────────────────────

func JSAnalyzeStart(url string) {
	emit("jsanalyzer", blue, "jsanalyzer  ", "scanning "+url)
}

func JSAnalyzeFail(url, reason string) {
	emit("jsanalyzer", gray, "jsanalyzer  ", fmt.Sprintf("%s  skipped: %s", url, reason))
}

func JSFinding(findingType, value, file string) {
	color := yellow
	switch findingType {
	case "aws_access_key", "aws_secret_key", "stripe_live_key",
		"rsa_private_key", "pgp_private_key", "db_connection_string",
		"hardcoded_password", "github_token":
		color = red
	case "endpoint", "external_url":
		color = cyan
	}
	emit("jsfinding", color, "js finding  ",
		fmt.Sprintf("type=%-28s  value=%s  file=%s", findingType, value, file))
}

// ── Nuclei ────────────────────────────────────────────────────────────────────

func NucleiStart(target string, tags []string) {
	emit("vuln", blue, "nuclei      ", fmt.Sprintf("target=%s  tags=%v", target, tags))
}

func NucleiFinding(severity, name, templateID, url string) {
	color := gray
	switch severity {
	case "critical":
		color = red + bold
	case "high":
		color = red
	case "medium":
		color = yellow
	case "low":
		color = dim + yellow
	case "info":
		color = cyan
	}
	emit("vuln", color, "vuln        ",
		fmt.Sprintf("%-8s  name=%s  template=%s  url=%s", severity, name, templateID, url))
}

// ── Generic ───────────────────────────────────────────────────────────────────

func Info(format string, args ...any) {
	emit("info", white, "info        ", fmt.Sprintf(format, args...))
}

func Infra(format string, args ...any) {
	emit("infra", cyan, "infra       ", fmt.Sprintf(format, args...))
}

func Warn(format string, args ...any) {
	emit("warn", yellow, "warn        ", fmt.Sprintf(format, args...))
}

func Error(format string, args ...any) {
	emit("error", red, "error       ", fmt.Sprintf(format, args...))
}
