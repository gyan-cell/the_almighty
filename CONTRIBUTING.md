# Contributing to Recon Engine

First off — thank you for taking the time to contribute. Every line of code, bug report, and documentation improvement makes this tool more powerful for the security community.

## 📋 Table of Contents

- [Code of Conduct](#code-of-conduct)
- [How Can I Contribute?](#how-can-i-contribute)
- [Adding a New Vulnerability Scanner](#adding-a-new-vulnerability-scanner)
- [Development Setup](#development-setup)
- [Pull Request Process](#pull-request-process)
- [Coding Standards](#coding-standards)

---

## Code of Conduct

This project follows the Contributor Covenant Code of Conduct. By participating, you agree to uphold a respectful and collaborative environment. Harassment of any kind will not be tolerated.

---

## How Can I Contribute?

### 🐛 Reporting Bugs
Open an issue using the **Bug Report** template. Include:
- Your OS and Go version
- The exact command or action that triggered the bug
- Full log output (set `LOG_LEVEL=debug` if possible)
- Expected vs actual behavior

### 💡 Suggesting Features
Open an issue using the **Feature Request** template. Describe:
- The problem you are trying to solve
- Your proposed solution
- Any alternative approaches you considered

### 🔒 Reporting Security Vulnerabilities
**Do NOT open a public GitHub issue for security vulnerabilities.**
See [SECURITY.md](./SECURITY.md) for the responsible disclosure process.

---

## Adding a New Vulnerability Scanner

This is the highest-impact contribution area. The scanner architecture is fully modular — adding a new check requires implementing a single Go interface.

### Step 1: Create your scanner file

Create `internal/modules/webvuln/yourcheck.go`:

```go
package webvuln

import (
    "context"
    "the_almighty/internal/types"
    "the_almighty/internal/httpengine"
)

type myNewScanner struct{}

func NewMyNewScanner() Scanner { return &myNewScanner{} }
func (s *myNewScanner) Name() string { return "my_new_check" }

func (s *myNewScanner) Scan(ctx context.Context, endpoints []string) []types.Finding {
    var findings []types.Finding

    for _, ep := range endpoints {
        // Your detection logic here
        resp, err := httpengine.Get(ctx, ep+"/test-path")
        if err != nil {
            continue
        }
        if isVulnerable(resp) {
            findings = append(findings, types.Finding{
                Type:  "my_new_check",
                Value: ep,
                Meta: map[string]any{
                    "issue":    "Description of the finding",
                    "evidence": resp.Body[:200],
                },
            })
        }
    }
    return findings
}
```

### Step 2: Register your scanner

In `internal/modules/webvuln/webvuln.go`, add your constructor to the `scanners` slice inside `Run()`:

```go
scanners := []Scanner{
    // ... existing scanners ...
    NewMyNewScanner(), // ← Add here
}
```

### Step 3: Add OWASP classification

In `internal/modules/webvuln/classify.go`, add your finding type to the appropriate OWASP category mapping so it appears correctly in the dashboard.

### Step 4: Write a test

Add tests to `internal/modules/webvuln/webvuln_test.go`:

```go
func TestMyNewScanner(t *testing.T) {
    ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        // Simulate vulnerable server response
        w.WriteHeader(200)
        fmt.Fprint(w, "vulnerable response here")
    }))
    defer ts.Close()

    scanner := NewMyNewScanner()
    findings := scanner.Scan(context.Background(), []string{ts.URL})
    
    if len(findings) == 0 {
        t.Error("expected at least one finding")
    }
}
```

---

## Development Setup

```bash
# Clone the repo
git clone https://github.com/gyan-cell/recon-engine.git
cd recon-engine

# Install dependencies
go mod download

# Install recommended dev tools
go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
go install golang.org/x/vuln/cmd/govulncheck@latest

# Run the full test suite
go test -race ./...

# Run the linter
golangci-lint run

# Build
go build ./cmd/api
```

---

## Pull Request Process

1. **Fork** the repository and create a feature branch from `main`:
   ```bash
   git checkout -b feat/my-new-scanner
   ```

2. **Write your code** following the coding standards below.

3. **Test your changes** — all PRs must pass the CI suite:
   ```bash
   go test -race -covermode=atomic ./...
   go vet ./...
   ```

4. **Update documentation** — if you added a scanner, add it to the scanner table in `README.md`.

5. **Open a PR** with a clear title and description. Link to any related issues.

6. **PR Requirements:**
   - CI must pass (build, test, vet, lint, govulncheck)
   - No regression in existing tests
   - New scanners must include at least one test with a mock HTTP server

---

## Coding Standards

### Go Style
- Follow standard Go idioms and `gofmt` formatting
- Use `golangci-lint` — the config is in `.golangci.yml`
- All exported functions must have godoc comments
- Use `context.Context` as the first parameter for all functions that perform I/O

### Context & Timeouts
Every I/O operation **must** respect the passed context. Never use `context.Background()` inside scanner logic — always propagate the context from the caller:

```go
// ✅ Correct
resp, err := httpengine.Get(ctx, url)

// ❌ Wrong — breaks pipeline cancellation
resp, err := httpengine.Get(context.Background(), url)
```

### Error Handling
Scanners should never `panic` or `log.Fatal`. Return an empty findings slice on errors and log using the project logger:

```go
// ✅ Correct
if err != nil {
    logger.Warn("mycheck: probe failed for %s: %v", ep, err)
    continue
}

// ❌ Wrong
if err != nil {
    panic(err)
}
```

### Thread Safety
All scanner `Scan()` methods are called concurrently. Never share mutable state without a mutex. Use `sync.Mutex` or local variables only:

```go
var findings []types.Finding
var mu sync.Mutex

// Inside goroutine:
mu.Lock()
findings = append(findings, f)
mu.Unlock()
```
