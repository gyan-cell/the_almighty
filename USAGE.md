# the_almighty — Usage Guide

Deterministic Go web-vulnerability scanner with OOB correlation, IAST, and
optional local-LLM context-aware payloads. Covers the automatable surface of
OWASP WSTG-4 (everything except business logic). Detection is deterministic —
the AI only *widens* the payload set; it never decides a finding.

---

## 1. Build & run

```bash
# build the API server (web UI + workers in one process)
go build -o bin/api ./cmd/api

# run → open http://localhost:8082
./bin/api
```

Output:

```
recon-engine  workers=8  addr=:8082
```

Other binaries:

| Binary        | Purpose                                                |
|---------------|--------------------------------------------------------|
| `cmd/api`     | Web UI + REST API + background workers (main entry)    |
| `cmd/worker`  | Standalone queue worker (scale-out)                    |
| `cmd/recon`   | One-shot CLI recon + SAST (no server)                  |

Results persist to `results.db` (SQLite, WAL). Delete it to reset.

---

## 2. Environment / config

### API keys (optional — enable extra recon sources)

```bash
export SHODAN_API_KEY=...     # Shodan host/port intel
export GITHUB_TOKEN=...       # GitHub code-search dorking
export HUNTER_API_KEY=...     # Hunter.io email harvest
export IPINFO_TOKEN=...       # IPInfo ASN/geo
```

### AI context-aware payloads

```bash
export AI_PAYLOAD_URL=http://localhost:11434   # default already set
export AI_PAYLOAD_MODEL=qwen3:32b                  # default: auto-detect best local model
export AI_PAYLOADS=off                             # disable entirely
export OOB_CALLBACK_URL=oob.example.com          # optional: interactsh / external OOB host (AcuMonitor-style)
```

- Auto-enabled when the host is reachable **and** the target is public.
- Skipped for `localhost` / private / loopback targets (never leaks internal
  hosts to the model; keeps tests offline).
- **Semantic routing**: parameter names like `redirect_url`, `template_name`, `file_path` auto-prioritize SSRF/SSTI/LFI payloads (deterministic, no LLM required).
- AI payloads now cover **XSS, SQLi, SSTI, LFI** (context-aware via reflection + WAF + CSP + param semantics).
- All built-in wordlists are **non-destructive** (no DROP/DELETE/RCE wrappers); destructive lines are filtered from custom payloads too.
- AI status pill in the UI shows `⚡` when payload generation is active.
- `/api/ai-status` reports `payloads_enabled` + `payload_model`.

---

## 3. Run a scan (Web UI)

1. Open `http://localhost:8082`.
2. Enter target (e.g. `example.com`), pick a scan **type**, hit run.
3. Watch the **live pipeline** — each backend step + sub-progress
   (`Web Vuln 12/40`, `Nuclei Subs 8/23`).
4. Findings stream into the dashboard (severity donut, OWASP-10 grid, types).

### Scan types

| Type           | What it does                                                       |
|----------------|-------------------------------------------------------------------|
| `full`         | All 15 phases: recon → mapping → JS analysis → nuclei → 41 webvuln scanners |
| `webvuln`      | Just the 41 active vuln scanners (fast, targeted)                 |
| `subdomain`    | Passive subdomain enum + live probe                              |
| `jsanalyze`    | Download JS, extract secrets/endpoints, recover source maps      |
| `fuzz`         | Directory/path brute-force                                        |
| `vuln`         | Nuclei templates                                                 |
| `apidiscovery` | swagger / openapi / graphql discovery                           |
| `portscan` · `httpprobe` · `whois` · `dnsrecon` · `headers` · `robotsitemap` · `backupcheck` · `dorking` | Single-module jobs |
| `bounty` · `bounty_subs` | Bug-bounty pipeline (own status tracking)              |

---

## 4. Run a scan (REST API)

`POST /api/jobs`

```bash
curl -X POST http://localhost:8082/api/jobs \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "scan-001",
    "target": "example.com",
    "type": "full",
    "options": {}
  }'
```

Then:

```bash
curl http://localhost:8082/api/jobs                 # list all
curl http://localhost:8082/api/job/scan-001         # one job + findings
curl http://localhost:8082/api/logs                 # live SSE stream
```

> Valid API types: `full, webvuln, subdomain, jsanalyze, fuzz, vuln,
> apidiscovery, portscan, httpprobe, whois, dnsrecon, headers, robotsitemap,
> backupcheck, dorking, bounty, bounty_subs, recon_pipeline, sast, acunetix`.
> **Everything is launchable from the web UI** — SAST and the recon pipeline too.

---

## 5. Authenticated (grey-box) scanning — where it shines

Supply credentials → injection runs as a logged-in user and reaches protected
endpoints. Pick **one** auth method:

```jsonc
{
  "target": "app.example.com",
  "type": "full",
  "options": {
    // option A — raw session cookie
    "auth_cookie": "session=abc123; csrf=xyz",

    // option B — bearer token
    "auth_bearer": "eyJhbGciOi...",

    // option C — arbitrary header
    "auth_header": "X-API-Key: 9f8c...",

    // option D — form login (session cookie captured automatically)
    "login_url": "https://app.example.com/login",
    "login_user": "tester",
    "login_pass": "Passw0rd!",
    "login_user_field": "username",   // default "username"
    "login_pass_field": "password"    // default "password"
  }
}
```

> Secrets (`auth_*`, `login_pass`, API keys) are **never** persisted or returned
> through the API — redacted in the DB; the worker gets the originals in-memory only.

---

## 6. Safe production scanning (throttle + scope)

```jsonc
{
  "options": {
    "rate_limit_rps": 5,             // max requests/sec per host
    "max_conc_per_host": 2,          // max concurrent conns per host
    "scope_hosts": ["api.example.com", "cdn.example.com"],  // extra in-scope hosts
    "no_scope": false                // true = disable domain guard (dangerous)
  }
}
```

Default scope guard confines all traffic to the target's registrable domain +
subdomains. Out-of-scope links/redirects from crawling are refused.

---

## 7. Static analysis of source code (SAST)

### Web UI (recommended)
Scan type **SAST (Source Code)** → enter the source dir in the pipeline drawer
(`/path/to/src`) → launch. Runs AST scan + secrets + gitleaks + govulncheck.
The **Recon Pipeline** type does the same SAST as Phase 3 alongside recon when a
source dir is set. Target field is optional for SAST (auto-labelled).

```jsonc
// POST /api/jobs
{ "id": "sast-1", "target": "myapp", "type": "sast",
  "options": { "source_dir": "/path/to/src", "ai_analyze": true } }
```

### CLI (no server)
```bash
go build -o bin/recon ./cmd/recon
./bin/recon scan -d example.com -o report.json          # full recon
./bin/recon sast --source ./myapp --output sast.json    # SAST only
```
`recon scan` flags: `-d/--domain`, `-o/--output`, `-t/--timeout`,
`--concurrency`, `--shodan-key`, `--github-token`, `--screenshots`,
`--wordlist`, `--no-passive`, `--no-active`.

> The source dir is read on the **server's** filesystem — it must be a path the
> API process can access.

---

## 8. Reading & verifying results

- **Live log** — filter chips: All / Vuln / Scan / Module / Error / Info / JS.
  `Scan` shows per-scanner completion; AI payloads log
  `AI made N xss payloads (...) via qwen3:32b`.
- **Finding inspector** — click any finding:
  - `verified: true` → confirmed by an oracle (reflection / SQL-error sig /
    time delay / OOB). Report with confidence.
  - `verified: false` (`confidence: tentative`, e.g. IDOR/CSRF/host-header) →
    **replay manually** before reporting.
  - `payload_source: ai | builtin` shows which payload landed the hit.
- **Request/Response replay** — inspector tab rebuilds and re-sends the exact
  request; see raw req + resp.

---

## 9. Exports

```bash
# SARIF 2.1.0 (GitHub code-scanning, DefectDojo, etc.)
curl "http://localhost:8082/api/sarif?job=scan-001" -o findings.sarif

# stored artifacts (JS files, JSON/MD/HTML reports)
curl http://localhost:8082/api/artifacts?job=scan-001
```

---

## 10. Workflow that gets the most out of it

1. Authorized target only. Confirm scope.
2. `full` + auth creds + `rate_limit_rps` on production.
3. Let AI payloads run (public target) — they catch WAF'd reflections the
   static wordlist misses.
4. Triage **verified** findings first; replay **tentative** ones.
5. Export SARIF; pull JS artifacts for manual secret review.
6. For deep auth/business-logic testing, hand off to a human + Burp — no
   scanner (this one included) automates that.

---

## 11. Full feature reference (every feature)

### Acunetix integration (optional)
Header has an **Acunetix** pill — click it to open the config panel, enter your
Acunetix **Base URL** + **API key**, hit *Save & Test*. On success the
`acunetix` scan type and the Acunetix phase of `full` scans become active. API
key is sent once and never returned/stored in the UI. Status: `GET
/api/acunetix/status`.

### Recon / OSINT
| Feature | Detail |
|---|---|
| WHOIS | registrant, dates, registrar |
| DNS deep recon | A/AAAA/MX/NS/TXT/CNAME + zone-transfer attempt |
| Passive subdomain enum | multi-source, then live-probe (dead hosts dropped) |
| ASN lookup | org / route / country |
| Wayback / CommonCrawl | historical URLs & params |
| GitHub dorking | code-search for leaked secrets (needs `GITHUB_TOKEN`) |
| Shodan | host/port intel (needs `SHODAN_API_KEY`) |
| Email harvest | from page + Hunter.io |
| VHost brute-force | virtual-host discovery on resolved IPs |
| Cloud bucket enum | AWS S3 / GCS / Azure — public/readable/writable |
| Google dorking | search-engine recon |

### Surface mapping
| Feature | Detail |
|---|---|
| HTTP probe | status, title, server, tech stack, WAF |
| Port scan | TCP ports + service/banner |
| Robots / Sitemap | path discovery |
| Backup/config exposure | `.bak`/`.old`/`.git`/config files |
| Dir fuzz | wordlist path brute-force |
| API discovery | swagger / openapi / graphql endpoints |
| JS static analysis | **downloads JS**, regex secrets, endpoint extraction, Shannon entropy, **source-map recovery** |

### Active web-vuln scanners (40)
Injection: **SQLi** (error / time-blind / boolean-blind), **XSS** (reflected,
context-classified), **DOM XSS** + **mutation XSS**, **CMDi**, **blind RCE**,
**blind XSS**, **SSTI**, **LFI**, **SSRF**, **NoSQLi**, **XXE**, **LDAP/XPath
injection**, **SSI**, **CRLF**, **prototype pollution**, **CSTI**.

Access / auth / crypto: **IDOR**, **open redirect**, **host-header injection**,
**CSRF**, **JWT weakness**, **session-in-URL**, **weak TLS**, **auth test**.

Config / disclosure: **CORS**, **CSP weakness**, **security headers**, **cookie
attributes**, **crossdomain policy**, **verbose errors**, **metafiles**, **info
leak**, **server fingerprint**, **HTTP methods**, **framework detect**, **CMS
detect**, **file disclosure**, **admin interface**, **cache weakness**.

Other: **GraphQL introspection**, **CVE check**, **WAF detect**, **HTTP request
smuggling** (CL.TE / TE.CL timing), **exploit chain correlation**, **attack surface
graph**, **vulnerable component**, **custom payload runner** (Burp-Intruder style).

### Detection engines
| Engine | Detail |
|---|---|
| Multi-surface injection | fires at query / path / header / form / JSON-body |
| Confirmation oracles | verbatim reflection, SQL-error signature, time delay, boolean diff, OOB callback |
| **Three-gate confidence** | `CONFIRMED` / `HIGH_CONFIDENCE` / `LOW_CONFIDENCE` / `INFORMATIONAL` on every finding |
| **Adaptive scan** | WAF bootstrap → auto encodings; confirmed-class boost on unflagged endpoints |
| **Differential analysis** | normalized body fingerprinting (status/size/hash) for boolean + smuggling detection |
| **Exploit chains** | post-scan graph: IDOR+leak, SSRF+cloud, SQLi+weak_auth, CSRF+cookie |
| Catch-all baseline | suppresses FPs on SPA / "200-for-everything" servers |
| Headless Chrome pool | DOM/mutation XSS, CSTI, prototype pollution, JS-render crawl |
| OOB / AcuMonitor | blind XSS/RCE/SSRF via out-of-band callback correlation (+ optional external host) |
| IAST | Node (`agent.js`) + PHP (`agent.php`) taint agents → `/api/iast/report` |
| Payload encoders | url / double-url / base64 / html-entity WAF-bypass variants (auto when WAF blocks) |
| AI payload gen | context-aware payloads (reflection ctx + WAF + CSP + tech + param semantics) |
| **AI response reader** | verbose errors / info leaks enriched with suggested attack vectors (optional) |
| Observation engine | vuln chaining: secret × nuclei correlation + AI attack chains |
| Nuclei | template-based scanning on root + every live subdomain |
| Acunetix handoff | launch commercial scans if configured |

### HTTP engine
Context-scoped auth (`WithAuth`), per-host rate limiter, scope allowlist guard
(`ErrOutOfScope`), shared cookie jar, scan-id propagation for IAST.

### Output / UI
| Feature | Detail |
|---|---|
| Live SSE log | filter chips, per-scanner Scan sub-progress |
| Live pipeline tracker | every backend step + `N/total` sub-progress |
| Scan dashboard | severity donut, OWASP-10 coverage grid, finding-type breakdown |
| Finding inspector | OWASP/CWE/WSTG/severity/`confidence_level`/`gates_passed`/`verified`/`payload_source` tags |
| Request/Response replay | rebuild + resend exact request, view raw req+resp |
| SARIF 2.1.0 export | GitHub code-scanning / DefectDojo |
| Artifacts | JS files, JSON/MD/HTML reports, downloadable per job |
| Deep-link | `#job=<id>` to share a job view |
| AI status pill | model + `⚡` payload-gen indicator |

### Classification (auto-tagging)
Every finding auto-tagged via `classify.go`: OWASP Top-10 2021 category, CWE,
default severity, three-gate `confidence_level`, legacy `confidence`
(`firm`/`tentative`), and `verified` flag. Add a scanner → add one row → all
its findings get tagged. An `attack_surface` meta-finding includes the endpoint→param→vuln graph.

### Security hygiene
- Secrets (`auth_*`, `login_pass`, API keys) never persisted or returned —
  redacted in DB + API; worker holds originals in-memory only.
- Scope guard confines traffic to target's registrable domain + subdomains.
- AI never sees loopback/private targets.

### REST API surface
`/api/jobs` · `/api/job/:id` · `/api/logs` (SSE) · `/api/artifacts` ·
`/api/observations` · `/api/report` · `/api/sarif` · `/api/replay` ·
`/api/ai-status` · `/api/ai-analyze` · `/api/js-files` · `/api/js-content` ·
`/api/js-endpoints` · `/api/job-analysis` · `/api/vapt-checklist` ·
`/api/vapt-payloads` · `/api/iast/report` · `/api/acunetix/*` ·
`/api/subdomains/download` · `/api/download-module`.

---

## 12. What it does NOT do (honest limits)

- No business-logic testing (WSTG-4.10) — by design, needs a human.
- No multi-step auth state machine for complex SPA login chains.
- Crawl depth is moderate; very dynamic SPAs may need manual endpoint seeding.
- `tentative` findings require manual confirmation — same as every scanner.
