# IAST Agent (grey-box / AcuSensor-style)

A black-box scanner only sees responses. An **IAST agent runs inside the target
app** and watches dangerous sinks from the inside — so it confirms, with the
exact `file:line`, that tainted request input actually reached `child_process`,
`fs`, `vm`, etc. This is the one signal Acunetix's AcuSensor has that a black-box
tool can't reproduce. `agent.js` is a minimal Node.js implementation.

## How it correlates

1. The scanner tags every request with `X-AScan-Job: <job-id>` (automatic).
2. The agent binds each incoming request to a taint context (its query/header
   values + the job id) via `AsyncLocalStorage`.
3. When a patched sink fires with an argument containing one of those input
   values, the agent POSTs the hit to the scanner's collector
   (`/api/iast/report`), which attaches a **critical, server-confirmed** finding
   to that job.

## Install on the target (Node.js app)

```sh
# point at the scanner's collector, then preload the agent
IAST_COLLECTOR=http://SCANNER_HOST:PORT/api/iast/report \
  node -r /path/to/iast/agent.js your-app.js
```

Alternatives:

- Top of your entrypoint: `require('/path/to/iast/agent.js');`
- Express that doesn't go through `http.createServer(app)`:
  `app.use(require('/path/to/iast/agent.js').middleware);`

Then run a scan against the app (Web Vuln / pipeline). Confirmed sinks appear in
the job under the **iast** module.

## Sinks covered

**Node (`agent.js`, tested):**

| Sink | Vuln class |
|---|---|
| `child_process.{exec,execSync,execFile,spawn,...}` | command-injection (CWE-78) |
| `fs.{readFile,readFileSync,createReadStream,open,...}` (`..`/`/etc`/`/proc`) | path-traversal (CWE-22) |
| `vm.*` + indirect `eval` | code-injection (CWE-94) |
| `pg` / `mysql` / `mysql2` / `sequelize` `.query()` | sql-injection (CWE-89) |

Taint sources: query, request headers, **and request body** (form + JSON).

**PHP (`agent.php`, experimental — needs `uopz`):**
`system/exec/shell_exec/...` (cmd-i), `file_get_contents/include/require` (path), `mysqli_query/PDO::query/exec` (sqli), `unserialize` (deserialization). Install via `auto_prepend_file = /path/iast/agent.php` in php.ini.

**Java / .NET:** not shipped — the path is a `-javaagent` (ByteBuddy) / CLR profiler hooking the equivalent sinks and POSTing to the same `/api/iast/report` collector.

## Scope / limitations

- Grey-box by design: you must be able to install it on the target. For
  third-party targets you can't, IAST doesn't apply.
- PHP agent requires the `uopz` extension and is **untested** here — verify in
  your environment before relying on it.
