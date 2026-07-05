'use strict';
/*
 * the_almighty — Node.js IAST agent (grey-box, AcuSensor-style).
 *
 * Install on the TARGET app's server. It instruments dangerous sinks
 * (child_process, fs, vm) and, when a request carrying our scan header
 * (X-AScan-Job) causes tainted input to reach a sink, reports the exact
 * file:line + sink back to the scanner's collector. This confirms vulns
 * server-side — the signal a black-box scanner cannot produce.
 *
 * Usage (pick one):
 *   IAST_COLLECTOR=http://SCANNER_HOST:PORT/api/iast/report node -r ./iast/agent.js app.js
 *   // or at the very top of your entrypoint:  require('./iast/agent.js');
 *   // Express without http.createServer(app):  app.use(require('./iast/agent.js').middleware);
 *
 * Env:
 *   IAST_COLLECTOR  required — full URL of the scanner's /api/iast/report endpoint
 */

const http = require('http');
const https = require('https');
const { URL } = require('url');
const { AsyncLocalStorage } = require('async_hooks');

const COLLECTOR = process.env.IAST_COLLECTOR || '';
const als = new AsyncLocalStorage();
const seen = new Set(); // dedupe key -> already reported

// ── per-request taint context ────────────────────────────────────────────────
function buildStore(req) {
  const inputs = new Set();
  try {
    const u = new URL(req.url, 'http://x');
    for (const v of u.searchParams.values()) if (v && v.length >= 3) inputs.add(v);
  } catch (e) {}
  for (const k in req.headers) {
    const v = req.headers[k];
    if (typeof v === 'string' && v.length >= 3) inputs.add(v);
  }
  return { jobId: req.headers['x-ascan-job'] || '', inputs };
}

// captureBody buffers the request body (passively — other listeners still get
// the chunks) and folds its form/JSON values into the taint set as they arrive.
function captureBody(req, store) {
  let raw = '';
  req.on('data', (c) => { if (raw.length < 65536) raw += c.toString(); });
  req.on('end', () => {
    // Re-bind the taint store for THIS emit so the app's own 'end' handler (and
    // any sink it calls synchronously) sees it — EventEmitter callbacks don't
    // inherit AsyncLocalStorage automatically.
    als.enterWith(store);
    try {
      const ct = (req.headers['content-type'] || '').toLowerCase();
      if (ct.includes('application/json')) {
        collectValues(JSON.parse(raw), store.inputs);
      } else if (ct.includes('form-urlencoded')) {
        for (const pair of raw.split('&')) {
          const v = decodeURIComponent((pair.split('=')[1] || '').replace(/\+/g, ' '));
          if (v && v.length >= 3) store.inputs.add(v);
        }
      }
    } catch (e) {}
  });
}

function collectValues(obj, set, depth) {
  if (depth > 4 || obj == null) return;
  if (typeof obj === 'string') { if (obj.length >= 3) set.add(obj); return; }
  if (typeof obj === 'object') for (const k in obj) collectValues(obj[k], set, (depth || 0) + 1);
}

// Express/connect middleware (use when the server isn't wrapped below). Mount it
// AFTER your body parser to also taint req.body values.
function middleware(req, res, next) {
  const store = buildStore(req);
  if (req.body) collectValues(req.body, store.inputs);
  als.run(store, () => next());
}

// Wrap http(s).createServer so every request runs inside the taint context.
function wrapCreateServer(orig) {
  return function (...args) {
    const listener = args.find((a) => typeof a === 'function');
    if (listener) {
      const wrapped = function (req, res) {
        const store = buildStore(req);
        als.run(store, () => {
          captureBody(req, store);
          listener.call(this, req, res);
        });
      };
      args = args.map((a) => (a === listener ? wrapped : a));
    }
    return orig.apply(this, args);
  };
}
http.createServer = wrapCreateServer(http.createServer);
https.createServer = wrapCreateServer(https.createServer);

// ── taint check + reporting ──────────────────────────────────────────────────
function taintedValue(s) {
  const st = als.getStore();
  if (!st || !st.jobId || typeof s !== 'string') return null;
  for (const v of st.inputs) if (s.includes(v)) return v;
  return null;
}

function callerLoc() {
  const stack = (new Error().stack || '').split('\n');
  for (const line of stack) {
    if (line.includes('agent.js') || !line.includes('(')) continue;
    const m = line.match(/\(?([^()]+):(\d+):(\d+)\)?$/);
    if (m && !m[1].includes('node:')) return { file: m[1], line: parseInt(m[2], 10) };
  }
  return { file: '', line: 0 };
}

function report(type, sink, arg) {
  const st = als.getStore();
  if (!st || !st.jobId) return;
  const payload = taintedValue(arg);
  if (!payload) return;
  const loc = callerLoc();
  const key = type + '|' + loc.file + ':' + loc.line + '|' + sink;
  if (seen.has(key)) return;
  seen.add(key);
  post({
    job_id: st.jobId,
    type,
    sink,
    file: loc.file,
    line: loc.line,
    payload,
    evidence: String(arg).slice(0, 200),
  });
}

function post(body) {
  if (!COLLECTOR) {
    console.error('[iast] sink hit but IAST_COLLECTOR not set:', body.type, body.sink);
    return;
  }
  try {
    const u = new URL(COLLECTOR);
    const data = JSON.stringify(body);
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(
      { hostname: u.hostname, port: u.port, path: u.pathname, method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } },
      (res) => res.resume()
    );
    req.on('error', () => {});
    req.write(data);
    req.end();
  } catch (e) {}
}

// ── sink instrumentation ─────────────────────────────────────────────────────
(function patchChildProcess() {
  const cp = require('child_process');
  for (const fn of ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync']) {
    const orig = cp[fn];
    if (!orig) continue;
    cp[fn] = function (cmd, ...rest) {
      try {
        let s = Array.isArray(cmd) ? cmd.join(' ') : String(cmd);
        if (Array.isArray(rest[0])) s += ' ' + rest[0].join(' ');
        report('command-injection', 'child_process.' + fn, s);
      } catch (e) {}
      return orig.apply(this, [cmd, ...rest]);
    };
  }
})();

(function patchFs() {
  const fs = require('fs');
  for (const fn of ['readFile', 'readFileSync', 'createReadStream', 'open', 'openSync']) {
    const orig = fs[fn];
    if (!orig) continue;
    fs[fn] = function (p, ...rest) {
      try {
        const s = String(p);
        if (s.includes('..') || s.startsWith('/etc') || s.startsWith('/proc')) {
          report('path-traversal', 'fs.' + fn, s);
        }
      } catch (e) {}
      return orig.apply(this, [p, ...rest]);
    };
  }
})();

(function patchVm() {
  const vm = require('vm');
  for (const fn of ['runInNewContext', 'runInThisContext', 'runInContext', 'compileFunction']) {
    const orig = vm[fn];
    if (!orig) continue;
    vm[fn] = function (code, ...rest) {
      try { report('code-injection', 'vm.' + fn, String(code)); } catch (e) {}
      return orig.apply(this, [code, ...rest]);
    };
  }
  // Indirect eval — global.eval / (0,eval)(x). Direct eval(x) in user code is
  // lexical and cannot be intercepted.
  const _eval = global.eval;
  global.eval = function (code) {
    try { report('code-injection', 'eval', String(code)); } catch (e) {}
    return _eval(code);
  };
})();

// SQL sinks — best-effort across common drivers. The first string argument is the
// query; if it contains tainted input we report sql-injection. Each is guarded so
// a missing driver is simply skipped.
(function patchSQL() {
  const wrapQuery = (proto, label) => {
    if (!proto || typeof proto.query !== 'function' || proto.__iast) return;
    proto.__iast = true;
    const orig = proto.query;
    proto.query = function (sql, ...rest) {
      try {
        const s = typeof sql === 'string' ? sql : (sql && (sql.text || sql.sql)) || '';
        report('sql-injection', label, s);
      } catch (e) {}
      return orig.apply(this, [sql, ...rest]);
    };
  };
  const tryReq = (name) => { try { return require(name); } catch (e) { return null; } };

  const pg = tryReq('pg');
  if (pg && pg.Client) wrapQuery(pg.Client.prototype, 'pg.Client.query');

  const mysql2 = tryReq('mysql2');
  if (mysql2 && mysql2.Connection) wrapQuery(mysql2.Connection.prototype, 'mysql2.query');
  const mysql2c = tryReq('mysql2/lib/connection');
  if (mysql2c && mysql2c.prototype) wrapQuery(mysql2c.prototype, 'mysql2.query');

  const mysql = tryReq('mysql');
  const myConn = tryReq('mysql/lib/Connection');
  if (myConn && myConn.prototype) wrapQuery(myConn.prototype, 'mysql.query');
  void mysql;

  const Sequelize = tryReq('sequelize');
  const seqProto = Sequelize && (Sequelize.prototype || (Sequelize.Sequelize && Sequelize.Sequelize.prototype));
  if (seqProto) wrapQuery(seqProto, 'sequelize.query');
})();

console.error('[iast] agent active' + (COLLECTOR ? ' → ' + COLLECTOR : ' (set IAST_COLLECTOR)'));

module.exports = { middleware };
