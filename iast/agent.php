<?php
/*
 * the_almighty — PHP IAST agent (grey-box, EXPERIMENTAL).
 *
 * Requires the `uopz` extension to hook internal sink functions.
 * Install via php.ini:   auto_prepend_file = /path/to/iast/agent.php
 * Configure collector:   putenv('IAST_COLLECTOR=http://SCANNER:PORT/api/iast/report')
 *                        (or set IAST_COLLECTOR in the environment)
 *
 * Without uopz it no-ops (prints a notice). The Node agent (agent.js) is the
 * tested reference; this mirrors its design for PHP stacks.
 */

if (!function_exists('uopz_set_hook')) {
    error_log('[iast] php agent: uopz extension not loaded — IAST disabled');
    return;
}

/** Gather request inputs that count as taint sources. */
function iast_inputs(): array {
    $vals = [];
    foreach ([$_GET, $_POST, $_COOKIE, $_REQUEST] as $bag) {
        array_walk_recursive($bag, function ($v) use (&$vals) {
            if (is_string($v) && strlen($v) >= 3) $vals[] = $v;
        });
    }
    foreach ($_SERVER as $k => $v) {
        if (strpos($k, 'HTTP_') === 0 && is_string($v) && strlen($v) >= 3) $vals[] = $v;
    }
    return $vals;
}

/** Report a sink hit if a tainted value reached it. */
function iast_check(string $type, string $sink, $arg): void {
    static $seen = [];
    $job = $_SERVER['HTTP_X_ASCAN_JOB'] ?? '';
    if ($job === '' || !is_string($arg)) return;
    $payload = null;
    foreach (iast_inputs() as $v) {
        if (strpos($arg, $v) !== false) { $payload = $v; break; }
    }
    if ($payload === null) return;

    $bt = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 3);
    $file = $bt[1]['file'] ?? ($bt[0]['file'] ?? '');
    $line = $bt[1]['line'] ?? ($bt[0]['line'] ?? 0);
    $key = "$type|$file:$line|$sink";
    if (isset($seen[$key])) return;
    $seen[$key] = true;

    $collector = getenv('IAST_COLLECTOR');
    if (!$collector) { error_log("[iast] $type sink $sink (no IAST_COLLECTOR)"); return; }

    $body = json_encode([
        'job_id'   => $job,
        'type'     => $type,
        'sink'     => $sink,
        'file'     => $file,
        'line'     => $line,
        'payload'  => $payload,
        'evidence' => substr($arg, 0, 200),
    ]);
    // Fire-and-forget POST.
    $ctx = stream_context_create(['http' => [
        'method' => 'POST',
        'header' => "Content-Type: application/json\r\n",
        'content' => $body,
        'timeout' => 2,
    ]]);
    @file_get_contents($collector, false, $ctx);
}

// ── Hook the sinks ───────────────────────────────────────────────────────────
foreach (['system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open'] as $fn) {
    @uopz_set_hook($fn, function (...$a) use ($fn) {
        iast_check('command-injection', $fn, $a[0] ?? '');
    });
}
@uopz_set_hook('file_get_contents', function ($p = '') {
    if (is_string($p) && (strpos($p, '..') !== false || strpos($p, '/etc') === 0)) {
        iast_check('path-traversal', 'file_get_contents', $p);
    }
});
@uopz_set_hook('include', function ($p = '') { iast_check('path-traversal', 'include', (string)$p); });
@uopz_set_hook('require', function ($p = '') { iast_check('path-traversal', 'require', (string)$p); });
@uopz_set_hook('mysqli_query', function ($link = null, $q = '') {
    iast_check('sql-injection', 'mysqli_query', (string)$q);
});
@uopz_set_hook('PDO', 'query', function ($q = '') { iast_check('sql-injection', 'PDO::query', (string)$q); });
@uopz_set_hook('PDO', 'exec', function ($q = '') { iast_check('sql-injection', 'PDO::exec', (string)$q); });
@uopz_set_hook('unserialize', function ($s = '') { iast_check('deserialization', 'unserialize', (string)$s); });

error_log('[iast] php agent active (uopz)');
