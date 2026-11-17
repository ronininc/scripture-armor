import './keychain-tripwire.mjs';
// Release-gate harness plumbing (TEST-ONLY). Nothing here is product code and nothing here is shipped.
// Every product action in the release gate runs the PACKAGED app's own code (Contents/Resources/armor) on the
// app's OWN bundled node; this module only records results, spawns processes and makes disposable homes.
import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';

const TRIPWIRE = path.join(path.dirname(new URL(import.meta.url).pathname), 'keychain-tripwire.mjs');
let GUARD = null; // { binDir, marker }

/** Owner Keychain hold: fake `security` first on PATH + a marker file every tripwire writes to. Call once, first. */
export function setupKeychainGuard(dir) {
  const binDir = path.join(dir, 'fake-bin'); fs.mkdirSync(binDir, { recursive: true });
  const marker = path.join(dir, 'KEYCHAIN-ATTEMPT.log');
  fs.writeFileSync(path.join(binDir, 'security'), `#!/bin/sh\necho "$(date -u +%FT%TZ) pid $$ BLOCKED fake security on PATH: $*" >> '${marker}'\necho 'KEYCHAIN TRIPWIRE: security blocked by the release-gate harness' >&2\nexit 97\n`, { mode: 0o755 });
  GUARD = { binDir, marker };
  process.env.HARNESS_KEYCHAIN_MARKER = marker;
  process.env.PATH = `${binDir}:${process.env.PATH}`;
  return GUARD;
}
export const keychainAttempts = () => (GUARD && fs.existsSync(GUARD.marker) ? fs.readFileSync(GUARD.marker, 'utf8').trim().split('\n').filter(Boolean) : []);
/** Every node child gets the tripwire via --import, except lb-host (refuses module-loading flags by design). */
export { guardEnv };
export function guardArgs(cmd, args) {
  // harness lib scripts import the tripwire statically themselves (the bundle driver must keep a flag-free execArgv,
  // because it runs lb-host's runCli, which refuses module-loading flags)
  if (!/(^|\/)node$/.test(String(cmd)) || args[0] === '--import' || /lb-host\.mjs$/.test(String(args[0] ?? '')) || String(args[0] ?? '').startsWith(path.dirname(TRIPWIRE) + path.sep)) return args;
  return ['--import', TRIPWIRE, ...args];
}
const guardEnv = (env) => (env && GUARD ? { ...env, HARNESS_KEYCHAIN_MARKER: GUARD.marker, PATH: env.PATH && !env.PATH.startsWith(GUARD.binDir) ? `${GUARD.binDir}:${env.PATH}` : env.PATH } : env);

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
export const sha256File = (f) => sha256(fs.readFileSync(f));
const clip = (v, n = 600) => { const s = typeof v === 'string' ? v : JSON.stringify(v); return s && s.length > n ? `${s.slice(0, n)}…(${s.length} chars)` : s; };

/** Check recorder. Every check is pass | fail | not-run | info, with the observed value. Nothing is dropped. */
export function createRecorder({ logFile = null } = {}) {
  const checks = [];
  let section = 'setup';
  const write = (line) => { console.log(line); if (logFile) fs.appendFileSync(logFile, `${line}\n`); };
  const add = (status, name, observed, extra = {}) => {
    const c = { section, n: checks.length + 1, status, name, observed: observed === undefined ? null : observed, ...extra, at: new Date().toISOString() };
    checks.push(c);
    write(`${status.toUpperCase().padEnd(7)} [${section}] ${name}${observed === undefined || observed === null ? '' : ` — ${clip(observed)}`}`);
    return c;
  };
  return {
    checks,
    section(name) { section = name; write(`\n===== ${name} =====`); },
    check(name, ok, observed, expected) { return add(ok ? 'pass' : 'fail', name, observed, expected === undefined ? {} : { expected }); },
    notRun(name, reason) { return add('not-run', name, reason); },
    info(name, observed) { return add('info', name, observed); },
    /** Run fn; an exception is a recorded failure of that step, never a silent skip. */
    async step(name, fn) {
      try { return await fn(); } catch (e) { add('fail', `${name} (threw)`, String(e?.stack || e).slice(0, 1200)); return undefined; }
    },
    log: write,
    summary() {
      const by = (s) => checks.filter((c) => c.status === s).length;
      const sections = {};
      for (const c of checks) { const s = (sections[c.section] ??= { pass: 0, fail: 0, 'not-run': 0, info: 0 }); s[c.status]++; }
      return { pass: by('pass'), fail: by('fail'), notRun: by('not-run'), info: by('info'), sections };
    },
  };
}

/** A private temp dir short enough for vaultd's Unix sockets (<home>/.scripture-armor/owner/vaultd.sock.owner < 104 bytes). */
export function shortTempDir(prefix) {
  const deepest = path.join('.scripture-armor', 'owner', 'vaultd.sock.owner');
  for (const base of [os.tmpdir(), '/tmp']) {
    let real; try { real = fs.realpathSync(base); } catch { continue; }
    if (Buffer.byteLength(path.join(real, `${prefix}XXXXXX`, deepest)) < 100) return fs.realpathSync(fs.mkdtempSync(path.join(real, prefix)));
  }
  throw new Error('no temp base short enough for the daemon sockets');
}

/** Minimal environment: no Homebrew/system node on PATH, HOME + TMPDIR pointed at the disposable home. */
export function isolatedEnv(home, extra = {}) {
  return { PATH: `${GUARD ? `${GUARD.binDir}:` : ''}/usr/bin:/bin:/usr/sbin:/sbin`, HOME: home, TMPDIR: `${home}/`, LANG: 'C', ...extra };
}

export function runSync(cmd, args, { env, input, timeout = 120000, cwd } = {}) {
  const t0 = Date.now();
  const r = spawnSync(cmd, guardArgs(cmd, args), { env: guardEnv(env), input, timeout, cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  return { code: r.status, signal: r.signal, stdout: r.stdout ?? '', stderr: r.stderr ?? '', ms: Date.now() - t0, error: r.error ? String(r.error.message) : null };
}

/**
 * Run a product CLI that reads its answers one line at a time from stdin (`--passphrase-stdin`; it announces each
 * read on stderr with "(reading one line from stdin)"). answer({ index, words, stdout, stderr }) returns the next
 * line, or null to close stdin. `words` is the recovery-word list the CLI showed on stdout ({"state":"recovery-words"}),
 * if any. Resolves with { code, signal, stdout, stderr, ms, prompts, words, wordsShownTimes }.
 */
export function runInteractive(cmd, args, { env, answer, timeout = 300000, cwd } = {}) {
  const t0 = Date.now();
  return new Promise((resolve) => {
    const p = spawn(cmd, guardArgs(cmd, args), { env: guardEnv(env), cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '', prompts = 0, words = null, closed = false;
    const to = setTimeout(() => p.kill('SIGKILL'), timeout);
    const feed = () => {
      const n = stderr.split('(reading one line from stdin)').length - 1;
      while (!closed && prompts < n) {
        const a = answer({ index: prompts++, words, stdout, stderr });
        if (a === null || a === undefined) { closed = true; p.stdin.end(); return; }
        p.stdin.write(`${a}\n`);
      }
    };
    p.stdout.on('data', (d) => { stdout += d; if (!words) for (const m of jsonLines(stdout)) if (m.state === 'recovery-words') words = m.words; });
    p.stderr.on('data', (d) => { stderr += d; feed(); });
    p.stdin.on('error', () => {});
    p.on('close', (code, signal) => { clearTimeout(to); resolve({ code, signal, stdout, stderr, ms: Date.now() - t0, prompts, words, wordsShownTimes: stdout.split('"state":"recovery-words"').length - 1 }); });
  });
}

export function lastJson(text) {
  const lines = String(text || '').trim().split('\n').reverse();
  for (const l of lines) { const t = l.trim(); if (t.startsWith('{') || t.startsWith('[')) { try { return JSON.parse(t); } catch {} } }
  try { return JSON.parse(text); } catch { return null; }
}
export const jsonLines = (text) => String(text || '').split('\n').map((l) => l.trim()).filter((l) => l.startsWith('{')).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);

/** Start a long-running process; resolves when `ready(outputSoFar)` is true. */
export async function startProcess(cmd, args, { env, ready, timeoutMs = 60000, input = null, cwd } = {}) {
  const p = spawn(cmd, guardArgs(cmd, args), { env: guardEnv(env), cwd, stdio: ['pipe', 'pipe', 'pipe'] });
  const h = { proc: p, out: '' };
  p.stdout.on('data', (d) => { h.out += d; }); p.stderr.on('data', (d) => { h.out += d; });
  if (input !== null) p.stdin.end(input); else p.stdin.end();
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    if (ready(h.out)) return h;
    if (p.exitCode !== null || p.signalCode) throw new Error(`process exited early (${p.exitCode ?? p.signalCode}): ${h.out.slice(-800)}`);
    await sleep(100);
  }
  p.kill('SIGKILL');
  throw new Error(`process not ready after ${timeoutMs} ms: ${h.out.slice(-800)}`);
}
export async function stopProcess(h, signal = 'SIGTERM', waitMs = 5000) {
  if (!h?.proc || h.proc.exitCode !== null || h.proc.signalCode) return h?.proc?.exitCode ?? h?.proc?.signalCode ?? null;
  h.proc.kill(signal);
  for (let i = 0; i < waitMs / 100 && h.proc.exitCode === null && !h.proc.signalCode; i++) await sleep(100);
  if (h.proc.exitCode === null && !h.proc.signalCode) { h.proc.kill('SIGKILL'); await sleep(200); }
  return h.proc.exitCode ?? h.proc.signalCode;
}

/** NDJSON request over a Unix socket; resolves with every message until `until(msg)` or timeout. */
export function socketRpc(sock, obj, until = () => true, timeoutMs = 10000) {
  return new Promise((resolve) => {
    const c = net.connect(sock); const msgs = []; let buf = '';
    const done = () => { clearTimeout(to); try { c.destroy(); } catch {} resolve(msgs); };
    const to = setTimeout(done, timeoutMs);
    c.on('connect', () => c.write(`${JSON.stringify(obj)}\n`));
    c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) { try { msgs.push(JSON.parse(l)); } catch { msgs.push({ raw: l }); } if (until(msgs.at(-1))) return done(); } } });
    c.on('error', (e) => { msgs.push({ ok: false, error: `socket:${e.code}` }); done(); });
    c.on('close', done);
  });
}

/** Raw HTTP/1.1 request on a TCP socket (no fetch: the Host header is exactly what we write, or absent). */
export function rawHttp(port, lines, { host = '127.0.0.1', timeoutMs = 5000 } = {}) {
  return new Promise((resolve) => {
    const c = net.connect(port, host); let buf = '';
    const to = setTimeout(() => { c.destroy(); resolve({ status: null, error: 'timeout', head: buf.slice(0, 200) }); }, timeoutMs);
    c.on('connect', () => c.write(`${lines.join('\r\n')}\r\n\r\n`));
    c.on('data', (d) => { buf += d; });
    c.on('close', () => { clearTimeout(to); const m = /^HTTP\/1\.[01] (\d{3})/.exec(buf); resolve({ status: m ? Number(m[1]) : null, head: buf.split('\r\n\r\n')[0].slice(0, 400), body: buf.split('\r\n\r\n').slice(1).join('\r\n\r\n') }); });
    c.on('error', (e) => { clearTimeout(to); resolve({ status: null, error: e.code }); });
  });
}

/** Byte-level snapshot of a directory tree: every entry's type, mode, size and content hash (symlink targets too). */
export function treeSnapshot(root) {
  const out = [];
  const walk = (d) => {
    for (const name of fs.readdirSync(d).sort()) {
      const p = path.join(d, name); const rel = path.relative(root, p); const st = fs.lstatSync(p);
      if (st.isSymbolicLink()) out.push(`L ${rel} -> ${fs.readlinkSync(p)}`);
      else if (st.isDirectory()) { out.push(`D ${rel} ${(st.mode & 0o7777).toString(8)}`); walk(p); }
      else if (st.isFile()) out.push(`F ${rel} ${(st.mode & 0o7777).toString(8)} ${st.size} ${sha256File(p)}`);
      else out.push(`? ${rel}`);
    }
  };
  walk(root);
  return out;
}
export function diffSnapshots(a, b) {
  const sa = new Set(a), sb = new Set(b);
  return { removedOrChanged: a.filter((x) => !sb.has(x)).slice(0, 40), addedOrChanged: b.filter((x) => !sa.has(x)).slice(0, 40), identical: a.length === b.length && a.every((x, i) => x === b[i]) };
}

/** Recursively search a directory for any of the needles (byte search); returns [{file, needle}]. */
export function findNeedles(root, needles, { skip = () => false } = {}) {
  const hits = [];
  const walk = (d) => {
    let names; try { names = fs.readdirSync(d); } catch { return; }
    for (const n of names) {
      const p = path.join(d, n); let st; try { st = fs.lstatSync(p); } catch { continue; }
      if (skip(p)) continue;
      if (st.isDirectory()) walk(p);
      else if (st.isFile() && st.size < 32 * 1024 * 1024) { const b = fs.readFileSync(p); for (const [label, nd] of Object.entries(needles)) if (b.includes(nd)) hits.push({ file: path.relative(root, p), needle: label }); }
    }
  };
  walk(root);
  return hits;
}

export function modeOf(p) { try { return (fs.lstatSync(p).mode & 0o777).toString(8); } catch { return null; } }
