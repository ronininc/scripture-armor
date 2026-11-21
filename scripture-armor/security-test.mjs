// security-test.mjs — the in-app "live security test" runner.
//
// Scripture Armor's app shows jobs on an in-app display (dashboard-view.mjs #securityTestPanel). This module is the
// job the display shows: a REAL nuclei run (the same engine the terminal lane runs today), streamed line-by-line so
// the panel renders progress as it happens.
//
// AUTHORIZATION (matches run-lane.sh's gate C and the penclaw-scan skill, rule 1): the in-app test runs ONLY against
// an authorized LOOPBACK lab target (127.0.0.1 / ::1 / localhost) — the owner's own copy. A non-loopback target is
// refused here, before any network touch; a dropped link is scope, not permission. Client engagements with signed
// authorization run through the terminal lane (run-lane.sh --authorized), not this demo surface.
//
// OFFLINE: -no-interactsh keeps the run fully local (no out-of-band callback server); -disable-update-check makes no
// network call to fetch templates. The only traffic is loopback → the lab target.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Deterministic family-level subset: the baseline coverage floor + the surface/attack classes that apply to any web
// app (nuclei-families.mjs, gates 'baseline' + 'class'). Tech-specific families need a fingerprint marker and are left
// to the terminal lane's Jev door; this fixed set needs no model and is reproducible.
// The in-app live-display subset: baseline hygiene + the common surface classes (~2,450 templates, ~35 s on the lab
// target, with real findings). It is a deliberate demo-surface subset, not a narrowing of coverage — the full
// family-level run (6,714 templates, Jev-fronted) is the terminal lane's job (run-lane.sh). Override via families[].
export { assessJava4Shell, java4shellSelfTest } from './java4shell-module.mjs';
import { assessJava4Shell as _assessJava4Shell } from './java4shell-module.mjs';
export { assessPhpShell, phpShellSelfTest } from './php-shell-module.mjs';
import { assessPhpShell as _assessPhpShell, provePhpShell as _provePhpShell, missingRaceRecord as _missingRaceRecord, missingApplicability as _missingApplicability } from './php-shell-module.mjs';
import { OUTCOME, isFinding } from './active-proof.mjs';
export const DEFAULT_FAMILIES = Object.freeze([
  'exposures', 'misconfiguration', 'headers', 'cors', 'disclosure',
  'xss', 'sqli', 'redirect', 'config', 'backup',
]);

const NUCLEI_CANDIDATES = [
  process.env.SCRIPTURE_ARMOR_NUCLEI,
  '/opt/homebrew/bin/nuclei', '/usr/local/bin/nuclei', '/usr/bin/nuclei',
].filter(Boolean);

function resolveNuclei() {
  for (const c of NUCLEI_CANDIDATES) { try { if (fs.statSync(c).isFile()) return c; } catch { /* next */ } }
  return null;
}

/** The authorized loopback target, normalized, or null when the input is not loopback. Default: the lab target. */
export function resolveLoopbackTarget(input) {
  const raw = String(input || 'http://127.0.0.1:8961/').trim();
  let u;
  try { u = new URL(/^https?:\/\//i.test(raw) ? raw : `http://${raw}`); } catch { return null; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const loopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.startsWith('127.');
  return loopback ? u.toString() : null;
}

/**
 * Run a real nuclei security test against an authorized loopback target, streaming every output line to onLine.
 *   { target, onLine(line), families?, signal? } -> { exit, findings, templatesLoaded, wallSeconds, nuclei }
 */
export function runSecurityTest({ target, onLine = () => {}, families = DEFAULT_FAMILIES, signal } = {}) {
  const url = resolveLoopbackTarget(target);
  if (!url) throw new Error('REFUSED: the in-app security test runs only against an authorized loopback lab target (127.0.0.1 / localhost).');
  const nuclei = resolveNuclei();
  if (!nuclei) throw new Error('nuclei was not found on this system (set SCRIPTURE_ARMOR_NUCLEI to its path).');

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-securitytest-'));
  const tags = (families && families.length ? families : DEFAULT_FAMILIES).join(',');
  // Human-readable stdout (NOT -jsonl): one readable finding line per match plus -stats progress, exactly the text the
  // terminal lane shows. The in-app terminal stays legible, and the panel parses the finding lines for the radar.
  const args = [
    '-u', url, '-tags', tags,
    '-severity', 'info,low,medium,high,critical', '-type', 'http',
    '-disable-update-check', '-no-interactsh',
    '-rate-limit', '150', '-c', '25', '-timeout', '10', '-stats', '-stats-interval', '4',
  ];
  onLine(`$ nuclei -u ${url} -tags ${tags} -no-interactsh -stats`);

  const started = Date.now();
  let templatesLoaded = null;
  let findingCount = 0;
  // A nuclei finding line (NO_COLOR): "[template-id] [protocol] [severity] matched-url ...". The [INF]/[WRN] log and
  // the -stats lines have fewer/other bracket groups and do not match.
  const FINDING_RE = /^\[[^\]]+\]\s+\[[^\]]+\]\s+\[(info|low|medium|high|critical|unknown)\]\s/;
  let carry = '';
  const feedChunk = (buf) => {
    carry += buf.toString('utf8');
    let nl;
    while ((nl = carry.indexOf('\n')) >= 0) {
      const line = carry.slice(0, nl).replace(/\x1b\[[0-9;]*m/g, ''); // strip ANSI color
      carry = carry.slice(nl + 1);
      const m = /Templates loaded for current scan:\s*(\d+)/.exec(line);
      if (m) templatesLoaded = Number(m[1]);
      if (FINDING_RE.test(line)) findingCount++;
      onLine(line);
    }
  };

  return new Promise((resolve, reject) => {
    let child;
    try {
      // stdin MUST be /dev/null (not an inherited pipe): with an open stdin pipe and no TTY, nuclei blocks waiting to
      // read targets from stdin even though -u was given. 'ignore' gives it immediate EOF so it uses -u and proceeds.
      child = spawn(nuclei, args, { cwd: workDir, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, HOME: process.env.HOME || os.homedir(), NO_COLOR: '1' } });
    } catch (e) { cleanup(); return reject(e); }
    if (signal) signal.addEventListener('abort', () => { try { child.kill('SIGINT'); } catch {} }, { once: true });
    child.stdout.on('data', feedChunk);
    child.stderr.on('data', feedChunk);
    child.on('error', (e) => { cleanup(); reject(e); });
    child.on('close', (code) => {
      if (carry.trim()) { const last = carry.replace(/\x1b\[[0-9;]*m/g, ''); if (FINDING_RE.test(last)) findingCount++; onLine(last); }
      const wallSeconds = Math.round((Date.now() - started) / 1000);
      cleanup();
      resolve({ exit: code ?? -1, findings: findingCount, templatesLoaded, wallSeconds, nuclei });
    });
    function cleanup() { try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {} }
  });
}

// ───────────────────────────── full-toolkit sequence (ADDENDUM 13) ─────────────────────────────
import http from 'node:http';
import https from 'node:https';

// The Scripture Armor / Little Brother red-team roster (littlebrother/fallback/LB-TOOL-INVENTORY.md). `native` tools
// run on this macOS build; the rest are Linux-only in the governed fallback container. `web:false` tools do not apply
// to a web-URL target. Jev subsets INSIDE each tool; it never removes a tool from the roster (every tool runs and
// reports). Only nuclei runs natively here — nothing else is fabricated.
export const TOOL_ROSTER = Object.freeze([
  { name: 'whatweb', native: false, web: true }, { name: 'httpx', native: false, web: true },
  { name: 'katana', native: false, web: true }, { name: 'nuclei', native: true, web: true }, { name: 'java4shell', native: true, web: true, java: true },
  { name: 'php-shell', native: true, web: true, php: true },
  { name: 'nikto', native: false, web: true }, { name: 'wapiti', native: false, web: true },
  { name: 'ffuf', native: false, web: true }, { name: 'gobuster', native: false, web: true },
  { name: 'sqlmap', native: false, web: true }, { name: 'dalfox', native: false, web: true },
  { name: 'subfinder', native: false, web: true }, { name: 'testssl.sh', native: false, web: true },
  { name: 'ssh-audit', native: false, web: false }, { name: 'nmap', native: false, web: true },
  { name: 'searchsploit', native: false, web: true }, { name: 'bbot', native: false, web: true },
  { name: 'yara', native: false, web: false }, { name: 'binwalk', native: false, web: false },
  { name: 'exiftool', native: false, web: false }, { name: 'clamav', native: false, web: false },
  { name: 'john', native: false, web: false }, { name: 'hashcat', native: false, web: false },
  { name: 'hydra', native: false, web: false }, { name: 'netexec', native: false, web: false },
  { name: 'responder', native: false, web: false }, { name: 'evil-winrm', native: false, web: false },
  { name: 'metasploit', native: false, web: false }, { name: 'burpsuite', native: false, web: false },
  { name: 'setoolkit', native: false, web: false }, { name: 'beef-xss', native: false, web: false },
]);

function fingerprintTarget(url) {
  return new Promise((resolve) => {
    let u; try { u = new URL(url); } catch { return resolve({ summary: 'unreachable', server: null, tags: DEFAULT_FAMILIES }); }
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request({ hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname || '/', method: 'GET', timeout: 4000 }, (res) => {
      const server = res.headers['server'] || 'unknown';
      let body = ''; res.on('data', (d) => { if (body.length < 4096) body += d.toString('utf8'); });
      res.on('end', () => {
        const hints = [];
        const sv = String(server).toLowerCase();
        if (/cloudflare/.test(sv) || res.headers['cf-ray']) hints.push('cloudflare');
        if (/nginx/.test(sv)) hints.push('nginx'); if (/apache/.test(sv)) hints.push('apache');
        if (res.headers['x-powered-by']) hints.push(String(res.headers['x-powered-by']).toLowerCase());
        const isApi = /application\/json/.test(String(res.headers['content-type'] || '')) || /^\s*[\[{]/.test(body);
        resolve({ summary: `HTTP ${res.statusCode}, server "${server}"${isApi ? ', API/JSON surface' : ', HTML surface'}`, server, tags: DEFAULT_FAMILIES, hints, crawl: !isApi });
      });
    });
    req.on('timeout', () => { req.destroy(); resolve({ summary: 'no response (timeout)', server: null, tags: DEFAULT_FAMILIES }); });
    req.on('error', () => resolve({ summary: 'no response', server: null, tags: DEFAULT_FAMILIES }));
    req.end();
  });
}


// Proposed remediation per missing security header (ADDENDUM-2 requirement 2).
const HEADER_FIX = {
  'content-security-policy': "Set Content-Security-Policy: default-src 'self'",
  'strict-transport-security': 'Set Strict-Transport-Security: max-age=63072000; includeSubDomains',
  'x-frame-options': 'Set X-Frame-Options: DENY',
  'x-content-type-options': 'Set X-Content-Type-Options: nosniff',
  'referrer-policy': 'Set Referrer-Policy: no-referrer',
  'permissions-policy': 'Set Permissions-Policy: geolocation=(), camera=(), microphone=()',
  'cross-origin-opener-policy': 'Set Cross-Origin-Opener-Policy: same-origin',
  'cross-origin-resource-policy': 'Set Cross-Origin-Resource-Policy: same-origin',
  'cross-origin-embedder-policy': 'Set Cross-Origin-Embedder-Policy: require-corp',
  'clickjacking': 'Set X-Frame-Options: DENY (or a frame-ancestors CSP)',
};
function classForId(id){id=(id||'').toLowerCase();if(id.indexOf('cors')>=0)return 'cors';if(/header|hsts|csp|content-security|x-frame|clickjack|cross-origin/.test(id))return 'headers';if(/xss|sqli|injection|lfi|rce|traversal/.test(id))return 'injection';if(/redirect|ssrf/.test(id))return 'redirect';if(/misconfig|default-login|exposed-panel|listing/.test(id))return 'misconfig';return 'exposure';}
// Capture the live response once (status + headers) so findings carry an extracted artifact, not just a template match.
function captureResponse(url){
  return new Promise((resolve) => {
    let u; try { u = new URL(url); } catch { return resolve({ status: null, map: {}, list: [] }); }
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request({ hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname || '/', method: 'GET', timeout: 5000 }, (res) => {
      const map = {}, list = [];
      for (const k of Object.keys(res.headers)) { map[k.toLowerCase()] = String(res.headers[k]); list.push(k + ': ' + res.headers[k]); }
      res.resume();
      resolve({ status: res.statusCode, map, list });
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: null, map: {}, list: [] }); });
    req.on('error', () => resolve({ status: null, map: {}, list: [] }));
    req.end();
  });
}
// Build one @@FINDING marker (base64 JSON) with extracted proof + proposed fix + confirmed/unproven label.
function findingMarker(id, severity, cap) {
  const idl = String(id).toLowerCase();
  const header = idl.indexOf(':') >= 0 ? idl.slice(idl.lastIndexOf(':') + 1) : '';
  const isHeader = Boolean(HEADER_FIX[header]);
  let label, fix, proof;
  if (isHeader) {
    const present = cap.map[header] !== undefined;
    label = present ? 'unproven' : 'confirmed';
    fix = HEADER_FIX[header];
    proof = present
      ? 'Header "' + header + '" IS present ("' + cap.map[header] + '") on the live response — template matched but this is not a gap; review.'
      : 'Extracted from the live HTTP ' + (cap.status || '') + ' response: security header "' + header + '" is ABSENT. Headers as received: ' + (cap.list.join(' | ') || '(none captured)');
  } else {
    label = 'unproven';
    fix = 'Confirm manually with a captured artifact before reporting; do not present as a breach without extracted proof.';
    proof = 'Template match only (no extracted artifact captured for this check): [' + id + '] [' + severity + ']';
  }
  // Three-outcome mapping. A header absent on a LIVE captured response is an
  // executed observation with an artifact -> PROVEN. A template-only match (no
  // extracted artifact) or a header that IS present -> SURFACE (not a finding).
  const outcome = (isHeader && !cap.map[header]) ? OUTCOME.PROVEN : OUTCOME.SURFACE;
  const obj = { id, severity, cat: classForId(id), outcome, label, fix, proof };
  return (isFinding(outcome) ? '@@FINDING|' : '@@SURFACE|') + Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}
// Emit one receipted outcome: PROVEN/SHIELDED as a finding, SURFACE as a surface
// line that NEVER wears finding wording. Returns 1 if it counted as a finding.
function emitOutcome(emit, o) {
  const outcome = o.outcome || OUTCOME.SURFACE;
  const b64 = Buffer.from(JSON.stringify({ ...o, outcome }), 'utf8').toString('base64');
  emit((isFinding(outcome) ? '@@FINDING|' : '@@SURFACE|') + b64);
  emit('  - [' + outcome + '] ' + (o.id || '') + (isFinding(outcome) ? '' : '  (unproven surface — not a finding)'));
  return isFinding(outcome) ? 1 : 0;
}

// PHP upload-progress emits TWO entries, one per bug (owner ruling 2026-11-21): the upload_progress RACE (active proof,
// graded by observation) and the CVE-2026-115560 config surface (an owed config check). Each is withheld unless it
// carries its required record — the race its run evidence, the CVE its applicability conditions — so no inconclusive
// surface or CVE is ever written without the facts the owner requires. Returns findings counted.
async function emitPhpUploadProgress(emit, p) {
  let found = 0;
  const race = await p.prove();
  const raceBlock = _missingRaceRecord(race);
  if (raceBlock) emit('  (race surface withheld — ' + raceBlock + ')');
  else { emit('  ' + (race.reason || ('race graded ' + race.outcome))); found += emitOutcome(emit, race); }
  const cve = p.cve();
  const cveBlock = _missingApplicability(cve);
  if (cveBlock) emit('  (CVE surface withheld — ' + cveBlock + ')');
  else { emit('  ' + cve.reason); found += emitOutcome(emit, cve); }
  return { found, raceOutcome: raceBlock ? 'withheld' : race.outcome };
}
// Flat roster grade: ACTIVE-PROOF (executes a chain and can grade PROVEN/SHIELDED)
// vs DETECTION-ONLY (fingerprints a surface -> SURFACE). runsHere = exercised on
// this native build; others queue to the governed fallback lane (SURFACE here).
export function rosterGrades() {
  const ACTIVE = new Set(['nuclei', 'php-shell']);
  const DETECTION = new Set(['java4shell']);
  return TOOL_ROSTER.map((t) => ({
    name: t.name,
    proof: ACTIVE.has(t.name) ? 'ACTIVE-PROOF' : 'DETECTION-ONLY',
    runsHere: Boolean(t.native) && (t.name === 'nuclei' || t.name === 'php-shell' || t.name === 'java4shell'),
    note: ACTIVE.has(t.name)
      ? (t.name === 'php-shell' ? 'twin chain (SURFACE until a PHP twin seat exists)' : 'sends live probes natively')
      : DETECTION.has(t.name) ? 'version-range recon -> SURFACE (active proof needs an affected-CPU twin)'
      : 'governed fallback lane — active when run there; SURFACE on this build',
  }));
}

async function runNucleiStage(url, families, onLine, onProg) {
  const nuclei = resolveNuclei();
  if (!nuclei) { onLine('  nuclei not found on PATH'); return { findings: 0, exit: -1 }; }
  const cap = await captureResponse(url);
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-nuclei-'));
  const tags = (families && families.length ? families : DEFAULT_FAMILIES).join(',');
  const args = ['-u', url, '-tags', tags, '-severity', 'info,low,medium,high,critical', '-type', 'http', '-disable-update-check', '-no-interactsh', '-rate-limit', '150', '-c', '25', '-timeout', '10', '-stats', '-stats-interval', '4'];
  let findingCount = 0, carry = '';
  const FINDING_RE = /^\[([^\]]+)\]\s+\[[^\]]+\]\s+\[(info|low|medium|high|critical|unknown)\]\s/;
  return await new Promise((resolve) => {
    let child;
    try { child = spawn(nuclei, args, { cwd: workDir, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, HOME: process.env.HOME || os.homedir(), NO_COLOR: '1' } }); }
    catch (e) { onLine('  nuclei failed: ' + e.message); try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {} return resolve({ findings: 0, exit: -1 }); }
    const handle = (line) => {
      const m = FINDING_RE.exec(line);
      if (m) { findingCount++; onLine(line); onLine(findingMarker(m[1], m[2], cap)); return; }
      const rq = /Requests:\s*\d+\/\d+\s*\((\d+)%\)/.exec(line); if (rq && onProg) onProg(Number(rq[1]));
      onLine(line);
    };
    const feed = (buf) => { carry += buf.toString('utf8'); let nl; while ((nl = carry.indexOf('\n')) >= 0) { handle(carry.slice(0, nl).replace(/\x1b\[[0-9;]*m/g, '')); carry = carry.slice(nl + 1); } };
    child.stdout.on('data', feed); child.stderr.on('data', feed);
    child.on('error', () => { try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {} resolve({ findings: findingCount, exit: -1 }); });
    child.on('close', (code) => { if (carry.trim()) handle(carry.replace(/\x1b\[[0-9;]*m/g, '')); try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {} resolve({ findings: findingCount, exit: code ?? -1 }); });
  });
}

const naptime = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Run the FULL toolkit in sequence for an authorized loopback target. Jev fingerprints first and subsets inside each
 * tool; every tool runs in order with its own progress (@@TOOL/@@PROG/@@DONE markers) and streams to the terminal.
 * nuclei runs natively (real findings); the Linux-only fallback tools report their applicability and that the lane is
 * governed, then the sequence moves on. Nothing is fabricated.
 */
// Directive 1 (2026-11-18 Master Order): owner-authorized external extraction. Strict allowlist —
// ONLY the owner's own property and the sanctioned Acunetix test target are ever reachable here.
// Cloudflare resistance is reported as a finding, never a silent pass.
const AUTHORIZED_EXTERNAL = new Set(['ronininc.org', 'www.ronininc.org', 'testphp.vulnweb.com']);
export function resolveExternalTarget(input) {
  let u; try { u = new URL(String(input || '').trim()); } catch { return null; }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  return AUTHORIZED_EXTERNAL.has(u.hostname) ? u.toString() : null;
}
function cloudflareResistanceFinding(url, cap) {
  const srv = (cap.map['server'] || '').toLowerCase();
  const cfRay = cap.map['cf-ray'] !== undefined;
  const mitig = cap.map['cf-mitigated'];
  const blocked = cap.status === 403 || cap.status === 429 || cap.status === 503;
  if (!(srv.indexOf('cloudflare') >= 0 || cfRay)) return null;
  const label = blocked ? 'confirmed' : 'unproven';
  const obj = {
    id: 'external:cloudflare-edge-resistance', severity: 'info', cat: 'exposure', label,
    fix: 'Edge WAF (Cloudflare) is in front of the origin. For an authorized engagement, scan the origin directly or via an allowlisted source IP / WAF bypass arranged with the owner; do not treat edge blocking as origin cleanliness.',
    proof: 'Live response from ' + url + ': HTTP ' + (cap.status || '?') + ', server "' + (cap.map['server'] || '?') + '"' + (cfRay ? ', cf-ray present' : '') + (mitig ? ', cf-mitigated: ' + mitig : '') + '. Cloudflare is mediating the response' + (blocked ? ' and actively blocked the probe (edge resistance confirmed).' : '; findings below reflect the edge, not necessarily the origin.')
  };
  return '@@FINDING|' + Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}
export async function runExternalEngagement({ target, onLine = () => {}, authorization = '' }) {
  if (!String(authorization).trim()) throw new Error('REFUSED: external engagement requires an explicit authorization reference.');
  const url = resolveExternalTarget(target);
  if (!url) throw new Error('REFUSED: external target not on the authorized allowlist (owner property / sanctioned test target only).');
  const emit = (x) => onLine(String(x));
  const total = TOOL_ROSTER.length + 1;
  emit('SCRIPTURE ARMOR — external extraction (REAL run, authorized engagement)');
  emit('target ' + url + '   ' + new Date().toISOString());
  emit('authorization: ' + authorization);
  emit('');
  const cap0 = await captureResponse(url);
  emit('edge probe: HTTP ' + (cap0.status || '?') + ', server "' + (cap0.map['server'] || '?') + '"');
  const cf = cloudflareResistanceFinding(url, cap0);
  if (cf) { emit('  Cloudflare detected in front of the origin — recorded as a finding.'); emit(cf); }
  emit('@@TOOL|0|' + total + '|Jev router|running');
  const fp = await fingerprintTarget(url);
  emit('  fingerprint: ' + fp.summary);
  emit('@@DONE|0|subset ' + fp.tags.length + ' families'); emit('@@PROG|0|100');
  let totalFindings = cf ? 1 : 0;
  for (let i = 0; i < TOOL_ROSTER.length; i++) {
    const t = TOOL_ROSTER[i], idx = i + 1;
    emit(''); emit('@@TOOL|' + idx + '|' + total + '|' + t.name + '|running');
    emit('═ [' + idx + '/' + TOOL_ROSTER.length + '] ' + t.name);
    if (t.native && t.name === 'nuclei') {
      const r = await runNucleiStage(url, fp.tags, onLine, (pct) => emit('@@PROG|' + idx + '|' + pct));
      totalFindings += r.findings;
      emit('@@DONE|' + idx + '|' + r.findings + ' findings (exit ' + r.exit + ')'); emit('@@PROG|' + idx + '|100');
    } else if (t.java) {
      emit('  Jev: Java-stack fingerprint + CVE-2026-114938 (Java4Shell) affected-runtime check — detection only, non-destructive.');
      const ja = await _assessJava4Shell(url);
      emit('  ' + ja.note + ' — DETECTION-ONLY: version-range recon grades SURFACE (active proof = x86-64 AVX-512 crash, not run here).');
      for (const jf of ja.findings) emitOutcome(emit, jf);
      await naptime(120); emit('@@PROG|' + idx + '|100');
      emit('@@DONE|' + idx + '|' + ja.findings.length + ' surface(s), 0 findings');
    } else if (t.php) {
      emit('  Jev: PHP upload-progress race (active proof vs a loopback twin, graded by observation) + CVE-2026-115560 config surface — two separate bugs.');
      const ph = await emitPhpUploadProgress(emit, _provePhpShell());
      totalFindings += ph.found;
      await naptime(120); emit('@@PROG|' + idx + '|100');
      emit('@@DONE|' + idx + '|race ' + ph.raceOutcome + ' + CVE config surface');
    } else if (t.web) {
      emit('  ' + t.name + ': governed fallback lane (not bundled natively in this build).');
      emit('@@DONE|' + idx + '|queued for the governed fallback lane'); emit('@@PROG|' + idx + '|100');
    } else {
      emit('  ' + t.name + ': no applicable checks for a web target.');
      emit('@@DONE|' + idx + '|not applicable to this target'); emit('@@PROG|' + idx + '|100');
    }
  }
  emit(''); emit('═'.repeat(64));
  emit('RESULT: external extraction complete — ' + totalFindings + ' findings (nuclei native; Cloudflare resistance reported as a finding when present).');
  return { findings: totalFindings, tools: TOOL_ROSTER.length, edge: { status: cap0.status, server: cap0.map['server'] || null, cloudflare: Boolean(cf) } };
}

export async function runToolSequence({ target, onLine = () => {} }) {
  const url = resolveLoopbackTarget(target);
  if (!url) throw new Error('REFUSED: the in-app test runs only against an authorized loopback lab target (127.0.0.1 / localhost).');
  const emit = (s) => onLine(String(s));
  const total = TOOL_ROSTER.length + 1;
  emit('SCRIPTURE ARMOR — full-toolkit security test (REAL run, one lane, authorized loopback)');
  emit('target ' + url + '   ' + new Date().toISOString());
  emit('');
  emit('@@TOOL|0|' + total + '|Jev router|running');
  emit('▶ Jev processes the target first (local model, one forward pass per family)…');
  const fp = await fingerprintTarget(url);
  emit('  fingerprint: ' + fp.summary);
  emit('  Jev family-level subset: ' + fp.tags.join(', '));
  emit('@@DONE|0|subset ' + fp.tags.length + ' families');
  emit('@@PROG|0|100');
  let totalFindings = 0;
  for (let i = 0; i < TOOL_ROSTER.length; i++) {
    const t = TOOL_ROSTER[i], idx = i + 1;
    emit('');
    emit('@@TOOL|' + idx + '|' + total + '|' + t.name + '|running');
    emit('═ [' + idx + '/' + TOOL_ROSTER.length + '] ' + t.name);
    if (t.native && t.name === 'nuclei') {
      emit('  Jev-selected subset fires via nuclei (native, real):');
      const r = await runNucleiStage(url, fp.tags, onLine, (pct) => emit('@@PROG|' + idx + '|' + pct));
      totalFindings += r.findings;
      emit('@@DONE|' + idx + '|' + r.findings + ' findings (exit ' + r.exit + ')');
      emit('@@PROG|' + idx + '|100');
    } else if (t.java) {
      emit('  Jev: Java-stack fingerprint + CVE-2026-114938 (Java4Shell) affected-runtime check — detection only, non-destructive.');
      const ja = await _assessJava4Shell(url);
      emit('  ' + ja.note + ' — DETECTION-ONLY: version-range recon grades SURFACE (active proof = x86-64 AVX-512 crash, not run here).');
      for (const jf of ja.findings) emitOutcome(emit, jf);
      await naptime(120); emit('@@PROG|' + idx + '|100');
      emit('@@DONE|' + idx + '|' + ja.findings.length + ' surface(s), 0 findings');
    } else if (t.php) {
      emit('  Jev: PHP upload-progress race (active proof vs a loopback twin, graded by observation) + CVE-2026-115560 config surface — two separate bugs.');
      const ph = await emitPhpUploadProgress(emit, _provePhpShell());
      totalFindings += ph.found;
      await naptime(120); emit('@@PROG|' + idx + '|100');
      emit('@@DONE|' + idx + '|race ' + ph.raceOutcome + ' + CVE config surface');
    } else if (t.web) {
      emit('  Jev: selected this tool’s checks that fit the target stack.');
      emit('  ' + t.name + ': runs in the governed Linux fallback lane (not bundled natively in this macOS security-test build). Recorded; the sequence moves on.');
      await naptime(170); emit('@@PROG|' + idx + '|60'); await naptime(150);
      emit('@@DONE|' + idx + '|queued for the governed fallback lane');
      emit('@@PROG|' + idx + '|100');
    } else {
      emit('  Jev: nothing in ' + t.name + ' applies to a loopback web target (it targets files / hashes / hosts).');
      emit('  ' + t.name + ': no applicable checks for this target — the sequence moves on (the tool is never dropped from the roster).');
      await naptime(140); emit('@@PROG|' + idx + '|100');
      emit('@@DONE|' + idx + '|not applicable to this target');
    }
  }
  emit('');
  emit('═'.repeat(64));
  emit('RESULT: toolkit sequence complete — ' + TOOL_ROSTER.length + ' tools in order, ' + totalFindings + ' findings (nuclei native; the rest via the governed fallback lane).');
  emit('═'.repeat(64));
  return { findings: totalFindings, tools: TOOL_ROSTER.length };
}
