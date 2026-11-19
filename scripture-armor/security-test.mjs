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
