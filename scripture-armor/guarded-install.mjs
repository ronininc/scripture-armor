#!/usr/bin/env node
// guarded-install.mjs — Armor-guarded npm install (2026-11-17, owner requirement after the OroSolu demo, gap s2).
//
// The supply gate quarantined the demo's suspicious dependency, but npm installed it anyway: the gate is not on
// npm's path. This tool IS an explicitly supported install path on which a refusal is enforced:
//
//   1. LOCATE   a local tarball (--tarball) or `npm pack <spec> --ignore-scripts` from a registry (--spec,
//               --registry): no package script runs while fetching. The bytes are copied into a private staging
//               directory and every later step reads only that copy.
//   2. GATE     provenance: the tarball's sha256 / sha512 integrity must equal a PIN (--expect-sha256,
//               --expect-integrity, or the integrity the project's package-lock.json already records for this exact
//               name@version). No pin => refused (provenance-unpinned); a different digest => refused.
//               Content: the tarball is unpacked by this file's own tar reader (no links, no absolute or ../ paths,
//               size and entry caps) and EVERY file is scanned by Armor's scanner (scan.mjs), with the package
//               directory as context, so package.json lifecycle scripts are resolved to their target files and the
//               modules those pull in (scan-rules/4 install-script-exec-network). Any verdict other than pass /
//               not-applicable (the supply gate's SCAN_OK), a scanner error, or a declared dependency (not gated by
//               this single-package flow) => refused.
//   3. REFUSE   on any of the above: nothing is written to the project, npm is never run, and the decision is
//               recorded in the identity's shield ledger (lane 'supply'), which the incident collector turns into
//               an incident.
//   4. INSTALL  otherwise: the gated bytes are copied to <project>/.armor-admitted/, re-hashed against the gate
//               record (a swap between gate and install is refused as gate-record-mismatch), and installed with
//               `npm install <that file> --ignore-scripts`. Lifecycle scripts of an admitted package run only when
//               the caller passes --run-scripts yes (then `npm rebuild <name>`, scripts enabled for that call only).
//
// What this does NOT do (stated, not implied): it does not intercept a plain `npm install` run outside Armor, it
// does not hook npm globally, and it never edits the user's or the project's npm configuration. See
// docs/GUARDED-NPM-INSTALL.md for how a project can opt in.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scanFile, loadPolicy, DEFAULT_POLICY, SCAN_RULES_VERSION, LIFECYCLE_HOOKS } from './scan.mjs';
import { SCAN_OK } from './lb-supply-gate.mjs';

export const GUARDED_INSTALL_SCHEMA = 'scripture-armor.guarded-install/1';
const MAX_TARBALL = 64 * 1024 * 1024;
const MAX_UNPACKED = 256 * 1024 * 1024;
const MAX_ENTRIES = 20000;
const NAME_RE = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]{0,213}$/;
const VERSION_RE = /^[0-9A-Za-z.+-]{1,64}$/;

export class GuardError extends Error { constructor(code, message) { super(`${code}: ${message}`); this.code = code; } }
const refuse = (code, message) => { throw new GuardError(code, message); };
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const integrity512 = (b) => `sha512-${crypto.createHash('sha512').update(b).digest('base64')}`;

function readRegular(file, max) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) refuse('tarball-invalid', 'not a regular file');
    if (st.size > max) refuse('tarball-too-large', `${st.size} bytes > ${max}`);
    return fs.readFileSync(fd);
  } finally { fs.closeSync(fd); }
}

// --- tar (ustar / pax / GNU longname) reader: files and directories only -----------------------------------------
export function tarEntries(buf) {
  const out = [];
  let off = 0, pax = null, longName = null, total = 0;
  const str = (h, o, n) => h.subarray(o, o + n).toString('utf8').replace(/\0.*$/s, '');
  while (off + 512 <= buf.length) {
    const h = buf.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    let sum = 0; for (let i = 0; i < 512; i++) sum += (i >= 148 && i < 156) ? 32 : h[i];
    if (parseInt(str(h, 148, 8).trim(), 8) !== sum) refuse('tar-invalid', `bad header checksum at ${off}`);
    const sizeField = h.subarray(124, 136);
    if (sizeField[0] & 0x80) refuse('tar-invalid', 'base-256 size field');
    const size = parseInt(str(h, 124, 12).trim() || '0', 8);
    if (!Number.isSafeInteger(size) || size < 0) refuse('tar-invalid', 'bad size');
    const type = String.fromCharCode(h[156] || 48);
    const data = buf.subarray(off + 512, off + 512 + size);
    if (data.length !== size) refuse('tar-invalid', 'truncated entry');
    off += 512 + Math.ceil(size / 512) * 512;
    if (type === 'x') {
      pax = {};
      let p = 0; const t = data.toString('utf8');
      while (p < t.length) { const sp = t.indexOf(' ', p); const len = parseInt(t.slice(p, sp), 10); if (!len) break; const rec = t.slice(sp + 1, p + len - 1); const eq = rec.indexOf('='); pax[rec.slice(0, eq)] = rec.slice(eq + 1); p += len; }
      continue;
    }
    if (type === 'g') continue;
    if (type === 'L') { longName = data.toString('utf8').replace(/\0.*$/s, ''); continue; }
    const prefix = str(h, 345, 155);
    const name = pax?.path ?? longName ?? (prefix ? `${prefix}/${str(h, 0, 100)}` : str(h, 0, 100));
    pax = null; longName = null;
    if (!['0', '\0', '7', '5'].includes(type)) refuse('tar-link-refused', `entry ${JSON.stringify(name.slice(0, 120))} has type ${JSON.stringify(type)} (links and devices are refused)`);
    total += size;
    if (total > MAX_UNPACKED) refuse('tar-too-large', `unpacked size > ${MAX_UNPACKED}`);
    if (out.length >= MAX_ENTRIES) refuse('tar-too-many-entries', `> ${MAX_ENTRIES}`);
    out.push({ name, dir: type === '5', data });
  }
  return out;
}
function safeRel(name) {
  const n = name.replace(/^\.\//, '');
  if (!n || n.includes('\\') || n.includes('\0') || path.posix.isAbsolute(n) || n.split('/').some((s) => s === '..')) refuse('tar-path-refused', `entry path ${JSON.stringify(name.slice(0, 120))}`);
  return n;
}
export function unpackTarball(gz, dest) {
  let tar;
  try { tar = zlib.gunzipSync(gz, { maxOutputLength: MAX_UNPACKED + 1024 * 1024 }); } catch (e) { refuse('tarball-invalid', `not a gzip tarball (${e.code || e.message})`); }
  const entries = tarEntries(tar);
  const roots = new Set(entries.map((e) => safeRel(e.name).split('/')[0]));
  if (roots.size !== 1) refuse('tarball-invalid', `expected one package root directory, found ${[...roots].slice(0, 5).join(', ')}`);
  const root = [...roots][0];
  fs.mkdirSync(dest, { recursive: true, mode: 0o700 });
  const files = [];
  for (const e of entries) {
    const rel = safeRel(e.name).split('/').slice(1).join('/');
    if (!rel) continue;
    const abs = path.join(dest, rel);
    if (!abs.startsWith(dest + path.sep)) refuse('tar-path-refused', rel);
    if (e.dir) { fs.mkdirSync(abs, { recursive: true, mode: 0o700 }); continue; }
    fs.mkdirSync(path.dirname(abs), { recursive: true, mode: 0o700 });
    fs.writeFileSync(abs, e.data, { mode: 0o600, flag: 'wx' });
    files.push(rel);
  }
  return { root, files };
}

function pinFromLock(project, name, version) {
  try {
    const lock = JSON.parse(fs.readFileSync(path.join(project, 'package-lock.json'), 'utf8'));
    const e = lock.packages?.[`node_modules/${name}`];
    return e && e.version === version && typeof e.integrity === 'string' ? e.integrity : null;
  } catch { return null; }
}

async function recordDecision(identityDir, rec) {
  if (!identityDir) return { recorded: false };
  try {
    const { appendRecord } = await import('./shield-ledger.mjs');
    const e = appendRecord(identityDir, { lane: 'supply', source_id: rec.tarball_sha256 ?? null, rules_version: SCAN_RULES_VERSION, record: rec });
    return { recorded: true, seq: e.seq };
  } catch (e) { return { recorded: false, error: String(e.message).slice(0, 200) }; }
}

/**
 * Run the guarded install. Returns the decision record (never throws for a refusal).
 * hooks.beforeVendor(stagedTarballPath) is a TEST seam that runs between the gate and the install copy.
 */
export async function guardedInstall({ project, tarball = null, spec = null, registry = null, expectSha256 = null, expectIntegrity = null,
  runScripts = false, identityDir = null, npm = 'npm', hooks = {}, now = () => new Date() } = {}) {
  const rec = { schema: GUARDED_INSTALL_SCHEMA, at: now().toISOString(), decision: 'refused', reason: null, package: null, tarball_sha256: null, integrity: null,
    pin: null, scan: { rules: SCAN_RULES_VERSION, files: 0, verdicts: {} }, findings: [], scripts: {}, installed: null, scripts_run: false };
  const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-guarded-install-'));
  fs.chmodSync(stage, 0o700);
  try {
    if (!project || !path.isAbsolute(project) || !fs.statSync(project).isDirectory()) refuse('project-invalid', 'an absolute project directory is required');
    if (!fs.existsSync(path.join(project, 'package.json'))) refuse('project-invalid', 'the project has no package.json');
    // 1. LOCATE (no scripts)
    const staged = path.join(stage, 'pkg.tgz');
    if (tarball) {
      if (!path.isAbsolute(tarball)) refuse('tarball-invalid', 'absolute path required');
      fs.writeFileSync(staged, readRegular(tarball, MAX_TARBALL), { mode: 0o600 });
    } else if (spec) {
      const packDir = path.join(stage, 'pack'); fs.mkdirSync(packDir, { mode: 0o700 });
      const args = ['pack', spec, '--ignore-scripts', '--json', '--pack-destination', packDir, ...(registry ? ['--registry', registry] : [])];
      const r = spawnSync(npm, args, { cwd: stage, encoding: 'utf8', env: { ...process.env, npm_config_ignore_scripts: 'true' }, timeout: 300000 });
      if (r.status !== 0) refuse('fetch-failed', `npm pack exited ${r.status}: ${(r.stderr || '').trim().split('\n').slice(-2).join(' ').slice(0, 300)}`);
      const got = fs.readdirSync(packDir).filter((f) => f.endsWith('.tgz'));
      if (got.length !== 1) refuse('fetch-failed', `npm pack produced ${got.length} tarballs`);
      fs.renameSync(path.join(packDir, got[0]), staged);
    } else refuse('input-invalid', 'pass --tarball <abs path> or --spec <name@version>');
    const bytes = readRegular(staged, MAX_TARBALL);
    rec.tarball_sha256 = sha256(bytes);
    rec.integrity = integrity512(bytes);
    // unpack + identify
    const dir = path.join(stage, 'package');
    const { files } = unpackTarball(bytes, dir);
    let pkg;
    try { pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')); } catch { refuse('package-invalid', 'no readable package.json at the package root'); }
    if (!NAME_RE.test(String(pkg.name)) || !VERSION_RE.test(String(pkg.version))) refuse('package-invalid', 'package name/version not valid');
    rec.package = { name: pkg.name, version: pkg.version };
    for (const h of LIFECYCLE_HOOKS) if (typeof pkg.scripts?.[h] === 'string') rec.scripts[h] = pkg.scripts[h].slice(0, 300);
    // 2a. GATE: provenance pin
    const lockPin = pinFromLock(project, pkg.name, pkg.version);
    if (expectSha256) { rec.pin = { kind: 'sha256', source: '--expect-sha256' }; if (String(expectSha256).toLowerCase() !== rec.tarball_sha256) refuse('provenance-mismatch', 'tarball sha256 differs from --expect-sha256'); }
    else if (expectIntegrity) { rec.pin = { kind: 'integrity', source: '--expect-integrity' }; if (expectIntegrity !== rec.integrity) refuse('provenance-mismatch', 'tarball sha512 integrity differs from --expect-integrity'); }
    else if (lockPin) { rec.pin = { kind: 'integrity', source: 'package-lock.json' }; if (lockPin !== rec.integrity) refuse('provenance-mismatch', 'tarball integrity differs from the project lockfile entry for this name@version'); }
    else refuse('provenance-unpinned', 'no pinned digest for this tarball (pass --expect-sha256 / --expect-integrity, or lock it in package-lock.json first)');
    // 2b. GATE: dependencies are not gated by this single-package flow
    const deps = ['dependencies', 'optionalDependencies', 'peerDependencies'].flatMap((k) => Object.keys(pkg[k] || {}));
    if (deps.length) refuse('dependencies-not-gated', `declares ${deps.length} dependency(ies) (${deps.slice(0, 5).join(', ')}); gate and install each one first — npm would fetch them unscanned`);
    // 2c. GATE: scan every file, package directory as context
    const policy = identityDir ? loadPolicy(identityDir) : DEFAULT_POLICY;
    for (const rel of files) {
      let r;
      try { r = (await scanFile(path.join(dir, rel), { policy, storeDir: stage })).record; }
      catch (e) { rec.findings.push({ file: rel, rule: 'scanner-error', severity: 'high', detail: String(e.message).slice(0, 200) }); continue; }
      rec.scan.files++;
      rec.scan.verdicts[r.verdict] = (rec.scan.verdicts[r.verdict] || 0) + 1;
      for (const f of r.findings) if (['high', 'critical', 'medium'].includes(f.severity)) rec.findings.push({ file: rel, rule: f.rule, severity: f.severity, location: f.location });
      if (!SCAN_OK(r)) rec.findings.push({ file: rel, rule: 'verdict', severity: r.verdict === 'critical' ? 'critical' : 'high', location: rel, detail: `scan verdict ${r.verdict}` });
    }
    rec.findings = rec.findings.slice(0, 200);
    if (rec.findings.some((f) => f.severity === 'high' || f.severity === 'critical')) refuse('scan-findings', `${new Set(rec.findings.filter((f) => f.severity === 'high' || f.severity === 'critical').map((f) => f.file)).size} file(s) not clean (any verdict other than pass/not-applicable is refused)`);
    // 4. INSTALL from the gated bytes only
    if (hooks.beforeVendor) await hooks.beforeVendor(staged);
    const again = readRegular(staged, MAX_TARBALL);
    if (sha256(again) !== rec.tarball_sha256) refuse('gate-record-mismatch', 'the staged tarball changed after the gate; nothing installed');
    const vendorDir = path.join(project, '.armor-admitted');
    fs.mkdirSync(vendorDir, { recursive: true, mode: 0o755 });
    const vendorName = `${pkg.name.replace('/', '__').replace(/^@/, '')}-${pkg.version}.tgz`;
    const vendored = path.join(vendorDir, vendorName);
    fs.writeFileSync(vendored, again, { mode: 0o644 });
    if (sha256(readRegular(vendored, MAX_TARBALL)) !== rec.tarball_sha256) { fs.rmSync(vendored, { force: true }); refuse('gate-record-mismatch', 'the admitted copy does not match the gate record; nothing installed'); }
    const env = { ...process.env, npm_config_ignore_scripts: 'true', npm_config_audit: 'false', npm_config_fund: 'false' };
    const inst = spawnSync(npm, ['install', `./.armor-admitted/${vendorName}`, '--ignore-scripts', '--no-audit', '--no-fund', '--offline'], { cwd: project, encoding: 'utf8', env, timeout: 300000 });
    if (inst.status !== 0) { rec.decision = 'error'; rec.reason = `install-failed: npm install exited ${inst.status}: ${(inst.stderr || '').trim().split('\n').slice(-2).join(' ').slice(0, 300)}`; return rec; }
    let installed = null;
    try { installed = JSON.parse(fs.readFileSync(path.join(project, 'node_modules', pkg.name, 'package.json'), 'utf8')); } catch {}
    if (!installed || installed.version !== pkg.version) { rec.decision = 'error'; rec.reason = 'install-failed: the installed package does not match the admitted one'; return rec; }
    rec.decision = 'admitted';
    rec.reason = 'pinned digest matched; every file scanned clean';
    rec.installed = { path: path.join('node_modules', pkg.name), from: path.join('.armor-admitted', vendorName) };
    if (Object.keys(rec.scripts).length) {
      if (runScripts) {
        const rb = spawnSync(npm, ['rebuild', pkg.name, '--ignore-scripts=false', '--foreground-scripts'], { cwd: project, encoding: 'utf8', env: { ...process.env, npm_config_ignore_scripts: 'false' }, timeout: 300000 });
        rec.scripts_run = rb.status === 0;
        rec.scripts_note = rb.status === 0 ? 'admitted lifecycle scripts run via npm rebuild' : `npm rebuild exited ${rb.status} (npm's own script policy may still block them)`;
      } else rec.scripts_note = 'lifecycle scripts present and admitted, NOT run (pass --run-scripts yes to run them)';
    }
    return rec;
  } catch (e) {
    if (!(e instanceof GuardError)) { rec.decision = 'error'; rec.reason = `internal: ${String(e.message).slice(0, 200)}`; return rec; }
    rec.decision = 'refused';
    rec.reason = e.message.slice(0, 300);
    return rec;
  } finally {
    rec.ledger = rec.decision === 'refused' || rec.decision === 'admitted' ? await recordDecision(identityDir, { ...rec, ledger: undefined }) : { recorded: false };
    fs.rmSync(stage, { recursive: true, force: true });
  }
}

async function cliMain() {
  const a = process.argv.slice(2);
  const opt = {};
  for (let i = 0; i < a.length; i++) if (a[i].startsWith('--')) { const k = a[i].slice(2); const v = a[i + 1]; if (v === undefined || v.startsWith('--')) opt[k] = true; else { opt[k] = v; i++; } }
  if (!opt.project || (!opt.tarball && !opt.spec)) {
    console.error('usage: guarded-install.mjs --project <abs dir> (--tarball <abs .tgz> | --spec <name@version> [--registry <url>]) [--expect-sha256 <hex> | --expect-integrity <sha512-…>] [--run-scripts yes] [--identity-dir <dir>]');
    process.exit(2);
  }
  const rec = await guardedInstall({
    project: path.resolve(opt.project), tarball: typeof opt.tarball === 'string' ? path.resolve(opt.tarball) : null, spec: typeof opt.spec === 'string' ? opt.spec : null,
    registry: typeof opt.registry === 'string' ? opt.registry : null, expectSha256: typeof opt['expect-sha256'] === 'string' ? opt['expect-sha256'] : null,
    expectIntegrity: typeof opt['expect-integrity'] === 'string' ? opt['expect-integrity'] : null, runScripts: opt['run-scripts'] === 'yes',
    identityDir: typeof opt['identity-dir'] === 'string' ? path.resolve(opt['identity-dir']) : null,
  });
  console.log(JSON.stringify(rec, null, 2));
  process.exit(rec.decision === 'admitted' ? 0 : rec.decision === 'refused' ? 3 : 1);
}
if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) cliMain();
