#!/usr/bin/env node
// scan.mjs — Scripture Armor v2 Closure 1: the scan layer.
// Zero-dependency Node >= 22 (node: builtins only). Imported in-process by
// armor.mjs; also runnable standalone: `node scan.mjs <file> [--identity-dir <dir>]`
// prints the canonical verdict record as JSON.
//
// Doctrine (SPEC §1): nothing wraps unscanned. The deliverable is a
// VULNERABILITY REPORT — risk-scored findings mapped to the parts of the
// program they belong to — and armor weight is allocated from its risk
// score (tiers 0/1/2, §1.7). Two lanes:
//   binary — Ghidra headless (external subprocess, dumb exporter script;
//            ALL rules/severity live here, versioned as scan-rules/1)
//   source — built-in lexical pattern scan; severity capped at high;
//            a pattern scan is not binary analysis and the record says so
// Data (not code) records `not-applicable`: "we looked and it isn't code"
// is distinguishable from "we didn't look."
//
// Malware is defined by BEHAVIOR, never provenance (Addendum A.2): the
// rule tables classify remote activation, silent persistence, sensor
// access, covert exfiltration, and removal resistance. Signer, vendor,
// and installer are never exculpatory inputs anywhere in this file.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import readline from 'node:readline';
import {
  EXT_LANG, CODE_LANGS, detectLangs, createLineScanner, htmlFindings, manifestFindings,
  multilineFindings, composeAndClean,
} from './scan-langs.mjs';

export const SCAN_RULES_VERSION = 'scan-rules/1';
const HERE = path.dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// Policy (SPEC §0.4) — policy.json in the identity store, owner-edited,
// absent = the defaults below. Re-read per operation.
// ---------------------------------------------------------------------------

export const DEFAULT_POLICY = {
  scan: {
    required_for: ['binary', 'source'],
    timeout_s: 600,
    repo_critical: 'refuse-all', // | 'refuse-file'
    max_age_days: null,
    ghidra_home: null,
    jdk_home: null,
    tiers: {
      1: { expiry_cap_hours: 168, reseal_hours: 720 },
      2: { expiry_cap_hours: 24, reseal_hours: 24, scan_max_age_hours: 24 },
    },
  },
  // Closure 2 (SPEC §2) — activation cells. Defaults from the spec:
  // scratch 256 MB, wall-clock 300 s, emission frame cap 16 MiB.
  cell: {
    min_class: 'hard', // binary-class default; tier params override per entry
    soft_for_source: true, // source-class activations may use SOFT without a downgrade tap
    scratch_mb: 256,
    max_seconds: 300,
    cpu_seconds: 60,
    max_emission_bytes: 16 * 1024 * 1024,
    max_emissions: 1000,
    lease_s: 30, // orphan-reap staleness window for cell markers
    repo_entry: null, // default entry relpath for repo activations
  },
  // Closure 4 (SPEC §4) — estate extension. The mesh listener exists
  // ONLY when mesh_listen is set (absent = v1 behavior exactly, no
  // listener). revocation_max_stale bounds how long this endpoint keeps
  // accepting new mesh registrations without a completed sync-registry
  // (default 24 h, per SPEC §4.5). tier3 names posture endpoints for the
  // estate descriptor (labels only — Tier 3 holds no keys, ever).
  // mesh_host optionally names (by address-book label) the endpoint
  // acting as the mesh server (Addendum B: host device as control
  // plane / exit / DNS); absent = this endpoint.
  estate: {
    mesh_listen: null, // "<ip>:<port>" — bind ONLY this address, never 0.0.0.0
    revocation_max_stale: 86400, // seconds
    tier3: [], // [{label, note?}]
    mesh_host: null, // address-book label of the mesh host, or null = self
  },
  // Closure 3 (SPEC §3.4) — docking airlock limits + dock profiles.
  airlock: {
    max_message_bytes: 1024 * 1024,
    max_session_bytes: 64 * 1024 * 1024,
    max_messages: 10000,
    idle_s: 300,
    max_violations: 3,
    profiles: {}, // {name: {classes: [...], plaintext_code: bool, serves: canary|null}}
  },
};

function mergePolicy(base, over) {
  const out = {
    scan: { ...base.scan, tiers: { 1: { ...base.scan.tiers[1] }, 2: { ...base.scan.tiers[2] } } },
    cell: { ...base.cell },
    airlock: { ...base.airlock, profiles: { ...base.airlock.profiles } },
    estate: { ...base.estate, tier3: [...(base.estate?.tier3 || [])] },
  };
  if (over && typeof over === 'object') {
    if (over.scan) {
      for (const [k, v] of Object.entries(over.scan)) {
        if (k === 'tiers' && v && typeof v === 'object') {
          for (const t of ['1', '2']) if (v[t]) Object.assign(out.scan.tiers[t], v[t]);
        } else out.scan[k] = v;
      }
    }
    if (over.cell && typeof over.cell === 'object') Object.assign(out.cell, over.cell);
    if (over.estate && typeof over.estate === 'object') {
      for (const [k, v] of Object.entries(over.estate)) {
        if (k === 'tier3' && Array.isArray(v)) out.estate.tier3 = v;
        else out.estate[k] = v;
      }
    }
    if (over.airlock && typeof over.airlock === 'object') {
      for (const [k, v] of Object.entries(over.airlock)) {
        if (k === 'profiles' && v && typeof v === 'object') Object.assign(out.airlock.profiles, v);
        else out.airlock[k] = v;
      }
    }
  }
  return out;
}

// POLICY VALIDATION (Codex gap 6): the merged policy's KNOWN fields
// are checked for type and range. Unknown keys are allowed — policy
// is an extensible owner surface (lane 1's cell.egress_drain_cap_ms
// rides exactly that way) — but a known key carrying the wrong type
// or an out-of-range value is a configuration ERROR, never silently
// reinterpreted: JSON `1e999` parses to Infinity, a string where a
// limit belongs disables the limit in some consumers and breaks it
// in others, and an unknown enum value quietly selects whatever the
// consumer's default branch happens to be.
const POLICY_NUM_POSITIVE = [
  ['scan', 'timeout_s'], ['cell', 'scratch_mb'], ['cell', 'max_seconds'],
  ['cell', 'cpu_seconds'], ['cell', 'max_emission_bytes'], ['cell', 'max_emissions'],
  ['cell', 'lease_s'], ['cell', 'egress_drain_cap_ms'],
  ['airlock', 'max_message_bytes'], ['airlock', 'max_session_bytes'],
  ['airlock', 'max_messages'], ['airlock', 'idle_s'], ['airlock', 'max_violations'],
];
const POLICY_NUM_NONNEG = [['scan', 'max_age_days'], ['estate', 'revocation_max_stale']];
const POLICY_ENUMS = {
  'scan.repo_critical': ['refuse-all', 'refuse-file'],
  'cell.min_class': ['hard', 'soft'],
};
const POLICY_NULLABLE_STRINGS = [
  ['scan', 'ghidra_home'], ['scan', 'jdk_home'], ['cell', 'repo_entry'],
  ['estate', 'mesh_listen'], ['estate', 'mesh_host'],
];
const POLICY_BOOLS = [['cell', 'soft_for_source']];
const POLICY_SECTIONS = ['scan', 'cell', 'estate', 'airlock'];
function validatePolicy(policy, source) {
  const bad = (what) => new Error(`policy-invalid: ${what} in ${source} — failing closed; fix or remove policy.json (an ABSENT policy file is the only way to get the built-in defaults)`);
  for (const sec of POLICY_SECTIONS) {
    if (policy[sec] !== undefined && (typeof policy[sec] !== 'object' || policy[sec] === null || Array.isArray(policy[sec]))) {
      throw bad(`"${sec}" must be an object`);
    }
  }
  for (const [sec, key] of POLICY_NUM_POSITIVE) {
    const v = policy[sec]?.[key];
    if (v !== undefined && (typeof v !== 'number' || !Number.isFinite(v) || v <= 0)) throw bad(`"${sec}.${key}" must be a finite number > 0 (got ${String(v)})`);
  }
  for (const [sec, key] of POLICY_NUM_NONNEG) {
    const v = policy[sec]?.[key];
    if (v !== undefined && v !== null && (typeof v !== 'number' || !Number.isFinite(v) || v < 0)) throw bad(`"${sec}.${key}" must be null or a finite number >= 0 (got ${String(v)})`);
  }
  for (const [pathKey, allowed] of Object.entries(POLICY_ENUMS)) {
    const [sec, key] = pathKey.split('.');
    const v = policy[sec]?.[key];
    if (v !== undefined && !allowed.includes(v)) throw bad(`"${pathKey}" must be one of ${allowed.join(' | ')} (got ${String(v)})`);
  }
  for (const [sec, key] of POLICY_NULLABLE_STRINGS) {
    const v = policy[sec]?.[key];
    if (v !== undefined && v !== null && typeof v !== 'string') throw bad(`"${sec}.${key}" must be a string or null`);
  }
  for (const [sec, key] of POLICY_BOOLS) {
    const v = policy[sec]?.[key];
    if (v !== undefined && typeof v !== 'boolean') throw bad(`"${sec}.${key}" must be a boolean`);
  }
  const rf = policy.scan?.required_for;
  if (rf !== undefined && (!Array.isArray(rf) || rf.some((x) => !['binary', 'source', 'data'].includes(x)))) {
    throw bad('"scan.required_for" must be an array drawn from binary | source | data');
  }
  const tiers = policy.scan?.tiers;
  if (tiers !== undefined) {
    if (typeof tiers !== 'object' || tiers === null || Array.isArray(tiers)) throw bad('"scan.tiers" must be an object');
    for (const [tier, tp] of Object.entries(tiers)) {
      if (typeof tp !== 'object' || tp === null || Array.isArray(tp)) throw bad(`"scan.tiers.${tier}" must be an object`);
      for (const k of ['expiry_cap_hours', 'reseal_hours', 'scan_max_age_hours']) {
        const v = tp[k];
        // >= 0, not > 0: zero is a real setting here — reseal_hours: 0
        // means "overdue immediately" and the scan battery uses it.
        if (v !== undefined && v !== null && (typeof v !== 'number' || !Number.isFinite(v) || v < 0)) throw bad(`"scan.tiers.${tier}.${k}" must be null or a finite number >= 0`);
      }
    }
  }
  const profiles = policy.airlock?.profiles;
  if (profiles !== undefined && (typeof profiles !== 'object' || profiles === null || Array.isArray(profiles))) {
    throw bad('"airlock.profiles" must be an object');
  }
  const tier3 = policy.estate?.tier3;
  if (tier3 !== undefined && !Array.isArray(tier3)) throw bad('"estate.tier3" must be an array');
  return policy;
}

// Fail closed (Codex gap 6): the defaults apply ONLY when the file
// does not exist. A policy that exists but cannot be read (other than
// ENOENT), cannot be parsed, is not a JSON object, or carries invalid
// values is a named, fatal configuration error at every surface that
// loads it — silently falling back to defaults once meant a typo
// disabled the owner's ghidra path, revocation staleness window, and
// hard-cell floor while the daemon reported itself healthy.
export function loadPolicy(storeDir) {
  const p = path.join(storeDir, 'policy.json');
  let text;
  try {
    text = fs.readFileSync(p, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return mergePolicy(DEFAULT_POLICY, null);
    throw new Error(`policy-unreadable: cannot read ${p} (${e.code || e.message}) — failing closed; fix the file or remove it to use the built-in defaults`);
  }
  let raw;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    throw new Error(`policy-malformed: ${p} is not valid JSON (${e.message}) — failing closed; fix the file or remove it to use the built-in defaults`);
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error(`policy-invalid: ${p} must contain a JSON object — failing closed`);
  }
  return validatePolicy(mergePolicy(DEFAULT_POLICY, raw), p);
}

// Tier parameters — the concrete "heavier" of SPEC §1.7.2, snapshotted
// into the registry (and the repo manifest) at wrap time so the daemon
// enforces numbers, not intentions.
export function tierParams(tier, policy) {
  const t = policy.scan.tiers[tier] || {};
  if (tier === 2) {
    return {
      expiry_cap_hours: t.expiry_cap_hours ?? 24,
      reseal_hours: t.reseal_hours ?? 24,
      dual_approval: true,
      min_cell: 'hard',
      downgrade_allowed: false,
      egress: 'airlock-only',
      reverify: 'every-activation+freshness',
      scan_max_age_hours: t.scan_max_age_hours ?? 24,
      beacon_anomaly: true,
    };
  }
  if (tier === 1) {
    return {
      expiry_cap_hours: t.expiry_cap_hours ?? 168,
      reseal_hours: t.reseal_hours ?? 720,
      dual_approval: false,
      min_cell: 'hard',
      downgrade_allowed: true,
      egress: 'peers+airlock',
      reverify: 'every-activation',
      scan_max_age_hours: null,
      beacon_anomaly: false,
    };
  }
  return {
    expiry_cap_hours: null,
    reseal_hours: null,
    dual_approval: false,
    min_cell: 'policy-default',
    downgrade_allowed: true,
    egress: 'any',
    reverify: 'registration+first',
    scan_max_age_hours: null,
    beacon_anomaly: false,
  };
}

// ---------------------------------------------------------------------------
// Classification (SPEC §1.3) — in this order: binary magic, source, data.
// ---------------------------------------------------------------------------

// Every extension whose language is executable code (scan-langs.mjs
// CODE_LANGS) is source. Config/markup-data (json/yaml/toml/plist) stays
// data-class for wrapping purposes, but scanFile still runs the generic
// and config packs over it and upgrades it to source when it carries
// code-risk findings (CI injection, install hooks, LaunchAgent exec...).
const SOURCE_EXTS = new Set(Object.entries(EXT_LANG).filter(([, l]) => CODE_LANGS.has(l)).map(([e]) => e));
const MANIFEST_NAMES = new Set(['package.json', 'requirements.txt', 'pipfile', 'gemfile', 'cargo.toml', 'setup.py', 'composer.json',
  'dockerfile', 'containerfile', 'makefile', 'gnumakefile', 'rakefile', 'podfile', 'vagrantfile', 'pkgbuild']);

// Magic-byte identification (finding 3): classification is by CONTENT,
// never by extension — an ELF named logo.png is a binary.
export function magicKind(b) {
  if (!b || b.length < 4) return null;
  if (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return 'elf';
  if (b[0] === 0x4d && b[1] === 0x5a) return 'pe';
  const m32 = b.readUInt32BE(0);
  if (m32 === 0xfeedface || m32 === 0xfeedfacf || m32 === 0xcefaedfe || m32 === 0xcffaedfe) return 'macho';
  if (m32 === 0xcafebabe || m32 === 0xcafebabf) {
    // Mach-O universal vs Java class share CAFEBABE: a fat header's
    // nfat_arch is small; a class file's major version is >= 45.
    if (b.length >= 8 && b.readUInt16BE(6) >= 45 && b.readUInt16BE(4) < 0x100) return 'java-class';
    return 'macho';
  }
  if (b.length >= 8 && b.subarray(0, 8).toString('latin1') === '!<arch>\n') return 'ar';
  if (b.length >= 8 && b.subarray(0, 4).toString('latin1') === 'dex\n') return 'dex';
  if (m32 === 0x0061736d) return 'wasm';
  if (m32 === 0xd0cf11e0) return 'ole'; // legacy Office (doc/xls/ppt) — macro container
  if (m32 === 0x504b0304) return 'zip'; // zip / OOXML / jar / apk
  return null;
}
// Kinds Ghidra can load (ELF, PE, Mach-O, ar, JVM class, Dalvik).
const GHIDRA_KINDS = new Set(['elf', 'pe', 'macho', 'java-class', 'ar', 'dex']);

export function classifyBuffer(buf, name = '') {
  const b = buf || Buffer.alloc(0);
  const kind = magicKind(b);
  if (kind && (GHIDRA_KINDS.has(kind) || kind === 'wasm')) return 'binary';
  const base = path.basename(name || '');
  if (MANIFEST_NAMES.has(base.toLowerCase())) return 'source';
  if (/^(?:dockerfile|containerfile|makefile)[._-]/i.test(base)) return 'source';
  const ext = path.extname(base).toLowerCase();
  if (SOURCE_EXTS.has(ext) && !kind) return 'source';
  // Shebang on an extensionless/unknown file still means source.
  if (b.length >= 2 && b[0] === 0x23 && b[1] === 0x21) return 'source';
  // Phase 4 (FIX 4): classify by CONTENT, not by the staged name. The
  // red team crossed the airlock with a shell payload staged as .mjs
  // (shell rules never ran) and with keyword-less Python staged as
  // data (no source rules ran at all). A text-looking buffer carrying
  // strong code signals IS source, whatever its name claims. Binary
  // formats are already excluded above or carry NUL bytes; prose does
  // not contain these tokens.
  if (!kind && !b.subarray(0, 8192).includes(0)) {
    const head = b.subarray(0, 16384).toString('utf8');
    if (SOURCE_SNIFFS.some((re) => re.test(head))) return 'source';
  }
  return 'data';
}

// Strong code signals for the content sniff (FIX 4). Deliberately
// token-shaped: interpreter calls, shell plumbing, module systems.
const SOURCE_SNIFFS = [
  /\b(?:eval|exec)\s*\(/, // JS + Python string execution
  /\bos\.(?:system|popen)\s*\(/,
  /\bsubprocess\./,
  /\b__import__\s*\(|\bpickle\.loads?\s*\(/,
  /\bdef\s+[A-Za-z_]\w*\s*\(/,
  /^\s*(?:from\s+[\w.]+\s+import\s|import\s+[\w.]+)/m,
  /\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/, // pipe into a shell
  /\bchild_process\b/,
  /\brequire\s*\(/,
  /\bconsole\.log\s*\(|\bmodule\.exports\b/,
  /^\s*(?:const|let|var|function|class|async\s+function)\s/m,
];

// ---------------------------------------------------------------------------
// Canonical verdict record (SPEC §0.3) — key order fixed as listed;
// digest = SHA-256 of the exact canonical bytes. The report package's
// plaintext IS this canonical form, so anyone can recompute the digest.
// ---------------------------------------------------------------------------

export function canonicalScanRecord(rec) {
  const findings = (rec.findings || []).map((f) => ({
    rule: f.rule, severity: f.severity, basis: f.basis,
    location: f.location, detail: f.detail,
    ...(f.excerpt != null ? { excerpt: String(f.excerpt).slice(0, 400) } : {}),
  }));
  const ordered = {
    format: 'scripture-armor-scan/1',
    target_sha256: rec.target_sha256,
    target_class: rec.target_class,
    engine: { name: rec.engine.name, version: rec.engine.version, rules: SCAN_RULES_VERSION },
    started: rec.started,
    duration_ms: rec.duration_ms,
    analysis_confidence: rec.analysis_confidence,
    findings,
    counts: rec.counts,
    verdict: rec.verdict,
    risk: { score: rec.risk.score, tier: rec.risk.tier, drivers: rec.risk.drivers },
    override: rec.override ?? null,
  };
  return JSON.stringify(ordered, null, 2);
}

export function scanDigestOf(rec) {
  // Phase 4 (FIX 5): the digest binds the FINDINGS, never the clock.
  // started/duration_ms are normalized out of the canonical form before
  // hashing, so a genuine re-scan of identical bytes reproduces the
  // bound digest exactly and the Tier-2 freshness gate can compare a
  // fresh scan against the digest sealed at wrap time. (The full record
  // — with its real timestamps — is what the report package seals; the
  // freshness gate reads `started` from that record.) Before this fix
  // the digest covered the timestamps, so no re-scan could ever match
  // and the freshness comparison was unreachable in both directions.
  const timeless = { ...rec, started: null, duration_ms: null };
  return crypto.createHash('sha256').update(canonicalScanRecord(timeless), 'utf8').digest('hex');
}

const SEV_ORDER = ['info', 'low', 'medium', 'high', 'critical'];
function capSeverity(sev, cap) {
  return SEV_ORDER.indexOf(sev) > SEV_ORDER.indexOf(cap) ? cap : sev;
}

function computeVerdictRisk(findings, confidence) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  let verdict;
  if (counts.critical > 0) verdict = 'critical';
  else if (counts.high > 0 || confidence === 'low') verdict = 'warn';
  else verdict = 'pass';
  // Risk → tier (SPEC §1.7.1). Drivers name the rules that set the tier.
  let tier = 0;
  const drivers = [];
  const critRules = [...new Set(findings.filter((f) => f.severity === 'critical').map((f) => f.rule))];
  const highRules = [...new Set(findings.filter((f) => f.severity === 'high').map((f) => f.rule))];
  if (critRules.length) { tier = 2; drivers.push(...critRules); }
  else if (highRules.length) { tier = 1; drivers.push(...highRules); }
  else if (confidence === 'low') { tier = 1; drivers.push('static-analysis-limited'); }
  const score = Math.min(100,
    counts.critical * 40 + counts.high * 15 + counts.medium * 5 + counts.low * 2);
  return { counts, verdict, risk: { score, tier, drivers } };
}

// ---------------------------------------------------------------------------
// Source lane (SPEC §1.5) — lexical pattern packs. Severity capped at
// high; every finding basis 'pattern'. Behavior classes (Addendum A.2)
// ride as behavior-* rules; provenance is never an input.
// ---------------------------------------------------------------------------

// The rule packs live in scan-langs.mjs (every language, language-
// scoped — finding 1 of the 2026-10-28 inventory). Phase 4 FIX 4 still
// holds: a file's languages are its name PLUS whatever its content
// sniffs as, so a shell payload in .mjs clothing gets the shell pack.

// Self-allowlist (finding 4) — by CONTENT HASH, never by path: the
// scanner's own rule files are full of the very patterns they hunt.
// Only the exact bytes of the running scanner are exempt; a renamed
// copy is still exempt (it is the same bytes), an edited one is not.
const SELF_FILES = ['scan.mjs', 'scan-langs.mjs', 'ghidra-scripts/ScriptureScan.java'];
let selfHashes = null;
export function selfAllowlistHashes() {
  if (selfHashes) return selfHashes;
  selfHashes = new Set();
  for (const f of SELF_FILES) {
    try { selfHashes.add(crypto.createHash('sha256').update(fs.readFileSync(path.join(HERE, f))).digest('hex')); } catch {}
  }
  return selfHashes;
}

// Fixture allowlist — PATH + CONTENT HASH, both required. The planted-
// malware fixtures (test/fixtures-lang/**) and the suite that embeds
// payload strings are exempt ONLY when the caller names them by their
// exact repo-relative path (as the PR scanner does) AND the bytes match
// the copy shipped beside this scanner. A fixture copied elsewhere, a
// renamed one, or an edited one is scanned normally; tests that scan the
// fixtures by absolute path still get their criticals.
const FIXTURE_ROOT = 'test/fixtures-lang';
const FIXTURE_EXTRA = ['test/run-tests-scan-languages.mjs'];
let fixtureHashes = null;
export function fixtureAllowlist() {
  if (fixtureHashes) return fixtureHashes;
  fixtureHashes = new Map();
  const add = (rel) => {
    try { fixtureHashes.set(rel, crypto.createHash('sha256').update(fs.readFileSync(path.join(HERE, rel))).digest('hex')); } catch {}
  };
  const walk = (rel) => {
    let ents = [];
    try { ents = fs.readdirSync(path.join(HERE, rel), { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const r = `${rel}/${e.name}`;
      if (e.isDirectory()) walk(r); else if (e.isFile()) add(r);
    }
  };
  walk(FIXTURE_ROOT);
  FIXTURE_EXTRA.forEach(add);
  return fixtureHashes;
}
function isAllowlistedFixture(name, sha) {
  if (!name || typeof name !== 'string' || name.startsWith('/') || name.includes('..') || name.includes('\\')) return false;
  const want = fixtureAllowlist().get(name);
  return !!want && want === sha;
}
function fixtureRecord(name, targetSha, started, t0) {
  return finishRecord([{
    rule: 'fixture-allowlisted', severity: 'info', basis: 'path+exact-hash', location: name,
    detail: 'repo-relative path and content hash match a planted-malware test fixture shipped with this scanner; not scanned',
  }], name, targetSha, started, t0);
}

// Size policy: files up to INLINE_MAX_BYTES are scanned in memory (all
// lanes: markup extraction, manifests, multiline rules). Larger files
// are STREAMED line by line with bounded memory — the line packs and
// file-level behavior rules still run; markup/multiline lanes are noted
// as not applied. Nothing is skipped for size.
export const INLINE_MAX_BYTES = 16 * 1024 * 1024;

const HEADER = 'pattern scan of source text — not binary analysis; absence of findings is absence of these patterns only';

function finishRecord(findings, name, targetSha, started, t0, cls = 'source', confidence = 'full') {
  const { counts, verdict, risk } = computeVerdictRisk(findings, confidence);
  return {
    format: 'scripture-armor-scan/1', target_sha256: targetSha, target_class: cls,
    engine: { name: 'scripture-lexical', version: 'scripture-lexical/2', rules: SCAN_RULES_VERSION },
    started, duration_ms: Date.now() - t0, analysis_confidence: confidence,
    findings, counts, verdict, risk, override: null,
  };
}

function selfRecord(name, targetSha, started, t0) {
  return finishRecord([{
    rule: 'source-lane-notice', severity: 'info', basis: 'pattern', location: name || '(source)', detail: HEADER,
  }, {
    rule: 'self-allowlisted', severity: 'info', basis: 'exact-hash', location: name || '(source)',
    detail: 'content hash matches this scanner\'s own rule/engine file — its patterns are the rules themselves; not scanned',
  }], name, targetSha, started, t0);
}

export function scanSourceText(text, name, targetSha) {
  const started = new Date().toISOString();
  const t0 = Date.now();
  const sha = targetSha || crypto.createHash('sha256').update(text, 'utf8').digest('hex');
  if (selfAllowlistHashes().has(sha)) return selfRecord(name, targetSha, started, t0);
  if (isAllowlistedFixture(name, sha)) return fixtureRecord(name, targetSha, started, t0);
  const langs = detectLangs(name, text.slice(0, 65536));
  const sc = createLineScanner(name, langs);
  sc.addFinding({ rule: 'source-lane-notice', severity: 'info', basis: 'pattern', location: name || '(source)',
    detail: `${HEADER}; languages: ${[...langs].sort().join(', ') || 'unknown (generic rules)'}` });
  const lines = text.split('\n');
  lines.forEach((line, i) => sc.line(line, i + 1));
  if (langs.has('html')) htmlFindings(text, name, sc);
  for (const f of multilineFindings(text, name, langs)) sc.addFinding(f);
  for (const f of manifestFindings(text, name)) sc.addFinding(f);
  const findings = composeAndClean(dedupe(sc.finish()), name);
  return finishRecord(findings, name, targetSha, started, t0);
}

// Same construct reported twice at one location (e.g. a markup line
// scanned as HTML and again as an inline script) counts once.
function dedupe(findings) {
  const seen = new Set();
  return findings.filter((f) => {
    const k = `${f.rule}|${f.location}|${f.excerpt ?? ''}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

// Streaming lane for large text files (bounded memory).
export async function scanSourceStream(absPath, name, targetSha) {
  const started = new Date().toISOString();
  const t0 = Date.now();
  if (selfAllowlistHashes().has(targetSha)) return selfRecord(name, targetSha, started, t0);
  if (isAllowlistedFixture(name, targetSha)) return fixtureRecord(name, targetSha, started, t0);
  const fd = fs.openSync(absPath, 'r');
  const hb = Buffer.alloc(65536);
  const hn = fs.readSync(fd, hb, 0, hb.length, 0);
  fs.closeSync(fd);
  const langs = detectLangs(name, hb.subarray(0, hn).toString('utf8'));
  const sc = createLineScanner(name, langs);
  sc.addFinding({ rule: 'source-lane-notice', severity: 'info', basis: 'pattern', location: name || '(source)',
    detail: `${HEADER}; languages: ${[...langs].sort().join(', ') || 'unknown (generic rules)'}; streamed (file larger than ${INLINE_MAX_BYTES} bytes): line packs applied, markup/manifest/multiline lanes not applied` });
  const rl = readline.createInterface({ input: fs.createReadStream(absPath, { encoding: 'utf8', highWaterMark: 1 << 20 }), crlfDelay: Infinity });
  let n = 0;
  for await (const line of rl) sc.line(line, ++n);
  const findings = composeAndClean(dedupe(sc.finish()), name);
  return finishRecord(findings, name, targetSha, started, t0);
}

// Containers that are not programs but can carry them: Office macro
// projects (OOXML vbaProject.bin, legacy OLE VBA storage).
function zipEntryNames(absPath, size) {
  // Read the End-Of-Central-Directory and walk the central directory.
  const tail = Math.min(size, 65557);
  const fd = fs.openSync(absPath, 'r');
  try {
    const t = Buffer.alloc(tail);
    fs.readSync(fd, t, 0, tail, size - tail);
    const eocd = t.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
    if (eocd < 0) return [];
    const cdSize = t.readUInt32LE(eocd + 12), cdOff = t.readUInt32LE(eocd + 16);
    if (cdSize > 64 * 1024 * 1024 || cdOff + cdSize > size) return [];
    const cd = Buffer.alloc(cdSize);
    fs.readSync(fd, cd, 0, cdSize, cdOff);
    const names = [];
    for (let p = 0; p + 46 <= cd.length && cd.readUInt32LE(p) === 0x02014b50;) {
      const nl = cd.readUInt16LE(p + 28), xl = cd.readUInt16LE(p + 30), cl = cd.readUInt16LE(p + 32);
      names.push(cd.subarray(p + 46, p + 46 + nl).toString('utf8'));
      p += 46 + nl + xl + cl;
    }
    return names;
  } finally { fs.closeSync(fd); }
}

export function containerFindings(absPath, kind, name) {
  const findings = [];
  const size = fs.statSync(absPath).size;
  if (kind === 'zip') {
    let names = [];
    try { names = zipEntryNames(absPath, size); } catch {}
    const macro = names.filter((n) => /(^|\/)vbaProject\.bin$|(^|\/)vbaProjectSignature\.bin$|\.bas$|\.vba$/i.test(n));
    if (macro.length) findings.push({ rule: 'office-macro-present', severity: 'high', basis: 'inventory', location: name, detail: `Office document carries a VBA macro project (${macro.slice(0, 3).join(', ')}) — macros run code on open` });
    const exe = names.filter((n) => /\.(?:exe|dll|scr|com|bat|cmd|ps1|vbs|js|jse|wsf|hta|lnk|msi|sh|command|app\/|dylib|so)$/i.test(n) && !/node_modules\//.test(n));
    if (exe.length) findings.push({ rule: 'archive-executable-member', severity: 'medium', basis: 'inventory', location: name, detail: `archive holds ${exe.length} executable/script member(s) (e.g. ${exe.slice(0, 3).join(', ')}) — scan them unpacked` });
    if (names.some((n) => /(^|\/)\.\.(\/|$)|^\//.test(n))) findings.push({ rule: 'archive-path-traversal', severity: 'high', basis: 'pattern', location: name, detail: 'archive member path escapes the extraction directory (zip-slip)' });
  }
  if (kind === 'ole') {
    const n = Math.min(size, 32 * 1024 * 1024);
    const fd = fs.openSync(absPath, 'r');
    const b = Buffer.alloc(n);
    try { fs.readSync(fd, b, 0, n, 0); } finally { fs.closeSync(fd); }
    const latin = b.toString('latin1');
    const u16 = b.toString('utf16le');
    if (/_VBA_PROJECT|Attribute VB_Name|\bVBA\b/.test(latin) || /_VBA_PROJECT|VBA/.test(u16)) {
      findings.push({ rule: 'office-macro-present', severity: 'high', basis: 'inventory', location: name, detail: 'legacy Office (OLE) document carries a VBA storage — macros run code on open' });
      if (/AutoOpen|Auto_Open|Document_Open|Workbook_Open/i.test(latin)) findings.push({ rule: 'office-macro-autoexec', severity: 'high', basis: 'pattern', location: name, detail: 'macro entry point runs automatically on open' });
    }
  }
  return findings;
}

// WebAssembly: Ghidra 12.2 ships no WASM loader, so the binary lane
// reads the module's import section natively. A WASM module can only
// act through its imports; confidence is 'low' (no decompilation), so
// it can never earn pass from a blind scan.
export function wasmImports(buf) {
  const out = [];
  let p = 8;
  const leb = () => { let r = 0, s = 0, x; do { x = buf[p++]; r |= (x & 0x7f) << s; s += 7; } while (x & 0x80 && p < buf.length); return r >>> 0; };
  const str = () => { const l = leb(); const v = buf.subarray(p, p + l).toString('utf8'); p += l; return v; };
  while (p < buf.length) {
    const id = buf[p++]; const len = leb(); const end = p + len;
    if (id === 2) {
      const n = leb();
      for (let i = 0; i < n && p < end; i++) {
        const mod = str(), field = str(); const kind = buf[p++];
        if (kind === 0) leb(); else if (kind === 1) { p++; const f = leb(); leb(); if (f & 1) leb(); } else if (kind === 2) { const f = leb(); leb(); if (f & 1) leb(); } else if (kind === 3) { p += 2; } else if (kind === 4) { p++; leb(); }
        out.push(`${mod}.${field}`);
      }
      break;
    }
    p = end;
  }
  return out;
}
export function scanWasmFile(absPath, targetSha, name) {
  const started = new Date().toISOString();
  const t0 = Date.now();
  const buf = fs.readFileSync(absPath);
  let imports = [];
  try { imports = wasmImports(buf); } catch {}
  const findings = [{ rule: 'static-analysis-limited', severity: 'info', basis: 'inventory', location: '(whole file)',
    detail: `WebAssembly module: no Ghidra loader for WASM; import-section inventory only (${imports.length} imports) — verdict capped at warn` }];
  if (imports.length) findings.push({ rule: 'wasm-imports', severity: 'info', basis: 'inventory', location: name, detail: imports.slice(0, 60).join(', ') });
  const danger = imports.filter((i) => /emscripten_run_script|\b(?:system|popen|execve?|fork|eval)\b|_?invoke_|fd_write|sock_|path_open/i.test(i));
  const risky = danger.filter((i) => /emscripten_run_script|\b(?:system|popen|execve?|eval)\b|sock_/i.test(i));
  if (risky.length) findings.push({ rule: 'dangerous-import', severity: 'high', basis: 'inventory', location: name, detail: `WASM imports a host execution/network capability: ${risky.slice(0, 10).join(', ')}` });
  const { counts, verdict, risk } = computeVerdictRisk(findings, 'low');
  return {
    format: 'scripture-armor-scan/1', target_sha256: targetSha, target_class: 'binary',
    engine: { name: 'scripture-wasm', version: 'scripture-wasm/1', rules: SCAN_RULES_VERSION },
    started, duration_ms: Date.now() - t0, analysis_confidence: 'low', findings, counts, verdict, risk, override: null,
  };
}

// ---------------------------------------------------------------------------
// Binary lane (SPEC §1.4) — Ghidra headless + the dumb exporter.
// ---------------------------------------------------------------------------

const EXEC_SINKS = new Set(['system', 'popen', 'execl', 'execlp', 'execle', 'execv', 'execve', 'execvp', 'execvpe', 'WinExec', 'ShellExecute', 'ShellExecuteEx', 'CreateProcess', 'CreateProcessA', 'CreateProcessW', '_spawnl', '_spawnlp', '_spawnv', '_spawnvp']);
const UNBOUNDED_SINKS = new Set(['strcpy', 'strcat', 'gets', 'sprintf', 'vsprintf', 'stpcpy', 'wcscpy', 'wcscat']);
// Dangerous-import categories (inventory basis). Behavior classes per
// Addendum A.2 ride in the detail text; provenance is never consulted.
const IMPORT_CATEGORIES = [
  { cat: 'process-injection', sev: 'high', names: new Set(['CreateRemoteThread', 'VirtualAllocEx', 'WriteProcessMemory', 'NtCreateThreadEx', 'QueueUserAPC', 'SetWindowsHookEx', 'DLLInjection'.toLowerCase()]) },
  { cat: 'persistence', sev: 'high', behavior: 'silent-persistence', names: new Set(['RegSetValueEx', 'RegSetValue', 'RegCreateKeyEx', 'CreateService', 'CreateServiceA', 'CreateServiceW', 'StartServiceCtrlDispatcher']) },
  { cat: 'network-control', sev: 'high', behavior: 'remote-activation', names: new Set(['InternetOpen', 'InternetOpenA', 'InternetOpenW', 'InternetConnect', 'HttpSendRequest', 'WSAStartup', 'socket', 'connect', 'bind', 'listen', 'accept']) },
  { cat: 'sensor-access', sev: 'high', behavior: 'sensor-access', names: new Set(['capCreateCaptureWindow', 'avicap32', 'GetDC', 'BitBlt' /* screen capture */, 'waveInOpen', 'mciSendString']) },
  { cat: 'removal-resistance', sev: 'medium', behavior: 'removal-resistance', names: new Set(['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'ptrace', 'NtQueryInformationProcess']) },
];
const INPUT_FNS = new Set(['recv', 'recvfrom', 'read', 'fread', 'fgets', 'gets', 'scanf', 'fscanf', 'sscanf', 'getenv', 'getopt', 'getopt_long', 'accept', 'InternetReadFile', 'getline', '__isoc99_scanf']);

// PLATFORM SEAM (packaging requirement, 2026-10-24): engine discovery
// tries, in order — owner policy, environment, a BUNDLED layout relative
// to this file (where per-platform installers will ship the engine:
// <app>/tools/ghidra_*, <app>/../tools/ghidra_*), then this development
// sandbox's ~/workspace/tools. The launcher and java binary names are
// the only platform-switched strings, isolated here.
const HEADLESS_NAME = process.platform === 'win32' ? 'analyzeHeadless.bat' : 'analyzeHeadless';
const JAVA_BIN = process.platform === 'win32' ? 'java.exe' : 'java';

function ghidraHomesIn(dir, acc) {
  try {
    for (const ent of fs.readdirSync(dir).sort().reverse()) {
      if (/^ghidra_/i.test(ent)) acc.push(path.join(dir, ent));
    }
  } catch {}
  return acc;
}

export function findGhidra(policy) {
  // An explicit policy pin is AUTHORITATIVE: if the operator pinned an
  // engine home and it is not a runnable Ghidra, the scan fails closed
  // (GHIDRA_NOT_FOUND) instead of silently substituting a different
  // engine the operator did not choose (SPEC §1.9 case 12).
  if (policy?.scan?.ghidra_home) {
    const headless = path.join(policy.scan.ghidra_home, 'support', HEADLESS_NAME);
    return fs.existsSync(headless) ? { home: policy.scan.ghidra_home, headless } : null;
  }
  const candidates = [];
  if (process.env.SCRIPTURE_GHIDRA_HOME) candidates.push(process.env.SCRIPTURE_GHIDRA_HOME);
  ghidraHomesIn(path.join(HERE, 'tools'), candidates);
  ghidraHomesIn(path.join(HERE, '..', 'tools'), candidates);
  ghidraHomesIn(path.join(os.homedir(), 'workspace', 'tools'), candidates);
  for (const home of candidates) {
    const headless = path.join(home, 'support', HEADLESS_NAME);
    if (fs.existsSync(headless)) return { home, headless };
  }
  return null;
}

export function findJdk(policy) {
  if (policy?.scan?.jdk_home) {
    return fs.existsSync(path.join(policy.scan.jdk_home, 'bin', JAVA_BIN)) ? policy.scan.jdk_home : null;
  }
  const candidates = [];
  if (process.env.JAVA_HOME) candidates.push(process.env.JAVA_HOME);
  // Ghidra 12.2 wants JDK 25 (application.java.min=25); older Ghidra
  // wanted 21. Probe both names — the engine check happens at launch.
  candidates.push(path.join(HERE, 'tools', 'jdk'));
  candidates.push(path.join(HERE, '..', 'tools', 'jdk25'));
  candidates.push(path.join(os.homedir(), 'workspace', 'tools', 'jdk25'));
  candidates.push(path.join(HERE, '..', 'tools', 'jdk21'));
  candidates.push(path.join(os.homedir(), 'workspace', 'tools', 'jdk21'));
  for (const home of candidates) {
    if (home && fs.existsSync(path.join(home, 'bin', JAVA_BIN))) return home;
  }
  return null;
}

function ghidraVersion(home) {
  try {
    const props = fs.readFileSync(path.join(home, 'Ghidra', 'application.properties'), 'utf8');
    const m = props.match(/application\.version=([^\r\n]+)/);
    if (m) return `ghidra ${m[1].trim()}`;
  } catch {}
  return `ghidra ${path.basename(home)}`;
}

// Ghidra, Java and UPX read the owner's files, so they run with no network.
// Ghidra looks up this computer's name on every start and can be configured to
// fetch debug symbols from public servers; neither may happen here. With no OS
// way to cut the network the engine is refused. `parentSandboxed` is only for
// a caller whose own OS sandbox already denies the network.
export function offlineCommand(cmd, args, { platform = process.platform, exists = fs.existsSync, uid = process.getuid?.(), parentSandboxed = false } = {}) {
  if (parentSandboxed) return [cmd, ...args];
  if (platform === 'darwin' && exists('/usr/bin/sandbox-exec')) return ['/usr/bin/sandbox-exec', '-p', '(version 1)(allow default)(deny network*)', cmd, ...args];
  if (platform === 'linux' && exists('/usr/bin/unshare')) return ['/usr/bin/unshare', ...(uid === 0 ? [] : ['--map-root-user']), '--net', '--', cmd, ...args];
  const e = new Error('ENGINE_OFFLINE_UNAVAILABLE: this system has no way to run the analysis engine without a network; the scan was not run');
  e.code = 'ENGINE_OFFLINE_UNAVAILABLE';
  throw e;
}

export function spawnEngine(cmd, args, { timeoutMs, env, cwd, parentSandboxed = false }) {
  const [bin, ...argv] = offlineCommand(cmd, args, { parentSandboxed });
  return new Promise((resolve) => {
    const proc = spawn(bin, argv, { env, cwd, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '', timedOut = false;
    proc.stdout.on('data', (d) => { out += d; if (out.length > 4 * 1024 * 1024) out = out.slice(-4 * 1024 * 1024); });
    proc.stderr.on('data', (d) => { err += d; if (err.length > 4 * 1024 * 1024) err = err.slice(-4 * 1024 * 1024); });
    const timer = setTimeout(() => { timedOut = true; try { proc.kill('SIGKILL'); } catch {} }, timeoutMs);
    proc.on('error', (e) => { clearTimeout(timer); resolve({ code: -1, out, err: err + String(e), timedOut }); });
    proc.on('close', (code) => { clearTimeout(timer); resolve({ code, out, err, timedOut }); });
  });
}

// Runs the exporter over a staged COPY of the target (the original is
// never handed to the JVM). Workdir lives under <store>/scan-work/<uuid>/
// (0700) and is wiped on every exit path — pass, fail, and timeout.
export async function runGhidraExporter(targetAbs, { policy, storeDir }) {
  const gh = findGhidra(policy);
  if (!gh) {
    const e = new Error('GHIDRA_NOT_FOUND: no Ghidra installation found (set scan.ghidra_home in policy.json or SCRIPTURE_GHIDRA_HOME) — binary scan fails closed');
    e.code = 'GHIDRA_NOT_FOUND';
    throw e;
  }
  const jdk = findJdk(policy);
  const workRoot = path.join(storeDir, 'scan-work');
  fs.mkdirSync(workRoot, { recursive: true, mode: 0o700 });
  const work = path.join(workRoot, crypto.randomUUID());
  fs.mkdirSync(work, { recursive: true, mode: 0o700 });
  const timeoutS = policy?.scan?.timeout_s ?? 600;
  try {
    const staged = path.join(work, 'target.bin');
    fs.copyFileSync(targetAbs, staged);
    // analyzeHeadless requires the project LOCATION directory to exist.
    fs.mkdirSync(path.join(work, 'proj'), { recursive: true });
    const obsPath = path.join(work, 'observations.json');
    const scriptDir = path.join(HERE, 'ghidra-scripts');
    const env = { ...process.env };
    if (jdk) env.JAVA_HOME = jdk;
    const res = await spawnEngine(gh.headless, [
      path.join(work, 'proj'), 'ScanProj',
      '-import', staged,
      '-scriptPath', scriptDir,
      '-postScript', 'ScriptureScan.java', obsPath,
      '-deleteProject',
      '-analysisTimeoutPerFile', String(timeoutS),
    ], { timeoutMs: timeoutS * 1000, env, cwd: work });
    if (res.timedOut) {
      const e = new Error(`scan-timeout: Ghidra analysis exceeded ${timeoutS}s — verdict unscanned-engine-error`);
      e.code = 'ENGINE_TIMEOUT';
      throw e;
    }
    if (!fs.existsSync(obsPath)) {
      const tail = (res.err || res.out || '').trim().split('\n').slice(-6).join(' | ');
      const e = new Error(`GHIDRA_FAILED: exporter produced no observations (exit ${res.code}) ${tail}`);
      e.code = 'GHIDRA_FAILED';
      throw e;
    }
    const obs = JSON.parse(fs.readFileSync(obsPath, 'utf8'));
    return { obs, engineVersion: ghidraVersion(gh.home), ghidraHome: gh.home };
  } finally {
    try { fs.rmSync(work, { recursive: true, force: true }); } catch {}
  }
}

// Normalize raw exporter observations into findings under scan-rules/1.
export function normalizeBinaryFindings(obs, targetSha, storeDir) {
  const findings = [];
  const push = (f) => findings.push(f);
  // exact-sample-hash: owner-curated list only; ships empty; no bundled intel.
  try {
    const list = fs.readFileSync(path.join(storeDir, 'badhashes.txt'), 'utf8')
      .split('\n').map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith('#'));
    if (list.includes(targetSha.toLowerCase())) {
      push({ rule: 'exact-sample-hash', severity: 'critical', basis: 'exact-hash', location: '(whole file)', detail: 'target SHA-256 appears in the owner-curated badhashes.txt' });
    }
  } catch {}
  let flaggedLibs = [];
  try {
    flaggedLibs = fs.readFileSync(path.join(storeDir, 'flagged-libraries.txt'), 'utf8')
      .split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  } catch {}

  const imports = obs.imports || [];
  const importNames = new Set(imports.map((i) => i.name));
  for (const catDef of IMPORT_CATEGORIES) {
    for (const name of catDef.names) {
      if (importNames.has(name)) {
        push({
          rule: 'dangerous-import', severity: catDef.sev, basis: 'inventory',
          location: `import: ${name}`,
          detail: `${catDef.cat} capability present (import ${name})${catDef.behavior ? ` [behavior: ${catDef.behavior}]` : ''} — presence is a fact; reachability is scored separately`,
        });
      }
    }
  }
  // Sink reachability from the exporter's call-graph paths. (Deduped by
  // root+caller+sink: multiple BFS routes to the same call site are one
  // finding, and its severity takes the worst literal-ness seen.)
  const pathSeen = new Set();
  for (const p of obs.call_paths || []) {
    const pkey = `${p.from?.name}->${p.via}->${p.sink}:${p.arg_literal ? 'lit' : 'nonlit'}`;
    if (pathSeen.has(pkey)) continue;
    pathSeen.add(pkey);
    const sink = p.sink;
    const fromName = p.from?.name || '(entry)';
    if (EXEC_SINKS.has(sink)) {
      if (p.arg_literal) {
        push({
          rule: 'sink-reachability', severity: 'low', basis: 'path-heuristic',
          location: `${fromName} -> ${sink}${p.sink_site?.addr ? ` @ ${p.sink_site.addr}` : ''}`,
          detail: `call path from ${fromName} to command-exec sink ${sink} with a compile-time literal argument`,
          ...(p.sink_site?.excerpt ? { excerpt: p.sink_site.excerpt } : {}),
        });
      } else {
        push({
          rule: 'sink-reachability', severity: 'critical', basis: 'path-heuristic',
          location: `${fromName} -> ${sink}${p.sink_site?.addr ? ` @ ${p.sink_site.addr}` : ''}`,
          detail: `call path from ${fromName} (entry/input-touching) to command-exec sink ${sink}; decompiler excerpt at the sink shows a NON-literal argument — the classic command-injection shape (candidate: reachability is heuristic, argument control is not proven)`,
          ...(p.sink_site?.excerpt ? { excerpt: p.sink_site.excerpt } : {}),
        });
      }
    } else if (UNBOUNDED_SINKS.has(sink)) {
      push({
        rule: 'sink-reachability', severity: 'high', basis: 'path-heuristic',
        location: `${fromName} -> ${sink}${p.sink_site?.addr ? ` @ ${p.sink_site.addr}` : ''}`,
        detail: `call path from ${fromName} (entry/input-touching) to unbounded-copy sink ${sink} — overflow candidate; this rule cannot prove overflow`,
        ...(p.sink_site?.excerpt ? { excerpt: p.sink_site.excerpt } : {}),
      });
    }
  }
  // Direct call sites to unbounded-copy functions (any caller).
  const siteCounts = new Map();
  for (const s of obs.call_sites || []) {
    if (s.func === '(no-function)' || s.func === s.callee) continue; // PLT/GOT plumbing, not call sites
    if (UNBOUNDED_SINKS.has(s.callee)) {
      const key = `${s.func} -> ${s.callee}`;
      siteCounts.set(key, (siteCounts.get(key) || 0) + 1);
    }
  }
  for (const [key, n] of siteCounts) {
    push({
      rule: 'unbounded-copy-call', severity: 'medium', basis: 'pattern',
      location: key, detail: `${n} direct call site(s) to an unbounded-copy function without a length-checked variant in the same function — overflow candidate, labeled as such`,
    });
  }
  // Embedded endpoints (also behavior evidence: network-control surface).
  const epRe = /(https?:\/\/[^\s"'<>]+|\b(?:\d{1,3}\.){3}\d{1,3}\b(?::\d{1,5})?)/;
  let epCount = 0;
  for (const s of obs.strings || []) {
    if (epCount >= 20) break;
    const m = String(s.value || '').match(epRe);
    if (m) {
      epCount++;
      push({
        rule: 'embedded-endpoint', severity: 'info', basis: 'inventory',
        location: `string @ ${s.addr || '?'}`, detail: `embedded endpoint string: ${m[0].slice(0, 120)}`,
      });
    }
  }
  // Known-library matches from Function-ID names (exporter may supply).
  for (const f of obs.fid_matches || []) {
    const flagged = flaggedLibs.some((x) => String(f.name || '').toLowerCase().includes(x.toLowerCase()));
    push({
      rule: 'known-library', severity: flagged ? 'high' : 'info', basis: 'inventory',
      location: `function: ${f.name}`, detail: flagged
        ? `bundled library code matches the owner flag list (flagged-libraries.txt): ${f.name}`
        : `bundled library code identified by Function-ID: ${f.name}`,
    });
  }
  // Static-analysis limits → confidence cap (an opaque binary never earns pass).
  let confidence = 'full';
  const reasons = [];
  const upx = (obs.sections || []).find((s) => /^UPX\d/i.test(s.name || ''));
  if (upx) reasons.push(`packer section name ${upx.name} (UPX-class packing)`);
  const hotExec = (obs.sections || []).find((s) => s.exec && typeof s.entropy === 'number' && s.entropy >= 7.2);
  if (hotExec) reasons.push(`high-entropy executable region ${hotExec.name} (entropy ${hotExec.entropy.toFixed(2)})`);
  const dec = obs.decompile || {};
  if (dec.attempted >= 4 && dec.failed / dec.attempted > 0.25) {
    reasons.push(`decompiler failed on ${dec.failed}/${dec.attempted} attempted functions (>25%)`);
  }
  if (reasons.length) {
    confidence = 'low';
    push({
      rule: 'static-analysis-limited', severity: 'info', basis: 'inventory',
      location: '(whole file)', detail: `static analysis is limited: ${reasons.join('; ')} — verdict capped at warn; an opaque binary cannot earn pass from a blind scan`,
    });
  }
  return { findings, confidence };
}

export async function scanBinaryFile(targetAbs, { policy, storeDir, targetSha }) {
  const started = new Date().toISOString();
  const t0 = Date.now();
  const { obs, engineVersion } = await runGhidraExporter(targetAbs, { policy, storeDir });
  const { findings, confidence } = normalizeBinaryFindings(obs, targetSha, storeDir);
  const { counts, verdict, risk } = computeVerdictRisk(findings, confidence);
  return {
    format: 'scripture-armor-scan/1', target_sha256: targetSha, target_class: 'binary',
    engine: { name: 'ghidra-headless', version: engineVersion, rules: SCAN_RULES_VERSION },
    started, duration_ms: Date.now() - t0, analysis_confidence: confidence,
    findings, counts, verdict, risk, override: null,
  };
}

// Data lane: we looked, and it isn't code.
export function dataRecord(targetSha) {
  return {
    format: 'scripture-armor-scan/1', target_sha256: targetSha, target_class: 'data',
    engine: { name: 'none', version: 'none', rules: SCAN_RULES_VERSION },
    started: new Date().toISOString(), duration_ms: 0, analysis_confidence: 'full',
    findings: [], counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    verdict: 'not-applicable', risk: { score: 0, tier: 0, drivers: [] }, override: null,
  };
}

// One entry point for callers: classify + scan a file on disk.
// Returns { cls, record|null } — record is null only when the caller
// explicitly declines scanning (data class under --no-scan semantics).
export async function scanFile(targetAbs, { policy, storeDir }) {
  const fd = fs.openSync(targetAbs, 'r');
  let head;
  try {
    const buf = Buffer.alloc(16384);
    const n = fs.readSync(fd, buf, 0, 16384, 0);
    head = buf.subarray(0, n);
  } finally { fs.closeSync(fd); }
  const cls = classifyBuffer(head, targetAbs);
  const kind = magicKind(head);
  const sha = crypto.createHash('sha256');
  let size = 0;
  await new Promise((resolve, reject) => {
    const rs = fs.createReadStream(targetAbs);
    rs.on('data', (c) => { sha.update(c); size += c.length; });
    rs.on('end', resolve);
    rs.on('error', reject);
  });
  const targetSha = sha.digest('hex');
  const name = path.basename(targetAbs);
  const scanText = async () => (size > INLINE_MAX_BYTES
    ? scanSourceStream(targetAbs, name, targetSha)
    : scanSourceText(fs.readFileSync(targetAbs, 'utf8'), name, targetSha));
  if (cls === 'data') {
    // Data class is not "skipped": text gets the generic + config packs,
    // and containers are opened far enough to see macro projects. Clean
    // data keeps the not-applicable record (we looked; it isn't code).
    if (kind === 'zip' || kind === 'ole') {
      const cf = containerFindings(targetAbs, kind, name);
      if (cf.length) {
        const started = new Date().toISOString();
        return { cls: 'source', record: finishRecord([{ rule: 'source-lane-notice', severity: 'info', basis: 'pattern', location: name, detail: `container inspection (${kind}) — member names and macro storage only` }, ...cf], name, targetSha, started, Date.now()) };
      }
      return { cls, record: dataRecord(targetSha) };
    }
    if (!kind && !head.subarray(0, 8192).includes(0)) {
      const rec = await scanText();
      if (rec.findings.some((f) => f.severity !== 'info')) return { cls: 'source', record: rec };
    }
    return { cls, record: dataRecord(targetSha) };
  }
  if (cls === 'source') return { cls, record: await scanText() };
  if (kind === 'wasm') return { cls, record: scanWasmFile(targetAbs, targetSha, name) };
  return { cls, record: await scanBinaryFile(targetAbs, { policy, storeDir, targetSha }) };
}

// ---------------------------------------------------------------------------
// Standalone CLI — prints the canonical record (used by the battery and
// by the daemon's policy re-scan path; vaultd itself never imports this).
// ---------------------------------------------------------------------------

async function cliMain() {
  const args = process.argv.slice(2);
  const file = args.find((a) => !a.startsWith('--'));
  const idIdx = args.indexOf('--identity-dir');
  const storeDir = idIdx >= 0 ? path.resolve(args[idIdx + 1]) : path.join(os.homedir(), '.scripture-armor');
  if (!file) { console.error('usage: scan.mjs <file> [--identity-dir <dir>]'); process.exit(2); }
  const policy = loadPolicy(storeDir);
  try {
    const { record } = await scanFile(path.resolve(file), { policy, storeDir });
    console.log(canonicalScanRecord(record));
  } catch (err) {
    console.error(`error: ${err.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  cliMain();
}
