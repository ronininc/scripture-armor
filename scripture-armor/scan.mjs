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
import { attachExplanation } from './finding-explain.mjs';
import { preparePackagedAnalysisRuntime } from './analysis-runtime.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// Detector rule pack (Shield-Builder B4) — the scan stage's detector core
// (source packs, content sniffs, binary sink/category tables, verdict
// weights, composite sets, tier defaults) lives in versioned DATA at
// shield-packs/scan-rules-pack.json, loaded here. The pack's
// rules_version IS the scan-rules lineage: it joins every record's
// engine.rules field, so each corpus record stays attributable to the
// exact rule set that produced it. A missing, corrupt, or
// version-mismatched pack is a hard failure at load — the scanner never
// runs on silently improvised detectors (fail closed).
// ---------------------------------------------------------------------------

export const RULE_PACK_PATH = path.join(HERE, 'shield-packs', 'scan-rules-pack.json');
export function loadRulePack(packPath = RULE_PACK_PATH) {
  const pack = JSON.parse(fs.readFileSync(packPath, 'utf8'));
  if (pack.format !== 'scripture-armor-rule-pack/1' || typeof pack.rules_version !== 'string') {
    throw Error(`invalid detector rule pack: ${packPath}`);
  }
  return pack;
}
export const RULE_PACK = loadRulePack();
const packRegExp = (r) => new RegExp(r.source, r.flags ?? '');

// Calibration (scan-rules/2, 2026-11-17) — shield-packs/scan-calibration.json
// layers language-aware rule applicability, Perl source rules and the
// binary network-import calibration over the UNCHANGED scan-rules/1 pack.
// Its rules_version is the lineage every record now carries. Like the
// pack, a missing/corrupt/mismatched calibration is a hard load failure.
export const CALIBRATION_PATH = path.join(HERE, 'shield-packs', 'scan-calibration.json');
export function loadCalibration(calPath = CALIBRATION_PATH, pack = RULE_PACK) {
  const cal = JSON.parse(fs.readFileSync(calPath, 'utf8'));
  if (cal.format !== 'scripture-armor-rule-calibration/1' || typeof cal.rules_version !== 'string'
    || cal.base_rules !== pack.rules_version || !cal.languages || !cal.rule_langs || !Array.isArray(cal.src_packs) || !cal.binary?.network_import) {
    throw Error(`invalid scan calibration: ${calPath}`);
  }
  return cal;
}
export const CALIBRATION = loadCalibration();
export const SCAN_RULES_VERSION = CALIBRATION.rules_version;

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

export function loadPolicy(storeDir) {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(storeDir, 'policy.json'), 'utf8'));
    return mergePolicy(DEFAULT_POLICY, raw);
  } catch { return mergePolicy(DEFAULT_POLICY, null); }
}

// Tier parameters — the concrete "heavier" of SPEC §1.7.2, snapshotted
// into the registry (and the repo manifest) at wrap time so the daemon
// enforces numbers, not intentions.
export function tierParams(tier, policy) {
  const t = policy.scan.tiers[tier] || {};
  if (tier === 2) {
    return {
      expiry_cap_hours: t.expiry_cap_hours ?? RULE_PACK.tier_defaults[2].expiry_cap_hours,
      reseal_hours: t.reseal_hours ?? RULE_PACK.tier_defaults[2].reseal_hours,
      dual_approval: true,
      min_cell: 'hard',
      downgrade_allowed: false,
      egress: 'airlock-only',
      reverify: 'every-activation+freshness',
      scan_max_age_hours: t.scan_max_age_hours ?? RULE_PACK.tier_defaults[2].scan_max_age_hours,
      beacon_anomaly: true,
    };
  }
  if (tier === 1) {
    return {
      expiry_cap_hours: t.expiry_cap_hours ?? RULE_PACK.tier_defaults[1].expiry_cap_hours,
      reseal_hours: t.reseal_hours ?? RULE_PACK.tier_defaults[1].reseal_hours,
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

const SOURCE_EXTS = new Set([
  '.mjs', '.js', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.sh', '.bash', '.zsh',
  '.rb', '.pl', '.pm', '.php', '.c', '.h', '.cc', '.cpp', '.hpp', '.rs',
  '.go', '.java', '.kt', '.swift', '.lua', '.ps1', '.bat', '.cmd',
]);
const MANIFEST_NAMES = new Set(['package.json', 'requirements.txt', 'pipfile', 'gemfile', 'cargo.toml']);

export function classifyBuffer(buf, name = '') {
  const b = buf || Buffer.alloc(0);
  if (b.length >= 4) {
    if (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return 'binary'; // ELF
    if (b[0] === 0x4d && b[1] === 0x5a) return 'binary'; // MZ / PE
    const m32 = b.readUInt32BE(0);
    if (m32 === 0xfeedface || m32 === 0xfeedfacf || m32 === 0xcefaedfe || m32 === 0xcffaedfe) return 'binary'; // Mach-O
    if (m32 === 0xcafebabe || m32 === 0xcafebabf) return 'binary'; // Mach-O fat
    if (b.subarray(0, 8).toString('latin1') === '!<arch>\n') return 'binary'; // ar archive
  }
  const base = path.basename(name || '');
  if (MANIFEST_NAMES.has(base.toLowerCase())) return 'source';
  const ext = path.extname(base).toLowerCase();
  if (SOURCE_EXTS.has(ext)) return 'source';
  // Shebang on an extensionless/unknown file still means source.
  if (b.length >= 2 && b[0] === 0x23 && b[1] === 0x21) return 'source';
  // Phase 4 (FIX 4): classify by CONTENT, not by the staged name. The
  // red team crossed the airlock with a shell payload staged as .mjs
  // (shell rules never ran) and with keyword-less Python staged as
  // data (no source rules ran at all). A text-looking buffer carrying
  // strong code signals IS source, whatever its name claims. Binary
  // formats are already excluded above or carry NUL bytes; prose does
  // not contain these tokens.
  if (!b.subarray(0, 8192).includes(0)) {
    const head = b.subarray(0, 16384).toString('utf8');
    if (SOURCE_SNIFFS.some((re) => re.test(head))) return 'source';
    // scan-rules/2: Perl without a shebang or a known extension (e.g.
    // nikto's *.plugin files) was classified as data and never analysed.
    if (sniffScriptLanguage(head)) return 'source';
  }
  return 'data';
}

// Strong code signals for the content sniff (FIX 4). Deliberately
// token-shaped: interpreter calls, shell plumbing, module systems.
// B4: the sniff tables are rule-pack data (shield-packs/scan-rules-pack.json).
const SOURCE_SNIFFS = RULE_PACK.source_sniffs.map(packRegExp);

// ---------------------------------------------------------------------------
// Language detection (scan-rules/2). A file's language set is the union of
// its extension/name language, its shebang language and EVERY language
// whose content sniff fires. Content only ever ADDS languages, so a shell
// payload in .mjs clothing is still judged by shell rules (FIX 4 holds).
// No positively identified language => 'unknown' => every rule applies,
// exactly as under scan-rules/1.
// ---------------------------------------------------------------------------
const LANG = CALIBRATION.languages;
const LANG_EXT = new Map(Object.entries(LANG.ext));
const LANG_NAMES = LANG.names.map((n) => ({ re: new RegExp(n.re), lang: n.lang }));
const LANG_SHEBANG = LANG.shebang.map((n) => ({ re: new RegExp(n.re), lang: n.lang }));
const LANG_SNIFFS = Object.entries(LANG.sniffs).map(([lang, list]) => [lang, list.map(packRegExp)]);
const LANG_EMBEDS = Object.fromEntries(Object.entries(LANG.embeds).filter(([k, v]) => Array.isArray(v)));
const WEAK_LANGS = new Set(['unknown-text', 'config', 'doc']);
const SCRIPT_SNIFF_LANGS = ['perl']; // PHP files carry .php; '<?php' inside JSON/HTML data must not make it code

/** Shebang-less script detection for classification: returns 'perl' | null. */
export function sniffScriptLanguage(head) {
  const text = Buffer.isBuffer(head) ? head.toString('utf8') : String(head ?? '');
  for (const [lang, res] of LANG_SNIFFS) {
    if (SCRIPT_SNIFF_LANGS.includes(lang) && res.some((re) => re.test(text))) return lang;
  }
  return null;
}

export function detectLanguages(text, name = '') {
  const langs = new Set();
  const evidence = [];
  const base = path.basename(name || '');
  const ext = path.extname(base).toLowerCase();
  const byExt = LANG_EXT.get(ext);
  if (byExt) {
    evidence.push(`extension ${ext} -> ${byExt}`);
    if (!WEAK_LANGS.has(byExt)) langs.add(byExt);
  }
  for (const n of LANG_NAMES) if (n.re.test(base)) { langs.add(n.lang); evidence.push(`name ${base} -> ${n.lang}`); }
  const first = String(text).slice(0, 512).split('\n')[0];
  if (first.startsWith('#!')) {
    const sb = LANG_SHEBANG.find((x) => x.re.test(first));
    if (sb) { langs.add(sb.lang); evidence.push(`shebang -> ${sb.lang}`); }
  }
  for (const [lang, res] of LANG_SNIFFS) {
    if (!langs.has(lang) && res.some((re) => re.test(text))) { langs.add(lang); evidence.push(`content -> ${lang}`); }
  }
  for (const l of [...langs]) for (const e of LANG_EMBEDS[l] || []) if (!langs.has(e)) { langs.add(e); evidence.push(`${l} embeds ${e}`); }
  if (!langs.size) { langs.add('unknown'); evidence.push('no language positively identified: every rule applies'); }
  return { langs: [...langs].sort(), evidence };
}

export function ruleLanguages(rule) {
  return CALIBRATION.rule_langs[rule.rule] ?? rule.langs ?? ['any'];
}
export function ruleApplies(rule, langs) {
  const set = langs instanceof Set ? langs : new Set(langs);
  if (set.has('unknown')) return true;
  const L = ruleLanguages(rule);
  return L.includes('any') || L.some((l) => set.has(l));
}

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
    // Whole-artifact scope (Item 3): named shortfalls ride the canonical
    // record ONLY when non-empty, so a complete scan's canonical bytes —
    // and therefore its digest — are unchanged from before this field
    // existed, while any scan that hit a cap, a bound, or an unpack
    // refusal is distinguishable from a complete scan by reading the
    // record alone.
    ...(Array.isArray(rec.shortfalls) && rec.shortfalls.length ? { shortfalls: rec.shortfalls } : {}),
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
  const W = RULE_PACK.weights;
  const score = Math.min(W.cap,
    counts.critical * W.critical + counts.high * W.high + counts.medium * W.medium + counts.low * W.low);
  return { counts, verdict, risk: { score, tier, drivers } };
}

// ---------------------------------------------------------------------------
// Source lane (SPEC §1.5) — lexical pattern packs. Severity capped at
// high; every finding basis 'pattern'. Behavior classes (Addendum A.2)
// ride as behavior-* rules; provenance is never an input.
// ---------------------------------------------------------------------------

// B4: the source detector packs are rule-pack data
// (shield-packs/scan-rules-pack.json), extracted mechanically from the
// tables this array used to hardcode; digest equivalence against the
// pre-refactor scanner is proven in test/shield-b4-equivalence.test.mjs.
const SRC_PACKS = [...RULE_PACK.src_packs, ...CALIBRATION.src_packs].map((p) => ({ ...p, re: packRegExp(p.re) }));
const OFF_LANG = CALIBRATION.off_language;

// scan-rules/3 (2026-11-17, supply-gate FP pass) — both data in
// shield-packs/scan-calibration.json:
//  * refinements: a rule whose baseline token also matches INSIDE a longer
//    identifier (behavior-silent-persistence's 'systemd' in sybsystemdb,
//    CoordinateSystemDataSetMapping, DisplaySubsystemDescription) scores only
//    where the refined pattern matches too; otherwise the match is an info
//    line naming the reason.
//  * comment_lines: a whole-line '#' comment is not code — but only when
//    EVERY detected language treats '#' as a comment (C's #define, PHP's #[,
//    JS are excluded by construction; 'unknown' never qualifies), never on
//    line 1 '#!' (env -S runs arguments), never on a parser directive or
//    encoding cookie, and never when the line carries a marker that executes
//    code from inside a multi-line string of one of those languages
//    (sh `…` $( ${ — Perl @{ ${ — Python f-string { — Ruby #{).
const COMMENT = CALIBRATION.comment_lines ?? null;
const REFINE_BASIS = CALIBRATION.refinements?.basis ?? 'pattern-refined';
const REFINED = new Map(Object.entries(CALIBRATION.refinements?.rules ?? {}).map(([rule, r]) => [rule, { re: packRegExp(r.re), reason: r.reason }]));
const COMMENT_DIRECTIVES = (COMMENT?.directives ?? []).map((d) => ({ re: packRegExp(d.re), lines: d.first_lines ?? null }));
export function commentInertLine(langs) {
  const set = langs instanceof Set ? langs : new Set(langs);
  if (!COMMENT || !set.size || [...set].some((l) => !COMMENT.langs.includes(l))) return () => false;
  const guards = [...new Set([...set].flatMap((l) => COMMENT.guards[l] ?? []))];
  return (line, i) => {
    if (!/^\s*#/.test(line)) return false;
    if (i === 0 && /^#!/.test(line)) return false;
    if (COMMENT_DIRECTIVES.some((d) => (d.lines == null || i < d.lines) && d.re.test(line))) return false;
    return !guards.some((g) => line.includes(g));
  };
}

export function scanSourceText(text, name, targetSha, { pathHint = null } = {}) {
  const started = new Date().toISOString();
  const t0 = Date.now();
  const findings = [];
  const lines = text.split('\n');
  const header = 'pattern scan of source text — not binary analysis; absence of findings is absence of these patterns only';
  findings.push({
    rule: 'source-lane-notice', severity: 'info', basis: 'pattern',
    location: name || '(source)', detail: header,
  });
  // scan-rules/2: EVERY pack still runs on EVERY source text (FIX 4), but a
  // rule only SCORES where its language is one of the file's languages
  // (extension + shebang + content sniff; content can only add languages,
  // so clothing never hides a payload). An off-language token match — C's
  // services[i].exec(, JS regex .exec(, Perl's eval { } block hitting the
  // shell-eval rule — is kept as an info line that names both language
  // sets: recorded, never dropped silently, never scored.
  const detected = detectLanguages(text, name);
  const langSet = new Set(detected.langs);
  findings.push({
    rule: 'source-language', severity: 'info', basis: 'inventory',
    location: name || '(source)',
    detail: `languages: ${detected.langs.join(', ')} (${detected.evidence.join('; ')}) — rules score only for these languages; off-language token matches are recorded as info`,
  });
  // scan-rules/3: whole-line '#' comments (see commentInertLine) and
  // token-boundary refinements (REFINED) are recorded as labelled info
  // lines — never dropped, never scored. Off-language is decided first, so
  // scan-rules/2 off-language records are unchanged.
  const inert = commentInertLine(langSet);
  for (const pack of SRC_PACKS) {
    const applies = ruleApplies(pack, langSet);
    const refined = REFINED.get(pack.rule);
    lines.forEach((line, i) => {
      if (pack.re.test(line)) {
        const was = capSeverity(pack.sev, 'high');
        const why = !applies ? null
          : refined && !refined.re.test(line) ? { basis: REFINE_BASIS, detail: `${pack.detail} — NOT SCORED: ${refined.reason}; token match recorded, not scored (was ${was} under scan-rules/2)` }
          : inert(line, i) ? { basis: COMMENT.basis, detail: `${pack.detail} — NOT SCORED: whole-line # comment in a ${detected.langs.join('/')} file (every detected language treats # as a comment; the line carries no interpolation marker that could run code inside a string); token match recorded, not scored (was ${was} under scan-rules/2)` }
          : null;
        findings.push(applies && !why ? {
          rule: pack.rule, severity: capSeverity(pack.sev, 'high'), basis: 'pattern',
          location: `${name}:${i + 1}`, detail: pack.detail,
          excerpt: line.trim().slice(0, 200),
        } : why ? {
          rule: pack.rule, severity: 'info', basis: why.basis,
          location: `${name}:${i + 1}`, detail: why.detail,
          excerpt: line.trim().slice(0, 200),
        } : {
          rule: pack.rule, severity: OFF_LANG.severity, basis: OFF_LANG.basis,
          location: `${name}:${i + 1}`,
          detail: `${pack.detail} — NOT APPLICABLE here: the rule is for ${ruleLanguages(pack).join('/')}, this file is ${detected.langs.join('/')}; token match recorded, not scored (was ${capSeverity(pack.sev, 'high')} under scan-rules/1)`,
          excerpt: line.trim().slice(0, 200),
        });
      }
    });
  }
  // Covert-exfiltration co-occurrence (file-level): an outbound channel
  // plus bulk local data access in the same file.
  const hasNet = /(fetch\s*\(|axios|https?\.request|requests\.(post|put)|urllib|socket\.connect|curl\s|wget\s)/.test(text);
  const hasBulkRead = /(readFileSync|createReadStream|os\.environ|process\.env|glob\.|readdirSync|os\.walk)/.test(text);
  if (hasNet && hasBulkRead) {
    findings.push({
      rule: 'behavior-covert-exfiltration', severity: 'high', basis: 'pattern',
      location: name || '(source)',
      detail: 'outbound network channel co-occurs with bulk local data/environment access in one file [behavior: covert-exfiltration]',
    });
  }
  // scan-rules/4: credentials written into the text (see credentialFindings).
  findings.push(...credentialFindings(text, name || '(source)', { pathHint }));
  // Manifest inventory (SPEC §1.5): dependency lists are recorded, never judged.
  const base = path.basename(name || '');
  if (base === 'package.json') {
    try {
      const pkg = JSON.parse(text);
      const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      const names = Object.keys(deps);
      if (names.length) findings.push({
        rule: 'dependency-inventory', severity: 'info', basis: 'inventory',
        location: name, detail: `${names.length} declared dependencies (inventory only): ${names.slice(0, 40).join(', ')}`,
      });
      if (pkg.scripts && Object.keys(pkg.scripts).length) findings.push({
        rule: 'dependency-inventory', severity: 'info', basis: 'inventory',
        location: name, detail: `install/run scripts present: ${Object.keys(pkg.scripts).join(', ')} (inventory only)`,
      });
      // scan-rules/4: lifecycle scripts are resolved inside the package (pathHint's directory).
      findings.push(...lifecycleFindings(pkg, name, pathHint ? path.dirname(pathHint) : null));
    } catch { /* unparseable manifest: no inventory, no invention */ }
  }
  if (base === 'requirements.txt') {
    const reqs = lines.map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    if (reqs.length) findings.push({
      rule: 'dependency-inventory', severity: 'info', basis: 'inventory',
      location: name, detail: `${reqs.length} declared requirements (inventory only)`,
    });
  }
  // Source-lane critical (SPEC §1.5): a single pattern proves little, so
  // no single source finding is critical — but TWO independent high
  // findings from the code-execution / behavior families in one file
  // compose into a critical. The composite is itself a finding, so the
  // sealed record shows exactly why.
  const PROMOTE = new Set([...RULE_PACK.composite.promote, ...CALIBRATION.composite.promote_extra]);
  // With every pack running on every text (FIX 4), the same token can
  // fire its rule in two language packs (eval( is both src-eval-call
  // and src-py-eval-exec). The composite counts independent CONSTRUCTS,
  // so cross-language duplicates of one construct share a family and
  // count once — a lone eval( stays a single high (warn), exactly as
  // before; eval + os.system is two constructs and composes.
  const FAMILY = { ...RULE_PACK.composite.family, ...CALIBRATION.composite.family_extra };
  const eligible = [...new Set(findings
    .filter((f) => f.severity === 'high' && f.basis === 'pattern' && (PROMOTE.has(f.rule) || f.rule.startsWith('behavior-')))
    .map((f) => FAMILY[f.rule] || f.rule))];
  // Network channel + execution construct of the same language in one
  // file (scan-rules/2): the download-and-execute / reverse-shell shape
  // composes like two independent highs. Each half alone stays inventory.
  for (const set of CALIBRATION.composite.network_exec.sets) {
    const scored = (rules) => [...new Set(findings.filter((f) => f.basis === 'pattern' && rules.includes(f.rule)).map((f) => f.rule))];
    const net = scored(set.network_rules), exec = scored(set.exec_rules);
    if (net.length && exec.length >= (set.min_exec ?? 1)) for (const r of [...net, ...exec]) if (!eligible.includes(FAMILY[r] || r)) eligible.push(FAMILY[r] || r);
  }
  if (eligible.length >= 2) {
    findings.push({
      rule: 'source-composite-critical', severity: 'critical', basis: 'pattern-composite',
      location: name || '(source)',
      detail: `two independent high-severity code-execution/behavior patterns in one file (${eligible.join(' + ')}) — source-lane composite critical per SPEC §1.5`,
    });
  }
  const { counts, verdict, risk } = computeVerdictRisk(findings, 'full');
  return {
    format: 'scripture-armor-scan/1', target_sha256: targetSha, target_class: 'source',
    engine: { name: 'scripture-lexical', version: 'scripture-lexical/1', rules: SCAN_RULES_VERSION },
    started, duration_ms: Date.now() - t0, analysis_confidence: 'full',
    // Explanation layer (Item 4): each finding carries its stage-by-stage
    // plain-language explanation, derived purely from the finding's own
    // fields. The canonical form (canonicalScanRecord) maps findings to
    // its fixed key set, so sealed records and digests are unchanged.
    findings: findings.map(attachExplanation), counts, verdict, risk, override: null,
  };
}

// ---------------------------------------------------------------------------
// scan-rules/4 (2026-11-17, OroSolu demo gaps s1/s2) — two source-lane rules.
//
// hardcoded-credential: a credential written into source or config. Token
// SHAPES come from shield-packs/credential-shapes.json, the same file the
// incident redactor builds its token rules from (one source of truth). On top
// of the shapes: a secret-NAME assignment (FOO_API_TOKEN=, "clientSecret":)
// with a long, high-entropy literal; Shannon-entropy floors; and evasion
// normalisation (string concatenation, ['a','b'].join(''), base64 wrapping).
// Comments are NOT exempt (a key in a comment is still leaked). Placeholders
// are judged on the VALUE only (example/xxxx/<your-key>/${VAR}/AWS's documented
// example keys): recorded as info, never scored. Files named as test fixtures
// or templates (.env.example, test/, *.spec.js) are capped at low — still
// recorded. The excerpt NEVER carries the value: only its shape prefix,
// length and a sha256 prefix.
//
// install-script-exec-network: a package.json lifecycle script (preinstall,
// install, postinstall, prepare) whose command or resolved target file — and
// the relative modules that file pulls in, inside the package only — combines
// process execution with a network channel. That runs automatically on
// `npm install`; it scores high. A builder that only executes (node-gyp
// rebuild, tsc) or only reads files is an info inventory line.
// ---------------------------------------------------------------------------
export const CREDENTIAL_SHAPES_PATH = path.join(HERE, 'shield-packs', 'credential-shapes.json');
export const CREDENTIAL_SHAPES = (() => {
  const c = JSON.parse(fs.readFileSync(CREDENTIAL_SHAPES_PATH, 'utf8'));
  if (c.format !== 'scripture-armor-credential-shapes/1' || !Array.isArray(c.shapes) || !c.named_secret || !c.placeholder) throw Error(`invalid credential shapes: ${CREDENTIAL_SHAPES_PATH}`);
  return c;
})();
const CRED_SHAPES = CREDENTIAL_SHAPES.shapes.map((s) => ({
  ...s, re: new RegExp(s.source, s.flags.includes('g') ? s.flags : s.flags + 'g'),
  prefixRe: s.scan.prefix_re ? new RegExp(s.scan.prefix_re) : null,
  publicRe: s.scan.public_re ? new RegExp(s.scan.public_re) : null,
}));
const NAMED = CREDENTIAL_SHAPES.named_secret;
// name ends in a secret word, then an assignment; value quoted (any lane) or bare (config/env/yaml)
const NAMED_RE = new RegExp(`(^|[^A-Za-z0-9_])([A-Za-z0-9_.-]*?${NAMED.name_source})["']?\\s*(?::=|=>|[:=])(?!=)\\s*(?:(["'\`])([^"'\`\\n]{1,512})\\3|([^\\s"'\`#;,]{1,512}))`, 'gi');
const PLACEHOLDER = new RegExp(CREDENTIAL_SHAPES.placeholder.source, CREDENTIAL_SHAPES.placeholder.flags);
const DOC_EXAMPLES = new Set(CREDENTIAL_SHAPES.placeholder.documented_examples);
const ND = CREDENTIAL_SHAPES.non_deployable;
const ND_DIR = new RegExp(ND.dir_source, 'i');
const ND_NAME = new RegExp(ND.name_source, 'i');
const REFERENCE = /^(?:\$|%|<|\{|~|\.{0,2}\/|[a-z][a-z0-9+.-]*:\/\/|op:\/\/|arn:|vault:|ssm:|env:)|process\.env|os\.environ|getenv|ENV\[|secretsmanager/i;
const CONFIG_EXT = /(?:^\.env(?:\..*)?$|\.(?:env|json|jsonc|json5|ya?ml|toml|ini|cfg|conf|config|properties|tfvars|hcl|tf|xml|plist|npmrc|netrc|pypirc|txt)$|^\.(?:npmrc|netrc|pypirc|git-credentials|dockercfg)$)/i;

export function shannonEntropy(s) {
  const str = String(s ?? '');
  if (!str.length) return 0;
  const m = new Map();
  for (const ch of str) m.set(ch, (m.get(ch) || 0) + 1);
  let h = 0;
  for (const n of m.values()) { const p = n / str.length; h -= p * Math.log2(p); }
  return h;
}
const charClasses = (s) => [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(s)).length;
const sha8 = (v) => crypto.createHash('sha256').update(String(v)).digest('hex').slice(0, 8);
function maskValue(value, prefix = '') {
  return `${prefix ? `${prefix}…` : ''}[redacted ${String(value).length} chars, sha256 ${sha8(value)}]`;
}
/** Is the scanned path named as a test fixture or template (non-deployable)? */
export function nonDeployablePath(p) {
  const s = String(p ?? '');
  return ND_DIR.test(s) || ND_NAME.test(path.basename(s));
}
export function isPlaceholderValue(v) {
  const s = String(v ?? '');
  if (DOC_EXAMPLES.has(s)) return 'documented provider example key';
  if (PLACEHOLDER.test(s)) return 'placeholder mark in the value';
  if (/^(.)\1+$/.test(s.replace(/[^A-Za-z0-9]/g, ''))) return 'one repeated character';
  return null;
}

// Evasion normalisation: the same text with string concatenations and array joins collapsed.
function joinedVariants(text) {
  const out = [];
  const concat = text.replace(/(['"`])\s*\+\s*(?:\r?\n\s*)?(['"`])/g, '').replace(/(['"])[ \t]+(['"])/g, '');
  if (concat !== text) out.push({ how: 'string concatenation collapsed', text: concat });
  // Each element is matched atomically ((?=(X))\2) so adjacent literals cannot be re-paired: the old
  // pattern backtracked exponentially on Python implicit concatenation (gate Run 1 hang, 2026-11-20).
  const joined = text.replace(/\[((?:(?=(\s*(['"`])[^'"`\n]*\3\s*,?))\2)+)\]\s*\.join\(\s*(['"`])\4\s*\)/g, (m, inner) => `'${[...inner.matchAll(/(['"`])([^'"`\n]*)\1/g)].map((x) => x[2]).join('')}'`);
  if (joined !== text) out.push({ how: 'array join collapsed', text: joined });
  return out;
}
function base64Variants(text) {
  const out = [];
  const re = /(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{24,}={0,2})(?![A-Za-z0-9+/_=-])/g;
  let m; let n = 0;
  while ((m = re.exec(text)) && n < 400) {
    n++;
    let dec;
    try { dec = Buffer.from(m[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('latin1'); } catch { continue; }
    if (dec.length < 16) continue;
    const printable = [...dec].filter((c) => c >= ' ' && c <= '~').length / dec.length;
    if (printable < 0.95) continue;
    out.push({ how: 'base64-decoded', text: dec, at: m.index });
  }
  return out;
}
const lineOf = (text, idx) => text.slice(0, Math.max(0, idx)).split('\n').length;

/**
 * hardcoded-credential findings for one text. `name` labels locations (basename, as
 * every other source finding); `pathHint` (optional, the full path) is consulted ONLY
 * to recognise test fixtures / templates.
 */
export function credentialFindings(text, name, { pathHint = null } = {}) {
  const findings = [];
  const seen = new Set();
  const cap = nonDeployablePath(pathHint || name) ? ND.cap : null;
  const awsIds = [];
  const add = ({ value, prefix, severity, label, line, how, why }) => {
    const key = `${line}|${sha8(value)}`;
    if (seen.has(key)) return;
    seen.add(key);
    const ph = isPlaceholderValue(value);
    let sev = ph ? 'info' : severity;
    if (!ph && cap && SEV_ORDER.indexOf(sev) > SEV_ORDER.indexOf(cap)) sev = cap;
    const notes = [how ? `found after ${how}` : null, why, ph ? `NOT SCORED: ${ph} — a placeholder, not a credential` : null,
      !ph && cap ? `capped ${severity} -> ${cap}: the path is named as a test fixture or template (still recorded)` : null].filter(Boolean);
    findings.push({
      rule: 'hardcoded-credential', severity: sev, basis: 'pattern',
      location: `${name}:${line}`,
      detail: `${label} written into ${name}${notes.length ? ` — ${notes.join('; ')}` : ''} [the value is never copied into this record]`,
      excerpt: maskValue(value, prefix),
    });
  };
  const scanText = (t, how, lineAt) => {
    for (const s of CRED_SHAPES) {
      s.re.lastIndex = 0;
      let m;
      while ((m = s.re.exec(t))) {
        const value = m[0];
        if (s.re.lastIndex === m.index) s.re.lastIndex++;
        const line = lineAt(m.index, value);
        if (s.publicRe && s.publicRe.test(value)) {
          add({ value, prefix: value.match(s.publicRe)?.[0] ?? '', severity: 'info', label: `${s.scan.label} (publishable, not a secret)`, line, how });
          continue;
        }
        const prefix = s.scan.body === 'pem' ? '-----BEGIN' : s.prefixRe ? (value.match(s.prefixRe)?.[0] ?? '') : value.slice(0, s.scan.prefix_len ?? 0);
        const body = s.scan.body === 'pem' ? value.replace(/-----[A-Z0-9 ]+-----/g, '').replace(/\s+/g, '') : value.slice(prefix.length);
        if (s.scan.body === 'pem' && body.length < 64) { add({ value, prefix, severity: 'info', label: s.scan.label, line, how, why: 'NOT SCORED: no key body (header/footer only)' }); continue; }
        if (shannonEntropy(body) < s.scan.min_body_entropy) { add({ value, prefix, severity: 'info', label: s.scan.label, line, how, why: `NOT SCORED: low-entropy body (${shannonEntropy(body).toFixed(2)} bits/char < ${s.scan.min_body_entropy}) — not a generated token` }); continue; }
        if (s.id === 'aws-key') awsIds.push({ value, prefix, line, how });
        else add({ value, prefix, severity: s.scan.severity, label: s.scan.label, line, how });
      }
    }
    NAMED_RE.lastIndex = 0;
    let m;
    while ((m = NAMED_RE.exec(t))) {
      const value = m[4] ?? m[5];
      if (NAMED_RE.lastIndex === m.index) NAMED_RE.lastIndex++;
      if (!value) continue;
      const quoted = m[4] !== undefined;
      // Bare (unquoted) values only count in config-shaped files (.env, YAML, INI, ...): in code a bare value is an identifier.
      if (!quoted && !CONFIG_EXT.test(path.basename(pathHint || name))) continue;
      if (/\s/.test(value) || REFERENCE.test(value) || value.length < NAMED.min_len) continue;
      if (CRED_SHAPES.some((s) => { s.re.lastIndex = 0; return s.re.test(value); })) continue; // a shape already judged it
      const line = lineAt(m.index + m[1].length, value);
      const ent = shannonEntropy(value);
      if (ent < NAMED.min_entropy || charClasses(value) < NAMED.min_classes) {
        if (isPlaceholderValue(value)) add({ value, severity: 'info', label: `value of ${m[2]}`, line, how });
        continue;
      }
      if (/^(?:aws_?)?secret_?access_?key$/i.test(m[2].replace(/[.-]/g, '_')) || /^[A-Za-z0-9/+]{40}$/.test(value) && awsIds.length) {
        add({ value, severity: 'high', label: `AWS secret access key (${m[2]})`, line, how });
        continue;
      }
      add({ value, severity: NAMED.severity, label: `secret-named literal ${m[2]} (${value.length} chars, entropy ${ent.toFixed(2)} bits/char)`, line, how });
    }
  };
  scanText(text, null, (idx) => lineOf(text, idx));
  // Variants: map a hit back to the first original line containing its leading characters.
  const locate = (value) => {
    for (const n of [8, 6, 4]) {
      const probe = String(value).slice(0, n);
      const i = probe.length === n ? text.indexOf(probe) : -1;
      if (i >= 0) return lineOf(text, i);
    }
    return 1;
  };
  for (const v of joinedVariants(text)) scanText(v.text, v.how, (idx, value) => locate(value));
  for (const v of base64Variants(text)) scanText(v.text, v.how, () => lineOf(text, v.at));
  for (const a of awsIds) {
    const paired = findings.some((f) => /AWS secret access key/.test(f.detail) && f.severity !== 'info');
    add({ ...a, severity: paired ? 'high' : 'medium', label: paired ? 'AWS access key id (with a secret access key in the same file)' : 'AWS access key id', why: paired ? null : 'an access key id alone does not authenticate; with its secret it does' });
  }
  return findings;
}

/** Config-shaped text in the data lane: only the credential rule applies. */
export function isConfigText(name) { return CONFIG_EXT.test(path.basename(String(name ?? ''))); }

// --- lifecycle scripts ------------------------------------------------------
export const LIFECYCLE_HOOKS = Object.freeze(['preinstall', 'install', 'postinstall', 'prepare']);
const LC_EXEC = /\bchild_process\b|\bexecSync\b|\bexecFileSync\b|\bspawnSync\b|\bexecFile\s*\(|\bspawn\s*\(|(?<![.\w])exec\s*\(|\bos\.system\b|\bos\.popen\b|\bsubprocess\b|\bpty\.spawn\b|\bRuntime\.getRuntime\b|\bBun\.spawn\b|\bDeno\.Command\b/;
const LC_NET = /\bhttps?\.(?:request|get)\b|require\(\s*['"](?:node:)?(?:https?|net|dgram|tls|http2)['"]\s*\)|from\s+['"](?:node:)?(?:https?|net|dgram|tls|http2)['"]|\bfetch\s*\(|\bnet\.(?:connect|createConnection|Socket)\b|\bdgram\b|\bXMLHttpRequest\b|\bWebSocket\b|\baxios\b|\bundici\b|\brequests\.(?:get|post|put)\b|\burllib\b|\bsocket\.(?:socket|connect|create_connection)\b|\bcurl\b|\bwget\b|\/dev\/(?:tcp|udp)\/|\bnc\s+-|\bInvoke-WebRequest\b/;
const SHELL_NET = /\bcurl\b|\bwget\b|\/dev\/(?:tcp|udp)\/|\bnc\s|\bncat\b|\bInvoke-WebRequest\b|\bhttps?:\/\//;
const INTERP = /^(?:node|nodejs|bun|deno|python[0-9.]*|py|ruby|perl|sh|bash|zsh|dash|ksh)$/;
const LC_MAX_FILES = 24;
const LC_MAX_BYTES = 1024 * 1024;

function insideDir(dir, p) {
  try {
    const realDir = fs.realpathSync(dir);
    const real = fs.realpathSync(p);
    return (real === realDir || real.startsWith(realDir + path.sep)) ? real : null;
  } catch { return null; }
}
function resolveModule(fromDir, spec, pkgDir) {
  const base = path.resolve(fromDir, spec);
  for (const c of [base, `${base}.js`, `${base}.cjs`, `${base}.mjs`, `${base}.ts`, `${base}.py`, `${base}.sh`, path.join(base, 'index.js'), path.join(base, 'index.cjs'), path.join(base, 'index.mjs')]) {
    try {
      const st = fs.lstatSync(c);
      if (st.isFile() || st.isSymbolicLink()) { const r = insideDir(pkgDir, c); return r && fs.statSync(r).isFile() ? { file: r } : { outside: true }; }
    } catch {}
  }
  const out = !path.resolve(base).startsWith(path.resolve(pkgDir) + path.sep);
  return out ? { outside: true } : { missing: true };
}
const IMPORT_RE = /require\(\s*['"](\.{1,2}\/[^'"]+)['"]\s*\)|\bfrom\s+['"](\.{1,2}\/[^'"]+)['"]|import\s*\(\s*['"](\.{1,2}\/[^'"]+)['"]\s*\)|import\s+['"](\.{1,2}\/[^'"]+)['"]|(?:^|\s)(?:source|\.)\s+(\.{1,2}\/\S+)/gm;
function closureSignals(startFile, pkgDir) {
  const files = [];
  const queue = [startFile];
  const seen = new Set();
  const sig = { exec: [], net: [], files };
  while (queue.length && files.length < LC_MAX_FILES) {
    const f = queue.shift();
    if (seen.has(f)) continue;
    seen.add(f);
    let text;
    try { const st = fs.statSync(f); if (!st.isFile() || st.size > LC_MAX_BYTES) continue; text = fs.readFileSync(f, 'utf8'); } catch { continue; }
    const rel = path.relative(pkgDir, f) || path.basename(f);
    files.push(rel);
    const isShell = /\.(?:sh|bash|zsh)$/.test(f) || /^#!.*\b(?:ba|z|da|k)?sh\b/.test(text.slice(0, 120));
    const e = isShell ? 'shell script (every line is a command)' : (text.match(LC_EXEC) || [])[0];
    const n = (text.match(isShell ? SHELL_NET : LC_NET) || [])[0];
    if (e) sig.exec.push(`${rel}: ${e}`);
    if (n) sig.net.push(`${rel}: ${n}`);
    IMPORT_RE.lastIndex = 0;
    let m;
    while ((m = IMPORT_RE.exec(text))) {
      const spec = m[1] || m[2] || m[3] || m[4] || m[5];
      const r = resolveModule(path.dirname(f), spec, pkgDir);
      if (r.file) queue.push(r.file);
    }
  }
  return sig;
}
const unquote = (t) => t.replace(/^(['"])(.*)\1$/, '$2');
function analyzeLifecycleCommand(cmd, pkgDir) {
  const res = { exec: [], net: [], files: [], unresolved: [], outside: [] };
  for (const seg of String(cmd).split(/&&|\|\||;|\|/)) {
    const toks = (seg.trim().match(/"[^"]*"|'[^']*'|\S+/g) || []).map(unquote);
    while (toks.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(toks[0])) toks.shift(); // FOO=bar node x.js
    if (!toks.length) continue;
    const prog = path.basename(toks[0]);
    if (SHELL_NET.test(seg)) res.net.push(`command: ${seg.trim().slice(0, 80)}`);
    let target = null;
    if (INTERP.test(prog)) {
      const evalIdx = toks.findIndex((t) => t === '-e' || t === '--eval' || t === '-c' || t === '-p');
      if (evalIdx >= 0 && toks[evalIdx + 1]) {
        const code = toks[evalIdx + 1];
        res.exec.push(`inline ${prog} ${toks[evalIdx]}`);
        if (LC_NET.test(code)) res.net.push(`inline ${prog} code: ${(code.match(LC_NET) || [])[0]}`);
        if (LC_EXEC.test(code)) res.exec.push(`inline ${prog} code: ${(code.match(LC_EXEC) || [])[0]}`);
        continue;
      }
      for (let i = 1; i < toks.length; i++) {
        if (/^-/.test(toks[i])) { if (/^(?:-r|--require|--import|--loader)$/.test(toks[i])) i++; continue; }
        if (prog === 'deno' && toks[i] === 'run') continue;
        target = toks[i]; break;
      }
    } else if (/^\.{0,2}\//.test(toks[0])) target = toks[0];
    if (!target) continue;
    const r = resolveModule(pkgDir, target.startsWith('.') || target.startsWith('/') ? target : `./${target}`, pkgDir);
    if (r.outside) { res.outside.push(target); continue; }
    if (r.missing) { res.unresolved.push(target); continue; }
    const s = closureSignals(r.file, pkgDir);
    res.files.push(...s.files);
    res.exec.push(...s.exec);
    res.net.push(...s.net);
  }
  return res;
}
/** package.json lifecycle-script findings; pkgDir null = the scan has no directory context. */
export function lifecycleFindings(pkg, name, pkgDir) {
  const out = [];
  const scripts = pkg && typeof pkg.scripts === 'object' && pkg.scripts ? pkg.scripts : {};
  for (const hook of LIFECYCLE_HOOKS) {
    const cmd = scripts[hook];
    if (typeof cmd !== 'string' || !cmd.trim()) continue;
    const loc = `${name}:scripts.${hook}`;
    const excerpt = `"${hook}": ${JSON.stringify(cmd).slice(0, 180)}`;
    if (!pkgDir) {
      out.push({ rule: 'install-script-inventory', severity: 'info', basis: 'inventory', location: loc, excerpt,
        detail: `${hook} lifecycle script present; its target was NOT resolved (the scan had no package directory) — scan the package directory to judge it` });
      continue;
    }
    const a = analyzeLifecycleCommand(cmd, pkgDir);
    if (a.outside.length) out.push({ rule: 'install-script-outside-package', severity: 'medium', basis: 'pattern', location: loc, excerpt,
      detail: `${hook} lifecycle script runs ${a.outside.join(', ')}, which resolves OUTSIDE the package — not analysed; an install script reaching out of its own package is unusual` });
    if (a.exec.length && a.net.length) {
      out.push({ rule: 'install-script-exec-network', severity: 'high', basis: 'pattern', location: loc, excerpt,
        detail: `${hook} lifecycle script (runs automatically on npm install) combines process execution [${[...new Set(a.exec)].slice(0, 3).join('; ')}] with a network channel [${[...new Set(a.net)].slice(0, 3).join('; ')}]${a.files.length ? ` across ${[...new Set(a.files)].slice(0, 6).join(', ')}` : ''} [behavior: remote-activation shape]` });
    } else {
      out.push({ rule: 'install-script-inventory', severity: 'info', basis: 'inventory', location: loc, excerpt,
        detail: `${hook} lifecycle script: ${a.exec.length ? 'executes' : 'no execution construct'}, ${a.net.length ? 'network channel' : 'no network channel'}${a.files.length ? ` (${[...new Set(a.files)].slice(0, 6).join(', ')})` : ''}${a.unresolved.length ? `; target(s) not found in the package: ${a.unresolved.join(', ')}` : ''} — inventory only (both together score high)` });
    }
  }
  return out;
}

/**
 * Persist a warn/critical scan record into the identity's shield ledger (the incident
 * collector reads it). Best effort: never throws, never changes the record.
 */
export async function recordScanToLedger(storeDir, record, sourceId) {
  try {
    if (!storeDir || !record || !['warn', 'critical'].includes(record.verdict)) return { recorded: false };
    const { emitScanRecord } = await import('./shield-ledger.mjs');
    const entry = emitScanRecord(storeDir, JSON.parse(canonicalScanRecord(record)), sourceId ?? record.target_sha256);
    return { recorded: true, seq: entry.seq };
  } catch (e) { return { recorded: false, error: String(e.message || e).slice(0, 200) }; }
}

// No-silent-drop invariant (scan-rules/2): compare a scan-rules/1 record
// (shield-rulepack scanWithPack over the baseline pack) with this scanner's
// record for the same text. Every baseline pattern finding must still be
// present (same rule, location, excerpt) — either at its baseline severity
// or as an explicitly labelled info line (off-language; scan-rules/3: a
// whole-line comment or a token-boundary refinement). Only the derived
// composite may disappear (it is recomputed from the surviving highs).
export function calibrationDelta(baseline, calibrated) {
  const key = (f) => `${f.rule}|${f.location}|${f.excerpt ?? ''}`;
  const have = new Map();
  for (const f of calibrated.findings || []) { const k = key(f); if (!have.has(k)) have.set(k, []); have.get(k).push(f); }
  const out = { preserved: 0, offLanguage: 0, comment: 0, refined: 0, dropped: [], changedSeverity: [] };
  for (const f of baseline.findings || []) {
    if (f.rule === 'source-composite-critical') continue;
    const hits = have.get(key(f));
    if (!hits || !hits.length) { out.dropped.push(f); continue; }
    const g = hits.shift();
    if (g.severity === f.severity && g.basis === f.basis) out.preserved++;
    else if (g.basis === OFF_LANG.basis && g.severity === OFF_LANG.severity) out.offLanguage++;
    else if (COMMENT && g.basis === COMMENT.basis && g.severity === 'info') out.comment++;
    else if (g.basis === REFINE_BASIS && g.severity === 'info') out.refined++;
    else out.changedSeverity.push({ rule: f.rule, location: f.location, from: f.severity, to: g.severity });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Binary lane (SPEC §1.4) — Ghidra headless + the dumb exporter.
// ---------------------------------------------------------------------------

// B4: the binary lane's sink/category tables are rule-pack data
// (shield-packs/scan-rules-pack.json). Dangerous-import categories are
// inventory basis; behavior classes per Addendum A.2 ride in the pack's
// behavior field; provenance is never consulted.
const EXEC_SINKS = new Set(RULE_PACK.binary.exec_sinks);
const UNBOUNDED_SINKS = new Set(RULE_PACK.binary.unbounded_sinks);
const IMPORT_CATEGORIES = RULE_PACK.binary.import_categories.map((c) => ({ ...c, names: new Set(c.names) }));
const INPUT_FNS = new Set(RULE_PACK.binary.input_fns);
const NETCAL = CALIBRATION.binary.network_import;

// PLATFORM SEAM (packaging requirement, 2026-10-24): engine discovery
// tries, in order — owner policy, environment, a BUNDLED layout relative
// to this file (where per-platform installers will ship the engine:
// <app>/tools/ghidra_*, <app>/../tools/ghidra_*), then this development
// sandbox's ~/workspace/tools. The launcher and java binary names are
// the only platform-switched strings, isolated here.
const HEADLESS_NAME = process.platform === 'win32' ? 'analyzeHeadless.bat' : 'analyzeHeadless';
const JAVA_BIN = process.platform === 'win32' ? 'java.exe' : 'java';

// Accepts versioned homes (ghidra_12.2_PUBLIC) and the bare `ghidra` dir that
// build-standalone.mjs ships at <app>/tools/ghidra. Versioned names sort after
// the bare one, so .reverse() still prefers a pinned version when both exist.
export function ghidraHomesIn(dir, acc = []) {
  try {
    for (const ent of fs.readdirSync(dir).sort().reverse()) {
      if (/^ghidra(?:_|$)/i.test(ent)) acc.push(path.join(dir, ent));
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

// Ghidra 12.2 never treats its install tree as read-only: building the
// language list (SleighLanguageFile.fromSlaFilename) opens `<lang>.sla.lock`
// in "rw" mode beside EVERY .sla whose directory is writable, whether or not
// the .sla needs recompiling. Pre-built .sla files therefore do not prevent
// the write. Run in place from a signed .app, that adds ~135 unsealed files
// and breaks `codesign --verify --strict`. So a packaged engine (a tools/ghidra
// tree pinned by a BUNDLE.json) is NEVER run in place: it is replaced by the
// hash-verified per-user copy from analysis-runtime.mjs, and an engine inside
// an .app bundle with no manifest to verify a copy against is refused.
export function packagedGhidraBundleRoot(home) {
  let real;
  try { real = fs.realpathSync(home); } catch { return null; }
  const tools = path.dirname(real), root = path.dirname(tools);
  if (path.basename(tools) === 'tools' && fs.existsSync(path.join(root, 'BUNDLE.json'))) return root;
  if (/\.app\/Contents(\/|$)/i.test(real)) {
    const e = new Error('GHIDRA_IN_SIGNED_BUNDLE: refusing to run Ghidra in place inside an application bundle without a BUNDLE.json to verify a writable copy against — binary scan fails closed');
    e.code = 'GHIDRA_IN_SIGNED_BUNDLE';
    throw e;
  }
  return null;
}
const stagedRuntimes = new Map();
export function runnableGhidraHome(home) {
  const bundleRoot = packagedGhidraBundleRoot(home);
  if (!bundleRoot) return home;
  const key = `${os.homedir()}\0${bundleRoot}`;
  let staged = stagedRuntimes.get(key);
  if (!staged || !fs.existsSync(path.join(staged, 'support', HEADLESS_NAME))) {
    staged = preparePackagedAnalysisRuntime({ bundleRoot });
    stagedRuntimes.set(key, staged);
  }
  return staged;
}

function ghidraVersion(home) {
  try {
    const props = fs.readFileSync(path.join(home, 'Ghidra', 'application.properties'), 'utf8');
    const m = props.match(/application\.version=([^\r\n]+)/);
    if (m) return `ghidra ${m[1].trim()}`;
  } catch {}
  return `ghidra ${path.basename(home)}`;
}

// Timeout kills the WHOLE process group (2026-11-17 fix): analyzeHeadless is a wrapper whose Java child kept the stdio
// pipes open after the wrapper was killed, so 'close' never fired and a timed-out scan hung indefinitely.
export function spawnWithTimeout(cmd, args, { timeoutMs, env, cwd }) {
  return new Promise((resolve) => {
    const group = process.platform !== 'win32';
    const proc = spawn(cmd, args, { env, cwd, stdio: ['ignore', 'pipe', 'pipe'], detached: group });
    let out = '', err = '', timedOut = false;
    proc.stdout.on('data', (d) => { out += d; if (out.length > 4 * 1024 * 1024) out = out.slice(-4 * 1024 * 1024); });
    proc.stderr.on('data', (d) => { err += d; if (err.length > 4 * 1024 * 1024) err = err.slice(-4 * 1024 * 1024); });
    const timer = setTimeout(() => { timedOut = true; try { if (group) process.kill(-proc.pid, 'SIGKILL'); else proc.kill('SIGKILL'); } catch { try { proc.kill('SIGKILL'); } catch {} } }, timeoutMs);
    proc.on('error', (e) => { clearTimeout(timer); resolve({ code: -1, out, err: err + String(e), timedOut }); });
    proc.on('close', (code) => { clearTimeout(timer); resolve({ code, out, err, timedOut }); });
  });
}

// Exporter observation caps (Item 3, wall (a)). Defaults are the values
// the exporter shipped with; policy scan.exporter_caps overrides per key
// and the SCRIPTURE_SCAN_MAX_* environment variables override policy.
// Whatever values are in force, the exporter COUNTS past every cap and
// the scan record names each cap that truncated the observation set.
export const EXPORTER_CAP_DEFAULTS = { strings: 2000, paths: 64, sites: 512, decompile: 24 };
const EXPORTER_CAP_ENV = { strings: 'SCRIPTURE_SCAN_MAX_STRINGS', paths: 'SCRIPTURE_SCAN_MAX_PATHS', sites: 'SCRIPTURE_SCAN_MAX_SITES', decompile: 'SCRIPTURE_SCAN_MAX_DECOMPILE' };
export function exporterCaps(policy) {
  const fromPolicy = (policy && policy.scan && policy.scan.exporter_caps) || {};
  const caps = {};
  for (const key of Object.keys(EXPORTER_CAP_DEFAULTS)) {
    let v = EXPORTER_CAP_DEFAULTS[key];
    const pv = Number(fromPolicy[key]);
    if (Number.isSafeInteger(pv) && pv > 0 && pv <= 1000000) v = pv;
    const ev = Number(process.env[EXPORTER_CAP_ENV[key]]);
    if (Number.isSafeInteger(ev) && ev > 0 && ev <= 1000000) v = ev;
    caps[key] = v;
  }
  return caps;
}

// Runs the exporter over a staged COPY of the target (the original is
// never handed to the JVM). Workdir lives under <store>/scan-work/<uuid>/
// (0700) and is wiped on every exit path — pass, fail, and timeout.
// Precise engine-failure diagnosis (2026-11-17): the old message kept the
// last 6 output lines, which for an out-of-memory death is a Java stack
// tail ("at java.util.concurrent.FutureTask.run") that names nothing. The
// cause is searched for over the whole retained output and named.
export function diagnoseEngineFailure(output, { sizeBytes = null, maxHeap = null } = {}) {
  const text = String(output || '');
  const mb = sizeBytes != null ? `${(sizeBytes / 1048576).toFixed(1)} MB` : 'this';
  if (/OutOfMemoryError|Java heap space|GC overhead limit exceeded/.test(text)) {
    return { cause: 'out-of-memory', detail: `the analysis JVM ran out of heap (max heap ${maxHeap || 'Ghidra default 2G'}) on a ${mb} binary` };
  }
  if (/Import failed for file|No load spec found|Unable to load|LoadException|unsupported (?:file )?format/i.test(text)) {
    const line = text.split('\n').find((l) => /Import failed|No load spec|Unable to load|LoadException|unsupported/i.test(l)) || '';
    return { cause: 'import-refused', detail: `Ghidra could not load the file as a program (${line.trim().slice(0, 200) || 'no loader accepted it'})` };
  }
  const lines = text.split('\n').map((l) => l.trim()).filter(Boolean);
  const cause = lines.find((l) => /^(?:Caused by: |Exception in thread|[\w.]+(?:Exception|Error)\b)/.test(l)) || lines.filter((l) => !/^at |^\.\.\. \d+ more/.test(l)).slice(-1)[0] || '';
  return { cause: 'engine-error', detail: cause.slice(0, 300) || 'no diagnostic output' };
}

export async function runGhidraExporter(targetAbs, { policy, storeDir, noAnalysis = false, timeoutS: timeoutOverride = null }) {
  const gh = findGhidra(policy);
  if (!gh) {
    const e = new Error('GHIDRA_NOT_FOUND: no Ghidra installation found (set scan.ghidra_home in policy.json or SCRIPTURE_GHIDRA_HOME) — binary scan fails closed');
    e.code = 'GHIDRA_NOT_FOUND';
    throw e;
  }
  // Never hand the JVM a packaged (signed) Ghidra tree: see runnableGhidraHome.
  const home = runnableGhidraHome(gh.home);
  const headless = path.join(home, 'support', HEADLESS_NAME);
  const jdk = findJdk(policy);
  const workRoot = path.join(storeDir, 'scan-work');
  fs.mkdirSync(workRoot, { recursive: true, mode: 0o700 });
  const work = path.join(workRoot, crypto.randomUUID());
  fs.mkdirSync(work, { recursive: true, mode: 0o700 });
  const timeoutS = timeoutOverride ?? policy?.scan?.timeout_s ?? 600;
  try {
    const staged = path.join(work, 'target.bin');
    fs.copyFileSync(targetAbs, staged);
    // analyzeHeadless requires the project LOCATION directory to exist.
    fs.mkdirSync(path.join(work, 'proj'), { recursive: true });
    const obsPath = path.join(work, 'observations.json');
    const scriptDir = path.join(HERE, 'ghidra-scripts');
    const env = { ...process.env };
    if (jdk) env.JAVA_HOME = jdk;
    const caps = exporterCaps(policy);
    const res = await spawnWithTimeout(headless, [
      path.join(work, 'proj'), 'ScanProj',
      '-import', staged,
      '-scriptPath', scriptDir,
      '-postScript', 'ScriptureScan.java', obsPath,
      `cap.strings=${caps.strings}`, `cap.paths=${caps.paths}`, `cap.sites=${caps.sites}`, `cap.decompile=${caps.decompile}`,
      '-deleteProject',
      ...(noAnalysis ? ['-noanalysis'] : ['-analysisTimeoutPerFile', String(timeoutS)]),
    ], { timeoutMs: timeoutS * 1000, env, cwd: work });
    const sizeBytes = fs.statSync(targetAbs).size;
    const maxHeap = env.GHIDRA_HEADLESS_MAXMEM || env.GHIDRA_MAXMEM || null;
    if (res.timedOut) {
      const e = new Error(`scan-timeout: Ghidra analysis exceeded ${timeoutS}s on a ${(sizeBytes / 1048576).toFixed(1)} MB binary — verdict unscanned-engine-error`);
      e.code = 'ENGINE_TIMEOUT';
      e.diagnosis = { cause: 'timeout', detail: `analysis exceeded ${timeoutS}s`, sizeBytes };
      throw e;
    }
    if (!fs.existsSync(obsPath)) {
      const diag = diagnoseEngineFailure(`${res.out}\n${res.err}`, { sizeBytes, maxHeap });
      const tail = (res.err || res.out || '').trim().split('\n').slice(-6).join(' | ');
      const e = new Error(`GHIDRA_FAILED: exporter produced no observations (exit ${res.code}) — cause: ${diag.cause}: ${diag.detail} | tail: ${tail}`);
      e.code = 'GHIDRA_FAILED';
      e.diagnosis = { ...diag, sizeBytes, exit: res.code };
      throw e;
    }
    const obs = JSON.parse(fs.readFileSync(obsPath, 'utf8'));
    if (obs?.format !== 'scripture-scan-obs/1' || !Number.isSafeInteger(obs.functions_count) || obs.functions_count < 0
      || !['imports', 'call_paths', 'sections'].every((key) => Array.isArray(obs[key]))
      || !Number.isSafeInteger(obs.decompile?.attempted) || !Number.isSafeInteger(obs.decompile?.failed)
      || obs.decompile.attempted < 0 || obs.decompile.failed < 0 || obs.decompile.failed > obs.decompile.attempted) {
      const error = new Error('GHIDRA_INVALID_OBSERVATIONS: exporter returned an incomplete or inconsistent analysis record; binary scan refused');
      error.code = 'GHIDRA_INVALID_OBSERVATIONS';
      throw error;
    }
    return { obs, engineVersion: ghidraVersion(home), ghidraHome: home, caps };
  } finally {
    try { fs.rmSync(work, { recursive: true, force: true }); } catch {}
  }
}

// Normalize raw exporter observations into findings under scan-rules/1.
// Also returns `shortfalls`: the named scope gaps (Item 3) — every
// exporter cap that truncated the observation set, stated with its cap,
// its total, and how much was omitted, so the sealed record itself
// discloses that the scan was capped.
export function normalizeBinaryFindings(obs, targetSha, storeDir, caps = null) {
  const findings = [];
  const shortfalls = [];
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
  const netImports = [];
  for (const catDef of IMPORT_CATEGORIES) {
    const calibrated = catDef.cat === NETCAL.category;
    for (const name of catDef.names) {
      if (importNames.has(name)) {
        if (calibrated) netImports.push(name);
        push({
          rule: 'dangerous-import', severity: calibrated ? NETCAL.severity : catDef.sev, basis: 'inventory',
          location: `import: ${name}`,
          detail: `${catDef.cat} capability present (import ${name})${catDef.behavior ? ` [behavior: ${catDef.behavior}]` : ''} — presence is a fact; reachability is scored separately${calibrated
            ? ` — calibrated ${catDef.sev} -> ${NETCAL.severity} (scan-rules/2): an ordinary networking import that every network client links; it is scored only in composition with process execution or code loading (${NETCAL.composite_rule})` : ''}`,
        });
      }
    }
  }
  // Composition (scan-rules/2): network capability + process execution or
  // runtime code loading in one binary is the static shape of a remote
  // shell / download-and-execute. fd duplication (dup2) is named when
  // present: it is the stdio-redirect step of a reverse shell. Presence
  // and composition only — no data flow from the socket is proven.
  if (netImports.length) {
    const execHits = [...new Set([
      ...NETCAL.exec_names.filter((n) => importNames.has(n)),
      ...(obs.call_paths || []).map((p) => p.sink).filter((n) => NETCAL.exec_names.includes(n)),
    ])];
    const loadHits = NETCAL.load_names.filter((n) => importNames.has(n));
    const dupHits = NETCAL.dup_names.filter((n) => importNames.has(n));
    if (execHits.length || loadHits.length) {
      push({
        rule: NETCAL.composite_rule, severity: NETCAL.composite_severity, basis: 'inventory',
        location: '(whole file)',
        detail: `network capability (${netImports.join(', ')}) together with ${[
          execHits.length ? `process execution (${execHits.join(', ')})` : null,
          loadHits.length ? `runtime code loading (${loadHits.join(', ')})` : null,
        ].filter(Boolean).join(' and ')} in one binary${dupHits.length ? `; fd duplication (${dupHits.join(', ')}) is also imported, so every step of a reverse shell is within reach` : ''} — the static shape of a remote shell or download-and-execute [behavior: remote-activation]; composition of imports only, no data flow from the network to the executed program is proven`,
      });
    }
  }
  // Sink reachability from the exporter's call-graph paths. (Deduped by
  // root+caller+sink: multiple BFS routes to the same call site are one
  // finding, and its severity takes the worst literal-ness seen.)
  const pathSeen = new Set();
  for (const p of obs.call_paths || []) {
    const pkey = `${p.from?.addr || p.from?.name}->${p.sink_site?.addr || p.via}->${p.sink}:${p.arg_literal === true ? 'lit' : 'nonlit'}`;
    if (pathSeen.has(pkey)) continue;
    pathSeen.add(pkey);
    const sink = p.sink;
    const fromName = p.from?.name || '(entry)';
    if (EXEC_SINKS.has(sink)) {
      if (p.arg_literal === true && p.argument_evidence === 'unique-call-text') {
        push({
          rule: 'sink-reachability', severity: 'low', basis: 'path-heuristic',
          location: `${fromName} -> ${sink}${p.sink_site?.addr ? ` @ ${p.sink_site.addr}` : ''}`,
          detail: `call path from ${fromName} to command-exec sink ${sink} with a compile-time literal argument`,
          ...(p.sink_site?.excerpt ? { excerpt: p.sink_site.excerpt } : {}),
        });
      } else {
        push({
          rule: 'sink-reachability', severity: p.arg_literal === false && p.argument_evidence === 'unique-call-text' ? 'critical' : 'high', basis: 'path-heuristic',
          location: `${fromName} -> ${sink}${p.sink_site?.addr ? ` @ ${p.sink_site.addr}` : ''}`,
          detail: p.arg_literal !== false || p.argument_evidence !== 'unique-call-text' ? `call path from ${fromName} to command-exec sink ${sink}; per-call argument evidence is UNKNOWN, so no literal safety claim is made` : `call path from ${fromName} (entry/input-touching) to command-exec sink ${sink}; decompiler excerpt at the sink shows a NON-literal argument — the classic command-injection shape (candidate: reachability is heuristic, argument control is not proven)`,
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
  if (obs.fid_status === 'not-performed') push({
    rule: 'library-identification-status', severity: 'info', basis: 'inventory',
    location: '(whole file)', detail: 'Function-ID library matching was not performed; an empty match list is not evidence that no known library is present',
  });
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
  if (!Number.isSafeInteger(obs.functions_count) || obs.functions_count <= 0) {
    reasons.push('no analyzed functions were reported');
  }
  const coverage = obs.coverage;
  const coverageKeys = ['paths_total', 'paths_omitted', 'sites_total', 'sites_omitted', 'decompile_eligible', 'decompile_omitted'];
  // Strings counters joined coverage with Item 3 (the exporter counts
  // past the strings cap now). They are validated when present; an
  // exporter too old to emit them leaves string coverage UNCOUNTED,
  // which is itself a named shortfall — never a silent truncation.
  const stringsCounted = !!coverage && Number.isSafeInteger(coverage.strings_total) && coverage.strings_total >= 0
    && Number.isSafeInteger(coverage.strings_omitted) && coverage.strings_omitted >= 0
    && coverage.strings_total === (obs.strings || []).length + coverage.strings_omitted;
  if (!coverage || coverageKeys.some(k => !Number.isSafeInteger(coverage[k]) || coverage[k] < 0)
      || coverage.paths_total !== (obs.call_paths || []).length + coverage.paths_omitted
      || coverage.sites_total !== (obs.call_sites || []).length + coverage.sites_omitted
      || (coverage.strings_total !== undefined && !stringsCounted)) {
    reasons.push('missing or malformed observation coverage counters');
  } else if (coverage.paths_omitted || coverage.sites_omitted || coverage.decompile_omitted) {
    reasons.push(`observation caps omitted ${coverage.paths_omitted} paths, ${coverage.sites_omitted} sites, ${coverage.decompile_omitted} decompilations`);
  }
  if (coverage && coverageKeys.every(k => Number.isSafeInteger(coverage[k]) && coverage[k] >= 0)) {
    const capRows = [
      ['paths', 'call paths', coverage.paths_total, coverage.paths_omitted],
      ['sites', 'sink call sites', coverage.sites_total, coverage.sites_omitted],
      ['decompile', 'decompiled sink callers', coverage.decompile_eligible, coverage.decompile_omitted],
    ];
    if (stringsCounted) capRows.push(['strings', 'defined strings', coverage.strings_total, coverage.strings_omitted]);
    else shortfalls.push({ kind: 'exporter-cap', what: 'defined strings', cap: caps?.strings ?? EXPORTER_CAP_DEFAULTS.strings, disposition: 'uncounted-by-exporter', detail: 'the exporter did not count strings past the emission cap; how much string content went unobserved is unknown' });
    for (const [key, what, total, omitted] of capRows) {
      if (omitted > 0) shortfalls.push({ kind: 'exporter-cap', what, cap: caps?.[key] ?? (total - omitted), total, omitted });
    }
  }
  if ((obs.call_paths || []).some(p => typeof p.arg_literal !== 'boolean' || p.argument_evidence !== 'unique-call-text')) reasons.push('per-call argument evidence is unknown or unsupported');
  const dec = obs.decompile || {};
  if (!Number.isSafeInteger(dec.attempted) || dec.attempted < 0 || !Number.isSafeInteger(dec.failed) || dec.failed < 0 || dec.failed > dec.attempted
      || (coverage && Number.isSafeInteger(coverage.decompile_eligible) && coverage.decompile_eligible !== dec.attempted + coverage.decompile_omitted)) reasons.push('missing or inconsistent decompiler coverage');
  if (dec.failed > 0) {
    reasons.push(`decompiler failed on ${dec.failed}/${dec.attempted} attempted functions; incomplete analysis cannot earn full confidence`);
  }
  if (reasons.length) {
    confidence = 'low';
    push({
      rule: 'static-analysis-limited', severity: 'info', basis: 'inventory',
      location: '(whole file)', detail: `static analysis is limited: ${reasons.join('; ')} — verdict capped at warn; an opaque binary cannot earn pass from a blind scan`,
    });
  }
  // Explanation layer (Item 4) over the Item 3 return: see scanSourceText
  // — additive field, stripped again by the canonical form, so digests
  // are unchanged; shortfalls (Item 3) ride alongside.
  return { findings: findings.map(attachExplanation), confidence, shortfalls };
}

// UPX v10+ non-DOS pack-header layout/checksum, reviewed against pinned upstream
// src/packhead.cpp. This identifies packed-analysis limits, not malicious behavior.
export function upxMachOHeaderEvidence(bytes, fileSize = bytes.length) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 32) return null;
  const magic = bytes.readUInt32LE(0);
  if (![0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic)) return null;
  const formats = new Set([29, 32, 34, 37, 131, 139]);
  let cursor = 0;
  while ((cursor = bytes.indexOf('UPX!', cursor)) >= 0) {
    const at = cursor++;
    if (at + 32 > bytes.length) continue;
    const h = bytes.subarray(at, at + 32), version = h[4], format = h[5];
    if (version < 10 || version > 13 || !formats.has(format) || h[6] < 2 || h[6] > 14 || (h[7] & 15) < 1 || (h[7] & 15) > 10) continue;
    let checksum = 0; for (let i = 4; i < 31; i++) checksum += h[i];
    if (checksum % 251 !== h[31]) continue;
    const big = format >= 128;
    const uLen = big ? h.readUInt32BE(8) : h.readUInt32LE(16);
    const cLen = big ? h.readUInt32BE(12) : h.readUInt32LE(20);
    const original = big ? h.readUInt32BE(24) : h.readUInt32LE(24);
    if (uLen < 2 || cLen < 2 || cLen >= uLen || cLen > fileSize || original < uLen) continue;
    return { offset: at, version, format, compressedBytes: cLen, unpackedBytes: uLen, originalBytes: original };
  }
  return null;
}
function packedMachOEvidence(file) {
  const fd = fs.openSync(file, 'r');
  try { const size = fs.fstatSync(fd).size, bytes = Buffer.alloc(Math.min(size, 4 * 1024 * 1024));
    const count = fs.readSync(fd, bytes, 0, bytes.length, 0);
    return upxMachOHeaderEvidence(bytes.subarray(0, count), size);
  } finally { fs.closeSync(fd); }
}

// UPX tooling (Item 3, wall (b)). Discovery order mirrors findGhidra's
// seam discipline: an explicit policy pin is authoritative, then the
// environment, then PATH. Absent tooling is an honest state, not an
// error: the caller names it as a shortfall in the record.
export function findUpx(policy) {
  const candidates = [];
  if (policy?.scan?.upx_path) candidates.push(policy.scan.upx_path);
  if (process.env.SCRIPTURE_UPX_PATH) candidates.push(process.env.SCRIPTURE_UPX_PATH);
  const exe = process.platform === 'win32' ? 'upx.exe' : 'upx';
  for (const dir of (process.env.PATH || '').split(path.delimiter)) if (dir) candidates.push(path.join(dir, exe));
  for (const c of candidates) {
    try { if (fs.existsSync(c) && fs.statSync(c).isFile()) return c; } catch {}
  }
  return null;
}

// Decompress a UPX-packed COPY inside the scan workdir. `upx -d` is a
// decompressor, not an executor: the target is never run. The original
// file is never handed to upx (a copy is), and the workdir is wiped by
// the caller's finally on every path.
async function tryUnpackWithUpx(targetAbs, upxBin, { policy, storeDir }) {
  const workRoot = path.join(storeDir, 'scan-work');
  fs.mkdirSync(workRoot, { recursive: true, mode: 0o700 });
  const work = path.join(workRoot, `upx-${crypto.randomUUID()}`);
  fs.mkdirSync(work, { recursive: true, mode: 0o700 });
  const cleanup = () => { try { fs.rmSync(work, { recursive: true, force: true }); } catch {} };
  try {
    const copy = path.join(work, 'packed.bin');
    const out = path.join(work, 'unpacked.bin');
    fs.copyFileSync(targetAbs, copy);
    const timeoutMs = Math.min(policy?.scan?.timeout_s ?? 600, 300) * 1000;
    const res = await spawnWithTimeout(upxBin, ['-d', '-o', out, copy], { timeoutMs, env: { ...process.env }, cwd: work });
    if (res.code !== 0 || !fs.existsSync(out) || fs.statSync(out).size === 0) {
      const tail = (res.err || res.out || '').trim().split('\n').filter(Boolean).slice(-2).join(' ');
      return { error: `upx -d exited ${res.code}${tail ? `: ${tail.slice(0, 300)}` : ''}`, cleanup };
    }
    return { path: out, cleanup };
  } catch (e) {
    return { error: String(e.message || e), cleanup };
  }
}

export async function scanBinaryFile(targetAbs, { policy, storeDir, targetSha }) {
  const started = new Date().toISOString();
  const t0 = Date.now();
  const first = await runGhidraExporter(targetAbs, { policy, storeDir });
  const engineVersion = first.engineVersion;
  let normalized = normalizeBinaryFindings(first.obs, targetSha, storeDir, first.caps);
  let findings = normalized.findings;
  let shortfalls = normalized.shortfalls || [];
  let confidence = normalized.confidence;
  const packedHeader = packedMachOEvidence(targetAbs);
  const upxSection = (first.obs.sections || []).find((s) => /^UPX\d/i.test(s.name || ''));
  const packed = packedHeader
    ? { how: `checksum-valid UPX v${packedHeader.version} Mach-O format ${packedHeader.format} pack header @ ${packedHeader.offset} (${packedHeader.compressedBytes}/${packedHeader.unpackedBytes} compressed/unpacked bytes)` }
    : upxSection ? { how: `UPX packer section name ${upxSection.name}` } : null;
  if (packed) {
    // Wall (b): packed content is unpacked and the UNPACKED bytes are
    // scanned through the normal lane; the verdict follows the unpacked
    // evidence (harm test unchanged). If unpacking cannot happen, the
    // record names the refusal as a shortfall and confidence stays low —
    // the loader stub never earns a pass for the program inside.
    const upxBin = findUpx(policy);
    let unpacked = null;
    if (upxBin) unpacked = await tryUnpackWithUpx(targetAbs, upxBin, { policy, storeDir });
    if (unpacked && unpacked.path) {
      try {
        const second = await runGhidraExporter(unpacked.path, { policy, storeDir });
        const n2 = normalizeBinaryFindings(second.obs, targetSha, storeDir, second.caps);
        findings = n2.findings;
        shortfalls = [...shortfalls, ...(n2.shortfalls || [])];
        confidence = n2.confidence;
        findings.push(attachExplanation({ rule: 'packed-content-unpacked', severity: 'info', basis: 'inventory', location: '(whole file)',
          detail: `UPX-packed target (${packed.how}); an unpacked copy was produced inside the scan workdir and scanned through the binary lane — the findings, confidence and verdict of this record describe the UNPACKED content; the packed loader stub was not treated as the program` }));
      } catch (e) {
        if (!unpacked.error) unpacked.error = `unpacked scan failed: ${e.message}`;
      } finally {
        unpacked.cleanup();
      }
    }
    if (!(unpacked && unpacked.path && findings.some((f) => f.rule === 'packed-content-unpacked'))) {
      if (unpacked && !unpacked.path && unpacked.cleanup) unpacked.cleanup();
      confidence = 'low';
      shortfalls.push({ kind: 'packed-content', packer: 'UPX', disposition: 'detected-not-unpacked',
        reason: !upxBin
          ? 'no upx tool is available to this build (set scan.upx_path in policy.json or SCRIPTURE_UPX_PATH, or install upx) — packed content was detected but not unpacked'
          : `the unpack attempt failed (${unpacked.error || 'unknown error'}) — packed content was detected but not unpacked` });
      if (packedHeader) {
        findings.push(attachExplanation({ rule: 'static-analysis-limited', severity: 'info', basis: 'pattern', location: `UPX pack header @ ${packedHeader.offset}`,
          detail: `checksum-valid UPX v${packedHeader.version} Mach-O format ${packedHeader.format} pack header (${packedHeader.compressedBytes}/${packedHeader.unpackedBytes} compressed/unpacked bytes); packed content is not unpacked or analyzed here — cannot earn pass from loader-stub analysis` }));
      }
    }
  } else {
    // Non-UPX packing signal: a high-entropy executable region with no
    // UPX evidence. Today this only lowered confidence; now the record
    // also names it as detected-not-unpacked with the packer unknown.
    const hotExec = (first.obs.sections || []).find((s) => s.exec && typeof s.entropy === 'number' && s.entropy >= 7.2);
    if (hotExec) {
      shortfalls.push({ kind: 'packed-content', packer: 'unknown', disposition: 'detected-not-unpacked',
        reason: `high-entropy executable region ${hotExec.name} (entropy ${hotExec.entropy.toFixed(2)}) suggests packed or encrypted content; the packer is not identified and the content was not unpacked` });
    }
  }
  const { counts, verdict, risk } = computeVerdictRisk(findings, confidence);
  return {
    format: 'scripture-armor-scan/1', target_sha256: targetSha, target_class: 'binary',
    engine: { name: 'ghidra-headless', version: engineVersion, rules: SCAN_RULES_VERSION },
    started, duration_ms: Date.now() - t0, analysis_confidence: confidence,
    findings, shortfalls, counts, verdict, risk, override: null,
  };
}

// Bounded PARTIAL analysis (scan-rules/2, opt-in by the caller). When the
// full analysis cannot finish — on an 8 GB host Ghidra's 2 GB heap does not
// survive auto-analysis of ~20 MB+ Go binaries — a load-only pass
// (-noanalysis: import table, sections, loader-defined symbols; no
// auto-analysis, no call graph, no decompilation) still yields facts. The
// record says PARTIAL everywhere: verdict 'partial' (or 'critical' if a
// critical fact is found even so), confidence 'partial', a coverage
// finding and a shortfall naming everything that was NOT done. It is
// never 'pass', and scanFile() never returns it: callers must ask for it
// (the supply gate attaches it BESIDE the unscanned-engine-error verdict,
// which stays the file's verdict).
export async function scanBinaryPartial(targetAbs, { policy, storeDir, targetSha, engineError = null }) {
  const started = new Date().toISOString();
  const t0 = Date.now();
  const timeoutS = Math.min(policy?.scan?.partial_timeout_s ?? 300, policy?.scan?.timeout_s ?? 600);
  const r = await runGhidraExporter(targetAbs, { policy, storeDir, noAnalysis: true, timeoutS });
  const n = normalizeBinaryFindings(r.obs, targetSha, storeDir, r.caps);
  const findings = [...n.findings, attachExplanation({
    rule: 'partial-analysis', severity: 'info', basis: 'coverage', location: '(whole file)',
    detail: `PARTIAL ANALYSIS, not a scan result: full analysis did not complete (${String(engineError || 'engine error').slice(0, 300)}); this is a load-only pass (Ghidra -noanalysis): import table, sections and loader-defined symbols only — no auto-analysis, no call graph, no sink reachability, no decompilation. Findings are a lower bound and their absence proves nothing; the verdict is 'partial', never 'pass'`,
  })];
  const { counts, risk } = computeVerdictRisk(findings, 'low');
  if (!risk.drivers.includes('partial-analysis')) risk.drivers.push('partial-analysis');
  risk.tier = Math.max(risk.tier, 1);
  return {
    format: 'scripture-armor-scan/1', target_sha256: targetSha, target_class: 'binary',
    engine: { name: 'ghidra-headless', version: `${r.engineVersion} (load-only -noanalysis)`, rules: SCAN_RULES_VERSION },
    started, duration_ms: Date.now() - t0, analysis_confidence: 'partial',
    findings,
    shortfalls: [...(n.shortfalls || []), { kind: 'partial-analysis', what: 'auto-analysis, call graph, sink reachability, decompilation', disposition: 'not-performed', reason: String(engineError || 'full analysis failed').slice(0, 300) }],
    counts, verdict: counts.critical > 0 ? 'critical' : 'partial', risk, override: null,
  };
}

// Go build information (Go >= 1.18 inline format, as `go version -m`
// reads it): toolchain version, main module, every linked dependency
// module with version and go.sum hash, replacements and build settings.
// Pure byte parsing of the '\xff Go buildinf:' blob — nothing is run.
// Returns null when the file carries no Go build information.
const GO_BUILDINFO_MAGIC = Buffer.from('\xff Go buildinf:', 'latin1');
export function parseGoBuildInfo(buf) {
  let at = buf.indexOf(GO_BUILDINFO_MAGIC);
  while (at >= 0 && at % 16 !== 0) at = buf.indexOf(GO_BUILDINFO_MAGIC, at + 1);
  if (at < 0 || at + 32 > buf.length) return null;
  const flags = buf[at + 15];
  if (!(flags & 0x2)) return { format: 'pointer (pre-Go 1.18)', parsed: false, goVersion: null, path: null, main: null, deps: [], settings: {} };
  let p = at + 32;
  const readStr = () => {
    let n = 0; let shift = 0;
    for (let i = 0; i < 10; i++) { const b = buf[p++]; if (b === undefined) return null; n += (b & 0x7f) * 2 ** shift; shift += 7; if (!(b & 0x80)) break; }
    if (!Number.isSafeInteger(n) || p + n > buf.length || n > 16 * 1024 * 1024) return null;
    const s = buf.subarray(p, p + n).toString('utf8'); p += n; return s;
  };
  const goVersion = readStr(); let mod = readStr();
  if (goVersion == null || mod == null) return { format: 'inline', parsed: false, goVersion: goVersion ?? null, path: null, main: null, deps: [], settings: {} };
  if (mod.length >= 33 && mod[mod.length - 17] === '\n') mod = mod.slice(16, -16);
  const out = { format: 'inline', parsed: true, goVersion, path: null, main: null, deps: [], settings: {} };
  let last = null;
  for (const line of mod.split('\n')) {
    const f = line.split('\t');
    if (f[0] === 'path') out.path = f[1] ?? null;
    else if (f[0] === 'mod') out.main = { path: f[1], version: f[2] ?? null, sum: f[3] ?? null };
    else if (f[0] === 'dep') { last = { path: f[1], version: f[2] ?? null, sum: f[3] ?? null }; out.deps.push(last); }
    else if (f[0] === '=>' && last) last.replace = { path: f[1], version: f[2] ?? null, sum: f[3] ?? null };
    else if (f[0] === 'build' && f[1]) { const i = f[1].indexOf('='); if (i > 0) out.settings[f[1].slice(0, i)] = f[1].slice(i + 1); }
  }
  return out;
}

// Static-table PARTIAL analysis (scan-rules/3, opt-in by the caller): the
// cheapest honest record for a binary whose Ghidra analysis cannot finish
// on this host. Built ONLY from tables read without executing or
// disassembling anything — the dynamic import table (nm -u), linked
// libraries (otool -L), Go build information, embedded strings and
// pclntab function names — and normalized by the SAME binary-lane rules
// (network imports are inventory; network + process execution / code
// loading composes into network-exec-capability). No call graph, no
// sink reachability, no decompilation, no data flow: the verdict is
// 'partial' (or 'critical' if a critical fact is found even so), never
// 'pass', and it never replaces the file's own verdict.
export function scanBinaryStaticPartial(tables, { targetSha, storeDir, engineError = null }) {
  const started = new Date().toISOString();
  const t0 = Date.now();
  const imports = [...new Set((tables.imports ?? []).map((n) => String(n).replace(/^_/, '').replace(/\$.*$/, '')))];
  const strings = (tables.urls ?? []).slice(0, 20).map((value, i) => ({ value, addr: `strtab#${i}` }));
  const obs = { functions_count: null, imports: imports.map((name) => ({ name })), call_paths: [], call_sites: [], sections: [], strings };
  const n = normalizeBinaryFindings(obs, targetSha, storeDir);
  const extra = [];
  const gi = tables.goBuildInfo;
  if (gi) extra.push({ rule: 'go-build-info', severity: 'info', basis: 'inventory', location: '(whole file)',
    detail: gi.parsed ? `Go ${gi.goVersion}; main module ${gi.main?.path ?? gi.path ?? '?'} ${gi.main?.version ?? ''}; ${gi.deps.length} dependency module(s)${gi.deps.some((d) => d.replace) ? ` (${gi.deps.filter((d) => d.replace).length} replaced)` : ''}; CGO_ENABLED=${gi.settings.CGO_ENABLED ?? '?'}; -ldflags ${gi.settings['-ldflags'] ?? '(none)'}` : `Go build information present (${gi.format}) but not parsed` });
  for (const ind of tables.indicators ?? []) extra.push({ rule: 'static-string-indicator', severity: 'info', basis: 'inventory', location: '(string table)',
    detail: `${ind.kind}: '${ind.token}' present ${ind.count}x in the file bytes — presence of the text only, no use is proven` });
  if (tables.libs?.length) extra.push({ rule: 'linked-libraries', severity: 'info', basis: 'inventory', location: '(load commands)', detail: `linked: ${tables.libs.slice(0, 30).join(', ')}` });
  extra.push({ rule: 'partial-analysis', severity: 'info', basis: 'coverage', location: '(whole file)',
    detail: `PARTIAL ANALYSIS (static tables), not a scan result: full analysis did not complete (${String(engineError || 'engine error').slice(0, 300)}); only the dynamic import table, linked libraries, Go build information and embedded strings/function names were read — no disassembly, no call graph, no sink reachability, no decompilation, no data flow. Findings are a lower bound and their absence proves nothing; the verdict is 'partial', never 'pass'` });
  const findings = [...n.findings, ...extra.map(attachExplanation)];
  const { counts, risk } = computeVerdictRisk(findings, 'low');
  if (!risk.drivers.includes('partial-analysis')) risk.drivers.push('partial-analysis');
  risk.tier = Math.max(risk.tier, 1);
  return {
    format: 'scripture-armor-scan/1', target_sha256: targetSha, target_class: 'binary',
    engine: { name: 'static-tables', version: `nm -u + otool -L + Go buildinfo + strings (${tables.tools ?? 'macOS cctools'})`, rules: SCAN_RULES_VERSION },
    started, duration_ms: Date.now() - t0, analysis_confidence: 'partial',
    findings,
    shortfalls: [{ kind: 'partial-analysis', what: 'disassembly, call graph, sink reachability, decompilation, data flow', disposition: 'not-performed', reason: String(engineError || 'full analysis failed').slice(0, 300) }],
    counts, verdict: counts.critical > 0 ? 'critical' : 'partial', risk, override: null,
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

// Data lane + credential check (scan-rules/4): returns null when nothing scores.
export function dataCredentialRecord(text, name, targetSha, pathHint = null) {
  const t0 = Date.now();
  const creds = credentialFindings(text, name, { pathHint });
  if (!creds.some((f) => f.severity !== 'info')) return null;
  const findings = [{ rule: 'data-lane-credential-check', severity: 'info', basis: 'pattern', location: name,
    detail: 'config-shaped data (not code): only the hardcoded-credential rule applies; absence of other findings is not a code review' }, ...creds];
  const { counts, verdict, risk } = computeVerdictRisk(findings, 'full');
  return {
    format: 'scripture-armor-scan/1', target_sha256: targetSha, target_class: 'data',
    engine: { name: 'scripture-lexical', version: 'scripture-lexical/1', rules: SCAN_RULES_VERSION },
    started: new Date().toISOString(), duration_ms: Date.now() - t0, analysis_confidence: 'full',
    findings: findings.map(attachExplanation), counts, verdict, risk, override: null,
  };
}

// One entry point for callers: classify + scan a file on disk.
// Returns { cls, record|null } — record is null only when the caller
// explicitly declines scanning (data class under --no-scan semantics).
export async function scanFile(targetAbs, { policy, storeDir }) {
  const fd = fs.openSync(targetAbs, 'r');
  let head;
  try {
    const buf = Buffer.alloc(8192);
    const n = fs.readSync(fd, buf, 0, 8192, 0);
    head = buf.subarray(0, n);
  } finally { fs.closeSync(fd); }
  const cls = classifyBuffer(head, targetAbs);
  const sha = crypto.createHash('sha256');
  await new Promise((resolve, reject) => {
    const rs = fs.createReadStream(targetAbs);
    rs.on('data', (c) => sha.update(c));
    rs.on('end', resolve);
    rs.on('error', reject);
  });
  const targetSha = sha.digest('hex');
  if (cls === 'data') {
    // scan-rules/4: config-shaped text (.env, JSON, YAML, INI, ...) is still data, but a credential
    // written into it is recorded. With no scored credential finding the record is the unchanged
    // canonical data record (same digest as before).
    if (isConfigText(targetAbs) && !head.includes(0) && fs.statSync(targetAbs).size <= 4 * 1024 * 1024) {
      const rec = dataCredentialRecord(fs.readFileSync(targetAbs, 'utf8'), path.basename(targetAbs), targetSha, targetAbs);
      if (rec) return { cls, record: rec };
    }
    return { cls, record: dataRecord(targetSha) };
  }
  if (cls === 'source') {
    const text = fs.readFileSync(targetAbs, 'utf8');
    return { cls, record: scanSourceText(text, path.basename(targetAbs), targetSha, { pathHint: targetAbs }) };
  }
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
    // scan-rules/4: with an EXPLICIT --identity-dir, a warn/critical record is also written to that
    // identity's shield ledger so the incident collector sees it (stdout is unchanged).
    if (idIdx >= 0) await recordScanToLedger(storeDir, record, record.target_sha256);
    console.log(canonicalScanRecord(record));
  } catch (err) {
    console.error(`error: ${err.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  cliMain();
}
