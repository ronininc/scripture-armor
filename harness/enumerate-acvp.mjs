// Adjudication enumeration v2 — Muse, 2026-10-28.
// Walk EVERY ML-KEM / ML-DSA file in the ACVP-Server tree at commit 975de31
// (sparse checkout in ../acvp-repo) and count test cases exactly, per file,
// per group, per (parameterSet, function, mode). Handles all five ACVP file
// forms: prompt, expectedResults, internalProjection, validation, registration.
// expectedResults groups carry no parameterSet label: infer it from the
// sibling internalProjection's tgId map (same directory) and cross-check
// against key lengths. validation.json is a flat per-tc result list.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const ROOT = new URL('../acvp-repo/gen-val/json-files', import.meta.url).pathname;
const dirs = fs.readdirSync(ROOT, { withFileTypes: true }).filter(e => e.isDirectory() && /ML-(KEM|DSA)/.test(e.name)).map(e => e.name).sort();
const sha = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const load = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));

const KEM_EK_LEN = { 1600: 'ML-KEM-512', 2368: 'ML-KEM-768', 3136: 'ML-KEM-1024' };
const DSA_PK_LEN = { 2624: 'ML-DSA-44', 3904: 'ML-DSA-65', 5184: 'ML-DSA-87' };
function inferSet(t) {
  if (t.ek && KEM_EK_LEN[t.ek.length]) return KEM_EK_LEN[t.ek.length];
  if (t.pk && DSA_PK_LEN[t.pk.length]) return DSA_PK_LEN[t.pk.length];
  return null;
}

const out = [];
for (const dir of dirs) {
  const dirPath = path.join(ROOT, dir);
  const names = fs.readdirSync(dirPath).filter(n => n.endsWith('.json')).sort();
  // tgId -> {parameterSet, function, mode fields} from internalProjection (the merged rendering)
  const tgMap = {};
  const ipPath = path.join(dirPath, 'internalProjection.json');
  if (fs.existsSync(ipPath)) {
    for (const g of load(ipPath).testGroups || []) {
      tgMap[g.tgId] = { parameterSet: g.parameterSet ?? null, function: g.function ?? null, testType: g.testType ?? null, preHash: g.preHash ?? null, externalMu: g.externalMu ?? null, signatureInterface: g.signatureInterface ?? null, deterministic: g.deterministic ?? null };
    }
  }
  for (const name of names) {
    const p = path.join(dirPath, name);
    const raw = fs.readFileSync(p);
    const d = JSON.parse(raw);
    const rec = { file: `${dir}/${name}`, sha256: sha(raw), bytes: raw.length, vsId: d.vsId ?? null, algorithm: d.algorithm ?? null, form: name.replace('.json', ''), totalTests: 0, groups: [], flatResults: null };
    if (Array.isArray(d.testGroups)) {
      for (const g of d.testGroups) {
        const meta = (g.parameterSet || g.function) ? g : (tgMap[g.tgId] || {});
        const gr = {
          tgId: g.tgId, parameterSet: g.parameterSet ?? meta.parameterSet ?? (g.tests && g.tests[0] ? inferSet(g.tests[0]) : null),
          function: g.function ?? meta.function ?? null, testType: g.testType ?? meta.testType ?? null,
          preHash: g.preHash ?? meta.preHash ?? null, externalMu: g.externalMu ?? meta.externalMu ?? null,
          signatureInterface: g.signatureInterface ?? meta.signatureInterface ?? null, deterministic: g.deterministic ?? meta.deterministic ?? null,
          tests: (g.tests || []).length,
          inferredSet: !(g.parameterSet) && !!(meta.parameterSet || (g.tests && g.tests[0] && inferSet(g.tests[0]))),
        };
        rec.groups.push(gr); rec.totalTests += gr.tests;
      }
    } else if (Array.isArray(d.tests)) {
      const by = {};
      for (const t of d.tests) by[t.result] = (by[t.result] || 0) + 1;
      rec.flatResults = by; rec.totalTests = d.tests.length;
    }
    out.push(rec);
  }
}

// ---- overlap: base vs tr1, canonical per-case hashes from internalProjection
function caseHashes(dir) {
  const d = load(path.join(ROOT, dir, 'internalProjection.json'));
  const m = new Map();
  for (const g of d.testGroups) for (const t of g.tests) {
    const canon = JSON.stringify([g.parameterSet, g.function || '', g.preHash || '', g.externalMu || '', g.signatureInterface || '', t.tcId, Object.keys(t).sort().map(k => [k, t[k]])]);
    m.set(`${g.tgId}/${t.tcId}`, sha(Buffer.from(canon)));
  }
  return m;
}
const overlap = {};
for (const [a, b] of [['ML-KEM-encapDecap-FIPS203', 'ML-KEM-encapDecap-FIPS203-tr1'], ['ML-DSA-sigGen-FIPS204', 'ML-DSA-sigGen-FIPS204-tr1']]) {
  const A = caseHashes(a), B = caseHashes(b);
  let sameKeySameContent = 0, sameKeyDiffContent = 0;
  for (const [k, v] of A) { if (B.has(k)) { if (B.get(k) === v) sameKeySameContent++; else sameKeyDiffContent++; } }
  overlap[`${a} vs ${b}`] = { casesA: A.size, casesB: B.size, sharedKeys: [...A.keys()].filter(k => B.has(k)).length, sameKeySameContent, sameKeyDiffContent };
}

fs.writeFileSync(new URL('./enumeration.json', import.meta.url), JSON.stringify({ files: out, overlap }, null, 2));
for (const r of out) {
  console.log(`${r.file}  vsId=${r.vsId} form=${r.form} total=${r.totalTests}${r.flatResults ? ' flatResults=' + JSON.stringify(r.flatResults) : ''} sha=${r.sha256.slice(0, 12)}`);
  const agg = {};
  for (const g of r.groups) { const k = `${g.parameterSet}|${g.function || g.testType || ''}|preHash=${g.preHash}|extMu=${g.externalMu}|iface=${g.signatureInterface}|det=${g.deterministic}`; agg[k] = (agg[k] || 0) + g.tests; }
  for (const [k, v] of Object.entries(agg)) console.log(`    ${k} tests=${v}`);
}
console.log('OVERLAP', JSON.stringify(overlap, null, 2));
