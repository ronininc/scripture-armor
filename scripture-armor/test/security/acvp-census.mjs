#!/usr/bin/env node
// ACVP census + per-case diff over vectors.mjs --cases output.
//   usage: node test/security/acvp-census.mjs <vector-dir> <cases.json> [--old <old-vector-dir> <old-cases.json>] [--json out.json]
// Census per algorithm/mode: total / gradeable / passed / failed / ungradeable-by-interface / out-of-scope parameter set.
//   gradeable                 = vectors.mjs reached a verdict (pass or fail)
//   ungradeable-by-interface  = ML-DSA sigGen/sigVer groups whose interface node:crypto (OpenSSL) does not expose:
//                               internal interface (ML-DSA.Sign_internal / Verify_internal: caller-supplied rnd / M'),
//                               externalMu (caller supplies mu), external/preHash (HashML-DSA). Classified from the
//                               group fields independently of the parameter set.
//   out-of-scope              = parameter set Armor does not use (Armor: ML-KEM-768, ML-DSA-65); the harness skips these
//                               first, so an out-of-scope group with an unreachable interface is counted in BOTH columns
//                               of the "by interface, all parameter sets" table but only once in the main table.
// With --old: every case is matched by (mode, tgId, tcId) and by content hash; any case that passed on the old copy and
// does not pass on the new one is listed by name.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const args = process.argv.slice(2);
const opt = (k, n = 1) => { const i = args.indexOf(k); return i < 0 ? null : args.slice(i + 1, i + 1 + n); };
const [dir, casesFile] = args;
if (!dir || !casesFile) { console.error('usage: acvp-census.mjs <vector-dir> <cases.json> [--old <dir> <cases.json>] [--json out]'); process.exit(2); }
const SCOPE = { 'ML-KEM': 'ML-KEM-768', 'ML-DSA': 'ML-DSA-65' };
const FILES = { 'ML-KEM keyGen': 'ML-KEM-keyGen-FIPS203', 'ML-KEM encapDecap': 'ML-KEM-encapDecap-FIPS203', 'ML-DSA keyGen': 'ML-DSA-keyGen-FIPS204', 'ML-DSA sigGen': 'ML-DSA-sigGen-FIPS204', 'ML-DSA sigVer': 'ML-DSA-sigVer-FIPS204' };

function interfaceClass(g) {
  if (!g.signatureInterface) return null;
  if (g.signatureInterface === 'internal') return g.externalMu ? 'internal interface, externalMu (caller supplies mu)' : 'internal interface (Sign_internal/Verify_internal: caller supplies rnd and formatted M\')';
  if (g.preHash === 'preHash') return 'external/preHash (HashML-DSA)';
  if (g.externalMu) return 'external, externalMu';
  return null; // external/pure: what node:crypto exposes
}
// the harness suite + id for a case (must match vectors.mjs naming)
function harnessKey(label, g, t) {
  const [alg, mode] = label.split(' ');
  if (mode === 'encapDecap') return `ACVP ML-KEM ${g.function}|${g.function} tg${g.tgId} tc${t.tcId}`;
  return `ACVP ${alg} ${mode}|${mode} tg${g.tgId} tc${t.tcId}`;
}

function load(vdir, cfile) {
  const res = new Map();
  for (const c of JSON.parse(fs.readFileSync(cfile, 'utf8')).cases) if (c.suite.startsWith('ACVP ')) res.set(`${c.suite}|${c.id}`, c);
  const rows = [];
  for (const [label, file] of Object.entries(FILES)) {
    const doc = JSON.parse(fs.readFileSync(path.join(vdir, 'acvp', `${file}.json`), 'utf8'));
    for (const g of doc.testGroups) for (const t of g.tests) {
      const key = harnessKey(label, g, t);
      const r = res.get(key);
      if (!r) throw new Error(`no harness result for ${key} (derivation/harness mismatch)`);
      res.delete(key);
      const { tcId, ...content } = t;
      const groupShape = Object.fromEntries(Object.entries(g).filter(([k]) => !['tests', 'tgId'].includes(k)));
      rows.push({ label: g.function ? `${label} / ${g.function}` : label, file, tgId: g.tgId, tcId: t.tcId, parameterSet: g.parameterSet,
        iface: interfaceClass(g), inScope: g.parameterSet === SCOPE[label.split(' ')[0]], outcome: r.outcome, note: r.note,
        hash: crypto.createHash('sha256').update(JSON.stringify([groupShape, content])).digest('hex') });
    }
  }
  if (res.size) throw new Error(`${res.size} harness ACVP results with no input case: ${[...res.keys()].slice(0, 5).join(', ')}`);
  return rows;
}

function census(rows) {
  const by = {}, ifaceAll = {};
  const blank = () => ({ total: 0, gradeable: 0, passed: 0, failed: 0, ungradeableByInterface: 0, outOfScopeParamSet: 0, interfaceReasons: {} });
  const T = blank();
  for (const r of rows) {
    for (const c of [(by[r.label] ||= blank()), T]) {
      c.total += 1;
      if (r.outcome === 'pass' || r.outcome === 'fail') { c.gradeable += 1; c[r.outcome === 'pass' ? 'passed' : 'failed'] += 1; }
      else if (!r.inScope) c.outOfScopeParamSet += 1;
      else if (r.iface) { c.ungradeableByInterface += 1; c.interfaceReasons[r.iface] = (c.interfaceReasons[r.iface] || 0) + 1; }
      else throw new Error(`unclassified skip ${r.label} tg${r.tgId} tc${r.tcId}: ${r.note}`);
    }
    if (r.iface) { const k = `${r.label} | ${r.iface}`; ifaceAll[k] = (ifaceAll[k] || 0) + 1; }
  }
  return { byMode: by, total: T, interfaceUnreachableAllParameterSets: ifaceAll };
}

const fresh = load(dir, casesFile);
const out = { vectorDir: dir, census: census(fresh) };
const o = opt('--old', 2);
if (o) {
  const old = load(o[0], o[1]);
  out.oldCensus = census(old);
  const idOf = (r) => `${r.file} tg${r.tgId} tc${r.tcId}`;
  const oldById = new Map(old.map((r) => [idOf(r), r])), freshById = new Map(fresh.map((r) => [idOf(r), r]));
  const oldByHash = new Map(old.map((r) => [r.hash, r]));
  const d = { sameIdSameContent: 0, sameIdChangedContent: [], onlyInOld: [], onlyInFresh: [], outcomeChanged: [], regressions: [] };
  for (const [id, f] of freshById) {
    const p = oldById.get(id);
    if (!p) { d.onlyInFresh.push(id); continue; }
    if (p.hash === f.hash) d.sameIdSameContent += 1; else d.sameIdChangedContent.push(id);
    if (p.outcome !== f.outcome) d.outcomeChanged.push(`${id}: ${p.outcome} -> ${f.outcome} (${f.note})`);
    if (p.outcome === 'pass' && f.outcome !== 'pass') d.regressions.push(`${id} [${f.label} ${f.parameterSet}]: old pass -> fresh ${f.outcome}: ${f.note}`);
  }
  for (const id of oldById.keys()) if (!freshById.has(id)) d.onlyInOld.push(id);
  // content-matched: a renumbered case that passed before and fails now is still a regression
  for (const f of fresh) { const p = oldByHash.get(f.hash); if (p && p.outcome === 'pass' && f.outcome === 'fail' && idOf(p) !== idOf(f)) d.regressions.push(`${idOf(f)} (content = old ${idOf(p)}): old pass -> fresh fail: ${f.note}`); }
  out.diff = d;
}
const pr = (name, c) => console.log(`${name.padEnd(42)} total=${String(c.total).padStart(4)} gradeable=${String(c.gradeable).padStart(4)} passed=${String(c.passed).padStart(4)} failed=${String(c.failed).padStart(3)} ungradeable-by-interface=${String(c.ungradeableByInterface).padStart(4)} out-of-scope-param-set=${String(c.outOfScopeParamSet).padStart(4)}`);
for (const [n, c] of Object.entries(out.census.byMode)) { pr(n, c); for (const [k, v] of Object.entries(c.interfaceReasons)) console.log(`    ungradeable x${v}: ${k}`); }
pr('TOTAL ACVP', out.census.total);
console.log('interface not reachable via node:crypto, ALL parameter sets:');
for (const [k, v] of Object.entries(out.census.interfaceUnreachableAllParameterSets)) console.log(`    ${String(v).padStart(4)}  ${k}`);
if (out.diff) {
  pr('OLD TOTAL ACVP', out.oldCensus.total);
  const d = out.diff;
  console.log(`diff: sameId+sameContent=${d.sameIdSameContent} sameId+changedContent=${d.sameIdChangedContent.length} onlyInOld=${d.onlyInOld.length} onlyInFresh=${d.onlyInFresh.length} outcomeChanged=${d.outcomeChanged.length} regressions=${d.regressions.length}`);
  for (const r of d.regressions) console.log(`  REGRESSION ${r}`);
  for (const r of d.outcomeChanged) console.log(`  changed ${r}`);
}
const j = opt('--json'); if (j) fs.writeFileSync(j[0], JSON.stringify(out, null, 2));
process.exit(out.census.total.failed || out.diff?.regressions.length ? 1 : 0);
