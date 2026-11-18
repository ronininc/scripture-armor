#!/usr/bin/env node
// Derive the ACVP inputs for test/security/vectors.mjs from a checkout of usnistgov/ACVP-Server.
//   usage: node test/security/derive-acvp-inputs.mjs <ACVP-Server checkout> <out-vector-dir> [--commit <sha>]
// Reads ONLY gen-val/json-files/<mode>/{internalProjection,prompt,expectedResults}.json (downloaded data; never executed).
//
// Derivation (deliberately a verbatim copy, so there is no transformation to get wrong):
//   out/acvp/<mode>.json  :=  bytes of gen-val/json-files/<mode>/internalProjection.json
// internalProjection.json is the server's own join of the prompt (inputs) and expectedResults (answers) per tgId/tcId.
// Before copying, it is cross-checked against prompt.json + expectedResults.json: every (tgId, tcId) must exist in all
// three, and every field present in prompt or expectedResults must be byte-equal in internalProjection. Any mismatch
// aborts (exit 1) -- the harness is never fed an input whose answers disagree with the published expected results.
// Also writes out/acvp/DERIVATION.json (commit, per-file source + output sha256, per-mode case counts) and out/SHA256SUMS
// covering every file under out/ (including any wycheproof/ files already placed there).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const MODES = ['ML-KEM-keyGen-FIPS203', 'ML-KEM-encapDecap-FIPS203', 'ML-DSA-keyGen-FIPS204', 'ML-DSA-sigGen-FIPS204', 'ML-DSA-sigVer-FIPS204'];
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

function index(doc, file) {
  const m = new Map();
  for (const g of doc.testGroups || []) for (const t of g.tests || []) {
    const k = `${g.tgId}/${t.tcId}`;
    if (m.has(k)) throw new Error(`${file}: duplicate case ${k}`);
    m.set(k, { g, t });
  }
  return m;
}

function crossCheck(mode, ip, prompt, expected) {
  const I = index(ip, 'internalProjection'), P = index(prompt, 'prompt'), E = index(expected, 'expectedResults');
  const problems = [];
  for (const k of P.keys()) if (!I.has(k)) problems.push(`${k} in prompt but not internalProjection`);
  for (const k of E.keys()) if (!I.has(k)) problems.push(`${k} in expectedResults but not internalProjection`);
  for (const k of I.keys()) { if (!P.has(k)) problems.push(`${k} missing from prompt`); if (!E.has(k)) problems.push(`${k} missing from expectedResults`); }
  for (const [src, M] of [['prompt', P], ['expectedResults', E]]) for (const [k, { g, t }] of M) {
    const i = I.get(k); if (!i) continue;
    for (const [f, v] of Object.entries(t)) if (JSON.stringify(i.t[f]) !== JSON.stringify(v)) problems.push(`${k} test.${f} differs from ${src}`);
    for (const [f, v] of Object.entries(g)) if (f !== 'tests' && JSON.stringify(i.g[f]) !== JSON.stringify(v)) problems.push(`${k} group.${f} differs from ${src}`);
  }
  for (const f of ['algorithm', 'mode', 'revision']) if (ip[f] !== prompt[f]) problems.push(`top-level ${f} differs`);
  if (problems.length) throw new Error(`${mode}: ${problems.length} cross-check problem(s): ${problems.slice(0, 10).join('; ')}`);
  return I.size;
}

function walk(dir, base = dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? walk(p, base) : e.name === 'SHA256SUMS' && dir === base ? [] : [path.relative(base, p)];
  });
}

export function derive(srcRoot, outDir, commit = null) {
  const jf = path.join(srcRoot, 'gen-val', 'json-files');
  fs.mkdirSync(path.join(outDir, 'acvp'), { recursive: true });
  const record = { source: 'https://github.com/usnistgov/ACVP-Server', commit, derivedBy: 'test/security/derive-acvp-inputs.mjs', rule: 'acvp/<mode>.json = verbatim internalProjection.json, cross-checked against prompt.json + expectedResults.json', modes: {} };
  for (const mode of MODES) {
    const read = (f) => fs.readFileSync(path.join(jf, mode, f));
    const raw = { ip: read('internalProjection.json'), prompt: read('prompt.json'), expected: read('expectedResults.json') };
    const ip = JSON.parse(raw.ip);
    const cases = crossCheck(mode, ip, JSON.parse(raw.prompt), JSON.parse(raw.expected));
    fs.writeFileSync(path.join(outDir, 'acvp', `${mode}.json`), raw.ip);
    record.modes[mode] = { cases, groups: ip.testGroups.length, isSample: ip.isSample, vsId: ip.vsId,
      sha256: { internalProjection: sha(raw.ip), prompt: sha(raw.prompt), expectedResults: sha(raw.expected), output: sha(raw.ip) } };
  }
  fs.writeFileSync(path.join(outDir, 'acvp', 'DERIVATION.json'), JSON.stringify(record, null, 2) + '\n');
  const sums = walk(outDir).sort().map((rel) => `${sha(fs.readFileSync(path.join(outDir, rel)))}  ${rel.split(path.sep).join('/')}`);
  fs.writeFileSync(path.join(outDir, 'SHA256SUMS'), sums.join('\n') + '\n');
  return record;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [src, out] = process.argv.slice(2);
  if (!src || !out) { console.error('usage: derive-acvp-inputs.mjs <ACVP-Server checkout> <out-vector-dir> [--commit <sha>]'); process.exit(2); }
  const ci = process.argv.indexOf('--commit');
  try {
    const r = derive(src, out, ci > 0 ? process.argv[ci + 1] : null);
    for (const [m, v] of Object.entries(r.modes)) console.log(`${m.padEnd(28)} cases=${v.cases} groups=${v.groups} isSample=${v.isSample} sha256=${v.sha256.output}`);
  } catch (e) { console.error(`derive-acvp-inputs: ${e.message}`); process.exit(1); }
}
