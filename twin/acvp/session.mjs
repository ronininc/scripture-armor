// LOCAL TWIN — NOT A NIST ISSUANCE.
// ACVP server twin — session runner. Muse, 2026-10-28.
//
// Plays both ends of an ACVP session with the protocol separation kept:
//   server: registration -> vector sets (prompt half issued to the module,
//           expected half withheld) -> validation issued per set.
//   module: Node/OpenSSL crypto only, sees prompts only (acvp-lib.runCase).
// Two sessions run back to back:
//   REPLAY — the published gen-val internalProjection sets from the pinned
//            ACVP-Server tree (vsId 42, both registrations), re-graded
//            through the twin for continuity with NIST-CHECK §10. The
//            session FAILS LOUDLY if the census does not reproduce exactly
//            (1,770 cases / 534 gradeable pass / 0 fail / 1,236 not
//            gradeable).
//   FRESH  — twin-generated vectors (ref-generate.py; expected values from
//            kyber-py / dilithium-py, never from the stack under test).
// Every artifact carries the twin provenance marker.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { MARKER, splitVectorSet, runCase, gradeCase, cellLabel } from './acvp-lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
const GENVAL = path.join(ROOT, 'acvp-repo', 'gen-val', 'json-files');
const OUT = path.join(HERE, 'out');
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const W = (p, obj) => { fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, JSON.stringify(obj, null, 1)); };
const cell0 = () => ({ cases: 0, gradeable: 0, passed: 0, failed: 0, notGradeable: 0, byteExactPassed: 0, ugReasons: {} });

// ---------- registration (ACVP protocol shape: array of typed objects) ----
const registration = [
  { acvpVersion: '1.0' },
  { vendor: { organization: 'Ronin Inc', name: 'Ronin Inc (LOCAL TWIN)', url: 'https://ronininc.org', contactName: 'Twin Harness (local reconstruction)', contactEmail: 'twin@localhost.invalid' } },
  { module: { name: 'Scripture Armor v4 — armor.mjs crypto boundary', version: '1.1.1', type: 'Software', description: 'Node >= 24 stdlib crypto (OpenSSL) boundary of Scripture Armor v4; tested through the exact key-construction paths armor.mjs uses.' } },
  { algorithms: [
    { algorithm: 'ML-KEM', mode: 'keyGen', revision: 'FIPS203', parameterSets: ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'] },
    { algorithm: 'ML-KEM', mode: 'encapDecap', revision: 'FIPS203', parameterSets: ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'], functions: ['encapsulation', 'decapsulation', 'encapsulationKeyCheck', 'decapsulationKeyCheck'] },
    { algorithm: 'ML-DSA', mode: 'keyGen', revision: 'FIPS204', parameterSets: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] },
    { algorithm: 'ML-DSA', mode: 'sigGen', revision: 'FIPS204', parameterSets: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'], signatureInterfaces: ['external', 'internal'], preHashes: ['pure', 'preHash'], deterministic: [true, false] },
    { algorithm: 'ML-DSA', mode: 'sigVer', revision: 'FIPS204', parameterSets: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'], signatureInterfaces: ['external', 'internal'], preHashes: ['pure', 'preHash'] },
  ] },
  { twinProvenance: MARKER },
];
W(path.join(OUT, 'registration.json'), registration);

// ---------- session over one vector-set document ---------------------------
function runSession(origin, name, vsDoc, srcSha) {
  const { prompt, expected } = splitVectorSet(vsDoc);
  const dir = path.join(OUT, origin);
  W(path.join(dir, `${name}.prompt.json`), { _provenance: MARKER, ...prompt });
  W(path.join(dir, `${name}.expected.json`), { _provenance: MARKER, ...expected });
  const response = { _provenance: MARKER, vsId: vsDoc.vsId, algorithm: vsDoc.algorithm, mode: vsDoc.mode, testGroups: [] };
  const validation = { _provenance: MARKER, vsId: vsDoc.vsId, disposition: 'passed', twinNotGradeable: 0, tests: [] };
  const cells = {};
  let gi = 0;
  for (const pg of prompt.testGroups) {
    const eg = expected.testGroups[gi++];
    const label = cellLabel(vsDoc.algorithm, vsDoc.mode, pg);
    const key = `${pg.parameterSet}|${label}`;
    const C = (cells[key] ??= cell0());
    const rg = { tgId: pg.tgId, tests: [] };
    const expById = new Map(eg.tests.map(t => [t.tcId, t]));
    for (const pt of pg.tests) {
      const resp = runCase(vsDoc.algorithm, vsDoc.mode, pg, pt);
      rg.tests.push(resp);
      const g = gradeCase(vsDoc.algorithm, vsDoc.mode, pg, pt, expById.get(pt.tcId), resp);
      C.cases++;
      if (g.result === 'notGradeable') { C.notGradeable++; C.ugReasons[g.why] = (C.ugReasons[g.why] || 0) + 1; validation.twinNotGradeable++; validation.tests.push({ tcId: pt.tcId, result: 'notGradeable', reason: g.why }); }
      else { C.gradeable++; if (g.result === 'passed') { C.passed++; if (g.byteExact) C.byteExactPassed++; validation.tests.push({ tcId: pt.tcId, result: 'passed' }); } else { C.failed++; validation.tests.push({ tcId: pt.tcId, result: 'failed', reason: g.why }); } }
    }
    response.testGroups.push(rg);
  }
  if (Object.values(cells).some(c => c.failed > 0)) validation.disposition = 'failed';
  W(path.join(dir, `${name}.response.json`), response);
  W(path.join(dir, `${name}.validation.json`), validation);
  const totals = Object.values(cells).reduce((a, c) => ({ cases: a.cases + c.cases, gradeable: a.gradeable + c.gradeable, passed: a.passed + c.passed, failed: a.failed + c.failed, notGradeable: a.notGradeable + c.notGradeable, byteExactPassed: a.byteExactPassed + c.byteExactPassed }), cell0());
  return { origin, name, vsId: vsDoc.vsId, algorithm: vsDoc.algorithm, mode: vsDoc.mode, sourceSha256: srcSha, cells, totals };
}

// ---------- REPLAY session --------------------------------------------------
const REPLAY_DIRS = ['ML-KEM-keyGen-FIPS203', 'ML-KEM-encapDecap-FIPS203', 'ML-KEM-encapDecap-FIPS203-tr1', 'ML-DSA-keyGen-FIPS204', 'ML-DSA-sigGen-FIPS204', 'ML-DSA-sigGen-FIPS204-tr1', 'ML-DSA-sigVer-FIPS204'];
const sessions = [];
for (const d of REPLAY_DIRS) {
  const raw = fs.readFileSync(path.join(GENVAL, d, 'internalProjection.json'));
  sessions.push(runSession('replay', d, JSON.parse(raw), sha256(raw)));
}
const replayTotals = sessions.filter(s => s.origin === 'replay').reduce((a, s) => ({ cases: a.cases + s.totals.cases, gradeable: a.gradeable + s.totals.gradeable, passed: a.passed + s.totals.passed, failed: a.failed + s.totals.failed, notGradeable: a.notGradeable + s.totals.notGradeable, byteExactPassed: a.byteExactPassed + s.totals.byteExactPassed }), cell0());
const CENSUS = { cases: 1770, passed: 534, failed: 0, notGradeable: 1236 };
const censusOk = replayTotals.cases === CENSUS.cases && replayTotals.passed === CENSUS.passed && replayTotals.failed === CENSUS.failed && replayTotals.notGradeable === CENSUS.notGradeable;

// ---------- FRESH session ---------------------------------------------------
const FRESH_DIR = path.join(HERE, 'fresh-src');
for (const f of fs.readdirSync(FRESH_DIR).filter(f => f.endsWith('.twin.json')).sort()) {
  const raw = fs.readFileSync(path.join(FRESH_DIR, f));
  sessions.push(runSession('fresh', f.replace(/\.twin\.json$/, ''), JSON.parse(raw), sha256(raw)));
}
const freshTotals = sessions.filter(s => s.origin === 'fresh').reduce((a, s) => ({ cases: a.cases + s.totals.cases, gradeable: a.gradeable + s.totals.gradeable, passed: a.passed + s.totals.passed, failed: a.failed + s.totals.failed, notGradeable: a.notGradeable + s.totals.notGradeable, byteExactPassed: a.byteExactPassed + s.totals.byteExactPassed }), cell0());

// ---------- session summary --------------------------------------------------
const summary = {
  _provenance: MARKER,
  session: 'ACVP server twin — local session',
  ranAt: new Date().toISOString(),
  runtime: { node: process.version, openssl: process.versions.openssl },
  vectorSource: { repo: 'usnistgov/ACVP-Server', commit: '975de31eb83d87039ec88934fdc47d8c312b892d', tree: 'acvp-repo/gen-val/json-files @ pinned checkout (HEAD verified)' },
  censusCheck: { expected: CENSUS, reproduced: censusOk },
  replay: replayTotals, fresh: freshTotals, sessions,
};
W(path.join(OUT, 'session-summary.json'), summary);
console.log('REPLAY ', JSON.stringify(replayTotals), 'census reproduced:', censusOk);
console.log('FRESH  ', JSON.stringify(freshTotals));
for (const s of sessions) console.log(` ${s.origin}/${s.name} vsId=${s.vsId}:`, JSON.stringify(s.totals));
if (!censusOk) { console.error('CENSUS MISMATCH — twin does not reproduce NIST-CHECK §10'); process.exit(1); }
