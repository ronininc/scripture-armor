// LOCAL TWIN — NOT A NIST ISSUANCE.
// ACVP twin shared library — Muse, 2026-10-28.
// The grading interface is byte-identical in construction to NIST-CHECK
// run 1 / adjudication (harness/run-nist-check.mjs, harness/grade-files.mjs):
// the same DER template construction measured from fresh Node keypairs, the
// same seed-import / expanded-import paths armor.mjs itself uses, and the
// same gradeability gate order (externalMu -> preHash -> internal interface
// -> non-empty context). What is new here is the protocol separation: a
// module runner that sees ONLY prompt material, and a server-side grader
// that alone holds expected results — the ACVP client/server split.
import crypto from 'node:crypto';

export const MARKER = 'LOCAL TWIN — NOT A NIST ISSUANCE. Local reconstruction of the ACVP test apparatus; no NIST server, lab, or certificate is involved.';

export const hex = (s) => Buffer.from(s, 'hex');
export const toHex = (b) => Buffer.from(b).toString('hex').toUpperCase();

// --- DER template helpers (prefixes measured from fresh Node keypairs) -----
function derLen(n) { return n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]); }
function pkcs8Expanded(algSeq, expanded) {
  const inner = Buffer.concat([Buffer.from([0x04]), derLen(expanded.length), expanded]);
  const body = Buffer.concat([hex('020100'), algSeq, Buffer.from([0x04]), derLen(inner.length), inner]);
  return Buffer.concat([Buffer.from([0x30]), derLen(body.length), body]);
}
function templates(type, rawPubLen, seedLen) {
  const kp = crypto.generateKeyPairSync(type);
  const spki = kp.publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = kp.privateKey.export({ format: 'der', type: 'pkcs8' });
  return { spkiHead: spki.subarray(0, spki.length - rawPubLen), pkcs8SeedPre: pkcs8.subarray(0, pkcs8.length - seedLen), algSeq: spki.subarray(4, 17) };
}
export const pubFromRaw = (T, raw) => crypto.createPublicKey({ key: Buffer.concat([T.spkiHead, raw]), format: 'der', type: 'spki' });
export const privFromSeed = (T, seed) => crypto.createPrivateKey({ key: Buffer.concat([T.pkcs8SeedPre, seed]), format: 'der', type: 'pkcs8' });
export const privFromExpanded = (T, exp) => crypto.createPrivateKey({ key: pkcs8Expanded(T.algSeq, exp), format: 'der', type: 'pkcs8' });
export const rawPubOf = (T, priv) => crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(T.spkiHead.length);

export const KEM_SETS = { 'ML-KEM-512': { type: 'ml-kem-512', ek: 800 }, 'ML-KEM-768': { type: 'ml-kem-768', ek: 1184 }, 'ML-KEM-1024': { type: 'ml-kem-1024', ek: 1568 } };
export const DSA_SETS = { 'ML-DSA-44': { type: 'ml-dsa-44', pk: 1312 }, 'ML-DSA-65': { type: 'ml-dsa-65', pk: 1952 }, 'ML-DSA-87': { type: 'ml-dsa-87', pk: 2592 } };
export const T_KEM = Object.fromEntries(Object.entries(KEM_SETS).map(([s, c]) => [s, templates(c.type, c.ek, 64)]));
export const T_DSA = Object.fromEntries(Object.entries(DSA_SETS).map(([s, c]) => [s, templates(c.type, c.pk, 32)]));
export const T_FOR = (algorithm, set) => (algorithm === 'ML-KEM' ? T_KEM : T_DSA)[set];

// --- Gradeability gate (run-1 order, verbatim semantics) -------------------
export function gateReason(group, t) {
  if (group.externalMu || t.message === undefined) return 'externalMu';
  if (group.preHash === 'preHash') return 'preHash';
  if (group.signatureInterface === 'internal') return 'internal interface';
  if ((t.context || '').length > 0) return 'non-empty context';
  return null;
}

// --- Split an internalProjection-shaped vector set into the server's two
// halves: the prompt the module may see, and the expected results only the
// server holds. Field maps are read off the gen-val artifacts themselves.
const PROMPT_FIELDS = {
  'ML-KEM:keyGen': ['tcId', 'd', 'z'],
  'ML-KEM:encapsulation': ['tcId', 'ek'],
  'ML-KEM:decapsulation': ['tcId', 'dk', 'c'],
  'ML-KEM:encapsulationKeyCheck': ['tcId', 'ek'],
  'ML-KEM:decapsulationKeyCheck': ['tcId', 'dk'],
  'ML-DSA:keyGen': ['tcId', 'seed'],
  'ML-DSA:sigGen': ['tcId', 'sk', 'message', 'context'],
  'ML-DSA:sigVer': ['tcId', 'pk', 'message', 'signature', 'context', 'mu'],
};
const EXPECTED_FIELDS = {
  'ML-KEM:keyGen': ['tcId', 'ek', 'dk'],
  'ML-KEM:encapsulation': ['tcId', 'dk', 'k', 'c', 'm'],
  'ML-KEM:decapsulation': ['tcId', 'k'],
  'ML-KEM:encapsulationKeyCheck': ['tcId', 'testPassed'],
  'ML-KEM:decapsulationKeyCheck': ['tcId', 'testPassed'],
  'ML-DSA:keyGen': ['tcId', 'pk', 'sk'],
  'ML-DSA:sigGen': ['tcId', 'pk', 'signature'],
  'ML-DSA:sigVer': ['tcId', 'testPassed'],
};
export function fnOf(algorithm, mode, group) {
  if (mode === 'encapDecap') return group.function;
  return mode; // keyGen | sigGen | sigVer
}
const pick = (t, fields) => Object.fromEntries(fields.filter(f => t[f] !== undefined).map(f => [f, t[f]]));
export function splitVectorSet(vs) {
  const prompt = { vsId: vs.vsId, algorithm: vs.algorithm, mode: vs.mode, revision: vs.revision, isSample: vs.isSample ?? false, testGroups: [] };
  const expected = { vsId: vs.vsId, algorithm: vs.algorithm, mode: vs.mode, revision: vs.revision, testGroups: [] };
  for (const g of vs.testGroups) {
    const fn = fnOf(vs.algorithm, vs.mode, g);
    const key = `${vs.algorithm}:${fn}`;
    const { tests, ...gHead } = g;
    prompt.testGroups.push({ ...gHead, tests: tests.map(t => pick(t, PROMPT_FIELDS[key])) });
    expected.testGroups.push({ ...gHead, tests: tests.map(t => pick(t, EXPECTED_FIELDS[key])) });
  }
  return { prompt, expected };
}

// --- The module under test. Sees prompts only. ------------------------------
export function runCase(algorithm, mode, group, t) {
  const set = group.parameterSet, T = T_FOR(algorithm, set), fn = fnOf(algorithm, mode, group);
  try {
    if (algorithm === 'ML-KEM') {
      if (fn === 'keyGen') return { tcId: t.tcId, ek: toHex(rawPubOf(T, privFromSeed(T, Buffer.concat([hex(t.d), hex(t.z)])))) };
      if (fn === 'encapsulation') { const r = crypto.encapsulate(pubFromRaw(T, hex(t.ek))); return { tcId: t.tcId, c: toHex(r.ciphertext ?? r.encapsulated ?? r[1] ?? r.c), k: toHex(r.sharedKey ?? r[0] ?? r.k) }; }
      if (fn === 'decapsulation') return { tcId: t.tcId, k: toHex(crypto.decapsulate(privFromExpanded(T, hex(t.dk)), hex(t.c))) };
      if (fn === 'encapsulationKeyCheck') { let acc = true; try { pubFromRaw(T, hex(t.ek)); } catch { acc = false; } return { tcId: t.tcId, testPassed: acc }; }
      if (fn === 'decapsulationKeyCheck') { let acc = true; try { privFromExpanded(T, hex(t.dk)); } catch { acc = false; } return { tcId: t.tcId, testPassed: acc }; }
    } else {
      if (fn === 'keyGen') return { tcId: t.tcId, pk: toHex(rawPubOf(T, privFromSeed(T, hex(t.seed)))) };
      if (fn === 'sigGen' || fn === 'sigVer') {
        const why = gateReason(group, t);
        if (why) return { tcId: t.tcId, deferred: why };
        if (fn === 'sigGen') return { tcId: t.tcId, signature: toHex(crypto.sign(null, hex(t.message), privFromExpanded(T, hex(t.sk)))) };
        let v = false; try { v = crypto.verify(null, hex(t.message), pubFromRaw(T, hex(t.pk)), hex(t.signature)); } catch {}
        return { tcId: t.tcId, testPassed: v };
      }
    }
  } catch (e) {
    return { tcId: t.tcId, error: String(e && e.message || e) };
  }
  return { tcId: t.tcId, error: `unrouted function ${fn}` };
}

// --- The server-side grader. Holds expected results; never shown to module.
export function gradeCase(algorithm, mode, group, promptT, expectedT, response) {
  const set = group.parameterSet, T = T_FOR(algorithm, set), fn = fnOf(algorithm, mode, group);
  const pass = (gradeType, byteExact = null) => ({ result: 'passed', gradeType, byteExact });
  const fail = (gradeType, why) => ({ result: 'failed', gradeType, why });
  if (response.deferred) return { result: 'notGradeable', gradeType: 'none', why: response.deferred };
  if (response.error) return fail('execution', response.error);
  try {
    if (algorithm === 'ML-KEM') {
      if (fn === 'keyGen') return response.ek === expectedT.ek ? pass('byte-exact', true) : fail('byte-exact', 'ek mismatch');
      if (fn === 'encapsulation') {
        // Server-side check, ACVP-style: decapsulate the module's ciphertext
        // under the server-held dk and require agreement with the module's k.
        const k2 = crypto.decapsulate(privFromExpanded(T, hex(expectedT.dk)), hex(response.c));
        return toHex(k2) === response.k ? pass('interop round-trip (module randomness cannot be injected)') : fail('interop', 'decaps(module c) != module k');
      }
      if (fn === 'decapsulation') return response.k === expectedT.k ? pass('byte-exact', true) : fail('byte-exact', 'k mismatch');
      if (fn === 'encapsulationKeyCheck' || fn === 'decapsulationKeyCheck') return response.testPassed === expectedT.testPassed ? pass('verdict match') : fail('verdict match', 'acceptance mismatch');
    } else {
      if (fn === 'keyGen') return response.pk === expectedT.pk ? pass('byte-exact', true) : fail('byte-exact', 'pk mismatch');
      if (fn === 'sigGen') { const ok = crypto.verify(null, hex(promptT.message), pubFromRaw(T, hex(expectedT.pk)), hex(response.signature)); return ok ? pass('validity of produced signature') : fail('validity', 'produced signature does not verify'); }
      if (fn === 'sigVer') return response.testPassed === expectedT.testPassed ? pass('verdict match') : fail('verdict match', 'verdict mismatch');
    }
  } catch (e) { return fail('grader execution', String(e && e.message || e)); }
  return fail('routing', `unrouted function ${fn}`);
}

// Cell label used in NIST-CHECK §10, for continuity of the census table.
export function cellLabel(algorithm, mode, group) {
  const fn = fnOf(algorithm, mode, group);
  if (algorithm === 'ML-KEM') return { keyGen: 'keyGen', encapsulation: 'encapInterop', decapsulation: 'decaps', encapsulationKeyCheck: 'encapKeyCheckProxy', decapsulationKeyCheck: 'decapsKeyCheckProxy' }[fn];
  return fn;
}
