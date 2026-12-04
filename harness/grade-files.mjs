// Adjudication grader — Muse, 2026-10-28.
// Grades ANY selection of ACVP ML-KEM / ML-DSA vector files through the exact
// Node/OpenSSL interface and gradeability rules of run 1 (run-nist-check.mjs):
//   KEM keyGen byte-exact; decaps byte-exact; encap = interop round-trip
//   (Node cannot inject the vector's randomness m); key checks graded at the
//   key-import boundary proxy armor itself uses.
//   DSA keyGen byte-exact; sigGen graded on validity of the produced
//   signature under the vector public key; sigVer graded on verdict match.
//   Ungradeable classes, checked in run 1's order: externalMu / missing
//   message -> preHash -> internal interface -> non-empty context.
//   Cases with no expected output in the file count as ungradeable
//   (reason: prompt-only file).
// Usage: node grade-files.mjs <label> <file.json> [more files...]
// Files are routed by their parsed algorithm + filename function tag.
// Writes grade-<label>.json next to this script and prints a summary.
import fs from 'node:fs';
import crypto from 'node:crypto';

const [label, ...paths] = process.argv.slice(2);
if (!label || !paths.length) { console.error('usage: node grade-files.mjs <label> <file...>'); process.exit(2); }
const hex = (s) => Buffer.from(s, 'hex');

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
const pubFromRaw = (T, raw) => crypto.createPublicKey({ key: Buffer.concat([T.spkiHead, raw]), format: 'der', type: 'spki' });
const privFromSeed = (T, seed) => crypto.createPrivateKey({ key: Buffer.concat([T.pkcs8SeedPre, seed]), format: 'der', type: 'pkcs8' });
const privFromExpanded = (T, exp) => crypto.createPrivateKey({ key: pkcs8Expanded(T.algSeq, exp), format: 'der', type: 'pkcs8' });
const rawPubOf = (T, priv) => crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(T.spkiHead.length);

const KEM_SETS = { 'ML-KEM-512': { type: 'ml-kem-512', ek: 800 }, 'ML-KEM-768': { type: 'ml-kem-768', ek: 1184 }, 'ML-KEM-1024': { type: 'ml-kem-1024', ek: 1568 } };
const DSA_SETS = { 'ML-DSA-44': { type: 'ml-dsa-44', pk: 1312 }, 'ML-DSA-65': { type: 'ml-dsa-65', pk: 1952 }, 'ML-DSA-87': { type: 'ml-dsa-87', pk: 2592 } };
const T_KEM = Object.fromEntries(Object.entries(KEM_SETS).map(([s, c]) => [s, templates(c.type, c.ek, 64)]));
const T_DSA = Object.fromEntries(Object.entries(DSA_SETS).map(([s, c]) => [s, templates(c.type, c.pk, 32)]));

const cell = () => ({ pass: 0, fail: 0 });
const ug = () => ({ count: 0, reasons: {} });
const bump = (o, why) => { o.count++; o.reasons[why] = (o.reasons[why] || 0) + 1; };
const R = { label, files: [], kem: {}, dsa: {} };
const kemCell = (set, fn) => ((R.kem[set] ??= {})[fn] ??= { gradeable: cell(), notGradeable: ug() });
const dsaCell = (set, fn) => ((R.dsa[set] ??= {})[fn] ??= { gradeable: cell(), notGradeable: ug() });

for (const p of paths) {
  const d = JSON.parse(fs.readFileSync(p, 'utf8'));
  R.files.push({ path: p, vsId: d.vsId ?? null, algorithm: d.algorithm ?? null });
  const base = p; // route on the full path: parent dir carries the function tag (files are all named by form)
  if (d.algorithm === 'ML-KEM') {
    for (const g of d.testGroups) {
      const set = g.parameterSet, T = T_KEM[set]; if (!T) continue;
      if (/keyGen/.test(base)) {
        const C = kemCell(set, 'keyGen');
        for (const t of g.tests) {
          if (!t.ek || !t.d || !t.z) { bump(C.notGradeable, 'prompt-only: no expected ek in file'); continue; }
          let ok = false; try { ok = rawPubOf(T, privFromSeed(T, Buffer.concat([hex(t.d), hex(t.z)]))).equals(hex(t.ek)); } catch {}
          ok ? C.gradeable.pass++ : C.gradeable.fail++;
        }
      } else if (/encapDecap/.test(base)) {
        const fn = { encapsulation: 'encapInterop', decapsulation: 'decaps', encapsulationKeyCheck: 'encapKeyCheckProxy', decapsulationKeyCheck: 'decapsKeyCheckProxy' }[g.function];
        if (!fn) continue;
        const C = kemCell(set, fn);
        for (const t of g.tests) {
          try {
            if (fn === 'decaps') {
              if (!t.dk || !t.c || !t.k) { bump(C.notGradeable, 'prompt-only: missing dk/c/k'); continue; }
              crypto.decapsulate(privFromExpanded(T, hex(t.dk)), hex(t.c)).equals(hex(t.k)) ? C.gradeable.pass++ : C.gradeable.fail++;
            } else if (fn === 'encapInterop') {
              if (!t.ek || !t.dk) { bump(C.notGradeable, 'prompt-only: missing ek/dk'); continue; }
              const { sharedKey, ciphertext } = crypto.encapsulate(pubFromRaw(T, hex(t.ek)));
              crypto.decapsulate(privFromExpanded(T, hex(t.dk)), ciphertext).equals(sharedKey) ? C.gradeable.pass++ : C.gradeable.fail++;
            } else if (fn === 'encapKeyCheckProxy') {
              if (!t.ek || t.testPassed === undefined) { bump(C.notGradeable, 'prompt-only: missing ek/testPassed'); continue; }
              let acc = true; try { pubFromRaw(T, hex(t.ek)); } catch { acc = false; }
              acc === t.testPassed ? C.gradeable.pass++ : C.gradeable.fail++;
            } else {
              if (!t.dk || t.testPassed === undefined) { bump(C.notGradeable, 'prompt-only: missing dk/testPassed'); continue; }
              let acc = true; try { privFromExpanded(T, hex(t.dk)); } catch { acc = false; }
              acc === t.testPassed ? C.gradeable.pass++ : C.gradeable.fail++;
            }
          } catch { C.gradeable.fail++; }
        }
      }
    }
  } else if (d.algorithm === 'ML-DSA') {
    for (const g of d.testGroups) {
      const set = g.parameterSet, T = T_DSA[set]; if (!T) continue;
      if (/keyGen/.test(base)) {
        const C = dsaCell(set, 'keyGen');
        for (const t of g.tests) {
          if (!t.pk || !t.seed) { bump(C.notGradeable, 'prompt-only: no expected pk in file'); continue; }
          let ok = false; try { ok = rawPubOf(T, privFromSeed(T, hex(t.seed))).equals(hex(t.pk)); } catch {}
          ok ? C.gradeable.pass++ : C.gradeable.fail++;
        }
      } else if (/sigVer/.test(base)) {
        const C = dsaCell(set, 'sigVer');
        for (const t of g.tests) {
          if (g.externalMu || !t.message) { bump(C.notGradeable, 'externalMu'); continue; }
          if (g.preHash === 'preHash') { bump(C.notGradeable, 'preHash'); continue; }
          if (g.signatureInterface === 'internal') { bump(C.notGradeable, 'internal interface'); continue; }
          if ((t.context || '').length > 0) { bump(C.notGradeable, 'non-empty context'); continue; }
          if (!t.pk || !t.signature || t.testPassed === undefined) { bump(C.notGradeable, 'prompt-only: missing pk/signature/testPassed'); continue; }
          let v = false; try { v = crypto.verify(null, hex(t.message), pubFromRaw(T, hex(t.pk)), hex(t.signature)); } catch {}
          v === t.testPassed ? C.gradeable.pass++ : C.gradeable.fail++;
        }
      } else if (/sigGen/.test(base)) {
        const C = dsaCell(set, 'sigGen');
        for (const t of g.tests) {
          if (g.externalMu || !t.message) { bump(C.notGradeable, 'externalMu'); continue; }
          if (g.preHash === 'preHash') { bump(C.notGradeable, 'preHash'); continue; }
          if (g.signatureInterface === 'internal') { bump(C.notGradeable, 'internal interface'); continue; }
          if ((t.context || '').length > 0) { bump(C.notGradeable, 'non-empty context'); continue; }
          if (!t.sk || !t.pk) { bump(C.notGradeable, 'prompt-only: missing sk/pk'); continue; }
          let ok = false;
          try { const sig = crypto.sign(null, hex(t.message), privFromExpanded(T, hex(t.sk))); ok = crypto.verify(null, hex(t.message), pubFromRaw(T, hex(t.pk)), sig); } catch {}
          ok ? C.gradeable.pass++ : C.gradeable.fail++;
        }
      }
    }
  }
}
fs.writeFileSync(new URL(`./grade-${label}.json`, import.meta.url), JSON.stringify(R, null, 2));
const sum = (fam) => Object.values(R[fam]).flatMap(s => Object.values(s)).reduce((a, c) => ({ pass: a.pass + c.gradeable.pass, fail: a.fail + c.gradeable.fail, ug: a.ug + c.notGradeable.count }), { pass: 0, fail: 0, ug: 0 });
console.log(label, JSON.stringify({ kem: sum('kem'), dsa: sum('dsa') }));
for (const [fam, F] of [['kem', R.kem], ['dsa', R.dsa]]) for (const [set, fns] of Object.entries(F)) for (const [fn, c] of Object.entries(fns)) console.log(` ${set} ${fn}: pass=${c.gradeable.pass} fail=${c.gradeable.fail} ungradeable=${c.notGradeable.count} ${JSON.stringify(c.notGradeable.reasons)}`);
