// Independent ACVP verification harness — Muse, 2026-10-28.
// Boundary under test: the exact primitives armor.mjs calls — Node >= 24
// stdlib crypto (OpenSSL 3.5): generateKeyPairSync / encapsulate /
// decapsulate / sign / verify for ML-KEM and ML-DSA, keys carried as
// DER SPKI (public) / PKCS8 (private) exactly as armor.mjs stores them.
// Vector source: usnistgov/ACVP-Server gen-val internalProjection sets
// (downloaded fresh this run; hashes recorded in the report).
import fs from 'node:fs';
import crypto from 'node:crypto';

const V = (n) => JSON.parse(fs.readFileSync(new URL(`../vectors/${n}.internalProjection.json`, import.meta.url), 'utf8'));
const hex = (s) => Buffer.from(s, 'hex');
const results = { meta: { node: process.version, openssl: process.versions.openssl }, kem: {}, dsa: {} };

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
  const algSeq = spki.subarray(4, 17); // SEQUENCE{ OID } — same bytes inside PKCS8
  return {
    spkiHead: spki.subarray(0, spki.length - rawPubLen),
    pkcs8SeedPre: pkcs8.subarray(0, pkcs8.length - seedLen),
    algSeq,
  };
}
const pubFromRaw = (T, raw) => crypto.createPublicKey({ key: Buffer.concat([T.spkiHead, raw]), format: 'der', type: 'spki' });
const privFromSeed = (T, seed) => crypto.createPrivateKey({ key: Buffer.concat([T.pkcs8SeedPre, seed]), format: 'der', type: 'pkcs8' });
const privFromExpanded = (T, exp) => crypto.createPrivateKey({ key: pkcs8Expanded(T.algSeq, exp), format: 'der', type: 'pkcs8' });
const rawPubOf = (T, priv) => crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(T.spkiHead.length);

// ============================ ML-KEM =======================================
const KEM_SETS = { 'ML-KEM-512': { type: 'ml-kem-512', ek: 800 }, 'ML-KEM-768': { type: 'ml-kem-768', ek: 1184 }, 'ML-KEM-1024': { type: 'ml-kem-1024', ek: 1568 } };
{
  const kg = V('ML-KEM-keyGen-FIPS203');
  const ed = V('ML-KEM-encapDecap-FIPS203');
  for (const [set, cfg] of Object.entries(KEM_SETS)) {
    const T = templates(cfg.type, cfg.ek, 64);
    const R = { keyGen: { pass: 0, total: 0 }, decaps: { pass: 0, total: 0 }, encapInterop: { pass: 0, total: 0 }, encapKeyCheckProxy: { pass: 0, total: 0 }, decapsKeyCheckProxy: { pass: 0, total: 0 } };
    for (const t of kg.testGroups.find(g => g.parameterSet === set).tests) {
      R.keyGen.total++;
      try { if (rawPubOf(T, privFromSeed(T, Buffer.concat([hex(t.d), hex(t.z)]))).equals(hex(t.ek))) R.keyGen.pass++; } catch {}
    }
    const groups = Object.fromEntries(ed.testGroups.filter(g => g.parameterSet === set).map(g => [g.function, g]));
    for (const t of groups.decapsulation.tests) {
      R.decaps.total++;
      try { if (crypto.decapsulate(privFromExpanded(T, hex(t.dk)), hex(t.c)).equals(hex(t.k))) R.decaps.pass++; } catch {}
    }
    for (const t of groups.encapsulation.tests) {
      R.encapInterop.total++;
      try {
        const { sharedKey, ciphertext } = crypto.encapsulate(pubFromRaw(T, hex(t.ek)));
        if (crypto.decapsulate(privFromExpanded(T, hex(t.dk)), ciphertext).equals(sharedKey)) R.encapInterop.pass++;
      } catch {}
    }
    for (const t of groups.encapsulationKeyCheck.tests) {
      R.encapKeyCheckProxy.total++;
      let accepted = true; try { pubFromRaw(T, hex(t.ek)); } catch { accepted = false; }
      if (accepted === t.testPassed) R.encapKeyCheckProxy.pass++;
    }
    for (const t of groups.decapsulationKeyCheck.tests) {
      R.decapsKeyCheckProxy.total++;
      let accepted = true; try { privFromExpanded(T, hex(t.dk)); } catch { accepted = false; }
      if (accepted === t.testPassed) R.decapsKeyCheckProxy.pass++;
    }
    results.kem[set] = R;
  }
}

// ============================ ML-DSA =======================================
const DSA_SETS = { 'ML-DSA-44': { type: 'ml-dsa-44', pk: 1312 }, 'ML-DSA-65': { type: 'ml-dsa-65', pk: 1952 }, 'ML-DSA-87': { type: 'ml-dsa-87', pk: 2592 } };
{
  const kg = V('ML-DSA-keyGen-FIPS204');
  const sv = V('ML-DSA-sigVer-FIPS204');
  const sg = V('ML-DSA-sigGen-FIPS204');
  for (const [set, cfg] of Object.entries(DSA_SETS)) {
    const T = templates(cfg.type, cfg.pk, 32);
    const R = {
      keyGen: { pass: 0, total: 0 },
      sigVer_gradeable: { pass: 0, total: 0 },
      sigVer_notGradeable: { count: 0, reasons: {} },
      sigGen_gradeable: { pass: 0, total: 0 },
      sigGen_notGradeable: { count: 0, reasons: {} },
    };
    const bump = (obj, why) => { obj.count++; obj.reasons[why] = (obj.reasons[why] || 0) + 1; };
    for (const t of kg.testGroups.find(g => g.parameterSet === set).tests) {
      R.keyGen.total++;
      try { if (rawPubOf(T, privFromSeed(T, hex(t.seed))).equals(hex(t.pk))) R.keyGen.pass++; } catch {}
    }
    for (const g of sv.testGroups.filter(g => g.parameterSet === set)) {
      for (const t of g.tests) {
        if (g.externalMu || !t.message) { bump(R.sigVer_notGradeable, 'externalMu: vector supplies mu, Node API takes only a message'); continue; }
        if (g.preHash === 'preHash') { bump(R.sigVer_notGradeable, 'preHash (HashML-DSA): mode not exposed by Node one-shot sign/verify (provider rejects digest-named calls)'); continue; }
        if (g.signatureInterface === 'internal') { bump(R.sigVer_notGradeable, 'internal interface: ACVP signs the raw message as M-prime; Node exposes only the external interface (proven by reference-impl check)'); continue; }
        if ((t.context || '').length > 0) { bump(R.sigVer_notGradeable, 'non-empty context: Node sign/verify expose no context parameter'); continue; }
        R.sigVer_gradeable.total++;
        let v = false; try { v = crypto.verify(null, hex(t.message), pubFromRaw(T, hex(t.pk)), hex(t.signature)); } catch {}
        if (v === t.testPassed) R.sigVer_gradeable.pass++;
      }
    }
    for (const g of sg.testGroups.filter(g => g.parameterSet === set)) {
      for (const t of g.tests) {
        if (g.externalMu || !t.message) { bump(R.sigGen_notGradeable, 'externalMu: vector supplies mu, Node API takes only a message'); continue; }
        if (g.preHash === 'preHash') { bump(R.sigGen_notGradeable, 'preHash (HashML-DSA): not exposed by Node one-shot sign/verify'); continue; }
        if (g.signatureInterface === 'internal') { bump(R.sigGen_notGradeable, 'internal interface: expected signature uses raw-message M-prime formatting Node cannot produce'); continue; }
        if ((t.context || '').length > 0) { bump(R.sigGen_notGradeable, 'non-empty context: Node sign exposes no context parameter'); continue; }
        // Gradeable: sign the vector message with the vector secret key
        // (expanded-key import); our hedged signature is graded on validity
        // under the vector public key, as ACVP grades produced signatures.
        R.sigGen_gradeable.total++;
        try {
          const sig = crypto.sign(null, hex(t.message), privFromExpanded(T, hex(t.sk)));
          if (crypto.verify(null, hex(t.message), pubFromRaw(T, hex(t.pk)), sig)) R.sigGen_gradeable.pass++;
        } catch {}
      }
    }
    results.dsa[set] = R;
  }
}

fs.writeFileSync(new URL('./results.json', import.meta.url), JSON.stringify(results, null, 2));
console.log(JSON.stringify(results, null, 2));
