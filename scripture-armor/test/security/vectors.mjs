#!/usr/bin/env node
// Security review 2026-11-17: official test vectors through the EXACT node:crypto primitives Armor calls.
//   usage: node test/security/vectors.mjs <dir-with-acvp/-and-wycheproof/> [--json out.json] [--cases cases.json]
// The vector files are downloaded data (see SHA256SUMS in the vector dir); this script only reads them.
// Results: per suite pass / fail / skip with reasons. A self-run vector pass is NOT CAVP validation and
// NOT FIPS 140-3 (see SECURITY-TEST-REPORT-2026-11-17.md section 7).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const root = process.argv[2];
if (!root) { console.error('usage: vectors.mjs <vector-dir> [--json out]'); process.exit(2); }
const jsonOut = process.argv.includes('--json') ? process.argv[process.argv.indexOf('--json') + 1] : null;
// --cases <file>: also write every case outcome {suite,id,outcome,note} (for per-case diffs between vector copies)
const casesOut = process.argv.includes('--cases') ? process.argv[process.argv.indexOf('--cases') + 1] : null;
const cases = [];
const H = (s) => Buffer.from(s || '', 'hex');
const load = (rel) => JSON.parse(fs.readFileSync(path.join(root, rel), 'utf8'));
const suites = {};
function rec(suite, outcome, id, note = '') {
  const s = (suites[suite] ||= { pass: 0, fail: 0, skip: 0, failures: [], skips: {}, notes: {} });
  s[outcome] += 1;
  if (casesOut) cases.push({ suite, id, outcome, note });
  if (outcome === 'fail' && s.failures.length < 40) s.failures.push(`${id}: ${note}`);
  if (outcome === 'skip') s.skips[note] = (s.skips[note] || 0) + 1;
  if (outcome === 'pass' && note) s.notes[note] = (s.notes[note] || 0) + 1;
}

// ---- minimal DER for PKCS#8 import of EXPANDED ML-KEM / ML-DSA private keys -------------------------
const derLen = (n) => (n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]));
const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
const OID = { 'ML-KEM-768': '0609608648016503040402', 'ML-DSA-65': '0609608648016503040312' };
function pkcs8Expanded(alg, expanded) {
  const algId = tlv(0x30, H(OID[alg]));
  return tlv(0x30, Buffer.concat([H('020100'), algId, tlv(0x04, tlv(0x04, expanded))]));
}
const kemPrivFromExpanded = (dk) => crypto.createPrivateKey({ key: pkcs8Expanded('ML-KEM-768', dk), format: 'der', type: 'pkcs8' });
const dsaPrivFromExpanded = (sk) => crypto.createPrivateKey({ key: pkcs8Expanded('ML-DSA-65', sk), format: 'der', type: 'pkcs8' });
const rawPub = (type, b) => crypto.createPublicKey({ key: b, format: 'raw-public', asymmetricKeyType: type });
const seedPriv = (type, b) => crypto.createPrivateKey({ key: b, format: 'raw-seed', asymmetricKeyType: type });

// =============================================================== NIST ACVP (usnistgov/ACVP-Server)
function acvpMlkem() {
  const kg = load('acvp/ML-KEM-keyGen-FIPS203.json');
  for (const g of kg.testGroups) for (const t of g.tests) {
    const id = `keyGen tg${g.tgId} tc${t.tcId}`;
    if (g.parameterSet !== 'ML-KEM-768') { rec('ACVP ML-KEM keyGen', 'skip', id, 'parameter set not used by Armor'); continue; }
    try {
      const priv = seedPriv('ml-kem-768', Buffer.concat([H(t.d), H(t.z)]));
      const ek = crypto.createPublicKey(priv).export({ format: 'raw-public' });
      if (!ek.equals(H(t.ek))) { rec('ACVP ML-KEM keyGen', 'fail', id, 'ek mismatch'); continue; }
      // dk equality: decapsulation with the vector dk and with the seed-derived key must agree on a fresh ct
      const { ciphertext, sharedKey } = crypto.encapsulate(crypto.createPublicKey(priv));
      const k2 = crypto.decapsulate(kemPrivFromExpanded(H(t.dk)), ciphertext);
      rec('ACVP ML-KEM keyGen', k2.equals(sharedKey) ? 'pass' : 'fail', id, k2.equals(sharedKey) ? '' : 'dk behaviour mismatch');
    } catch (e) { rec('ACVP ML-KEM keyGen', 'fail', id, e.message); }
  }
  const ed = load('acvp/ML-KEM-encapDecap-FIPS203.json');
  for (const g of ed.testGroups) for (const t of g.tests) {
    const id = `${g.function} tg${g.tgId} tc${t.tcId}`;
    const suite = `ACVP ML-KEM ${g.function}`;
    if (g.parameterSet !== 'ML-KEM-768') { rec(suite, 'skip', id, 'parameter set not used by Armor'); continue; }
    try {
      if (g.function === 'encapsulation') {
        // node:crypto has no API to inject the encapsulation randomness m, so (c,K) cannot be reproduced
        // deterministically. What IS checked: decapsulate(dk, c_expected) == K_expected, and ek imports.
        rawPub('ml-kem-768', H(t.ek));
        const k = crypto.decapsulate(kemPrivFromExpanded(H(t.dk)), H(t.c));
        rec(suite, k.equals(H(t.k)) ? 'pass' : 'fail', id, k.equals(H(t.k)) ? 'decap-of-expected-ct only (encap randomness not injectable)' : 'K mismatch');
      } else if (g.function === 'decapsulation') {
        const k = crypto.decapsulate(kemPrivFromExpanded(H(t.dk)), H(t.c));
        rec(suite, k.equals(H(t.k)) ? 'pass' : 'fail', id, k.equals(H(t.k)) ? `reason=${t.reason}` : `K mismatch (${t.reason})`);
      } else if (g.function === 'encapsulationKeyCheck') {
        let ok; try { rawPub('ml-kem-768', H(t.ek)); crypto.encapsulate(rawPub('ml-kem-768', H(t.ek))); ok = true; } catch { ok = false; }
        rec(suite, ok === t.testPassed ? 'pass' : 'fail', id, ok === t.testPassed ? `expected ${t.testPassed} (${t.reason})` : `got ${ok}, expected ${t.testPassed} (${t.reason})`);
      } else if (g.function === 'decapsulationKeyCheck') {
        let ok; try { kemPrivFromExpanded(H(t.dk)); ok = true; } catch { ok = false; }
        rec(suite, ok === t.testPassed ? 'pass' : 'fail', id, ok === t.testPassed ? `expected ${t.testPassed} (${t.reason})` : `got ${ok}, expected ${t.testPassed} (${t.reason})`);
      }
    } catch (e) { rec(suite, 'fail', id, e.message); }
  }
}

function acvpMldsa() {
  const kg = load('acvp/ML-DSA-keyGen-FIPS204.json');
  for (const g of kg.testGroups) for (const t of g.tests) {
    const id = `keyGen tg${g.tgId} tc${t.tcId}`;
    if (g.parameterSet !== 'ML-DSA-65') { rec('ACVP ML-DSA keyGen', 'skip', id, 'parameter set not used by Armor'); continue; }
    try {
      const priv = seedPriv('ml-dsa-65', H(t.seed));
      const pk = crypto.createPublicKey(priv).export({ format: 'raw-public' });
      if (!pk.equals(H(t.pk))) { rec('ACVP ML-DSA keyGen', 'fail', id, 'pk mismatch'); continue; }
      // sk equality checked behaviourally: a signature made with the vector's expanded sk verifies under pk
      const m = crypto.randomBytes(33);
      const sig = crypto.sign(null, m, dsaPrivFromExpanded(H(t.sk)));
      rec('ACVP ML-DSA keyGen', crypto.verify(null, m, rawPub('ml-dsa-65', pk), sig) ? 'pass' : 'fail', id);
    } catch (e) { rec('ACVP ML-DSA keyGen', 'fail', id, e.message); }
  }
  const sg = load('acvp/ML-DSA-sigGen-FIPS204.json');
  for (const g of sg.testGroups) for (const t of g.tests) {
    const id = `sigGen tg${g.tgId} tc${t.tcId}`;
    const suite = 'ACVP ML-DSA sigGen';
    if (g.parameterSet !== 'ML-DSA-65') { rec(suite, 'skip', id, 'parameter set not used by Armor'); continue; }
    if (g.signatureInterface !== 'external' || g.preHash !== 'pure') { rec(suite, 'skip', id, `interface ${g.signatureInterface}/${g.preHash}${g.externalMu ? '/externalMu' : ''} not reachable via node:crypto and not used by Armor`); continue; }
    try {
      const pub = rawPub('ml-dsa-65', H(t.pk));
      const ctx = H(t.context);
      const msg = H(t.message);
      // node:crypto signs hedged (fresh rnd) and cannot take rnd / deterministic mode -> exact signature bytes
      // cannot be reproduced. Checked instead: (1) the ACVP expected signature verifies, (2) a node signature
      // made with the vector's expanded sk + context verifies, (3) it does NOT verify under a different context.
      const okExpected = crypto.verify(null, msg, { key: pub, context: ctx }, H(t.signature));
      const mine = crypto.sign(null, msg, { key: dsaPrivFromExpanded(H(t.sk)), context: ctx });
      const okMine = crypto.verify(null, msg, { key: pub, context: ctx }, mine);
      const badCtx = ctx.length ? Buffer.from(ctx) : Buffer.from([1]); if (ctx.length) badCtx[0] ^= 1; // run-1 appended a byte -> 256-byte ctx (harness bug)
      const wrongCtx = crypto.verify(null, msg, { key: pub, context: badCtx }, mine);
      const pass = okExpected && okMine && !wrongCtx;
      rec(suite, pass ? 'pass' : 'fail', id, pass ? `deterministic=${g.deterministic}: expected-sig verifies + own-sig verifies (exact bytes not reproducible)` : `okExpected=${okExpected} okMine=${okMine} wrongCtx=${wrongCtx}`);
    } catch (e) { rec(suite, 'fail', id, e.message); }
  }
  const sv = load('acvp/ML-DSA-sigVer-FIPS204.json');
  for (const g of sv.testGroups) for (const t of g.tests) {
    const id = `sigVer tg${g.tgId} tc${t.tcId}`;
    const suite = 'ACVP ML-DSA sigVer';
    if (g.parameterSet !== 'ML-DSA-65') { rec(suite, 'skip', id, 'parameter set not used by Armor'); continue; }
    if (g.signatureInterface !== 'external' || g.preHash !== 'pure') { rec(suite, 'skip', id, `interface ${g.signatureInterface}/${g.preHash} not reachable via node:crypto and not used by Armor`); continue; }
    let ok;
    try { ok = crypto.verify(null, H(t.message), { key: rawPub('ml-dsa-65', H(t.pk)), context: H(t.context) }, H(t.signature)); } catch { ok = false; }
    rec(suite, ok === t.testPassed ? 'pass' : 'fail', id, ok === t.testPassed ? `expected ${t.testPassed}${t.reason ? ` (${t.reason})` : ''}` : `got ${ok} expected ${t.testPassed} (${t.reason})`);
  }
}

// =============================================================== Wycheproof (C2SP/wycheproof)
function verdict(suite, id, ok, result, flags) {
  if (result === 'valid') rec(suite, ok ? 'pass' : 'fail', id, ok ? '' : 'valid vector rejected');
  else if (result === 'invalid') rec(suite, ok ? 'fail' : 'pass', id, ok ? `invalid vector ACCEPTED flags=${flags}` : '');
  else rec(suite, 'pass', id, `acceptable -> ${ok ? 'accepted' : 'rejected'} flags=${flags}`);
}

function wyChacha() {
  const j = load('wycheproof/chacha20_poly1305_test.json');
  for (const g of j.testGroups) for (const t of g.tests) {
    const id = `tc${t.tcId}`; const suite = 'Wycheproof ChaCha20-Poly1305';
    let ok = false;
    try {
      // the exact calls refit-net.mjs/armor.mjs make: createDecipheriv('chacha20-poly1305', key, nonce, {authTagLength:16})
      const d = crypto.createDecipheriv('chacha20-poly1305', H(t.key), H(t.iv), { authTagLength: 16 });
      if (t.aad) d.setAAD(H(t.aad), { plaintextLength: H(t.ct).length });
      d.setAuthTag(H(t.tag));
      const pt = Buffer.concat([d.update(H(t.ct)), d.final()]);
      ok = pt.equals(H(t.msg));
      if (ok && t.result === 'valid') { // also the seal direction
        const c = crypto.createCipheriv('chacha20-poly1305', H(t.key), H(t.iv), { authTagLength: 16 });
        if (t.aad) c.setAAD(H(t.aad), { plaintextLength: H(t.msg).length });
        const ct = Buffer.concat([c.update(H(t.msg)), c.final()]);
        ok = ct.equals(H(t.ct)) && c.getAuthTag().equals(H(t.tag));
      }
    } catch { ok = false; }
    verdict(suite, id, ok, t.result, t.flags);
  }
}

function wyX25519() {
  const j = load('wycheproof/x25519_test.json');
  for (const g of j.testGroups) for (const t of g.tests) {
    const id = `tc${t.tcId}`; const suite = 'Wycheproof X25519';
    let ok = false;
    try {
      // Armor imports X25519 keys as JWK {kty:'OKP',crv:'X25519',x[,d]} then crypto.diffieHellman
      const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: H(t.public).toString('base64url') }, format: 'jwk' });
      const privRaw = H(t.private);
      const priv = crypto.createPrivateKey({ key: privRaw, format: 'raw-private', asymmetricKeyType: 'x25519' });
      const s = crypto.diffieHellman({ privateKey: priv, publicKey: pub });
      ok = s.equals(H(t.shared));
    } catch { ok = false; }
    verdict(suite, id, ok, t.result, t.flags.join('|'));
  }
}

function wyEd25519() {
  const j = load('wycheproof/ed25519_test.json');
  for (const g of j.testGroups) {
    let pub = null;
    try { pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: H(g.publicKey.pk).toString('base64url') }, format: 'jwk' }); } catch {}
    for (const t of g.tests) {
      const id = `tg${g.source?.name === 'google-wycheproof' ? 'w' : 'p'} tc${t.tcId}`; const suite = 'Wycheproof Ed25519';
      let ok = false;
      try { ok = !!pub && crypto.verify(null, H(t.msg), pub, H(t.sig)); } catch { ok = false; }
      verdict(suite, id, ok, t.result, t.flags.join('|'));
    }
  }
}

function wyHkdf() {
  const j = load('wycheproof/hkdf_sha256_test.json');
  for (const g of j.testGroups) for (const t of g.tests) {
    const id = `tc${t.tcId}`; const suite = 'Wycheproof HKDF-SHA256';
    let ok = false;
    try { ok = Buffer.from(crypto.hkdfSync('sha256', H(t.ikm), H(t.salt), H(t.info), t.size)).equals(H(t.okm)); } catch (e) { ok = false; if (t.result === 'valid' && H(t.info).length > 1024) { rec(suite, 'skip', id, 'node hkdfSync caps info at 1024 bytes (Armor always passes 32-byte SHA-256(transcript) or short labels)'); continue; } }
    verdict(suite, id, ok, t.result, t.flags.join('|'));
  }
}

function wyMlkem() {
  const j = load('wycheproof/mlkem_768_test.json');
  for (const g of j.testGroups) for (const t of g.tests) {
    const id = `tc${t.tcId}`; const suite = 'Wycheproof ML-KEM-768';
    let ok = false;
    try {
      const priv = seedPriv('ml-kem-768', H(t.seed));
      const ek = crypto.createPublicKey(priv).export({ format: 'raw-public' });
      if (t.ek && !ek.equals(H(t.ek))) ok = false;
      else { const K = crypto.decapsulate(priv, H(t.c)); ok = K.equals(H(t.K)); }
    } catch { ok = false; }
    verdict(suite, id, ok, t.result, t.flags.join('|'));
  }
}

function wyMldsa() {
  const j = load('wycheproof/mldsa_65_verify_test.json');
  for (const g of j.testGroups) {
    let pub = null; try { pub = rawPub('ml-dsa-65', H(g.publicKey)); } catch {}
    for (const t of g.tests) {
      const id = `tc${t.tcId}`; const suite = 'Wycheproof ML-DSA-65 verify';
      let ok = false;
      try { ok = !!pub && crypto.verify(null, H(t.msg), t.ctx !== undefined ? { key: pub, context: H(t.ctx) } : pub, H(t.sig)); } catch { ok = false; }
      verdict(suite, id, ok, t.result, t.flags.join('|'));
    }
  }
}


function wyAesGcm() {
  const j = load('wycheproof/aes_gcm_test.json');
  for (const g of j.testGroups) for (const t of g.tests) {
    const id = `tc${t.tcId}`; const suite = 'Wycheproof AES-256-GCM';
    if (g.keySize !== 256) { rec(suite, 'skip', id, 'key size not used by Armor (vault uses AES-256-GCM)'); continue; }
    if (g.ivSize !== 96 || g.tagSize !== 128) { rec(suite, 'skip', id, `iv ${g.ivSize}/tag ${g.tagSize}: vault always uses 96-bit nonce + 128-bit tag and rejects others before decrypt`); continue; }
    let ok = false;
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', H(t.key), H(t.iv), { authTagLength: 16 });
      d.setAAD(H(t.aad), { plaintextLength: H(t.ct).length });
      d.setAuthTag(H(t.tag));
      ok = Buffer.concat([d.update(H(t.ct)), d.final()]).equals(H(t.msg));
    } catch { ok = false; }
    verdict(suite, id, ok, t.result, t.flags.join('|'));
  }
}
function wyHmac() {
  const j = load('wycheproof/hmac_sha256_test.json');
  for (const g of j.testGroups) for (const t of g.tests) {
    const id = `tc${t.tcId}`; const suite = 'Wycheproof HMAC-SHA256';
    let ok = false;
    try { const full = crypto.createHmac('sha256', H(t.key)).update(H(t.msg)).digest(); ok = full.subarray(0, g.tagSize / 8).equals(H(t.tag)); } catch { ok = false; }
    verdict(suite, id, ok, t.result, t.flags.join('|'));
  }
}

// =============================================================== RFC known-answer tests
function rfc() {
  const S = 'RFC KATs';
  // RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305
  {
    const c = crypto.createCipheriv('chacha20-poly1305', H('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'), H('070000004041424344454647'), { authTagLength: 16 });
    const pt = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    c.setAAD(H('50515253c0c1c2c3c4c5c6c7'), { plaintextLength: pt.length });
    const ct = Buffer.concat([c.update(pt), c.final()]);
    const ok = c.getAuthTag().toString('hex') === '1ae10b594f09e26a7e902ecbd0600691' && ct.subarray(0, 16).toString('hex') === 'd31a8d34648e60db7b86afbc53ef7ec2';
    rec(S, ok ? 'pass' : 'fail', 'RFC8439 2.8.2', ok ? '' : `tag=${c.getAuthTag().toString('hex')} ct0=${ct.subarray(0, 16).toString('hex')}`);
  }
  // RFC 5869 A.1 and A.3
  for (const [name, ikm, salt, info, L, okm] of [
    ['RFC5869 A.1', '0b'.repeat(22), '000102030405060708090a0b0c', 'f0f1f2f3f4f5f6f7f8f9', 42, '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'],
    ['RFC5869 A.3', '0b'.repeat(22), '', '', 42, '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8'],
  ]) {
    const got = Buffer.from(crypto.hkdfSync('sha256', H(ikm), H(salt), H(info), L)).toString('hex');
    rec(S, got === okm ? 'pass' : 'fail', name, got === okm ? '' : got);
  }
  // RFC 7748 §6.1 X25519 Diffie-Hellman
  {
    const mk = (d) => crypto.createPrivateKey({ key: H(d), format: 'raw-private', asymmetricKeyType: 'x25519' });
    const a = mk('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'), b = mk('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
    const apub = crypto.createPublicKey(a).export({ format: 'raw-public' }).toString('hex');
    const bpub = crypto.createPublicKey(b).export({ format: 'raw-public' }).toString('hex');
    const s1 = crypto.diffieHellman({ privateKey: a, publicKey: crypto.createPublicKey(b) }).toString('hex');
    const s2 = crypto.diffieHellman({ privateKey: b, publicKey: crypto.createPublicKey(a) }).toString('hex');
    const ok = apub === '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a' && bpub === 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'
      && s1 === s2 && s1 === '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
    rec(S, ok ? 'pass' : 'fail', 'RFC7748 6.1', ok ? '' : `${apub} ${bpub} ${s1} ${s2}`);
  }
  // RFC 8032 §7.1 TEST 1 and TEST 2 (Ed25519, deterministic -> exact signature)
  for (const [name, sk, pk, msg, sig] of [
    ['RFC8032 7.1 TEST 1', '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', '', 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'],
    ['RFC8032 7.1 TEST 2', '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb', '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '72', '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'],
  ]) {
    const priv = crypto.createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', d: H(sk).toString('base64url'), x: H(pk).toString('base64url') }, format: 'jwk' });
    const got = crypto.sign(null, H(msg), priv).toString('hex');
    const pubOk = crypto.createPublicKey(priv).export({ format: 'jwk' }).x === H(pk).toString('base64url');
    rec(S, got === sig && pubOk ? 'pass' : 'fail', name, got === sig ? '' : got);
  }
  // RFC 9106 Argon2id §5.3 test vector (secret+ad variant is not exposed the same way in all APIs: node supports secret/associatedData)
  {
    try {
      const tag = crypto.argon2Sync('argon2id', { message: Buffer.alloc(32, 1), nonce: Buffer.alloc(16, 2), secret: Buffer.alloc(8, 3), associatedData: Buffer.alloc(12, 4), parallelism: 4, tagLength: 32, memory: 32, passes: 3 });
      const ok = Buffer.from(tag).toString('hex') === '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659';
      rec(S, ok ? 'pass' : 'fail', 'RFC9106 5.3 Argon2id', ok ? '' : Buffer.from(tag).toString('hex'));
    } catch (e) { rec(S, 'fail', 'RFC9106 5.3 Argon2id', e.message); }
  }
}

const runs = [['ACVP ML-KEM', acvpMlkem], ['ACVP ML-DSA', acvpMldsa], ['Wycheproof ChaCha20-Poly1305', wyChacha], ['Wycheproof X25519', wyX25519], ['Wycheproof Ed25519', wyEd25519], ['Wycheproof HKDF', wyHkdf], ['Wycheproof ML-KEM', wyMlkem], ['Wycheproof ML-DSA', wyMldsa], ['Wycheproof AES-GCM', wyAesGcm], ['Wycheproof HMAC', wyHmac], ['RFC', rfc]];
for (const [n, f] of runs) { try { f(); } catch (e) { rec(n, 'fail', 'suite-crash', e.stack.split('\n').slice(0, 2).join(' ')); } }
const env = { node: process.version, openssl: process.versions.openssl, platform: `${process.platform}-${process.arch}`, at: new Date().toISOString() };
let tp = 0, tf = 0, ts = 0;
console.log(`env ${JSON.stringify(env)}`);
for (const [n, s] of Object.entries(suites)) {
  tp += s.pass; tf += s.fail; ts += s.skip;
  console.log(`${s.fail ? 'FAIL' : 'ok  '} ${n.padEnd(40)} pass=${s.pass} fail=${s.fail} skip=${s.skip}`);
  for (const f of s.failures) console.log(`       fail: ${f}`);
  for (const [k, v] of Object.entries(s.skips)) console.log(`       skip x${v}: ${k}`);
  for (const [k, v] of Object.entries(s.notes)) console.log(`       note x${v}: ${k}`);
}
console.log(`TOTAL pass=${tp} fail=${tf} skip=${ts}`);
if (casesOut) fs.writeFileSync(casesOut, JSON.stringify({ env, cases }, null, 1));
if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify({ env, suites, total: { pass: tp, fail: tf, skip: ts } }, null, 2));
process.exit(tf ? 1 : 0);
