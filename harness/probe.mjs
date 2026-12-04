// Probe: determine what is gradeable at the Node/OpenSSL boundary armor.mjs uses.
import fs from 'node:fs';
import crypto from 'node:crypto';

const V = (n) => JSON.parse(fs.readFileSync(new URL(`../vectors/${n}.internalProjection.json`, import.meta.url), 'utf8'));
const hex = (s) => Buffer.from(s, 'hex');

// DER templates measured from Node 24 exports (this run).
// ML-KEM-768 SPKI head (22B) / PKCS8 seed-form: 3054020100 300b0609608648016503040402 0442 8040 || seed64
const KEM_SPKI_HEAD = hex('308204b2300b0609608648016503040402038204a100');
const KEM_PKCS8_SEED_PRE = hex('3054020100300b060960864801650304040204428040');
// expanded form: SEQ(0x82 len) 020100 algId OCTETSTRING(0x82 len){ OCTETSTRING(0x82 len) expanded }
function derLen(n) { return n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]); }
function pkcs8Expanded(algIdHex, expanded) {
  const inner = Buffer.concat([Buffer.from([0x04]), derLen(expanded.length), expanded]);
  const body = Buffer.concat([hex('020100'), hex(algIdHex), Buffer.from([0x04]), derLen(inner.length), inner]);
  return Buffer.concat([Buffer.from([0x30]), derLen(body.length), body]);
}
const KEM_ALG = '0609608648016503040402';
const DSA_ALG = '0609608648016503040312';
const DSA_SPKI_HEAD = hex('308207b2300b0609608648016503040312038207a100');
const DSA_PKCS8_SEED_PRE = hex('3034020100300b060960864801650304031204228020');

const out = {};

// (a) ML-KEM-768 keyGen: seed d||z -> PKCS8 -> export ek, compare to vector ek
{
  const kg = V('ML-KEM-keyGen-FIPS203');
  const t = kg.testGroups.find(g => g.parameterSet === 'ML-KEM-768').tests[0];
  const seed = Buffer.concat([hex(t.d), hex(t.z)]);
  const priv = crypto.createPrivateKey({ key: Buffer.concat([KEM_PKCS8_SEED_PRE, seed]), format: 'der', type: 'pkcs8' });
  const ek = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(KEM_SPKI_HEAD.length);
  out.kemKeyGen_seedSplice_ekMatch = ek.equals(hex(t.ek));
}
// (b) ML-KEM-768 decaps with EXPANDED dk from the vector
{
  const ed = V('ML-KEM-encapDecap-FIPS203');
  const t = ed.testGroups.find(g => g.parameterSet === 'ML-KEM-768' && g.function === 'decapsulation').tests[0];
  try {
    const priv = crypto.createPrivateKey({ key: pkcs8Expanded(KEM_ALG, hex(t.dk)), format: 'der', type: 'pkcs8' });
    const pubEk = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(KEM_SPKI_HEAD.length);
    const ss = crypto.decapsulate(priv, hex(t.c));
    out.kemDecaps_expandedImport = { ok: true, ekMatch: pubEk.equals(hex(t.ek)), ssMatch: ss.equals(hex(t.k)) };
  } catch (e) { out.kemDecaps_expandedImport = { ok: false, err: e.message }; }
}
// (c) ML-DSA-65 keyGen: seed -> PKCS8 -> export pk compare
{
  const kg = V('ML-DSA-keyGen-FIPS204');
  const t = kg.testGroups.find(g => g.parameterSet === 'ML-DSA-65').tests[0];
  const priv = crypto.createPrivateKey({ key: Buffer.concat([DSA_PKCS8_SEED_PRE, hex(t.seed)]), format: 'der', type: 'pkcs8' });
  const pk = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(DSA_SPKI_HEAD.length);
  out.dsaKeyGen_seedSplice_pkMatch = pk.equals(hex(t.pk));
}
// (d) ML-DSA-65 expanded sk import (from sigGen file, which carries sk but no seed)
{
  const sg = V('ML-DSA-sigGen-FIPS204');
  const t = sg.testGroups.find(g => g.tgId === 10).tests[0];
  try {
    const priv = crypto.createPrivateKey({ key: pkcs8Expanded(DSA_ALG, hex(t.sk)), format: 'der', type: 'pkcs8' });
    const pk = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(DSA_SPKI_HEAD.length);
    out.dsaExpandedSkImport = { ok: true, pkMatch: pk.equals(hex(t.pk)) };
  } catch (e) { out.dsaExpandedSkImport = { ok: false, err: e.message }; }
}
// (e) ML-DSA sigVer tg10 (internal, message, no ctx): one expected-true, one expected-false
{
  const sv = V('ML-DSA-sigVer-FIPS204');
  const g = sv.testGroups.find(g => g.tgId === 10);
  const pub = (pkHex) => crypto.createPublicKey({ key: Buffer.concat([DSA_SPKI_HEAD, hex(pkHex)]), format: 'der', type: 'spki' });
  const tT = g.tests.find(t => t.testPassed), tF = g.tests.find(t => !t.testPassed);
  out.dsaSigVer_tg10 = {
    trueCase: crypto.verify(null, hex(tT.message), pub(tT.pk), hex(tT.signature)),
    falseCase: crypto.verify(null, hex(tF.message), pub(tF.pk), hex(tF.signature)),
  };
}
// (f) ML-DSA sigVer tg3 (external, pure, ctx): a ctx=0 case if present; a ctx!=0 case (boundary expectation: Node verify uses empty ctx)
{
  const sv = V('ML-DSA-sigVer-FIPS204');
  const g = sv.testGroups.find(g => g.tgId === 3);
  const pub = (pkHex) => crypto.createPublicKey({ key: Buffer.concat([DSA_SPKI_HEAD, hex(pkHex)]), format: 'der', type: 'spki' });
  const t0 = g.tests.find(t => (t.context || '') === '' && t.testPassed);
  const tC = g.tests.find(t => (t.context || '').length > 0 && t.testPassed);
  out.dsaSigVer_tg3 = {
    ctx0_present: !!t0,
    ctx0_result: t0 ? crypto.verify(null, hex(t0.message), pub(t0.pk), hex(t0.signature)) : null,
    ctxNonEmpty_expectedTrue_result: tC ? crypto.verify(null, hex(tC.message), pub(tC.pk), hex(tC.signature)) : null,
  };
}
// (g) ML-DSA preHash (HashML-DSA) probe on tg4: try crypto.verify with mapped digest names
{
  const sv = V('ML-DSA-sigVer-FIPS204');
  const g = sv.testGroups.find(g => g.tgId === 4);
  const pub = (pkHex) => crypto.createPublicKey({ key: Buffer.concat([DSA_SPKI_HEAD, hex(pkHex)]), format: 'der', type: 'spki' });
  const map = { 'SHA2-256': 'sha256', 'SHA2-512': 'sha512', 'SHA2-384': 'sha384' };
  const t = g.tests.find(t => t.testPassed && map[t.hashAlg]);
  let res = null, err = null;
  if (t) { try { res = crypto.verify(map[t.hashAlg], hex(t.message), pub(t.pk), hex(t.signature)); } catch (e) { err = e.message; } }
  out.dsaPreHash_probe = { hashAlg: t?.hashAlg ?? null, result: res, err };
}
console.log(JSON.stringify(out, null, 2));
