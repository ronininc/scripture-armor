// Probe 2: fix expanded-PKCS8 algId wrapping; scan ALL ML-DSA-65 sigVer triples
// through Node verify to find what actually verifies at this boundary.
import fs from 'node:fs';
import crypto from 'node:crypto';

const V = (n) => JSON.parse(fs.readFileSync(new URL(`../vectors/${n}.internalProjection.json`, import.meta.url), 'utf8'));
const hex = (s) => Buffer.from(s, 'hex');
const DSA_SPKI_HEAD = hex('308207b2300b0609608648016503040312038207a100');
const KEM_SPKI_HEAD = hex('308204b2300b0609608648016503040402038204a100');
function derLen(n) { return n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]); }
function pkcs8Expanded(algSeqHex, expanded) {
  const inner = Buffer.concat([Buffer.from([0x04]), derLen(expanded.length), expanded]);
  const body = Buffer.concat([hex('020100'), hex(algSeqHex), Buffer.from([0x04]), derLen(inner.length), inner]);
  return Buffer.concat([Buffer.from([0x30]), derLen(body.length), body]);
}
const out = {};

// (b2) ML-KEM decaps with expanded dk, fixed algId SEQ
{
  const ed = V('ML-KEM-encapDecap-FIPS203');
  const t = ed.testGroups.find(g => g.parameterSet === 'ML-KEM-768' && g.function === 'decapsulation').tests[0];
  try {
    const priv = crypto.createPrivateKey({ key: pkcs8Expanded('300b0609608648016503040402', hex(t.dk)), format: 'der', type: 'pkcs8' });
    const ek = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(KEM_SPKI_HEAD.length);
    const ss = crypto.decapsulate(priv, hex(t.c));
    out.kemDecaps_expandedImport = { ok: true, ekMatch: ek.equals(hex(t.ek)), ssMatch: ss.equals(hex(t.k)) };
  } catch (e) { out.kemDecaps_expandedImport = { ok: false, err: e.message }; }
}
// (d2) ML-DSA expanded sk import, fixed algId SEQ
{
  const sg = V('ML-DSA-sigGen-FIPS204');
  const t = sg.testGroups.find(g => g.tgId === 10).tests[0];
  try {
    const priv = crypto.createPrivateKey({ key: pkcs8Expanded('300b0609608648016503040312', hex(t.sk)), format: 'der', type: 'pkcs8' });
    const pk = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(DSA_SPKI_HEAD.length);
    out.dsaExpandedSkImport = { ok: true, pkMatch: pk.equals(hex(t.pk)) };
    // and sign with it, verify with vector pk
    const msg = Buffer.from('probe');
    const sig = crypto.sign(null, msg, priv);
    const pub = crypto.createPublicKey({ key: Buffer.concat([DSA_SPKI_HEAD, hex(t.pk)]), format: 'der', type: 'spki' });
    out.dsaExpandedSkImport.signVerify = crypto.verify(null, msg, pub, sig);
  } catch (e) { out.dsaExpandedSkImport = { ok: false, err: e.message }; }
}
// (e2) key splice integrity: import vector pk (sigVer tg10 test 1), re-export, compare
{
  const sv = V('ML-DSA-sigVer-FIPS204');
  const t = sv.testGroups.find(g => g.tgId === 10).tests[0];
  const der = Buffer.concat([DSA_SPKI_HEAD, hex(t.pk)]);
  const pub = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  out.pkSpliceRoundTrip = pub.export({ format: 'der', type: 'spki' }).equals(der);
}
// (e3) scan every ML-DSA-65 sigVer triple through crypto.verify(null,...)
{
  const sv = V('ML-DSA-sigVer-FIPS204');
  const pub = (pkHex) => crypto.createPublicKey({ key: Buffer.concat([DSA_SPKI_HEAD, hex(pkHex)]), format: 'der', type: 'spki' });
  const scan = {};
  for (const g of sv.testGroups.filter(g => g.parameterSet === 'ML-DSA-65')) {
    let verTrue = 0, agree = 0, total = 0;
    for (const t of g.tests) {
      if (!t.message) continue; // externalMu groups carry mu, not message
      total++;
      let v = null; try { v = crypto.verify(null, hex(t.message), pub(t.pk), hex(t.signature)); } catch { v = 'ERR'; }
      if (v === true) verTrue++;
      if (v === t.testPassed) agree++;
    }
    scan[`tg${g.tgId}`] = { iface: g.signatureInterface, preHash: g.preHash, extMu: g.externalMu, total, verifiedTrue: verTrue, agreeWithTestPassed: agree };
  }
  out.sigVerScan65 = scan;
}
// (e4) scan ML-DSA-65 sigGen expected signatures through verify (message-based groups only)
{
  const sg = V('ML-DSA-sigGen-FIPS204');
  const pub = (pkHex) => crypto.createPublicKey({ key: Buffer.concat([DSA_SPKI_HEAD, hex(pkHex)]), format: 'der', type: 'spki' });
  const scan = {};
  for (const g of sg.testGroups.filter(g => g.parameterSet === 'ML-DSA-65')) {
    let verTrue = 0, total = 0;
    for (const t of g.tests) {
      if (!t.message) continue;
      total++;
      let v = null; try { v = crypto.verify(null, hex(t.message), pub(t.pk), hex(t.signature)); } catch { v = 'ERR'; }
      if (v === true) verTrue++;
    }
    scan[`tg${g.tgId}`] = { det: g.deterministic, iface: g.signatureInterface, preHash: g.preHash, extMu: g.externalMu, total, verifiedTrue: verTrue };
  }
  out.sigGenExpectedSigScan65 = scan;
}
console.log(JSON.stringify(out, null, 2));
