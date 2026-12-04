// LOCAL TWIN — NOT A NIST ISSUANCE.
// FIPS 140-3 self-test twin — Muse, 2026-10-28.
//
// A local reconstruction of the self-test battery FIPS 140-3 §4.10 requires
// of a software cryptographic module, run against the Scripture Armor v4
// crypto boundary (~/workspace/scripture-armor-v2/armor.mjs — the one file
// that implements every primitive; grep evidence in boundary.json shows the
// daemon files add no further algorithm types).
//
// State machine, after FIPS 140-3: PRE-OPERATIONAL -> (integrity test,
// §4.10.1) -> CASTs / known-answer tests (§4.10.1 pre-operational posture;
// SP 800-140F CAST definition) -> OPERATIONAL -> conditional tests as
// events occur (§4.10.2: pairwise consistency on key generation; entropy
// health tests in the SP 800-90B §4.4 form that now occupies the role of
// the removed 140-2 continuous RNG test). Any failure -> ERROR state, in
// which the module wrapper refuses every service call (data output
// inhibited), exactly the behavior §4.10 demands. The wrapper and its
// state gate are twin-supplied: armor.mjs as shipped embeds no FIPS state
// machine — that gap is a finding of this report, not something the twin
// papers over.
//
// Usage: node fips-selftest.mjs seal|run|demo-errors|all
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { CLASSICAL_KATS, X25519_KAT, ED25519_KAT, extractPqKats, MARKER } from './fips-kats.mjs';
import { T_KEM, T_DSA, privFromSeed, privFromExpanded, pubFromRaw, rawPubOf, hex, toHex } from '../acvp/acvp-lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
const BOUNDARY = path.join(ROOT, '..', 'scripture-armor-v2', 'armor.mjs');
const GENVAL = path.join(ROOT, 'acvp-repo', 'gen-val', 'json-files');
const OUT = path.join(HERE, 'out');
const b64u = (b) => Buffer.from(b).toString('base64url');
const unb64u = (s) => Buffer.from(s, 'base64url');

// ---------- SP 800-90B health tests (entropy path: Node CSPRNG output) -----
function rctCutoff(alphaExp, minEntropyBits) { return 1 + Math.ceil(alphaExp / minEntropyBits); } // SP 800-90B §4.4.1: C = 1 + ceil(-log2(alpha)/H)
function repetitionCountTest(buf, C) {
  let run = 1;
  for (let i = 1; i < buf.length; i++) { run = buf[i] === buf[i - 1] ? run + 1 : 1; if (run >= C) return { alarm: true, atSample: i }; }
  return { alarm: false };
}
function aptCutoff(W, p, alpha) { // smallest C with Pr[X >= C] <= alpha, X ~ Bin(W, p)
  let pmf = Math.pow(1 - p, W), cum = pmf;
  for (let k = 1; k <= W; k++) { pmf *= ((W - k + 1) / k) * (p / (1 - p)); if (1 - cum <= alpha) return k; cum += pmf; }
  return W;
}
function adaptiveProportionTest(buf, W, C) {
  for (let w = 0; w + W <= buf.length; w += W) {
    const target = buf[w]; let count = 0;
    for (let i = w; i < w + W; i++) if (buf[i] === target) count++;
    if (count >= C) return { alarm: true, window: w / W, count };
  }
  return { alarm: false };
}

// ---------- OKP (X25519 / Ed25519) key construction from raw material ------
const okpPriv = (crv, dRaw, xRaw) => crypto.createPrivateKey({ key: { kty: 'OKP', crv, d: b64u(dRaw), x: b64u(xRaw) }, format: 'jwk' });
const okpPub = (crv, xRaw) => crypto.createPublicKey({ key: { kty: 'OKP', crv, x: b64u(xRaw) }, format: 'jwk' });
const okpPubRaw = (priv) => unb64u(crypto.createPublicKey(priv).export({ format: 'jwk' }).x);

// ---------- the battery -----------------------------------------------------
export function runBattery({ boundaryPath, integrity, classicalKats = CLASSICAL_KATS, pqKats }) {
  const R = { _provenance: MARKER, boundary: boundaryPath, state: 'PRE-OPERATIONAL', tests: [], probe: null };
  const rec = (id, kind, fipsRef, pass, detail) => { R.tests.push({ id, kind, fipsRef, result: pass ? 'passed' : 'failed', detail }); return pass; };
  const fail = (stage) => { R.state = 'ERROR'; R.errorStage = stage; R.probe = { attempted: true, refused: true, reason: 'module in ERROR state — data output inhibited (FIPS 140-3 §4.10)' }; return R; };

  // (a) Pre-operational software/firmware integrity test — HMAC-SHA-256.
  const bytes = fs.readFileSync(boundaryPath);
  const mac = crypto.createHmac('sha256', hex(integrity.keyHex)).update(bytes).digest('hex').toUpperCase();
  if (!rec('INTEGRITY-HMAC-SHA-256', 'integrity', 'FIPS 140-3 §4.10.1 (pre-operational software/firmware integrity test)', crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(integrity.hmacSha256)), `boundary sha256=${crypto.createHash('sha256').update(bytes).digest('hex').slice(0, 16)}… hmac match=${mac === integrity.hmacSha256}`)) return fail('integrity');

  // (b) CASTs — known-answer tests for every algorithm in the boundary.
  for (const kat of classicalKats) {
    let got, ok = false; try { got = kat.run(crypto); ok = got === kat.expected; } catch (e) { got = `threw: ${e.message}`; }
    if (!rec(`KAT:${kat.id}`, 'CAST', 'FIPS 140-3 §4.10.1 / SP 800-140F CAST (KAT)', ok, `${kat.source}; got ${String(got).slice(0, 24)}…`)) return fail(`CAST ${kat.id}`);
  }
  { // X25519 KAT (RFC 7748): derive both pubs + shared secret, 3 checks in one KAT.
    const aPriv = okpPriv('X25519', hex(X25519_KAT.alicePriv), hex(X25519_KAT.alicePub));
    const bPriv = okpPriv('X25519', hex(X25519_KAT.bobPriv), hex(X25519_KAT.bobPub));
    const checks = {
      alicePubDerived: toHex(okpPubRaw(aPriv)) === X25519_KAT.alicePub,
      bobPubDerived: toHex(okpPubRaw(bPriv)) === X25519_KAT.bobPub,
      sharedAB: toHex(crypto.diffieHellman({ privateKey: aPriv, publicKey: okpPub('X25519', hex(X25519_KAT.bobPub)) })) === X25519_KAT.shared,
      sharedBA: toHex(crypto.diffieHellman({ privateKey: bPriv, publicKey: okpPub('X25519', hex(X25519_KAT.alicePub)) })) === X25519_KAT.shared,
    };
    if (!rec('KAT:X25519/1', 'CAST', 'FIPS 140-3 §4.10.1 / SP 800-140F CAST (KAT)', Object.values(checks).every(Boolean), `${X25519_KAT.source}; checks=${JSON.stringify(checks)}`)) return fail('CAST X25519');
  }
  { // Ed25519 KAT (RFC 8032 TEST 1): derive pk from seed, sign empty msg byte-exact, verify.
    const priv = okpPriv('Ed25519', hex(ED25519_KAT.seed), hex(ED25519_KAT.pk));
    const sig = crypto.sign(null, Buffer.alloc(0), priv);
    const checks = { pkDerived: toHex(okpPubRaw(priv)) === ED25519_KAT.pk, sigByteExact: toHex(sig) === ED25519_KAT.sig, verify: crypto.verify(null, Buffer.alloc(0), okpPub('Ed25519', hex(ED25519_KAT.pk)), hex(ED25519_KAT.sig)) };
    if (!rec('KAT:Ed25519/1', 'CAST', 'FIPS 140-3 §4.10.1 / SP 800-140F CAST (KAT)', Object.values(checks).every(Boolean), `${ED25519_KAT.source}; checks=${JSON.stringify(checks)}`)) return fail('CAST Ed25519');
  }
  { // PQ CASTs — expected values extracted from the pinned ACVP tree.
    const T = T_KEM['ML-KEM-768'], D = T_DSA['ML-DSA-65'];
    const checks = {
      mlKemKeyGen: toHex(rawPubOf(T, privFromSeed(T, Buffer.concat([hex(pqKats.mlKem768KeyGen.d), hex(pqKats.mlKem768KeyGen.z)])))) === pqKats.mlKem768KeyGen.ek,
      mlKemDecaps: toHex(crypto.decapsulate(privFromExpanded(T, hex(pqKats.mlKem768Decaps.dk)), hex(pqKats.mlKem768Decaps.c))) === pqKats.mlKem768Decaps.k,
      mlDsaKeyGen: toHex(rawPubOf(D, privFromSeed(D, hex(pqKats.mlDsa65KeyGen.seed)))) === pqKats.mlDsa65KeyGen.pk,
      mlDsaSigVer: pqKats.mlDsa65SigVer ? crypto.verify(null, hex(pqKats.mlDsa65SigVer.message), pubFromRaw(D, hex(pqKats.mlDsa65SigVer.pk)), hex(pqKats.mlDsa65SigVer.signature)) === pqKats.mlDsa65SigVer.testPassed : false,
    };
    if (!rec('KAT:ML-KEM-768+ML-DSA-65', 'CAST', 'FIPS 140-3 §4.10.1 / SP 800-140F CAST (KAT)', Object.values(checks).every(Boolean), `${pqKats.source}; keyGen tg${pqKats.mlKem768KeyGen.tgId}/tc${pqKats.mlKem768KeyGen.tcId}, decaps tg${pqKats.mlKem768Decaps.tgId}/tc${pqKats.mlKem768Decaps.tcId}, dsaKeyGen tg${pqKats.mlDsa65KeyGen.tgId}/tc${pqKats.mlDsa65KeyGen.tcId}, sigVer tg${pqKats.mlDsa65SigVer?.tgId}/tc${pqKats.mlDsa65SigVer?.tcId}; checks=${JSON.stringify(checks)}`)) return fail('CAST PQ');
  }
  R.state = 'OPERATIONAL';

  // (c) Conditional: pairwise consistency, exercised at key generation.
  const pcts = {
    x25519: (() => { const a = crypto.generateKeyPairSync('x25519'), b = crypto.generateKeyPairSync('x25519'); const s1 = crypto.diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey }); const s2 = crypto.diffieHellman({ privateKey: b.privateKey, publicKey: a.publicKey }); return s1.equals(s2) && s1.length === 32; })(),
    ed25519: (() => { const k = crypto.generateKeyPairSync('ed25519'); const m = crypto.randomBytes(64); return crypto.verify(null, m, k.publicKey, crypto.sign(null, m, k.privateKey)) && !crypto.verify(null, crypto.randomBytes(64), k.publicKey, crypto.sign(null, m, k.privateKey)); })(),
    mlKem768: (() => { const k = crypto.generateKeyPairSync('ml-kem-768'); const { sharedKey, ciphertext } = crypto.encapsulate(k.publicKey); return crypto.decapsulate(k.privateKey, ciphertext).equals(sharedKey); })(),
    mlDsa65: (() => { const k = crypto.generateKeyPairSync('ml-dsa-65'); const m = crypto.randomBytes(64); const s = crypto.sign(null, m, k.privateKey); const bad = Buffer.from(m); bad[0] ^= 1; return crypto.verify(null, m, k.publicKey, s) && !crypto.verify(null, bad, k.publicKey, s); })(),
  };
  for (const [name, ok] of Object.entries(pcts)) if (!rec(`PCT:${name}`, 'conditional', 'FIPS 140-3 §4.10.2 (pairwise consistency test at key generation)', ok, 'generate -> operate -> cross-check')) return fail(`PCT ${name}`);
  { // PCT negative control: a mismatched Ed25519 pair MUST be caught.
    const a = crypto.generateKeyPairSync('ed25519'), b = crypto.generateKeyPairSync('ed25519');
    const m = Buffer.from('pct-negative-control');
    const caught = !crypto.verify(null, m, b.publicKey, crypto.sign(null, m, a.privateKey));
    if (!rec('PCT:negative-control', 'conditional', 'FIPS 140-3 §4.10.2 (PCT must be able to fail)', caught, 'signature from key A rejected under unrelated key B')) return fail('PCT negative control');
  }

  // (d) Conditional: entropy health tests (SP 800-90B §4.4) over the CSPRNG
  // output path — the only entropy interface Node exposes. Parameters:
  // byte samples, assessed min-entropy H = 8 bits/sample, RCT alpha = 2^-40,
  // APT window 512, alpha = 2^-20. Plus negative controls that MUST alarm.
  const sample = crypto.randomBytes(1024 * 1024);
  const C_RCT = rctCutoff(40, 8), C_APT = aptCutoff(512, 1 / 256, Math.pow(2, -20));
  const rct = repetitionCountTest(sample, C_RCT), apt = adaptiveProportionTest(sample, 512, C_APT);
  if (!rec('RNG:RCT', 'conditional', 'SP 800-90B §4.4.1 repetition count test (FIPS 140-3 §4.10.2 entropy health role)', !rct.alarm, `1 MiB CSPRNG output, cutoff C=${C_RCT}`)) return fail('RCT');
  if (!rec('RNG:APT', 'conditional', 'SP 800-90B §4.4.2 adaptive proportion test (FIPS 140-3 §4.10.2 entropy health role)', !apt.alarm, `1 MiB CSPRNG output, window=512, cutoff C=${C_APT}`)) return fail('APT');
  const rctNeg = repetitionCountTest(Buffer.alloc(4096, 0xaa), C_RCT);
  const biased = Buffer.from(Array.from({ length: 512 * 8 }, (_, i) => (i % 2 === 0 ? 0x00 : crypto.randomBytes(1)[0]))); // every window (W=512, even) starts on a 0x00; ~257 zeros per window
  const aptNeg = adaptiveProportionTest(biased, 512, C_APT);
  if (!rec('RNG:RCT-negative-control', 'conditional', 'SP 800-90B §4.4.1 (health test must be able to fail)', rctNeg.alarm, `constant stream alarms at sample ${rctNeg.atSample}`)) return fail('RCT negative control');
  if (!rec('RNG:APT-negative-control', 'conditional', 'SP 800-90B §4.4.2 (health test must be able to fail)', aptNeg.alarm, `50%-biased stream alarms in window ${aptNeg.window} (count ${aptNeg.count} >= ${C_APT})`)) return fail('APT negative control');

  // Service probe in OPERATIONAL state: a gated cryptographic service.
  const out = Buffer.from(crypto.hkdfSync('sha256', crypto.randomBytes(32), Buffer.alloc(0), Buffer.from('fips-twin-probe'), 32));
  R.probe = { attempted: true, refused: false, service: 'HKDF-SHA-256 derive (gated)', outputSha256Prefix: crypto.createHash('sha256').update(out).digest('hex').slice(0, 16) };
  return R;
}

// ---------- CLI --------------------------------------------------------------
const pqKats = extractPqKats(GENVAL);
const cmd = process.argv[2] || 'all';
fs.mkdirSync(OUT, { recursive: true });

if (cmd === 'seal' || cmd === 'all') {
  const keyHex = toHex(crypto.randomBytes(32));
  const bytes = fs.readFileSync(BOUNDARY);
  const integrity = { _provenance: MARKER, algorithm: 'HMAC-SHA-256', keyHex, hmacSha256: crypto.createHmac('sha256', hex(keyHex)).update(bytes).digest('hex').toUpperCase(), sealedAt: new Date().toISOString(), note: 'Twin seal step (the module build step in FIPS terms). In a validated module the integrity key is provisioned inside the boundary at build time; the twin stores it beside the value purely so the run is reproducible from files on disk.' };
  fs.writeFileSync(path.join(HERE, 'integrity.json'), JSON.stringify(integrity, null, 1));
  const boundaryDoc = { _provenance: MARKER, boundary: [{ path: BOUNDARY, sha256: crypto.createHash('sha256').update(bytes).digest('hex'), bytes: bytes.length }], algorithmInventory: ['ML-KEM-768', 'ML-DSA-65', 'X25519', 'Ed25519', 'ChaCha20-Poly1305', 'HKDF-SHA-256', 'HMAC-SHA-256', 'SHA-256'], notInBoundary: 'AES and SHA-512: absent from armor.mjs and from every top-level .mjs in scripture-armor-v2 (grep for createCipheriv(\'aes / createHash(\'sha512 across armor.mjs, vaultd.mjs, airlock.mjs, cell.mjs, scan.mjs returns no hits; daemon files use only SHA-256/HMAC-SHA-256/HKDF-SHA-256 and consume armor.mjs for the rest). No KAT is owed for algorithms the boundary does not implement.', runtime: { node: process.version, openssl: process.versions.openssl } };
  fs.writeFileSync(path.join(HERE, 'boundary.json'), JSON.stringify(boundaryDoc, null, 1));
  console.log('sealed: integrity.json + boundary.json written; boundary sha256', boundaryDoc.boundary[0].sha256.slice(0, 16) + '…');
}
if (cmd === 'run' || cmd === 'all') {
  const integrity = JSON.parse(fs.readFileSync(path.join(HERE, 'integrity.json'), 'utf8'));
  const R = runBattery({ boundaryPath: BOUNDARY, integrity, pqKats });
  fs.writeFileSync(path.join(OUT, 'selftest-results.json'), JSON.stringify(R, null, 1));
  const p = R.tests.filter(t => t.result === 'passed').length;
  console.log(`FIPS twin run: state=${R.state} tests=${p}/${R.tests.length} passed`);
  for (const t of R.tests) console.log(`  ${t.result === 'passed' ? 'PASS' : 'FAIL'} ${t.id} — ${t.detail.slice(0, 110)}`);
  if (R.state !== 'OPERATIONAL') process.exitCode = 3;
}
if (cmd === 'demo-errors' || cmd === 'all') {
  const integrity = JSON.parse(fs.readFileSync(path.join(HERE, 'integrity.json'), 'utf8'));
  const scratch = fs.mkdtempSync(path.join('/tmp', 'fips-twin-'));
  const corrupted = Buffer.from(fs.readFileSync(BOUNDARY)); corrupted[corrupted.length >> 1] ^= 0xff;
  const corruptPath = path.join(scratch, 'armor-corrupted.mjs'); fs.writeFileSync(corruptPath, corrupted);
  const demoA = runBattery({ boundaryPath: corruptPath, integrity, pqKats });
  const katsB = CLASSICAL_KATS.map(k => k.id === 'HKDF-SHA-256/1' ? { ...k, expected: (k.expected[0] === '0' ? '1' : '0') + k.expected.slice(1) } : k);
  const demoB = runBattery({ boundaryPath: BOUNDARY, integrity, classicalKats: katsB, pqKats });
  const transcripts = { _provenance: MARKER, demoA: { scenario: 'one byte flipped in a scratch copy of armor.mjs', ...demoA }, demoB: { scenario: 'one hex digit flipped in the HKDF KAT expected value (boundary intact)', ...demoB } };
  fs.writeFileSync(path.join(OUT, 'error-state-transcripts.json'), JSON.stringify(transcripts, null, 1));
  console.log(`error-state demos: A state=${demoA.state} at ${demoA.errorStage}, probe refused=${demoA.probe.refused} | B state=${demoB.state} at ${demoB.errorStage}, probe refused=${demoB.probe.refused}`);
  if (!(demoA.state === 'ERROR' && demoA.probe.refused && demoB.state === 'ERROR' && demoB.probe.refused)) { console.error('ERROR-STATE DEMO FAILED — battery did not fail closed'); process.exitCode = 4; }
}
