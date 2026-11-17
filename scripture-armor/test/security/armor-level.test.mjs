// Security review 2026-11-17 — Armor-level cryptographic property tests.
// Every test asserts the SECURE behaviour. A failing test is a recorded defect (see
// SECURITY-TEST-REPORT-2026-11-17.md), not a harness problem, unless the report says otherwise.
// Synthetic in-memory identities and temp dirs only; no identity store, Keychain or network.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  generateIdentityRecord, identityFromRecord, sealPlaintext, parseScriptureFile, armorDecode, armorEncode,
  unsealFileKey, openSealedFile, verifyFrameSignature, frameSignData, FRAME_FIELDS_V4, commitFor, sha256Hex,
} from '../../armor.mjs';
import { Flow } from '../../refit-net.mjs';
import { sealCommitted, openCommitted } from '../../vault/primitives.mjs';
import { wrapSeHybrid, unwrapSeHybrid, softwareHybridKeys } from '../../vault/combiner.mjs';
import { entropyToWords, wordsToEntropy, WORDLIST } from '../../vault/recovery-words.mjs';
import { createDockProof } from '../../dock-proof.mjs';
import { sealGeneratedOutput } from '../../output-seal.mjs';
import { verifyReceipt, acceptRevocationList } from '../../firewall/trust.mjs';
import { createMockIssuer } from '../../firewall/test/mock-issuer.mjs';

const b64 = (b) => Buffer.from(b).toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64');
const newId = (l) => identityFromRecord(generateIdentityRecord(`TEST-ONLY ${l}`));
const peerOf = (id) => ({ seal_pub: id.seal_pub, sign_pub: id.sign_pub, kem_pub: id.kem_pub, mldsa_pub: id.mldsa_pub });
const SECRET = () => Buffer.from(`SYNTHETIC-SECRET-${crypto.randomBytes(12).toString('hex')}`);
function pkg(sender, rcpt, pt = SECRET()) { const { text } = sealPlaintext(pt, sender, peerOf(rcpt)); return { pt, text, ...parseScriptureFile(text) }; }
function openAll(rcpt, frame, body) { return openSealedFile(unsealFileKey(rcpt, frame), frame, armorDecode(body, unb64(frame.armor_seed))); }
function resign(frame, body, signer, { pq = true } = {}) {
  const f = { ...frame }; delete f.sig; delete f.sig_pq;
  const data = frameSignData(f, body);
  f.sig = b64(crypto.sign(null, data, signer.signPriv));
  if (pq) f.sig_pq = b64(crypto.sign(null, data, signer.mldsaPriv));
  return f;
}
const flip = (s, enc = 'base64', i = 3) => { const x = Buffer.from(s, enc); x[i % x.length] ^= 0x01; return x.toString(enc); };

// ------------------------------------------------------------------------- key generation validity
test('keygen: identities carry valid X25519/Ed25519/ML-KEM-768/ML-DSA-65 keys, correct sizes, fingerprints = SHA-256(raw pub), all distinct', () => {
  const seen = new Set();
  for (let i = 0; i < 25; i++) {
    const id = newId(`kg${i}`);
    assert.equal(id.sealPub.asymmetricKeyType, 'x25519'); assert.equal(id.signPub.asymmetricKeyType, 'ed25519');
    assert.equal(id.kemPub.asymmetricKeyType, 'ml-kem-768'); assert.equal(id.mldsaPub.asymmetricKeyType, 'ml-dsa-65');
    assert.equal(id.kemPub.export({ format: 'raw-public' }).length, 1184); assert.equal(id.mldsaPub.export({ format: 'raw-public' }).length, 1952);
    assert.equal(Buffer.from(id.seal_pub, 'base64url').length, 32); assert.equal(Buffer.from(id.sign_pub, 'base64url').length, 32);
    assert.equal(id.sealFp, sha256Hex(Buffer.from(id.seal_pub, 'base64url')));
    for (const k of [id.seal_pub, id.sign_pub, id.kem_pub, id.mldsa_pub]) { assert.ok(!seen.has(k)); seen.add(k); }
  }
});

// ------------------------------------------------------------------------- nonces
test('nonces: v4 packages use fresh random file/key nonces, ephemeral keys and KEM ciphertexts (2000 packages, no repeats)', () => {
  const a = newId('n-a'), r = newId('n-r');
  const seen = { file_nonce: new Set(), key_nonce: new Set(), eph_pub: new Set(), kem_ct: new Set(), armor_seed: new Set() };
  for (let i = 0; i < 2000; i++) {
    const { frame } = pkg(a, r, Buffer.from('same plaintext every time'));
    for (const k of Object.keys(seen)) { assert.ok(!seen[k].has(frame[k]), `${k} repeated`); seen[k].add(frame[k]); }
  }
});
test('nonces: same plaintext sealed twice gives unlinkable commitments (keyed, per-package file key)', () => {
  const a = newId('c-a'), r = newId('c-r'); const pt = Buffer.from('1234');
  assert.notEqual(pkg(a, r, pt).frame.commit, pkg(a, r, pt).frame.commit);
});
test('nonces: vault committing AEAD nonces are random 96-bit (5000 seals under one key, no repeats)', () => {
  const key = crypto.randomBytes(32); const s = new Set();
  for (let i = 0; i < 5000; i++) { const n = sealCommitted({ key, aad: Buffer.alloc(0), plaintext: Buffer.from('x') }).nonce; assert.ok(!s.has(n)); s.add(n); }
});
test('nonces: refit-net flow — the two directions must not reuse (key, nonce) [FINDING F-1 if this fails]', () => {
  const A = newId('fa'), B = newId('fb');
  const a = new Flow(A, B.signFp), b = new Flow(B, A.signFp);
  assert.ok(b.acceptHello(a.hello()).ok); assert.ok(a.acceptHello(b.hello()).ok);
  const p1 = Buffer.from('A->B confidential payload 0001'), p2 = Buffer.from('B->A confidential payload 0002');
  const f1 = a.send(p1).frame, f2 = b.send(p2).frame;
  assert.equal(b.receive(f1).ok, true); assert.equal(a.receive(f2).ok, true);
  const c1 = unb64(f1.body_b64), c2 = unb64(f2.body_b64);
  const x = Buffer.alloc(p1.length); for (let i = 0; i < p1.length; i++) x[i] = c1[i] ^ c2[i];
  const px = Buffer.alloc(p1.length); for (let i = 0; i < p1.length; i++) px[i] = p1[i] ^ p2[i];
  assert.notDeepEqual(x, px, 'ciphertext XOR equals plaintext XOR: both directions used the same ChaCha20 keystream (key+nonce reuse)');
});
test('refit-net flow: passive observer must not recover an echoed payload from the wire [FINDING F-1 impact]', () => {
  const A = newId('ea'), B = newId('eb');
  const a = new Flow(A, B.signFp), b = new Flow(B, A.signFp);
  b.acceptHello(a.hello()); a.acceptHello(b.hello());
  const secret = Buffer.from('SYNTHETIC-TEST-SECRET pin=4821 token=ab12cd34');
  const wire1 = a.send(secret).frame;                            // what armor-egress flowExchange sends
  const r = b.receive(wire1);
  const wire2 = b.send(Buffer.concat([Buffer.from('echo:'), r.plaintext])).frame; // what the shipped peer-server/proof harness answers
  const c1 = unb64(wire1.body_b64), c2 = unb64(wire2.body_b64);
  // observer knows only the two ciphertexts and the public reply prefix 'echo:'
  const rec = Buffer.alloc(secret.length); const pre = Buffer.from('echo:');
  for (let i = 0; i < secret.length; i++) rec[i] = c1[i] ^ c2[i] ^ (i < 5 ? pre[i] : rec[i - 5]);
  assert.notEqual(rec.toString(), secret.toString(), `observer recovered the plaintext: ${rec}`);
});
test('refit-net flow: the cleartext signed receipt must not be a plaintext-confirmation oracle [FINDING F-2 if this fails]', () => {
  const A = newId('ra'), B = newId('rb');
  const a = new Flow(A, B.signFp), b = new Flow(B, A.signFp);
  b.acceptHello(a.hello()); a.acceptHello(b.hello());
  const pin = String(crypto.randomInt(0, 10000)).padStart(4, '0');
  b.receive(a.send(Buffer.from(pin)).frame);
  const receipt = b.receipt(); // sent as plain NDJSON on the TCP connection (serveFlows)
  let found = null;
  for (let g = 0; g < 10000 && !found; g++) { const c = String(g).padStart(4, '0'); if (sha256Hex(Buffer.from(sha256Hex(Buffer.from(c)), 'hex')) === receipt.body.head) found = c; }
  assert.equal(found, null, `observer confirmed the 4-digit plaintext ${found} from receipt.body.head`);
});
test('refit-net flow: replay, reorder, injection, bit-flip and foreign frames kill the flow', () => {
  const A = newId('xa'), B = newId('xb');
  const mk = () => { const a = new Flow(A, B.signFp), b = new Flow(B, A.signFp); b.acceptHello(a.hello()); a.acceptHello(b.hello()); return { a, b }; };
  { const { a, b } = mk(); const f = a.send(Buffer.from('one')).frame; assert.ok(b.receive(f).ok); assert.equal(b.receive(f).ok, false); assert.match(b.dead, /counter/); }
  { const { a, b } = mk(); a.send(Buffer.from('one')); const f2 = a.send(Buffer.from('two')).frame; assert.equal(b.receive(f2).ok, false); }
  { const { a, b } = mk(); const f = a.send(Buffer.from('one')).frame; assert.equal(b.receive({ ...f, body_b64: flip(f.body_b64) }).ok, false); assert.match(b.dead, /aead/); }
  { const { b } = mk(); const { a: other } = mk(); const f = other.send(Buffer.from('x')).frame; assert.equal(b.receive(f).ok, false); }
  { const { a, b } = mk(); const f = a.send(Buffer.from('one')).frame; assert.equal(b.receive({ counter: 1, body_b64: unb64(f.body_b64).subarray(0, 10).toString('base64') }).ok, false); }
  { const { a, b } = mk(); const f = a.send(Buffer.from('one')).frame; assert.equal(b.receive({ ...f, counter: 0 }).ok, false); }
});
test('refit-net flow: hello from a non-enrolled signer, or tampered hello, is refused', () => {
  const A = newId('ha'), B = newId('hb'), M = newId('hm');
  const b = new Flow(B, A.signFp);
  assert.equal(b.acceptHello(new Flow(M, B.signFp).hello()).ok, false);
  const h = new Flow(A, B.signFp).hello(); h.body = { ...h.body, eph_pub: new Flow(M, B.signFp).hello().body.eph_pub };
  assert.equal(new Flow(B, A.signFp).acceptHello(h).ok, false);
});

// ------------------------------------------------------------------------- v4 package tamper classes
test('v4 package: every signed frame field, the body, sig and sig_pq are tamper-evident', () => {
  const a = newId('t-a'), r = newId('t-r');
  const { frame, body, pt } = pkg(a, r);
  assert.ok(verifyFrameSignature(frame, body)); assert.deepEqual(openAll(r, frame, body), pt);
  for (const f of FRAME_FIELDS_V4) {
    const v = frame[f];
    let t;
    if (f === 'v') t = 3; else if (v === null) t = 'x'; else if (typeof v === 'string') t = v.length > 4 ? v.slice(0, -2) + (v.at(-2) === 'A' ? 'B' : 'A') + v.at(-1) : v + 'x'; else t = v;
    assert.equal(verifyFrameSignature({ ...frame, [f]: t }, body), false, `field ${f} tamper accepted`);
  }
  const chars = [...body]; const i = chars.findIndex((c) => c !== '\n'); chars[i] = [...body].find((c, j) => j > i && c !== '\n' && c !== chars[i]);
  assert.equal(verifyFrameSignature(frame, chars.join('')), false, 'body tamper accepted');
  assert.equal(verifyFrameSignature({ ...frame, sig: flip(frame.sig) }, body), false);
  assert.equal(verifyFrameSignature({ ...frame, sig_pq: flip(frame.sig_pq) }, body), false);
});
test('v4 package: decrypt-layer tamper (kem_ct, eph_pub, key_ct, key_nonce, file_nonce, payload) fails closed', () => {
  const a = newId('d-a'), r = newId('d-r');
  const { frame, body } = pkg(a, r);
  const payload = armorDecode(body, unb64(frame.armor_seed));
  for (const [k, enc] of [['kem_ct', 'base64'], ['key_ct', 'base64'], ['key_nonce', 'base64'], ['eph_pub', 'base64url']]) {
    assert.throws(() => openSealedFile(unsealFileKey(r, { ...frame, [k]: flip(frame[k], enc, 7) }), frame, payload), undefined, `${k}`);
  }
  const fk = unsealFileKey(r, frame);
  assert.throws(() => openSealedFile(fk, { ...frame, file_nonce: flip(frame.file_nonce) }, payload));
  const p2 = Buffer.from(payload); p2[0] ^= 1; assert.throws(() => openSealedFile(fk, frame, p2));
  const p3 = Buffer.from(payload); p3[p3.length - 1] ^= 1; assert.throws(() => openSealedFile(fk, frame, p3));
});
test('v4 package: truncated / oversized / malformed fields are refused', () => {
  const a = newId('m-a'), r = newId('m-r');
  const { frame, body } = pkg(a, r);
  const payload = armorDecode(body, unb64(frame.armor_seed));
  const ct = unb64(frame.kem_ct);
  for (const bad of [ct.subarray(0, 1087), Buffer.concat([ct, Buffer.from([0])]), Buffer.alloc(0), Buffer.alloc(4096)]) assert.throws(() => unsealFileKey(r, { ...frame, kem_ct: b64(bad) }));
  assert.throws(() => unsealFileKey(r, { ...frame, eph_pub: Buffer.alloc(31).toString('base64url') }));
  assert.throws(() => unsealFileKey(r, { ...frame, key_ct: b64(unb64(frame.key_ct).subarray(0, 20)) }));
  assert.throws(() => unsealFileKey(r, { ...frame, key_nonce: b64(Buffer.alloc(8)) }));
  const fk = unsealFileKey(r, frame);
  assert.throws(() => openSealedFile(fk, frame, payload.subarray(0, payload.length - 1)));
  assert.throws(() => openSealedFile(fk, frame, Buffer.concat([payload, Buffer.from([0])])));
  assert.throws(() => openSealedFile(fk, frame, Buffer.alloc(0)));
  assert.throws(() => armorDecode(body + 'A', unb64(frame.armor_seed)));
  assert.throws(() => parseScriptureFile('SCRIPTURE-ARMOR v5\n{}\n'));
  assert.equal(verifyFrameSignature({}, ''), false); assert.equal(verifyFrameSignature({ ...frame, sender_mldsa_pub: 'AAAA' }, body), false);
});
test('v4 package: wrong recipient keys cannot open; a v4 frame cannot be opened with only the X25519 key', () => {
  const a = newId('w-a'), r = newId('w-r'), o = newId('w-o');
  const { frame } = pkg(a, r);
  assert.throws(() => unsealFileKey(o, frame));
  assert.throws(() => unsealFileKey(r.sealPriv, frame), /requires the recipient identity/);
  assert.throws(() => unsealFileKey({ sealPriv: r.sealPriv, kemPriv: o.kemPriv }, frame)); // right X25519, wrong ML-KEM
  assert.throws(() => unsealFileKey({ sealPriv: o.sealPriv, kemPriv: r.kemPriv }, frame)); // wrong X25519, right ML-KEM
});
test('v4 downgrade: v4->v3 relabel, KEM block stripped, sig_pq stripped are all refused', () => {
  const a = newId('g-a'), r = newId('g-r');
  const { frame, body } = pkg(a, r);
  assert.equal(verifyFrameSignature({ ...frame, v: 3 }, body), false);
  const noKem = { ...frame }; delete noKem.kem_ct; delete noKem.kem_alg;
  assert.equal(verifyFrameSignature(noKem, body), false); assert.throws(() => unsealFileKey(r, noKem), /downgrade refused/);
  const noPq = { ...frame }; delete noPq.sig_pq; assert.equal(verifyFrameSignature(noPq, body), false);
  // relabel to v3 AND strip KEM: the X25519-only key derivation (v1 label) cannot open a v4-sealed key
  assert.throws(() => unsealFileKey(r, { ...noKem, v: 3 }));
});
test('v4 signature binding: the ML-DSA-65 signature must be by the SENDER\'s ML-DSA key, not any key the frame carries [FINDING F-3 if this fails]', () => {
  const A = newId('s-a'), R = newId('s-r'), M = newId('s-mallory');
  // Mallory holds A's Ed25519 key (classical break / theft) but NOT A's ML-DSA-65 key.
  const forger = { ...A, mldsaPriv: M.mldsaPriv, mldsa_pub: M.mldsa_pub, mldsaFp: M.mldsaFp };
  const { frame, body } = pkg(forger, R);
  assert.equal(frame.sender_sign_fp, A.signFp, 'frame names A as the sender');
  assert.notEqual(frame.sender_mldsa_fp, A.mldsaFp);
  // vaultd/credential-vault decide sender identity by sender_sign_fp only and call verifyFrameSignature,
  // which verifies sig_pq against the frame-supplied sender_mldsa_pub. For PQ sender authentication the
  // ML-DSA key must be pinned to the enrolled identity; a frame like this must not verify as "from A".
  // API adaptation (F-3 fix): sender authentication needs the expected sender's ENROLLED keys, which a
  // (frame, body) pair alone cannot carry; callers that know the sender now pass it (vaultd, credential-vault,
  // rotation-runtime, retired-key-recovery, armor inspect/verify, open-standalone, Kingmaker openInbound pins).
  assert.equal(verifyFrameSignature(frame, body, { expectedSender: peerOf(A) }), false, 'frame attributed to A verified with an ML-DSA key that is not A\'s: PQ half of the dual signature adds no sender authentication');
});
test('v3 legacy acceptance: an Ed25519-only (v3) frame claiming an ML-DSA-capable sender should be refused [FINDING F-3b if this fails]', () => {
  const A = newId('l-a'), R = newId('l-r');
  const { frame, body } = pkg(A, R);
  const v3 = { ...frame, v: 3 }; for (const k of ['sender_mldsa_fp', 'sender_mldsa_pub', 'recipient_kem_fp', 'kem_alg', 'kem_ct']) delete v3[k];
  const signed = resign(v3, body, A, { pq: false }); delete signed.sig_pq;
  assert.equal(verifyFrameSignature(signed, body), false, 'v3 Ed25519-only frame from a v4 identity verifies (no minimum-version policy)');
});
test('replay surfaces: v4 frame verification is stateless (replay protection lives in vaultd return-match registry — tested in vault-airlock e2e)', () => {
  const a = newId('rp-a'), r = newId('rp-r'); const { frame, body } = pkg(a, r);
  assert.ok(verifyFrameSignature(frame, body)); assert.ok(verifyFrameSignature(frame, body)); // documented: same frame verifies twice
});

// ------------------------------------------------------------------------- vault primitives
test('vault committing AEAD: tamper of every box field, AAD, alg swap and wrong key fails closed with one generic error', () => {
  for (const alg of ['aes-256-gcm', 'chacha20-poly1305']) {
    const key = crypto.randomBytes(32), aad = Buffer.from('aad'), pt = SECRET();
    const box = sealCommitted({ key, aad, plaintext: pt, alg });
    assert.deepEqual(openCommitted({ key, aad, box }), pt);
    const bad = [
      { ...box, nonce: flip(box.nonce) }, { ...box, ct: flip(box.ct) }, { ...box, tag: flip(box.tag) }, { ...box, com: flip(box.com) },
      { ...box, alg: alg === 'aes-256-gcm' ? 'chacha20-poly1305' : 'aes-256-gcm' }, { ...box, alg: 'aes-128-gcm' },
      { ...box, nonce: b64(Buffer.alloc(16)) }, { ...box, tag: b64(Buffer.alloc(8)) }, { ...box, ct: '' }, null, {},
    ];
    for (const b of bad) assert.throws(() => openCommitted({ key, aad, box: b }), /^Error: aead-open-failed$/);
    assert.throws(() => openCommitted({ key, aad: Buffer.from('aae'), box }), /aead-open-failed/);
    assert.throws(() => openCommitted({ key: crypto.randomBytes(32), aad, box }), /aead-open-failed/);
  }
});
test('vault se-hybrid-v1 combiner (software stand-in keys): round trip; tamper, downgrade, key substitution refused', () => {
  const k = softwareHybridKeys(), vk = crypto.randomBytes(32), vaultId = crypto.randomBytes(16).toString('hex');
  const pinned = { pkMlkemSha256: sha256Hex(k.pkMlkem), pkP256Sha256: sha256Hex(k.pkP256) };
  const w = wrapSeHybrid({ vaultId, epoch: 1, vk, pkMlkem: k.pkMlkem, pkP256: k.pkP256 });
  const ctx = { decapsulate: k.decapsulate, ecdh: k.ecdh, pkMlkem: k.pkMlkem, pkP256: k.pkP256, pinned, vaultId, epoch: 1 };
  assert.deepEqual(unwrapSeHybrid(w, ctx), vk);
  assert.throws(() => unwrapSeHybrid({ ...w, ctMlkem: flip(w.ctMlkem) }, ctx));
  assert.throws(() => unwrapSeHybrid({ ...w, ephPub: flip(w.ephPub, 'base64', 10) }, ctx));
  assert.throws(() => unwrapSeHybrid({ ...w, alg: 'se-p256-v1' }, ctx), /downgrade/);
  assert.throws(() => unwrapSeHybrid({ ...w, role: 'wrap-2' }, ctx));
  assert.throws(() => unwrapSeHybrid(w, { ...ctx, epoch: 2 }), /binding/);
  const o = softwareHybridKeys();
  assert.throws(() => unwrapSeHybrid(w, { ...ctx, pkMlkem: o.pkMlkem }), /substitution/);
});
test('recovery words: round trip; every single-word substitution is caught by checksum or fails to open (sampled 24x40)', () => {
  const ent = crypto.randomBytes(32); const words = entropyToWords(ent);
  assert.deepEqual(wordsToEntropy(words.join(' ')), ent);
  assert.deepEqual(wordsToEntropy(words.join('\n').toUpperCase()), ent);
  let caught = 0, total = 0;
  for (let i = 0; i < 24; i++) for (let j = 0; j < 40; j++) {
    const w = [...words]; let nw; do { nw = WORDLIST[crypto.randomInt(2048)]; } while (nw === w[i]); w[i] = nw; total++;
    try { const e = wordsToEntropy(w); assert.notDeepEqual(e, ent); } catch { caught++; }
  }
  assert.ok(caught / total > 0.98, `checksum caught ${caught}/${total}`);
  assert.throws(() => wordsToEntropy(words.slice(0, 23)), /count/);
});

// ------------------------------------------------------------------------- dock-proof / output-seal malformed input
test('dock-proof and output-seal refuse malformed, oversized and wrong-type input', () => {
  const id = newId('dock');
  const eph = crypto.generateKeyPairSync('x25519').publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const kemCt = crypto.encapsulate(id.kemPub).ciphertext.toString('base64');
  const good = { audience: 'kingmaker.dock/1', challenge: 'a'.repeat(64), ephemeralX25519: eph, kemCiphertext: kemCt };
  assert.equal(createDockProof(id, good).ok, true);
  for (const bad of [{ ...good, audience: 'x' }, { ...good, challenge: 'A'.repeat(64) }, { ...good, kemCiphertext: kemCt.slice(0, -8) }, { ...good, kemCiphertext: kemCt + '=' },
    { ...good, ephemeralX25519: crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).toString('base64') }, { ...good, kemCiphertext: b64(Buffer.alloc(5000)) }]) assert.throws(() => createDockProof(id, bad));
  const rcpt = newId('out-r');
  const recipient = { x25519: rcpt.sealPub.export({ format: 'der', type: 'spki' }).toString('base64'), ed25519: rcpt.signPub.export({ format: 'der', type: 'spki' }).toString('base64'), mlkem768: rcpt.kem_pub, mldsa65: rcpt.mldsa_pub };
  const req = { audience: 'kingmaker.output/1', challenge: 'b'.repeat(64), language: 'js', plaintext: b64(SECRET()), recipient };
  const out = sealGeneratedOutput(id, req);
  const { frame, body } = parseScriptureFile(out.package);
  assert.ok(verifyFrameSignature(frame, body));
  for (const bad of [{ ...req, plaintext: b64(Buffer.alloc(262145)) }, { ...req, plaintext: 'not base64!' }, { ...req, language: '../x' }, { ...req, recipient: { ...recipient, mlkem768: recipient.mldsa65 } }, { ...req, recipient: { ...recipient, x25519: recipient.ed25519 } }]) assert.throws(() => sealGeneratedOutput(id, bad));
});

// ------------------------------------------------------------------------- entitlement receipts (offline trust)
test('entitlement: offline trust state (revocation + clock high-water) must survive deletion of trust-state.json [FINDING F-5 if this fails]', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-trust-'));
  try {
    const issuer = createMockIssuer();
    const fp = `sha256:${'1'.repeat(64)}`;
    const now = Date.now();
    const receipt = issuer.receipt({ deviceFingerprint: fp, receiptId: 'TEST-rcpt-revoked' });
    assert.equal(verifyReceipt(receipt, { keyset: issuer.keyset(), mode: 'test', deviceFingerprint: fp, wallNowMs: now, profileDir: dir }).state, 'valid');
    issuer.state.revokedReceipts.add('TEST-rcpt-revoked');
    assert.equal(acceptRevocationList(dir, issuer.revocationList(), { keyset: issuer.keyset(), mode: 'test' }).accepted, true);
    assert.equal(verifyReceipt(receipt, { keyset: issuer.keyset(), mode: 'test', deviceFingerprint: fp, wallNowMs: now, profileDir: dir }).state, 'revoked');
    fs.rmSync(path.join(dir, 'trust-state.json')); // same-user process, offline
    // (run-1 of this test used a wall clock before the receipt's notBefore and therefore passed vacuously)
    const after = verifyReceipt(receipt, { keyset: issuer.keyset(), mode: 'test', deviceFingerprint: fp, wallNowMs: now, profileDir: dir });
    assert.notEqual(after.state, 'valid', 'revoked receipt became valid again after trust-state.json was deleted');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
test('entitlement: backward clock must stay detected after trust-state.json is deleted [FINDING F-5 if this fails]', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-trust3-'));
  try {
    const issuer = createMockIssuer(); const fp = `sha256:${'4'.repeat(64)}`; const now = Date.now();
    const r = issuer.receipt({ deviceFingerprint: fp, notBefore: Math.floor(now / 1000) - 30 * 86400 });
    const v = (w) => verifyReceipt(r, { keyset: issuer.keyset(), mode: 'test', deviceFingerprint: fp, wallNowMs: w, profileDir: dir }).state;
    assert.equal(v(now), 'valid');
    assert.equal(v(now - 2 * 86400_000), 'clock-back');
    fs.rmSync(path.join(dir, 'trust-state.json'));
    assert.equal(v(now - 2 * 86400_000), 'clock-back', 'clock moved back 2 days is accepted once the high-water file is deleted');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
test('entitlement: tampered, rogue-signed, wrong-device, wrong-SKU and test-keyset-in-production receipts are refused', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-trust2-'));
  try {
    const issuer = createMockIssuer(); const fp = `sha256:${'2'.repeat(64)}`; const now = Date.now();
    const v = (env, o = {}) => verifyReceipt(env, { keyset: issuer.keyset(), mode: 'test', deviceFingerprint: fp, wallNowMs: now, profileDir: dir, ...o }).state;
    const r = issuer.receipt({ deviceFingerprint: fp });
    assert.equal(v(r), 'valid');
    const body = JSON.parse(Buffer.from(r.payload, 'base64').toString()); body.body.expiresAt += 999999;
    assert.equal(v({ ...r, payload: Buffer.from(JSON.stringify(body)).toString('base64') }), 'invalid');
    assert.equal(v(issuer.rogueSign('entitlement-receipt', body.body)), 'invalid');
    assert.equal(v(issuer.receipt({ deviceFingerprint: `sha256:${'3'.repeat(64)}` })), 'invalid');
    assert.equal(v(issuer.receipt({ deviceFingerprint: fp, plan: 'other-sku' })), 'invalid');
    assert.notEqual(v(r, { mode: 'production' }), 'valid');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
