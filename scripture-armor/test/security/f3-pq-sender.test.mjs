// F-3 / F-3b regression + adversarial tests (security review 2026-11-17).
//   PQ sender authentication: a frame naming an enrolled sender must carry THAT sender's enrolled
//   ML-DSA-65 key and a valid sig_pq under it; classical-only (v<4) frames are refused by default;
//   the one legacy-read path (open-standalone.mjs --legacy-classical-read) is opt-in, offline, audited.
// Synthetic identities in temp dirs only. No real identity store, Keychain or network.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  generateIdentityRecord, identityFromRecord, sealPlaintext, parseScriptureFile, verifyFrameSignature, verifyFrame,
  frameSignData, expectedSenderFor, senderPin, createIdentity, publicBlock, parsePublicBlock, fingerprintOfRaw,
  signPayload, signPayloadDual, verifyPayloadDual, MIN_FRAME_VERSION, armorEncode, commitFor,
} from '../../armor.mjs';
import { Flow, openFlow, serveFlows } from '../../refit-net.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const b64 = (b) => Buffer.from(b).toString('base64');
const newId = (l) => identityFromRecord(generateIdentityRecord(`TEST-ONLY ${l}`));
const peerOf = (id) => ({ seal_pub: id.seal_pub, sign_pub: id.sign_pub, kem_pub: id.kem_pub, mldsa_pub: id.mldsa_pub });
const pkg = (sender, rcpt, pt = Buffer.from(`SYNTHETIC-${crypto.randomBytes(8).toString('hex')}`)) => { const s = sealPlaintext(pt, sender, peerOf(rcpt)); return { pt, text: s.text, ...parseScriptureFile(s.text) }; };
function resign(frame, body, signer, { pq = true } = {}) {
  const f = { ...frame }; delete f.sig; delete f.sig_pq;
  const data = frameSignData(f, body);
  f.sig = b64(crypto.sign(null, data, signer.signPriv));
  if (pq) f.sig_pq = b64(crypto.sign(null, data, signer.mldsaPriv));
  return f;
}
// Mallory holds A's Ed25519 key (classical break / theft) but not A's ML-DSA-65 key.
const forgerOf = (A, M) => ({ ...A, mldsaPriv: M.mldsaPriv, mldsa_pub: M.mldsa_pub, mldsaFp: M.mldsaFp });
// A classical-only v3 frame, Ed25519-signed by `signer`, around a v4 body (signature layer is what is tested).
function v3Of(frame, body, signer) {
  const v3 = { ...frame, v: 3 };
  for (const k of ['sender_mldsa_fp', 'sender_mldsa_pub', 'recipient_kem_fp', 'kem_alg', 'kem_ct']) delete v3[k];
  const s = resign(v3, body, signer, { pq: false }); delete s.sig_pq; return s;
}

test('F-3: frame with the attacker\'s ML-DSA key + valid Ed25519 signature is refused for every pin shape', () => {
  const A = newId('a'), R = newId('r'), M = newId('m');
  const { frame, body } = pkg(forgerOf(A, M), R);
  assert.equal(frame.sender_sign_fp, A.signFp);
  assert.equal(verifyFrame(frame, body).ok, true, 'self-consistent without a pin (documented: no sender claim)');
  for (const pin of [peerOf(A), A, { signFp: A.signFp, mldsaFp: A.mldsaFp }, { expectSenderSignFp: A.signFp, expectSenderMldsaFp: A.mldsaFp }, parsePublicBlock(publicBlock(A))]) {
    const r = verifyFrame(frame, body, { expectedSender: pin });
    assert.equal(r.ok, false); assert.match(r.reason, /unexpected-pq-signer/);
    assert.equal(verifyFrameSignature(frame, body, { expectedSender: pin }), false);
  }
  // the resolver a daemon uses (own identity / address book) finds A's ENROLLED keys, not the frame's
  const pin = expectedSenderFor(frame, { me: R, book: { alice: peerOf(A) } });
  assert.equal(senderPin(pin).mldsaFp, A.mldsaFp);
  assert.equal(verifyFrameSignature(frame, body, { expectedSender: pin }), false);
});

test('F-3: the honest sender verifies pinned (pqPinned), and a pin for a different sender refuses', () => {
  const A = newId('a2'), R = newId('r2'), B = newId('b2');
  const { frame, body } = pkg(A, R);
  const r = verifyFrame(frame, body, { expectedSender: peerOf(A) });
  assert.deepEqual([r.ok, r.pinned, r.pqPinned], [true, true, true]);
  assert.match(verifyFrame(frame, body, { expectedSender: peerOf(B) }).reason, /unexpected-sender/);
  // a peer enrolled WITHOUT an ML-DSA key (pre-v4 block): Ed25519 pinned, PQ half reported as not pinned
  const r2 = verifyFrame(frame, body, { expectedSender: { sign_pub: A.sign_pub, seal_pub: A.seal_pub } });
  assert.deepEqual([r2.ok, r2.pqPinned], [true, false]);
  assert.equal(verifyFrame(frame, body, { expectedSender: { label: 'no keys' } }).reason, 'expected-sender-unusable');
  assert.equal(expectedSenderFor(frame, { me: R, book: { bob: peerOf(B) } }), null, 'unknown sender resolves to no pin');
});

test('F-3: stripped sig_pq is refused (pinned and unpinned); swapping in the attacker\'s sig_pq alone is refused', () => {
  const A = newId('a3'), R = newId('r3'), M = newId('m3');
  const { frame, body } = pkg(A, R);
  const noPq = { ...frame }; delete noPq.sig_pq;
  assert.equal(verifyFrameSignature(noPq, body), false);
  assert.equal(verifyFrameSignature(noPq, body, { expectedSender: peerOf(A) }), false);
  const swapped = { ...frame, sender_mldsa_pub: M.mldsa_pub, sender_mldsa_fp: M.mldsaFp, sig_pq: b64(crypto.sign(null, frameSignData({ ...frame, sender_mldsa_pub: M.mldsa_pub, sender_mldsa_fp: M.mldsaFp }, body), M.mldsaPriv)) };
  assert.equal(verifyFrameSignature(swapped, body), false, 'Ed25519 covers sender_mldsa_*: swapping them without A\'s Ed25519 key fails');
});

test('F-3b: a v3 (Ed25519-only) frame from a PQ-enrolled peer is refused; every v<4 is refused by default', () => {
  const A = newId('a4'), R = newId('r4');
  const { frame, body } = pkg(A, R);
  const v3 = v3Of(frame, body, A);
  assert.equal(MIN_FRAME_VERSION, 4);
  assert.match(verifyFrame(v3, body).reason, /legacy-frame-refused/);
  assert.equal(verifyFrameSignature(v3, body, { expectedSender: peerOf(A) }), false);
  for (const v of [1, 2, 3]) assert.equal(verifyFrameSignature({ ...v3, v }, body), false);
  // the verify API has no legacy switch at all: unknown options do not open a path
  assert.equal(verifyFrameSignature(v3, body, { legacyClassicalRead: true, allowLegacy: true, minVersion: 1 }), false);
});

// ------------------------------------------------------------------------- open-standalone (the one legacy path)
function mkStore(tmp, label) {
  const dir = path.join(tmp, label); createIdentity(dir, `TEST-ONLY ${label}`);
  const rec = JSON.parse(fs.readFileSync(path.join(dir, 'identity.json'), 'utf8'));
  return { dir, id: identityFromRecord(rec) };
}
const opener = (pkgFile, dir, extra = []) => spawnSync(process.execPath, [path.join(ROOT, 'open-standalone.mjs'), pkgFile, '--identity-dir', dir, ...extra], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: path.dirname(dir) } });
// A genuine v3 package (classical X25519 wrap, Ed25519 frame), built the way 1.2.x and earlier sealed.
function sealV3(plain, sender, rcpt) {
  const fileKey = crypto.randomBytes(32), nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('chacha20-poly1305', fileKey, nonce, { authTagLength: 16 });
  const payload = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  const eph = crypto.generateKeyPairSync('x25519'); const ephRaw = Buffer.from(eph.publicKey.export({ format: 'jwk' }).x, 'base64url');
  const xs = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: rcpt.sealPub });
  const wk = Buffer.from(crypto.hkdfSync('sha256', xs, ephRaw, Buffer.from('scripture-wrap/file-key/v1'), 32));
  const kn = crypto.randomBytes(12); const kc = crypto.createCipheriv('chacha20-poly1305', wk, kn, { authTagLength: 16 });
  const keyCt = Buffer.concat([kc.update(fileKey), kc.final(), kc.getAuthTag()]); const seed = crypto.randomBytes(16);
  const f = { v: 3, canary: crypto.randomUUID(), created: new Date().toISOString(), expiry: null, commit: commitFor(fileKey, plain),
    sender_sign_fp: sender.signFp, sender_sign_pub: sender.sign_pub, recipient_seal_fp: rcpt.sealFp, armor_seed: b64(seed), eph_pub: ephRaw.toString('base64url'),
    key_nonce: b64(kn), key_ct: b64(keyCt), file_nonce: b64(nonce), scan_verdict: null, scan_digest: null, scan_report: null, scan_override: null, armor_tier: null };
  const body = armorEncode(payload, seed);
  f.sig = b64(crypto.sign(null, frameSignData(f, body), sender.signPriv));
  return `SCRIPTURE-ARMOR v3\n${JSON.stringify(f)}\n${body}\n`;
}

test('legacy read: open-standalone refuses v3 by default; --legacy-classical-read opens it and writes the audit record first', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-f3-legacy-'));
  try {
    const R = mkStore(tmp, 'rcpt'), A = newId('legacy-sender');
    fs.writeFileSync(path.join(R.dir, 'addressbook.json'), JSON.stringify({ alice: peerOf(A) }));
    const plain = Buffer.from('SYNTHETIC old package from 1.2.x');
    const f = path.join(tmp, 'old.scripture'); fs.writeFileSync(f, sealV3(plain, A, R.id));
    const log = path.join(R.dir, 'legacy-read.log');
    const def = opener(f, R.dir);
    assert.notEqual(def.status, 0); assert.match(def.stderr, /classical-only.*refused by default/); assert.equal(def.stdout, '');
    assert.equal(fs.existsSync(log), false, 'nothing logged, nothing opened');
    const on = opener(f, R.dir, ['--legacy-classical-read']);
    assert.equal(on.status, 0, on.stderr); assert.equal(on.stdout, plain.toString());
    assert.match(on.stderr, /WARNING: legacy classical-only v3/);
    const rec = JSON.parse(fs.readFileSync(log, 'utf8').trim());
    assert.deepEqual([rec.event, rec.v, rec.sender_known, rec.sender_pq_enrolled], ['legacy-classical-read', 3, 'alice', true]);
    // a read-only identity dir: no audit record possible -> no open
    fs.rmSync(log); fs.chmodSync(R.dir, 0o500);
    try { const ro = opener(f, R.dir, ['--legacy-classical-read']); assert.notEqual(ro.status, 0); assert.match(ro.stderr, /audit record could not be written/); }
    finally { fs.chmodSync(R.dir, 0o700); }
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test('open-standalone pins the address-book sender: attacker ML-DSA key on a v4 frame naming a known sender is refused', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-f3-open-'));
  try {
    const R = mkStore(tmp, 'rcpt'), A = newId('known'), M = newId('mallory');
    fs.writeFileSync(path.join(R.dir, 'addressbook.json'), JSON.stringify({ alice: peerOf(A) }));
    const good = path.join(tmp, 'good.scripture'), bad = path.join(tmp, 'bad.scripture');
    fs.writeFileSync(good, sealPlaintext(Buffer.from('SYNTHETIC hello'), A, peerOf(R.id)).text);
    fs.writeFileSync(bad, sealPlaintext(Buffer.from('SYNTHETIC forged'), forgerOf(A, M), peerOf(R.id)).text);
    const g = opener(good, R.dir); assert.equal(g.status, 0, g.stderr); assert.equal(g.stdout, 'SYNTHETIC hello');
    const b = opener(bad, R.dir); assert.notEqual(b.status, 0); assert.match(b.stderr, /not the enrolled key of alice/); assert.equal(b.stdout, '');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ------------------------------------------------------------------------- refit-net flows
test('F-3 flows: a PQ-pinned flow refuses a hello carrying the attacker\'s ML-DSA key or no PQ signature', () => {
  const A = newId('fa'), B = newId('fb'), M = newId('fm');
  const pinned = () => new Flow(B, A.signFp, { peerMldsaFp: A.mldsaFp });
  // forger: A's Ed25519 key, Mallory's ML-DSA key
  const forged = new Flow(forgerOf(A, M), B.signFp).hello();
  const r1 = pinned().acceptHello(forged); assert.equal(r1.ok, false); assert.match(r1.error, /unexpected-pq-signer/);
  // stripped PQ half (classical-only hello) from an enrolled-PQ peer
  const strip = { ...new Flow(A, B.signFp).hello() }; delete strip.sig_pq; delete strip.from_mldsa_pub;
  const r2 = pinned().acceptHello(strip); assert.equal(r2.ok, false); assert.match(r2.error, /pq-signature-missing/);
  // a hello signed only with signPayload (legacy client) from a pinned peer: refused
  const legacyHello = signPayload(A, { type: 'flow-hello', to_seal_fp: null, body: { flow_id: crypto.randomUUID(), eph_pub: Buffer.from(crypto.generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64url'), mesh_addr: null } });
  assert.equal(pinned().acceptHello(legacyHello).ok, false);
  // honest dual-signed hellos both ways, pinned on both sides, receipts verify
  const a = new Flow(A, B.signFp, { peerMldsaFp: B.mldsaFp }), b = pinned();
  assert.ok(b.acceptHello(a.hello()).ok); assert.ok(a.acceptHello(b.hello()).ok);
  assert.ok(b.receive(a.send(Buffer.from('x')).frame).ok);
  assert.equal(a.verifyReceipt(b.receipt()).ok, true);
  // a receipt signed with B's Ed25519 key but someone else's ML-DSA key is refused
  const fakeR = signPayloadDual(forgerOf(B, M), { type: 'flow-receipt', to_seal_fp: null, body: { flow_id: a.flowId, head: a.sentHead, count: a.sendCounter } });
  assert.match(a.verifyReceipt(fakeR).error, /receipt-pq-refused/);
});

test('F-3 flows: verifyPayloadDual rules (pinned -> mandatory + matching; unpinned -> present must verify)', () => {
  const A = newId('pa'), M = newId('pm');
  const d = signPayloadDual(A, { type: 't', to_seal_fp: null, body: { n: 1 } });
  assert.equal(verifyPayloadDual(d).ok, true);
  assert.equal(verifyPayloadDual(d, { expectedMldsaFp: A.mldsaFp }).ok, true);
  assert.equal(verifyPayloadDual(d, { expectedMldsaFp: M.mldsaFp }).ok, false);
  assert.equal(verifyPayloadDual({ ...d, body: { n: 2 } }).ok, false);
  assert.equal(verifyPayloadDual({ ...d, sig_pq: b64(Buffer.alloc(3309)) }).ok, false, 'a present but invalid PQ signature is refused even unpinned');
  const classical = signPayload(A, { type: 't', to_seal_fp: null, body: {} });
  assert.equal(verifyPayloadDual(classical).ok, true); assert.equal(verifyPayloadDual(classical, { expectedMldsaFp: A.mldsaFp }).ok, false);
  assert.equal(fingerprintOfRaw(Buffer.from(d.from_mldsa_pub, 'base64')), A.mldsaFp);
});

test('F-3 flows over TCP: openFlow with peerMldsaFp pins the server; serveFlows admit() can return the pin', async () => {
  const A = newId('ta'), B = newId('tb'), M = newId('tm');
  const got = [];
  const { server } = await serveFlows(B, { port: 0, admit: (msg) => (msg.from_sign_fp === A.signFp ? { peerMldsaFp: A.mldsaFp } : false), onPacket: (_f, p) => got.push(p.toString()) });
  const port = server.address().port;
  try {
    const s = await openFlow(A, B.signFp, { port, peerMldsaFp: B.mldsaFp });
    s.send(Buffer.from('ping')); await new Promise((r) => setTimeout(r, 100));
    const rc = await s.requestReceipt(); assert.equal(s.flow.verifyReceipt(rc).ok, true); s.close();
    assert.deepEqual(got, ['ping']);
    // pinning the server to the WRONG ML-DSA key: the client refuses the server's hello
    await assert.rejects(openFlow(A, B.signFp, { port, peerMldsaFp: M.mldsaFp }), /flow-hello-pq-refused/);
    // a forger with A's Ed25519 key but not A's ML-DSA key is refused by the pinning server
    await assert.rejects(openFlow(forgerOf(A, M), B.signFp, { port }), /flow-open-timeout|ECONNRESET|closed/);
  } finally { server.close(); }
});
