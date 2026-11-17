#!/usr/bin/env node
// TEST-ONLY: acts performed WITH THE 1.2.3 SOURCE (worktree armor-baseline-eca2f190), run from source on a
// disposable HOME — never the installed app. Used by the release gate's upgrade/downgrade section.
//   node legacy-123.mjs <baseline scripture-armor dir> <op> <json>
//   ops: paid-activation { identityDir }               -> 1.2.3's own paid-activation.json (its "receipt" of an
//                                                          unsigned ronin.armor-entitlement/v1 answer)
//        craft-legacy   { senderDir, recipientDir, outDir, plaintext }
//                                                       -> v1/v2/v3 classical-only packages sealed to the
//                                                          recipient the way <=1.2.x sealed (X25519 + Ed25519)
import './keychain-tripwire.mjs'; // owner Keychain hold: first import
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [B, op, json = '{}'] = process.argv.slice(2);
const a = JSON.parse(json);
const mod = (rel) => import(pathToFileURL(path.join(B, rel)).href);
const out = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
const b64 = (b) => Buffer.from(b).toString('base64');

try {
  const armor = await mod('armor.mjs');
  if (op === 'paid-activation') {
    const { recordPaidActivation } = await mod('paid-activation.mjs');
    const id = armor.loadIdentity(a.identityDir);
    const nowS = Math.floor(Date.now() / 1000);
    // What 1.2.3's entitlement-client returned for a v1 (unsigned) CRM answer: { schema, product, verifiedAt, term }.
    const r = recordPaidActivation(a.identityDir, id, { schema: 'ronin.armor-entitlement/v1', product: 'scripture-armor', verifiedAt: nowS, term: { startsAt: nowS - 60, endsAt: nowS + 30 * 86400 } });
    out({ ok: true, op, schema: r.schema, file: path.join(a.identityDir, 'paid-activation.json') });
  } else if (op === 'craft-legacy') {
    const rec = (d) => armor.identityFromRecord(JSON.parse(fs.readFileSync(path.join(d, 'identity.json'), 'utf8')));
    const sender = rec(a.senderDir), rcpt = rec(a.recipientDir);
    const plain = Buffer.from(a.plaintext);
    const files = {};
    for (const v of [1, 2, 3]) {
      const fileKey = crypto.randomBytes(32), nonce = crypto.randomBytes(12);
      const c = crypto.createCipheriv('chacha20-poly1305', fileKey, nonce, { authTagLength: 16 });
      const payload = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
      const eph = crypto.generateKeyPairSync('x25519'); const ephRaw = Buffer.from(eph.publicKey.export({ format: 'jwk' }).x, 'base64url');
      const xs = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: rcpt.sealPub });
      const wk = Buffer.from(crypto.hkdfSync('sha256', xs, ephRaw, Buffer.from('scripture-wrap/file-key/v1'), 32));
      const kn = crypto.randomBytes(12); const kc = crypto.createCipheriv('chacha20-poly1305', wk, kn, { authTagLength: 16 });
      const keyCt = Buffer.concat([kc.update(fileKey), kc.final(), kc.getAuthTag()]); const seed = crypto.randomBytes(16);
      const f = { v, canary: crypto.randomUUID(), created: new Date().toISOString(), expiry: null,
        ...(v >= 3 ? { commit: armor.commitFor(fileKey, plain) } : { sha256: crypto.createHash('sha256').update(plain).digest('hex') }),
        sender_sign_fp: sender.signFp, sender_sign_pub: sender.sign_pub, recipient_seal_fp: rcpt.sealFp, armor_seed: b64(seed), eph_pub: ephRaw.toString('base64url'),
        key_nonce: b64(kn), key_ct: b64(keyCt), file_nonce: b64(nonce),
        ...(v >= 2 ? { scan_verdict: null, scan_digest: null, scan_report: null, scan_override: null, armor_tier: null } : {}) };
      const body = armor.armorEncode(payload, seed);
      f.sig = b64(crypto.sign(null, armor.frameSignData(f, body), sender.signPriv));
      const file = path.join(a.outDir, `legacy-v${v}.scripture`);
      fs.writeFileSync(file, `SCRIPTURE-ARMOR v${v}\n${JSON.stringify(f)}\n${body}\n`);
      files[`v${v}`] = file;
    }
    out({ ok: true, op, files });
  } else throw new Error(`unknown op ${op}`);
} catch (e) { out({ ok: false, op, error: String(e.stack || e).slice(0, 800) }); process.exitCode = 3; }
