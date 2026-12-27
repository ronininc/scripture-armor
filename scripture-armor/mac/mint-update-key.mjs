#!/usr/bin/env node
// Mint a new offline Ed25519 update key on the owner's Mac and write its public half to
// scripture-armor/issuer-key.pem. The private key text is never printed.
//
//   node scripture-armor/mac/mint-update-key.mjs
//   node scripture-armor/mac/mint-update-key.mjs --private /path/to/key.pem --public /path/to/issuer-key.pem
//
// The private key default path is ~/armor-offline-update-key.pem, mode 600, outside the repo.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const MAC = path.dirname(fileURLToPath(import.meta.url)), ARMOR = path.dirname(MAC), ROOT = path.dirname(ARMOR);
const args = process.argv.slice(2);
const opt = (name, fallback) => { const i = args.indexOf(name); return i >= 0 && args[i + 1] ? args[i + 1] : fallback; };
const privPath = path.resolve(opt('--private', path.join(os.homedir(), 'armor-offline-update-key.pem')));
const pubPath = path.resolve(opt('--public', path.join(ARMOR, 'issuer-key.pem')));

if (fs.existsSync(privPath)) { console.error(`Refused: ${privPath} already exists. Move it away first.`); process.exit(1); }
if (privPath.startsWith(ROOT + path.sep)) { console.error('Refused: put the private key outside the repo.'); process.exit(1); }

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
fs.writeFileSync(privPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
fs.chmodSync(privPath, 0o600);
fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }));

// Prove the saved pair works and that the pinned file verifies it.
const probe = Buffer.from('scripture-armor update key check');
const sig = crypto.sign(null, probe, crypto.createPrivateKey(fs.readFileSync(privPath)));
if (!crypto.verify(null, probe, crypto.createPublicKey(fs.readFileSync(pubPath)), sig)) {
  console.error('The new key pair did not verify. Check the two paths.');
  process.exit(1);
}

const der = crypto.createPublicKey(fs.readFileSync(pubPath)).export({ type: 'spki', format: 'der' });
const fp = crypto.createHash('sha256').update(der).digest('hex').replace(/(.{4})/g, '$1 ').trim().toUpperCase();
console.log(`Private key: ${privPath} (mode 600, never share it)`);
console.log(`Public key:  ${pubPath}`);
console.log(`Fingerprint: ${fp}`);
console.log('\nNext: keep two offline backups of the private key. Never add it to Git.');
console.log('Commit the new issuer-key.pem on a branch, then build and release 1.4.3 signed with this key.');
