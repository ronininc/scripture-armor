// Scripture Armor — identity rotation.
// Proves: rotation mints a different identity in a separate store, born
// sealed; refuses to write new keys in plaintext unless told to; the old
// identity signs a succession record that verifies and fails when edited;
// the rotated store still loads (so it can open its packages) but refuses
// to seal; and a rotated store cannot be rotated again.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  createIdentity, loadIdentity, identityAtRest, rotateIdentity, identityRotation, assertNotRotated,
  verifySuccession, publicBlock, sasForBlock, ROTATION_FILE, SUCCESSION_FILE,
  IDENTITY_PASSPHRASE_ENV as ENV,
} from '../armor.mjs';

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) { pass++; console.log(`PASS  ${name}${extra ? ' — ' + extra : ''}`); }
  else { fail++; console.log(`FAIL  ${name}${extra ? ' — ' + extra : ''}`); }
}
const errorOf = (fn) => { try { fn(); return null; } catch (e) { return String(e.message || e); } };
const ROOT = path.dirname(path.dirname(new URL(import.meta.url).pathname));
const ARMOR = path.join(ROOT, 'armor.mjs');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-rotate-'));
const mk = (n) => path.join(tmp, n);
const PRIVS = ['seal_priv', 'sign_priv', 'kem_priv', 'mldsa_priv'];

delete process.env[ENV];
const oldDir = mk('old'); const old = createIdentity(oldDir, 'vault');
check('[R1] without a passphrase, rotation refuses to write new keys in plaintext', /plaintext/.test(errorOf(() => rotateIdentity(oldDir, mk('n0'))) || ''));
check('[R1] and nothing was created or marked', !fs.existsSync(path.join(mk('n0'), 'identity.json')) && !fs.existsSync(path.join(oldDir, ROTATION_FILE)));
check('[R2] the new store must be a different directory', /different directory/.test(errorOf(() => rotateIdentity(oldDir, oldDir)) || ''));
check('[R2] and not inside the old one', /inside/.test(errorOf(() => rotateIdentity(oldDir, path.join(oldDir, 'next'))) || ''));

process.env[ENV] = 'correct horse battery staple';
const newDir = mk('new');
const r = rotateIdentity(oldDir, newDir);
const next = loadIdentity(newDir);
check('[R3] the successor is a different identity', next.sealFp !== old.sealFp && next.signFp !== old.signFp && PRIVS.every((f) => next[f] !== old[f]));
check('[R3] the successor is sealed at rest and its file holds no private key', identityAtRest(newDir) === 'sealed' && !PRIVS.some((f) => fs.readFileSync(path.join(newDir, 'identity.json'), 'utf8').includes(next[f])));
check('[R3] the label carries over', next.label === 'vault');
const rec = identityRotation(oldDir);
check('[R4] the old store carries a succession record that verifies', !!rec && verifySuccession(rec) && rec.from_sign_fp === old.signFp);
check('[R4] it names the successor: block, fingerprints and SAS', rec.body.successor_block === publicBlock(next) && rec.body.successor_seal_fp === next.sealFp && rec.body.successor_sas === sasForBlock(next));
check('[R4] the same record sits in the new store', fs.readFileSync(path.join(newDir, SUCCESSION_FILE), 'utf8') === fs.readFileSync(path.join(oldDir, ROTATION_FILE), 'utf8'));
const forged = JSON.parse(JSON.stringify(rec)); forged.body.successor_seal_fp = 'f'.repeat(64);
check('[R5] an edited record does not verify', !verifySuccession(forged));
check('[R6] the rotated store still loads its identity (it can open what it holds)', loadIdentity(oldDir).sealFp === old.sealFp);
check('[R6] but refuses to seal', /identity-rotated/.test(errorOf(() => assertNotRotated(oldDir)) || ''));
check('[R6] the successor is not marked rotated', identityRotation(newDir) === null && errorOf(() => assertNotRotated(newDir)) === null);
check('[R7] a rotated store cannot be rotated again', /identity-rotated/.test(errorOf(() => rotateIdentity(oldDir, mk('n2'))) || ''));
check('[R7] the successor can be', !!rotateIdentity(newDir, mk('n3')).successor);

const f = path.join(tmp, 'a.txt'); fs.writeFileSync(f, 'hello');
const w = spawnSync(process.execPath, [ARMOR, 'wrap', f, '--to', 'x', '--identity-dir', oldDir], { encoding: 'utf8', env: process.env });
check('[R8] CLI wrap from the rotated store is refused', w.status !== 0 && /identity-rotated/.test(w.stderr), w.stderr.trim().slice(0, 80));
const wr = spawnSync(process.execPath, [ARMOR, 'wrap-repo', tmp, '--to', 'x', '--identity-dir', oldDir], { encoding: 'utf8', env: process.env });
check('[R8] CLI wrap-repo from the rotated store is refused', wr.status !== 0 && /identity-rotated/.test(wr.stderr));
fs.writeFileSync(path.join(oldDir, ROTATION_FILE), JSON.stringify(forged));
check('[R9] a tampered marker refuses rather than being ignored', /does not verify/.test(errorOf(() => identityRotation(oldDir)) || ''));

const d5 = mk('cli-old'); createIdentity(d5, 'cli');
const c = spawnSync(process.execPath, [ARMOR, 'rotate-identity', '--identity-dir', d5, '--new-identity-dir', mk('cli-new')], { encoding: 'utf8', env: process.env });
check('[R10] CLI rotate-identity prints the new public block', c.status === 0 && c.stdout.trim() === publicBlock(loadIdentity(mk('cli-new'))), c.stderr.trim().slice(0, 80));

fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
