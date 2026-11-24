// Scripture Armor — threshold identity custody battery.
// Proves: the vault identity's FOUR private keys (X25519, Ed25519,
// ML-KEM-768, ML-DSA-65) split k-of-n across custodians; no share, share
// package or custody record carries key material in the clear; the
// ceremony rebuilds a working v4 identity in memory and refuses below the
// threshold or on any wrong share; retiring identity.json is verified
// first and leaves no whole key in the vault store; and every vault-side
// act sits behind the license gate.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  createIdentity, loadIdentity, sealPlaintext, parseScriptureFile, unsealFileKey,
  openSealedFile, armorDecode, signPayload, verifyPayload,
} from '../armor.mjs';
import {
  shamirSplit, shamirCombine, splitIdentity, releaseShare, reconstructIdentity,
  thresholdSign, retireIdentity, custodyStatus, buildRecoveryLeg, recoveryAct,
  recoveryStatus, RECOVERY_SET_FILE, CUSTODY_PARTS,
} from '../custody.mjs';
import { verifyTotp, totpCode, clearTotpSession } from '../license.mjs';
import { licenseTestStore } from './license-helper.mjs';

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) { pass++; console.log(`PASS  ${name}${extra ? ' — ' + extra : ''}`); }
  else { fail++; console.log(`FAIL  ${name}${extra ? ' — ' + extra : ''}`); }
}
function errorOf(fn) { try { fn(); return null; } catch (e) { return String(e.message || e); } }

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-custody-'));
const mk = (name) => { const d = path.join(tmp, name); fs.mkdirSync(d, { recursive: true, mode: 0o700 }); return d; };
// A real owner's path: enroll + verify TOTP and hold a library membership.
function license(dir) {
  const rec = licenseTestStore(dir);
  const r = verifyTotp(dir, totpCode(rec.secret));
  if (!r.ok) throw new Error(`test setup: TOTP verify failed for ${dir}: ${JSON.stringify(r)}`);
  return rec;
}
const PRIVS = ['seal_priv', 'sign_priv', 'kem_priv', 'mldsa_priv'];
const leaks = (text, id) => PRIVS.some((f) => text.includes(id[f]));

// --- Shamir over GF(256) ------------------------------------------------------
console.log('\n[shamir] GF(256) sharing');
{
  const secret = crypto.randomBytes(32);
  const s23 = shamirSplit(secret, 2, 3);
  check('every pair of 3 shares reconstructs', [[0, 1], [0, 2], [1, 2]].every(([a, b]) => shamirCombine([s23[a], s23[b]]).equals(secret)));
  check('a single share reconstructs nothing (combine refuses)', !!errorOf(() => shamirCombine([s23[0]])));
  const big = crypto.randomBytes(4096); // PQ private keys are thousands of bytes
  const s35 = shamirSplit(big, 3, 5);
  check('3-of-5 reconstructs a 4096-byte secret', shamirCombine([s35[4], s35[1], s35[2]]).equals(big));
  check('2 shares of a 3-of-5 split do not yield the secret', !shamirCombine([s35[0], s35[1]]).equals(big));
  check('the same share twice is refused', !!errorOf(() => shamirCombine([s23[0], s23[0]])));
  check('mismatched share lengths are refused', !!errorOf(() => shamirCombine([s23[0], s23[1].subarray(0, 10)])));
  check('bad thresholds are refused', !!errorOf(() => shamirSplit(secret, 1, 3)) && !!errorOf(() => shamirSplit(secret, 4, 3)));
  const bad = Buffer.from(s23[1]); bad[5] ^= 0x01;
  check('a tampered share yields a different secret', !shamirCombine([s23[0], bad]).equals(secret));
}

// --- stores -------------------------------------------------------------------
const vaultDir = mk('vault');
const vaultId = createIdentity(vaultDir, 'vault');
const custDirs = [1, 2, 3].map((i) => mk(`cust-${i}`));
const custIds = custDirs.map((d, i) => createIdentity(d, `cust-${i + 1}`));
const custodians = custIds.map((id, i) => ({ id, dir: custDirs[i] }));
const shareFilesIn = (dir) => fs.readdirSync(dir).filter((f) => f.startsWith('custody-share-'));

// A package sealed to the vault BEFORE the split: it must still open after.
const secretDoc = Buffer.from('sealed to the vault before its key was split\n', 'utf8');
const sealedToVault = sealPlaintext(secretDoc, custIds[0], { seal_pub: vaultId.seal_pub, kem_pub: vaultId.kem_pub }, {});
const openWith = (id) => {
  const { frame, body } = parseScriptureFile(sealedToVault.text);
  const fileKey = unsealFileKey(id, frame);
  return openSealedFile(fileKey, frame, armorDecode(body, Buffer.from(frame.armor_seed, 'base64')));
};

// --- license gate -------------------------------------------------------------
console.log('\n[gate] vault-side custody acts are protected operations');
{
  const err = errorOf(() => splitIdentity(vaultDir, vaultId, custodians, { k: 2 }));
  check('an unlicensed store cannot split its identity', !!err && /license/.test(err), err || '');
  check('a refused split writes nothing', !fs.existsSync(path.join(vaultDir, 'custody.json')) && custDirs.every((d) => shareFilesIn(d).length === 0));
}
license(vaultDir);

// --- split --------------------------------------------------------------------
console.log('\n[split] k-of-n across custodians');
check('the vault cannot be its own custodian', !!errorOf(() => splitIdentity(vaultDir, vaultId, [{ id: vaultId, dir: custDirs[0] }, custodians[1]], { k: 2 })));
check('one custodian cannot hold two seats', !!errorOf(() => splitIdentity(vaultDir, vaultId, [custodians[0], custodians[0], custodians[1]], { k: 2 })));
check('a threshold above the custodian count is refused', !!errorOf(() => splitIdentity(vaultDir, vaultId, custodians, { k: 4 })));
check('refused splits left no share packages behind', custDirs.every((d) => shareFilesIn(d).length === 0));
const record = splitIdentity(vaultDir, vaultId, custodians, { k: 2 });
check('split records k=2 of n=3', record.k === 2 && record.n === 3);
check('one package per custodian per key: 3 x 4', record.packages.length === 12
  && CUSTODY_PARTS.every((p) => record.packages.filter((x) => x.part === p).length === 3));
const custodyJson = fs.readFileSync(path.join(vaultDir, 'custody.json'), 'utf8');
check('custody.json carries no private material (all four keys)', !leaks(custodyJson, vaultId));
const shareText = record.packages.map((p) => fs.readFileSync(path.join(custDirs[record.custodians.findIndex((c) => c.label === p.custodian)], p.file), 'utf8')).join('\n');
check('share packages are sealed v4 (no key bytes in the clear)', !leaks(shareText, vaultId) && shareText.startsWith('SCRIPTURE-ARMOR v4\n'));
check('splitting deletes nothing: identity.json is still there', fs.existsSync(path.join(vaultDir, 'identity.json')));
check('status says the whole key is still on disk', (() => { const s = custodyStatus(vaultDir); return s.split && s.plaintext_identity_on_disk && !s.closed; })());

const releasesOf = (i) => record.packages.filter((p) => p.custodian === custIds[i].label).map((p) => releaseShare(custDirs[i], custIds[i], p.file));
const rel01 = [...releasesOf(0), ...releasesOf(1)];
const rel12 = [...releasesOf(1), ...releasesOf(2)];
check('a custodian cannot open another custodian\'s share', !!errorOf(() => releaseShare(custDirs[0], custIds[1], record.packages.find((p) => p.custodian === custIds[0].label).file)));
check('a share file name cannot carry a path', !!errorOf(() => releaseShare(custDirs[0], custIds[0], '../vault/identity.json')));

// --- ceremony -----------------------------------------------------------------
console.log('\n[ceremony] reconstruct in memory, verify, use, zero');
{
  const rec = reconstructIdentity(vaultDir, rel01);
  check('all four fingerprints match the original identity', rec.sealFp === vaultId.sealFp && rec.signFp === vaultId.signFp && rec.kemFp === vaultId.kemFp && rec.mldsaFp === vaultId.mldsaFp);
  check('reconstructed private material is byte-identical', PRIVS.every((f) => rec[f] === vaultId[f]));
  check('the reconstructed identity signs verifiably', verifyPayload(signPayload(rec, { type: 'ceremony-probe', to_seal_fp: null, body: { ok: true } })));
  check('it opens a v4 package sealed to the vault (X25519 + ML-KEM halves both work)', openWith(rec).equals(secretDoc));
  rec.zero();
  check('zero() drops the private material from the object', PRIVS.every((f) => rec[f] === null) && rec.sealPriv === null && rec.kemPriv === null);
  const other = reconstructIdentity(vaultDir, rel12);
  check('a different pair of custodians reconstructs the same identity', other.signFp === vaultId.signFp && other.kem_priv === vaultId.kem_priv);
  other.zero();
  check('one custodian alone is below the threshold', /threshold not met/.test(errorOf(() => reconstructIdentity(vaultDir, releasesOf(0))) || ''));
  check('the same custodian\'s shares twice do not meet the threshold', /threshold not met/.test(errorOf(() => reconstructIdentity(vaultDir, [...releasesOf(0), ...releasesOf(0)])) || ''));
  check('a missing post-quantum share set refuses (classical halves are not enough)', /threshold not met for (kem|mldsa)/.test(errorOf(() => reconstructIdentity(vaultDir, rel01.filter((r) => r.part === 'seal' || r.part === 'sign'))) || ''));
  const tampered = rel01.map((r) => ({ ...r, share: Buffer.from(r.share) }));
  tampered.find((r) => r.part === 'sign').share[7] ^= 0x40;
  check('a tampered share is caught against the recorded public key', /does not match the recorded public key/.test(errorOf(() => reconstructIdentity(vaultDir, tampered)) || ''));
  const sig = thresholdSign(vaultDir, rel01, Buffer.from('update-record'));
  check('threshold signing verifies under the vault sign key', crypto.verify(null, Buffer.from('update-record'), vaultId.signPub, sig));
}

// --- shares from another vault ---------------------------------------------------
{
  const v2Dir = mk('vault-2');
  const v2 = createIdentity(v2Dir, 'vault-2');
  license(v2Dir);
  const c2Dirs = [1, 2].map((i) => mk(`v2-cust-${i}`));
  const c2 = c2Dirs.map((d, i) => ({ id: createIdentity(d, `v2-cust-${i + 1}`), dir: d }));
  const r2 = splitIdentity(v2Dir, v2, c2, { k: 2 });
  const foreign = r2.packages.filter((p) => p.custodian === c2[0].id.label).map((p) => releaseShare(c2[0].dir, c2[0].id, p.file));
  check('shares cut for a different vault are refused by name', /different vault/.test(errorOf(() => reconstructIdentity(vaultDir, [...releasesOf(0), ...foreign])) || ''));
  // retire must not remove an identity the split does not cover
  fs.copyFileSync(path.join(vaultDir, 'identity.json'), path.join(tmp, 'identity.keep'));
  fs.copyFileSync(path.join(v2Dir, 'identity.json'), path.join(vaultDir, 'identity.json'));
  check('retire refuses when identity.json is not the split identity, and removes nothing',
    /not the identity this split covers/.test(errorOf(() => retireIdentity(vaultDir, rel01)) || '') && fs.existsSync(path.join(vaultDir, 'identity.json')));
  fs.copyFileSync(path.join(tmp, 'identity.keep'), path.join(vaultDir, 'identity.json'));
  fs.rmSync(path.join(tmp, 'identity.keep'));
}

// --- license gate on the ceremony ---------------------------------------------------
{
  clearTotpSession(vaultDir);
  const err = errorOf(() => reconstructIdentity(vaultDir, rel01));
  check('without a verified 2FA session the ceremony is refused', !!err && /license/.test(err), err || '');
  check('…and so is retiring the identity', /license/.test(errorOf(() => retireIdentity(vaultDir, rel01)) || '') && fs.existsSync(path.join(vaultDir, 'identity.json')));
  const rec = licenseTestStore(vaultDir);
  // a fresh TOTP step: the code used above cannot be replayed
  const r = verifyTotp(vaultDir, totpCode(rec.secret, Date.now() + 30000), { atMs: Date.now() + 30000 });
  check('test setup: 2FA re-verified', r.ok === true, JSON.stringify(r).slice(0, 120));
}

// --- retire: take the whole key off this machine ---------------------------------------
console.log('\n[retire] the plaintext identity leaves the vault store');
{
  // The pre-migration backup holds the same private keys in the clear.
  fs.copyFileSync(path.join(vaultDir, 'identity.json'), path.join(vaultDir, 'identity.json.pre-migration-backup'));
  check('retire refuses below the threshold and removes nothing',
    /threshold not met/.test(errorOf(() => retireIdentity(vaultDir, releasesOf(0))) || '') && fs.existsSync(path.join(vaultDir, 'identity.json')));
  const out = retireIdentity(vaultDir, rel01);
  check('retire removes identity.json and its pre-migration backup', out.retired && out.removed.length === 2
    && !fs.existsSync(path.join(vaultDir, 'identity.json')) && !fs.existsSync(path.join(vaultDir, 'identity.json.pre-migration-backup')));
  check('the vault store alone holds no usable identity', loadIdentity(vaultDir) === null);
  const left = fs.readdirSync(vaultDir).map((f) => { try { return fs.readFileSync(path.join(vaultDir, f), 'utf8'); } catch { return ''; } }).join('\n');
  check('no file left in the vault store contains any private key', !leaks(left, vaultId));
  check('status reports the flaw closed for this store', custodyStatus(vaultDir).closed === true);
  const rec = reconstructIdentity(vaultDir, rel12);
  check('custodians alone restore the identity after the plaintext is gone', rec.signFp === vaultId.signFp && openWith(rec).equals(secretDoc));
  // --- recovery legs ---
  console.log('\n[recovery] three legs in three places + a custodian co-signature');
  const legDirs = [1, 2, 3].map((i) => mk(`leg-${i}`));
  const legs = legDirs.map((legDir, i) => buildRecoveryLeg(vaultDir, rec, custDirs[i], custIds[i],
    record.packages.filter((p) => p.custodian === custIds[i].label).map((p) => p.file), legDir));
  rec.zero();
  const st3 = recoveryStatus(legDirs);
  check('three legs in three places meet the floor', st3.ok && st3.legs === 3 && st3.floor === 3);
  check('two legs are below the floor', !recoveryStatus(legDirs.slice(0, 2)).ok);
  const act = recoveryAct(custIds[0], legs[0].digest);
  check('a recovery act is a custodian signature over the leg digest', verifyPayload(act) && act.body.leg_digest === legs[0].digest);
  const legFrame = parseScriptureFile(fs.readFileSync(path.join(legDirs[0], RECOVERY_SET_FILE), 'utf8')).frame;
  check('a leg is sealed to the threshold identity', legFrame.recipient_seal_fp === vaultId.sealFp);
  check('a custodian alone cannot open a leg', !!errorOf(() => unsealFileKey(custIds[0], legFrame)));
}

fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\ncustody battery: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
