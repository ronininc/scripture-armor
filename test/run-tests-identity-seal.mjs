// Scripture Armor — identity sealed at rest.
// Proves: a sealed identity.json contains no private key bytes; it opens
// only with the unlock passphrase (which is never in the store); a wrong
// passphrase, a missing one, or any edit to the file refuses; everything
// that used the identity before still works once it is unlocked; a new
// identity created with a passphrase configured never touches disk in the
// clear; and the daemon starts from a sealed store, refuses cleanly
// without the passphrase, and reports which state its store is in.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import {
  createIdentity, loadIdentity, identityAtRest, sealIdentityAtRest, unsealIdentityAtRest,
  sealPlaintext, parseScriptureFile, unsealFileKey, openSealedFile, armorDecode,
  signPayload, verifyPayload, publicBlock,
  IDENTITY_PASSPHRASE_ENV as ENV, IDENTITY_PASSPHRASE_FILE_ENV as ENV_FILE,
} from '../armor.mjs';
import { custodyStatus } from '../custody.mjs';
import { licenseTestStore, licenseTestDaemon } from './license-helper.mjs';

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) { pass++; console.log(`PASS  ${name}${extra ? ' — ' + extra : ''}`); }
  else { fail++; console.log(`FAIL  ${name}${extra ? ' — ' + extra : ''}`); }
}
const errorOf = (fn) => { try { fn(); return null; } catch (e) { return String(e.message || e); } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const ROOT = path.dirname(path.dirname(new URL(import.meta.url).pathname));
const NODE = process.execPath;
const ARMOR = path.join(ROOT, 'armor.mjs');
const VAULTD = path.join(ROOT, 'vaultd.mjs');
const OPENER = path.join(ROOT, 'open-standalone.mjs');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-idseal-'));
const mk = (name) => { const d = path.join(tmp, name); fs.mkdirSync(d, { recursive: true, mode: 0o700 }); return d; };
const PASS = 'correct horse battery staple';
const PRIVS = ['seal_priv', 'sign_priv', 'kem_priv', 'mldsa_priv'];
const idFile = (dir) => path.join(dir, 'identity.json');
const leaks = (text, id) => PRIVS.some((f) => text.includes(id[f]));
// A fresh process: no in-memory copy of an identity this suite already opened.
const baseEnv = () => { const e = { ...process.env }; delete e[ENV]; delete e[ENV_FILE]; return e; };
const cli = (script, args, env = {}) => spawnSync(NODE, [script, ...args], { env: { ...baseEnv(), ...env }, encoding: 'utf8' });
delete process.env[ENV]; delete process.env[ENV_FILE];

// --- the flaw, as it stood ----------------------------------------------------
console.log('\n[before] a plaintext identity');
const dir = mk('vault');
const plainId = createIdentity(dir, 'vault');
const peerDir = mk('peer');
const peer = createIdentity(peerDir, 'peer');
check('a new identity with no passphrase configured is plaintext at rest', identityAtRest(dir) === 'plaintext');
check('…and its file hands over all four private keys', PRIVS.every((f) => fs.readFileSync(idFile(dir), 'utf8').includes(plainId[f])));
const blockBefore = publicBlock(plainId);
// A package sealed to this identity before it was sealed at rest.
const secret = Buffer.from('sealed to the vault before its identity was sealed at rest\n', 'utf8');
const pkg = sealPlaintext(secret, peer, { seal_pub: plainId.seal_pub, kem_pub: plainId.kem_pub }, {});
const pkgFile = path.join(tmp, 'pkg.scripture'); fs.writeFileSync(pkgFile, pkg.text);
const openWith = (id) => {
  const { frame, body } = parseScriptureFile(pkg.text);
  return openSealedFile(unsealFileKey(id, frame), frame, armorDecode(body, Buffer.from(frame.armor_seed, 'base64')));
};

// --- sealing refuses unsafe setups ------------------------------------------------
console.log('\n[seal] refusals');
check('sealing with no passphrase configured is refused', /set SCRIPTURE_IDENTITY_PASSPHRASE/.test(errorOf(() => sealIdentityAtRest(dir)) || ''));
process.env[ENV] = 'short';
check('a short passphrase is refused', /at least 12 characters/.test(errorOf(() => sealIdentityAtRest(dir)) || ''));
delete process.env[ENV];
fs.writeFileSync(path.join(dir, 'pass.txt'), PASS + '\n');
process.env[ENV_FILE] = path.join(dir, 'pass.txt');
check('a passphrase file kept inside the identity store is refused', /inside the identity store/.test(errorOf(() => sealIdentityAtRest(dir)) || ''));
delete process.env[ENV_FILE]; fs.rmSync(path.join(dir, 'pass.txt'));
check('every refusal left the identity untouched', identityAtRest(dir) === 'plaintext' && loadIdentity(dir).signFp === plainId.signFp);

// --- seal ---------------------------------------------------------------------------
console.log('\n[seal] the private keys leave the disk');
fs.copyFileSync(idFile(dir), path.join(dir, 'identity.json.pre-migration-backup')); // same keys, in the clear
process.env[ENV] = PASS;
const out = sealIdentityAtRest(dir);
check('seal reports the identity it sealed', out.sealed && out.sign_fp === plainId.signFp);
check('the store now reports sealed', identityAtRest(dir) === 'sealed');
const sealedText = fs.readFileSync(idFile(dir), 'utf8');
check('the sealed file contains none of the four private keys', !leaks(sealedText, plainId));
check('the plaintext pre-migration backup is gone', out.backup_removed && !fs.existsSync(path.join(dir, 'identity.json.pre-migration-backup')));
const everything = fs.readdirSync(dir).map((f) => { try { return fs.readFileSync(path.join(dir, f), 'utf8'); } catch { return ''; } }).join('\n');
check('no file left in the store contains a private key', !leaks(everything, plainId));
check('the public halves stay readable without the passphrase', (() => { const o = JSON.parse(sealedText); return o.seal_pub === plainId.seal_pub && o.kem_pub === plainId.kem_pub && !!o.sealed.ct; })());
check('the file stays mode 0600', (fs.statSync(idFile(dir)).mode & 0o777) === 0o600);
check('sealing twice is refused', /already sealed/.test(errorOf(() => sealIdentityAtRest(dir)) || ''));
check('custody status counts a sealed identity as closed, not as a plaintext key on disk', (() => { const s = custodyStatus(dir); return s.closed && !s.plaintext_identity_on_disk && s.identity_at_rest === 'sealed'; })());

// --- unlocked, it is the same identity ----------------------------------------------
console.log('\n[use] unlocked, nothing else changes');
const id = loadIdentity(dir);
check('same fingerprints and the same private material', id.signFp === plainId.signFp && id.kemFp === plainId.kemFp && PRIVS.every((f) => id[f] === plainId[f]));
check('the store integrity tag still verifies', id.integrity === plainId.integrity);
check('it signs verifiably', verifyPayload(signPayload(id, { type: 'probe', to_seal_fp: null, body: {} })));
check('it opens a package sealed to it before the change', openWith(id).equals(secret));

// --- locked: other processes ---------------------------------------------------------
console.log('\n[locked] without the passphrase the store is ciphertext');
const none = cli(ARMOR, ['identity', '--identity-dir', dir]);
check('no passphrase: the CLI refuses and prints no key', none.status !== 0 && /sealed at rest/.test(none.stderr) && !leaks(none.stdout + none.stderr, plainId), none.stderr.trim().slice(0, 90));
const wrong = cli(ARMOR, ['identity', '--identity-dir', dir], { [ENV]: 'not the passphrase at all' });
check('wrong passphrase: refused', wrong.status !== 0 && /could not unlock/.test(wrong.stderr));
const right = cli(ARMOR, ['identity', '--identity-dir', dir], { [ENV]: PASS });
check('right passphrase: the same public block as before sealing', right.status === 0 && right.stdout.trim() === blockBefore && /at rest:\s+sealed/.test(right.stderr));
const passFile = path.join(mk('secrets'), 'armor-pass'); fs.writeFileSync(passFile, PASS + '\n', { mode: 0o600 });
const viaFile = cli(ARMOR, ['identity', '--identity-dir', dir], { [ENV_FILE]: passFile });
check('a passphrase file outside the store unlocks it', viaFile.status === 0 && viaFile.stdout.trim() === blockBefore);
const opened = cli(OPENER, [pkgFile, '--identity-dir', dir, '--out', path.join(tmp, 'out.bin')], { [ENV]: PASS });
check('the standalone opener opens a package with the sealed identity', opened.status === 0 && fs.existsSync(path.join(tmp, 'out.bin')) && fs.readFileSync(path.join(tmp, 'out.bin')).equals(secret), (opened.stderr || '').trim().slice(0, 100));
check('…and refuses without the passphrase', cli(OPENER, [pkgFile, '--identity-dir', dir]).status !== 0);

// --- tampering ----------------------------------------------------------------------------
console.log('\n[tamper] any edit to the sealed file refuses');
const tamper = (label, edit) => {
  const d = mk(`tamper-${label}`);
  const o = JSON.parse(sealedText); edit(o);
  fs.writeFileSync(idFile(d), JSON.stringify(o, null, 2), { mode: 0o600 });
  return cli(ARMOR, ['identity', '--identity-dir', d], { [ENV]: PASS });
};
check('a swapped public key', tamper('pub', (o) => { o.sign_pub = peer.sign_pub; }).status !== 0);
check('a changed label', tamper('label', (o) => { o.label = 'someone-else'; }).status !== 0);
check('a flipped ciphertext byte', tamper('ct', (o) => { const b = Buffer.from(o.sealed.ct, 'base64'); b[40] ^= 1; o.sealed.ct = b.toString('base64'); }).status !== 0);
const weak = tamper('kdf', (o) => { o.sealed.N = 2; });
check('weakened key-derivation parameters are refused by name', weak.status !== 0 && /out-of-range/.test(weak.stderr));
check('an untouched copy of the same file still opens', tamper('none', () => {}).status === 0);

// --- born sealed ----------------------------------------------------------------------------
console.log('\n[new] with a passphrase configured a new identity is born sealed');
{
  const d = mk('born-sealed');
  const made = cli(ARMOR, ['identity', '--identity-dir', d, '--label', 'born'], { [ENV]: PASS });
  check('created', made.status === 0 && /identity created/.test(made.stderr));
  const text = fs.readFileSync(idFile(d), 'utf8');
  check('its file was never plaintext: sealed, and no private field names in it', identityAtRest(d) === 'sealed' && !/_priv/.test(text));
  check('no pre-migration backup was left behind', !fs.existsSync(path.join(d, 'identity.json.pre-migration-backup')));
  const short = cli(ARMOR, ['identity', '--identity-dir', mk('born-short')], { [ENV]: 'tiny' });
  check('a short passphrase refuses to create rather than writing plaintext', short.status !== 0 && !fs.existsSync(idFile(path.join(tmp, 'born-short'))));
}

// --- the daemon ----------------------------------------------------------------------------
console.log('\n[daemon] vaultd starts from a sealed store');
async function daemon(idDir, env) {
  const sock = path.join(idDir, 'v.sock');
  const proc = spawn(NODE, [VAULTD, 'serve', '--identity-dir', idDir, '--socket', sock, '--out-dir', path.join(idDir, 'out')],
    { env: { ...baseEnv(), ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = ''; proc.stderr.on('data', (d) => { stderr += d; });
  let exit = null; proc.on('exit', (code) => { exit = code; });
  const status = () => cli(VAULTD, ['status', '--socket', sock, '--identity-dir', idDir], env);
  let up = false;
  for (let i = 0; i < 60 && !up && exit === null; i++) {
    await sleep(150);
    if (fs.existsSync(sock)) { const st = status(); up = st.status === 0 && st.stdout.includes('"ok":true'); }
  }
  return { proc, sock, up, status, stderr: () => stderr, exit: () => exit };
}
{
  process.env[ENV] = PASS; // the license test helper and this process read the sealed store
  licenseTestStore(dir);
  const locked = await daemon(dir, {});
  for (let i = 0; i < 40 && locked.exit() === null; i++) await sleep(100);
  check('without the passphrase the daemon refuses to start (exit 78) and says why', locked.exit() === 78 && /sealed at rest/.test(locked.stderr()), locked.stderr().trim().slice(0, 100));
  try { locked.proc.kill('SIGKILL'); } catch {}

  const d = await daemon(dir, { [ENV]: PASS });
  check('with the passphrase the daemon comes up on the sealed store', d.up, d.stderr().trim().slice(0, 160));
  if (d.up) {
    await licenseTestDaemon(d.sock, dir);
    const st = d.status();
    check('its owner status reports identity_at_rest: sealed', /"identity_at_rest":"sealed"/.test(st.stdout), st.stdout.slice(0, 120));
    check('it serves the same identity', st.stdout.includes(plainId.signFp));
    check('no plaintext warning on a sealed store', !/PLAINTEXT at rest/.test(d.stderr()));
  }
  try { d.proc.kill('SIGTERM'); } catch {}
  await sleep(300);
  check('the running daemon wrote no private key into its store', !leaks(fs.readdirSync(dir).map((f) => { try { return fs.readFileSync(path.join(dir, f), 'utf8'); } catch { return ''; } }).join('\n'), plainId));

  delete process.env[ENV];
  const plainDir = mk('plain-daemon'); createIdentity(plainDir, 'plain'); licenseTestStore(plainDir);
  const p = await daemon(plainDir, {});
  check('a plaintext store still starts, with a warning naming the fix', p.up && /PLAINTEXT at rest/.test(p.stderr()) && /seal-identity/.test(p.stderr()));
  if (p.up) check('…and its status reports identity_at_rest: plaintext', /"identity_at_rest":"plaintext"/.test(p.status().stdout));
  try { p.proc.kill('SIGTERM'); } catch {}
}

// --- reverse ----------------------------------------------------------------------------
console.log('\n[unseal] deliberate, and only with the passphrase');
check('unsealing without the passphrase is refused', cli(ARMOR, ['unseal-identity', '--identity-dir', dir]).status !== 0 && identityAtRest(dir) === 'sealed');
process.env[ENV] = PASS;
unsealIdentityAtRest(dir);
delete process.env[ENV];
check('unsealed: plaintext again, same identity, no passphrase needed', identityAtRest(dir) === 'plaintext' && cli(ARMOR, ['identity', '--identity-dir', dir]).stdout.trim() === blockBefore);

await sleep(200);
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\nidentity-seal battery: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
