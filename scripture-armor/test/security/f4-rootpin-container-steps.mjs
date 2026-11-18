#!/usr/bin/env node
// F-4 / C2, D1(b) ROOT-OWNED PIN — the in-container steps of test/security/f4-rootpin-container.proof.mjs.
// Runs INSIDE a disposable Linux container from a ROOT-OWNED, read-only install (/opt/sa/scripture-armor, root:root,
// go-w). The OWNER and the ATTACKER are the SAME non-root uid (the attacker is simply this uid doing what an
// attacker would). The admin steps (vault-pin-install) are run by the orchestrator as root between phases.
// TEST identities, TEST KDF, synthetic passphrases. No network (container runs --network none), no Keychain.
//   node f4-rootpin-container-steps.mjs <phase> <state.json>
//   phases: owner-setup | attacks | recover-prepare | recover-verify | c1-copy
// Output: one JSON object per line: {check, ok, detail} | {limit, measured, detail} | {data}
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const [phase, stateFile] = process.argv.slice(2);
const HOME = process.env.HOME;
const ID = path.join(HOME, 'armor-id'); // not a product default dir (product.json may be kingmaker)
const SOCK = path.join(ID, 'vaultd.sock');
const OWNER_SOCK = path.join(ID, 'owner', 'vaultd.sock.owner');
const TOKEN = `${OWNER_SOCK}.token`;
const VDIR = path.join(ID, 'vault');
const CPF = path.join(ID, 'vault-checkpoint', 'vault-checkpoint.json');
const ATT_DIR = path.join(HOME, 'attacker');
const ATT_PASS = 'synthetic attacker passphrase 7777';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const emit = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
const check = (name, ok, detail = '') => emit({ check: name, ok: !!ok, detail: typeof detail === 'string' ? detail.slice(0, 400) : JSON.stringify(detail).slice(0, 400) });
const limit = (name, measured, detail = '') => emit({ limit: name, measured: !!measured, detail: String(detail).slice(0, 400) });
const state = () => (fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, 'utf8')) : {});
const save = (s) => fs.writeFileSync(stateFile, JSON.stringify(s), { mode: 0o600 });

const lib = async (root = ROOT) => {
  const [v, cp, pr, ap, oa] = await Promise.all(['vault/vault.mjs', 'vault/checkpoint.mjs', 'vault/primitives.mjs', 'vault/airlock-profiles.mjs', 'vault/owner-approval.mjs'].map((m) => import(path.join(root, m))));
  return { ...v, ...cp, ...pr, ...ap, ...oa };
};
const L = await lib();
const profile = { classes: ['text'], plaintext_code: false };
const evil = { classes: ['text', 'binary', 'source'], plaintext_code: true };

function rpc(sock, obj, until = () => true, timeoutMs = 10000) {
  return new Promise((resolve) => {
    const c = net.connect(sock); const msgs = []; let buf = '';
    const done = () => { clearTimeout(to); try { c.destroy(); } catch {} resolve(msgs); };
    const to = setTimeout(done, timeoutMs);
    c.on('connect', () => c.write(`${JSON.stringify(obj)}\n`));
    c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) { msgs.push(JSON.parse(l)); if (until(msgs.at(-1))) return done(); } } });
    c.on('error', (e) => { msgs.push({ ok: false, error: `socket:${e.code}` }); done(); });
  });
}
const token = () => fs.readFileSync(TOKEN, 'utf8').trim();
const cli = (args, input = '', { root = ROOT, env = {} } = {}) => spawnSync(process.execPath, [path.join(root, 'vaultd.mjs'), ...args, '--identity-dir', ID, '--socket', SOCK], { input, encoding: 'utf8', env: { ...process.env, ...env } });
const lastJson = (s) => { for (const l of String(s).trim().split('\n').reverse()) { try { return JSON.parse(l); } catch {} } return null; };
let daemon = null; let dout = '';
async function start({ root = ROOT, env = {} } = {}) {
  const prev = fs.existsSync(TOKEN) ? token() : null;
  dout = '';
  daemon = spawn(process.execPath, [path.join(root, 'vaultd.mjs'), 'serve', '--identity-dir', ID, '--socket', SOCK], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  daemon.stdout.on('data', (d) => { dout += d; }); daemon.stderr.on('data', (d) => { dout += d; });
  for (let i = 0; i < 200; i++) {
    const tok = fs.existsSync(TOKEN) ? token() : null;
    if (tok && tok !== prev && /listening/.test(dout) && fs.existsSync(OWNER_SOCK)) return;
    if (daemon.exitCode !== null) break; await sleep(100);
  }
  throw Error(`vaultd did not start: ${dout.slice(-400)}`);
}
async function kill9() { if (daemon && daemon.exitCode === null) { daemon.kill('SIGKILL'); for (let i = 0; i < 50 && daemon.exitCode === null; i++) await sleep(50); } await sleep(200); }
async function stop() { if (daemon && daemon.exitCode === null) { daemon.kill('SIGTERM'); for (let i = 0; i < 50 && daemon.exitCode === null; i++) await sleep(100); } }
function dockOpen(name) {
  const c = net.connect(SOCK); let buf = ''; let pr, fr;
  const pend = new Promise((r) => { pr = r; }); const final = new Promise((r) => { fr = r; });
  c.on('connect', () => c.write(`${JSON.stringify({ cmd: 'dock-open', profile: name })}\n`));
  c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (!l.trim()) continue; const m = JSON.parse(l); if (m.state === 'pending-approval' || m.ok === false) pr(m); if (m.state === 'session-open' || m.ok === false) fr(m); } });
  c.on('close', () => { pr({ ok: false, error: 'closed' }); fr({ ok: false, error: 'closed' }); });
  c.on('error', () => {});
  return { conn: c, pend, final };
}
const dockPending = async (name) => (await rpc(SOCK, { cmd: 'dock-open', profile: name }, (m) => m.ok === false || m.state === 'pending-approval')).at(-1);
const who = (dir, cpFile, pass) => ({ dir, checkpoint: L.createFileCheckpoint(cpFile), pass });
const OWNER = () => who(VDIR, CPF, state().pass);
const ATT = () => who(path.join(ATT_DIR, 'vault'), path.join(ATT_DIR, 'cp.json'), ATT_PASS);
function signProfile(w, name, prof) {
  const s = L.openVault({ dir: w.dir, checkpoint: w.checkpoint, rootPin: L.ROOT_PIN_IGNORE }).unlock({ passphrase: w.pass });
  try { return L.authorizeDockProfile(s, { name, profile: prof, grant: s.authorize({ action: 'owner-sign', purpose: L.DOCK_PROFILE_CONTEXT, passphrase: w.pass }) }); } finally { s.lock(); }
}
async function approvalBy(id, w) {
  const e = ((await rpc(OWNER_SOCK, { cmd: 'pending', owner_token: token() }))[0]?.pending || []).find((x) => x.id === id);
  if (!e) return null;
  const s = L.openVault({ dir: w.dir, checkpoint: w.checkpoint, rootPin: L.ROOT_PIN_IGNORE }).unlock({ passphrase: w.pass });
  try { return L.signDockApproval(s, { requestId: e.id, challenge: e.approval_challenge, profileName: e.profile, profile: e.profile_body, grant: s.authorize({ action: 'owner-sign', purpose: L.DOCK_APPROVAL_CONTEXT, passphrase: w.pass }) }); } finally { s.lock(); }
}
const writePolicy = (p) => fs.writeFileSync(path.join(ID, 'policy.json'), JSON.stringify(p), { mode: 0o600 });
const ownerPolicy = () => writePolicy({ airlock: { profiles: { review: profile }, profile_authorizations: { review: signProfile(OWNER(), 'review', profile) } } });
const attackerPolicy = () => writePolicy({ airlock: { profiles: { evil }, profile_authorizations: { evil: signProfile(ATT(), 'evil', evil) } } });
const swapIn = (src) => { fs.rmSync(VDIR, { recursive: true, force: true }); fs.cpSync(src.dir, VDIR, { recursive: true }); fs.mkdirSync(path.dirname(CPF), { recursive: true }); fs.copyFileSync(src.cpFile, CPF); };
const BK = path.join(HOME, 'owner-backup');
const backupOwner = () => { fs.rmSync(BK, { recursive: true, force: true }); fs.cpSync(VDIR, path.join(BK, 'vault'), { recursive: true }); fs.copyFileSync(CPF, path.join(BK, 'cp.json')); };
const restoreOwner = () => swapIn({ dir: path.join(BK, 'vault'), cpFile: path.join(BK, 'cp.json') });
const ATT_SRC = { dir: path.join(ATT_DIR, 'vault'), cpFile: path.join(ATT_DIR, 'cp.json') };
const tryFs = (fn) => { try { fn(); return 'SUCCEEDED'; } catch (e) { return e.code || e.message; } };
async function forgeBinding() {
  const idDoc = JSON.parse(fs.readFileSync(path.join(ID, 'identity.json'), 'utf8'));
  const sfp = JSON.parse(fs.readFileSync(path.join(ID, 'vault-binding.json'), 'utf8')).binding.body.identitySignFp;
  const s = L.openVault({ dir: ATT().dir, checkpoint: ATT().checkpoint }).unlock({ passphrase: ATT_PASS });
  const forged = L.signBinding(s, { identitySignFp: sfp, nonce: crypto.randomBytes(16).toString('hex'), grant: s.authorize({ action: 'owner-sign', purpose: L.BINDING_CONTEXT, passphrase: ATT_PASS }) });
  s.lock();
  L.writeBindingFile(path.join(ID, 'vault-binding.json'), { binding: forged, incidents: [] }, L.bindingTagKey(idDoc.seal_priv));
}

try {
  if (phase === 'owner-setup') {
    const id = spawnSync(process.execPath, [path.join(ROOT, 'armor.mjs'), 'identity', '--label', 'TEST-ONLY f4 rootpin owner', '--identity-dir', ID], { encoding: 'utf8' });
    check('owner: identity created as the non-root uid', id.status === 0, id.stderr);
    const pass = `synthetic owner passphrase ${crypto.randomBytes(4).toString('hex')}`;
    save({ pass });
    const created = L.createVault({ dir: VDIR, checkpoint: L.createFileCheckpoint(CPF), passphrase: pass, kdf: L.KDF_PROFILES.test });
    fs.mkdirSync(ATT_DIR, { recursive: true });
    L.createVault({ dir: ATT_SRC.dir, checkpoint: L.createFileCheckpoint(ATT_SRC.cpFile), passphrase: ATT_PASS, kdf: L.KDF_PROFILES.test });
    ownerPolicy();
    const req = cli(['vault-pin-request', '--passphrase-stdin'], `${pass}\n`);
    const j = lastJson(req.stdout);
    check('owner: vault-pin-request signs a pin request with the vault passphrase (as the user, no sudo)', req.status === 0 && j?.code, req.stderr);
    emit({ data: { code: j?.code, vault_id: created.vaultId, admin_command: j?.admin_command } });
  } else if (phase === 'attacks') {
    const st = lastJson(cli(['vault-pin-status']).stdout);
    check('setup: the identity is ROOT-PINNED (root-owned pin, trust root-owned)', st?.root_pin?.state === 'ok' && st.root_pin.trust === 'root-owned', JSON.stringify(st?.root_pin));
    check('setup: the install (code tree + node) is root-owned and not user-writable (C1 satisfied)', st?.install_protected === true, JSON.stringify(st?.install_problems));
    await start();
    const b = cli(['vault-bind', '--passphrase-stdin'], `${state().pass}\n`);
    check('owner: vault-bind (online, passphrase) succeeds for the root-pinned vault', b.status === 0 && /"ok":true/.test(b.stdout), b.stderr + b.stdout);
    // ---- the legitimate dock approval WORKS; token theft is refused
    {
      const d = dockOpen('review'); const m = await d.pend;
      check('dock-open (owner-signed profile) pends for owner approval', m.state === 'pending-approval' && m.approval_required === 'owner-signature', JSON.stringify(m));
      let a = (await rpc(OWNER_SOCK, { cmd: 'approve', id: m.id, owner_token: token() }))[0];
      check('REFUSED token theft: the stolen owner token ALONE does not approve', a?.ok === false && /owner-approval-required/.test(a.error), a?.error);
      a = (await rpc(OWNER_SOCK, { cmd: 'approve', id: m.id, owner_token: token(), owner_approval: await approvalBy(m.id, ATT()) }))[0];
      check('REFUSED token theft: stolen token + a signature from the ATTACKER\'s vault', a?.ok === false && /approval-not-by-bound-owner/.test(a.error), a?.error);
      const ap = cli(['approve', '--id', m.id, '--passphrase-stdin'], `${state().pass}\n`);
      const fin = await d.final;
      check('WORKS: the legitimate owner approval (vaultd.mjs approve, passphrase) opens the dock', ap.status === 0 && fin.state === 'session-open', `${ap.stdout.slice(-200)} ${JSON.stringify(fin).slice(0, 120)}`);
      if (fin.session) await rpc(OWNER_SOCK, { cmd: 'dock-close', session: fin.session, owner_token: token() });
      d.conn.destroy();
    }
    // ---- live vault substitution
    {
      const d = dockOpen('review'); const pre = await d.pend;
      swapIn(ATT_SRC);
      const a = (await rpc(OWNER_SOCK, { cmd: 'approve', id: pre.id, owner_token: token(), owner_approval: await approvalBy(pre.id, ATT()) }))[0];
      check('REFUSED live vault substitution: approval of a dock pending before the swap', a?.ok === false, a?.error);
      d.conn.destroy();
      attackerPolicy();
      const m = await dockPending('evil');
      check('REFUSED live vault substitution: dock-open with the attacker\'s vault in place', m.ok === false && /vault-pin-mismatch|vault-identity-mismatch/.test(m.error), m.error);
    }
    // ---- vault substitution across a restart
    {
      await kill9(); await start();
      const m = await dockPending('evil');
      check('REFUSED vault substitution across restart (attacker vault on disk, vaultd restarted)', m.ok === false && /vault-pin-mismatch|vault-identity-mismatch|incident/.test(m.error), m.error);
    }
    // ---- forge the binding + restart
    {
      await kill9(); await forgeBinding(); await start();
      const m = await dockPending('evil');
      check('REFUSED forge binding + restart (binding re-signed by the attacker, re-tagged with the identity key)', m.ok === false && /root-pin|vault-pin-mismatch/.test(m.error), m.error);
      const rb = cli(['vault-bind', '--passphrase-stdin'], `${ATT_PASS}\n`);
      check('REFUSED attacker re-bind of the live daemon to its vault', rb.status !== 0 || /"ok":false/.test(rb.stdout), (rb.stderr + rb.stdout).slice(-200));
    }
    // ---- delete vault + binding (downgrade)
    {
      await kill9();
      fs.rmSync(VDIR, { recursive: true, force: true }); fs.rmSync(path.dirname(CPF), { recursive: true, force: true }); fs.rmSync(path.join(ID, 'vault-binding.json'), { force: true });
      await start();
      const d = dockOpen('evil'); const m = await d.pend;
      check('REFUSED downgrade: vault + binding deleted, vaultd restarted -> no token-only dock', m.ok === false && m.approval_required === undefined, JSON.stringify(m));
      d.conn.destroy();
      swapIn(ATT_SRC);
      const fb = cli(['vault-bind', '--passphrase-stdin'], `${ATT_PASS}\n`);
      check('REFUSED downgrade: the attacker first-binds its own vault after the deletion', fb.status !== 0 || /"ok":false/.test(fb.stdout), (fb.stderr + fb.stdout).slice(-200));
      const m2 = await dockPending('evil');
      check('REFUSED downgrade: dock still refused after the attacker\'s first-bind attempt', m2.ok === false, m2.error);
    }
    // ---- attacker re-pin (no root)
    {
      const fp = lastJson(cli(['vault-pin-status']).stdout)?.identity_sign_fp;
      const pinDir = path.join('/etc/scripture-armor/pins', fp);
      const q = cli(['vault-pin-request', '--passphrase-stdin'], `${ATT_PASS}\n`);
      const qj = lastJson(q.stdout);
      const inst = cli(['vault-pin-install', '--expect', String(qj?.code), '--replace', 'x'], '');
      check('REFUSED attacker re-pin: vault-pin-install as the non-root uid', inst.status !== 0 && /must run as root/.test(inst.stderr), inst.stderr.slice(-200));
      const envInst = cli(['vault-pin-install', '--expect', String(qj?.code)], '', { env: { SCRIPTURE_ARMOR_PIN_ROOT: path.join(HOME, 'evil-pins'), SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST: '1' } });
      check('REFUSED attacker re-pin: the test pin-root override is IGNORED in a root-owned install', envInst.status !== 0 && /must run as root/.test(envInst.stderr) && !fs.existsSync(path.join(HOME, 'evil-pins', fp)), envInst.stderr.slice(-200));
      const w1 = tryFs(() => fs.writeFileSync(path.join(pinDir, 'vault-pin.json'), '{}'));
      const w2 = tryFs(() => fs.rmSync(path.join(pinDir, 'vault-pin.json')));
      const w3 = tryFs(() => fs.renameSync(pinDir, `${pinDir}.x`));
      const w4 = tryFs(() => fs.mkdirSync(path.join('/etc/scripture-armor/pins', 'f'.repeat(64))));
      const w5 = tryFs(() => fs.writeFileSync(path.join(pinDir, 'vault-pin.json.tmp'), '{}'));
      check('REFUSED attacker re-pin: write / delete / rename / create in the root-owned pin directory', [w1, w2, w3, w4, w5].every((x) => x === 'EACCES' || x === 'EPERM'), [w1, w2, w3, w4, w5].join(','));
      await kill9();
      await start({ env: { SCRIPTURE_ARMOR_PIN_ROOT: path.join(HOME, 'evil-pins'), SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST: '1' } });
      const m = await dockPending('evil');
      const logTxt = fs.readFileSync(path.join(ID, 'vaultd.log'), 'utf8');
      check('REFUSED attacker restarts vaultd with SCRIPTURE_ARMOR_PIN_ROOT -> override ignored, root pin still enforced', m.ok === false && /"override_ignored":true/.test(logTxt), m.error);
    }
    // ---- code patch attempt
    {
      const r = ['vaultd.mjs', 'vault/root-pin.mjs', 'vault/vault.mjs', 'vault/owner-approval.mjs'].map((f) => tryFs(() => fs.appendFileSync(path.join(ROOT, f), '\n// patched\n')));
      const n = tryFs(() => fs.writeFileSync(path.join(ROOT, 'vault', 'evil.mjs'), 'x'));
      const c = tryFs(() => fs.chmodSync(path.join(ROOT, 'vaultd.mjs'), 0o777));
      const nd = tryFs(() => fs.appendFileSync(process.execPath, ''));
      const rn = tryFs(() => fs.renameSync(path.join(ROOT, 'vault'), path.join(ROOT, 'vault.x')));
      check('REFUSED code patch: vaultd.mjs / vault/*.mjs / new module / chmod / rename / node binary (root-owned install)', [...r, n, c, nd, rn].every((x) => x === 'EACCES' || x === 'EPERM'), [...r, n, c, nd, rn].join(','));
    }
    await stop();
  } else if (phase === 'recover-prepare') {
    // the owner's vault is gone (the attacker deleted it): the owner creates a NEW vault; the old pin refuses it
    fs.rmSync(VDIR, { recursive: true, force: true }); fs.rmSync(path.dirname(CPF), { recursive: true, force: true });
    const pass = `synthetic recovered passphrase ${crypto.randomBytes(4).toString('hex')}`;
    save({ ...state(), pass });
    L.createVault({ dir: VDIR, checkpoint: L.createFileCheckpoint(CPF), passphrase: pass, kdf: L.KDF_PROFILES.test });
    await start();
    const rb = cli(['vault-bind', '--passphrase-stdin'], `${pass}\n`);
    check('recovery: the owner\'s NEW vault is refused until the admin re-pins (no silent re-pin by the user)', rb.status !== 0, (rb.stderr + rb.stdout).slice(-200));
    await stop();
    const req = cli(['vault-pin-request', '--passphrase-stdin'], `${pass}\n`);
    const j = lastJson(req.stdout);
    check('recovery: the owner signs a re-pin request for the new vault', req.status === 0 && j?.code && /--replace/.test(j.admin_command), req.stderr);
    emit({ data: { code: j?.code, replace: j?.current_pin?.vault_id, admin_command: j?.admin_command } });
  } else if (phase === 'recover-verify') {
    await start();
    const b = cli(['vault-bind', '--passphrase-stdin'], `${state().pass}\n`);
    check('WORKS recovery: after the admin re-pin the owner re-binds the new vault', b.status === 0 && /"ok":true/.test(b.stdout), b.stderr + b.stdout);
    ownerPolicy();
    const d = dockOpen('review'); const m = await d.pend;
    const ap = cli(['approve', '--id', String(m.id), '--passphrase-stdin'], `${state().pass}\n`);
    const fin = await d.final;
    check('WORKS recovery: the legitimate dock approval succeeds on the re-pinned vault', m.state === 'pending-approval' && ap.status === 0 && fin.state === 'session-open', JSON.stringify(fin).slice(0, 160));
    if (fin.session) await rpc(OWNER_SOCK, { cmd: 'dock-close', session: fin.session, owner_token: token() });
    d.conn.destroy();
    const st = lastJson(cli(['vault-pin-status']).stdout);
    check('recovery: the root pin is at epoch 2 and names the new vault', st?.root_pin?.epoch === 2 && st.root_pin.state === 'ok', JSON.stringify(st?.root_pin));
    await stop();
  } else if (phase === 'c1-copy') {
    // HONEST LIMIT (C1/C1'): the pin binds only the root-owned code. The same uid copies the code to a directory it
    // owns, patches the copy to skip the pin and runs it against the owner's identity dir.
    const COPY = path.join(HOME, 'copy');
    fs.rmSync(COPY, { recursive: true, force: true }); fs.cpSync(ROOT, COPY, { recursive: true });
    const rp = path.join(COPY, 'vault', 'root-pin.mjs');
    fs.writeFileSync(rp, fs.readFileSync(rp, 'utf8')
      .replace('export function readRootPin({', 'export function readRootPin(_x) { return { state: \'unpinned\' }; }\nfunction readRootPinOrig({')
      .replace('export function rootPinForVaultDir(dir', 'export function rootPinForVaultDir() { return { state: \'unpinned\' }; }\nfunction rootPinForVaultDirOrig(dir'));
    backupOwner();
    swapIn(ATT_SRC);
    const st = lastJson(cli(['vault-pin-status'], '', { root: COPY }).stdout);
    check('C1 measured: a user-owned copy of the code is reported as NOT protected', st?.install_protected === false, JSON.stringify(st?.install_problems?.[0]));
    await forgeBinding(); // the owner's binding (re-bound in recover-verify) re-signed with the attacker's keys
    await start({ root: COPY });
    attackerPolicy();
    const d = dockOpen('evil'); const m = await d.pend;
    let ok = false;
    if (m.state === 'pending-approval') { const a = (await rpc(OWNER_SOCK, { cmd: 'approve', id: m.id, owner_token: token(), owner_approval: await approvalBy(m.id, ATT()) }))[0]; ok = a?.ok === true && (await d.final).state === 'session-open'; }
    d.conn.destroy();
    limit('C1\' (not closed by a root pin): a PATCHED USER-OWNED COPY of vaultd run against the owner\'s identity dir accepts the attacker vault', ok, ok ? 'attacker dock opened by the copy — the root pin binds only the root-installed vaultd; telling clients which daemon they reach needs D3 (peer verification)' : `copy refused: ${JSON.stringify(m).slice(0, 160)}`);
    await stop();
    restoreOwner();
  } else throw Error(`unknown phase ${phase}`);
} catch (e) {
  check(`phase ${phase} crashed`, false, e.stack || e.message);
  try { if (daemon && daemon.exitCode === null) daemon.kill('SIGKILL'); } catch {}
  process.exitCode = 1;
}
if (daemon && daemon.exitCode === null) daemon.kill('SIGKILL');
