// TEST-ONLY. The vault owner for the dock batteries (run-tests-v2-airlock / run-tests-v2-phase4) after F-4 D5:
// docks require a vault bound to the identity, dock profiles carry the owner's vault signature
// (airlock.profile_authorizations), and each dock approval carries an owner signature by the bound keys.
// TEST KDF, synthetic passphrase, vault inside the battery's disposable identity store. No Keychain, no network.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createVault, openVault } from '../vault/vault.mjs';
import { createFileCheckpoint } from '../vault/checkpoint.mjs';
import { KDF_PROFILES } from '../vault/primitives.mjs';
import { authorizeDockProfile, DOCK_PROFILE_CONTEXT } from '../vault/airlock-profiles.mjs';
import { signDockApproval, DOCK_APPROVAL_CONTEXT, signOwnerAct, OWNER_ACT_CONTEXT, SIGNED_OWNER_ACTS } from '../vault/owner-approval.mjs';

const VAULTD = path.join(path.dirname(path.dirname(fileURLToPath(import.meta.url))), 'vaultd.mjs');
const PASS = `synthetic battery owner passphrase ${crypto.randomBytes(3).toString('hex')}`;
const owners = new Map();

/**
 * C2 (2026-11-17): owner acts on an identity WITHOUT a vault are refused by default. The legacy batteries test other
 * features on vault-less identities, so they make the owner's documented, logged legacy choice
 * (vaultd.mjs owner-acts-legacy --enable) before the daemon starts. A store that already has a vault is left alone
 * (the command refuses there; its owner acts are signed through ownerAct()). The default refusal is proven in
 * test/security/c2-owner-acts.test.mjs.
 */
export function chooseLegacyOwnerActs(storeDir) {
  for (const f of ['owner-acts-legacy.json', 'vault-checkpoint', 'vault-binding.json']) if (fs.existsSync(path.join(storeDir, f))) return;
  const r = spawnSync(process.execPath, [VAULTD, 'owner-acts-legacy', '--enable', '--identity-dir', storeDir], { encoding: 'utf8', env: process.env });
  if (r.status !== 0) throw new Error(`owner-acts-legacy --enable failed: ${r.stderr.slice(-300)}`);
}

// An owner act refused AT THE OWNER-SIGNATURE GATE means the battery's owner setup is wrong: stop at once with a clear
// message instead of waiting for a final state that will never come (a refused approval leaves the request pending).
function failFastIfOwnerActRefused(act, text) {
  const m = /(owner-act-refused: [^"\n]*|owner-approval-required[^"\n]*|approval-(?:not-by-bound-owner|payload-mismatch|bad-signature)[^"\n]*)/.exec(String(text || ''));
  if (m) throw new Error(`OWNER ACT REFUSED (${act}): ${m[1].slice(0, 300)} — the battery's test owner could not sign this act; failing fast`);
}

/** The vaultd CLI owner acts that read the passphrase and sign (vaultd.mjs). */
export const OWNER_ACT_CLI = new Set(['approve', 'revoke', 'revoke-grant', 'clear-anomaly']);
/** identity dir named by --identity-dir in a CLI argv */
export const identityDirOf = (args) => { const i = args.indexOf('--identity-dir'); return i >= 0 ? args[i + 1] : null; };

/** One owner (vault + passphrase) per identity store. */
export function dockOwner(storeDir) {
  if (owners.has(storeDir)) return owners.get(storeDir);
  const vdir = path.join(storeDir, 'vault');
  const cp = createFileCheckpoint(path.join(storeDir, 'vault-checkpoint', 'vault-checkpoint.json'));
  const ensure = () => { if (openVault({ dir: vdir, checkpoint: cp }).status().state === 'absent') createVault({ dir: vdir, checkpoint: cp, passphrase: PASS, kdf: KDF_PROFILES.test }); };
  const withOwner = (purpose, fn) => {
    const s = openVault({ dir: vdir, checkpoint: cp }).unlock({ passphrase: PASS });
    try { return fn(s, s.authorize({ action: 'owner-sign', purpose, passphrase: PASS })); } finally { s.lock(); }
  };
  let bound = false;
  const o = {
    /** create this store's TEST vault (before the daemon starts) */
    ensure,
    /** stdin for a synchronous `vaultd.mjs <act> --passphrase-stdin` (binds first) */
    passphraseInput() { o.bindOnce(null); return `${PASS}\n`; },
    /** policy with an owner signature for every declared dock profile (creates the vault on first use). */
    signPolicy(policy) {
      const profiles = policy?.airlock?.profiles;
      if (!profiles) return policy;
      ensure();
      const auth = {};
      for (const [name, profile] of Object.entries(profiles)) auth[name] = withOwner(DOCK_PROFILE_CONTEXT, (s, grant) => authorizeDockProfile(s, { name, profile, grant }));
      return { ...policy, airlock: { ...policy.airlock, profile_authorizations: auth } };
    },
    /** vaultd.mjs vault-bind (passphrase on stdin), once per store. */
    bindOnce(socket = null) {
      if (bound && fs.existsSync(path.join(storeDir, 'vault-binding.json'))) return;
      ensure();
      const r = spawnSync(process.execPath, [VAULTD, 'vault-bind', '--identity-dir', storeDir, ...(socket ? ['--socket', socket] : []), '--passphrase-stdin'], { input: `${PASS}\n`, encoding: 'utf8', env: process.env });
      if (r.status !== 0 || !/"ok":true/.test(r.stdout)) throw new Error(`vault-bind failed: ${r.stdout.slice(-300)} ${r.stderr.slice(-300)}`);
      bound = true;
    },
    /** Any owner act: signed by this owner's vault when the daemon asks for an owner signature, else as is. */
    async ownerAct(rawRpc, socket, obj) {
      if (!SIGNED_OWNER_ACTS.includes(obj.cmd) || obj.owner_approval) return rawRpc(socket, obj);
      o.bindOnce(socket);
      const ch = await rawRpc(socket, { cmd: 'owner-act-challenge' });
      if (ch?.mode !== 'owner-signature') throw new Error(`owner act ${obj.cmd} cannot be signed: daemon mode ${ch?.mode} (${ch?.reason ?? ch?.error ?? 'no challenge'})`);
      const owner_act = withOwner(OWNER_ACT_CONTEXT, (s, grant) => signOwnerAct(s, { act: obj.cmd, params: obj, nonce: ch.nonce, identitySignFp: ch.identity_sign_fp, grant }));
      const r = await rawRpc(socket, { ...obj, owner_act });
      failFastIfOwnerActRefused(obj.cmd, r?.error);
      return r;
    },
    /**
     * `vaultd.mjs <act> …` the way the owner runs it: the CLI signs with the vault passphrase (--passphrase-stdin).
     * Async; -> { code, stdout, stderr }. Throws (fail fast) when the daemon refuses the owner signature.
     */
    async cli(args) {
      o.bindOnce(null);
      const r = await new Promise((resolve) => {
        const p = spawn(process.execPath, [VAULTD, ...args, '--passphrase-stdin'], { env: process.env, stdio: ['pipe', 'pipe', 'pipe'] });
        let stdout = '', stderr = '';
        const to = setTimeout(() => p.kill('SIGKILL'), 60000);
        p.stdout.on('data', (d) => { stdout += d; }); p.stderr.on('data', (d) => { stderr += d; });
        p.on('close', (code) => { clearTimeout(to); resolve({ code, stdout, stderr }); });
        p.stdin.end(`${PASS}\n`);
      });
      failFastIfOwnerActRefused(args[0], `${r.stdout}\n${r.stderr}`);
      return r;
    },
    /** Owner approval of one pending dock: ownerRpc(socket, obj) -> first reply line. */
    async approve(ownerRpc, socket, id) {
      const list = (await ownerRpc(socket, { cmd: 'pending' }))?.pending || [];
      const e = list.find((x) => x.id === id);
      if (!e) return ownerRpc(socket, { cmd: 'approve', id });
      const owner_approval = withOwner(DOCK_APPROVAL_CONTEXT, (s, grant) => signDockApproval(s, { requestId: e.id, challenge: e.approval_challenge, profileName: e.profile, profile: e.profile_body, grant }));
      return ownerRpc(socket, { cmd: 'approve', id, owner_approval });
    },
  };
  owners.set(storeDir, o);
  return o;
}
