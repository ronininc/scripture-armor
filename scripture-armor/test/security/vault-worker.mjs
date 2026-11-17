#!/usr/bin/env node
// Security review 2026-11-17: one vault operation per PROCESS, so the e2e driver can restart between
// steps and SIGKILL mid-operation (crash-hook.mjs). Layout under <root>: vault/, checkpoint/cp.json,
// state.json (synthetic passphrase / words / secret, written by the driver; TEST DATA ONLY).
//   node vault-worker.mjs <op> <root> [kdf=test|interactive] [extra-json]
import fs from 'node:fs';
import path from 'node:path';
import { createVault, openVault, recoverVault, discardInterruptedVault } from '../../vault/vault.mjs';
import { createFileCheckpoint } from '../../vault/checkpoint.mjs';
import { KDF_PROFILES } from '../../vault/primitives.mjs';

const [op, root, kdfName = 'test', extraJson = '{}'] = process.argv.slice(2);
const extra = JSON.parse(extraJson);
const st = () => JSON.parse(fs.readFileSync(path.join(root, 'state.json'), 'utf8'));
const save = (s) => fs.writeFileSync(path.join(root, 'state.json'), JSON.stringify(s));
const dir = extra.dir || path.join(root, 'vault');
const cp = createFileCheckpoint(extra.cp || path.join(root, 'checkpoint', 'cp.json'));
const out = (o) => { process.stdout.write(JSON.stringify(o) + '\n'); };
try {
  const s = st();
  if (op === 'create') {
    const t0 = Date.now();
    // F-8 fix: the words are confirmed (here: written down = saved to state.json) BEFORE the commit.
    const r = createVault({ dir, checkpoint: cp, passphrase: s.passphrase, kdf: KDF_PROFILES[kdfName], confirmWords: (wds) => { s.words = wds; save(s); return true; } });
    s.words = r.recoveryWords; save(s);
    out({ ok: true, op, vaultId: r.vaultId, ms: Date.now() - t0 });
  } else if (op === 'add') {
    const v = openVault({ dir, checkpoint: cp }).unlock({ passphrase: s.passphrase });
    const id = extra.id || 'synthetic-token';
    const g = v.authorize({ action: 'add', entryId: id, passphrase: s.passphrase });
    const r = v.addEntry({ id, label: 'TEST-ONLY synthetic', secret: Buffer.from(extra.secret || s.secret), purposes: ['deploy'], grant: g });
    v.lock(); out({ ok: true, op, ...r });
  } else if (op === 'release') {
    const t0 = Date.now();
    const auth = extra.words ? { recoveryWords: extra.words } : { passphrase: extra.passphrase || s.passphrase };
    const v = openVault({ dir, checkpoint: cp }).unlock(auth);
    const g = v.authorize({ action: 'release', entryId: extra.id || 'synthetic-token', purpose: 'deploy', requester: 'tool-x', ...auth });
    const sec = v.release({ id: extra.id || 'synthetic-token', purpose: 'deploy', requester: 'tool-x', grant: g });
    const ok = sec.toString() === (extra.expect || s.secret);
    v.lock(); out({ ok, op, released: ok ? 'matches synthetic secret' : 'MISMATCH', ms: Date.now() - t0 });
  } else if (op === 'rotate-vk') {
    const v = openVault({ dir, checkpoint: cp }).unlock({ passphrase: s.passphrase });
    const g = v.authorize({ action: 'rotate', purpose: 'vault-key', passphrase: s.passphrase });
    // F-7 fix: two-phase rotation; the user confirms (writes down = state.json) the new words before the rotation commits.
    const r = v.rotateVaultKey({ grant: g, passphrase: s.passphrase, newRecovery: true, confirmWords: (wds) => { s.words = wds; save(s); return true; } });
    s.words = r.recoveryWords; save(s);
    v.lock(); out({ ok: true, op, epoch: r.epoch });
  } else if (op === 'rotate-owner') {
    const v = openVault({ dir, checkpoint: cp }).unlock({ passphrase: s.passphrase });
    const r = v.rotateOwnerKeys({ grant: v.authorize({ action: 'rotate', purpose: 'owner-keys', passphrase: s.passphrase }) });
    v.lock(); out({ ok: true, op, ...r });
  } else if (op === 'set-record') {
    const v = openVault({ dir, checkpoint: cp }).unlock({ passphrase: s.passphrase });
    const r = v.setRecord({ name: 'test.record', value: { n: extra.n ?? 1 }, grant: v.authorize({ action: 'record', purpose: 'test.record', passphrase: s.passphrase }) });
    v.lock(); out({ ok: true, op, ...r });
  } else if (op === 'recover') {
    const r = recoverVault({ sourceDir: extra.sourceDir, dir, checkpoint: cp, recoveryWords: extra.words || s.words, newPassphrase: extra.newPassphrase, confirm: () => true,
      confirmWords: (wds) => { s.recoveredWords = wds; save(s); return true; } });
    out({ ok: true, op, ...r });
  } else if (op === 'discard-interrupted') {
    out({ ok: true, op, ...discardInterruptedVault({ dir, checkpoint: cp }) });
  } else if (op === 'status') {
    const v = openVault({ dir, checkpoint: cp });
    const status = v.status();
    let unlock = null;
    if (extra.unlock !== false && status.state !== 'absent') {
      try { const u = v.unlock(extra.useWords ? { recoveryWords: s.words } : { passphrase: extra.passphrase || s.passphrase }); unlock = { ok: true, entries: u.list().map((e) => e.id), generation: u.status().generation }; u.lock(); } catch (e) { unlock = { ok: false, error: e.message }; }
    }
    out({ ok: true, op, status, unlock, ownerFp: status.ownerFp ?? null });
  } else throw Error(`unknown op ${op}`);
} catch (e) { out({ ok: false, op, error: e.message, code: e.code ?? null }); process.exitCode = 3; }
