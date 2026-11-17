#!/usr/bin/env node
// TEST-ONLY: one vault operation per process against the PACKAGED app's vault module (<armorDir>/vault/*.mjs),
// so the release gate can restart between steps and SIGKILL mid-operation (--import test/security/crash-hook.mjs).
//   node vault-op.mjs <armorDir> <op> <json>   json: { dir, cp, state, kdf?, ... }
// `state` is a JSON file in the disposable home holding the SYNTHETIC passphrase / recovery words (test data only).
// Prints one JSON line. Never prints the passphrase or the words.
import './keychain-tripwire.mjs'; // owner Keychain hold: first import
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [A, op, json = '{}'] = process.argv.slice(2);
const a = JSON.parse(json);
const mod = (rel) => import(pathToFileURL(path.join(fs.realpathSync(A), rel)).href);
const out = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
const st = () => JSON.parse(fs.readFileSync(a.state, 'utf8'));
const save = (s) => fs.writeFileSync(a.state, JSON.stringify(s), { mode: 0o600 });

try {
  const { createVault, openVault, recoverVault, discardInterruptedVault } = await mod('vault/vault.mjs');
  const { createFileCheckpoint } = await mod('vault/checkpoint.mjs');
  const { KDF_PROFILES } = await mod('vault/primitives.mjs');
  const cp = createFileCheckpoint(a.cp);
  const s = st();
  if (op === 'create') {
    // Two-phase create, as a UI must do it: the words are shown, the user types them back, and only a matching
    // re-entry lets the vault commit. typedBack: 'exact' | 'one-word-wrong' | 'decline'.
    let shown = null;
    const confirmWords = (words) => {
      shown = [...words];
      s.pendingWords = shown; save(s); // "written down" by the test user BEFORE the commit
      if (a.typedBack === 'decline') return false;
      const typed = [...words]; if (a.typedBack === 'one-word-wrong') typed[5] = typed[5] === 'baba' ? 'babe' : 'baba';
      return typed.join(' ') === words.join(' ');
    };
    const t0 = Date.now();
    try {
      const r = createVault({ dir: a.dir, checkpoint: cp, passphrase: s.passphrase, kdf: KDF_PROFILES[a.kdf || 'interactive'], confirmWords, discardInterrupted: a.discardInterrupted === true });
      s.words = r.recoveryWords; delete s.pendingWords; save(s);
      out({ ok: true, op, vaultId: r.vaultId, kdfProfile: r.kdfProfile, wordsConfirmed: r.wordsConfirmed, wordCount: r.recoveryWords.length, ms: Date.now() - t0 });
    } catch (e) { out({ ok: false, op, code: e.code ?? null, error: e.message, wordsShown: shown ? shown.length : 0 }); }
  } else if (op === 'status') {
    const v = openVault({ dir: a.dir, checkpoint: cp });
    const status = v.status();
    let unlock = null;
    if (a.unlock !== false && status.state === 'locked') {
      const auth = a.useWords ? { recoveryWords: a.words || s.words } : { passphrase: a.passphrase || s.passphrase };
      try { const u = v.unlock(auth); unlock = { ok: true, entries: u.list().map((e) => e.id), generation: u.status().generation }; u.lock(); } catch (e) { unlock = { ok: false, code: e.code ?? null, error: e.message }; }
    }
    out({ ok: true, op, state: status.state, vaultId: status.vaultId ?? null, generation: status.generation ?? null, ownerFp: status.ownerFp ?? null, interruptedOp: status.op ?? null, unlock });
  } else if (op === 'add') {
    const v = openVault({ dir: a.dir, checkpoint: cp }).unlock({ passphrase: s.passphrase });
    try { const r = v.addEntry({ id: a.id, label: 'TEST-ONLY synthetic', secret: Buffer.from(a.secret), purposes: ['deploy'], grant: v.authorize({ action: 'add', entryId: a.id, passphrase: s.passphrase }) }); out({ ok: true, op, generation: r?.generation ?? null }); } finally { v.lock(); }
  } else if (op === 'release') {
    const auth = a.useWords ? { recoveryWords: a.words || s.words } : { passphrase: a.passphrase || s.passphrase };
    const v = openVault({ dir: a.dir, checkpoint: cp }).unlock(auth);
    try { const g = v.authorize({ action: 'release', entryId: a.id, purpose: 'deploy', requester: 'release-gate', ...auth }); const sec = v.release({ id: a.id, purpose: 'deploy', requester: 'release-gate', grant: g }); out({ ok: true, op, matches: sec.toString() === a.expect }); } finally { v.lock(); }
  } else if (op === 'set-record') {
    const v = openVault({ dir: a.dir, checkpoint: cp }).unlock({ passphrase: s.passphrase });
    try { const r = v.setRecord({ name: 'test.record', value: { n: a.n }, grant: v.authorize({ action: 'record', purpose: 'test.record', passphrase: s.passphrase }) }); out({ ok: true, op, generation: r?.generation ?? null }); } finally { v.lock(); }
  } else if (op === 'recover') {
    const r = recoverVault({ sourceDir: a.sourceDir, dir: a.dir, checkpoint: cp, recoveryWords: s.words, newPassphrase: a.newPassphrase, confirm: () => true,
      confirmWords: (w) => { s.recoveredWords = [...w]; save(s); return true; } });
    out({ ok: true, op, generation: r.generation ?? null, restoredGeneration: r.restoredGeneration ?? null, newWords: Array.isArray(r.recoveryWords) ? r.recoveryWords.length : 0 });
  } else if (op === 'discard-interrupted') {
    const r = discardInterruptedVault({ dir: a.dir, checkpoint: cp });
    out({ ok: true, op, discarded: r.discarded, interruptedOp: r.op, quarantined: Boolean(r.quarantine) });
  } else if (op === 'sign-dock-profile') {
    // The vault OWNER authorizes a dock profile (vault/airlock-profiles.mjs) — what an owner UI does before policy.json.
    const { authorizeDockProfile, DOCK_PROFILE_CONTEXT } = await mod('vault/airlock-profiles.mjs');
    const v = openVault({ dir: a.dir, checkpoint: cp }).unlock({ passphrase: s.passphrase });
    try { out({ ok: true, op, authorization: authorizeDockProfile(v, { name: a.name, profile: a.profile, grant: v.authorize({ action: 'owner-sign', purpose: DOCK_PROFILE_CONTEXT, passphrase: s.passphrase }) }) }); } finally { v.lock(); }
  } else throw new Error(`unknown op ${op}`);
} catch (e) { out({ ok: false, op, code: e.code ?? null, error: String(e.message).slice(0, 400) }); process.exitCode = 3; }
