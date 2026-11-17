// Test helpers for the vault suite. Temp directories only; nothing touches the owner's real
// identity, Keychain or network. TEST KDF parameters (8 MiB / t=1) are used for speed and the
// resulting vaults are flagged kdfProfile:'test'.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createVault, openVault, UNPINNED } from '../vault.mjs';
import { createFileCheckpoint } from '../checkpoint.mjs';
import { KDF_PROFILES } from '../primitives.mjs';

export const PASS = 'correct horse battery staple';
export function tmp(t) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-vault-test-'));
  t?.after?.(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}
export function newVault(t, { checkpoint = null } = {}) {
  const root = tmp(t);
  const dir = path.join(root, 'vault');
  const cp = checkpoint || createFileCheckpoint(path.join(root, 'checkpoint', 'vault-checkpoint.json'));
  const created = createVault({ dir, checkpoint: cp, passphrase: PASS, kdf: KDF_PROFILES.test });
  return { root, dir, cp, ...created, open: (pin = UNPINNED) => openVault({ dir, checkpoint: cp, pin }) };
}
export function addSecret(session, id, secret, purposes = ['git-push']) {
  const grant = session.authorize({ action: 'add', entryId: id, passphrase: PASS });
  return session.addEntry({ id, secret: Buffer.from(secret), purposes, grant });
}
export function releaseSecret(session, id, purpose = 'git-push', requester = 'git') {
  const grant = session.authorize({ action: 'release', entryId: id, purpose, requester, passphrase: PASS });
  return session.release({ id, purpose, requester, grant });
}
export function copyDir(from, to) { fs.rmSync(to, { recursive: true, force: true }); fs.cpSync(from, to, { recursive: true }); }
export const files = (dir, sub) => fs.readdirSync(path.join(dir, sub)).filter((f) => !f.endsWith('.tmp'));
