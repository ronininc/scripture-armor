// Firewall device-key custody: WHERE the firewall's Ed25519 device key lives and how it signs.
//
// The device key signs (a) locally stored policies (bundled baseline / owner edits), so on-disk
// tampering is detected at boot, and (b) enrollment requests (proof of possession to the issuer).
// Verification needs only the PUBLIC key, so boot/restore never needs the private key.
//
// Two custodies, one interface (exactly one per profile; never both: "one vault, no duplicates"):
//   file  : legacy. <profile>/device-key/device-ed25519.pem, 0600, NOT hardware-backed, readable by
//           any same-user process. Kept for profiles that have no vault (unchanged behaviour).
//   vault : the private key is a v5 vault ENTRY (committing AEAD under VK; software tier = Argon2id
//           passphrase wrap, NOT hardware-backed). Its PUBLIC key + fingerprint are a public record in
//           the vault's owner-signed (Ed25519 + ML-DSA-65), MACed, checkpointed manifest, readable
//           while the vault is LOCKED. Signing needs an unlocked session AND a fresh single-use grant
//           (passphrase re-entry) for the exact purpose; each use is logged in the release log.
//
// interface: { kind, describe(), publicKey() -> {fingerprint, publicKeyB64, keyStorage},
//              sign(kind, body, signer?) -> envelope }
// What this does NOT give: protection against same-user malware while the vault is unlocked (the key
// is in Node memory during sign()), or hardware binding. Neither custody makes Ed25519 post-quantum.
import crypto from 'node:crypto';
import path from 'node:path';
import { keyFingerprint, publicKeyFromB64, publicKeyToB64, signEnvelope } from './signing.mjs';
import { ensureDeviceKey, devicePrivateKey, MOVED_MARKER } from './enrollment.mjs';

export const DEVICE_KEY_ENTRY = 'firewall-device-key';
export const DEVICE_KEY_RECORD = 'firewall.device-key';
export const DEVICE_KEY_REQUESTER = 'firewall';
export const SIGN_KINDS = Object.freeze(['local-policy', 'enrollment-request']);
export const signPurpose = (kind) => `firewall:sign:${kind}`;
export const DEVICE_KEY_PURPOSES = Object.freeze([...SIGN_KINDS.map(signPurpose), 'firewall:migration-verify', 'firewall:migration-rollback']);
const VAULT_STORAGE = 'v5 vault entry (software tier: Argon2id passphrase wrap; NOT hardware-backed)';

export function fileDeviceKeyCustody(profileDir) {
  return Object.freeze({
    kind: 'file',
    describe: () => ({ kind: 'file', detail: 'profile-file-0600 (NOT hardware-backed; same-user readable)' }),
    publicKey: () => ensureDeviceKey(profileDir),
    sign(kind, body) {
      ensureDeviceKey(profileDir);
      return signEnvelope({ kind, body, privateKey: devicePrivateKey(profileDir), keyId: kind === 'enrollment-request' ? 'device' : 'device-local' });
    },
  });
}

/** Validate a device-key public record from the vault manifest. Throws on mismatch. */
export function checkDeviceKeyRecord(rec) {
  if (!rec || typeof rec.publicKeyB64 !== 'string' || typeof rec.fingerprint !== 'string' || rec.entryId !== DEVICE_KEY_ENTRY) throw Error('device-key-not-in-vault');
  let fp;
  try { fp = keyFingerprint(publicKeyFromB64(rec.publicKeyB64)); } catch { throw Error('device-key-record-invalid'); }
  if (fp !== rec.fingerprint) throw Error('device-key-record-invalid: fingerprint mismatch');
  return rec;
}

/**
 * getVault() -> a LOCKED vault handle (openVault(...)); called on every publicKey() so a rollback or
 * tamper of the vault is seen immediately (openVault throws).
 */
export function vaultDeviceKeyCustody({ getVault }) {
  if (typeof getVault !== 'function') throw Error('getVault required');
  const pub = () => {
    const rec = checkDeviceKeyRecord(getVault().record(DEVICE_KEY_RECORD));
    return Object.freeze({ fingerprint: rec.fingerprint, publicKeyB64: rec.publicKeyB64, keyStorage: VAULT_STORAGE });
  };
  return Object.freeze({
    kind: 'vault',
    describe: () => ({ kind: 'vault', detail: VAULT_STORAGE }),
    publicKey: pub,
    /** signer = { session (unlocked), grant (release grant for DEVICE_KEY_ENTRY / signPurpose(kind) / 'firewall') } */
    sign(kind, body, signer) {
      if (!SIGN_KINDS.includes(kind)) throw Error('device-key: unknown signing kind');
      if (!signer?.session || !signer?.grant) throw Error('device-key-locked: an unlocked vault session and a fresh grant are required to sign');
      const expected = pub();
      const der = signer.session.release({ id: DEVICE_KEY_ENTRY, purpose: signPurpose(kind), requester: DEVICE_KEY_REQUESTER, grant: signer.grant });
      try {
        const priv = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
        if (keyFingerprint(crypto.createPublicKey(priv)) !== expected.fingerprint) throw Error('device-key-mismatch: vault entry does not match the pinned public key');
        return signEnvelope({ kind, body, privateKey: priv, keyId: kind === 'enrollment-request' ? 'device' : 'device-local' });
      } finally { der.fill(0); }
    },
  });
}

/**
 * Create a NEW device key directly inside the vault (fresh profiles; no file key ever exists).
 * Needs an 'add' grant for DEVICE_KEY_ENTRY and a 'record' grant for DEVICE_KEY_RECORD.
 */
export function provisionVaultDeviceKey(session, { addGrant, recordGrant }) {
  if (session.record(DEVICE_KEY_RECORD)) throw Error('device-key-exists: the vault already holds a firewall device key');
  const kp = crypto.generateKeyPairSync('ed25519');
  const der = kp.privateKey.export({ type: 'pkcs8', format: 'der' });
  try {
    session.addEntry({ id: DEVICE_KEY_ENTRY, label: 'firewall device key (Ed25519)', secret: der, purposes: [...DEVICE_KEY_PURPOSES], grant: addGrant });
  } finally { der.fill(0); }
  const rec = { entryId: DEVICE_KEY_ENTRY, publicKeyB64: publicKeyToB64(kp.publicKey), fingerprint: keyFingerprint(kp.publicKey), alg: 'ed25519' };
  session.setRecord({ name: DEVICE_KEY_RECORD, value: rec, grant: recordGrant });
  return rec;
}

/**
 * Descriptor for vault/legacy-migration.mjs: move an EXISTING file device key into the vault
 * (explicit, owner-approved; dry-run / apply / retire / rollback). Keeps the same key, so the
 * enrollment certificate and device-bound bundles stay valid. Stored as PKCS#8 DER; rollback
 * re-exports PEM, which must be byte-identical to the original (checked at dry run).
 */
export function deviceKeyMigrationItem(profileDir) {
  const dir = path.join(profileDir, 'device-key');
  const inspect = (bytes) => {
    let priv;
    try { priv = crypto.createPrivateKey(bytes.toString('utf8')); } catch { throw Error('migration-source-invalid: device key PEM unparseable'); }
    if (priv.asymmetricKeyType !== 'ed25519') throw Error('migration-source-invalid: not an Ed25519 key');
    const pub = crypto.createPublicKey(priv);
    const fingerprint = keyFingerprint(pub);
    return { fingerprints: { fingerprint }, publicRecord: { entryId: DEVICE_KEY_ENTRY, publicKeyB64: publicKeyToB64(pub), fingerprint, alg: 'ed25519' } };
  };
  return Object.freeze({
    kind: 'firewall-device-key',
    label: 'firewall device key (Ed25519)',
    sourceFile: path.join(dir, 'device-ed25519.pem'),
    markerFile: path.join(dir, MOVED_MARKER),
    journalFile: path.join(dir, 'migration-journal.json'),
    entryId: DEVICE_KEY_ENTRY,
    recordName: DEVICE_KEY_RECORD,
    fingerprintKeys: ['fingerprint'],
    purposes: [...DEVICE_KEY_PURPOSES],
    verifyPurpose: 'firewall:migration-verify',
    rollbackPurpose: 'firewall:migration-rollback',
    requester: 'firewall-migrate',
    consequences: [
      'After RETIRE, the firewall signs local policies and enrollment requests only with the vault UNLOCKED and a fresh approval; boot-time verification and enforcement keep working while the vault is locked.',
      'The key is not hardware-backed in the vault either (software tier: Argon2id passphrase wrap).',
      'Retiring the PEM is best effort: snapshots, backups and SSD remapping can keep older copies.',
    ],
    inspect,
    toEntry: (bytes) => crypto.createPrivateKey(bytes.toString('utf8')).export({ type: 'pkcs8', format: 'der' }),
    fromEntry: (buf) => Buffer.from(crypto.createPrivateKey({ key: buf, format: 'der', type: 'pkcs8' }).export({ type: 'pkcs8', format: 'pem' })),
  });
}
