#!/usr/bin/env node
// custody.mjs — threshold identity custody + recovery legs, built on one
// primitive: Shamir sharing over GF(256).
//
// THE FLAW THIS CLOSES. identity.json holds the vault identity's four
// private keys whole and in the clear; file mode 0600 is the only thing
// between them and anyone who can read the store (a backup, a disk image,
// another process under the same uid). The README names that as the
// voiding condition. Here the private material is split k-of-n (default
// 2-of-3) across custodian stores, each share a sealed v4 package held by
// its custodian. Using the identity becomes a ceremony: collect k share
// packages, open them, reconstruct IN RAM ONLY, use, zero. Below the
// threshold a share is information-theoretically silent about the key.
//
// ALL FOUR private parts are split, each independently:
//   seal   X25519 scalar            (base64url, as identity.json stores it)
//   sign   Ed25519 seed             (base64url)
//   kem    ML-KEM-768 private key   (PKCS8 DER, base64)
//   mldsa  ML-DSA-65 private key    (PKCS8 DER, base64)
// A v4 identity with only its classical halves split would still leave the
// post-quantum halves whole on disk — the same flaw, half closed.
//
// Public halves stay public and are recorded in custody.json, so every
// reconstruction is VERIFIED against them before it is used: the public
// key derived from each rebuilt private key must equal the recorded one.
//
// LICENSE GATE. The vault-side acts (split, reconstruct, threshold-sign,
// retire) are protected operations: they run only when license.mjs says
// this store may run protected ops, exactly like the daemon's commands.
// There is no bypass parameter.
//
// WHAT THIS DOES NOT DO. vaultd still loads identity.json; it does not
// yet run the ceremony itself. Until it does, a store whose identity was
// retired cannot serve as a daemon store. splitIdentity never deletes
// anything; retireIdentity is the explicit, verified, irreversible step.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  sealPlaintext, parseScriptureFile, unsealFileKey, openSealedFile,
  armorDecode, signPayload, sha256Hex, fingerprintOfRaw, pqAvailable, identityAtRest,
} from './armor.mjs';
import { evaluateLicense, licenseGate } from './license.mjs';

export const CUSTODY_VERSION = 2;
export const CUSTODY_FILE = 'custody.json';
export const CUSTODY_PARTS = ['seal', 'sign', 'kem', 'mldsa'];
const IDENTITY_FILES = ['identity.json', 'identity.json.pre-migration-backup'];

// ---------------------------------------------------------------------------
// GF(256) — the AES field, polynomial x^8+x^4+x^3+x+1 (0x11b).
// ---------------------------------------------------------------------------

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
{
  // The generator of this field's multiplicative group is 0x03, NOT 0x02
  // (0x02 has order 51 in the 0x11b field — a table built from its powers
  // silently corrupts every product outside the cycle).
  const xtime = (v) => ((v << 1) ^ (v & 0x80 ? 0x1b : 0x00)) & 0xff;
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x; LOG[x] = i;
    x = xtime(x) ^ x; // multiply by the generator 0x03
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
}
const gmul = (a, b) => (a && b) ? EXP[LOG[a] + LOG[b]] : 0;
const gdiv = (a, b) => EXP[LOG[a] - LOG[b] + 255];

function evalPoly(coeffs, x) {
  let y = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) y = gmul(y, x) ^ coeffs[i];
  return y;
}

// Split a secret buffer into n shares, any k reconstruct.
// Share = Buffer [x, y0..y_{L-1}] with x in 1..n.
export function shamirSplit(secret, k, n) {
  if (!Buffer.isBuffer(secret) || secret.length === 0) throw new Error('shamir: secret must be a non-empty Buffer');
  if (!Number.isInteger(k) || !Number.isInteger(n) || k < 2 || n < k || n > 255) throw new Error('shamir: bad k/n');
  const L = secret.length;
  // One random polynomial of degree k-1 per secret byte; the constant term
  // is the byte. The k-1 random coefficients come from one CSPRNG draw.
  const rand = crypto.randomBytes(L * (k - 1));
  const shares = [];
  for (let x = 1; x <= n; x++) {
    const share = Buffer.alloc(L + 1);
    share[0] = x;
    for (let i = 0; i < L; i++) {
      const coeffs = [secret[i]];
      for (let j = 1; j < k; j++) coeffs.push(rand[i * (k - 1) + (j - 1)]);
      share[i + 1] = evalPoly(coeffs, x);
    }
    shares.push(share);
  }
  rand.fill(0);
  return shares;
}

export function shamirCombine(shares) {
  if (!Array.isArray(shares) || shares.length < 2) throw new Error('shamir: need at least 2 shares');
  const L = shares[0].length - 1;
  if (L < 1) throw new Error('shamir: empty share');
  for (const s of shares) if (s.length !== L + 1) throw new Error('shamir: share length mismatch');
  const xs = shares.map((s) => s[0]);
  if (xs.some((x) => x === 0)) throw new Error('shamir: share x must be non-zero');
  if (new Set(xs).size !== xs.length) throw new Error('shamir: duplicate share x');
  const out = Buffer.alloc(L);
  for (let i = 0; i < L; i++) {
    let y = 0;
    for (let j = 0; j < shares.length; j++) {
      let num = 1, den = 1;
      for (let m = 0; m < shares.length; m++) {
        if (m === j) continue;
        num = gmul(num, xs[m]);
        den = gmul(den, xs[j] ^ xs[m]);
      }
      y ^= gmul(shares[j][i + 1], gdiv(num, den));
    }
    out[i] = y;
  }
  return out;
}

// ---------------------------------------------------------------------------
// License gate — the same gate the daemon puts in front of its commands.
// ---------------------------------------------------------------------------

function requireLicensed(storeDir, cmd, identityLabel = '') {
  if (!storeDir) throw new Error(`custody: ${cmd} needs the vault store directory`);
  const status = evaluateLicense({ storeDir, identityLabel, streamDiscord: false });
  const blocked = licenseGate(cmd, status, { storeDir });
  if (blocked) throw new Error(`custody: ${cmd} refused — ${blocked}`);
}

// ---------------------------------------------------------------------------
// Private material <-> bytes. Each part keeps the encoding identity.json
// already uses, so a reconstructed identity is byte-identical to the
// original.
// ---------------------------------------------------------------------------

const PART = {
  seal: { priv: 'seal_priv', pub: 'seal_pub', enc: 'base64url' },
  sign: { priv: 'sign_priv', pub: 'sign_pub', enc: 'base64url' },
  kem: { priv: 'kem_priv', pub: 'kem_pub', enc: 'base64' },
  mldsa: { priv: 'mldsa_priv', pub: 'mldsa_pub', enc: 'base64' },
};
const OKP_CURVE = { seal: 'X25519', sign: 'Ed25519' };
const PQ_TYPE = { kem: 'ml-kem-768', mldsa: 'ml-dsa-65' };

function pubRaw(part, pub) { return Buffer.from(pub, PART[part].enc); }

// Build the private KeyObject for a part and prove it belongs to the
// recorded public key: the public key DERIVED from the private bytes must
// equal the recorded one. A wrong, short or mixed-up share set fails here.
function privateKeyFor(part, privBytes, recordedPub) {
  let key;
  let derived;
  if (OKP_CURVE[part]) {
    key = crypto.createPrivateKey({
      key: { kty: 'OKP', crv: OKP_CURVE[part], x: recordedPub, d: privBytes.toString('base64url') }, format: 'jwk',
    });
    derived = crypto.createPublicKey(key).export({ format: 'jwk' }).x;
  } else {
    key = crypto.createPrivateKey({ key: privBytes, format: 'der', type: 'pkcs8' });
    if (key.asymmetricKeyType !== PQ_TYPE[part]) throw new Error(`key type ${key.asymmetricKeyType}`);
    derived = crypto.createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64');
  }
  if (derived !== recordedPub) throw new Error('derived public key differs from the recorded one');
  return key;
}

function publicKeyFor(part, pub) {
  if (OKP_CURVE[part]) return crypto.createPublicKey({ key: { kty: 'OKP', crv: OKP_CURVE[part], x: pub }, format: 'jwk' });
  return crypto.createPublicKey({ key: Buffer.from(pub, 'base64'), format: 'der', type: 'spki' });
}

// ---------------------------------------------------------------------------
// Split an identity's private material into custodian shares.
//
// custodians: [{ id, dir }] — id is that custodian's loaded identity (only
// its PUBLIC halves are used here), dir its store. One sealed package per
// (custodian, part) is written into the custodian's store as
//   custody-share-<vaultfp>-<part>-<x>.scripture
// custody.json in the vault store records the split — public data only.
// Nothing is deleted: retiring identity.json is retireIdentity's job.
// ---------------------------------------------------------------------------

export function splitIdentity(vaultDir, vaultId, custodians, { k = 2 } = {}) {
  if (!pqAvailable()) throw new Error('custody: Node >= 24 required (ML-KEM-768 / ML-DSA-65) — refusing to split a v4 identity on this runtime');
  requireLicensed(vaultDir, 'custody-split', vaultId?.label);
  if (!Array.isArray(custodians) || custodians.length < 2) throw new Error('custody: need at least 2 custodians');
  const n = custodians.length;
  if (!Number.isInteger(k) || k < 2 || k > n) throw new Error(`custody: threshold k=${k} must be between 2 and the number of custodians (${n})`);
  for (const part of CUSTODY_PARTS) {
    if (!vaultId?.[PART[part].priv] || !vaultId?.[PART[part].pub]) throw new Error(`custody: vault identity is missing its ${part} key`);
  }
  const seen = new Set([vaultId.signFp]);
  for (const c of custodians) {
    if (!c?.id?.seal_pub || !c.id.kem_pub || !c.dir) throw new Error('custody: every custodian needs a v4 identity (seal + ML-KEM public keys) and a store directory');
    // The vault holding its own share, or one custodian holding two, would
    // quietly lower the threshold.
    if (seen.has(c.id.signFp)) throw new Error('custody: custodians must be distinct identities, and none may be the vault itself');
    seen.add(c.id.signFp);
  }

  const shares = {};
  const secrets = [];
  for (const part of CUSTODY_PARTS) {
    const secret = Buffer.from(vaultId[PART[part].priv], PART[part].enc);
    secrets.push(secret);
    shares[part] = shamirSplit(secret, k, n);
  }
  const record = {
    v: CUSTODY_VERSION, k, n,
    label: vaultId.label,
    vault_sign_fp: vaultId.signFp, vault_seal_fp: vaultId.sealFp,
    vault_kem_fp: vaultId.kemFp, vault_mldsa_fp: vaultId.mldsaFp,
    seal_pub: vaultId.seal_pub, sign_pub: vaultId.sign_pub,
    kem_pub: vaultId.kem_pub, mldsa_pub: vaultId.mldsa_pub,
    custodians: custodians.map((c) => ({ label: c.id.label, sign_fp: c.id.signFp, seal_fp: c.id.sealFp })),
    packages: [],
    split_at: new Date().toISOString(),
  };
  custodians.forEach((c, idx) => {
    fs.mkdirSync(c.dir, { recursive: true, mode: 0o700 });
    for (const part of CUSTODY_PARTS) {
      const share = shares[part][idx];
      const payload = Buffer.from(JSON.stringify({
        v: CUSTODY_VERSION, part, x: share[0],
        share: share.toString('base64'),
        vault_sign_fp: vaultId.signFp,
        key_fp: fingerprintOfRaw(pubRaw(part, vaultId[PART[part].pub])),
      }), 'utf8');
      const { frame, text } = sealPlaintext(payload, vaultId, { seal_pub: c.id.seal_pub, kem_pub: c.id.kem_pub }, {});
      payload.fill(0);
      const file = path.join(c.dir, `custody-share-${vaultId.signFp.slice(0, 12)}-${part}-${share[0]}.scripture`);
      fs.writeFileSync(file, text, { mode: 0o600 });
      try { fs.chmodSync(file, 0o600); } catch {}
      record.packages.push({ custodian: c.id.label, custodian_sign_fp: c.id.signFp, part, x: share[0], canary: frame.canary, file: path.basename(file) });
    }
  });
  for (const part of CUSTODY_PARTS) for (const s of shares[part]) s.fill(0);
  for (const s of secrets) s.fill(0);
  const file = path.join(vaultDir, CUSTODY_FILE);
  fs.writeFileSync(file, JSON.stringify(record, null, 2), { mode: 0o600 });
  try { fs.chmodSync(file, 0o600); } catch {}
  return record;
}

// Custodian-side release: open ONE share package held in this custodian's
// store. A v4 package needs the custodian's whole identity (its ML-KEM
// half), so the identity object is passed, never a bare key. The helper
// returns the raw share to the local ceremony; authenticating a remote
// requester is the daemon mesh layer's job.
export function releaseShare(custodianDir, custodianId, fileName) {
  if (path.basename(fileName) !== fileName) throw new Error('custody: share file name must not contain a path');
  const text = fs.readFileSync(path.join(custodianDir, fileName), 'utf8');
  const { frame, body } = parseScriptureFile(text);
  const fileKey = unsealFileKey(custodianId, frame);
  const payload = armorDecode(body, Buffer.from(frame.armor_seed, 'base64'));
  const plain = openSealedFile(fileKey, frame, payload);
  const doc = JSON.parse(plain.toString('utf8'));
  plain.fill(0);
  if (!CUSTODY_PARTS.includes(doc.part)) throw new Error(`custody: unknown share part "${doc.part}"`);
  return { part: doc.part, x: doc.x, share: Buffer.from(doc.share, 'base64'), key_fp: doc.key_fp, vault_sign_fp: doc.vault_sign_fp };
}

function readRecord(vaultDir) {
  const record = JSON.parse(fs.readFileSync(path.join(vaultDir, CUSTODY_FILE), 'utf8'));
  if (record.v !== CUSTODY_VERSION) throw new Error(`custody: custody.json is version ${record.v}, this build reads version ${CUSTODY_VERSION}`);
  if (!Number.isInteger(record.k) || record.k < 2) throw new Error('custody: custody.json records an invalid threshold');
  return record;
}

// The reconstruction itself, with no license check: shared by the gated
// entry points below. Returns a working identity (the shape loadIdentity
// returns) whose private material exists only in this process's memory.
function rebuild(record, releases) {
  const byPart = Object.fromEntries(CUSTODY_PARTS.map((p) => [p, new Map()]));
  for (const r of releases) {
    if (!byPart[r.part]) throw new Error(`custody: unknown share part "${r.part}"`);
    // A share cut for another vault, or for another key of this one, is
    // refused by name instead of silently producing garbage.
    if (r.vault_sign_fp !== record.vault_sign_fp) throw new Error('custody: a share belongs to a different vault');
    if (r.key_fp !== fingerprintOfRaw(pubRaw(r.part, record[PART[r.part].pub]))) throw new Error(`custody: a ${r.part} share was cut for a different key`);
    byPart[r.part].set(r.share[0], r.share); // the same share twice counts once
  }
  for (const part of CUSTODY_PARTS) {
    if (byPart[part].size < record.k) throw new Error(`custody: threshold not met for ${part} (${byPart[part].size}/${record.k})`);
  }
  const bytes = {};
  const keys = {};
  const wipe = () => { for (const b of Object.values(bytes)) b.fill(0); };
  try {
    for (const part of CUSTODY_PARTS) {
      bytes[part] = shamirCombine([...byPart[part].values()].slice(0, record.k));
      try { keys[part] = privateKeyFor(part, bytes[part], record[PART[part].pub]); } catch (e) {
        throw new Error(`custody: reconstructed ${part} key does not match the recorded public key (${e.message})`);
      }
    }
  } catch (e) { wipe(); throw e; }
  const id = {
    v: 1, label: record.label || 'threshold-reconstructed', created: new Date().toISOString(),
    seal_pub: record.seal_pub, seal_priv: bytes.seal.toString('base64url'),
    sign_pub: record.sign_pub, sign_priv: bytes.sign.toString('base64url'),
    kem_pub: record.kem_pub, kem_priv: bytes.kem.toString('base64'),
    mldsa_pub: record.mldsa_pub, mldsa_priv: bytes.mldsa.toString('base64'),
    sealPriv: keys.seal, sealPub: publicKeyFor('seal', record.seal_pub),
    signPriv: keys.sign, signPub: publicKeyFor('sign', record.sign_pub),
    kemPriv: keys.kem, kemPub: publicKeyFor('kem', record.kem_pub),
    mldsaPriv: keys.mldsa, mldsaPub: publicKeyFor('mldsa', record.mldsa_pub),
    sealFp: fingerprintOfRaw(pubRaw('seal', record.seal_pub)),
    signFp: fingerprintOfRaw(pubRaw('sign', record.sign_pub)),
    kemFp: fingerprintOfRaw(pubRaw('kem', record.kem_pub)),
    mldsaFp: fingerprintOfRaw(pubRaw('mldsa', record.mldsa_pub)),
  };
  if (id.sealFp !== record.vault_seal_fp || id.signFp !== record.vault_sign_fp
    || id.kemFp !== record.vault_kem_fp || id.mldsaFp !== record.vault_mldsa_fp) {
    wipe();
    throw new Error('custody: custody.json is inconsistent — its public keys do not match its recorded fingerprints');
  }
  // zero() wipes the reconstructed byte buffers and drops the encoded
  // private strings from the object. JS strings and KeyObjects already
  // handed out cannot be scrubbed from the heap; keep the object's life
  // short and never write it anywhere.
  id.zero = () => {
    wipe();
    for (const part of CUSTODY_PARTS) id[PART[part].priv] = null;
    id.sealPriv = id.signPriv = id.kemPriv = id.mldsaPriv = null;
  };
  return id;
}

// The ceremony: collect releases until each part has k shares, rebuild,
// verify against the recorded public keys, return the identity. The
// caller MUST call zero() on the result when done. Nothing is written to
// disk at any point.
export function reconstructIdentity(vaultDir, releases) {
  const record = readRecord(vaultDir);
  requireLicensed(vaultDir, 'custody-reconstruct', record.label);
  return rebuild(record, releases);
}

// Sign with the threshold identity via a full ceremony (collect →
// reconstruct → sign → zero).
export function thresholdSign(vaultDir, releases, bytes) {
  const record = readRecord(vaultDir);
  requireLicensed(vaultDir, 'custody-sign', record.label);
  const id = rebuild(record, releases);
  try { return crypto.sign(null, Buffer.from(bytes), id.signPriv); } finally { id.zero(); }
}

// Retire the plaintext identity — the step that actually takes the whole
// keys off this machine. IRREVERSIBLE, so it proves first that the keys
// are recoverable: the releases handed in must reconstruct the identity,
// and that identity must be the one on disk. Only then are identity.json
// and its pre-migration backup (which holds the same private keys in the
// clear) overwritten and removed. If the custodians' shares are later
// lost below the threshold, every package sealed to this identity is gone
// for good.
export function retireIdentity(vaultDir, releases) {
  const record = readRecord(vaultDir);
  requireLicensed(vaultDir, 'custody-retire', record.label);
  const id = rebuild(record, releases); // throws below threshold or on any mismatch
  try {
    const file = path.join(vaultDir, 'identity.json');
    if (fs.existsSync(file)) {
      const onDisk = JSON.parse(fs.readFileSync(file, 'utf8'));
      for (const part of CUSTODY_PARTS) {
        if (onDisk[PART[part].pub] !== record[PART[part].pub]) {
          throw new Error(`custody: identity.json is not the identity this split covers (${part} key differs) — nothing was removed`);
        }
      }
    }
  } finally { id.zero(); }
  const removed = [];
  for (const name of IDENTITY_FILES) {
    const file = path.join(vaultDir, name);
    if (!fs.existsSync(file)) continue;
    // Best-effort overwrite before unlink. On copy-on-write or journaled
    // filesystems and on SSDs the old blocks can survive; a store that
    // ever held the whole key should be treated as having held it.
    const size = fs.statSync(file).size;
    const fd = fs.openSync(file, 'r+');
    try { fs.writeSync(fd, crypto.randomBytes(size), 0, size, 0); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.rmSync(file);
    removed.push(name);
  }
  return { retired: removed.length > 0, removed, vault_sign_fp: record.vault_sign_fp, k: record.k, n: record.n };
}

// What this store holds: whether the whole key is still on disk.
export function custodyStatus(vaultDir) {
  // A sealed identity.json (armor.mjs seal-identity) is ciphertext, not a
  // plaintext key on disk; the pre-migration backup is always plaintext.
  const atRest = identityAtRest(vaultDir);
  const present = IDENTITY_FILES.filter((name) => fs.existsSync(path.join(vaultDir, name))
    && !(name === 'identity.json' && atRest === 'sealed'));
  let record = null;
  try { record = readRecord(vaultDir); } catch { /* not split */ }
  return {
    split: !!record,
    identity_at_rest: atRest,
    k: record?.k ?? null, n: record?.n ?? null,
    plaintext_identity_on_disk: present.length > 0,
    plaintext_files: present,
    // Closed: no whole key in the clear — the identity is retired to its
    // custodians, or what remains on disk is sealed.
    closed: present.length === 0 && (!!record || atRest === 'sealed'),
  };
}

// ---------------------------------------------------------------------------
// Recovery legs. Each leg is a package sealed to the VAULT identity
// (opening it needs the ceremony above — a stolen leg is dead weight)
// carrying one custodian's sealed share packages verbatim. Recovery also
// needs a custodian-signed recovery act naming the leg digest.
// ---------------------------------------------------------------------------

export const RECOVERY_SET_FILE = 'recovery-leg.scripture';
export const RECOVERY_LEG_FLOOR = 3;

export function buildRecoveryLeg(vaultDir, vaultId, custodianDir, custodianId, shareFiles, legDir) {
  requireLicensed(vaultDir, 'custody-recovery-leg', vaultId?.label);
  const shares = shareFiles.map((f) => {
    if (path.basename(f) !== f) throw new Error('custody: share file name must not contain a path');
    return { file: f, text: fs.readFileSync(path.join(custodianDir, f), 'utf8') };
  });
  const payload = Buffer.from(JSON.stringify({
    v: CUSTODY_VERSION, kind: 'recovery-leg',
    vault_sign_fp: vaultId.signFp,
    custodian: custodianId.label,
    share_packages: shares,
    made_at: new Date().toISOString(),
  }), 'utf8');
  const { frame, text } = sealPlaintext(payload, vaultId, { seal_pub: vaultId.seal_pub, kem_pub: vaultId.kem_pub }, {});
  fs.mkdirSync(legDir, { recursive: true, mode: 0o700 });
  const file = path.join(legDir, RECOVERY_SET_FILE);
  fs.writeFileSync(file, text, { mode: 0o600 });
  try { fs.chmodSync(file, 0o600); } catch {}
  return { file, canary: frame.canary, digest: sha256Hex(Buffer.from(text, 'utf8')) };
}

// A recovery act: custodian-signed authorization naming the leg digest.
export function recoveryAct(custodianId, legDigest) {
  return signPayload(custodianId, {
    type: 'recovery-act', to_seal_fp: null,
    body: { leg_digest: legDigest, at: new Date().toISOString() },
  });
}

export function recoveryStatus(legDirs) {
  const detail = legDirs.map((d) => ({ dir: d, present: fs.existsSync(path.join(d, RECOVERY_SET_FILE)) }));
  const legs = detail.filter((l) => l.present).length;
  return { legs, detail, floor: RECOVERY_LEG_FLOOR, ok: legs >= RECOVERY_LEG_FLOOR };
}
