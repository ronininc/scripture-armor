#!/usr/bin/env node
// license.mjs — 2FA + commercial seat gate for Scripture Armor
// (PolyForm Noncommercial). Contained module; vaultd imports and calls it.
//
// Flow (owner, Oct 27 2026):
//   1) TOTP 2FA first (secret enrolled per install; only an encrypted copy
//      lives in the vault — never plaintext).
//   2) After 2FA: individuals (no commercial signals) use free ONLY if they
//      present a Ronin Inc Discord-library membership token whose SHA-256 is
//      in library-registry.json (Oct 27 2026 owner change). No / unknown
//      token → pending-library (NOT a ban).
//      Commercial without a registered seat hash → pending-payment
//      (Discord / K-Pay $1,500; key issued after payment) — NOT a ban.
//   3) Ban only on circumvention: repeated 2FA failures (≥5), forged or
//      unregistered seat key, license/registry integrity mismatch, or
//      repeated protected-ops while unpaid (≥5), or repeated attempts to
//      claim free individual access without a valid library membership (≥5).
//
// Seat allowlist: seat-registry.json stores SHA-256 of issued seat keys
// (never the key). Optional Discord stream: SCRIPTURE_DISCORD_WEBHOOK.
//
// LIMIT (source-available): honesty gate + paper trail, not DRM.

import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const LICENSE_MODULE_VERSION = 'license/3';
export const SEAT_PRICE_USD = 1500;
export const CONTACT_URL = 'https://ronininc.org/contact';
// WHAT AN UNACTIVATED COPY SAYS (owner, 2026-11-10): one door, for everyone. Not "buy a seat", not "apply in
// Discord" — "Sign up", with the note "(make an account to activate)". Scripture Armor activates on its own; the
// Ronin Launcher, where present, only validates the ecosystem and is never required for this.
// A surface that draws a button uses SIGN_UP_LABEL for the button and SIGN_UP_NOTE as the line under it.
export const ACCOUNT_URL = 'https://ronininc.org';
export const SIGN_UP_LABEL = 'Sign up';
export const SIGN_UP_NOTE = '(make an account to activate)';
export const SIGN_UP_HINT = `${SIGN_UP_LABEL} ${SIGN_UP_NOTE}: ${ACCOUNT_URL} — fallback: ${CONTACT_URL}`;
// The two older hints keep their names for existing callers and status fields; both now say the same thing.
export const BUY_SEAT_HINT = SIGN_UP_HINT;
export const JOIN_LIBRARY_HINT = SIGN_UP_HINT;
export const LICENSE_AUTHORITY_PUB_X = 'CRJKsYrY5aSfh36jBxyZG8vs2MnsZ_VImtKGro9yOzU';
// Account passes (issued by the Ronin site to a signed-in account): the
// free start, the monthly membership and the owner. Signed by any key in
// this list; verified here offline.
export const ACCOUNT_PASS_AUTHORITY_PUB_XS = [LICENSE_AUTHORITY_PUB_X];
export const ACCOUNT_PASS_KINDS = ['owner', 'lifetime', 'trial', 'member'];
// Kinds that never expire unless the issuer chose to set an expiry.
export const ACCOUNT_PASS_OPEN_ENDED = ['owner', 'lifetime'];
export const TRIAL_DAYS = 30;
export const MEMBERSHIP_PRICE_USD_MONTH = 99;
export const MEMBERSHIP_HINT = `Sign in at https://ronininc.org to renew: ${TRIAL_DAYS} days free, then $${MEMBERSHIP_PRICE_USD_MONTH}/month.`;

export const TOTP_FAIL_BAN_THRESHOLD = 5;
export const UNPAID_OP_BAN_THRESHOLD = 5;
export const LIBRARY_CLAIM_BAN_THRESHOLD = 5;

const BAN_FILE = 'license-ban.json';
const AUTH_FILE = 'license-auth.json';
const REGISTRY_FILE = 'seat-registry.json';
const LIBRARY_REGISTRY_FILE = 'library-registry.json';
const WRAP_KEY_FILE = 'license-wrap.key';
const MODULE_PATH = fileURLToPath(import.meta.url);

const FREE_MAIL_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.uk', 'hotmail.com',
  'outlook.com', 'live.com', 'msn.com', 'icloud.com', 'me.com', 'mac.com',
  'aol.com', 'protonmail.com', 'proton.me', 'pm.me', 'fastmail.com',
  'hey.com', 'gmx.com', 'gmx.net', 'mail.com', 'yandex.com', 'yandex.ru',
  'zoho.com', 'tutanota.com', 'tutamail.com', 'duck.com', 'hotmail.co.uk',
]);

const CI_ENV_KEYS = [
  'CI', 'CONTINUOUS_INTEGRATION', 'GITHUB_ACTIONS', 'GITLAB_CI', 'CIRCLECI',
  'BUILDKITE', 'TRAVIS', 'JENKINS_URL', 'TEAMCITY_VERSION', 'TF_BUILD',
  'BITBUCKET_PIPELINE_UUID', 'CODEBUILD_BUILD_ID', 'APPVEYOR',
];

/** While banned: status only (block / ignore everything else). */
export const LICENSE_ALLOWED_WHEN_BANNED = new Set(['status']);

/** Awaiting 2FA or payment: status + license/2fa RPCs only. */
export const LICENSE_ALLOWED_WHEN_WAITING = new Set([
  'status', 'terms', 'accept-terms', 'license-status',
  'license-enroll-2fa', 'license-verify-2fa',
]);

// In-process 2FA session flags keyed by storeDir (cleared on daemon exit).
const authedSessions = new Map();

function truthyEnv(v) {
  if (v == null || v === '') return false;
  const s = String(v).trim().toLowerCase();
  return !(s === '0' || s === 'false' || s === 'no' || s === 'off');
}

function readJsonSafe(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; }
}

function writeJsonAtomic(file, obj, mode = 0o600) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { mode });
  fs.renameSync(tmp, file);
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function hashSeatKey(seatKeyString) {
  return sha256Hex(Buffer.from(String(seatKeyString).trim(), 'utf8'));
}

export function seatHashPrefix(hash, n = 12) {
  return String(hash || '').slice(0, n);
}

function loadLicensePolicy(storeDir) {
  const pol = readJsonSafe(path.join(storeDir, 'policy.json')) || {};
  const lic = (pol && typeof pol.license === 'object' && pol.license) ? pol.license : {};
  return {
    commercial: lic.commercial === true || String(lic.use || '').toLowerCase() === 'commercial',
    org: (lic.org || lic.organization || lic.company || '').toString().trim(),
    company: (lic.company || '').toString().trim(),
    email: (lic.email || '').toString().trim().toLowerCase(),
    seats: Number(lic.seats) > 0 ? Number(lic.seats) : 1,
    seat_key: (lic.seat_key || lic.seatKey || '').toString().trim(),
    library_token: (lic.library_token || lic.libraryToken || '').toString().trim(),
  };
}

function emailDomain(email) {
  const at = email.lastIndexOf('@');
  return at < 0 ? '' : email.slice(at + 1).toLowerCase();
}

function isFreeMail(email) {
  const d = emailDomain(email);
  return !d || FREE_MAIL_DOMAINS.has(d);
}

export function detectCommercialUse({ storeDir, identityLabel = '', env = process.env } = {}) {
  const hard = [];
  const soft = [];
  const lic = storeDir ? loadLicensePolicy(storeDir) : {
    commercial: false, org: '', company: '', email: '', seats: 1, seat_key: '', library_token: '',
  };

  if (lic.commercial) hard.push('explicit-commercial-declaration');
  if (lic.org) hard.push(`org-name:${lic.org}`);
  if (lic.company && lic.company !== lic.org) hard.push(`company-name:${lic.company}`);
  if (lic.email && !isFreeMail(lic.email)) hard.push(`non-free-mail:${emailDomain(lic.email)}`);
  if (lic.seats > 1) hard.push(`multi-seat:${lic.seats}`);
  if (truthyEnv(env.SCRIPTURE_COMMERCIAL)) hard.push('env:SCRIPTURE_COMMERCIAL');

  const label = String(identityLabel || '');
  if (/\b(inc\.?|llc|l\.?l\.?c\.?|corp\.?|corporation|ltd\.?|limited|gmbh|s\.?a\.?|plc)\b/i.test(label)) {
    hard.push(`identity-label-org:${label}`);
  }

  for (const k of CI_ENV_KEYS) {
    if (env[k] == null || String(env[k]) === '') continue;
    if (k === 'CI' || k === 'CONTINUOUS_INTEGRATION') {
      if (truthyEnv(env[k])) { soft.push(`ci:${k}`); break; }
    } else {
      soft.push(`ci:${k}`);
      break;
    }
  }
  if (truthyEnv(env.SCRIPTURE_SERVER) || env.INVOCATION_ID) {
    soft.push(env.INVOCATION_ID ? 'server:systemd' : 'server:SCRIPTURE_SERVER');
  }

  return { commercial: hard.length > 0, signals: [...hard, ...soft], hard, soft, policy: lic };
}

function authorityPublicKey(pubX = LICENSE_AUTHORITY_PUB_X) {
  return crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: pubX },
    format: 'jwk',
  });
}

export function verifySeatKey(seatKeyString, { pubX = LICENSE_AUTHORITY_PUB_X, now = Date.now() } = {}) {
  if (!seatKeyString || typeof seatKeyString !== 'string') {
    return { ok: false, error: 'seat-key-missing' };
  }
  let wrapped;
  try {
    wrapped = JSON.parse(Buffer.from(seatKeyString.trim(), 'base64url').toString('utf8'));
  } catch {
    return { ok: false, error: 'seat-key-unparseable' };
  }
  if (!wrapped || typeof wrapped !== 'object' || !wrapped.seat || !wrapped.sig) {
    return { ok: false, error: 'seat-key-malformed' };
  }
  const seat = wrapped.seat;
  if (seat.v !== 1 || !seat.seat_id || !(Number(seat.seats) > 0)) {
    return { ok: false, error: 'seat-key-invalid-fields' };
  }
  if (seat.expires_at) {
    const exp = Date.parse(seat.expires_at);
    if (!Number.isFinite(exp) || exp < now) {
      return { ok: false, error: 'seat-key-expired', seat };
    }
  }
  let sig;
  try { sig = Buffer.from(wrapped.sig, 'base64url'); } catch {
    return { ok: false, error: 'seat-key-bad-sig-encoding' };
  }
  let pub;
  try { pub = authorityPublicKey(pubX); } catch {
    return { ok: false, error: 'seat-key-bad-authority-key' };
  }
  const body = Buffer.from(JSON.stringify(seat), 'utf8');
  if (!crypto.verify(null, body, pub, sig)) {
    return { ok: false, error: 'seat-key-signature-invalid', seat };
  }
  return { ok: true, seat };
}

/**
 * An account pass: base64url JSON { pass: { v:1, kind, account, issued_at,
 * expires_at }, sig } — Ed25519 over JSON.stringify(pass). `trial` and
 * `member` passes must carry an expiry; `owner` and `lifetime` may omit it.
 */
export function verifyAccountPass(passString, { pubXs = ACCOUNT_PASS_AUTHORITY_PUB_XS, now = Date.now() } = {}) {
  if (!passString || typeof passString !== 'string') return { ok: false, error: 'account-pass-missing' };
  let wrapped;
  try { wrapped = JSON.parse(Buffer.from(passString.trim(), 'base64url').toString('utf8')); } catch {
    return { ok: false, error: 'account-pass-unparseable' };
  }
  const pass = wrapped && typeof wrapped === 'object' ? wrapped.pass : null;
  if (!pass || typeof pass !== 'object' || typeof wrapped.sig !== 'string') return { ok: false, error: 'account-pass-malformed' };
  if (pass.v !== 1 || !ACCOUNT_PASS_KINDS.includes(pass.kind) || !pass.account || typeof pass.account !== 'string') {
    return { ok: false, error: 'account-pass-invalid-fields' };
  }
  if (!ACCOUNT_PASS_OPEN_ENDED.includes(pass.kind) && !pass.expires_at) return { ok: false, error: 'account-pass-needs-expiry' };
  let sig;
  try { sig = Buffer.from(wrapped.sig, 'base64url'); } catch { return { ok: false, error: 'account-pass-bad-sig-encoding' }; }
  const body = Buffer.from(JSON.stringify(pass), 'utf8');
  const signed = (Array.isArray(pubXs) ? pubXs : [pubXs]).some((x) => {
    try { return crypto.verify(null, body, authorityPublicKey(x), sig); } catch { return false; }
  });
  if (!signed) return { ok: false, error: 'account-pass-signature-invalid' };
  // Expiry is judged only on a pass that is genuinely ours: an expired pass is a lapsed account, not a forgery.
  if (pass.expires_at) {
    const exp = Date.parse(pass.expires_at);
    if (!Number.isFinite(exp)) return { ok: false, error: 'account-pass-invalid-fields' };
    if (exp < now) return { ok: false, expired: true, error: 'account-pass-expired', pass };
  }
  return { ok: true, pass };
}

/**
 * Mint an account pass. Needs the authority PRIVATE key, which never lives
 * in this repo or in a shipped install — see scripts/issue-pass.mjs.
 */
export function mintAccountPass({ kind, account, days = null, note = null }, privateKey, { now = Date.now() } = {}) {
  if (!ACCOUNT_PASS_KINDS.includes(kind)) throw new Error(`issue-pass: kind must be one of ${ACCOUNT_PASS_KINDS.join(', ')}`);
  if (!account || typeof account !== 'string') throw new Error('issue-pass: an account name or email is required');
  if (days !== null && !(Number(days) > 0)) throw new Error('issue-pass: days must be a positive number');
  const span = days !== null ? Number(days) : kind === 'trial' ? TRIAL_DAYS : null;
  if (span === null && !ACCOUNT_PASS_OPEN_ENDED.includes(kind)) throw new Error(`issue-pass: a ${kind} pass needs --days`);
  const pass = {
    v: 1, kind, account,
    pass_id: crypto.randomBytes(12).toString('hex'),
    issued_at: new Date(now).toISOString(),
    expires_at: span === null ? null : new Date(now + span * 86400000).toISOString(),
    ...(note ? { note: String(note).slice(0, 200) } : {}),
  };
  const sig = crypto.sign(null, Buffer.from(JSON.stringify(pass), 'utf8'), privateKey).toString('base64url');
  return { pass, string: Buffer.from(JSON.stringify({ pass, sig }), 'utf8').toString('base64url') };
}

function resolveAccountPassString(storeDir, policy, env = process.env) {
  const read = (v) => {
    if ((v.startsWith('/') || v.startsWith('.')) && (path.isAbsolute(v) || storeDir)) {
      try { return fs.readFileSync(path.isAbsolute(v) ? v : path.join(storeDir, v), 'utf8').trim(); } catch { return v; }
    }
    return v;
  };
  if (env.SCRIPTURE_ACCOUNT_PASS && String(env.SCRIPTURE_ACCOUNT_PASS).trim()) return read(String(env.SCRIPTURE_ACCOUNT_PASS).trim());
  if (policy?.account_pass) return read(String(policy.account_pass));
  if (storeDir) {
    const def = path.join(storeDir, 'account.pass');
    if (fs.existsSync(def)) { try { return fs.readFileSync(def, 'utf8').trim(); } catch { /* ignore */ } }
  }
  return '';
}

function resolveSeatKeyString(storeDir, policy, env = process.env) {
  if (env.SCRIPTURE_SEAT_KEY && String(env.SCRIPTURE_SEAT_KEY).trim()) {
    const v = String(env.SCRIPTURE_SEAT_KEY).trim();
    if (v.startsWith('/') || v.startsWith('.')) {
      try { return fs.readFileSync(v, 'utf8').trim(); } catch { return v; }
    }
    return v;
  }
  if (policy.seat_key) {
    const v = policy.seat_key;
    if ((v.startsWith('/') || v.startsWith('.')) && storeDir) {
      const p = path.isAbsolute(v) ? v : path.join(storeDir, v);
      try { return fs.readFileSync(p, 'utf8').trim(); } catch { /* fall through */ }
    }
    return v;
  }
  if (storeDir) {
    const def = path.join(storeDir, 'seat.key');
    if (fs.existsSync(def)) {
      try { return fs.readFileSync(def, 'utf8').trim(); } catch { /* ignore */ }
    }
  }
  return '';
}

function resolveLibraryTokenString(storeDir, policy, env = process.env) {
  const fromFileish = (v, base) => {
    if (v.startsWith('/') || v.startsWith('.')) {
      const p = path.isAbsolute(v) ? v : path.join(base || '.', v);
      try { return fs.readFileSync(p, 'utf8').trim(); } catch { return v; }
    }
    return v;
  };
  if (env.SCRIPTURE_LIBRARY_TOKEN && String(env.SCRIPTURE_LIBRARY_TOKEN).trim()) {
    return fromFileish(String(env.SCRIPTURE_LIBRARY_TOKEN).trim(), storeDir);
  }
  if (policy?.library_token) return fromFileish(policy.library_token, storeDir);
  if (storeDir) {
    const def = path.join(storeDir, 'library.token');
    if (fs.existsSync(def)) {
      try { return fs.readFileSync(def, 'utf8').trim(); } catch { /* ignore */ }
    }
  }
  return '';
}

// ---------------------------------------------------------------------------
// Ban / auth / seat-registry files
// ---------------------------------------------------------------------------

export function banPath(storeDir) { return path.join(storeDir, BAN_FILE); }
export function authPath(storeDir) { return path.join(storeDir, AUTH_FILE); }
export function registryPath(storeDir) { return path.join(storeDir, REGISTRY_FILE); }
export function libraryRegistryPath(storeDir) { return path.join(storeDir, LIBRARY_REGISTRY_FILE); }

export function readBan(storeDir) {
  return readJsonSafe(banPath(storeDir));
}

export function writeBan(storeDir, record) {
  fs.mkdirSync(storeDir, { recursive: true, mode: 0o700 });
  const out = {
    v: 1,
    banned: true,
    at: new Date().toISOString(),
    host: os.hostname(),
    contact: CONTACT_URL,
    seat_price_usd: SEAT_PRICE_USD,
    module: LICENSE_MODULE_VERSION,
    ...record,
  };
  writeJsonAtomic(banPath(storeDir), out);
  return out;
}

export function clearBan(storeDir) {
  try { fs.rmSync(banPath(storeDir)); return true; } catch { return false; }
}

function ensureWrapKey(storeDir) {
  const p = path.join(storeDir, WRAP_KEY_FILE);
  if (!fs.existsSync(p)) {
    fs.mkdirSync(storeDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(p, crypto.randomBytes(32), { mode: 0o600 });
  }
  return fs.readFileSync(p);
}

function encryptSecret(storeDir, plaintext) {
  const key = ensureWrapKey(storeDir);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ct]).toString('base64url');
}

function decryptSecret(storeDir, blob) {
  const key = ensureWrapKey(storeDir);
  const raw = Buffer.from(blob, 'base64url');
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const ct = raw.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

function readAuth(storeDir) {
  return readJsonSafe(authPath(storeDir)) || null;
}

function writeAuth(storeDir, doc) {
  writeJsonAtomic(authPath(storeDir), doc);
}

// --- TOTP (RFC 6238, HMAC-SHA1, 30s, 6 digits) ---

function base32Encode(buf) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of buf) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(str).toUpperCase().replace(/=+$/g, '').replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const c of clean) {
    const idx = alphabet.indexOf(c);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

export function totpCode(secretBase32, atMs = Date.now(), stepSec = 30) {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(atMs / 1000 / stepSec);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter & 0xffffffff, 4);
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0xf;
  const code = (
    ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff)
  ) % 1_000_000;
  return String(code).padStart(6, '0');
}

export function verifyTotpCode(secretBase32, code, { atMs = Date.now(), window = 1 } = {}) {
  const want = String(code || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(want)) return false;
  for (let w = -window; w <= window; w++) {
    if (totpCode(secretBase32, atMs + w * 30_000) === want) return true;
  }
  return false;
}

/**
 * Enroll TOTP for this identity store. Returns { secret, otpauth } once;
 * vault keeps only the AES-GCM ciphertext (+ secret fingerprint hash).
 */
export function enrollTotp(storeDir, { label = 'scripture-armor', issuer = 'Ronin Inc' } = {}) {
  if (!storeDir) throw new Error('enrollTotp: storeDir required');
  const secret = generateTotpSecret();
  const enc = encryptSecret(storeDir, secret);
  const secretHash = sha256Hex(Buffer.from(secret, 'utf8'));
  const doc = {
    v: 1,
    totp: {
      secret_enc: enc,
      secret_sha256: secretHash,
      enrolled_at: new Date().toISOString(),
      failures: 0,
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    },
    unpaid_protected_attempts: 0,
    library_claim_attempts: 0,
    module: LICENSE_MODULE_VERSION,
  };
  writeAuth(storeDir, doc);
  authedSessions.delete(path.resolve(storeDir));
  const otpauth = `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(label)}`
    + `?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
  return { secret, otpauth, secret_sha256: secretHash };
}

export function isTotpEnrolled(storeDir) {
  const auth = storeDir ? readAuth(storeDir) : null;
  return !!(auth && auth.totp && auth.totp.secret_enc);
}

export function isTotpAuthed(storeDir) {
  return !!authedSessions.get(path.resolve(storeDir || ''));
}

export function clearTotpSession(storeDir) {
  authedSessions.delete(path.resolve(storeDir || ''));
}

/**
 * Verify a TOTP code. On success marks the in-process session authed.
 * On repeated failure (≥ TOTP_FAIL_BAN_THRESHOLD) writes a ban.
 */
export function verifyTotp(storeDir, code, { atMs = Date.now() } = {}) {
  if (!storeDir) return { ok: false, error: '2fa-no-store' };
  const auth = readAuth(storeDir);
  if (!auth?.totp?.secret_enc) return { ok: false, error: '2fa-not-enrolled' };

  let secret;
  try { secret = decryptSecret(storeDir, auth.totp.secret_enc); } catch {
    return { ok: false, error: '2fa-secret-unwrap-failed' };
  }
  // Fingerprint check — encrypted blob must match enrolled hash.
  if (auth.totp.secret_sha256 && sha256Hex(Buffer.from(secret, 'utf8')) !== auth.totp.secret_sha256) {
    const ban = writeBan(storeDir, {
      reason: 'circumvention:2fa-secret-fingerprint-mismatch',
      kind: 'integrity',
    });
    return { ok: false, error: '2fa-secret-tampered', banned: true, ban };
  }

  if (verifyTotpCode(secret, code, { atMs })) {
    auth.totp.failures = 0;
    auth.totp.last_ok_at = new Date().toISOString();
    writeAuth(storeDir, auth);
    authedSessions.set(path.resolve(storeDir), { at: Date.now() });
    if (readBan(storeDir)?.reason?.startsWith?.('circumvention:2fa-failures')) {
      // Do not auto-clear unrelated bans; only clear failure-threshold bans on success.
      clearBan(storeDir);
    }
    return { ok: true };
  }

  auth.totp.failures = (auth.totp.failures || 0) + 1;
  writeAuth(storeDir, auth);
  if (auth.totp.failures >= TOTP_FAIL_BAN_THRESHOLD) {
    const ban = writeBan(storeDir, {
      reason: `circumvention:2fa-failures:${auth.totp.failures}`,
      kind: '2fa-failures',
      failures: auth.totp.failures,
    });
    authedSessions.delete(path.resolve(storeDir));
    return { ok: false, error: '2fa-failed-banned', banned: true, ban, failures: auth.totp.failures };
  }
  return {
    ok: false,
    error: '2fa-failed',
    failures: auth.totp.failures,
    remaining: TOTP_FAIL_BAN_THRESHOLD - auth.totp.failures,
  };
}

// ---------------------------------------------------------------------------
// Seat hash registry (allowlist) — hashes only, never the key
// ---------------------------------------------------------------------------

function emptyRegistry() {
  return { v: 1, seats: {}, integrity: null, module: LICENSE_MODULE_VERSION };
}

export function loadSeatRegistry(storeDir) {
  if (!storeDir) return emptyRegistry();
  const doc = readJsonSafe(registryPath(storeDir));
  if (!doc || typeof doc !== 'object') return emptyRegistry();
  if (!doc.seats || typeof doc.seats !== 'object') doc.seats = {};
  return doc;
}

function registryCanonical(doc) {
  const seats = {};
  for (const h of Object.keys(doc.seats || {}).sort()) {
    const e = doc.seats[h] || {};
    seats[h] = {
      added_at: e.added_at || null,
      org: e.org || null,
      seat_id: e.seat_id || null,
    };
  }
  return JSON.stringify({ v: doc.v || 1, seats });
}

function registryHmacKey(storeDir) {
  // Derive from wrap key so the tag is local to this vault.
  return crypto.createHmac('sha256', ensureWrapKey(storeDir)).update('seat-registry-v1').digest();
}

export function sealSeatRegistry(storeDir, doc) {
  const licenseSha = sha256Hex(fs.readFileSync(MODULE_PATH));
  const body = registryCanonical(doc);
  const tag = crypto.createHmac('sha256', registryHmacKey(storeDir)).update(body).update(licenseSha).digest('hex');
  const out = {
    ...doc,
    v: 1,
    integrity: { license_sha256: licenseSha, registry_hmac: tag, sealed_at: new Date().toISOString() },
    module: LICENSE_MODULE_VERSION,
  };
  writeJsonAtomic(registryPath(storeDir), out);
  return out;
}

/**
 * Verify license.mjs + seat-registry integrity.
 * Returns { ok, error? }. Missing registry is ok (empty allowlist).
 */
export function checkLicenseIntegrity(storeDir) {
  if (!storeDir) return { ok: true };
  let licenseSha;
  try { licenseSha = sha256Hex(fs.readFileSync(MODULE_PATH)); } catch {
    return { ok: false, error: 'integrity:license-unreadable' };
  }
  const regPath = registryPath(storeDir);
  if (!fs.existsSync(regPath)) {
    // No registry yet — pin current module hash into a fresh sealed empty registry
    // only when auth exists (install is live). Otherwise soft-ok.
    return { ok: true, license_sha256: licenseSha, registry: 'absent' };
  }
  const doc = loadSeatRegistry(storeDir);
  if (!doc.integrity || !doc.integrity.registry_hmac || !doc.integrity.license_sha256) {
    return { ok: false, error: 'integrity:registry-unsealed' };
  }
  if (doc.integrity.license_sha256 !== licenseSha) {
    return { ok: false, error: 'integrity:license-module-mismatch' };
  }
  const body = registryCanonical(doc);
  const expect = crypto.createHmac('sha256', registryHmacKey(storeDir))
    .update(body).update(licenseSha).digest('hex');
  if (expect !== doc.integrity.registry_hmac) {
    return { ok: false, error: 'integrity:registry-hmac-mismatch' };
  }
  return { ok: true, license_sha256: licenseSha };
}

/** Verify license.mjs + library-registry integrity (absent = ok, empty). */
export function checkLibraryIntegrity(storeDir) {
  if (!storeDir) return { ok: true };
  if (!fs.existsSync(libraryRegistryPath(storeDir))) return { ok: true, registry: 'absent' };
  let licenseSha;
  try { licenseSha = sha256Hex(fs.readFileSync(MODULE_PATH)); } catch {
    return { ok: false, error: 'integrity:license-unreadable' };
  }
  const doc = loadLibraryRegistry(storeDir);
  if (!doc.integrity || !doc.integrity.registry_hmac || !doc.integrity.license_sha256) {
    return { ok: false, error: 'integrity:library-registry-unsealed' };
  }
  if (doc.integrity.license_sha256 !== licenseSha) {
    return { ok: false, error: 'integrity:license-module-mismatch' };
  }
  const expect = crypto.createHmac('sha256', libraryHmacKey(storeDir))
    .update(libraryCanonical(doc)).update(licenseSha).digest('hex');
  if (expect !== doc.integrity.registry_hmac) {
    return { ok: false, error: 'integrity:library-registry-hmac-mismatch' };
  }
  return { ok: true, license_sha256: licenseSha };
}

/** Register a seat key's hash (Ronin Inc after K-Pay). Never stores the key. */
export function registerSeatHash(storeDir, seatKeyString, meta = {}) {
  if (!storeDir) throw new Error('registerSeatHash: storeDir required');
  if (!seatKeyString) throw new Error('registerSeatHash: seat key required');
  // Ensure wrap key exists before sealing.
  ensureWrapKey(storeDir);
  const hash = hashSeatKey(seatKeyString);
  const doc = loadSeatRegistry(storeDir);
  let seatMeta = { ...meta };
  const verified = verifySeatKey(seatKeyString);
  if (verified.ok) {
    seatMeta = {
      org: verified.seat.org || meta.org || null,
      seat_id: verified.seat.seat_id || meta.seat_id || null,
      ...meta,
    };
  }
  doc.seats[hash] = {
    added_at: new Date().toISOString(),
    org: seatMeta.org || null,
    seat_id: seatMeta.seat_id || null,
  };
  sealSeatRegistry(storeDir, doc);
  return { hash, prefix: seatHashPrefix(hash), entry: doc.seats[hash] };
}

export function seatHashRegistered(storeDir, seatKeyString) {
  if (!storeDir || !seatKeyString) return false;
  const hash = hashSeatKey(seatKeyString);
  const doc = loadSeatRegistry(storeDir);
  return Object.prototype.hasOwnProperty.call(doc.seats || {}, hash);
}

// ---------------------------------------------------------------------------
// Discord-library membership registry (free individual tier) — hashes only
// ---------------------------------------------------------------------------

export function hashLibraryToken(tokenString) {
  return sha256Hex(Buffer.from(String(tokenString).trim(), 'utf8'));
}

export function loadLibraryRegistry(storeDir) {
  const empty = { v: 1, members: {}, integrity: null, module: LICENSE_MODULE_VERSION };
  if (!storeDir) return empty;
  const doc = readJsonSafe(libraryRegistryPath(storeDir));
  if (!doc || typeof doc !== 'object') return empty;
  if (!doc.members || typeof doc.members !== 'object') doc.members = {};
  return doc;
}

function libraryCanonical(doc) {
  const members = {};
  for (const h of Object.keys(doc.members || {}).sort()) {
    const e = doc.members[h] || {};
    members[h] = { added_at: e.added_at || null, member_id: e.member_id || null };
  }
  return JSON.stringify({ v: doc.v || 1, members });
}

function libraryHmacKey(storeDir) {
  return crypto.createHmac('sha256', ensureWrapKey(storeDir)).update('library-registry-v1').digest();
}

export function sealLibraryRegistry(storeDir, doc) {
  const licenseSha = sha256Hex(fs.readFileSync(MODULE_PATH));
  const tag = crypto.createHmac('sha256', libraryHmacKey(storeDir))
    .update(libraryCanonical(doc)).update(licenseSha).digest('hex');
  const out = {
    ...doc,
    v: 1,
    integrity: { license_sha256: licenseSha, registry_hmac: tag, sealed_at: new Date().toISOString() },
    module: LICENSE_MODULE_VERSION,
  };
  writeJsonAtomic(libraryRegistryPath(storeDir), out);
  return out;
}

/**
 * Register a Discord-library membership token's hash (Ronin Inc admits the
 * member in Discord, issues the token, registers its hash). Never stores the token.
 * member_id should be an opaque id (e.g. Discord user id), not a real name.
 */
export function registerLibraryMember(storeDir, tokenString, meta = {}) {
  if (!storeDir) throw new Error('registerLibraryMember: storeDir required');
  if (!tokenString) throw new Error('registerLibraryMember: membership token required');
  ensureWrapKey(storeDir);
  const hash = hashLibraryToken(tokenString);
  const doc = loadLibraryRegistry(storeDir);
  doc.members[hash] = { added_at: new Date().toISOString(), member_id: meta.member_id || null };
  sealLibraryRegistry(storeDir, doc);
  return { hash, prefix: seatHashPrefix(hash), entry: doc.members[hash] };
}

/** Revoke a member (removed from the Discord library). */
export function revokeLibraryMember(storeDir, tokenOrHash) {
  const doc = loadLibraryRegistry(storeDir);
  const h = /^[0-9a-f]{64}$/.test(String(tokenOrHash)) && doc.members[tokenOrHash]
    ? tokenOrHash : hashLibraryToken(tokenOrHash);
  const had = Object.prototype.hasOwnProperty.call(doc.members, h);
  delete doc.members[h];
  sealLibraryRegistry(storeDir, doc);
  return { revoked: had, prefix: seatHashPrefix(h) };
}

export function libraryMemberRegistered(storeDir, tokenString) {
  if (!storeDir || !tokenString) return false;
  const doc = loadLibraryRegistry(storeDir);
  return Object.prototype.hasOwnProperty.call(doc.members || {}, hashLibraryToken(tokenString));
}

/**
 * Count a free-tier claim without valid library membership. Bans at threshold.
 */
export function noteLibraryClaimAttempt(storeDir, detail = 'no-membership') {
  if (!storeDir) return { banned: false, attempts: 0 };
  const auth = readAuth(storeDir) || { v: 1, library_claim_attempts: 0 };
  auth.library_claim_attempts = (auth.library_claim_attempts || 0) + 1;
  writeAuth(storeDir, auth);
  if (auth.library_claim_attempts >= LIBRARY_CLAIM_BAN_THRESHOLD) {
    const ban = writeBan(storeDir, {
      reason: `circumvention:free-claim-without-library-membership:${auth.library_claim_attempts}`,
      kind: 'library-claim',
      attempts: auth.library_claim_attempts,
      last: detail,
    });
    return { banned: true, attempts: auth.library_claim_attempts, ban };
  }
  return { banned: false, attempts: auth.library_claim_attempts };
}

// ---------------------------------------------------------------------------
// Optional Discord webhook stream (no secrets)
// ---------------------------------------------------------------------------

export function postDiscordLicenseEvent(event, { env = process.env, fetchImpl } = {}) {
  const url = env.SCRIPTURE_DISCORD_WEBHOOK;
  if (!url) return { sent: false, reason: 'webhook-unset' };
  const payload = {
    content: null,
    embeds: [{
      title: 'Scripture Armor — seat login check',
      color: event.result === 'allowed' ? 0x2ecc71
        : (event.result === 'pending-payment' || event.result === 'pending-library') ? 0xf1c40f
          : event.result === 'banned' ? 0xe74c3c : 0x95a5a6,
      fields: [
        { name: 'result', value: String(event.result || 'unknown'), inline: true },
        { name: 'seat_hash_prefix', value: String(event.seat_hash_prefix || '(none)'), inline: true },
        { name: 'state', value: String(event.state || '-'), inline: true },
        { name: 'commercial', value: String(!!event.commercial), inline: true },
        { name: 'host', value: String(event.host || os.hostname()), inline: true },
      ],
      timestamp: event.timestamp || new Date().toISOString(),
      footer: { text: 'No seat keys or TOTP secrets are included.' },
    }],
  };
  const body = JSON.stringify(payload);

  if (typeof fetchImpl === 'function') {
    return fetchImpl(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body,
    }).then(() => ({ sent: true })).catch((e) => ({ sent: false, reason: e.message }));
  }

  return new Promise((resolve) => {
    try {
      const u = new URL(url);
      const lib = u.protocol === 'http:' ? http : https;
      const req = lib.request({
        method: 'POST',
        hostname: u.hostname,
        port: u.port || (u.protocol === 'http:' ? 80 : 443),
        path: u.pathname + u.search,
        headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
      }, (res) => {
        res.resume();
        resolve({ sent: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode });
      });
      req.on('error', (e) => resolve({ sent: false, reason: e.message }));
      req.write(body);
      req.end();
    } catch (e) {
      resolve({ sent: false, reason: e.message });
    }
  });
}

// ---------------------------------------------------------------------------
// Login evaluation
// ---------------------------------------------------------------------------

function baseStatus(detection) {
  return {
    module: LICENSE_MODULE_VERSION,
    commercial_detected: detection.commercial,
    signals: detection.signals,
    state: 'unknown',
    totp_enrolled: false,
    totp_authed: false,
    seat_valid: false,
    seat_registered: false,
    seat_error: null,
    seat: null,
    seat_hash_prefix: null,
    account_pass: null,
    pending_payment: false,
    pending_library: false,
    library_member: false,
    library_hash_prefix: null,
    banned: false,
    ban: null,
    contact: CONTACT_URL,
    seat_price_usd: SEAT_PRICE_USD,
    buy_seat_hint: BUY_SEAT_HINT,
    join_library_hint: JOIN_LIBRARY_HINT,
    sign_up: { label: SIGN_UP_LABEL, note: SIGN_UP_NOTE, url: ACCOUNT_URL },
    note: null,
  };
}

/**
 * Full login / start evaluation.
 * Call on daemon start and before protected ops (via licenseGate + refresh).
 */
export function evaluateLicense({
  storeDir,
  identityLabel = '',
  env = process.env,
  pubX = LICENSE_AUTHORITY_PUB_X,
  passPubXs = ACCOUNT_PASS_AUTHORITY_PUB_XS,
  now = Date.now(),
  streamDiscord = true,
} = {}) {
  const detection = detectCommercialUse({ storeDir, identityLabel, env });
  const status = baseStatus(detection);
  status.totp_enrolled = !!(storeDir && isTotpEnrolled(storeDir));
  status.totp_authed = !!(storeDir && isTotpAuthed(storeDir));

  const emit = (result) => {
    status.discord = undefined;
    if (streamDiscord && storeDir) {
      // fire-and-forget; callers may await postDiscordLicenseEvent separately in tests
      const ev = {
        result,
        state: status.state,
        commercial: status.commercial_detected,
        seat_hash_prefix: status.seat_hash_prefix,
        timestamp: new Date().toISOString(),
        host: os.hostname(),
      };
      try {
        const p = postDiscordLicenseEvent(ev, { env });
        if (p && typeof p.then === 'function') p.catch(() => {});
      } catch { /* ignore */ }
    }
    return status;
  };

  // Existing ban → block/ignore (status only).
  const existingBan = storeDir ? readBan(storeDir) : null;
  if (existingBan?.banned) {
    status.banned = true;
    status.ban = existingBan;
    status.state = 'banned';
    status.note = `BANNED — ${existingBan.reason || 'circumvention'}. ${BUY_SEAT_HINT}`;
    return emit('banned');
  }

  // Integrity (tamper → ban).
  if (storeDir) {
    let integ = checkLicenseIntegrity(storeDir);
    if (integ.ok) integ = checkLibraryIntegrity(storeDir);
    if (!integ.ok) {
      const ban = writeBan(storeDir, { reason: `circumvention:${integ.error}`, kind: 'integrity' });
      status.banned = true;
      status.ban = ban;
      status.state = 'banned';
      status.note = `BANNED — ${integ.error}. Fallback: ${CONTACT_URL}`;
      return emit('banned');
    }
  }

  // 2FA enrollment required for everyone (individuals included).
  if (!storeDir || !status.totp_enrolled) {
    status.state = 'needs-2fa-enroll';
    status.note = 'enroll TOTP first: vaultd license-enroll-2fa (owner channel)';
    return emit('needs-2fa-enroll');
  }

  if (!status.totp_authed) {
    status.state = 'needs-2fa';
    status.note = 'verify TOTP: vaultd license-verify-2fa --code <6-digit>';
    return emit('needs-2fa');
  }

  // --- Authenticated ---

  // Account pass from the Ronin site: owner, the free start, or a paid month.
  const passStr = resolveAccountPassString(storeDir, detection.policy, env);
  if (passStr) {
    const res = verifyAccountPass(passStr, { pubXs: passPubXs, now });
    if (res.ok || res.expired) {
      const p = res.pass;
      const exp = p.expires_at ? Date.parse(p.expires_at) : null;
      status.account_pass = {
        kind: p.kind, account: p.account, issued_at: p.issued_at || null, expires_at: p.expires_at || null,
        days_left: exp === null ? null : Math.max(0, Math.ceil((exp - now) / 86400000)),
      };
    }
    if (res.ok) {
      if (storeDir && readBan(storeDir)) clearBan(storeDir);
      const auth = readAuth(storeDir);
      if (auth && auth.unpaid_protected_attempts) { auth.unpaid_protected_attempts = 0; writeAuth(storeDir, auth); }
      status.state = `account-${res.pass.kind}`;
      status.note = res.pass.kind === 'owner' ? 'owner account — no payment required'
        : res.pass.kind === 'lifetime' ? 'lifetime free — granted by Ronin Inc, no payment required'
        : res.pass.kind === 'trial' ? `free start — ${status.account_pass.days_left} day(s) left, then $${MEMBERSHIP_PRICE_USD_MONTH}/month`
          : `membership active — ${status.account_pass.days_left} day(s) until renewal`;
      return emit('allowed');
    }
    if (res.expired) {
      status.pending_payment = true;
      status.state = 'pending-payment';
      status.note = `${res.pass.kind === 'trial' ? 'FREE START ENDED' : 'MEMBERSHIP LAPSED'} — ${MEMBERSHIP_HINT}`;
      return emit('pending-payment');
    }
    const ban = storeDir
      ? writeBan(storeDir, { reason: `circumvention:forged-account-pass:${res.error}`, kind: 'forged-pass' })
      : { banned: true, reason: res.error };
    status.banned = true;
    status.ban = ban;
    status.state = 'banned';
    status.note = `BANNED — forged or invalid account pass (${res.error}). Fallback: ${CONTACT_URL}`;
    return emit('banned');
  }

  if (!detection.commercial) {
    // Free individual tier is LOCKED to admitted Discord-library members.
    const tok = resolveLibraryTokenString(storeDir, detection.policy, env);
    if (tok) {
      const h = hashLibraryToken(tok);
      status.library_hash_prefix = seatHashPrefix(h);
      if (libraryMemberRegistered(storeDir, tok)) {
        if (storeDir && readBan(storeDir)) clearBan(storeDir);
        const auth = readAuth(storeDir);
        if (auth && auth.library_claim_attempts) {
          auth.library_claim_attempts = 0;
          writeAuth(storeDir, auth);
        }
        status.library_member = true;
        status.state = 'noncommercial-free';
        status.note = 'noncommercial-use: free for admitted Ronin Inc Discord-library member — no seat required';
        return emit('allowed');
      }
      // Token presented but not in the library allowlist → counts toward ban.
      const hit = noteLibraryClaimAttempt(storeDir, 'unregistered-library-token');
      if (hit.banned) {
        status.banned = true;
        status.ban = hit.ban;
        status.state = 'banned';
        status.note = `BANNED — ${hit.ban.reason}. ${JOIN_LIBRARY_HINT}`;
        return emit('banned');
      }
      status.pending_library = true;
      status.state = 'pending-library';
      status.note = `NOT ACTIVATED — membership token not recognized (attempt ${hit.attempts}/${LIBRARY_CLAIM_BAN_THRESHOLD}). ${JOIN_LIBRARY_HINT}`;
      return emit('pending-library');
    }
    status.pending_library = true;
    status.state = 'pending-library';
    status.note = `NOT ACTIVATED — ${SIGN_UP_HINT}`;
    return emit('pending-library');
  }

  // Commercial path: seat key → signature + allowlist hash.
  const seatKeyStr = resolveSeatKeyString(storeDir, detection.policy, env);
  if (seatKeyStr) {
    const seat = verifySeatKey(seatKeyStr, { pubX, now });
    const hash = hashSeatKey(seatKeyStr);
    status.seat_hash_prefix = seatHashPrefix(hash);

    if (!seat.ok) {
      const ban = storeDir
        ? writeBan(storeDir, {
          reason: `circumvention:forged-seat-key:${seat.error}`,
          kind: 'forged-seat',
          seat_hash_prefix: status.seat_hash_prefix,
        })
        : { banned: true, reason: seat.error };
      status.banned = true;
      status.ban = ban;
      status.seat_error = seat.error;
      status.state = 'banned';
      status.note = `BANNED — forged or invalid seat key (${seat.error}). ${BUY_SEAT_HINT}`;
      return emit('banned');
    }

    status.seat_valid = true;
    status.seat = {
      seat_id: seat.seat.seat_id,
      seats: seat.seat.seats,
      org: seat.seat.org || null,
      issued_at: seat.seat.issued_at || null,
      expires_at: seat.seat.expires_at || null,
    };

    const registered = seatHashRegistered(storeDir, seatKeyStr);
    status.seat_registered = registered;
    if (!registered) {
      const ban = storeDir
        ? writeBan(storeDir, {
          reason: 'circumvention:unregistered-seat-hash',
          kind: 'unregistered-seat',
          seat_hash_prefix: status.seat_hash_prefix,
        })
        : { banned: true, reason: 'unregistered-seat-hash' };
      status.banned = true;
      status.ban = ban;
      status.state = 'banned';
      status.note = `BANNED — seat key signature ok but hash not in vault allowlist. ${BUY_SEAT_HINT}`;
      return emit('banned');
    }

    if (storeDir && readBan(storeDir)) clearBan(storeDir);
    // Reset unpaid attempt counter on successful paid seat.
    const auth = readAuth(storeDir);
    if (auth) {
      auth.unpaid_protected_attempts = 0;
      writeAuth(storeDir, auth);
    }
    status.state = 'commercial-seated';
    status.note = 'commercial-use: valid paid seat on file and registered in vault allowlist';
    return emit('allowed');
  }

  // Commercial, authenticated, no seat → pending payment (NOT a ban).
  status.pending_payment = true;
  status.seat_error = 'seat-key-missing';
  status.state = 'pending-payment';
  status.note = `NOT ACTIVATED — ${SIGN_UP_HINT}`;
  return emit('pending-payment');
}

export function isLicenseBanned(storeDir) {
  const ban = storeDir ? readBan(storeDir) : null;
  return !!(ban && ban.banned);
}

/**
 * Record a protected-op attempt while unpaid. Bans after UNPAID_OP_BAN_THRESHOLD.
 * Returns { banned, attempts, status? }.
 */
export function noteUnpaidProtectedAttempt(storeDir) {
  if (!storeDir) return { banned: false, attempts: 0 };
  const auth = readAuth(storeDir) || { v: 1, unpaid_protected_attempts: 0 };
  auth.unpaid_protected_attempts = (auth.unpaid_protected_attempts || 0) + 1;
  writeAuth(storeDir, auth);
  if (auth.unpaid_protected_attempts >= UNPAID_OP_BAN_THRESHOLD) {
    const ban = writeBan(storeDir, {
      reason: `circumvention:unpaid-protected-ops:${auth.unpaid_protected_attempts}`,
      kind: 'unpaid-ops',
      attempts: auth.unpaid_protected_attempts,
    });
    return { banned: true, attempts: auth.unpaid_protected_attempts, ban };
  }
  return { banned: false, attempts: auth.unpaid_protected_attempts };
}

/**
 * Daemon gate. Returns null if cmd may proceed; else an error string.
 * Mutates licenseStatus when unpaid attempts trigger a ban.
 */
export function licenseGate(cmd, licenseStatus, { storeDir } = {}) {
  if (!licenseStatus) return null;

  if (licenseStatus.banned) {
    if (LICENSE_ALLOWED_WHEN_BANNED.has(cmd)) return null;
    return `license-banned: blocked and ignored (${licenseStatus.ban?.reason || licenseStatus.note || 'circumvention'}). Fallback: ${CONTACT_URL}`;
  }

  if (licenseStatus.state === 'needs-2fa-enroll' || licenseStatus.state === 'needs-2fa') {
    if (LICENSE_ALLOWED_WHEN_WAITING.has(cmd)) return null;
    return `license-2fa-required: ${licenseStatus.note}`;
  }

  if (licenseStatus.pending_payment || licenseStatus.state === 'pending-payment') {
    if (LICENSE_ALLOWED_WHEN_WAITING.has(cmd)) return null;
    // Protected op while unpaid — count toward circumvention ban.
    if (storeDir) {
      const hit = noteUnpaidProtectedAttempt(storeDir);
      if (hit.banned) {
        licenseStatus.banned = true;
        licenseStatus.ban = hit.ban;
        licenseStatus.state = 'banned';
        licenseStatus.pending_payment = false;
        licenseStatus.note = `BANNED — ${hit.ban.reason}. ${BUY_SEAT_HINT}`;
        return `license-banned: ${hit.ban.reason}. Fallback: ${CONTACT_URL}`;
      }
      return `license-pending-payment: ${BUY_SEAT_HINT} (protected op blocked; attempt ${hit.attempts}/${UNPAID_OP_BAN_THRESHOLD} before circumvention ban)`;
    }
    return `license-pending-payment: ${BUY_SEAT_HINT}`;
  }

  if (licenseStatus.pending_library || licenseStatus.state === 'pending-library') {
    if (LICENSE_ALLOWED_WHEN_WAITING.has(cmd)) return null;
    if (storeDir) {
      const hit = noteLibraryClaimAttempt(storeDir, `protected-op:${cmd}`);
      if (hit.banned) {
        licenseStatus.banned = true;
        licenseStatus.ban = hit.ban;
        licenseStatus.state = 'banned';
        licenseStatus.pending_library = false;
        licenseStatus.note = `BANNED — ${hit.ban.reason}. ${JOIN_LIBRARY_HINT}`;
        return `license-banned: ${hit.ban.reason}. Fallback: ${CONTACT_URL}`;
      }
      return `license-pending-library: ${JOIN_LIBRARY_HINT} (protected op blocked; attempt ${hit.attempts}/${LIBRARY_CLAIM_BAN_THRESHOLD} before circumvention ban)`;
    }
    return `license-pending-library: ${JOIN_LIBRARY_HINT}`;
  }

  return null;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function parseFlags(args) {
  const flags = {};
  const pos = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      flags[args[i].slice(2)] = args[i + 1] && !args[i + 1].startsWith('--') ? args[++i] : true;
    } else pos.push(args[i]);
  }
  return { flags, pos };
}

function cliMain() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { flags, pos } = parseFlags(rest);
  const dir = flags['identity-dir'] ? path.resolve(flags['identity-dir']) : null;

  if (cmd === 'verify') {
    const key = flags.key || pos[0] || process.env.SCRIPTURE_SEAT_KEY;
    const res = verifySeatKey(key || '');
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }
  if (cmd === 'detect') {
    const res = detectCommercialUse({ storeDir: dir, identityLabel: flags.label || '' });
    console.log(JSON.stringify(res, null, 2));
    process.exit(0);
  }
  if (cmd === 'evaluate') {
    if (!dir) { console.error('usage: license.mjs evaluate --identity-dir <dir>'); process.exit(2); }
    const res = evaluateLicense({ storeDir: dir, identityLabel: flags.label || '', streamDiscord: false });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.banned ? 1 : 0);
  }
  if (cmd === 'enroll-2fa') {
    if (!dir) { console.error('usage: license.mjs enroll-2fa --identity-dir <dir> [--label <name>]'); process.exit(2); }
    const res = enrollTotp(dir, { label: flags.label || path.basename(dir) });
    console.log(JSON.stringify({ ok: true, otpauth: res.otpauth, secret: res.secret, note: 'save the secret now — vault keeps only an encrypted copy' }, null, 2));
    process.exit(0);
  }
  if (cmd === 'verify-2fa') {
    if (!dir || !(flags.code || pos[0])) {
      console.error('usage: license.mjs verify-2fa --identity-dir <dir> --code <6-digit>');
      process.exit(2);
    }
    const res = verifyTotp(dir, flags.code || pos[0]);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }
  if (cmd === 'register-seat-hash') {
    if (!dir) { console.error('usage: license.mjs register-seat-hash --identity-dir <dir> --key <seat-key>'); process.exit(2); }
    const key = flags.key || pos[0] || process.env.SCRIPTURE_SEAT_KEY;
    const res = registerSeatHash(dir, key);
    console.log(JSON.stringify({ ok: true, ...res }, null, 2));
    process.exit(0);
  }
  if (cmd === 'register-library-member') {
    if (!dir) { console.error('usage: license.mjs register-library-member --identity-dir <dir> --token <membership-token> [--member-id <discord-id>]'); process.exit(2); }
    const tok = flags.token || pos[0] || process.env.SCRIPTURE_LIBRARY_TOKEN;
    const res = registerLibraryMember(dir, tok, { member_id: flags['member-id'] || null });
    console.log(JSON.stringify({ ok: true, ...res }, null, 2));
    process.exit(0);
  }
  if (cmd === 'revoke-library-member') {
    if (!dir) { console.error('usage: license.mjs revoke-library-member --identity-dir <dir> --token <token|sha256>'); process.exit(2); }
    const res = revokeLibraryMember(dir, flags.token || pos[0]);
    console.log(JSON.stringify({ ok: true, ...res }, null, 2));
    process.exit(0);
  }
  console.error('usage: license.mjs <verify|detect|evaluate|enroll-2fa|verify-2fa|register-seat-hash|register-library-member|revoke-library-member> …');
  process.exit(2);
}

const __licenseMain = fileURLToPath(import.meta.url);
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__licenseMain)) {
  cliMain();
}
