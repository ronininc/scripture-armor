#!/usr/bin/env node
// license.mjs — commercial-use detection + paid-seat verification for
// Scripture Armor (PolyForm Noncommercial). Contained module; the vault
// daemon imports it and calls evaluateLicense / licenseGate. Individuals
// and noncommercial use stay free with no friction. Companies pay
// $1,500/seat via Ronin Inc Discord (crypto / K-Pay; key after payment).
// Fallback contact: https://ronininc.org/contact
//
// Zero-dependency Node builtins only. Holes only — does not restructure
// the daemon; vaultd.mjs calls this at serve-start and before protected ops.
//
// LIMIT (source-available): anyone who can edit this file can delete the
// gate. The ban and the seat signature are honesty checks + a paper trail,
// not DRM. Paid seats are for operators who honor the license.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const LICENSE_MODULE_VERSION = 'license/1';
export const SEAT_PRICE_USD = 1500;
export const CONTACT_URL = 'https://ronininc.org/contact';
// Discord invite not published here yet — CONTACT_URL is the fallback.
export const BUY_SEAT_HINT = `Buy a $${SEAT_PRICE_USD} seat in the Ronin Inc Discord (paid in crypto via K-Pay; seat key issued after payment). Fallback: ${CONTACT_URL}`;

// Ronin Inc license-authority Ed25519 public key (JWK x, base64url).
// Matching private key is held offline by Ronin Inc — never ships here.
// See docs/seat-keys.md for how seats are minted.
export const LICENSE_AUTHORITY_PUB_X = 'CRJKsYrY5aSfh36jBxyZG8vs2MnsZ_VImtKGro9yOzU';

const BAN_FILE = 'license-ban.json';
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

/** Commands the daemon may still serve while banned (read / explain only). */
export const LICENSE_ALLOWED_WHEN_BANNED = new Set([
  'status', 'terms', 'accept-terms', 'license-status', 'pending',
]);

function truthyEnv(v) {
  if (v == null || v === '') return false;
  const s = String(v).trim().toLowerCase();
  return !(s === '0' || s === 'false' || s === 'no' || s === 'off');
}

function readJsonSafe(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; }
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
  };
}

function emailDomain(email) {
  const at = email.lastIndexOf('@');
  if (at < 0) return '';
  return email.slice(at + 1).toLowerCase();
}

function isFreeMail(email) {
  const d = emailDomain(email);
  return !d || FREE_MAIL_DOMAINS.has(d);
}

/**
 * Collect commercial-use signals from policy, identity label hints, and env.
 * Returns { commercial: boolean, signals: string[] }.
 */
export function detectCommercialUse({ storeDir, identityLabel = '', env = process.env } = {}) {
  const hard = [];
  const soft = [];
  const lic = storeDir ? loadLicensePolicy(storeDir) : {
    commercial: false, org: '', company: '', email: '', seats: 1, seat_key: '',
  };

  // Hard signals — any one means commercial use (ban without a valid seat).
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

  // Soft signals — CI / server. Alone they do NOT ban (an individual\'s
  // personal GitHub Action must stay free). They reinforce a hard signal
  // and are always reported. Force a ban from env alone with
  // SCRIPTURE_COMMERCIAL=1, or declare license.commercial in policy.json.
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

  const signals = [...hard, ...soft];
  const commercial = hard.length > 0;
  return { commercial, signals, hard, soft, policy: lic };
}

function authorityPublicKey(pubX = LICENSE_AUTHORITY_PUB_X) {
  return crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: pubX },
    format: 'jwk',
  });
}

/**
 * Parse and verify an offline seat key (base64url of {"seat":{...},"sig":"..."}).
 * `pubX` may be overridden in tests; production uses LICENSE_AUTHORITY_PUB_X.
 */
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
  const body = Buffer.from(JSON.stringify(seat), 'utf8');
  let sig;
  try { sig = Buffer.from(wrapped.sig, 'base64url'); } catch {
    return { ok: false, error: 'seat-key-bad-sig-encoding' };
  }
  let pub;
  try { pub = authorityPublicKey(pubX); } catch {
    return { ok: false, error: 'seat-key-bad-authority-key' };
  }
  const good = crypto.verify(null, body, pub, sig);
  if (!good) return { ok: false, error: 'seat-key-signature-invalid', seat };
  return { ok: true, seat };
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

export function banPath(storeDir) {
  return path.join(storeDir, BAN_FILE);
}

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
  const tmp = banPath(storeDir) + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(out, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, banPath(storeDir));
  return out;
}

export function clearBan(storeDir) {
  const p = banPath(storeDir);
  try { fs.rmSync(p); return true; } catch { return false; }
}

/**
 * Full evaluation for a store. Writes or clears the persistent ban record.
 * Returns a stable status object the daemon can log and attach to `status`.
 */
export function evaluateLicense({
  storeDir,
  identityLabel = '',
  env = process.env,
  pubX = LICENSE_AUTHORITY_PUB_X,
  now = Date.now(),
} = {}) {
  const detection = detectCommercialUse({ storeDir, identityLabel, env });
  const seatKeyStr = resolveSeatKeyString(storeDir, detection.policy, env);
  const seat = seatKeyStr
    ? verifySeatKey(seatKeyStr, { pubX, now })
    : { ok: false, error: 'seat-key-missing' };

  const status = {
    module: LICENSE_MODULE_VERSION,
    commercial_detected: detection.commercial,
    signals: detection.signals,
    seat_valid: !!seat.ok,
    seat_error: seat.ok ? null : (seat.error || null),
    seat: seat.ok ? {
      seat_id: seat.seat.seat_id,
      seats: seat.seat.seats,
      org: seat.seat.org || null,
      issued_at: seat.seat.issued_at || null,
      expires_at: seat.seat.expires_at || null,
    } : null,
    banned: false,
    ban: null,
    contact: CONTACT_URL,
    seat_price_usd: SEAT_PRICE_USD,
    note: null,
  };

  if (!detection.commercial) {
    // Noncommercial / individual: free, clear any stale ban, no friction.
    if (storeDir && readBan(storeDir)) clearBan(storeDir);
    status.note = 'noncommercial-use: free under PolyForm Noncommercial — no seat required';
    return status;
  }

  if (seat.ok) {
    if (storeDir && readBan(storeDir)) clearBan(storeDir);
    status.note = 'commercial-use: valid paid seat on file';
    return status;
  }

  // Commercial without a valid seat → persistent ban.
  const reason = `commercial-use-without-seat: ${detection.signals.join(', ') || 'commercial'}; seat: ${seat.error || 'missing'}`;
  const ban = storeDir
    ? writeBan(storeDir, { reason, signals: detection.signals, seat_error: seat.error || 'missing' })
    : { banned: true, reason, signals: detection.signals };
  status.banned = true;
  status.ban = ban;
  status.note = `BANNED — commercial use requires a $${SEAT_PRICE_USD}/seat license. Buy in the Ronin Inc Discord (crypto via K-Pay; seat key issued after payment). Fallback: ${CONTACT_URL}`;
  return status;
}

/** True when this install is currently under a license ban. */
export function isLicenseBanned(storeDir) {
  const ban = storeDir ? readBan(storeDir) : null;
  return !!(ban && ban.banned);
}

/**
 * Daemon gate: return null if the command may proceed; otherwise an error
 * string to send to the client. Allowed cmds always pass.
 */
export function licenseGate(cmd, licenseStatus) {
  if (!licenseStatus || !licenseStatus.banned) return null;
  if (LICENSE_ALLOWED_WHEN_BANNED.has(cmd)) return null;
  return `license-banned: commercial use detected without a valid $${SEAT_PRICE_USD}/seat key (${(licenseStatus.signals || []).join(', ') || 'commercial'}). Buy a seat in the Ronin Inc Discord (crypto via K-Pay; seat key issued after payment). Fallback: ${CONTACT_URL}`;
}

// ---------------------------------------------------------------------------
// Tiny CLI helpers (mint is documented in docs/seat-keys.md; verify here)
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
  if (cmd === 'verify') {
    const key = flags.key || pos[0] || process.env.SCRIPTURE_SEAT_KEY;
    const res = verifySeatKey(key || '');
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }
  if (cmd === 'detect') {
    const dir = flags['identity-dir'] ? path.resolve(flags['identity-dir']) : null;
    const res = detectCommercialUse({ storeDir: dir, identityLabel: flags.label || '' });
    console.log(JSON.stringify(res, null, 2));
    process.exit(0);
  }
  if (cmd === 'evaluate') {
    const dir = flags['identity-dir'] ? path.resolve(flags['identity-dir']) : null;
    if (!dir) {
      console.error('usage: license.mjs evaluate --identity-dir <dir>');
      process.exit(2);
    }
    const res = evaluateLicense({ storeDir: dir, identityLabel: flags.label || '' });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.banned ? 1 : 0);
  }
  console.error('usage: license.mjs <verify|detect|evaluate> …');
  process.exit(2);
}

const __licenseMain = fileURLToPath(import.meta.url);
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__licenseMain)) {
  cliMain();
}
