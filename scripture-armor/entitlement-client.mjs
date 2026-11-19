// entitlement-client.mjs — Armor's ONLY source of entitlement decisions (2026-11-17, signed-entitlement pass).
//
// Every Armor entitlement decision — the online check behind account-session verifyEntitlement() (activation,
// reviews, scans, the firewall's in-memory lease, device checks), the dashboard's membership line and Little
// Brother's gate (lb-entitlement.mjs) — rests on ONE signed format and ONE verifier:
//
//   format   : `scripture-armor.signed-envelope/1`, kind `entitlement-receipt` (firewall/signing.mjs; Ed25519 over
//              canonical JSON) carrying product, plan (= SKU), deviceFingerprint (install binding), notBefore/
//              expiresAt, receiptId, issuerKeyId, revocationEpoch.
//   verifier : firewall/trust.mjs verifyReceipt() — pinned issuer key set, SKU, install binding, validity window
//              with 5-minute skew, persisted clock high-water mark, signed revocation list + minimum receipt epoch.
//   anchor   : lb-trust-anchor.mjs (= firewall/signing.mjs PRODUCTION_ISSUER_KEYSET, mode 'production'). Not a
//              parameter, not an environment variable, not a flag. The production key set is EMPTY today, so
//              every check fails closed with 'issuer-key-not-provisioned'. Test key sets are refused in
//              production mode; tests swap the anchor MODULE (test/lb-test-trust.mjs), never an argument.
//
// The CRM's former answer (`ronin.armor-entitlement/v1`, unsigned JSON trusted on TLS alone) is refused: the HTTPS
// response is now only a transport for the signed envelope. Nothing unsigned in it is read.
//
// Lapse doctrine (product.json licenceRule "A lapse locks improvements only, never the service."): this module
// only answers "may a NEW paid capability start?". It never stops running vault/firewall protection; it
// distinguishes 'lapsed' (term ended) from 'revoked' (signed revocation) so callers can tell them apart.
import path from 'node:path';
import { verifyEnvelope } from './firewall/signing.mjs';
import { ensureDeviceKey } from './firewall/enrollment.mjs';
import { acceptRevocationList, ARMOR_ENTITLEMENT_SKU, loadReceipt, readDeviceIdentity, storeReceipt, verifyReceipt } from './firewall/trust.mjs';
import { LB_ISSUER_KEYSET as ISSUER_KEYSET, LB_TRUST_ANCHOR_LABEL as TRUST_ANCHOR_LABEL, LB_VERIFY_MODE as VERIFY_MODE } from './lb-trust-anchor.mjs';

// Single configuration value for the entitlement endpoint's base address. Default is unchanged
// (the Ronin production CRM); self-hosting or staging sets ONE env var and everything else derives
// from it. Must be an absolute https URL or the default is used.
const DEFAULT_ENTITLEMENT_URL = 'https://www.ronininc.org/api/armor/entitlement';
function resolveEntitlementUrl() {
  const raw = (process.env.SCRIPTURE_ARMOR_ENTITLEMENT_URL || '').trim();
  if (!raw) return DEFAULT_ENTITLEMENT_URL;
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:') return DEFAULT_ENTITLEMENT_URL;
    return u.toString();
  } catch { return DEFAULT_ENTITLEMENT_URL; }
}
const ENTITLEMENT_URL = resolveEntitlementUrl();
const RONIN_ORIGIN = new URL(ENTITLEMENT_URL).origin;
const MAX_RESPONSE_BYTES = 32 * 1024;
/** What the CRM must answer with (200, application/json): { schema, signedReceipt, revocationList? }. */
export const ENTITLEMENT_RESPONSE_SCHEMA = 'ronin.armor-entitlement/v2';
/** What a successful verifyArmorEntitlement() returns. Only produced after verifyReceipt() said 'valid'. */
export const VERIFIED_ENTITLEMENT_SCHEMA = 'scripture-armor.verified-entitlement/1';
export { ARMOR_ENTITLEMENT_SKU };

const UNAVAILABLE = 'Membership verification is unavailable. Access remains locked.';

function credentialBody(input = {}) {
  const seatKey = String(input.seat_key || '').trim().slice(0, 80);
  if (seatKey) return { seat_key: seatKey };
  const email = String(input.email || '').trim().toLowerCase().slice(0, 200);
  const code = String(input.code || '').trim().toUpperCase().slice(0, 40);
  if (!email || !code) throw new Error('Enter your membership email and application code, or a seat key.');
  return { email, code };
}

async function boundedText(response) {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) throw new Error('Membership response was too large.');
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      throw new Error('Membership response was too large.');
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(bytes);
}

/** A refusal that carries the verified state, so callers can tell lapse from revocation from "cannot verify". */
function refusal(code, reason) {
  const why = String(reason || code).slice(0, 80);
  const message = {
    'issuer-key-not-provisioned': `Membership could not be verified: this Scripture Armor build has no production entitlement issuer key (issuer-key-not-provisioned). Paid features stay locked; running protection is unaffected.`,
    lapsed: `Membership verification returned an expired entitlement (${why}). Renew to start new paid features; running protection is unaffected.`,
    revoked: `This installation's entitlement was revoked (${why}). Paid features stay locked; running protection keeps its last verified rules.`,
    'clock-invalid': `Membership verification returned an invalid entitlement: the device clock is wrong (${why}).`,
    'no-install-key': `Membership verification returned an invalid entitlement: this install has no usable device key (${why}).`,
  }[code] || `Membership verification returned an invalid entitlement (${why}).`;
  return Object.assign(new Error(message), { code, reason: why });
}

/** Map a verifyReceipt() state to the refusal code callers branch on. */
const REFUSAL_CODE = { lapsed: 'lapsed', revoked: 'revoked', 'issuer-key-not-provisioned': 'issuer-key-not-provisioned', 'clock-back': 'clock-invalid' };

function profileDirOf(value) {
  const dir = typeof value === 'function' ? value() : value;
  if (typeof dir !== 'string' || !path.isAbsolute(dir)) throw Object.assign(new Error(UNAVAILABLE), { code: 'no-profile' });
  return dir;
}

/** Store a verified receipt unless the profile already holds a verifying receipt issued later (no downgrade). */
function storeIfNotOlder(profileDir, envelope, receipt) {
  let existing = null;
  try { existing = loadReceipt(profileDir); } catch { existing = null; }
  if (existing) {
    const prior = verifyEnvelope(existing, { kind: 'entitlement-receipt', keyset: ISSUER_KEYSET, mode: VERIFY_MODE });
    if (prior.ok && prior.body?.deviceFingerprint === receipt.deviceFingerprint && Number.isSafeInteger(prior.body.issuedAt) && prior.body.issuedAt > receipt.issuedAt) return false;
  }
  storeReceipt(profileDir, envelope);
  return true;
}

/**
 * Online check. POSTs this install's device fingerprint (and the account cookie) to the CRM, then accepts ONLY a
 * signed `entitlement-receipt` envelope that verifyReceipt() finds 'valid' for THIS install against the pinned
 * anchor. A valid (or verified-lapsed/revoked) receipt is stored in the profile so the firewall's offline restart
 * path and Little Brother read the very same receipt. There is no option that skips or weakens verification:
 * the key set, verify mode and SKU are not parameters.
 *
 * profileDir: Armor's per-install trust profile (<identityDir>/firewall), absolute (or a function returning it).
 */
export async function verifyArmorEntitlement(input, { fetchImpl = globalThis.fetch, now = () => Math.floor(Date.now() / 1000), timeoutMs = 10_000, requestCookie = null, requireAccountSession = true, profileDir = null } = {}) {
  if (requestCookie !== null && !/^ronin_armor=[a-f0-9]{64}$/.test(requestCookie)) throw new Error('Invalid account session.');
  if (requireAccountSession && !requestCookie) throw new Error('Sign in and verify the email code first.');
  if (typeof fetchImpl !== 'function') throw new Error('Membership verification is unavailable.');
  const dir = profileDirOf(profileDir);
  // Fail closed BEFORE any network call when this build cannot verify anything.
  if (!ISSUER_KEYSET?.provisioned) throw refusal('issuer-key-not-provisioned');
  if (VERIFY_MODE === 'production' && ISSUER_KEYSET.test) throw refusal('invalid', 'test-keyset-refused-in-production');
  let device;
  try { device = ensureDeviceKey(dir); } catch (error) { throw refusal('no-install-key', /device-key-in-vault/.test(error?.message) ? 'device-key-in-vault' : 'device-key-unusable'); }
  const credentials = requestCookie ? {} : credentialBody(input);
  const controller = new AbortController();
  let timer;
  const deadline = new Promise((_, reject) => { timer = setTimeout(() => { controller.abort(); reject(new Error(UNAVAILABLE)); }, Math.max(1, Math.min(Number(timeoutMs) || 10_000, 10_000))); });
  try {
    return await Promise.race([(async () => {
      const response = await fetchImpl(ENTITLEMENT_URL, {
        method: 'POST',
        redirect: 'manual',
        signal: controller.signal,
        headers: { origin: RONIN_ORIGIN, accept: 'application/json', 'content-type': 'application/json', ...(requestCookie ? { cookie: requestCookie } : {}) },
        body: JSON.stringify({ ...credentials, deviceFingerprint: device.fingerprint }),
      });
      if (response.status !== 200) throw new Error(response.status === 403 ? 'A current paid Scripture Armor membership is required.' : UNAVAILABLE);
      if (!/^application\/json(?:;|$)/i.test(response.headers.get('content-type') || '')) throw new Error('Membership verification returned an invalid response.');
      let body;
      try { body = JSON.parse(await boundedText(response)); } catch (error) {
        if (controller.signal.aborted) throw new Error(UNAVAILABLE);
        if (/too large/.test(error.message)) throw error;
        throw new Error('Membership verification returned an invalid response.');
      }
      if (!body || typeof body !== 'object' || Array.isArray(body) || body.schema !== ENTITLEMENT_RESPONSE_SCHEMA || !body.signedReceipt || typeof body.signedReceipt !== 'object'
        || Object.keys(body).some((k) => !['schema', 'signedReceipt', 'revocationList'].includes(k))) throw refusal('invalid', 'unsigned-or-malformed-response');
      if (body.revocationList !== undefined) {
        const rev = acceptRevocationList(dir, body.revocationList, { keyset: ISSUER_KEYSET, mode: VERIFY_MODE });
        // An older list is simply not applied (the newer one stays); anything that does not verify is refused.
        if (!rev.accepted && rev.reason !== 'revocation-epoch-rollback') throw refusal('invalid', `revocation-list-${rev.reason}`);
      }
      const at = now();
      // online: a fresh, server-signed answer is in hand, so a lost offline trust state (F-5) is re-established here.
      const v = verifyReceipt(body.signedReceipt, { keyset: ISSUER_KEYSET, mode: VERIFY_MODE, deviceFingerprint: device.fingerprint, wallNowMs: at * 1000, profileDir: dir, online: true });
      // A signature-valid receipt for this install is kept even when lapsed/revoked, so every reader agrees.
      if (['valid', 'lapsed', 'revoked'].includes(v.state)) storeIfNotOlder(dir, body.signedReceipt, v.receipt);
      if (v.state !== 'valid') throw refusal(REFUSAL_CODE[v.state] || 'invalid', v.reason);
      const r = v.receipt;
      return Object.freeze({
        schema: VERIFIED_ENTITLEMENT_SCHEMA, product: r.product, verified: true, state: 'valid', sku: r.plan,
        receiptId: r.receiptId, issuerKeyId: r.issuerKeyId, deviceFingerprint: r.deviceFingerprint, revocationEpoch: r.revocationEpoch,
        verifiedAt: at, term: Object.freeze({ startsAt: r.notBefore, endsAt: r.expiresAt }), trustAnchor: TRUST_ANCHOR_LABEL,
      });
    })(), deadline]);
  } catch (error) {
    if (error?.code) throw error;
    if (/current paid|invalid|expired|too large/.test(error?.message || '')) throw error;
    throw new Error(UNAVAILABLE);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Offline: the entitlement state of the receipt already stored in this install's profile, verified with the same
 * verifier and anchor as the online check. Read-only except for the clock high-water mark verifyReceipt maintains;
 * never creates a device key. Never throws. Used by Little Brother (lb-entitlement.mjs) and the dashboard.
 * Returns { state, reason, receipt, deviceFingerprint, trustAnchor }, state as verifyReceipt() plus the
 * device-identity states 'no-device-key' | 'device-key-in-vault'.
 */
export function storedArmorEntitlement({ profileDir, now = Date.now() } = {}) {
  try {
    const dev = readDeviceIdentity(profileDir);
    if (!dev.ok) return Object.freeze({ state: dev.state, reason: dev.reason, receipt: null, deviceFingerprint: null, trustAnchor: TRUST_ANCHOR_LABEL });
    let envelope = null;
    try { envelope = loadReceipt(profileDir); } catch { return Object.freeze({ state: 'invalid', reason: 'receipt-not-a-regular-file', receipt: null, deviceFingerprint: dev.fingerprint, trustAnchor: TRUST_ANCHOR_LABEL }); }
    const v = verifyReceipt(envelope, { keyset: ISSUER_KEYSET, mode: VERIFY_MODE, deviceFingerprint: dev.fingerprint, wallNowMs: Math.floor(now), profileDir });
    return Object.freeze({ state: v.state, reason: v.reason, receipt: v.receipt || null, deviceFingerprint: dev.fingerprint, trustAnchor: TRUST_ANCHOR_LABEL });
  } catch (error) {
    return Object.freeze({ state: 'invalid', reason: `entitlement-check-failed: ${String(error?.message || error).slice(0, 120)}`, receipt: null, deviceFingerprint: null, trustAnchor: TRUST_ANCHOR_LABEL });
  }
}

const MEMBERSHIP_TEXT = Object.freeze({
  lapsed: 'Membership lapsed (signed receipt expired). New paid features are paused until renewal; protection already running keeps running on its last verified rules.',
  revoked: 'SECURITY: this installation\'s entitlement was revoked. New paid features stay locked; protection already running keeps its last verified rules. Sign in again and re-enroll, or contact Ronin Inc support.',
  'issuer-key-not-provisioned': 'Membership not verified: this build has no production entitlement issuer key, so no receipt can be verified. Paid features stay locked.',
  none: 'Membership not verified: no signed entitlement receipt on this install yet. Sign in and activate to verify.',
  'no-device-key': 'Membership not verified: this install has no device key yet. Sign in and activate to verify.',
  'device-key-in-vault': 'Membership not verified: this install\'s device key is held in the vault.',
  'clock-back': 'Membership not verified: the device clock moved backwards. Fix the date and time.',
  'not-yet-valid': 'Membership not verified: the signed receipt is not valid yet (check the device clock).',
  invalid: 'Membership not verified: the stored entitlement proof did not verify for this install.',
});

/** Display-safe membership view. `verified` (and an "active" claim) only for a 'valid' signed receipt. */
export function membershipView(result) {
  const state = result?.state || 'invalid';
  const verified = state === 'valid';
  const kind = verified ? 'current' : state === 'lapsed' ? 'lapse' : state === 'revoked' ? 'security-revocation' : 'unverified';
  return Object.freeze({
    schema: 'scripture-armor.membership-view/1', verified, state, kind,
    sku: verified ? result.receipt?.plan ?? null : null,
    expiresAt: result?.receipt?.expiresAt ?? null,
    text: verified ? `Membership verified: signed receipt for ${result.receipt.plan}, valid until ${new Date(result.receipt.expiresAt * 1000).toISOString()}.` : (MEMBERSHIP_TEXT[state] || MEMBERSHIP_TEXT.invalid),
    protectionUnaffected: true,
  });
}

export const armorEntitlementEndpoint = ENTITLEMENT_URL;
