// membership-trial.mjs — the Scripture Armor FREE TRIAL, seen and cancelled from inside the app (owner's order
// 2026-11-18, "TRIAL CANCELLATION — BUILD AND PROVE").
//
// The trial lives on the Ronin site funnel (ronininc-crm-deploy worker/armor-funnel.ts, migration 0402). Its identity
// model is the funnel's own: the membership EMAIL + APPLICATION CODE pair (the same credential the site's status page,
// member download and the entitlement client's credentialBody() accept). This module is the app's ONLY transport for it:
//
//   status : POST <origin>/api/armor/trial/status  {email, code}                       -> trial state + days left
//            (never /api/armor/status, which reveals a paid member's one-time seat key)
//   cancel : POST <origin>/api/armor/trial/cancel  {email, code, confirm:'CANCEL_FREE_TRIAL'}
//
// Honest boundary with the signed-receipt design (entitlement-client.mjs): the site issues NO signed receipts today
// (the production issuer key set is empty, so every receipt check fails closed with issuer-key-not-provisioned). A
// trial therefore never produces a receipt this app would verify, and paid in-app features stay on the receipt path
// alone — a trial view is DISPLAY state and never unlocks anything. Nothing here touches the stored receipt, the
// verifier or the trust anchor. When a receipt issuer exists it must issue a trial receipt only through the site's
// trialGrantsAccess() rule, which is false from the moment of cancellation.
//
// Only allow-listed fields are read from the server; no server-supplied text is ever rendered. The cancel wording the
// member sees is fixed here and matches the site's TRIAL_CANCEL_NOTICE exactly (the e2e run asserts the equality).

export const RONIN_ORIGIN = 'https://www.ronininc.org';
export const TRIAL_CANCEL_CONFIRM = 'CANCEL_FREE_TRIAL';
export const TRIAL_CANCEL_NOTICE = 'Cancelling ends your free trial now. You will not be charged. No payment or repayment will be requested — not now and not later. Your trial membership access ends immediately when you confirm.';
export const TRIAL_VIEW_SCHEMA = 'scripture-armor.trial-view/1';
const MAX_RESPONSE_BYTES = 32 * 1024;
const STATES = new Set(['trial', 'trial_ended', 'trial_cancelled', 'approved', 'pending_verification', 'active', 'rejected', 'refused']);
const TRIAL_STATUSES = new Set(['active', 'ended', 'cancelled', 'converted']);

/** The origin the client may talk to: the fixed production site, or (tests / local isolated staging only) loopback http. */
export function trialServiceOrigin(value = RONIN_ORIGIN) {
  let u;
  try { u = new URL(String(value)); } catch { throw new Error('Invalid membership service origin.'); }
  const loopback = u.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
  if (!(u.protocol === 'https:' && u.origin === RONIN_ORIGIN) && !loopback) throw new Error('Membership service origin must be the Ronin site (or loopback for local testing).');
  if (u.pathname !== '/' || u.search || u.hash || u.username || u.password) throw new Error('Invalid membership service origin.');
  return u.origin;
}

export function trialCredentials(input = {}) {
  const email = String(input.email || '').trim().toLowerCase().slice(0, 200);
  const code = String(input.code || '').trim().toUpperCase().slice(0, 40);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^[A-Z0-9-]{4,40}$/.test(code)) throw new Error('Enter your membership email and application code.');
  return { email, code };
}

const int = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : null);

/** Pure: reduce a site status/cancel payload to the allow-listed trial view. */
export function sanitizeTrialPayload(body) {
  const state = STATES.has(body?.state) ? body.state : 'unknown';
  const t = body?.trial && typeof body.trial === 'object' ? body.trial : null;
  const trial = t && TRIAL_STATUSES.has(t.status) ? Object.freeze({
    status: t.status, live: t.live === true, lengthDays: int(t.lengthDays), startsAt: int(t.startsAt), endsAt: int(t.endsAt),
    daysLeft: int(t.daysLeft) ?? 0, cancelledAt: int(t.cancelledAt), chargedCents: t.chargedCents === 0 ? 0 : null,
    autoCharge: t.autoCharge === false ? false : null, paymentRequest: ['none', 'open', 'closed'].includes(t.paymentRequest) ? t.paymentRequest : null,
    cancellable: t.cancellable === true && state !== 'trial_cancelled',
  }) : null;
  return Object.freeze({ schema: TRIAL_VIEW_SCHEMA, state, trial, alreadyCancelled: body?.alreadyCancelled === true });
}

const day = (sec) => (Number.isSafeInteger(sec) ? new Date(sec * 1000).toISOString().slice(0, 10) : 'an unknown date');

/** Pure: the Membership panel's text for a sanitized view. Never claims more than the server said. */
export function trialPanelText(view) {
  const t = view?.trial;
  switch (view?.state) {
    case 'trial': return `Free trial active: ${t?.daysLeft ?? 0} day${t?.daysLeft === 1 ? '' : 's'} left (ends ${day(t?.endsAt)}). Nothing is charged automatically; membership continues after the trial only if you choose to pay.`;
    case 'trial_ended': return `Free trial ended on ${day(t?.endsAt)}. You were not charged. Membership continues only if you choose to pay.`;
    case 'trial_cancelled': return `Free trial cancelled — it ended on ${day(t?.cancelledAt ?? t?.endsAt)}. You were not charged, and no payment or repayment will be requested.`;
    case 'active': return 'This is a paid membership, not a free trial. It is not cancelled here; paid memberships are handled through the refund process.';
    case 'pending_verification': return 'A payment claim is being checked. This is not a free trial.';
    case 'approved': return 'No free trial has been started on this application.';
    default: return 'No free trial was found for that email and application code.';
  }
}

async function boundedJson(response) {
  if (!/^application\/json(?:;|$)/i.test(response.headers.get('content-type') || '')) throw new Error('Membership service returned an invalid response.');
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) throw new Error('Membership response was too large.');
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Membership service returned an invalid response.');
  const chunks = []; let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read(); if (done) break;
      total += value.byteLength; if (total > MAX_RESPONSE_BYTES) throw new Error('Membership response was too large.');
      chunks.push(value);
    }
  } finally { await reader.cancel().catch(() => {}); }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new Error('Membership service returned an invalid response.'); }
}

const SAFE_ERRORS = new Map([
  [404, 'No application matches that email and code.'],
  [409, null], // conflict: mapped by message below
  [400, 'The cancellation was not confirmed.'],
]);
const CONFLICTS = [
  [/paid membership/i, 'This is a paid membership, not a free trial. It is not cancelled here; paid memberships are handled through the refund process.'],
  [/no free trial/i, 'There is no free trial on this application.'],
  [/state changed/i, 'This free trial changed while cancelling. Check your membership again.'],
];

/** The trial transport. fetchImpl is injected; nothing else in the dashboard performs this network call. */
export function createTrialClient({ fetchImpl = globalThis.fetch, origin = RONIN_ORIGIN, timeoutMs = 10_000 } = {}) {
  const base = trialServiceOrigin(origin);
  async function post(pathname, payload) {
    if (typeof fetchImpl !== 'function') throw new Error('Membership service is unavailable.');
    const controller = new AbortController(); let timer;
    const deadline = new Promise((_, reject) => { timer = setTimeout(() => { controller.abort(); reject(new Error('Membership service timed out.')); }, Math.max(1, Math.min(Number(timeoutMs) || 10_000, 10_000))); });
    try {
      return await Promise.race([(async () => {
        const response = await fetchImpl(base + pathname, { method: 'POST', redirect: 'manual', signal: controller.signal,
          headers: { origin: base, accept: 'application/json', 'content-type': 'application/json' }, body: JSON.stringify(payload) });
        if (response.status >= 300 && response.status < 400) throw new Error('Membership redirects are refused.');
        const body = await boundedJson(response);
        if (response.status === 200 && body?.ok === true) return body;
        if (response.status === 409) throw new Error(CONFLICTS.find(([re]) => re.test(String(body?.error || '')))?.[1] || 'This request does not apply to this membership.');
        throw new Error(SAFE_ERRORS.get(response.status) || 'Membership service is unavailable.');
      })(), deadline]);
    } finally { clearTimeout(timer); controller.abort(); }
  }
  return Object.freeze({
    origin: base,
    async status(input) { return sanitizeTrialPayload(await post('/api/armor/trial/status', trialCredentials(input))); },
    async cancel(input) {
      if (input?.confirm !== TRIAL_CANCEL_CONFIRM) throw new Error('Confirm the cancellation first.');
      return sanitizeTrialPayload(await post('/api/armor/trial/cancel', { ...trialCredentials(input), confirm: TRIAL_CANCEL_CONFIRM }));
    },
  });
}
