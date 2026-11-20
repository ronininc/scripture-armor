// account-reset.mjs — Scripture Armor self-serve password reset client (A3).
//
// Talks to the SAME CRM auth endpoints the site reset door uses (worker
// armor-auth.ts, commit a6f43fee):
//   POST /api/armor/auth/reset/request {email}
//        -> 202, identical body whether or not an account matches (no leak)
//   POST /api/armor/auth/reset/verify  {email, code, newPassword}
//        -> 200 {passwordReset:true} on success; 403/400 (uniform codeDead) otherwise
//
// STATELESS by design: a successful reset does NOT sign the dashboard in. The
// server signs every other session out; the user then signs in fresh through
// the normal login UI. This keeps account-session.mjs's session state machine
// untouched. The transport mirrors account-session.mjs's discipline — manual
// redirect, JSON only, size caps, explicit Origin, hard timeout — but never
// carries or accepts a session cookie, so the reset path cannot be used to
// smuggle one in.
const ORIGIN = 'https://www.ronininc.org';
const BASE = `${ORIGIN}/api/armor/auth/`;
const LIMIT = 32 * 1024;
const REQUEST_LIMIT = 64 * 1024;

async function readJson(response) {
  if (!/^application\/json(?:;|$)/i.test(response.headers.get('content-type') || '')) throw new Error('Password reset service returned an invalid response.');
  if (Number(response.headers.get('content-length')) > LIMIT) throw new Error('Password reset response was too large.');
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Password reset service returned an invalid response.');
  const chunks = []; let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read(); if (done) break;
      total += value.byteLength; if (total > LIMIT) throw new Error('Password reset response was too large.'); chunks.push(value);
    }
  } finally { await reader.cancel().catch(() => {}); }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
function email(value) {
  const result = String(value || '').trim().toLowerCase();
  if (result.length > 200 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(result)) throw new Error('Enter a valid account email.');
  return result;
}

export function createArmorResetClient({ fetchImpl = globalThis.fetch, timeoutMs = 10_000 } = {}) {
  async function post(action, payload) {
    const encodedBody = JSON.stringify(payload || {});
    if (Buffer.byteLength(encodedBody, 'utf8') > REQUEST_LIMIT) throw new Error('Password reset request is too large.');
    const controller = new AbortController(); let timer;
    const timeout = new Promise((_, reject) => { timer = setTimeout(() => { controller.abort(); reject(new Error('Password reset service timed out. Please try again later.')); }, Math.max(1, Math.min(timeoutMs, 10_000))); });
    try {
      return await Promise.race([(async () => {
        const response = await fetchImpl(`${BASE}${action}`, {
          method: 'POST', redirect: 'manual', signal: controller.signal,
          headers: { origin: ORIGIN, accept: 'application/json', 'content-type': 'application/json' },
          body: encodedBody,
        });
        if (response.status >= 300 && response.status < 400) throw new Error('Password reset redirects are refused. Please try again later.');
        // A reset endpoint must never hand back a session cookie.
        if (response.headers.get('set-cookie')) throw new Error('Password reset returned an unexpected session. Please try again later.');
        const body = await readJson(response).catch(() => ({}));
        return { status: response.status, body };
      })(), timeout]);
    } finally { clearTimeout(timer); controller.abort(); }
  }
  return Object.freeze({
    /** Ask for a reset code. Always resolves the same way whether or not the email has an account. */
    async requestCode(input) {
      const addr = email(input?.email);
      let r;
      try { r = await post('reset/request', { email: addr }); }
      catch (error) { throw (error?.message?.startsWith('Password reset') ? error : new Error('Password reset service is unavailable. Please try again later.')); }
      if (r.status === 429) throw new Error('Too many reset requests. Please wait a few minutes and try again.');
      if (r.status !== 202) throw new Error('Could not start a password reset. Please try again later.');
      return { ok: true }; // identical regardless of account existence — no leak
    },
    /** Verify the code and set the new password. Success does NOT sign in here. */
    async resetPassword(input) {
      const addr = email(input?.email);
      const code = String(input?.code || '');
      if (!/^\d{8}$/.test(code)) throw new Error('Enter the eight-digit reset code.');
      const newPassword = String(input?.newPassword || '');
      if (newPassword.length < 8 || newPassword.length > 256) throw new Error('Choose a password of 8 to 256 characters.');
      let r;
      try { r = await post('reset/verify', { email: addr, code, newPassword }); }
      catch (error) { throw (error?.message?.startsWith('Password reset') ? error : new Error('Password reset service is unavailable. Please try again later.')); }
      if (r.status === 429) throw new Error('Too many attempts. Please wait a few minutes and try again.');
      if (r.status === 200 && r.body?.passwordReset === true) return { ok: true, passwordReset: true };
      // 403 codeDead, 400 invalid — uniform, no existence leak.
      throw new Error('That code is expired, incorrect, replaced or already used. Request a new code.');
    },
  });
}
