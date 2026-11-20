// Scripture Armor — authenticated testing (engagement-layer order 8, 2026-11-19).
//
// Engagements can hold test credentials — VAULTED, SCOPED to that engagement,
// NEVER logged, NEVER in a report or export. Roster modules that support it run
// behind the login with those credentials so the post-login surface is tested,
// not just the front door. Credential USE is receipted like any other action.
//
// The secret lives only in a private closure Map. meta(), record(), receipts()
// and any export carry the ref/name/scope/engagement — never the secret. use()
// hands the secret transiently to the authorized caller and writes a receipt
// that contains no secret. assertNoSecretLeak() is the export guard + test aid.

import crypto from 'node:crypto';

export const CREDENTIAL_SCHEMA = 'scripture-armor.engagement-credential/1';

export function createEngagementCredentialVault() {
  const secrets = new Map(); // ref -> { engagementId, name, scope, secret, createdAt }
  const receipts = [];
  const metaOf = (ref) => { const s = secrets.get(ref); return s ? { ref, schema: CREDENTIAL_SCHEMA, engagementId: s.engagementId, name: s.name, scope: s.scope, createdAt: s.createdAt } : null; };
  return Object.freeze({
    /** Store a credential scoped to an engagement. Returns a ref only — never the secret. */
    store({ engagementId, name, secret, scope = 'login', at = Math.floor(Date.now() / 1000) } = {}) {
      if (!engagementId || !name) throw new Error('credential refused: engagementId and name are required');
      if (typeof secret !== 'string' || !secret.length) throw new Error('credential refused: a non-empty secret is required');
      const ref = 'cred-' + crypto.randomBytes(8).toString('hex');
      secrets.set(ref, { engagementId, name: String(name), scope: String(scope), secret, createdAt: Number(at) });
      return ref;
    },
    /** Non-secret metadata for a ref. */
    meta(ref) { return metaOf(ref); },
    /**
     * Use a credential: returns { secret } to the authorized caller and writes a
     * receipt (no secret). Fail-closed on unknown ref or engagement mismatch.
     */
    use(ref, { engagementId, by = 'roster', purpose = 'authenticated-test', at = Math.floor(Date.now() / 1000) } = {}) {
      const s = secrets.get(ref);
      if (!s) throw new Error('credential use refused: unknown ref');
      if (engagementId && s.engagementId !== engagementId) throw new Error('credential use refused: credential is scoped to a different engagement');
      receipts.push({ schema: CREDENTIAL_SCHEMA + '.use', ref, engagementId: s.engagementId, name: s.name, scope: s.scope, by, purpose, at: Number(at) });
      return { secret: s.secret }; // transient; the caller must not log or persist it
    },
    /** Use receipts (never carry a secret). */
    receipts(engagementId) { return receipts.filter((r) => !engagementId || r.engagementId === engagementId).map((r) => ({ ...r })); },
    /** Purge all credentials + receipts for an engagement (order 11 deletion). Returns counts. */
    purge(engagementId) {
      let creds = 0; for (const [ref, s] of [...secrets]) if (s.engagementId === engagementId) { secrets.delete(ref); creds++; }
      const before = receipts.length; for (let i = receipts.length - 1; i >= 0; i--) if (receipts[i].engagementId === engagementId) receipts.splice(i, 1);
      return { credentials: creds, receipts: before - receipts.length };
    },
    /** Export guard: throw if any stored secret appears anywhere in `obj`. */
    assertNoSecretLeak(obj) {
      const hay = JSON.stringify(obj);
      for (const s of secrets.values()) if (s.secret && hay.indexOf(s.secret) >= 0) throw new Error('secret leak refused: a credential secret appears in exported data');
      return true;
    },
    /** Two-layer record (no secret). */
    record(ref) {
      const m = metaOf(ref); if (!m) return null;
      return { plain: 'Test credential "' + m.name + '" (' + m.scope + ') for engagement ' + m.engagementId + '. The secret is vaulted and never shown, logged, or exported.',
        technical: m };
    },
  });
}
