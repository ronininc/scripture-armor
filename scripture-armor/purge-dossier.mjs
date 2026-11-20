// Scripture Armor — PURGE: dossier vault + authorization gate (foundation, 2026-11-20).
//
// The data-broker rescission engine's foundation. Everything hangs off this:
//   - The DOSSIER (the private citizen's identity set) lives VAULTED, under the
//     same rules as engagement-order-8 credentials: never logged, never in any
//     report or export, every use receipted. Raw identifier values leave this
//     closure ONLY through useIdentifier() to the authorized submission engine,
//     and never appear in records, exports, the dashboard, or receipts.
//   - TWO-IDENTITY RULE: the dossier targets the PRIVATE citizen. A public /
//     business persona is a SEPARATE set, lower priority, EXCLUDED from a purge
//     run by default — authorizeSubmission refuses a public-persona identifier.
//   - One signed PURGE AUTHORIZATION per customer before any submission
//     (engagement-record pattern): scope = the dossier's identifier kinds,
//     standing until revoked. No authorization / revoked / wrong-customer /
//     out-of-scope / public-persona all REFUSE fail-closed.
//
// Copy honesty (standing claim): no surface promises complete or permanent
// removal — the claim is the catalog, the cycle, and the ledger. Public records
// and no-door sources are named out of reach in the plain layer.

import crypto from 'node:crypto';

export const PURGE_DOSSIER_SCHEMA = 'scripture-armor.purge-dossier/1';
export const PURGE_AUTH_SCHEMA = 'scripture-armor.purge-authorization/1';
export const IDENTIFIER_KINDS = Object.freeze(['name', 'email', 'phone', 'address', 'dob']);
export const PERSONA = Object.freeze({ PRIVATE: 'private', PUBLIC: 'public' });
export const REFUSE = Object.freeze({
  NO_AUTH: 'no-authorization', REVOKED: 'authorization-revoked', WRONG_CUSTOMER: 'wrong-customer',
  PUBLIC_EXCLUDED: 'public-persona-excluded', OUT_OF_SCOPE: 'identifier-kind-out-of-scope', NOT_IN_DOSSIER: 'identifier-not-in-dossier',
});

function now() { return Math.floor(Date.now() / 1000); }

/** Mask an identifier value for records/exports/dashboard — the raw value never appears. */
export function redact(kind, value) {
  const v = String(value ?? '');
  switch (kind) {
    case 'email': { const [u, d] = v.split('@'); return (u ? u[0] + '***' : '***') + '@' + (d ? d[0] + '***' : '***'); }
    case 'phone': { const digits = v.replace(/\D/g, ''); return '***-***-' + digits.slice(-4); }
    case 'name': return v.split(/\s+/).map((p) => (p ? p[0] + '.' : '')).join(' ').trim() || '***';
    case 'dob': return v.slice(0, 4) + '-**-**';
    case 'address': { const m = v.match(/\b(\d{5})(?:-\d{4})?\b/); return '*** (ZIP ' + (m ? m[1] : '*****') + ')'; }
    default: return '***';
  }
}

export function createPurgeVault() {
  const dossiers = new Map(); // dossierId -> { customerId, persona, identifiers:[{id,kind,value}], createdAt }
  const receipts = [];
  const metaOf = (d, id) => ({
    schema: PURGE_DOSSIER_SCHEMA, dossierId: id, customerId: d.customerId, persona: d.persona, createdAt: d.createdAt,
    identifiers: d.identifiers.map((i) => ({ id: i.id, kind: i.kind, redacted: redact(i.kind, i.value) })), // NO raw value
  });
  return Object.freeze({
    /** Store a dossier for a customer. persona defaults to PRIVATE (the purge target). Returns the dossierId. */
    addDossier({ customerId, persona = PERSONA.PRIVATE, identifiers = [], at = now() } = {}) {
      if (!customerId) throw new Error('dossier refused: customerId is required');
      if (![PERSONA.PRIVATE, PERSONA.PUBLIC].includes(persona)) throw new Error('dossier refused: persona must be private or public');
      const ids = (Array.isArray(identifiers) ? identifiers : []).map((i) => {
        if (!i || !IDENTIFIER_KINDS.includes(i.kind) || typeof i.value !== 'string' || !i.value.trim()) throw new Error('dossier refused: each identifier needs a valid kind + non-empty value');
        return { id: 'idf-' + crypto.randomBytes(6).toString('hex'), kind: i.kind, value: i.value };
      });
      if (!ids.length) throw new Error('dossier refused: at least one identifier is required');
      const dossierId = 'dsr-' + crypto.randomBytes(8).toString('hex');
      dossiers.set(dossierId, { customerId, persona, identifiers: ids, createdAt: Number(at) });
      return dossierId;
    },
    meta(dossierId) { const d = dossiers.get(dossierId); return d ? metaOf(d, dossierId) : null; },
    /**
     * Hand a raw identifier value to the AUTHORIZED submission engine, transiently.
     * Writes a receipt that carries kind + redacted + purpose — NEVER the raw value.
     * Fail-closed on unknown dossier/identifier.
     */
    useIdentifier(dossierId, identifierId, { by = 'submission-engine', purpose = 'opt-out-submission', at = now() } = {}) {
      const d = dossiers.get(dossierId); if (!d) throw new Error('identifier use refused: unknown dossier');
      const idf = d.identifiers.find((i) => i.id === identifierId); if (!idf) throw new Error('identifier use refused: unknown identifier');
      receipts.push({ schema: PURGE_DOSSIER_SCHEMA + '.use', dossierId, customerId: d.customerId, identifierId, kind: idf.kind, redacted: redact(idf.kind, idf.value), by, purpose, at: Number(at) });
      return { kind: idf.kind, value: idf.value }; // transient; the engine must not log or persist the raw value
    },
    receipts(filter = {}) { return receipts.filter((r) => (!filter.customerId || r.customerId === filter.customerId) && (!filter.dossierId || r.dossierId === filter.dossierId)).map((r) => ({ ...r })); },
    /** Export/leak guard: throw if ANY raw identifier value appears in obj. */
    assertNoDossierLeak(obj) {
      const hay = JSON.stringify(obj);
      for (const d of dossiers.values()) for (const i of d.identifiers) if (i.value && hay.indexOf(i.value) >= 0) throw new Error('dossier leak refused: a raw identifier value appears in exported/logged data');
      return true;
    },
    /** Delete all dossiers + receipts for a customer (order-11-style deletion hook). Returns counts. */
    purge(customerId) {
      let n = 0; for (const [id, d] of [...dossiers]) if (d.customerId === customerId) { dossiers.delete(id); n++; }
      const before = receipts.length; for (let i = receipts.length - 1; i >= 0; i--) if (receipts[i].customerId === customerId) receipts.splice(i, 1);
      return { dossiers: n, receipts: before - receipts.length };
    },
    /** Two-layer record (redacted only). */
    record(dossierId) {
      const d = dossiers.get(dossierId); if (!d) return null;
      const m = metaOf(d, dossierId);
      return {
        plain: (d.persona === PERSONA.PRIVATE ? 'Private-citizen dossier' : 'Public/business persona (excluded from purge by default)') + ' for customer ' + d.customerId + ': ' + m.identifiers.length + ' identifier(s). The raw values are vaulted and never shown, logged, or exported.',
        technical: m,
      };
    },
  });
}

/**
 * One signed purge authorization. scopeKinds defaults to every identifier kind.
 * includePublic defaults FALSE — the two-identity rule: a public/business persona
 * is excluded from the purge run unless the authorization explicitly opts it in.
 */
export function createPurgeAuthorization({ customerId, dossierId, signatory, signedAt, scopeKinds = null, includePublic = false, at = now() } = {}) {
  if (!customerId || !dossierId) throw new Error('authorization refused: customerId and dossierId are required');
  if (!signatory || !Number.isFinite(Number(signedAt))) throw new Error('authorization refused: a signatory and signedAt are required (one signed authorization per customer)');
  const kinds = Array.isArray(scopeKinds) && scopeKinds.length ? scopeKinds.filter((k) => IDENTIFIER_KINDS.includes(k)) : [...IDENTIFIER_KINDS];
  return Object.freeze({
    schema: PURGE_AUTH_SCHEMA, customerId, dossierId, persona: PERSONA.PRIVATE, includePublic: Boolean(includePublic),
    scopeKinds: Object.freeze(kinds), signatory: String(signatory), signedAt: Number(signedAt),
    standing: 'until-revoked', revoked: false, revokedAt: null, createdAt: Number(at),
  });
}
export function revokeAuthorization(auth, at = now()) {
  if (!auth || auth.schema !== PURGE_AUTH_SCHEMA) throw new Error('revoke refused: not a purge authorization');
  return Object.freeze({ ...auth, revoked: true, revokedAt: Number(at) });
}

/**
 * Decide whether a submission against one identifier is authorized. Returns
 * { ok:true } or { ok:false, refuse, reason }. NEVER throws (fail-closed).
 * Enforces: valid non-revoked authorization, matching customer, PRIVATE persona
 * only (two-identity rule), identifier kind in scope, identifier in the dossier.
 */
export function authorizeSubmission(auth, dossierMeta, identifier, now = Math.floor(Date.now() / 1000)) {
  try {
    if (!auth || auth.schema !== PURGE_AUTH_SCHEMA) return { ok: false, refuse: REFUSE.NO_AUTH, reason: 'no signed purge authorization is bound to this run' };
    if (auth.revoked) return { ok: false, refuse: REFUSE.REVOKED, reason: 'the purge authorization was revoked' };
    if (!dossierMeta || dossierMeta.schema !== PURGE_DOSSIER_SCHEMA) return { ok: false, refuse: REFUSE.NOT_IN_DOSSIER, reason: 'no dossier bound' };
    if (auth.customerId !== dossierMeta.customerId || auth.dossierId !== dossierMeta.dossierId) return { ok: false, refuse: REFUSE.WRONG_CUSTOMER, reason: 'authorization does not match this dossier/customer' };
    if (dossierMeta.persona !== PERSONA.PRIVATE && !auth.includePublic) return { ok: false, refuse: REFUSE.PUBLIC_EXCLUDED, reason: 'two-identity rule: the public/business persona is excluded from the purge run unless the authorization explicitly opts it in' };
    const idf = (dossierMeta.identifiers || []).find((i) => i.id === (identifier && identifier.id));
    if (!idf) return { ok: false, refuse: REFUSE.NOT_IN_DOSSIER, reason: 'identifier is not in the authorized dossier' };
    if (!auth.scopeKinds.includes(idf.kind)) return { ok: false, refuse: REFUSE.OUT_OF_SCOPE, reason: 'identifier kind "' + idf.kind + '" is outside the authorization scope' };
    return { ok: true, identifier: idf };
  } catch { return { ok: false, refuse: 'refused', reason: 'purge authorization failed closed' }; }
}

/** Bind a submission to an authorization or REFUSE fail-closed (throws a stable .refuse code). */
export function requireAuthorization(auth, dossierMeta, identifier, now = Math.floor(Date.now() / 1000)) {
  const d = authorizeSubmission(auth, dossierMeta, identifier, now);
  if (!d.ok) throw Object.assign(new Error('SUBMISSION REFUSED (' + d.refuse + '): ' + d.reason), { refuse: d.refuse, reason: d.reason });
  return d.identifier;
}

/** Two-layer record for an authorization. */
export function authorizationRecord(auth) {
  return {
    plain: 'Purge authorization for customer ' + auth.customerId + ', signed by ' + auth.signatory + ' on ' + new Date(auth.signedAt * 1000).toISOString().slice(0, 10) + ', ' + (auth.revoked ? 'REVOKED.' : 'standing until revoked.') + ' Covers the private-citizen dossier (' + auth.scopeKinds.join(', ') + '). It does not authorize government filings or identity verification — those always need the customer.',
    technical: { ...auth },
  };
}
