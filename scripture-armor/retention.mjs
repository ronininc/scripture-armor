// Scripture Armor — retention + verified deletion (engagement-layer order 11, 2026-11-19).
//
// Every engagement carries a retention rule (how long its data is kept). At
// expiry — or on the client's demand — the engagement's data is deleted and the
// deletion ITSELF is receipted and sealed: what was deleted (store + counts, no
// content), when, under which rule, by whom. The receipt survives; the data does
// not. Deleting before expiry is refused unless the client explicitly demands it.

import crypto from 'node:crypto';

export const RETENTION_SCHEMA = 'scripture-armor.retention/1';
export const DELETION_SCHEMA = 'scripture-armor.deletion-receipt/1';

export function makeRetention({ engagementId, retainSeconds, from = Math.floor(Date.now() / 1000) } = {}) {
  if (!engagementId) throw new Error('retention refused: engagementId required');
  if (!Number.isFinite(Number(retainSeconds)) || Number(retainSeconds) <= 0) throw new Error('retention refused: retainSeconds must be positive');
  return { schema: RETENTION_SCHEMA, engagementId, retainSeconds: Number(retainSeconds), from: Number(from), retainUntil: Number(from) + Number(retainSeconds) };
}
export function isExpired(retention, now = Math.floor(Date.now() / 1000)) { return Boolean(retention) && now >= retention.retainUntil; }

export const CLIENT_REQUEST = 'client-request';

/**
 * Delete an engagement's data across the given stores and return a SEALED
 * deletion receipt. Each store is { name, purge(engagementId) -> {...counts} }.
 * Refuses (fail-closed) if the retention has not expired and the reason is not
 * an explicit client request. The returned receipt is the surviving record; the
 * store contents are gone.
 */
export function deleteEngagementData({ engagementId, retention = null, stores = [], reason = 'retention-expiry', by = 'system', at = Math.floor(Date.now() / 1000), seal = defaultSeal } = {}) {
  if (!engagementId) throw new Error('deletion refused: engagementId required');
  const expired = isExpired(retention, at);
  if (!expired && reason !== CLIENT_REQUEST) throw Object.assign(new Error('deletion refused: retention not expired and no client request (fail-closed)'), { refuse: 'not-due' });
  const deleted = [];
  for (const s of stores) {
    if (!s || typeof s.purge !== 'function') continue;
    let counts; try { counts = s.purge(engagementId) || {}; } catch (e) { counts = { error: String(e && e.message || e).slice(0, 120) }; }
    deleted.push({ store: s.name || 'store', counts }); // counts only — never content
  }
  const core = {
    schema: DELETION_SCHEMA, engagementId, at, by,
    reason: expired ? (reason === CLIENT_REQUEST ? CLIENT_REQUEST : 'retention-expiry') : CLIENT_REQUEST,
    rule: retention ? { retainSeconds: retention.retainSeconds, from: retention.from, retainUntil: retention.retainUntil } : null,
    deleted,
  };
  return { ...core, seal: seal(core) };
}

export function defaultSeal(core) {
  return { alg: 'sha256', digest: crypto.createHash('sha256').update(Buffer.from(JSON.stringify(core), 'utf8')).digest('hex'), note: 'integrity digest over the deletion receipt; the app wraps this in the PQC output seal' };
}
/** Verify a sealed deletion receipt: recompute the digest over everything but the seal. */
export function verifyDeletionReceipt(receipt, { sealer = defaultSeal } = {}) {
  if (!receipt || receipt.schema !== DELETION_SCHEMA) return { ok: false, reason: 'not a deletion receipt' };
  const { seal, ...core } = receipt;
  const expect = sealer(core);
  return (seal && seal.alg === expect.alg && seal.digest === expect.digest) ? { ok: true } : { ok: false, reason: 'seal mismatch (receipt altered)' };
}

/** Two-layer record. */
export function deletionRecord(receipt) {
  const total = receipt.deleted.reduce((n, d) => n + Object.values(d.counts || {}).filter((v) => typeof v === 'number').reduce((a, b) => a + b, 0), 0);
  return {
    plain: 'Deleted engagement ' + receipt.engagementId + ' data on ' + new Date(receipt.at * 1000).toISOString() + ' under "' + receipt.reason + '": ' + total + ' item(s) across ' + receipt.deleted.length + ' store(s). The data is gone; this sealed receipt is the proof it happened.',
    technical: receipt,
  };
}
