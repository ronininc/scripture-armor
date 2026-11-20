// Scripture Armor — PURGE unit 5: the submission engine.
//
// Builds and routes opt-out / deletion requests through each broker's own
// channel, using the customer's own accounts/logins from the vault, and chases
// confirmation links in the customer's own mail. It NEVER sends on its own: the
// actual send and the mail access are PLUGGABLE actions the app performs under
// the customer's authorization — the default sender/mailReader do NOT act, they
// record that nothing was wired. The agent builds the mechanism; the app sends.
//
// Any step demanding IDENTITY VERIFICATION (ID upload, live check) STOPS at the
// customer: it is surfaced as an attention item, never worked around. The ledger
// is marked 'submitted' ONLY when a real sender confirms the send (honest ledger
// — no green bar for a send that did not happen).

import { requireAuthorization } from './purge-dossier.mjs';
import { brokerById } from './purge-catalog.mjs';

export const SUBMISSION_SCHEMA = 'scripture-armor.purge-submission/1';
// Verification demands that ALWAYS stop at the customer (their hands only).
export const STOP_DEMANDS = Object.freeze(['id-upload', 'live-check']);

export function defaultSender() {
  return async (req) => ({ sent: false, detail: 'no sender configured — the app sends through the broker channel under the customer authorization; this mechanism only formats + gates the request' });
}
export function defaultMailReader() {
  return async () => ({ found: false, detail: 'no mail reader configured — confirmation chasing runs in the customer own mail via the app, not here' });
}

/**
 * A submission engine scoped to ONE signed authorization + one dossier.
 *   vault          purge vault (unit 1) — the dossier lives here
 *   dossierMeta    vault.meta(dossierId) for the authorized private dossier
 *   catalog        broker catalog (unit 2)
 *   ledger         purge ledger (unit 3)
 *   authorization  the signed purge authorization (unit 1)
 *   sender         app-injected: async (request) => { sent, detail } (default: no-op)
 *   mailReader     app-injected: async ({broker,identifier}) => { found, link, detail }
 */
export function createSubmissionEngine({ vault, dossierMeta, catalog, ledger, authorization, sender = defaultSender(), mailReader = defaultMailReader(), stopDemands = STOP_DEMANDS } = {}) {
  if (!vault || !dossierMeta || !catalog || !ledger || !authorization) throw new Error('submission engine refused: vault, dossierMeta, catalog, ledger, authorization are required');
  const attention = [];
  function addAttention(item) { attention.push({ schema: SUBMISSION_SCHEMA + '.attention', ...item, at: item.at || Math.floor(Date.now() / 1000) }); return attention[attention.length - 1]; }

  /** Format the opt-out request for a broker's channel. Uses the raw value transiently. */
  function formatRequest(broker, identifier, rawValue) {
    return {
      schema: SUBMISSION_SCHEMA + '.request', brokerId: broker.id, channel: broker.optOut.channel,
      target: broker.optOut.channel === 'email' ? broker.optOut.email : broker.optOut.url,
      // the raw value is in `value` for the sender only; it is NEVER returned in receipts/records
      field: { kind: identifier.kind, value: rawValue },
      from: 'the customer registered account/address (via the vault)',
    };
  }

  return Object.freeze({
    schema: SUBMISSION_SCHEMA,
    /**
     * Submit an opt-out for a broker×identifier. Fail-closed on authorization.
     * STOPS (attention item) if the broker demands ID verification. Hands a
     * formatted request to the pluggable sender; marks the ledger 'submitted'
     * ONLY if the sender confirms the send.
     */
    async submit({ brokerId, identifierId, now = Math.floor(Date.now() / 1000) } = {}) {
      const broker = brokerById(catalog, brokerId);
      if (!broker) throw new Error('submission refused: unknown broker ' + brokerId);
      const idfMeta = (dossierMeta.identifiers || []).find((i) => i.id === identifierId);
      // Fail-closed authorization gate (unit 1): throws SUBMISSION REFUSED on any violation.
      requireAuthorization(authorization, dossierMeta, idfMeta, now);
      // ID verification that must stop at the customer.
      const stop = (broker.idVerification || []).find((d) => stopDemands.includes(d));
      if (stop) {
        ledger.open({ brokerId, identifierId, customerId: authorization.customerId, deadlineDays: broker.responseDeadlineDays, at: now });
        const a = addAttention({ kind: 'identity-verification', brokerId, identifierId, demand: stop, action: 'The broker requires ' + stop + '. This is your hands only — Armor will not work around it.', at: now });
        return { submitted: false, stoppedForVerification: true, attention: a };
      }
      ledger.open({ brokerId, identifierId, customerId: authorization.customerId, deadlineDays: broker.responseDeadlineDays, at: now });
      // Pull the raw value transiently (receipted, redacted) and format the request.
      const used = vault.useIdentifier(dossierMeta.dossierId, identifierId, { by: 'submission-engine', purpose: 'opt-out:' + brokerId, at: now });
      const request = formatRequest(broker, { kind: used.kind }, used.value);
      let res;
      try { res = await sender(request); } catch (e) { res = { sent: false, detail: 'sender error: ' + String(e && e.message || e).slice(0, 120) }; }
      const receipt = { schema: SUBMISSION_SCHEMA + '.receipt', brokerId, identifierId, channel: broker.optOut.channel, target: request.target, kind: used.kind, sent: Boolean(res && res.sent), detail: res && res.detail || null, at: now }; // NO raw value
      if (res && res.sent) {
        ledger.submit(brokerId, identifierId, { at: now, artifact: { name: 'optout-request-' + brokerId + '.json', kind: 'extraction-proof', content: receipt }, detail: 'opt-out sent via ' + broker.optOut.channel });
        return { submitted: true, receipt };
      }
      return { submitted: false, reason: receipt.detail, receipt }; // honest: ledger stays 'listed' until a real send
    },
    /** Chase a confirmation link in the customer's own mail (pluggable). Confirms the ledger on success. */
    async chaseConfirmation({ brokerId, identifierId, now = Math.floor(Date.now() / 1000) } = {}) {
      let r; try { r = await mailReader({ brokerId, identifierId }); } catch (e) { r = { found: false, detail: 'mail reader error: ' + String(e && e.message || e).slice(0, 120) }; }
      if (r && r.found) {
        ledger.confirm(brokerId, identifierId, { at: now, artifact: { name: 'confirmation-' + brokerId + '.eml', kind: 'retest-receipt', content: r.summary || 'confirmation link followed in the customer mail' }, detail: 'broker confirmation chased' });
        return { confirmed: true };
      }
      return { confirmed: false, reason: r && r.detail || 'no confirmation found' };
    },
    attentionItems() { return attention.map((a) => ({ ...a })); },
    /** Two-layer record of the engine posture (no raw values anywhere). */
    record() {
      return {
        plain: 'Submission engine for ' + authorization.customerId + ': sends run through each broker own channel using your vaulted accounts; ID upload / live checks stop with you (' + attention.length + ' attention item(s)). The actual sending is the app under your authorization.',
        technical: { schema: SUBMISSION_SCHEMA, customerId: authorization.customerId, dossierId: dossierMeta.dossierId, stopDemands, attention },
      };
    },
  });
}
