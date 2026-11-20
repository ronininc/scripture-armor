// Scripture Armor — PURGE unit 2: broker catalog (data, not code).
//
// A VERSIONED data file, updatable without a release. Per broker: identifiers
// matched, opt-out channel (form URL / privacy email / portal), identity-
// verification demands, statutory hooks by customer state, response deadline,
// re-listing behavior. Seeded with a major people-search / broker set; the
// catalog grows from run evidence. This module validates + queries the catalog;
// it does NOT contact any broker (that is the submission engine, unit 5).

import { IDENTIFIER_KINDS } from './purge-dossier.mjs';

export const CATALOG_SCHEMA = 'scripture-armor.purge-broker-catalog/1';
export const OPT_OUT_CHANNELS = Object.freeze(['form', 'email', 'portal']);
export const RELISTING = Object.freeze(['none', 'periodic', 'on-new-data']);

/** Validate a catalog object. Returns [] if clean, else a list of problems (never throws). */
export function validateCatalog(cat) {
  const problems = [];
  if (!cat || cat.schema !== CATALOG_SCHEMA) return ['not a purge broker catalog'];
  if (!Number.isInteger(cat.version) || cat.version < 1) problems.push('version must be a positive integer');
  if (!Array.isArray(cat.brokers)) return [...problems, 'brokers must be an array'];
  const ids = new Set();
  for (const b of cat.brokers) {
    const at = (m) => problems.push(`broker ${b && b.id ? b.id : '?'}: ${m}`);
    if (!b || typeof b.id !== 'string' || !b.id) { problems.push('a broker has no id'); continue; }
    if (ids.has(b.id)) at('duplicate id'); ids.add(b.id);
    if (!b.name) at('missing name');
    if (!Array.isArray(b.identifiersMatched) || !b.identifiersMatched.length || b.identifiersMatched.some((k) => !IDENTIFIER_KINDS.includes(k))) at('identifiersMatched must be non-empty kinds');
    if (!b.optOut || !OPT_OUT_CHANNELS.includes(b.optOut.channel)) at('optOut.channel must be form|email|portal');
    else if (b.optOut.channel === 'email' ? !b.optOut.email : !b.optOut.url) at('optOut needs a url (form/portal) or email');
    if (!Number.isFinite(Number(b.responseDeadlineDays)) || Number(b.responseDeadlineDays) <= 0) at('responseDeadlineDays must be positive');
    if (b.reListing && !RELISTING.includes(b.reListing)) at('reListing must be none|periodic|on-new-data');
  }
  return problems;
}

/** Load + validate a catalog (object or JSON string). Throws on an invalid catalog. */
export function loadCatalog(input) {
  const cat = typeof input === 'string' ? JSON.parse(input) : input;
  const problems = validateCatalog(cat);
  if (problems.length) throw new Error('invalid broker catalog:\n  ' + problems.slice(0, 20).join('\n  '));
  return cat;
}

/** Brokers that match at least one of the given identifier kinds. */
export function brokersMatching(cat, kinds) {
  const want = new Set(kinds || []);
  return (cat.brokers || []).filter((b) => b.identifiersMatched.some((k) => want.has(k)));
}
export function brokerById(cat, id) { return (cat.brokers || []).find((b) => b.id === id) || null; }

/** The statutory hook for a broker in a customer's state (or the broker default). */
export function statutoryHook(broker, state) {
  const hooks = (broker && broker.statutoryHooks) || {};
  return hooks[state] || hooks['*'] || null;
}

/** Two-layer record describing the catalog (counts; no per-broker PII — there is none). */
export function catalogRecord(cat) {
  return {
    plain: 'Broker catalog v' + cat.version + ': ' + cat.brokers.length + ' broker(s). This is the list Armor works through — it does not promise every data source is reachable; public records and no-door sources are out of reach and named as such.',
    technical: { schema: cat.schema, version: cat.version, updatedAt: cat.updatedAt || null, brokerCount: cat.brokers.length, brokerIds: cat.brokers.map((b) => b.id) },
  };
}

// ---------------------------------------------------------------------------
// Seed catalog — real, publicly-documented opt-out channels. Data, not law:
// statutory hooks are template ids resolved by unit 6, filled from the ledger.
export const DEFAULT_CATALOG = Object.freeze({
  schema: CATALOG_SCHEMA, version: 1, updatedAt: '2026-11-20',
  brokers: [
    { id: 'spokeo', name: 'Spokeo', identifiersMatched: ['name', 'address', 'phone', 'email'], optOut: { channel: 'form', url: 'https://www.spokeo.com/optout' }, idVerification: ['email-confirmation'], responseDeadlineDays: 30, reListing: 'on-new-data', statutoryHooks: { 'CA': 'ccpa-delete', '*': 'opt-out' } },
    { id: 'whitepages', name: 'Whitepages', identifiersMatched: ['name', 'address', 'phone'], optOut: { channel: 'portal', url: 'https://www.whitepages.com/suppression-requests' }, idVerification: ['phone-confirmation'], responseDeadlineDays: 30, reListing: 'periodic', statutoryHooks: { 'CA': 'ccpa-delete', '*': 'opt-out' } },
    { id: 'beenverified', name: 'BeenVerified', identifiersMatched: ['name', 'address', 'email'], optOut: { channel: 'form', url: 'https://www.beenverified.com/app/optout/search' }, idVerification: ['email-confirmation'], responseDeadlineDays: 30, reListing: 'on-new-data', statutoryHooks: { '*': 'opt-out' } },
    { id: 'intelius', name: 'Intelius', identifiersMatched: ['name', 'address', 'phone'], optOut: { channel: 'form', url: 'https://www.intelius.com/opt-out' }, idVerification: ['email-confirmation'], responseDeadlineDays: 30, reListing: 'periodic', statutoryHooks: { '*': 'opt-out' } },
    { id: 'peoplefinders', name: 'PeopleFinders', identifiersMatched: ['name', 'address', 'phone'], optOut: { channel: 'form', url: 'https://www.peoplefinders.com/opt-out' }, idVerification: ['email-confirmation'], responseDeadlineDays: 30, reListing: 'on-new-data', statutoryHooks: { '*': 'opt-out' } },
    { id: 'radaris', name: 'Radaris', identifiersMatched: ['name', 'address', 'phone', 'email'], optOut: { channel: 'portal', url: 'https://radaris.com/control/privacy' }, idVerification: ['account-required', 'phone-confirmation'], responseDeadlineDays: 30, reListing: 'periodic', statutoryHooks: { '*': 'opt-out' } },
    { id: 'mylife', name: 'MyLife', identifiersMatched: ['name', 'address', 'phone', 'dob'], optOut: { channel: 'email', email: 'privacy@mylife.com' }, idVerification: ['identity-statement'], responseDeadlineDays: 45, reListing: 'periodic', statutoryHooks: { 'CA': 'ccpa-delete', '*': 'opt-out' } },
  ],
});
