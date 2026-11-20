import test from 'node:test';
import assert from 'node:assert/strict';
import { createPurgeVault, createPurgeAuthorization, PERSONA } from '../purge-dossier.mjs';
import { DEFAULT_CATALOG } from '../purge-catalog.mjs';
import { createPurgeLedger, isCleared } from '../purge-ledger.mjs';
import { createSubmissionEngine, STOP_DEMANDS } from '../purge-submission.mjs';

const EMAIL = 'robbie.glover@example.com';
function rig({ sender, mailReader } = {}) {
  const vault = createPurgeVault();
  const dossierId = vault.addDossier({ customerId: 'c1', persona: PERSONA.PRIVATE, identifiers: [{ kind: 'email', value: EMAIL }, { kind: 'name', value: 'Robert Glover' }] });
  const dossierMeta = vault.meta(dossierId);
  const auth = createPurgeAuthorization({ customerId: 'c1', dossierId, signatory: 'Robbie', signedAt: 1 });
  const ledger = createPurgeLedger();
  const eng = createSubmissionEngine({ vault, dossierMeta, catalog: DEFAULT_CATALOG, ledger, authorization: auth, sender, mailReader });
  return { vault, dossierMeta, ledger, eng };
}
const emailIdf = (m) => m.identifiers.find((i) => i.kind === 'email').id;

test('default sender does NOT send; ledger stays unsubmitted (honest)', async () => {
  const { dossierMeta, ledger, eng } = rig();
  const r = await eng.submit({ brokerId: 'beenverified', identifierId: emailIdf(dossierMeta) });
  assert.equal(r.submitted, false); assert.match(r.reason, /no sender configured/);
  assert.equal(ledger.entry('beenverified', emailIdf(dossierMeta)).status, 'listed'); // not 'submitted'
});
test('app-injected sender sends -> ledger submitted, receipt carries NO raw value', async () => {
  const seen = [];
  const { dossierMeta, ledger, eng } = rig({ sender: async (req) => { seen.push(req); return { sent: true, detail: 'posted form' }; } });
  const r = await eng.submit({ brokerId: 'beenverified', identifierId: emailIdf(dossierMeta) });
  assert.equal(r.submitted, true);
  assert.equal(ledger.entry('beenverified', emailIdf(dossierMeta)).status, 'submitted');
  assert.equal(seen[0].field.value, EMAIL);                       // sender gets the raw value
  assert.equal(JSON.stringify(r.receipt).indexOf(EMAIL), -1);     // receipt does NOT
});
test('ID verification (radaris account-required... live-check) stops at the customer', async () => {
  // radaris demands account-required+phone; craft a broker demanding a STOP demand
  const { dossierMeta, ledger, eng } = rig({ sender: async () => ({ sent: true }) });
  // monkey: use mylife? none demand id-upload in seed; test the STOP path via a catalog entry
  const custom = { ...DEFAULT_CATALOG, brokers: [...DEFAULT_CATALOG.brokers, { id: 'idheavy', name: 'IDHeavy', identifiersMatched: ['email'], optOut: { channel: 'form', url: 'u' }, idVerification: ['id-upload'], responseDeadlineDays: 30 }] };
  const { createSubmissionEngine } = await import('../purge-submission.mjs');
  const { createPurgeVault, createPurgeAuthorization, PERSONA } = await import('../purge-dossier.mjs');
  const v = createPurgeVault(); const did = v.addDossier({ customerId: 'c1', persona: PERSONA.PRIVATE, identifiers: [{ kind: 'email', value: EMAIL }] });
  const dm = v.meta(did); const auth = createPurgeAuthorization({ customerId: 'c1', dossierId: did, signatory: 's', signedAt: 1 });
  const led = createPurgeLedger();
  const e2 = createSubmissionEngine({ vault: v, dossierMeta: dm, catalog: custom, ledger: led, authorization: auth, sender: async () => ({ sent: true }) });
  const r = await e2.submit({ brokerId: 'idheavy', identifierId: dm.identifiers[0].id });
  assert.equal(r.submitted, false); assert.equal(r.stoppedForVerification, true);
  assert.equal(r.attention.demand, 'id-upload');
  assert.equal(e2.attentionItems().length, 1);
});
test('submit fail-closed on a revoked authorization', async () => {
  const { dossierMeta, eng } = rig({ sender: async () => ({ sent: true }) });
  // revoke by building an engine with a revoked auth
  const { createPurgeVault, createPurgeAuthorization, revokeAuthorization, PERSONA } = await import('../purge-dossier.mjs');
  const v = createPurgeVault(); const did = v.addDossier({ customerId: 'c1', persona: PERSONA.PRIVATE, identifiers: [{ kind: 'email', value: EMAIL }] });
  const dm = v.meta(did); const auth = revokeAuthorization(createPurgeAuthorization({ customerId: 'c1', dossierId: did, signatory: 's', signedAt: 1 }));
  const led = createPurgeLedger();
  const e2 = createSubmissionEngine({ vault: v, dossierMeta: dm, catalog: DEFAULT_CATALOG, ledger: led, authorization: auth, sender: async () => ({ sent: true }) });
  await assert.rejects(() => e2.submit({ brokerId: 'beenverified', identifierId: dm.identifiers[0].id }), /SUBMISSION REFUSED .authorization-revoked/);
});
test('chaseConfirmation via injected mail reader -> ledger confirmed (cleared)', async () => {
  const { dossierMeta, ledger, eng } = rig({ sender: async () => ({ sent: true }), mailReader: async () => ({ found: true, summary: 'removal confirmed' }) });
  const id = emailIdf(dossierMeta);
  await eng.submit({ brokerId: 'beenverified', identifierId: id });
  const r = await eng.chaseConfirmation({ brokerId: 'beenverified', identifierId: id });
  assert.equal(r.confirmed, true);
  assert.equal(isCleared(ledger.entry('beenverified', id)), true);
});
test('default mail reader does not chase', async () => {
  const { dossierMeta, eng } = rig({ sender: async () => ({ sent: true }) });
  const r = await eng.chaseConfirmation({ brokerId: 'beenverified', identifierId: emailIdf(dossierMeta) });
  assert.equal(r.confirmed, false); assert.match(r.reason, /no mail reader/);
});
