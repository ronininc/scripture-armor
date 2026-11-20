import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { renderPurgeBox, renderArmorDashboard } from '../dashboard-view.mjs';
import { createPurgeLedger } from '../purge-ledger.mjs';
import { createPurgeLadder } from '../purge-ladder.mjs';
import { createPurgeBox } from '../purge-box.mjs';

// Real DOM via happy-dom (seat-only test tooling; never in the sealed bundle).
const require = createRequire(import.meta.url);
const { Window } = require('happy-dom');
const win = new Window();
const document = win.document;

function fixtureRecord() {
  const T = 1_800_000_000, l = createPurgeLedger();
  l.open({ brokerId: 'spokeo', identifierId: 'i', customerId: 'c', at: T }); l.submit('spokeo', 'i', { at: T }); l.confirm('spokeo', 'i', { at: T + 1 });
  l.open({ brokerId: 'intelius', identifierId: 'i', customerId: 'c', at: T }); l.submit('intelius', 'i', { at: T });
  l.open({ brokerId: 'radaris', identifierId: 'i', customerId: 'c', at: T }); l.submit('radaris', 'i', { at: T }); l.refuse('radaris', 'i', { at: T + 2 });
  l.open({ brokerId: 'mylife', identifierId: 'i', customerId: 'c', at: T }); l.submit('mylife', 'i', { at: T }); l.confirm('mylife', 'i', { at: T + 1 }); l.reList('mylife', 'i', { at: T + 100 });
  return createPurgeBox({ ledger: l, ladder: createPurgeLadder(l) }).toRunRecord({ customerId: 'c', at: T + 200 });
}

test('real DOM (happy-dom): renders the fixture ledger — counts summary, a group per bucket, a card per broker', () => {
  const rec = fixtureRecord(); const mount = document.createElement('div');
  renderPurgeBox(document, mount, rec);
  const txt = mount.textContent;
  assert.match(txt, /1 cleared.*1 pending.*1 refused.*1 re-listed \(of 4 broker entries\)/);
  assert.match(txt, /never just "we asked/);
  assert.match(txt, /CLEARED\s+\S\s+1/); assert.match(txt, /PENDING\s+\S\s+1/); assert.match(txt, /REFUSED\s+\S\s+1/); assert.match(txt, /RE-LISTED\s+\S\s+1/);
  for (const b of ['spokeo', 'intelius', 'radaris', 'mylife']) assert.ok(txt.indexOf(b) >= 0, 'broker ' + b + ' rendered');
  assert.equal(mount.querySelectorAll('.finding-card').length, 4);
  assert.ok(txt.indexOf('⚠') >= 0); // refused + re-listed flagged
});
test('real DOM: two-layer drill-down folds/unfolds on a real click event', () => {
  const rec = fixtureRecord(); const mount = document.createElement('div');
  renderPurgeBox(document, mount, rec);
  const card = mount.querySelector('.finding-card');
  const header = card.children[0], tech = card.children[1];
  assert.equal(tech.style.display, 'none');       // folded
  assert.match(header.textContent, /▸$/);
  header.click();                                  // real happy-dom click dispatch
  assert.equal(tech.style.display, 'block');       // unfolds
  assert.match(header.textContent, /▾$/);
  assert.match(tech.textContent, /technical:/);
  header.click();
  assert.equal(tech.style.display, 'none');        // folds again
});
test('real DOM: empty record renders the idle line', () => {
  const mount = document.createElement('div'); renderPurgeBox(document, mount, { lines: [], counts: {} });
  assert.equal(mount.textContent, 'No purge run yet.');
});
test('the served dashboard HTML carries the Purge box scaffolding', () => {
  const html = renderArmorDashboard({ logo: '', termsText: 'terms', checkout: { cashApp: '', xMoney: '', payPal: '', coupon: '' }, trialCancelNotice: '', membershipUrl: 'https://x' });
  for (const marker of ['data-view="purge"', 'id="view-purge"', 'id="purgeList"', 'function renderPurgeBox(', 'renderPurgeBoxLive']) assert.ok(html.indexOf(marker) >= 0, 'HTML carries ' + marker);
});
