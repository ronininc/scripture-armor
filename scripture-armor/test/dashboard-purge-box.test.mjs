import test from 'node:test';
import assert from 'node:assert/strict';
import { renderPurgeBox, renderArmorDashboard } from '../dashboard-view.mjs';
import { createPurgeLedger } from '../purge-ledger.mjs';
import { createPurgeLadder } from '../purge-ladder.mjs';
import { createPurgeBox } from '../purge-box.mjs';

// Minimal DOM stub (no jsdom/playwright on this seat).
function el(tag) {
  return { tagName: tag, className: '', style: {}, _text: '', children: [], _h: {},
    set textContent(v) { this._text = String(v); this.children = []; }, get textContent() { return this._text; },
    set innerHTML(v) { this._text = ''; this.children = []; },
    appendChild(c) { this.children.push(c); return c; },
    addEventListener(e, fn) { (this._h[e] = this._h[e] || []).push(fn); },
    click() { (this._h.click || []).forEach((f) => f()); }, hasAttribute() { return false; } };
}
const doc = { createElement: el };
function allText(n) { return (n._text || '') + ' ' + (n.children || []).map(allText).join(' '); }

function fixtureRecord() {
  const T = 1_800_000_000, l = createPurgeLedger();
  l.open({ brokerId: 'spokeo', identifierId: 'i', customerId: 'c', at: T }); l.submit('spokeo', 'i', { at: T }); l.confirm('spokeo', 'i', { at: T + 1 });
  l.open({ brokerId: 'intelius', identifierId: 'i', customerId: 'c', at: T }); l.submit('intelius', 'i', { at: T });
  l.open({ brokerId: 'radaris', identifierId: 'i', customerId: 'c', at: T }); l.submit('radaris', 'i', { at: T }); l.refuse('radaris', 'i', { at: T + 2 });
  l.open({ brokerId: 'mylife', identifierId: 'i', customerId: 'c', at: T }); l.submit('mylife', 'i', { at: T }); l.confirm('mylife', 'i', { at: T + 1 }); l.reList('mylife', 'i', { at: T + 100 });
  return createPurgeBox({ ledger: l, ladder: createPurgeLadder(l) }).toRunRecord({ customerId: 'c', at: T + 200 });
}

test('renders the fixture ledger: counts summary + a group per bucket + a card per broker', () => {
  const rec = fixtureRecord(); const mount = el('div');
  renderPurgeBox(doc, mount, rec);
  const txt = allText(mount);
  assert.match(txt, /1 cleared.*1 pending.*1 refused.*1 re-listed \(of 4 broker entries\)/);
  assert.match(txt, /never just "we asked/);
  assert.match(txt, /CLEARED\s+\S\s+1/); assert.match(txt, /PENDING\s+\S\s+1/); assert.match(txt, /REFUSED\s+\S\s+1/); assert.match(txt, /RE-LISTED\s+\S\s+1/);
  for (const b of ['spokeo', 'intelius', 'radaris', 'mylife']) assert.ok(txt.indexOf(b) >= 0, 'broker ' + b + ' rendered');
  // refused + re-listed carry the attention flag
  assert.ok(txt.indexOf('⚠') >= 0);
});
test('two-layer drill-down: technical hidden until the row is clicked', () => {
  const rec = fixtureRecord(); const mount = el('div');
  renderPurgeBox(doc, mount, rec);
  // find a finding-card; child[0]=header, child[1]=technical block
  const card = mount.children.find((c) => c.className === 'finding-card');
  const header = card.children[0], tech = card.children[1];
  assert.equal(tech.style.display, 'none');            // technical starts folded
  assert.match(header.textContent, /▸$/);
  header.click();
  assert.equal(tech.style.display, 'block');           // unfolds
  assert.match(header.textContent, /▾$/);
  assert.match(allText(tech), /technical:/);
  header.click();
  assert.equal(tech.style.display, 'none');            // folds again
});
test('empty record renders the idle line', () => {
  const mount = el('div'); renderPurgeBox(doc, mount, { lines: [], counts: {} });
  assert.equal(mount._text, 'No purge run yet.');
});
test('the served dashboard HTML carries the Purge box scaffolding', () => {
  const htmlFn = renderArmorDashboard;
  const html = htmlFn({ logo: '', termsText: 'terms', checkout: { cashApp: '', xMoney: '', payPal: '', coupon: '' }, trialCancelNotice: '', membershipUrl: 'https://x' });
  assert.ok(html.indexOf('data-view="purge"') >= 0);
  assert.ok(html.indexOf('id="view-purge"') >= 0);
  assert.ok(html.indexOf('id="purgeList"') >= 0);
  assert.ok(html.indexOf('function renderPurgeBox(') >= 0);  // the embedded render source
  assert.ok(html.indexOf('renderPurgeBoxLive') >= 0);
});
