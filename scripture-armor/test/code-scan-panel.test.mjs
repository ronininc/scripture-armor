// The panel end to end: the server controller, then the page script.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { attachCodeScan, createCodeScanController } from '../code-scan-controls.mjs';
import { toolName } from '../code-scan-loop.mjs';
import { renderArmorDashboard } from '../dashboard-view.mjs';

const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'code-panel-')));
const RULES = 'In scope\nshop.example.com\nAutomated tools: at most 2 requests per second';
const fakeScan = async () => ({ summary: '1 possible flaw found.', findings: [{ id: 'x1', cls: 'sql-injection', severity: 'critical', confidence: 'high', file: 'db.js', line: 2, detail: 'd', tools: ['source-scan'] }] });
const proof = { reproduced: true, understood: true, asset: 'shop.example.com', endpoint: 'https://shop.example.com/x', steps: 'Signed in with my test account\nChanged the id value', observed: 'A record from my other test account came back.', impact: 'Any visitor can read other orders.' };

test('controller: a report is ready only after rules are confirmed and a person proves it; it survives a restart', async () => {
  const id = tmp(), code = tmp();
  try {
    const c = createCodeScanController({ identityDir: id, scan: fakeScan });
    await assert.rejects(c.act({ action: 'start', url: 'https://shop.example.com/' }), /rules/i);
    await assert.rejects(c.act({ action: 'start' }), /Choose one/);
    await assert.rejects(c.act({ action: 'start', folder: '/' }), /folder/i);
    await c.act({ action: 'start', folder: code }); await c.settled();
    let r = (await c.act({ action: 'results' })).reports[0];
    assert.equal(r.status, 'needs-proof');
    await assert.rejects(c.act({ action: 'prove', id: 'x1', proof }), /rules/i);
    await c.act({ action: 'rules', text: RULES, name: 'Shop', username: 'me' });
    await c.act({ action: 'confirm-rules' });
    await assert.rejects(c.act({ action: 'prove', id: 'x1', proof: { ...proof, reproduced: 'yes' } }), /Reproduce/);
    r = (await c.act({ action: 'prove', id: 'x1', proof })).report;
    assert.equal(r.status, 'ready'); assert.doesNotMatch(r.text, /DRAFT/);
    assert.equal(fs.statSync(path.join(id, 'bug-reports.json')).mode & 0o777, 0o600);
    assert.equal((await createCodeScanController({ identityDir: id }).act({ action: 'results' })).reports[0].status, 'ready');
  } finally { for (const d of [id, code]) fs.rmSync(d, { recursive: true, force: true }); }
});

test('controller: a bad address is refused and does not lock the panel', async () => {
  const id = tmp(), code = tmp();
  try {
    const c = createCodeScanController({ identityDir: id, scan: fakeScan });
    await c.act({ action: 'rules', text: RULES }); await c.act({ action: 'confirm-rules' });
    for (const url of ['example.com', 'http://', 'javascript:1', 'https://other.example.com/']) await assert.rejects(c.act({ action: 'start', url }), Error, url);
    assert.notEqual(c.state().state, 'running');
    await c.act({ action: 'start', folder: code }); await c.settled();
    assert.equal(c.state().state, 'finished');
  } finally { for (const d of [id, code]) fs.rmSync(d, { recursive: true, force: true }); }
});

test('page: the panel is on the page, wired to its route, and never builds HTML from results', () => {
  const html = renderArmorDashboard({ token: 't', logo: '', reportLogo: '', emblemMasks: null, termsText: '', checkout: { discordMembership: '#', download: '#' }, version: '1' });
  for (const i of ['csFolder', 'csUrl', 'csRead', 'csConfirm', 'csStart', 'csStop', 'csReports']) assert.ok(html.includes(`id="${i}"`), i);
  assert.match(html, /'\/api\/code-scan'/);
  const script = /const codeScan=\(([\s\S]*?)\)\(\{q,call/.exec(html)[1];
  assert.doesNotMatch(script, /innerHTML|insertAdjacentHTML|document\.write/);
});
test('page: TOOLS says what each of the 274 tools looks for, and the list can be searched', () => {
  const html = renderArmorDashboard({ token: 't', logo: '', reportLogo: '', emblemMasks: null, termsText: '', checkout: { discordMembership: '#', download: '#' }, version: '1' });
  const { tools } = JSON.parse(fs.readFileSync(new URL('../tool-registry.json', import.meta.url), 'utf8')), rows = [.../<ul id="csTools">([\s\S]*?)<\/ul>/.exec(html)[1].matchAll(/<li><b>([^<]+)<\/b> ([^<]{20,})<\/li>/g)];
  assert.equal(rows.length, tools.length); assert.equal(tools.length, 274);
  const clear = (t) => t.replace(/&#(\d+);/g, (_, n) => String.fromCharCode(n)); assert.deepEqual(rows.map((r) => clear(r[1])).sort(), tools.map((t) => toolName(t).replace(' (Ronin)', '')).sort()); assert.ok(rows.some((r) => r[1] === 'BloodHound'));
  // The search box, with a page of three rows.
  const row = (textContent) => ({ textContent, hidden: false }), list = [row('jwt_tool Login tokens'), row('kube-hunter Kubernetes'), row('CDK Containers')], parts = {}, q = (k) => (parts[k] ??= { classList: { toggle() {} }, append() {}, replaceChildren() {} });
  q('#csTools').children = list; attachCodeScan({ q, call: async () => ({}), document: { createElement: () => ({}), querySelector: () => null }, navigator: {}, location: { search: '' } });
  q('#csFind').value = ' KUBER '; q('#csFind').oninput(); assert.deepEqual(list.map((r) => r.hidden), [true, false, true]); q('#csFind').value = ''; q('#csFind').oninput(); assert.ok(list.every((r) => !r.hidden));
});
