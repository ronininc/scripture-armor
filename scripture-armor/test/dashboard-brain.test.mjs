import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { createArmorDashboard } from '../dashboard.mjs';
import { selectBrain } from '../../lib/brain-picker.mjs';
import { loadArmorBrainPicker } from '../brain-picker-binding.mjs';
import { readModelChoice } from '../../lib/models.mjs';

// The Brain Library dropdown routes, end to end over loopback HTTP: the
// page carries the panel and both routes in its API allowlist; the choices
// route returns the picker view-model behind the dashboard token; a pin of
// an installed brain writes through the REAL selectBrain() into
// <state>/local-model.txt; a pin of a brain that is not on this Mac is
// refused loud with the pull command named; an unknown brain is refused.
const ENTRIES = [
  { id: 'acme/installed:7b', tag: 'acme/installed:7b', slug: 'acme-installed', name: 'acme/installed:7b', roles: ['chat'], pickRoles: ['chat'], suggested: true, sizeGb: 4.7, basis: 'measured', weightsInLibrary: true, installed: true, chosen: false },
  { id: 'acme/library:30b', tag: 'acme/library:30b', slug: 'acme-library', name: 'acme/library:30b', roles: ['code'], pickRoles: [], suggested: false, sizeGb: 19, basis: 'estimate', weightsInLibrary: true, installed: false, chosen: false },
];
test('brain choices + select routes: token posture, view-model passthrough, real pin write, loud refusals', async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-brain-routes-'));
  const identityDir = path.join(temp, 'identity');
  const stateDir = path.join(temp, 'state');
  const brainPicker = {
    paths: { state: stateDir },
    loadBrainChoices: async () => ({
      schema: 'kingmaker.brain-choices/1',
      device: { chip: 'Apple M3 Max', brand: 'M3 Max', ramGb: 36, class: 32, classLabel: '32 GB class' },
      classStatus: 'measured-on-this-class',
      chosen: readModelChoice({ state: stateDir }),
      libraryError: null,
      entries: ENTRIES.map((e) => ({ ...e, chosen: e.tag === readModelChoice({ state: stateDir }) })),
    }),
    selectBrain,
  };
  const server = createArmorDashboard({ sessionStore: null, identityDir, brainPicker });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const html = await (await fetch(base)).text();
    const tokenMatch = /const TOKEN=("[^"]+")/.exec(html); assert.ok(tokenMatch);
    const token = JSON.parse(tokenMatch[1]);
    const headers = { 'content-type': 'application/json', 'x-scripture-armor-token': token, origin: base };
    // The panel is on the page and both routes are in its API allowlist;
    // the full page script (with the injected brain controls) parses.
    assert.match(html, /id="brainSelect"/);
    assert.match(html, /id="brainPin"/);
    assert.match(html, /'\/api\/brain\/choices'/);
    assert.match(html, /'\/api\/brain\/select'/);
    const script = /<script>([\s\S]*)<\/script>/.exec(html)[1]; new vm.Script(script);
    // Token posture: no token, no choices — same as every settings route.
    assert.equal((await fetch(base + '/api/brain/choices')).status, 403);
    assert.equal((await fetch(base + '/api/brain/choices', { headers: { 'x-scripture-armor-token': 'wrong' } })).status, 403);
    const choices = await (await fetch(base + '/api/brain/choices', { headers })).json();
    assert.equal(choices.ok, true);
    assert.equal(choices.schema, 'kingmaker.brain-choices/1');
    assert.equal(choices.entries.length, 2);
    assert.equal(choices.chosen, '');
    const post = (route, body, override = {}) => fetch(base + route, { method: 'POST', headers: { ...headers, ...override }, body: JSON.stringify(body) });
    // Unknown brain: refused, nothing written.
    const unknown = await post('/api/brain/select', { tag: 'acme/unknown:1b' });
    assert.equal(unknown.status, 400);
    assert.equal(readModelChoice({ state: stateDir }), '');
    // In the library but not on this Mac: refused loud, pull command named.
    const notInstalled = await post('/api/brain/select', { tag: 'acme/library:30b' });
    assert.equal(notInstalled.status, 422);
    assert.match((await notInstalled.json()).error, /kingmaker models library pull acme\/library:30b/);
    assert.equal(readModelChoice({ state: stateDir }), '');
    // Installed brain: pinned through the real path — local-model.txt now
    // names it, and the choices view-model reports it as the chosen brain.
    const pinned = await post('/api/brain/select', { tag: 'acme/installed:7b' });
    assert.equal(pinned.status, 200);
    assert.equal((await pinned.json()).chosen, 'acme/installed:7b');
    assert.equal(readModelChoice({ state: stateDir }), 'acme/installed:7b');
    assert.equal(fs.readFileSync(path.join(stateDir, 'local-model.txt'), 'utf8').trim(), 'acme/installed:7b');
    const after = await (await fetch(base + '/api/brain/choices', { headers })).json();
    assert.equal(after.chosen, 'acme/installed:7b');
    assert.equal(after.entries.find((e) => e.tag === 'acme/installed:7b').chosen, true);
    // POST without the token is refused before any of this.
    assert.equal((await fetch(base + '/api/brain/select', { method: 'POST', headers: { 'content-type': 'application/json', origin: base }, body: JSON.stringify({ tag: 'acme/installed:7b' }) })).status, 403);
  } finally { await new Promise((resolve) => server.close(resolve)); fs.rmSync(temp, { recursive: true, force: true }); }
});

test('the production Armor picker pins the catalog scanner without writing Kingmaker state', async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-brain-isolated-'));
  const before = process.env.SOL_GHOST_HOME;
  const shared = path.join(temp, 'shared');
  const sharedPin = path.join(shared, 'local-model.txt');
  const identity = path.join(temp, 'armor');
  process.env.SOL_GHOST_HOME = shared;
  try {
    fs.mkdirSync(shared);
    fs.writeFileSync(sharedPin, 'shared:test\n');
    const picker = await loadArmorBrainPicker(identity);
    const pin = 'zefancai/open-jev-2b:merged-abliterated';
    assert.equal(picker.selectBrain(picker.paths, pin), pin);
    assert.equal(fs.readFileSync(path.join(identity, 'brain-library', 'local-model.txt'), 'utf8'), pin + '\n');
    assert.equal(fs.readFileSync(sharedPin, 'utf8'), 'shared:test\n');
  } finally {
    if (before == null) delete process.env.SOL_GHOST_HOME;
    else process.env.SOL_GHOST_HOME = before;
    fs.rmSync(temp, { recursive: true, force: true });
  }
});
