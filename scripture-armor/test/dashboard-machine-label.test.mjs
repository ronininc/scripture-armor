import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createArmorDashboard, machineLabel } from '../dashboard.mjs';
import { createIdentity } from '../armor.mjs';

// Owner fix, 2026-11-22: renaming the Mac must rename it in the app.
// The identity record keeps the label it was activated under; the
// displayed machine name follows the operating system, live.
test('machine label follows the live system hostname, not the activation label', () => {
  assert.equal(machineLabel({ label: 'yordans-MacBook-Pro.local' }), os.hostname());
  assert.equal(machineLabel(null), os.hostname());
  assert.notEqual(machineLabel({ label: 'yordans-MacBook-Pro.local' }), 'yordans-MacBook-Pro.local');
});

test('dashboard status reports the current machine name for an identity activated under an old name', async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-machine-label-'));
  const identityDir = path.join(temp, 'identity');
  createIdentity(identityDir, 'yordans-MacBook-Pro.local');
  const server = createArmorDashboard({ sessionStore: null, identityDir, fetchImpl: async () => { throw new Error('no network in this test'); } });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const html = await (await fetch(base)).text();
    const token = /const TOKEN=("[^"]+")/.exec(html); assert.ok(token);
    const headers = { 'x-scripture-armor-token': JSON.parse(token[1]) };
    const status = await (await fetch(base + '/api/status', { headers })).json();
    assert.equal(status.label, os.hostname());
  } finally { await new Promise((resolve) => server.close(resolve)); fs.rmSync(temp, { recursive: true, force: true }); }
});
