// Existing phone companion: multi-Mac family pairing and mobile-driven boxed analyzers.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { createCompanion, familyStore, deviceKindFromUa, isCompanionAllowedHost } from '../../lib/phone-companion.mjs';
import { makeArsenalHumanGate } from '../arsenal-runner.mjs';

function request(port, { method = 'GET', path: pathname = '/', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request({ hostname: '127.0.0.1', port, path: pathname, method, headers, rejectUnauthorized: false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

test('companion pairing hosts include RFC1918 LAN and 100.64.0.0/10 mesh, never public internet', () => {
  assert.equal(isCompanionAllowedHost('192.168.1.20'), true);
  assert.equal(isCompanionAllowedHost('100.73.217.184'), true);
  assert.equal(isCompanionAllowedHost('8.8.8.8'), false);
  assert.equal(isCompanionAllowedHost('example.com'), false);
});

test('device family registers multiple Macs and Android phones', () => {
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-family-'));
  try {
    const family = familyStore(state);
    family.registerMac({ id: 'mac-a', name: 'Studio', local: true });
    family.registerMac({ id: 'mac-b', name: 'Laptop', local: false });
    family.registerDevice({ id: 'pixel-1', name: 'Pixel', kind: 'android' });
    const paired = family.pairDeviceToMacs('pixel-1', ['mac-a', 'mac-b']);
    assert.deepEqual(paired.pairedMacIds, ['mac-a', 'mac-b']);
    const doc = family.load();
    assert.equal(doc.macs.length, 2);
    assert.equal(doc.devices[0].kind, 'android');
    assert.equal(deviceKindFromUa('Mozilla/5.0 (Linux; Android 15; Pixel 9)'), 'android');
    assert.equal(deviceKindFromUa('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'), 'mac');
  } finally { fs.rmSync(state, { recursive: true, force: true }); }
});

test('paired Android can sequence boxed analyzers only after auth and human confirmation', async () => {
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-companion-'));
  const runs = [];
  const companion = createCompanion({
    state,
    port: 0,
    setupPort: 0,
    bind: '127.0.0.1',
    host: '127.0.0.1',
    tailscale: () => null,
    tailscaleEvery: 0,
    arsenal: {
      listBoxed: async () => [{ id: 'colosseum-a-004', name: 'Sliver Artifact Analysis (Ronin)', boxed: true }],
      runBoxed: async ({ toolIds, humanGate }) => {
        runs.push({ toolIds, humanGate });
        return { ran: toolIds.length, gated: false, boxedOnly: true };
      },
    },
  });
  try {
    const started = await companion.start();
    const port = Number(new URL(started.app).port);
    const setupPort = Number(new URL(started.setup).port);
    const family = familyStore(state);
    family.registerMac({ id: 'mac-b', name: 'Second Mac', local: false });

    const ca = await new Promise((resolve, reject) => {
      http.get({ hostname: '127.0.0.1', port: setupPort, path: '/ronin-ca.pem' }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
      }).on('error', reject);
    });
    assert.equal(ca.status, 200);
    assert.match(ca.text, /BEGIN CERTIFICATE/);

    const unpaired = await request(port, { path: '/arsenal/boxed' });
    assert.equal(unpaired.status, 401);

    const link = companion.pairLink({ fresh: true });
    const paired = await request(port, {
      method: 'POST',
      path: '/pair-code',
      headers: { 'content-type': 'application/json', 'user-agent': 'Mozilla/5.0 (Linux; Android 15; Pixel 9)' },
      body: JSON.stringify({ code: link.code }),
    });
    assert.equal(paired.status, 200);
    const cookie = String(paired.headers['set-cookie'] || '').split(';')[0];
    assert.match(cookie, /^km=/);

    const fam = JSON.parse((await request(port, { path: '/family', headers: { cookie } })).text);
    assert.equal(fam.ok, true);
    assert.ok(fam.family.macs.some((m) => m.id === 'mac-local'));
    assert.ok(fam.family.macs.some((m) => m.id === 'mac-b'));
    assert.equal(fam.me.kind, 'android');

    const pairMacs = await request(port, {
      method: 'POST',
      path: '/family/pair-macs',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ macIds: ['mac-local', 'mac-b'] }),
    });
    assert.equal(pairMacs.status, 200);

    const unconfirmed = await request(port, {
      method: 'POST',
      path: '/arsenal/run',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ macIds: ['mac-local'], toolIds: ['colosseum-a-004'] }),
    });
    assert.equal(unconfirmed.status, 403);
    assert.equal(runs.length, 0);

    const confirmed = await request(port, {
      method: 'POST',
      path: '/arsenal/run',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        macIds: ['mac-local', 'mac-b'],
        toolIds: ['colosseum-a-004'],
        confirmed: true,
        arsenalConfirm: 'RUN_ARSENAL_PASS',
        humanIntake: 'manual',
        intakeSource: 'mobile-manual',
        source: 'ronin-os-android-companion',
        transport: 'headscale-mesh',
        studioStack: 'scripture-armor',
        deferred: false,
      }),
    });
    assert.equal(confirmed.status, 200);
    const body = JSON.parse(confirmed.text);
    assert.equal(body.ok, true);
    assert.equal(body.now.transport, 'headscale-mesh');
    assert.equal(body.now.source, 'ronin-os-android-companion');
    assert.equal(runs.length, 1);
    assert.equal(runs[0].humanGate.token, makeArsenalHumanGate({ source: 'mobile-manual' }).token);
    assert.equal(runs[0].humanGate.intake, 'manual');
    assert.equal(body.results.find((r) => r.macId === 'mac-local').ok, true);
    assert.equal(body.results.find((r) => r.macId === 'mac-b').ok, false);
  } finally {
    await companion.stop();
    fs.rmSync(state, { recursive: true, force: true });
  }
});
