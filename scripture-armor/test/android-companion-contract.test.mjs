// Android companion contract: two independent Mac nodes, LAN pairing, CA download,
// field upload, and the boxed-analyzer human gate.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { createCompanion } from '../../lib/phone-companion.mjs';

const UA = 'ScriptureArmorCompanion/1.0 (Linux; Android 15; Pixel)';

function request(mod, port, { method = 'GET', path: pathname = '/', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = mod.request({ hostname: '127.0.0.1', port, path: pathname, method, headers, rejectUnauthorized: false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, buf: Buffer.concat(chunks), text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function startNode(name) {
  const state = fs.mkdtempSync(path.join(os.tmpdir(), `armor-android-${name}-`));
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
        return { ran: toolIds.length, boxedOnly: true };
      },
    },
  });
  const started = await companion.start();
  return {
    name,
    state,
    companion,
    runs,
    appPort: Number(new URL(started.app).port),
    setupPort: Number(new URL(started.setup).port),
  };
}

test('Android companion can hold two independent Mac sessions and honor the human gate', async () => {
  const studio = await startNode('studio');
  const laptop = await startNode('laptop');
  try {
    for (const node of [studio, laptop]) {
      const pem = await request(http, node.setupPort, { path: '/ronin-ca.pem', headers: { 'user-agent': UA } });
      assert.equal(pem.status, 200);
      assert.match(pem.text, /BEGIN CERTIFICATE/);
      const ping = await request(https, node.appPort, { path: '/ping', headers: { 'user-agent': UA } });
      assert.equal(ping.status, 200);
    }

    const cookies = {};
    for (const node of [studio, laptop]) {
      const link = node.companion.pairLink({ fresh: true });
      const paired = await request(https, node.appPort, {
        method: 'POST',
        path: '/pair-code',
        headers: { 'content-type': 'application/json', 'user-agent': UA },
        body: JSON.stringify({ code: link.code }),
      });
      assert.equal(paired.status, 200);
      cookies[node.name] = String(paired.headers['set-cookie'] || '').split(';')[0];
      assert.match(cookies[node.name], /^km=/);
      const fam = JSON.parse((await request(https, node.appPort, { path: '/family', headers: { cookie: cookies[node.name], 'user-agent': UA } })).text);
      assert.equal(fam.me.kind, 'android');
    }
    assert.notEqual(cookies.studio, cookies.laptop);

    const jpeg = Buffer.from('/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAAAAQIDBAUGBwgJCgcRAAAP/1Q=', 'base64');
    for (const node of [studio, laptop]) {
      const up = await request(https, node.appPort, {
        method: 'POST',
        path: '/field/upload?name=pixel-field.jpg',
        headers: { cookie: cookies[node.name], 'content-type': 'image/jpeg', 'user-agent': UA },
        body: jpeg,
      });
      assert.equal(up.status, 200);
      assert.equal(JSON.parse(up.text).ok, true);
    }

    const refused = await request(https, studio.appPort, {
      method: 'POST',
      path: '/arsenal/run',
      headers: { cookie: cookies.studio, 'content-type': 'application/json', 'user-agent': UA },
      body: JSON.stringify({ macIds: ['mac-local'], toolIds: ['colosseum-a-004'] }),
    });
    assert.equal(refused.status, 403);
    assert.equal(studio.runs.length, 0);

    for (const node of [studio, laptop]) {
      const boxed = JSON.parse((await request(https, node.appPort, { path: '/arsenal/boxed', headers: { cookie: cookies[node.name], 'user-agent': UA } })).text);
      assert.equal(boxed.ok, true);
      const ran = await request(https, node.appPort, {
        method: 'POST',
        path: '/arsenal/run',
        headers: { cookie: cookies[node.name], 'content-type': 'application/json', 'user-agent': UA },
        body: JSON.stringify({
          macIds: ['mac-local'],
          toolIds: ['colosseum-a-004'],
          confirmed: true,
          arsenalConfirm: 'RUN_ARSENAL_PASS',
          humanIntake: 'manual',
          intakeSource: 'mobile-manual',
        }),
      });
      assert.equal(ran.status, 200);
      assert.equal(JSON.parse(ran.text).ok, true);
      assert.equal(node.runs.length, 1);
      assert.equal(node.runs[0].humanGate.token, 'RUN_ARSENAL_PASS');
      assert.equal(node.runs[0].humanGate.intake, 'manual');
    }
  } finally {
    await studio.companion.stop();
    await laptop.companion.stop();
    fs.rmSync(studio.state, { recursive: true, force: true });
    fs.rmSync(laptop.state, { recursive: true, force: true });
  }
});
