import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { canonicalManifest, checkForUpdates, stageUpdate } from '../updater.mjs';
test('Armor notices an update by itself and says so on the page, and only tells', async () => {
  process.env.SCRIPTURE_ARMOR_VERSION = '1.4.0';
  const { createArmorDashboard } = await import('../dashboard.mjs'); const dir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'upd-')), 'vault'); const asked = [];
  const server = createArmorDashboard({ sessionStore: null, identityDir: dir, homeDir: path.dirname(dir), updateCheckDelayMs: 1, fetchImpl: async () => Response.json({}, { status: 401 }), checkForUpdates: async (o) => { asked.push(o.currentVersion); return { status: 'update-available', latest: { version: '1.5.0' } }; } });
  await new Promise((r) => server.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + server.address().port;
  try {
    const html = await (await fetch(base)).text(), token = /const TOKEN="([^"]+)"/.exec(html)[1]; assert.match(html, /id="updateReady"[^>]* hidden/);
    let s; for (let i = 0; i < 50 && !s?.updateReady; i++) { await new Promise((r) => setTimeout(r, 20)); s = await (await fetch(base + '/api/status', { headers: { 'x-scripture-armor-token': token } })).json(); }
    assert.equal(s.updateReady, '1.5.0'); assert.deepEqual(asked, ['1.4.0']); assert.equal(fs.existsSync(path.join(dir, 'update-staging')), false);
  } finally { await new Promise((r) => { server.close(r); server.closeAllConnections?.(); }); }
});
test('when the site refuses, the same signed update comes from GitHub, and nothing else is accepted there', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519'), dmg = Buffer.from('the new app'), dir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'upd-'));
  const record = { version: '1.5.0', url: 'https://ronininc.org/download/scripture-armor?platform=mac', sha256: crypto.createHash('sha256').update(dmg).digest('hex'), size: dmg.length };
  record.signature = crypto.sign(null, Buffer.from(canonicalManifest(record)), privateKey).toString('base64');
  const releases = 'https://github.com/ronininc/scripture-armor/releases/', files = { [releases + 'latest/download/latest.json']: () => Response.json(record), [releases + 'download/v1.5.0/Scripture-Armor-1.5.0.dmg']: () => new Response(dmg) };
  const web = (github) => async (url) => (new URL(url).hostname === 'ronininc.org' ? new Response('Just a moment...', { status: 403 }) : github[url]?.() ?? new Response('', { status: 404 }));
  const check = (fetchFn) => checkForUpdates({ currentVersion: '1.4.1', latestUrl: 'https://ronininc.org/armor/latest.json', pinnedPublicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }), fetchFn });
  const seen = await check(web(files)); assert.equal(seen.status, 'update-available');
  const staged = await stageUpdate({ latest: seen.latest, stagingDir: dir(), fetchFn: web(files) }); assert.equal(staged.status, 'staged'); assert.deepEqual(fs.readFileSync(staged.path), dmg);
  const forged = Object.fromEntries(Object.keys(files).map((url) => [url, () => (url.endsWith('.json') ? Response.json({ ...record, version: '1.6.0' }) : new Response('another app'))]));
  assert.equal((await check(web(forged))).status, 'signature-invalid');
  const where = dir(); assert.notEqual((await stageUpdate({ latest: seen.latest, stagingDir: where, fetchFn: web(forged) })).status, 'staged'); assert.deepEqual(fs.readdirSync(where), []);
  assert.deepEqual(await check(web({})), { status: 'fetch-failed', error: 'latest.json fetch failed HTTP 403' }, 'the site is named when neither answers');
  const asked = []; await check(async (url) => { asked.push(url); return Response.json(record); }); assert.deepEqual(asked, ['https://ronininc.org/armor/latest.json'], 'GitHub is only asked when the site did not answer');
});
