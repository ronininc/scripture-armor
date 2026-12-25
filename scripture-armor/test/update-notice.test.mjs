import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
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
