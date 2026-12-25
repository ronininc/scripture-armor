import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DOWNLOAD_URL, look, publish, signRecord, updateKey } from '../mac/release.mjs';
import { checkForUpdates, stageUpdate } from '../updater.mjs';
const ROOT = path.resolve(new URL('../..', import.meta.url).pathname), read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519'), pem = publicKey.export({ type: 'spki', format: 'pem' });
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'rel-')), V = JSON.parse(read('scripture-armor/package.json')).version;

test('one version everywhere, with its notes, and higher than anything already out', () => {
  assert.equal((read('scripture-armor/mac/build-native-app.sh').match(new RegExp(`<string>${V.replaceAll('.', '\\.')}</string>`, 'g')) ?? []).length, 2);
  assert.ok(read('scripture-armor/build-standalone.mjs').includes(`version: '${V}'`)); assert.ok(read(`docs/releases/${V}.md`).length > 50);
});
test('GitHub’s build hands over the record that signing needs', () => {
  const w = read('.github/workflows/build-armor-macos-app.yml'); assert.match(w, /SCRIPTURE_ATTESTATION_OUT: /); assert.match(w, /armor-cloud-output\/build-attestation\.json\n/); assert.match(w, /--verify-allowlist/);
  assert.match(read('scripture-armor/mac/build-native-app.sh'), /cp "\$USED_ATTESTATION" "\$SCRIPTURE_ATTESTATION_OUT"/);
});
test('a record made here is taken by an installed copy, which then gets exactly that file', async () => {
  const dmg = Buffer.from('the new app'), r = signRecord({ version: '9.0.0', sha256: crypto.createHash('sha256').update(dmg).digest('hex'), size: dmg.length }, privateKey);
  const seen = await checkForUpdates({ currentVersion: '1.3.0', latestUrl: 'x', pinnedPublicKeyPem: pem, fetchFn: async () => Response.json(r) }); assert.equal(seen.status, 'update-available');
  assert.equal((await stageUpdate({ latest: seen.latest, stagingDir: tmp(), fetchFn: async (u) => { assert.equal(u, DOWNLOAD_URL); return new Response(dmg); } })).status, 'staged');
});
test('only the key installed copies trust is accepted, and only when it is private', () => {
  const f = path.join(tmp(), 'k.pem'); fs.writeFileSync(f, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  assert.ok(updateKey(f, pem).key); assert.match(updateKey(f).problem, /not the key/); fs.chmodSync(f, 0o644); assert.match(updateKey(f, pem).problem, /chmod 600/);
  assert.match(updateKey('').problem, /not set/); assert.match(updateKey(f + 'x', pem).problem, /no key/);
});
test('check names what is missing, in plain words, and passes when all is there', () => {
  const run = (over = {}) => (cmd, args) => { const k = [path.basename(cmd), ...args].join(' '); for (const [m, r] of Object.entries(over)) if (k.includes(m)) return r; return { ok: true, err: '', out: k.includes('releases/latest') ? 'v1.3.0' : k.includes('find-identity') ? '1) ABC "Developer ID Application: Someone (W9DZM3W6QC)"' : 'abc' }; };
  const at = (over, more = {}) => look({ platform: 'darwin', run: run(over), v: '1.4.0', key: { key: privateKey }, freeGb: 50, env: {}, ...more }).problems;
  assert.deepEqual(at({}), []);
  const no = { ok: false, out: '', err: '' };
  assert.match(at({ 'releases/latest': { ok: true, out: 'v1.4.0' } })[0], /already published/); assert.match(at({ 'find-identity': { ok: true, out: '' } })[0], /certificate/); assert.match(at({ notarytool: no })[0], /ronin-notary/);
  assert.match(at({ 'diff --quiet': no })[0], /not committed/); assert.match(at({ 'is-ancestor': no })[0], /not on main/); assert.match(at({}, { platform: 'linux' })[0], /Mac/); assert.match(at({}, { freeGb: 1 })[0], /space/);
});
function packed(change = (r) => r) {
  const dir = tmp(), f = { dir, dmg: path.join(dir, 'Scripture-Armor-1.4.0.dmg'), latest: path.join(dir, 'latest.json'), state: path.join(dir, 'release.json') }; fs.writeFileSync(f.dmg, 'dmg');
  fs.writeFileSync(f.latest, JSON.stringify(change(signRecord({ version: '1.4.0', sha256: crypto.createHash('sha256').update('dmg').digest('hex'), size: 3 }, privateKey)))); fs.writeFileSync(f.state, JSON.stringify({ commit: 'c', tag: 'v1.4.0' })); return f;
}
const go = (f, { ask = () => true, asset = (x) => x } = {}) => { const ran = [], said = []; let error = null, code; const run = (c, a) => { ran.push(a.join(' ')); return { ok: true, err: '', out: a[1] === 'view' ? JSON.stringify({ assets: [f.dmg, f.latest].map((p) => asset({ name: path.basename(p), size: fs.statSync(p).size })) }) : '' }; }; try { code = publish({ run, ask, v: '1.4.0', f, publicPem: pem, print: (t) => said.push(t) }); } catch (e) { error = e.message; } return { ran, said, code, error }; };
test('publishing uploads a draft, checks it, and only then makes it public', () => {
  const r = go(packed()); assert.equal(r.code, 0); assert.match(r.ran[0], /release create v1\.4\.0 .*--target c --draft/); assert.match(r.ran.at(-1), /release edit v1\.4\.0 .*--draft=false --latest/);
});
test('a record installed copies would refuse is never published', () => {
  for (const change of [(r) => ({ ...r, size: 4 }), (r) => ({ ...r, sha256: 'a'.repeat(64) }), (r) => ({ ...r, version: '1.5.0' }), (r) => ({ ...r, signature: Buffer.alloc(64).toString('base64') })]) { const r = go(packed(change)); assert.equal(r.code, 1); assert.deepEqual(r.ran, []); }
});
test('any “no”, or a file that did not arrive whole, leaves nothing public', () => {
  for (let stop = 0; stop < 3; stop++) { let n = 0; const r = go(packed(), { ask: () => n++ !== stop }); assert.equal(r.code, 1); assert.deepEqual(r.ran, []); }
  const r = go(packed(), { asset: (a) => ({ ...a, size: a.size + 1 }) }); assert.match(r.error, /still a draft/); assert.equal(r.ran.some((x) => x.includes('--draft=false')), false);
});
