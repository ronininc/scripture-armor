import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { cloudBuild, DOWNLOAD_URL, look, publish, signRecord, untried, updateKey } from '../mac/release.mjs';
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
test('when no Mac comes at GitHub, the release asks again soon, for another kind, and never takes a build that failed', () => {
  const w = read('.github/workflows/build-armor-macos-app.yml'), offered = [...w.matchAll(/^ {10}- (macos-\d+)$/gm)].map((m) => m[1]);
  const at = (...ends) => {
    const asked = [], said = [], runs = [], cancelled = []; let error = null, got = null, slept = 0;
    const out = (x) => ({ ok: true, err: '', out: typeof x === 'string' ? x : JSON.stringify(x) }), end = () => ends[asked.length - 1], run = (cmd, a) => {
      const k = a.join(' ');
      if (cmd.endsWith('sleep')) { slept += Number(k); return out(''); }
      if (k.startsWith('workflow run')) { asked.push(/-f machine=(\S+)/.exec(k)?.[1]); runs.unshift({ id: asked.length, status: 'queued', conclusion: null }); return out(''); }
      if (k.includes('/runs?head_sha=c1&')) return out({ workflow_runs: runs });
      if (/\/runs\/\d+\/jobs/.test(k)) return out({ jobs: end() === 'no machine' ? [{ status: runs[0].status, runner_name: '' }] : end() === 'slow start' && slept < 20 ? [] : [{ status: 'in_progress', runner_name: 'GitHub Actions 7' }] });
      if (k.startsWith('run cancel')) { cancelled.push(Number(a[2])); Object.assign(runs.find((r) => r.id === Number(a[2])), { status: 'completed', conclusion: 'cancelled' }); return out(''); }
      if (k.startsWith('run watch')) { const good = end() !== 'broken'; Object.assign(runs[0], { status: 'completed', conclusion: good ? 'success' : 'failure' }); return { ok: good, out: '', err: '' }; }
      if (k.startsWith('run download')) got = k; return out('');
    };
    try { cloudBuild('c1', '/tmp/x', run, (l) => said.push(l)); } catch (e) { error = e.message; } return { asked, said: said.join('\n'), error, got, cancelled, slept };
  };
  const first = at('built'); assert.equal(first.asked.length, 1); assert.match(first.got, /run download 1 .*scripture-armor-cloud-app-c1/); assert.ok(first.slept < 30); assert.equal(at('slow start').asked.length, 1);
  const second = at('no machine', 'built'); assert.equal(second.error, null); assert.match(second.got, /run download 2 /); assert.match(second.said, /no Mac/i); assert.deepEqual(second.cancelled, [1], 'the one that hangs is given up'); assert.ok(second.slept <= 240, `${second.slept} s`); assert.notEqual(second.asked[0], second.asked[1]);
  const none = at(...Array(9).fill('no machine')); assert.match(none.error, /no Mac/i); assert.equal(none.got, null); assert.ok(none.asked.length >= 4 && none.asked.length <= 6); assert.deepEqual([...new Set(none.asked)].sort(), [...offered].sort(), 'both kinds the workflow offers'); assert.equal(none.cancelled.length, none.asked.length);
  const broken = at('broken', 'built'); assert.equal(broken.asked.length, 1, 'a real failure is not tried again'); assert.match(broken.error, /build failed/); assert.equal(broken.got, null);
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
const go = async (f, { ask = () => true, asset = (x) => x, missing = null } = {}) => { const ran = [], said = []; let error = null, code; const run = (c, a) => { ran.push(a.join(' ')); return { ok: true, err: '', out: a[1] === 'view' ? JSON.stringify({ assets: [f.dmg, f.latest].map((p) => asset({ name: path.basename(p), size: fs.statSync(p).size })) }) : '' }; }; try { code = await publish({ run, ask, v: '1.4.0', f, publicPem: pem, print: (t) => said.push(t), tried: async () => missing }); } catch (e) { error = e.message; } return { ran, said, code, error }; };
test('publishing uploads a draft, checks it, and only then makes it public', async () => {
  const r = await go(packed()); assert.equal(r.code, 0); assert.match(r.ran[0], /release create v1\.4\.0 .*--target c --draft/); assert.match(r.ran.at(-1), /release edit v1\.4\.0 .*--draft=false --latest/);
});
test('a record installed copies would refuse is never published', async () => {
  for (const change of [(r) => ({ ...r, size: 4 }), (r) => ({ ...r, sha256: 'a'.repeat(64) }), (r) => ({ ...r, version: '1.5.0' }), (r) => ({ ...r, signature: Buffer.alloc(64).toString('base64') })]) { const r = await go(packed(change)); assert.equal(r.code, 1); assert.deepEqual(r.ran, []); }
});
test('a “no”, or a file that did not arrive whole, leaves nothing public', async () => {
  const no = await go(packed(), { ask: () => false }); assert.equal(no.code, 1); assert.deepEqual(no.ran, []);
  const r = await go(packed(), { asset: (a) => ({ ...a, size: a.size + 1 }) }); assert.match(r.error, /still a draft/); assert.equal(r.ran.some((x) => x.includes('--draft=false')), false);
});
test('nothing is published until the new version is open on this Mac, signed in, and listing apps', async () => {
  const log = path.join(tmp(), 'service.log'), app = ({ v = '1.4.0', activated = true, apps = [{}] } = {}) => async (url, { headers } = {}) => {
    if (url === 'http://127.0.0.1:5000/') return new Response(`INSTALLER V${v} <script>const TOKEN="t";</script>`);
    assert.equal(headers['x-scripture-armor-token'], 't');
    return Response.json({ 'http://127.0.0.1:5000/api/status': { activated }, 'http://127.0.0.1:5000/api/permissions': { permissions: { apps } } }[url]);
  };
  assert.match(await untried('1.4.0', { log, get: app() }), /not open/, 'it was never opened');
  fs.writeFileSync(log, 'Scripture Armor UI: http://127.0.0.1:5000/\n');
  assert.equal(await untried('1.4.0', { log, get: app() }), null);
  assert.match(await untried('1.4.0', { log, get: app({ v: '1.3.0' }) }), /not open/, 'the old one is open');
  assert.match(await untried('1.4.0', { log, get: async () => { throw Error('refused'); } }), /not open/, 'it was closed again');
  assert.match(await untried('1.4.0', { log, get: app({ activated: false }) }), /signed in/); assert.match(await untried('1.4.0', { log, get: app({ apps: [] }) }), /PERMISSIONS/);
  const asked = [], r = await go(packed(), { missing: 'It is not open.', ask: (q) => asked.push(q) }); assert.equal(r.code, 1); assert.deepEqual([r.ran, asked], [[], []]); assert.match(r.said.join(), /It is not open/);
});
