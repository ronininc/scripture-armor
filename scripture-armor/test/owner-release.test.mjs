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
// GitHub as the release meets it, with a clock of its own. Each request says after how many seconds a Mac comes (never: Infinity), and how the build ends.
function github({ requests = [], before = [], cancelTakes = 10, away = [], cut = [] } = {}) {
  let t = 0; const asked = [], cancelled = [], said = [], runs = before.map((r, i) => ({ id: 900 + i, commit: 'c1', at: 0, mac: 0, takes: 280, ends: 'success', ...r })), ok = (x = '') => ({ ok: true, err: '', out: typeof x === 'string' ? x : JSON.stringify(x) }), no = (err) => ({ ok: false, out: '', err });
  const at = (r) => { // what a build is doing now
    const end = r.at + r.mac + r.takes, started = t >= r.at + r.mac;
    if (r.stopped !== undefined && t >= r.stopped + cancelTakes) return { status: 'completed', conclusion: 'cancelled', runner: r.stopped >= r.at + r.mac };
    if (started) return { status: t >= end ? 'completed' : 'in_progress', conclusion: t >= end ? r.ends : null, runner: true };
    return t - r.at >= 900 ? { status: 'completed', conclusion: 'cancelled', runner: false } : { status: 'queued', conclusion: null, runner: false };
  };
  const show = (r) => ({ id: r.id, status: at(r).status, conclusion: at(r).conclusion, created_at: new Date(Date.now() + (r.at - t) * 1000).toISOString() }), find = (id) => runs.find((r) => r.id === Number(id));
  const run = (cmd, a) => {
    const k = a.join(' '); let m;
    if (cmd.endsWith('sleep')) { t += Number(k); if (t > 7200) throw new Error('it never ends'); return ok(); }
    if (away.some(([from, to]) => t >= from && t < to)) { t += 1; return no('error connecting to api.github.com'); }
    if (k.startsWith('workflow run')) { const [mac = Infinity, ends = 'success'] = [requests[asked.length]].flat(); asked.push(/-f machine=(\S+)/.exec(k)?.[1]); runs.unshift({ id: asked.length, commit: 'c1', at: t, mac, takes: 280, ends }); return ok(); }
    if ((m = /runs\?head_sha=(\w+)&/.exec(k))) return ok({ workflow_runs: runs.filter((r) => r.commit === m[1]).map(show) });
    if ((m = /\/runs\/(\d+)\/jobs/.exec(k))) { const r = find(m[1]), s = at(r); return ok({ jobs: [{ status: s.status, conclusion: s.conclusion, runner_name: s.runner ? 'GitHub Actions 7' : '' }] }); }
    if ((m = /\/runs\/(\d+)$/.exec(k))) return ok(show(find(m[1])));
    if ((m = /^run cancel (\d+)/.exec(k))) { const r = find(m[1]); if (at(r).status === 'completed') return no('Cannot cancel a workflow run that is completed'); r.stopped = t; cancelled.push(r.id); return ok(); }
    if ((m = /^run watch (\d+)/.exec(k))) { const r = find(m[1]); while (at(r).status !== 'completed') { t += 5; if (t > 7200) throw new Error('it never ends'); if (cut.length && t >= cut[0]) { cut.shift(); return no('connection reset'); } } return at(r).conclusion === 'success' ? ok() : no('failed'); }
    if ((m = /^run download (\d+)/.exec(k))) { const r = find(m[1]); got = r.id; return Date.now() - Date.parse(show(r).created_at) > 14 * 864e5 ? no('no valid artifacts found to download') : ok(); }
    return no(`unexpected: ${k}`);
  };
  let got = null, error = null; try { cloudBuild('c1', '/tmp/x', run, (l) => said.push(l)); } catch (e) { error = e.message; }
  return { asked, cancelled, said: said.join('\n'), got: error ? null : got, error, seconds: t };
}
test('a build that gets no Mac at GitHub is given up after a minute and asked for again, for the other kind', () => {
  const w = read('.github/workflows/build-armor-macos-app.yml'), offered = [...w.matchAll(/^ {10}- (macos-\d+)$/gm)].map((m) => m[1]).sort(), never = Infinity;
  const first = github({ requests: [5] }); assert.deepEqual([first.asked.length, first.got, first.cancelled], [1, 1, []]); assert.equal(github({ requests: [40] }).asked.length, 1, 'a Mac that comes within the minute is taken');
  const second = github({ requests: [never, 5] }); assert.deepEqual([second.error, second.got, second.cancelled], [null, 2, [1]]); assert.notEqual(second.asked[0], second.asked[1]); assert.ok(second.seconds < 450, `${second.seconds} s`); assert.match(second.said, /no Mac/i);
  const none = github(); assert.equal(none.asked.length, 20); assert.deepEqual([...new Set(none.asked)].sort(), offered, 'both kinds the workflow offers'); assert.equal(none.cancelled.length, 20); assert.match(none.error, /no Mac free/); assert.ok(none.seconds < 1800, `${none.seconds} s`);
});
test('a build that failed on its Mac is neither taken nor tried again', () => {
  const r = github({ requests: [[5, 'failure'], 5] }); assert.deepEqual([r.asked.length, r.got], [1, null]); assert.match(r.error, /build failed/);
});
test('a build that is there already is used: a good one, one on its Mac, not one that waits for ever or whose file is gone', () => {
  const day = 86400, good = github({ before: [{ at: -day }] }); assert.deepEqual([good.asked, good.got, good.seconds], [[], 900, 0]);
  const running = github({ before: [{ at: -200, mac: 60 }, { at: -300, mac: Infinity }] }); assert.deepEqual([running.asked, running.got, running.cancelled], [[], 900, []]); assert.match(running.said, /already/);
  const waiting = github({ requests: [5], before: [{ at: -30, mac: Infinity }] }); assert.deepEqual([waiting.asked.length, waiting.got, waiting.cancelled], [1, 1, [900]]); assert.match(waiting.said, /already[\s\S]*no Mac/i);
  const ended = github({ requests: [5], before: [{ at: -870, mac: Infinity }] }); assert.deepEqual([ended.error, ended.asked.length, ended.got], [null, 1, 1], 'GitHub gave it up itself in the meantime'); assert.ok(ended.seconds < 330, `${ended.seconds} s: nothing is waited for once it has ended`);
  assert.deepEqual(github({ requests: [5], before: [{ at: -600, ends: 'failure' }] }).got, 1, 'one that failed earlier is not taken');
  assert.deepEqual(github({ requests: [5], before: [{ at: -20 * day }] }).got, 1, 'GitHub keeps a build for fourteen days'); assert.deepEqual(github({ requests: [5], before: [{ at: -100, commit: 'c2' }] }).got, 1, 'the build of another commit is not this one');
});
test('a cancel that does not take, and a connection that comes and goes, do not confuse it', () => {
  const stuck = github({ requests: [Infinity, 5], cancelTakes: 1e9 }); assert.deepEqual([stuck.error, stuck.asked.length, stuck.got], [null, 2, 2]);
  const late = github({ requests: [66, 5], cancelTakes: 200 }); assert.deepEqual([late.error, late.got], [null, 2], 'its own cancel is no failed build');
  assert.equal(github({ requests: [5], away: [[4, 40]] }).got, 1); assert.match(github({ requests: [5], away: [[4, 4000]] }).error, /Could not read/);
  const lost = github({ requests: [5], cut: [60, 120] }); assert.deepEqual([lost.error, lost.got, lost.asked.length], [null, 1, 1], 'the build went on');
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
