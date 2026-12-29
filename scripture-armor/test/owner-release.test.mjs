import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { DOWNLOAD_URL, localBuild, look, PINNED, publish, signRecord, untried, updateKey } from '../mac/release.mjs';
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
function tinyRuntime(dir, name, top, files) {
  const src = tmp();
  for (const [rel, body] of Object.entries(files)) { const p = path.join(src, top, rel); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, body); }
  const archive = path.join(dir, `${name}.tar.gz`), r = spawnSync('tar', ['-czf', archive, '-C', src, top], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  return { archive, sha256: crypto.createHash('sha256').update(fs.readFileSync(archive)).digest('hex') };
}
test('the app is built on this Mac from the fixed inputs, with no GitHub Mac runner', () => {
  const work = tmp(), src = tmp(), ran = [], envs = [], stamps = {}, said = [];
  const ghidra = tinyRuntime(src, 'ghidra', 'ghidra', { 'Ghidra/application.properties': 'application.version=12.2\n' });
  const jdk = tinyRuntime(src, 'jdk', 'jdk', { 'Contents/Home/bin/java': 'jdk' });
  const node = tinyRuntime(src, 'node', 'node-v26.15.1-darwin-arm64', { 'bin/node': 'node' });
  const pinned = [
    { name: 'ghidra', url: 'https://example.test/ghidra', sha256: ghidra.sha256 },
    { name: 'jdk', url: 'https://example.test/jdk', sha256: jdk.sha256 },
    { name: 'node', url: 'https://example.test/node', sha256: node.sha256, strip: 1 },
  ];
  const byUrl = { 'https://example.test/ghidra': ghidra.archive, 'https://example.test/jdk': jdk.archive, 'https://example.test/node': node.archive };
  const run = (cmd, args, opt = {}) => {
    ran.push([cmd, ...args].join(' '));
    if (cmd.endsWith('/gh')) throw new Error('GitHub CLI must not be used to build');
    if (cmd.endsWith('/curl')) { fs.copyFileSync(byUrl[args.at(-1)], args[args.indexOf('-o') + 1]); return { ok: true, out: '', err: '' }; }
    if (cmd.endsWith('/tar')) { const r = spawnSync('tar', args, { encoding: 'utf8' }); return { ok: r.status === 0, out: r.stdout ?? '', err: r.stderr ?? '' }; }
    if (args.includes('--prune-prepruned-ghidra')) {
      stamps.ghidra = fs.existsSync(path.join(args.at(-1), 'Ghidra', 'application.properties'));
      return { ok: true, out: 'pruned', err: '' };
    }
    if (cmd.endsWith('/sh')) {
      envs.push(opt.env);
      const out = args.at(-1), att = opt.env.SCRIPTURE_ATTESTATION_OUT;
      fs.mkdirSync(path.join(out, 'Contents'), { recursive: true }); fs.writeFileSync(path.join(out, 'Contents', 'Info.plist'), 'plist');
      fs.writeFileSync(att, '{"files":[]}');
      return { ok: true, out: '', err: '' };
    }
    throw new Error(`unexpected command: ${cmd} ${args.join(' ')}`);
  };
  const got = localBuild(work, { env: { ...process.env, SCRIPTURE_SIGN_IDENTITY: 'must not leak', SCRIPTURE_BUILD_ATTESTATION: 'must not leak' }, run, print: (t) => said.push(t), pinned });
  const home = path.join(work, 'runtimes');
  assert.deepEqual(got, { app: path.join(work, 'dmg', 'Scripture Armor.app'), attestation: path.join(work, 'build-attestation.json') });
  assert.deepEqual(envs.map((e) => [e.SCRIPTURE_GHIDRA_HOME, e.SCRIPTURE_JDK_HOME, e.SCRIPTURE_NODE_HOME, e.SCRIPTURE_PREPRUNED_GHIDRA, e.SCRIPTURE_ATTESTATION_OUT, e.SCRIPTURE_SIGN_IDENTITY, e.SCRIPTURE_BUILD_ATTESTATION]), [[path.join(home, 'ghidra'), path.join(home, 'jdk'), path.join(home, 'node'), '1', got.attestation, undefined, undefined]]);
  assert.equal(stamps.ghidra, true);
  assert.equal(fs.existsSync(path.join(home, 'ghidra', 'Ghidra', 'application.properties')), true);
  assert.equal(fs.existsSync(path.join(home, 'ghidra', 'ghidra')), false, 'Ghidra is not unpacked one folder too deep');
  assert.equal(fs.existsSync(path.join(home, 'node', 'bin', 'node')), true, 'curl and tar failed');
  assert.ok(ran.some((c) => c.includes('--prune-prepruned-ghidra')));
  assert.ok(ran.some((c) => c.includes('build-native-app.sh')));
  assert.match(said.join('\n'), /building the app on this Mac/);
});
test('a fixed input with the wrong content stops the build', () => {
  const work = tmp(), src = tmp(), bad = tinyRuntime(src, 'ghidra', 'ghidra', { x: 'wrong' });
  const run = (cmd, args) => { if (cmd.endsWith('/curl')) { fs.copyFileSync(bad.archive, args[args.indexOf('-o') + 1]); return { ok: true, out: '', err: '' }; } return { ok: true, out: '', err: '' }; };
  assert.throws(() => localBuild(work, { run, print: () => {}, pinned: [{ name: 'ghidra', url: 'https://example.test/ghidra', sha256: '0'.repeat(64) }] }), /not the fixed one/);
});
test('the fixed inputs match the workflow pins, and the release never asks GitHub for a Mac', () => {
  const w = read('.github/workflows/build-armor-macos-app.yml');
  assert.equal(PINNED.length, 3);
  for (const r of PINNED) {
    assert.ok(w.includes(r.sha256), `sha256 of ${r.name}`);
    assert.ok(w.includes(r.url.replace('https://api.github.com/', '')), `address of ${r.name}`);
  }
  const src = read('scripture-armor/mac/release.mjs');
  assert.doesNotMatch(src, /cloudBuild|gh\('workflow'|gh\('run'|scripture-armor-cloud-app/);
  assert.match(src, /localBuild\(/);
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
  const swift = at({ 'xcrun --find swiftc': no }); assert.equal(swift.length, 1); assert.match(swift[0], /swiftc/); assert.match(swift[0], /xcode-select --install/);
  const curl = at({ 'curl --version': no }); assert.equal(curl.length, 1); assert.match(curl[0], /curl/);
  const tar = at({ 'tar --version': no }); assert.equal(tar.length, 1); assert.match(tar[0], /tar/);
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
