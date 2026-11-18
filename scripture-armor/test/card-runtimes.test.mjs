// Card runtimes (2026-11-17): each OS/arch selects ITS verified Node/Python under runtimes/<kind>/<os>-<arch>, or refuses
// with the exact reason; never the host's Node/Python, never Homebrew. Fixture runtimes are inert or TEST wrappers and
// the owner key here is a TEST key generated in memory — the real gate state (nothing admitted) is checked separately.
//   node --test test/card-runtimes.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, { generateKeyPairSync, sign } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync, execFileSync } from 'node:child_process';
import { assemble, keygen, stageRuntimes, runtimeRows, RUNTIME_PLATFORMS } from '../card/card-manifest.mjs';
import { ADMISSION_SCHEMA, INVENTORY_SCHEMA, canonicalJson, readGateState, INVENTORY_FILE } from '../lb-supply-gate.mjs';

const darwin = process.platform === 'darwin';
const skip = !darwin && 'the card fixtures here use the darwin package kind and sandbox-exec';
const T = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'card-rt-')));
const keys = keygen(path.join(T, 'keys'));
const host = `${process.platform === 'win32' ? 'windows' : process.platform}-${process.arch}`;
const gateHost = host.replace(/^windows-/, 'win-');
const pkg = path.join(T, 'pkg.dmg'); fs.writeFileSync(pkg, crypto.randomBytes(4096));
const inspect = () => ({ version: '1.2.4', features: ['session-runtime-dir'], hostLibs: [], portable: true });
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const start = (dir, args, env = {}) => { const r = spawnSync('sh', [path.join(dir, 'start'), ...args], { encoding: 'utf8', env: { ...process.env, ...env }, timeout: 120000 }); return { code: r.status, out: `${r.stdout}${r.stderr}` }; };

/** A gated-looking archive + an inventory where it is ADMITTED under a TEST owner key. */
function admittedFixture(name, files, { tool, top }) {
  const src = path.join(T, `src-${name}`); fs.mkdirSync(path.join(src, top), { recursive: true });
  for (const [rel, f] of Object.entries(files)) {
    const p = path.join(src, top, rel); fs.mkdirSync(path.dirname(p), { recursive: true });
    if (f.link) fs.symlinkSync(f.link, p); else fs.writeFileSync(p, f.text, { mode: f.mode ?? 0o644 });
  }
  const archive = path.join(T, `${name}.tar.gz`);
  execFileSync('/usr/bin/tar', ['-czf', archive, '-C', src, top]);
  const art = sha(fs.readFileSync(archive));
  const scans = [{ path: `(archive) ${name}.tar.gz`, sha256: art, scan: { verdict: 'not-applicable' } },
    ...Object.entries(files).filter(([, f]) => !f.link).map(([rel, f]) => ({ path: `${top}/${rel}`, sha256: sha(f.text), scan: { verdict: 'pass' } }))];
  const lic = Object.entries(files).find(([r]) => /LICENSE/.test(r));
  return { archive, art, rec: (owner) => {
    const evidence = [{ path: lic[0], sha256: sha(lic[1].text) }];
    const body = { schema: ADMISSION_SCHEMA, tool, platform: gateHost, artifact_sha256: art, licence_decision: 'yes', licence_evidence_sha256: evidence.map((e) => e.sha256), acknowledged_by: 'TEST OWNER (fixture)', acknowledged_at: '2026-11-17T00:00:00Z', statement: 'TEST fixture admission' };
    return { tool, version: tool === 'node' ? '26.13.1' : '3.15.2+20261110', platform: gateHost, origin: { sha256: art, file: `${name}.tar.gz` }, checksum: { status: 'verified' }, signatures: [{ kind: 'test', status: 'verified' }], extraction: { problems: [] },
      scans, gate: { status: 'admitted' }, licence: { redistribution: 'yes', evidence }, admission: { ...body, signature: sign(null, Buffer.from(canonicalJson(body)), owner.privateKey).toString('base64') } };
  } };
}
const owner = generateKeyPairSync('ed25519'); // TEST owner key, in-memory only
const ownerPem = owner.publicKey.export({ type: 'spki', format: 'pem' });
// TEST wrapper standing in for an admitted Node: it exists only to exercise the card's verifier-bootstrap LOGIC on this
// host; it is not portable and is never a release artifact (the real runtime is blocked on the owner key).
const nodeWrapper = `#!/bin/sh\nexec "${process.execPath}" "$@"\n`;
const nodeFx = admittedFixture('node-fixture', { 'bin/node': { text: nodeWrapper, mode: 0o755 }, LICENSE: { text: 'Node.js is licensed for use as follows: (TEST fixture)\n' } }, { tool: 'node', top: `node-v26.13.1-${gateHost}` });
const pyFx = admittedFixture('python-fixture', { 'bin/python3.15': { text: '#!/bin/sh\necho inert TEST python\n', mode: 0o755 }, 'bin/python3': { link: 'python3.15' }, 'lib/python3.15/os.py': { text: '# inert\n' }, 'LICENSE.txt': { text: 'PSF LICENSE (TEST fixture)\n' } }, { tool: 'python-runtime', top: 'python' });
const fxInventory = { schema: INVENTORY_SCHEMA, tools: { node: { [gateHost]: nodeFx.rec(owner) }, 'python-runtime': { [gateHost]: pyFx.rec(owner) } } };

let n = 0;
async function card({ runtimes = [], inventory = fxInventory, ownerKeyPem = ownerPem } = {}) {
  const out = path.join(T, `card${++n}`, 'ScriptureArmor'); fs.mkdirSync(out, { recursive: true });
  const stagedRuntimes = await stageRuntimes(out, runtimes, { inventory, ownerKeyPem });
  assemble({ out, keyFile: keys.priv, packages: [`${host}=${pkg}`], inspect, cardId: `card-rt${n}`, stagedRuntimes, inventory, ownerKeyPem });
  return out;
}

test('the real gate state: every runtime row is quarantined-awaiting-ack or not-built, with reasons; none can be staged', async () => {
  const inv = readGateState(INVENTORY_FILE);
  const rows = runtimeRows({ inventory: inv, ownerKeyPem: null });
  assert.equal(rows.length, 2 * RUNTIME_PLATFORMS.length);
  for (const r of rows) {
    assert.ok(['quarantined-awaiting-ack', 'not-built'].includes(r.status), `${r.id}: ${r.status}`);
    assert.ok(r.reason.length > 20 && r.needs.length > 10, r.id);
  }
  const q = rows.find((r) => r.id === 'runtime:node:darwin-arm64');
  assert.equal(q.status, 'quarantined-awaiting-ack'); assert.match(q.reason, /QUARANTINED by the supply-chain gate.*no owner key exists/); assert.match(q.needs, /owner-ack\.mjs: draft-ack --tool node --platform darwin-arm64.*draft-admission/);
  assert.equal(rows.find((r) => r.id === 'runtime:node:windows-arm64').status, 'not-built');
  const out = path.join(T, 'refuse', 'ScriptureArmor'); fs.mkdirSync(out, { recursive: true });
  await assert.rejects(stageRuntimes(out, [`node:darwin-arm64=${nodeFx.archive}`], { inventory: inv, ownerKeyPem: null }), /refusing to put node:darwin-arm64 on the card: quarantined-awaiting-ack/);
  assert.equal(fs.existsSync(path.join(out, 'runtimes')), false, 'nothing quarantined is copied onto a card');
});

test('today\'s card: ./start runtimes refuses with the exact gate reason and never uses host Node/Python/Homebrew', { skip }, async () => {
  const c = await card({ inventory: readGateState(INVENTORY_FILE), ownerKeyPem: null });
  const r = start(c, ['runtimes']);
  assert.equal(r.code, 67, r.out);
  assert.match(r.out, new RegExp(`runtime node for ${host}: "(quarantined-awaiting-ack|not-built)"`));
  assert.match(r.out, /It never falls back to a Node or Python installed on this host, or to Homebrew/);
  assert.match(r.out, /no verified Node runtime .* Armor will not use the host's Node or Homebrew/);
  assert.doesNotMatch(r.out, /\/opt\/homebrew\/bin\/(node|python)|\/usr\/bin\/python/);
});

test('an admitted runtime pair is selected for exactly this host and every file is sha256-verified; symlinks are stored as bytes (FAT32)', { skip }, async () => {
  const c = await card({ runtimes: [`node:${host}=${nodeFx.archive}`, `python:${host}=${pyFx.archive}`] });
  const r = start(c, ['runtimes']);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, new RegExp(`runtime node: runtimes/node/${host}/bin/node \\(26\\.13\\.1\\), all 2 files sha256-verified`));
  assert.match(r.out, new RegExp(`runtime python: runtimes/python/${host}/bin/python3 \\(3\\.15\\.2\\+20261110\\), all 4 files sha256-verified`));
  const py = path.join(c, 'runtimes/python', host, 'bin/python3');
  assert.equal(fs.lstatSync(py).isSymbolicLink(), false, 'no symlinks on the card');
  const m = JSON.parse(fs.readFileSync(path.join(c, 'manifest.json'), 'utf8'));
  const row = m.packages.find((p) => p.id === `runtime:node:${host}`);
  assert.equal(row.status, 'admitted'); assert.equal(row.files, '2'); assert.match(row.sha256, /^[0-9a-f]{64}$/);
  // Other platforms stay quarantined/not-built in the same signed manifest.
  assert.ok(m.packages.filter((p) => p.id?.startsWith('runtime:') && !p.id.endsWith(host)).every((p) => p.status !== 'admitted'));
  // Tampering: a runtime file, the FILES list, and an extra unlisted path.
  fs.appendFileSync(path.join(c, 'runtimes/python', host, 'lib/python3.15/os.py'), 'import evil\n');
  let t = start(c, ['runtimes']); assert.equal(t.code, 72, t.out); assert.match(t.out, /python runtime file changed or damaged: runtimes\/python\/.*os\.py/);
  fs.writeFileSync(path.join(c, 'runtimes/python', host, 'lib/python3.15/os.py'), '# inert\n');
  fs.appendFileSync(path.join(c, 'runtimes/node', host, 'FILES.sha256'), `${'0'.repeat(64)}  ../../escape\n`);
  t = start(c, ['runtimes']); assert.equal(t.code, 72, t.out); assert.match(t.out, /FILES\.sha256 does not match the signed manifest/);
});

test('staging refuses an archive that is not the gated bytes, and an unknown platform', { skip }, async () => {
  const out = path.join(T, 'wrongbytes', 'ScriptureArmor'); fs.mkdirSync(out, { recursive: true });
  const other = path.join(T, 'other.tar.gz'); fs.copyFileSync(pyFx.archive, other); fs.appendFileSync(other, Buffer.alloc(1));
  await assert.rejects(stageRuntimes(out, [`python:${host}=${other}`], { inventory: fxInventory, ownerKeyPem: ownerPem }), /is not the gated artifact/);
  await assert.rejects(stageRuntimes(out, [`node:solaris-sparc=${other}`], { inventory: fxInventory, ownerKeyPem: ownerPem }), /bad --runtime/);
  await assert.rejects(stageRuntimes(out, [`node:${host}=${nodeFx.archive}`], { inventory: fxInventory, ownerKeyPem: null }), /quarantined-awaiting-ack/, 'no owner key => not admitted');
});

test('no Ed25519 openssl (stock macOS LibreSSL): the card\'s pinned admitted Node verifies instead; a swapped runtime or no pin refuses', { skip: skip || (!fs.existsSync('/usr/bin/openssl') && 'needs /usr/bin/openssl') }, async () => {
  const env = { ARMOR_OPENSSL: '/usr/bin/openssl' }; // LibreSSL 3.3.6 on macOS: no Ed25519, so the bootstrap path is taken
  const c = await card({ runtimes: [`node:${host}=${nodeFx.archive}`] });
  assert.match(fs.readFileSync(path.join(c, 'start'), 'utf8'), new RegExp(`PINNED_RUNTIME_VERIFIERS='${host}=[0-9a-f]{64}'`));
  let r = start(c, ['runtimes'], env);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /card runtime verifier: runtimes\/node\/.*Ed25519 self-test passed|manifest signature verified/);
  assert.match(r.out, /manifest signature verified/);
  // A forged manifest is still refused through the bootstrap verifier.
  const mf = path.join(c, 'manifest.json'); const orig = fs.readFileSync(mf);
  fs.writeFileSync(mf, orig.toString().replace('"minTier":"1"', '"minTier":"0"'));
  r = start(c, ['runtimes'], env); assert.equal(r.code, 65, r.out); assert.match(r.out, /signature does NOT verify/);
  fs.writeFileSync(mf, orig);
  // Swap the runtime binary for different bytes: refused before it runs.
  fs.writeFileSync(path.join(c, 'runtimes/node', host, 'bin/node'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  r = start(c, ['runtimes'], env); assert.equal(r.code, 72, r.out); assert.match(r.out, /does not match the sha256 pinned in this entry script/);
  // A card without an admitted runtime: no verifier at all.
  const c2 = await card({});
  r = start(c2, ['runtimes'], env); assert.equal(r.code, 68, r.out);
  assert.match(r.out, new RegExp(`no ADMITTED Node runtime for ${host} was pinned`));
});

test.after(() => fs.rmSync(T, { recursive: true, force: true }));
