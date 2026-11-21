// Portable runtimes (2026-11-17): release builds bundle only a gate-ADMITTED official Node, and no bundled Mach-O may
// load libraries from outside /usr/lib, /System or the bundle. Every key here is a TEST key generated in memory.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, { generateKeyPairSync, sign } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { assertAdmittedNodeDist, assertPortableMachO, machoLinkage, gatePlatform } from '../runtime-admission.mjs';
import { ADMISSION_SCHEMA, INVENTORY_SCHEMA, canonicalJson, readGateState, INVENTORY_FILE, packagingAdmission, readOwnerKey } from '../lb-supply-gate.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const HB_NODE = '/opt/homebrew/Cellar/node/26.4.0/bin/node';
const HB_LIB = '/opt/homebrew/Cellar/node/26.4.0/lib/libnode.147.dylib';
const tmp = (p) => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), p)));

test('gate platform ids match the recipes and the card', () => {
  assert.equal(gatePlatform('darwin', 'arm64'), 'darwin-arm64');
  assert.equal(gatePlatform('darwin', 'x64'), 'darwin-x64');
  assert.equal(gatePlatform('linux', 'arm64'), 'linux-arm64');
  assert.equal(gatePlatform('win32', 'x64'), 'win-x64');
  assert.equal(gatePlatform('linux', 'ia32'), null);
  assert.equal(gatePlatform('android', 'arm64'), null);
});

test('Mach-O linkage check REJECTS the Homebrew node (launcher + libnode, 21 /opt/homebrew dylibs each)', { skip: (process.platform !== 'darwin' || !fs.existsSync(HB_NODE) || !fs.existsSync(HB_LIB)) && 'needs macOS with Homebrew node 26.4.0 (the current test-build runtime)' }, () => {
  const d = tmp('armor-macho-hb-');
  try {
    // Laid out exactly as stageBundledNode staged it into the 1.2.4 test bundle: runtime/node/{bin/node,lib/libnode.147.dylib}.
    fs.mkdirSync(path.join(d, 'runtime/node/bin'), { recursive: true }); fs.mkdirSync(path.join(d, 'runtime/node/lib'));
    fs.copyFileSync(HB_NODE, path.join(d, 'runtime/node/bin/node'), fs.constants.COPYFILE_FICLONE);
    fs.copyFileSync(HB_LIB, path.join(d, 'runtime/node/lib/libnode.147.dylib'), fs.constants.COPYFILE_FICLONE);
    const r = machoLinkage(d);
    assert.equal(r.machO, 2);
    const loads = r.violations.map((v) => `${v.file} ${v.load}`);
    for (const f of ['runtime/node/bin/node', 'runtime/node/lib/libnode.147.dylib']) {
      const mine = r.violations.filter((v) => v.file === f);
      assert.equal(mine.length, 21, `${f}: ${mine.length} foreign loads`);
      assert.ok(mine.every((v) => v.load.startsWith('/opt/homebrew/')));
    }
    for (const lib of ['libuv.1.dylib', 'libcrypto.3.dylib', 'libicuuc.78.dylib', 'libsqlite3.dylib']) assert.ok(loads.some((l) => l.endsWith(lib)), lib);
    assert.ok(!loads.some((l) => l.includes('@rpath/libnode')), 'the launcher\'s @rpath libnode resolves inside the bundle (not a violation)');
    assert.throws(() => assertPortableMachO(d), /release refused: 42 Mach-O load\(s\).*\/opt\/homebrew\/opt\/llhttp/s);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('Mach-O linkage check: system-only binaries pass; an @rpath that leaves the bundle or resolves nowhere fails', { skip: process.platform !== 'darwin' && 'macOS only' }, () => {
  const d = tmp('armor-macho-ok-');
  try {
    fs.mkdirSync(path.join(d, 'bin')); fs.copyFileSync('/bin/ls', path.join(d, 'bin/ls'));
    fs.writeFileSync(path.join(d, 'bin/notes.txt'), 'not a Mach-O');
    assert.deepEqual(assertPortableMachO(d).violations, []);
    assert.equal(machoLinkage(d).machO, 1);
    if (fs.existsSync(HB_NODE)) {
      // The launcher alone: its @rpath/libnode.147.dylib now resolves to nothing inside the bundle.
      fs.copyFileSync(HB_NODE, path.join(d, 'bin/node'), fs.constants.COPYFILE_FICLONE);
      const v = machoLinkage(d).violations.filter((x) => x.load === '@rpath/libnode.147.dylib');
      assert.equal(v.length, 1); assert.match(v[0].why, /no @loader_path\/@executable_path rpath resolves it inside the bundle/);
    }
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

// A synthetic distribution + inventory to exercise the admission path end to end (bytes are inert; nothing runs).
function fixture({ admit = true, licence = 'yes', gate = 'admitted', signWith = null } = {}) {
  const d = tmp('armor-admit-');
  const dist = path.join(d, 'node-v26.13.1-darwin-arm64');
  fs.mkdirSync(path.join(dist, 'bin'), { recursive: true });
  const bin = Buffer.from('synthetic node bytes — never executed'); const lic = Buffer.from('Node.js is licensed for use as follows: (synthetic)');
  fs.writeFileSync(path.join(dist, 'bin/node'), bin, { mode: 0o755 }); fs.writeFileSync(path.join(dist, 'LICENSE'), lic);
  const art = sha('synthetic archive');
  const owner = generateKeyPairSync('ed25519'); // TEST-ONLY key, in-memory
  const pem = owner.publicKey.export({ type: 'spki', format: 'pem' });
  const body = { schema: ADMISSION_SCHEMA, tool: 'node', platform: 'darwin-arm64', artifact_sha256: art, licence_decision: 'yes', licence_evidence_sha256: [sha(lic)], acknowledged_by: 'TEST OWNER (fixture)', acknowledged_at: '2026-11-17T00:00:00Z', statement: 'test fixture' };
  const admission = admit ? { ...body, signature: sign(null, Buffer.from(canonicalJson(body)), (signWith ?? owner).privateKey).toString('base64') } : undefined;
  const rec = { tool: 'node', version: '26.13.1', platform: 'darwin-arm64', origin: { sha256: art }, checksum: { status: 'verified' }, signatures: [{ kind: 'openpgp', status: 'verified', publisherSigns: true }], extraction: { problems: [] },
    scans: [{ path: '(archive) a.tar.xz', sha256: art, scan: { verdict: 'not-applicable' } }, { path: 'node-v26.13.1-darwin-arm64/bin/node', sha256: sha(bin), scan: { verdict: 'pass' } }],
    notices: [{ path: 'node-v26.13.1-darwin-arm64/LICENSE', sha256: sha(lic) }], gate: { status: gate }, licence: { redistribution: licence, evidence: [{ path: 'LICENSE', sha256: sha(lic) }] }, ...(admission ? { admission } : {}) };
  const inv = path.join(d, 'inventory.json');
  fs.writeFileSync(inv, JSON.stringify({ schema: INVENTORY_SCHEMA, tools: { node: { 'darwin-arm64': rec } } }));
  return { d, dist, inv, pem, rec };
}

test('release admission: only gate-ADMITTED bytes with a valid owner-signed admission pass; everything else fails closed', () => {
  const ok = fixture();
  try {
    const r = assertAdmittedNodeDist(ok.dist, { platform: 'darwin-arm64', inventoryFile: ok.inv, ownerKeyPem: ok.pem });
    assert.equal(r.version, 'v26.13.1'); assert.equal(r.binary, 'bin/node');
    assert.throws(() => assertAdmittedNodeDist(ok.dist, { platform: 'darwin-arm64', inventoryFile: ok.inv, ownerKeyPem: null }), /owner key not provisioned/);
    assert.throws(() => assertAdmittedNodeDist(ok.dist, { platform: 'linux-x64', inventoryFile: ok.inv, ownerKeyPem: ok.pem }), /no supply-gate record for node\/linux-x64/);
    fs.appendFileSync(path.join(ok.dist, 'bin/node'), 'x');
    assert.throws(() => assertAdmittedNodeDist(ok.dist, { platform: 'darwin-arm64', inventoryFile: ok.inv, ownerKeyPem: ok.pem }), /not the bytes the gate scanned/);
    assert.throws(() => assertAdmittedNodeDist(path.join(ok.d, 'absent'), { platform: 'darwin-arm64', inventoryFile: ok.inv, ownerKeyPem: ok.pem }), /not a directory/);
    fs.writeFileSync(ok.inv, '{"schema":"other/1"}');
    assert.throws(() => assertAdmittedNodeDist(ok.dist, { platform: 'darwin-arm64', inventoryFile: ok.inv, ownerKeyPem: ok.pem }), /GATE_STATE_UNREADABLE/);
  } finally { fs.rmSync(ok.d, { recursive: true, force: true }); }
  const cases = [
    [{ gate: 'quarantined' }, /gate state is 'quarantined'/],
    [{ admit: false }, /no owner admission acknowledgement/],
    [{ licence: 'needs-owner-decision' }, /needs-owner-decision/],
    [{ signWith: generateKeyPairSync('ed25519') }, /signature on the admission does not verify/],
  ];
  for (const [o, re] of cases) {
    const f = fixture(o);
    try { assert.throws(() => assertAdmittedNodeDist(f.dist, { platform: 'darwin-arm64', inventoryFile: f.inv, ownerKeyPem: f.pem }), re); }
    finally { fs.rmSync(f.d, { recursive: true, force: true }); }
  }
});

test('the real gate state today: a node record is admitted ONLY with an owner-signed admission that re-verifies under the pinned key; the rest stay quarantined', () => {
  // History: until the owner's apply-batch of 2026-11-21 every node record was quarantined and this test asserted
  // exactly that. The owner then signed node/darwin-arm64 (owner-review-2026-11-20). The guardrail is unchanged in
  // substance: an admitted record must carry an owner admission that verifies under the PINNED key for the exact
  // scanned bytes, and nothing the owner did not sign is admitted.
  const inv = readGateState(INVENTORY_FILE);
  const recs = inv.tools.node ?? {};
  assert.ok(Object.keys(recs).length >= 1);
  const pinned = readOwnerKey();
  assert.ok(pinned, 'owner-ack key provisioned by the owner');
  for (const [p, rec] of Object.entries(recs)) {
    if (rec.gate?.status !== 'admitted') continue;
    const bin = (rec.scans ?? []).find((s) => s.path.endsWith('/bin/node'));
    assert.ok(bin, `node/${p} admitted but no scanned bin/node`);
    const adm = packagingAdmission(rec, { tool: 'node', platform: p, sha256: bin.sha256, ownerKeyPem: pinned });
    assert.equal(adm.admitted, true, `node/${p} is admitted but does not re-verify: ${adm.reasons.join('; ')}`);
    // a different key admits nothing
    const other = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' });
    assert.equal(packagingAdmission(rec, { tool: 'node', platform: p, sha256: bin.sha256, ownerKeyPem: other }).admitted, false);
  }
  assert.deepEqual(Object.entries(recs).filter(([, r]) => r.gate?.status === 'admitted').map(([p]) => p), ['darwin-arm64'], 'only the owner-signed platform is admitted');
  assert.equal(fs.existsSync(path.join(ROOT, 'littlebrother/supply/owner-ack-key.pub.pem')), true, 'owner-ack key provisioned by the owner');
});

test('build-standalone: release refuses --node-bin, a missing dist, and a non-admitted dist BEFORE executing anything', () => {
  const d = tmp('armor-build-refuse-');
  const run = (args, env = {}) => spawnSync(process.execPath, [path.join(ROOT, 'build-standalone.mjs'), '--out', path.join(d, 'out'), ...args], { encoding: 'utf8', env: { PATH: '/usr/bin:/bin', ...env } });
  try {
    // A "distribution" whose bin/node would leave a marker if it were ever executed.
    const dist = path.join(d, 'dist'); fs.mkdirSync(path.join(dist, 'bin'), { recursive: true });
    fs.writeFileSync(path.join(dist, 'bin/node'), `#!/bin/sh\ntouch "${path.join(d, 'EXECUTED')}"\n`, { mode: 0o755 });
    fs.writeFileSync(path.join(dist, 'LICENSE'), 'Node.js is licensed for use as follows:\n');
    let r = run(['--node-bin', path.join(dist, 'bin/node')]);
    assert.notEqual(r.status, 0); assert.match(r.stderr, /--node-bin \/ SCRIPTURE_NODE_BIN is for TEST-ONLY builds/);
    r = run([], { SCRIPTURE_NODE_BIN: path.join(dist, 'bin/node') });
    assert.match(r.stderr, /TEST-ONLY builds/);
    r = run([]);
    assert.match(r.stderr, /set SCRIPTURE_NODE_DIST \(--node-dist\) to the official Node distribution admitted/);
    r = run(['--node-dist', dist]);
    assert.notEqual(r.status, 0); assert.match(r.stderr, /not ADMITTED by the supply-chain gate|no supply-gate record/);
    r = run([], { SCRIPTURE_NODE_DIST: dist });
    assert.match(r.stderr, /not ADMITTED by the supply-chain gate|no supply-gate record/);
    r = run(['--allow-nonportable-node']);
    assert.match(r.stderr, /needs --node-bin or --node-dist/);
    assert.equal(fs.existsSync(path.join(d, 'EXECUTED')), false, 'the candidate binary was never executed');
    assert.equal(fs.existsSync(path.join(d, 'out')), false, 'nothing was written');
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('mac/build-native-app.sh: SCRIPTURE_NODE_BIN without the test-only flag is refused; no Node at all is refused', { skip: process.platform !== 'darwin' && 'macOS only' }, () => {
  const d = tmp('armor-native-refuse-');
  try {
    const base = { PATH: '/usr/bin:/bin', SCRIPTURE_GHIDRA_HOME: d, SCRIPTURE_JDK_HOME: d };
    let r = spawnSync('/bin/sh', [path.join(ROOT, 'mac/build-native-app.sh'), path.join(d, 'X.app')], { encoding: 'utf8', env: { ...base, SCRIPTURE_NODE_BIN: '/bin/ls' } });
    assert.equal(r.status, 1); assert.match(r.stderr, /SCRIPTURE_NODE_BIN is test-only/);
    r = spawnSync('/bin/sh', [path.join(ROOT, 'mac/build-native-app.sh'), path.join(d, 'X.app')], { encoding: 'utf8', env: base });
    assert.equal(r.status, 1); assert.match(r.stderr, /set SCRIPTURE_NODE_DIST to the gate-admitted official Node distribution/);
    assert.equal(fs.existsSync(path.join(d, 'X.app')), false);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});
