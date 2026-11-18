import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { stageBundledNode, verifyBundledNode, assertBundledNodeRuntime, inspectNodeBinary, PINNED_NODE_VERSION, NODE_BIN_REL } from '../node-runtime.mjs';
import { collectBundleRecords, packagedTreeFiles, assertNoBundleLeaks } from '../build-standalone.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

// A synthetic bundle whose "runtime" is two inert files, pinned the way
// build-standalone pins the real one (runtime.node + files[]).
function syntheticBundle(root) {
  const files = { [NODE_BIN_REL]: '#!/bin/sh\necho synthetic\n', 'runtime/node/lib/libnode.147.dylib': 'synthetic library bytes' };
  for (const [rel, text] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), text, { mode: 0o755 }); }
  fs.writeFileSync(path.join(root, 'runtime/node/LICENSE'), 'Node.js is licensed for use as follows:\n');
  const runtime = { schema: 'scripture-armor.node-runtime/1', version: PINNED_NODE_VERSION, binary: NODE_BIN_REL, files: Object.entries(files).map(([p, t]) => ({ path: p, sha256: sha(t), size: Buffer.byteLength(t) })) };
  const write = (rt = runtime) => fs.writeFileSync(path.join(root, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', runtime: { node: rt }, files: collectBundleRecords(root).filter((r) => r.path !== 'BUNDLE.json') }, null, 2) + '\n');
  write();
  return { runtime, write };
}

test('bundled Node is verified against BUNDLE.json and any other Node is refused', () => {
  const temp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-node-runtime-')));
  try {
    assert.equal(assertBundledNodeRuntime(temp), null, 'a source checkout (no BUNDLE.json) is unaffected');
    const { runtime, write } = syntheticBundle(temp);
    const bin = verifyBundledNode(temp);
    assert.equal(bin, path.join(temp, NODE_BIN_REL));
    assert.equal(assertBundledNodeRuntime(temp, { execPath: bin }), bin);
    assert.throws(() => assertBundledNodeRuntime(temp, { execPath: process.execPath }), /must run on its bundled Node runtime/);
    // Tampered library.
    fs.appendFileSync(path.join(temp, 'runtime/node/lib/libnode.147.dylib'), 'x');
    assert.throws(() => verifyBundledNode(temp), /failed verification|disagrees/);
    fs.writeFileSync(path.join(temp, 'runtime/node/lib/libnode.147.dylib'), 'synthetic library bytes');
    assert.equal(verifyBundledNode(temp), bin);
    // Runtime record that disagrees with the bundle file records.
    write({ ...runtime, files: runtime.files.map((f, i) => i ? f : { ...f, sha256: '0'.repeat(64) }) });
    assert.throws(() => verifyBundledNode(temp), /disagrees/);
    // Traversal in a record.
    write({ ...runtime, files: [{ path: 'runtime/node/../../evil', sha256: '0'.repeat(64), size: 1 }] });
    assert.throws(() => verifyBundledNode(temp), /Invalid/);
    // A bundle with no runtime record (e.g. 1.2.3) is refused, not run on PATH Node.
    fs.writeFileSync(path.join(temp, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', files: [] }));
    assert.throws(() => assertBundledNodeRuntime(temp, { execPath: bin }), /no verified Node runtime/);
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test('installer helper verifies the bundled Node with shasum/plutil and never falls back', { skip: process.platform !== 'darwin' && 'plutil is macOS-only' }, () => {
  const temp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-node-sh-')));
  const helper = path.join(ROOT, 'mac', 'bundled-node.sh');
  const run = (root) => spawnSync('/bin/sh', ['-c', '. "$1"; armor_bundled_node "$2"', 'sh', helper, root], { encoding: 'utf8' });
  try {
    assert.equal(run(temp).status, 2, 'not a bundle');
    syntheticBundle(temp);
    const ok = run(temp);
    assert.equal(ok.status, 0, ok.stderr);
    assert.equal(ok.stdout.trim(), path.join(temp, NODE_BIN_REL));
    fs.appendFileSync(path.join(temp, NODE_BIN_REL), '# tampered\n');
    const bad = run(temp);
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /failed verification/);
    fs.writeFileSync(path.join(temp, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', files: [] }));
    assert.equal(run(temp).status, 1, 'bundle without a runtime record is refused');
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

// The host Node (Homebrew 26.4.0 here) is staged as a TEST-ONLY runtime with its own version pinned explicitly
// (expectVersion: process.version), so this keeps running now that release builds pin ${PINNED_NODE_VERSION}.
test('staging the real Node runtime: pinned version, LICENSE, sha256 records, portability gate', { timeout: 120000 }, () => {
  const V = process.version;
  assert.notEqual(PINNED_NODE_VERSION, 'v26.4.0', 'release pin moved to the current Node 26 LTS security release');
  const temp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-node-stage-')));
  try {
    const info = inspectNodeBinary(process.execPath);
    if (info.external.length) {
      assert.throws(() => stageBundledNode({ nodeBin: process.execPath, out: path.join(temp, 'refused'), expectVersion: V }), /outside the bundle/);
      assert.equal(fs.existsSync(path.join(temp, 'refused', 'runtime')), false);
    }
    const out = path.join(temp, 'bundle'); fs.mkdirSync(out);
    const rt = stageBundledNode({ nodeBin: process.execPath, out, allowNonPortable: true, expectVersion: V });
    assert.equal(rt.version, V);
    assert.equal(rt.portable, info.external.length === 0);
    assert.equal(rt.releaseEligible, rt.portable);
    assert.equal(rt.sha256, sha(fs.readFileSync(path.join(out, NODE_BIN_REL))));
    assert.equal(rt.licenseSha256, sha(fs.readFileSync(path.join(out, 'runtime/node/LICENSE'))));
    const r = spawnSync(path.join(out, NODE_BIN_REL), ['-p', 'process.version'], { encoding: 'utf8', env: { PATH: '/usr/bin:/bin' } });
    assert.equal(r.stdout.trim(), V);
    assert.throws(() => stageBundledNode({ nodeBin: process.execPath, out, allowNonPortable: true, expectVersion: V }), /already staged/);
    if (V !== PINNED_NODE_VERSION) assert.throws(() => stageBundledNode({ nodeBin: process.execPath, out: path.join(temp, 'pin'), allowNonPortable: true }), new RegExp(`must be ${PINNED_NODE_VERSION}`), 'the default (release) pin refuses any other version');
    const t = stageBundledNode({ nodeBin: process.execPath, out: path.join(temp, 'testonly'), allowNonPortable: true, expectVersion: null });
    assert.equal(t.version, V, 'TEST-ONLY staging records the version it found');
    assert.throws(() => stageBundledNode({ nodeBin: process.execPath, out: path.join(temp, 'v'), allowNonPortable: true, expectVersion: 'v0.0.0' }), /must be v0\.0\.0/);
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test('vault/ and firewall/ are packaged as runtime-only trees, and leak checks refuse tests and keys', () => {
  const vault = packagedTreeFiles('vault'), firewall = packagedTreeFiles('firewall');
  for (const rel of ['vault.mjs', 'airlock-profiles.mjs', 'checkpoint.mjs']) assert.ok(vault.includes(rel), rel);
  for (const rel of ['baseline.mjs', 'policy/baseline-policy.v2.json', 'policy/test-blocklist-feed.json', 'foundation/firewall-core.mjs']) assert.ok(firewall.includes(rel), rel);
  for (const rel of [...vault, ...firewall]) assert.doesNotMatch(rel, /(^|\/)(test|evidence|netns|native-macos)\/|\.test\.mjs$|\.md$|\.txt$/, rel);
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-leak-'));
  try {
    fs.writeFileSync(path.join(temp, 'ok.mjs'), 'export const ok = 1;');
    fs.writeFileSync(path.join(temp, 'k.mjs'), '// -----BEGIN PRIVATE KEY-----');
    assert.doesNotThrow(() => assertNoBundleLeaks(temp, [{ path: 'ok.mjs', size: 20 }, { path: 'tools/jdk/lib/security/cacerts', size: 1 }]));
    assert.throws(() => assertNoBundleLeaks(temp, [{ path: 'k.mjs', size: 31 }]), /private key/);
    for (const p of ['vault/test/x.mjs', 'firewall/evidence/log.txt', 'identity.json', 'a/device.pem', 'x.test.mjs']) assert.throws(() => assertNoBundleLeaks(temp, [{ path: p, size: 1 }]), /would ship/, p);
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});
