import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { runGhidraExporter, runnableGhidraHome, packagedGhidraBundleRoot } from '../scan.mjs';

// Ghidra 12.2 opens <lang>.sla.lock beside every .sla in a writable install
// tree. This stand-in analyzeHeadless does exactly that in ITS OWN tree, then
// writes a valid observation record, so the test proves where the engine ran.
const FAKE_HEADLESS = `#!/bin/sh
HERE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
: > "$HERE/Ghidra/Processors/T/data/languages/t.sla.lock"
printf '%s' '{"format":"scripture-scan-obs/1","functions_count":0,"imports":[],"call_paths":[],"sections":[],"decompile":{"attempted":0,"failed":0}}' > "$9"
`;

function inventory(root) {
  const out = [];
  (function walk(dir) {
    for (const name of fs.readdirSync(dir).sort()) {
      const file = path.join(dir, name), s = fs.lstatSync(file);
      out.push(`${path.relative(root, file)}|${s.size}|${s.mtimeMs}`);
      if (s.isDirectory()) walk(file);
    }
  })(root);
  return out;
}

function makeBundle(root) {
  const files = {
    'support/analyzeHeadless': [FAKE_HEADLESS, 0o755],
    'Ghidra/application.properties': ['application.version=12.2\n', 0o644],
    'Ghidra/Processors/T/data/languages/t.sla': ['compiled', 0o644],
    'Ghidra/Processors/T/data/languages/t.slaspec': ['source', 0o644],
  };
  const records = [];
  for (const [rel, [text, mode]] of Object.entries(files)) {
    const file = path.join(root, 'tools/ghidra', rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text, { mode });
    fs.chmodSync(file, mode);
    records.push({ path: 'tools/ghidra/' + rel, size: Buffer.byteLength(text), mode, sha256: crypto.createHash('sha256').update(text).digest('hex') });
  }
  fs.writeFileSync(path.join(root, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', files: records }));
}

test('a packaged (signed-bundle) Ghidra is never run in place: scans use the verified per-user copy', { skip: process.platform === 'win32' && 'POSIX launcher fixture' }, async () => {
  const temp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-ghidra-bundle-')));
  const oldHome = process.env.HOME;
  try {
    const home = path.join(temp, 'home');
    fs.mkdirSync(path.join(home, 'Library', 'Application Support'), { recursive: true });
    fs.mkdirSync(path.join(home, '.cache'), { recursive: true });
    process.env.HOME = home;
    const bundleRoot = path.join(temp, 'Scripture Armor.app', 'Contents', 'Resources', 'armor');
    makeBundle(bundleRoot);
    const ghidraHome = path.join(bundleRoot, 'tools', 'ghidra');
    // A bundle that an earlier release ran in place may already hold a lock:
    // tolerated in the source, never copied into the verified cache.
    fs.writeFileSync(path.join(ghidraHome, 'Ghidra/Processors/T/data/languages/t.sla.lock'), '');
    assert.equal(packagedGhidraBundleRoot(ghidraHome), bundleRoot);
    const before = inventory(path.join(temp, 'Scripture Armor.app'));
    const target = path.join(temp, 'target.bin'); fs.writeFileSync(target, Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 1, 2, 3, 4]));
    const storeDir = path.join(temp, 'store');
    // Operator pin to the bundled engine (the strongest case): still redirected.
    const result = await runGhidraExporter(target, { policy: { scan: { ghidra_home: ghidraHome, timeout_s: 30 } }, storeDir });
    assert.equal(result.obs.format, 'scripture-scan-obs/1');
    assert.ok(!result.ghidraHome.startsWith(bundleRoot), 'engine ran outside the bundle');
    assert.ok(result.ghidraHome.startsWith(path.join(home, process.platform === 'darwin' ? 'Library/Application Support' : '.cache')), 'engine ran from the per-user cache');
    assert.ok(fs.existsSync(path.join(result.ghidraHome, 'Ghidra/Processors/T/data/languages/t.sla.lock')), 'lock written in the cache copy');
    assert.deepEqual(inventory(path.join(temp, 'Scripture Armor.app')), before, 'no file added or changed inside the bundle');
    // Second scan reuses the verified cache (lock files there are tolerated).
    assert.equal((await runGhidraExporter(target, { policy: { scan: { ghidra_home: ghidraHome, timeout_s: 30 } }, storeDir })).ghidraHome, result.ghidraHome);
    assert.equal(runnableGhidraHome(ghidraHome), result.ghidraHome);
    assert.deepEqual(inventory(path.join(temp, 'Scripture Armor.app')), before);
  } finally {
    if (oldHome === undefined) delete process.env.HOME; else process.env.HOME = oldHome;
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test('an engine inside an .app with no BUNDLE.json to verify against is refused, and dev homes run in place', () => {
  const temp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-ghidra-app-')));
  try {
    const inApp = path.join(temp, 'Other.app', 'Contents', 'Resources', 'ghidra');
    fs.mkdirSync(path.join(inApp, 'support'), { recursive: true });
    assert.throws(() => runnableGhidraHome(inApp), (e) => e.code === 'GHIDRA_IN_SIGNED_BUNDLE');
    const dev = path.join(temp, 'workspace', 'tools', 'ghidra_12.2_PUBLIC');
    fs.mkdirSync(dev, { recursive: true });
    assert.equal(runnableGhidraHome(dev), dev);
    assert.equal(runnableGhidraHome(path.join(temp, 'missing')), path.join(temp, 'missing'));
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});
