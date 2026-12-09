// Owner ruling 2026-12-08: Sliver stager/implant payloads and the unsignable
// UPX artifact never ship. They are removed from the STAGED arsenal only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { applyBundleExclusions, loadBundleExcludeManifest, stageSourceComponents, SOURCE_COMPONENTS } from '../build-standalone.mjs';

const manifest = loadBundleExcludeManifest();
const touch = (f, body = 'x') => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, body); };

test('manifest names the two Sliver macOS stagers and the corrupted-header UPX artifact', () => {
  const paths = manifest.deny.map((e) => e.path);
  for (const p of ['stager_darwin_arm64.bin', 'stager_darwin_amd64.bin', 'bin/darwin/test_upx_header_changed']) assert.ok(paths.some((x) => x.endsWith(p)), p);
  assert.ok(SOURCE_COMPONENTS.includes('bundle-exclude-manifest.json') && SOURCE_COMPONENTS.includes('fixtures/upx-tamper'));
});

test('staging removes excluded payloads from the copy, never the source, and keeps the rest of the tool', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-excl-src-'));
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-excl-out-'));
  try {
    for (const e of manifest.deny) touch(path.join(root, e.path));
    touch(path.join(root, 'tools/colosseum/run-alongside/sliver/server/main.go'), 'package main\n');
    touch(path.join(root, 'tools/colosseum/foldable/atomic-red-team/atomics/T1027.002/bin/darwin/test_upx'));
    fs.copyFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), '..', 'bundle-exclude-manifest.json'), path.join(root, 'bundle-exclude-manifest.json'));
    const staged = path.join(out, 'b');
    fs.mkdirSync(staged);
    const r = stageSourceComponents(staged, { root, components: ['tools/colosseum'], optional: ['tools/colosseum'] });
    assert.ok(r.excluded.removed.length >= manifest.deny.length);
    for (const e of manifest.deny) {
      assert.ok(!fs.existsSync(path.join(staged, e.path)), 'staged: ' + e.path);
      assert.ok(fs.existsSync(path.join(root, e.path)), 'source untouched: ' + e.path);
    }
    assert.ok(fs.existsSync(path.join(staged, 'tools/colosseum/run-alongside/sliver/server/main.go')));
    // Owner ruling 2026-12-09: every prebuilt atomics/*/bin is excluded; the source copy stays.
    assert.ok(!fs.existsSync(path.join(staged, 'tools/colosseum/foldable/atomic-red-team/atomics/T1027.002/bin')));
    assert.ok(fs.existsSync(path.join(root, 'tools/colosseum/foldable/atomic-red-team/atomics/T1027.002/bin/darwin/test_upx')));
  } finally { fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(out, { recursive: true, force: true }); }
});

test('a renamed or newly vendored payload of an excluded class refuses the release', () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-excl-guard-'));
  try {
    touch(path.join(out, 'tools/colosseum/run-alongside/sliver/vendor/x/stager_windows_amd64.bin'));
    assert.throws(() => applyBundleExclusions(out, manifest), /excluded payload class still in the staged bundle/);
  } finally { fs.rmSync(out, { recursive: true, force: true }); }
});

test('exclusion entries cannot point outside the tool trees', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-excl-bad-'));
  try {
    fs.writeFileSync(path.join(dir, 'm.json'), JSON.stringify({ schema: 'scripture-armor.bundle-exclude/1', deny: [{ path: 'tools/../armor.mjs', reason: 'x' }], denyName: [] }));
    assert.throws(() => loadBundleExcludeManifest(path.join(dir, 'm.json')), /invalid bundle exclude entry/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('denyTree and denyDirsNamed remove whole folders and every named dir under a subtree (staged copy only)', async () => {
  const { applyBundleExclusions, loadBundleExcludeManifest } = await import('../build-standalone.mjs');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'excl-tree-'));
  try {
    const put = (rel) => { fs.mkdirSync(path.join(tmp, path.dirname(rel)), { recursive: true }); fs.writeFileSync(path.join(tmp, rel), 'x'); };
    const C = 'tools/colosseum/foldable/';
    for (const rel of [C + 'sudo-killer/SudoKiller.sh', C + 'sudo-killer/res/credHarvest',
      C + 'atomic-red-team/atomics/T1003/bin/x.exe', C + 'atomic-red-team/atomics/T1003/T1003.yaml',
      C + 'atomic-red-team/atomics/T1574.008/bin/sub/y.dll', C + 'atomic-red-team/bin/new-atomic.rb',
      'tools/colosseum/run-alongside/nanodump/dist/nanodump.x64.exe', 'tools/colosseum/run-alongside/nanodump/README.md',
      C + 'ysoserial-net/ysoserial/dlls/ReachFramework.dll', C + 'lsassy/lsassy/dumpmethod/ppldump_embedded.py',
      C + 'ghostwriter/ghostwriter-cli-macos', C + 'ghostwriter/gw-cli.yml']) put(rel);
    applyBundleExclusions(tmp, loadBundleExcludeManifest());
    const gone = (rel) => !fs.existsSync(path.join(tmp, rel));
    for (const rel of [C + 'sudo-killer', C + 'atomic-red-team/atomics/T1003/bin', C + 'atomic-red-team/atomics/T1574.008/bin',
      'tools/colosseum/run-alongside/nanodump/dist', C + 'ysoserial-net/ysoserial/dlls', C + 'lsassy/lsassy/dumpmethod/ppldump_embedded.py',
      C + 'ghostwriter/ghostwriter-cli-macos']) assert.ok(gone(rel), rel);
    // ATT&CK YAML stays as reference; ART's own ruby helpers and docs stay.
    for (const rel of [C + 'atomic-red-team/atomics/T1003/T1003.yaml', C + 'atomic-red-team/bin/new-atomic.rb',
      'tools/colosseum/run-alongside/nanodump/README.md', C + 'ghostwriter/gw-cli.yml']) assert.ok(!gone(rel), rel);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test('exclusion rules reject paths outside tools/ or with ..', async () => {
  const { loadBundleExcludeManifest } = await import('../build-standalone.mjs');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'excl-bad-'));
  try {
    const f = path.join(tmp, 'm.json');
    for (const bad of [{ denyTree: [{ path: '../x', reason: 'r' }] }, { denyTree: [{ path: 'tools/../../x', reason: 'r' }] }, { denyDirsNamed: [{ under: 'lib', name: 'bin', reason: 'r' }] }]) {
      fs.writeFileSync(f, JSON.stringify({ schema: 'x', deny: [], denyName: [], ...bad }));
      assert.throws(() => loadBundleExcludeManifest(f));
    }
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
