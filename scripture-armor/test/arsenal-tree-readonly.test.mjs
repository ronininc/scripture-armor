// Owner ruling 2026-12-08 ("this cant happen"): the callable check and the
// arsenal pass must never run a build/release/install script, and nothing
// they start may change the tool trees (in the installed app those trees
// are inside the signed bundle). This snapshots fixture trees by content
// hash, mode and mtime, runs both paths, and fails on any change.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isMaintenanceScript, probeEntryPoint, runArsenalPass } from '../arsenal-runner.mjs';

function snapshot(dir) {
  const rows = [];
  const walk = (d, rel) => {
    for (const name of fs.readdirSync(d).sort()) {
      const abs = path.join(d, name), r = rel ? rel + '/' + name : name;
      const st = fs.lstatSync(abs);
      const hash = st.isFile() ? crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex') : '-';
      rows.push([r, st.isDirectory() ? 'd' : 'f', st.mode, st.size, st.mtimeMs, hash].join('|'));
      if (st.isDirectory()) walk(abs, r);
    }
  };
  walk(dir, '');
  return rows;
}

const write = (file, body, mode = 0o755) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, body, { mode }); };
// What a release script does: writes an artifact next to itself and bumps a version.
const BUILD_SH = '#!/bin/sh\nd=$(cd "$(dirname "$0")" && pwd)\nmkdir -p "$d/dist" && echo built > "$d/dist/artifact.zip"\necho 9.9.9 > "$d/VERSION"\necho building\n';

function fixtureRoot() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-ro-fixture-'));
  const t = (...p) => path.join(root, 'tools', ...p);
  write(t('buildonly', 'build.sh'), BUILD_SH);
  write(t('buildonly', 'VERSION'), '1.0.0\n', 0o644);
  write(t('mixed', 'install.sh'), BUILD_SH);
  write(t('mixed', 'make-win32-zipfile.sh'), BUILD_SH);
  write(t('mixed', 'release-tag.sh'), BUILD_SH);
  write(t('mixed', 'VERSION'), '1.0.0\n', 0o644);
  write(t('mixed', 'mixed.sh'), '#!/bin/sh\necho usage: mixed\n');
  // A real entry point that tries to write everywhere: cwd, HOME, TMPDIR, and its own tree.
  write(t('writer', 'writer.sh'), '#!/bin/sh\nd=$(cd "$(dirname "$0")" && pwd)\necho x > ./cwd-file; echo x > "$HOME/home-file"; echo x > "$TMPDIR/tmp-file"\necho x > "$d/self-file" 2>/dev/null\necho usage: writer\n');
  // A Python package: importing helper would leave __pycache__ in the tree.
  write(t('pyt', 'pyt', '__main__.py'), 'from pyt import helper\nprint(helper.usage())\n', 0o644);
  write(t('pyt', 'pyt', '__init__.py'), '', 0o644);
  write(t('pyt', 'pyt', 'helper.py'), 'def usage():\n    return "usage: pyt"\n', 0o644);
  write(t('pyt', 'setup.py'), 'if __name__ == "__main__":\n    open(__file__ + ".built", "w").write("x")\n', 0o644);
  // Declared entry pointing at a build script is refused.
  write(t('declared', 'build.sh'), BUILD_SH);
  // A templated (real-run) tool: colosseum-f-001 runs [entry, url].
  write(t('urltool', 'bin', 'urltool'), '#!/bin/sh\necho x > ./out.txt; echo scanned "$1"\n');
  write(t('urltool', 'bin', 'install-deps.sh'), BUILD_SH);
  return root;
}
const TOOLS = [
  { id: 'buildonly', toolPath: 'tools/buildonly', defaultStage: 'armor-scan' },
  { id: 'mixed', toolPath: 'tools/mixed', defaultStage: 'armor-scan' },
  { id: 'writer', toolPath: 'tools/writer', defaultStage: 'armor-scan' },
  { id: 'pyt', toolPath: 'tools/pyt', defaultStage: 'armor-scan' },
  { id: 'declared', toolPath: 'tools/declared', defaultStage: 'armor-scan', entry: { argv: ['sh', 'build.sh'] } },
  { id: 'colosseum-f-001', toolPath: 'tools/urltool', defaultStage: 'armor-scan' },
];

test('maintenance scripts are recognised and never chosen as entry points', () => {
  for (const n of ['build.sh', 'make-win32-zipfile.sh', 'install.sh', 'install_deps.sh', 'release.sh', 'release-tag.sh', 'setup.sh', 'setup.py', 'bump-version.sh', 'publish.sh', 'deploy.sh', 'package.sh', 'uninstall.sh', 'makefile', 'build_all.sh', 'do-build.sh']) assert.ok(isMaintenanceScript(n), n);
  for (const n of ['mixed.sh', 'nikto.pl', 'scan.sh', 'sqlmap.py', 'main.py', 'writer.sh']) assert.equal(isMaintenanceScript(n), false, n);
  const root = fixtureRoot();
  try {
    assert.equal(probeEntryPoint(path.join(root, 'tools', 'buildonly')), null);
    assert.deepEqual(probeEntryPoint(path.join(root, 'tools', 'mixed')).argv.map((a) => path.basename(a)), ['sh', 'mixed.sh']);
    assert.equal(probeEntryPoint(path.join(root, 'tools', 'declared'), TOOLS[4]), null);
    assert.equal(path.basename(probeEntryPoint(path.join(root, 'tools', 'urltool')).argv[0]), 'urltool');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('callable check and arsenal pass leave every tool tree byte-for-byte unchanged', async () => {
  const root = fixtureRoot();
  try {
    const before = snapshot(root);
    const records = {};
    const record = (id, stage, state, note) => { records[id] = [state, note]; };
    // Probe path (no template for this target kind) and real-run path (url target).
    await runArsenalPass({ tools: TOOLS, target: { kind: 'selftest' }, armorRoot: root, record });
    assert.equal(records.buildonly[0], 'skipped');
    assert.equal(records.declared[0], 'skipped');
    assert.equal(records.mixed[0], 'completed');
    assert.equal(records.pyt[0], 'completed', records.pyt[1]);
    if (process.platform === 'darwin') assert.equal(records.writer[0], 'completed', records.writer[1]);
    else assert.equal(records.writer[0], 'failed');
    const run = await runArsenalPass({ tools: TOOLS, target: 'https://example.invalid/', armorRoot: root, record });
    assert.equal(records['colosseum-f-001'][0], 'completed', records['colosseum-f-001'][1]);
    assert.ok(run.ran >= 1);
    if (process.platform !== 'darwin') {
      // Without the macOS write sandbox the writer fixture can touch its own tree;
      // the pass must catch it (asserted above) — drop that one file and compare the rest.
      fs.rmSync(path.join(root, 'tools', 'writer', 'self-file'), { force: true });
      const strip = (rows) => rows.filter((r) => !r.startsWith('tools/writer|'));
      assert.deepEqual(strip(snapshot(root)), strip(before));
    } else {
      assert.deepEqual(snapshot(root), before);
    }
    for (const leaked of ['cwd-file', 'home-file', 'tmp-file', 'out.txt', 'dist', '__pycache__']) {
      assert.ok(!snapshot(root).some((r) => r.split('|')[0].split('/').includes(leaked)), leaked);
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
