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
import { isMaintenanceScript, probeEntryPoint, runOnce, runArsenalPass, makeArsenalHumanGate } from '../arsenal-runner.mjs';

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
  // Node is what every registered tool runs on. This one tries to write into its own tree.
  write(t('nodewriter', 'nodewriter.mjs'), `import fs from 'node:fs';
let own = 'WROTE'; try { fs.writeFileSync(new URL('./self-file', import.meta.url), 'x'); } catch (e) { own = 'refused ' + e.code; }
fs.writeFileSync('./cwd-file', 'x');
console.log('usage: nodewriter, own tree ' + own);
`, 0o644);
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
    // None of these fixtures is on the probe-only list, so the pass starts none
    // of them on any platform (probe-policy.mjs).
    for (const target of [{ kind: 'selftest' }, 'http://1.1.1.1/']) {
      const run = await runArsenalPass({ tools: TOOLS, target, armorRoot: root, humanGate: makeArsenalHumanGate(), record });
      assert.equal(run.called, 0);
      for (const t of TOOLS) { assert.equal(records[t.id][0], 'skipped', t.id); assert.match(records[t.id][1], /probe-only/, t.id); }
    }
    // The sandboxed launcher itself still protects the tree.
    const mac = process.platform === 'darwin';
    const launch = (id, tool) => {
      const entry = probeEntryPoint(path.join(root, 'tools', id), tool);
      return runOnce([...entry.argv, '--help'], { armorRoot: root, entry, timeoutMs: 8000, outputCap: 8192 });
    };
    const node = await launch('nodewriter', { entry: { argv: ['node', 'nodewriter.mjs'] } });
    if (mac) assert.match(node.out, /usage: nodewriter, own tree refused E(PERM|ACCES)/);
    else assert.match(node.refused, /macOS-only/);
    // Shell and Python fixtures: macOS may refuse to start a shell at all under
    // this profile. Whether they start or not, the tree must not change.
    for (const id of ['mixed', 'writer', 'pyt']) {
      const r = await launch(id);
      if (mac) { assert.ok(!r.refused, r.refused); assert.equal(r.escaped, false, id); } else assert.match(r.refused, /macOS-only/);
    }
    // Off macOS the tools are not started, so the tree cannot change.
    assert.deepEqual(snapshot(root), before);
    for (const leaked of ['cwd-file', 'home-file', 'tmp-file', 'out.txt', 'dist', '__pycache__']) {
      assert.ok(!snapshot(root).some((r) => r.split('|')[0].split('/').includes(leaked)), leaked);
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
