// Owner ruling 2026-12-08: Sliver stager/implant payloads and the unsignable
// UPX artifact never ship. They are removed from the STAGED arsenal only.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { applyBundleExclusions, loadBundleExcludeManifest, stageSourceComponents, SOURCE_COMPONENTS, assertManifestStable, refreshBundleManifest, verifyStagedAllowlist } from '../build-standalone.mjs';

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
    // Allowlist staging (Sentinel 2026-12-09): most payloads are never copied; the rest are excluded.
    assert.ok(r.excluded);
    for (const e of manifest.deny) {
      assert.ok(!fs.existsSync(path.join(staged, e.path)), 'staged: ' + e.path);
      assert.ok(fs.existsSync(path.join(root, e.path)), 'source untouched: ' + e.path);
    }
    assert.ok(!fs.existsSync(path.join(staged, 'tools/colosseum/run-alongside/sliver/server/main.go')), 'unpinned source is not staged');
    assert.ok(fs.existsSync(path.join(root, 'tools/colosseum/run-alongside/sliver/server/main.go')), 'source untouched');
    // Owner ruling 2026-12-09: every prebuilt atomics/*/bin is excluded; the source copy stays.
    assert.ok(!fs.existsSync(path.join(staged, 'tools/colosseum/foldable/atomic-red-team/atomics/T1027.002/bin')));
    assert.ok(fs.existsSync(path.join(root, 'tools/colosseum/foldable/atomic-red-team/atomics/T1027.002/bin/darwin/test_upx')));
  } finally { fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(out, { recursive: true, force: true }); }
});

test('a renamed or newly vendored payload of an excluded class refuses the release', () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-excl-guard-'));
  try {
    touch(path.join(out, 'tools/colosseum/run-alongside/dnsrecon/vendor/x/stager_windows_amd64.bin'));
    assert.throws(() => applyBundleExclusions(out, manifest), /excluded payload class still in the staged bundle/);
    const sliver = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-excl-sliver-'));
    try {
      touch(path.join(sliver, 'tools/colosseum/run-alongside/sliver/vendor/x/stager_windows_amd64.bin'));
      applyBundleExclusions(sliver, manifest);
      assert.equal(fs.existsSync(path.join(sliver, 'tools/colosseum/run-alongside/sliver')), false);
    } finally { fs.rmSync(sliver, { recursive: true, force: true }); }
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
      C + 'ghostwriter/ghostwriter-cli-macos', C + 'ghostwriter', C + 'lsassy']) assert.ok(gone(rel), rel);
    // ATT&CK YAML stays as reference; ART's own ruby helpers and docs stay.
    for (const rel of [C + 'atomic-red-team/atomics/T1003/T1003.yaml', C + 'atomic-red-team/bin/new-atomic.rb',
      'tools/colosseum/run-alongside/nanodump/README.md']) assert.ok(!gone(rel), rel);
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

test('allowlist staging: unbound trees and non-reference files never reach the staged copy; signing verifier refuses strays', async () => {
  const { loadBundleAllowlist, verifyStagedAllowlist } = await import('../build-standalone.mjs');
  const allow = loadBundleAllowlist();
  assert.equal(allow.allowsFile('tools/colosseum/foldable/sudo-killer/SudoKiller.sh'), false);
  assert.equal(allow.allowsFile('tools/colosseum/run-alongside/nanodump/source/nanodump.c'), false);
  assert.equal(allow.allowsFile('tools/colosseum/foldable/ysoserial-net/README.md'), false);
  assert.equal(allow.allowsFile('tools/colosseum/foldable/atomic-red-team/atomics/T1003/T1003.yaml'), false);
  assert.equal(allow.allowsFile('tools/colosseum/foldable/atomic-red-team/atomics/T1003/src/x.dll'), false);
  assert.equal(allow.allowsFile('tools/colosseum/foldable/atomic-red-team/atomics/T1003/src/x.ps1'), false);
  assert.equal(allow.allowsFile('tools/colosseum/MANIFEST.json'), false);
  assert.equal(allow.allowsFile('tools/colosseum/stray.bin'), false);
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-allow-'));
  try {
    for (const f of ['bundle-exclude-manifest.json', 'bundle-allowlist.json', 'tool-registry.json']) fs.copyFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), '..', f), path.join(out, f));
    touch(path.join(out, 'tools/colosseum/MANIFEST.json'), '{}');
    assert.throws(() => verifyStagedAllowlist(out), /unpinned/);
    touch(path.join(out, 'tools/colosseum/foldable/sudo-killer/res/credHarvest'));
    assert.throws(() => verifyStagedAllowlist(out), /unpinned/);
  } finally { fs.rmSync(out, { recursive: true, force: true }); }
});

test('opaque prebuilt executables (ELF / PE / Mach-O) never stay in the staged arsenal; Java classes do', async () => {
  const { applyBundleExclusions, loadBundleExcludeManifest, loadBundleAllowlist, executableMagic, verifyStagedAllowlist } = await import('../build-standalone.mjs');
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-magic-'));
  try {
    const T = 'tools/colosseum/run-alongside/dnsrecon/';
    const put = (n, bytes) => { touch(path.join(out, T + n)); fs.writeFileSync(path.join(out, T + n), bytes); };
    put('a.elf', Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]));
    put('b.exe', Buffer.from('MZ\x90\x00rest', 'latin1'));
    put('c.macho', Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1]));
    put('d.fat', Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]));
    put('E.class', Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52]));
    put('readme.md', Buffer.from('# hi'));
    assert.equal(executableMagic(path.join(out, T + 'E.class')), null);
    applyBundleExclusions(out, loadBundleExcludeManifest());
    for (const n of ['a.elf', 'b.exe', 'c.macho', 'd.fat']) assert.ok(!fs.existsSync(path.join(out, T + n)), n);
    for (const n of ['E.class', 'readme.md']) assert.ok(fs.existsSync(path.join(out, T + n)), n);
    for (const f of ['bundle-exclude-manifest.json', 'bundle-allowlist.json', 'tool-registry.json']) fs.copyFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), '..', f), path.join(out, f));
    const allow = loadBundleAllowlist();
    const pins = new Map();
    for (const name of ['E.class', 'readme.md']) {
      const rel = T + name;
      pins.set(rel, crypto.createHash('sha256').update(fs.readFileSync(path.join(out, rel))).digest('hex'));
    }
    verifyStagedAllowlist(out, { allowlist: { ...allow, pins } });
    put('late.bin', Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]));
    assert.throws(() => verifyStagedAllowlist(out, { allowlist: { ...allow, pins } }), /unpinned/);
  } finally { fs.rmSync(out, { recursive: true, force: true }); }
});

test('a .wasm or .bin stray inside an allowlisted tree fails verify, and a tampered staged policy is ignored', async () => {
  const { verifyStagedAllowlist, loadBundleAllowlist, stagedFileViolation, loadBundleExcludeManifest, refreshBundleManifest } = await import('../build-standalone.mjs');
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-wasm-'));
  try {
    const wasm = path.join(out, 'tools/colosseum/run-alongside/sliver/donut.wasm');
    const bin = path.join(out, 'tools/colosseum/run-alongside/sliver/payload.bin');
    touch(wasm, 'not a real module');
    touch(bin, '');
    fs.writeFileSync(path.join(out, 'bundle-allowlist.json'), JSON.stringify({ schema: 'scripture-armor.bundle-allowlist/1', colosseumTopFiles: ['donut.wasm'], registryBound: false, reference: [], pins: [{ path: 'tools/colosseum/run-alongside/sliver/donut.wasm', sha256: '0'.repeat(64) }] }));
    assert.throws(() => verifyStagedAllowlist(out), /unpinned|denied extension/);
    const dll = path.join(out, 'tools/jdk/update.dll');
    touch(dll, 'x');
    assert.match(stagedFileViolation('tools/jdk/update.dll', dll, { allowlist: loadBundleAllowlist(), manifest: loadBundleExcludeManifest() }), /denied extension \.dll/);
    const allow = loadBundleAllowlist();
    const manifest = loadBundleExcludeManifest();
    const blob = crypto.randomBytes(4000).toString('base64');
    const embedded = path.join(out, 'tools/notes/note_embedded.py');
    touch(embedded, 'x'.repeat(1100 * 1024) + `\nPAYLOAD = "${blob}"\n`);
    assert.match(stagedFileViolation('tools/notes/note_embedded.py', embedded, { allowlist: allow, manifest }), /embedded payload/);
    const kept = path.join(out, 'tools/colosseum/run-alongside/sliver/kept.wasm');
    const bytes = Buffer.from('kept-wasm');
    touch(kept);
    fs.writeFileSync(kept, bytes);
    const hash = crypto.createHash('sha256').update(bytes).digest('hex');
    const pinned = { ...allow, pins: new Map([['tools/colosseum/run-alongside/sliver/kept.wasm', hash]]) };
    assert.equal(stagedFileViolation('tools/colosseum/run-alongside/sliver/kept.wasm', kept, { allowlist: pinned, manifest }), null);
    pinned.pins.set('tools/colosseum/run-alongside/sliver/kept.wasm', 'ab'.repeat(32));
    assert.match(stagedFileViolation('tools/colosseum/run-alongside/sliver/kept.wasm', kept, { allowlist: pinned, manifest }), /pin mismatch/);
  } finally { fs.rmSync(out, { recursive: true, force: true }); }

  const bundle = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-manifest-'));
  try {
    fs.writeFileSync(path.join(bundle, 'readme.txt'), 'hello\n');
    const macho = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 1, 2, 3, 4]);
    fs.writeFileSync(path.join(bundle, 'tool'), macho);
    const files = [
      { path: 'readme.txt', size: 6, mode: 0o644, sha256: crypto.createHash('sha256').update('hello\n').digest('hex') },
      { path: 'tool', size: macho.length, mode: 0o755, sha256: crypto.createHash('sha256').update(macho).digest('hex') },
    ];
    fs.writeFileSync(path.join(bundle, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', files }) + '\n');
    const baseline = path.join(os.tmpdir(), `armor-base-${process.pid}-${Date.now()}.json`);
    fs.writeFileSync(baseline, JSON.stringify({
      schema: 'scripture-armor.build-attestation/1',
      files: [
        { path: 'readme.txt', kind: 'file', size: 6, mode: 0o644, sha256: files[0].sha256 },
        { path: 'tool', kind: 'macho', size: macho.length, mode: 0o755, sha256: files[1].sha256 },
      ],
    }));
    assert.equal(typeof refreshBundleManifest(bundle, { baseline }), 'number');
    fs.writeFileSync(path.join(bundle, 'readme.txt'), 'changed\n');
    assert.throws(() => refreshBundleManifest(bundle, { baseline }), /non-Mach-O content changed/);
    fs.writeFileSync(path.join(bundle, 'readme.txt'), 'hello\n');
    fs.writeFileSync(path.join(bundle, 'tool'), Buffer.concat([macho, Buffer.from('signed')]));
    assert.equal(typeof refreshBundleManifest(bundle, { baseline }), 'number');
    fs.writeFileSync(path.join(bundle, 'extra.txt'), 'nope');
    assert.throws(() => refreshBundleManifest(bundle, { baseline }), /file set does not match/);
    fs.rmSync(baseline, { force: true });
  } finally { fs.rmSync(bundle, { recursive: true, force: true }); }
});

test('a non-Mach-O swapped for a Mach-O fails, and an in-bundle baseline is refused', () => {
  const bundle = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-swap-'));
  try {
    const readme = 'hello\n';
    fs.writeFileSync(path.join(bundle, 'readme.txt'), readme);
    const hash = crypto.createHash('sha256').update(readme).digest('hex');
    const previous = [{ path: 'readme.txt', kind: 'file', size: readme.length, sha256: hash }];
    const macho = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 9, 9, 9, 9]);
    fs.writeFileSync(path.join(bundle, 'readme.txt'), macho);
    const next = [{ path: 'readme.txt', size: macho.length, sha256: crypto.createHash('sha256').update(macho).digest('hex') }];
    assert.throws(() => assertManifestStable(bundle, previous, next), /non-Mach-O content changed/);
    fs.writeFileSync(path.join(bundle, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', files: previous }) + '\n');
    fs.writeFileSync(path.join(bundle, 'readme.txt'), readme);
    const inside = path.join(bundle, 'attestation.json');
    fs.writeFileSync(inside, JSON.stringify({ schema: 'scripture-armor.build-attestation/1', files: previous }));
    assert.throws(() => refreshBundleManifest(bundle, { baseline: inside }), /inside the bundle/);
  } finally { fs.rmSync(bundle, { recursive: true, force: true }); }
});

test('a realistic app refuses an unattested Mach-O, a symlink, wasm, and an unpinned colosseum file', () => {
  const app = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-app-'));
  const macho = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 1, 0, 0, 0]);
  const other = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 2, 0, 0, 0]);
  const hash = crypto.createHash('sha256').update(macho).digest('hex');
  const put = (rel, body) => touch(path.join(app, rel), body);
  const pins = new Map([
    ['Contents/MacOS/ScriptureArmor', hash],
    ['tools/jdk/bin/java', hash],
    ['tools/ghidra/Ghidra/Features/native.dylib', hash],
    ['runtime/node/bin/node', hash],
  ]);
  try {
    put('Contents/MacOS/ScriptureArmor', macho);
    put('Contents/Resources/armor/tools/jdk/bin/java', macho);
    put('Contents/Resources/armor/tools/ghidra/Ghidra/Features/native.dylib', macho);
    put('Contents/Resources/armor/runtime/node/bin/node', macho);
    put('Contents/Resources/armor/readme.txt', 'ok\n');
    assert.throws(() => verifyStagedAllowlist(app), /unattested executable/);
    assert.equal(typeof verifyStagedAllowlist(app, { machoPins: pins }).files, 'number');
    put('Contents/MacOS/stray', other);
    assert.throws(() => verifyStagedAllowlist(app, { machoPins: pins }), /unattested executable/);
    fs.rmSync(path.join(app, 'Contents/MacOS/stray'));
    put('Contents/Resources/armor/tools/jdk/bin/evil', other);
    assert.throws(() => verifyStagedAllowlist(app, { machoPins: pins }), /unattested executable/);
    fs.rmSync(path.join(app, 'Contents/Resources/armor/tools/jdk/bin/evil'));
    fs.symlinkSync(path.join(app, 'Contents/Resources/armor/readme.txt'), path.join(app, 'Contents/Resources/link'));
    assert.throws(() => verifyStagedAllowlist(app, { machoPins: pins }), /symlink/);
    fs.rmSync(path.join(app, 'Contents/Resources/link'));
    put('Contents/Resources/armor/tools/notes/payload.wasm', Buffer.from([0x00, 0x61, 0x73, 0x6d]));
    assert.throws(() => verifyStagedAllowlist(app, { machoPins: pins }), /wasm magic|denied extension/);
    fs.rmSync(path.join(app, 'Contents/Resources/armor/tools/notes/payload.wasm'));
    put('Contents/Resources/armor/tools/colosseum/run-alongside/x.py', 'print(1)\n');
    assert.throws(() => verifyStagedAllowlist(app, { machoPins: pins }), /unpinned/);
  } finally { fs.rmSync(app, { recursive: true, force: true }); }
});

test('the cloud sign path never skips verify and narrows entitlements', () => {
  const source = fs.readFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), '..', 'mac', 'sign-cloud-built-app.sh'), 'utf8');
  assert.match(source, /--verify-allowlist "\$APP" --policy "\$ARMOR"/);
  assert.match(source, /SCRIPTURE_BUILD_ATTESTATION/);
  assert.match(source, /build attestation is inside the app/);
  assert.doesNotMatch(source, /if \[ -d "\$APP\/Contents\/Resources\/armor\/tools\/colosseum" \]/);
  const plist = (marker) => {
    const start = source.indexOf(marker);
    const open = source.indexOf('\n', start);
    const close = source.indexOf('\nENTXML', open);
    return source.slice(open, close);
  };
  const jdkPlist = plist('cat > "$JDK_ENTITLEMENTS"');
  const nodePlist = plist('cat > "$NODE_ENTITLEMENTS"');
  assert.match(jdkPlist, /allow-dyld-environment-variables/);
  assert.match(jdkPlist, /allow-unsigned-executable-memory/);
  assert.match(nodePlist, /allow-unsigned-executable-memory/);
  assert.doesNotMatch(nodePlist, /allow-dyld-environment-variables/);
  assert.doesNotMatch(nodePlist, /disable-library-validation/);
});
