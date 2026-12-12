// The macOS pre-sign gate refuses an unattested Mach-O, any symlink, and a
// Windows/Linux binary. These tests cover the three build fixes that make a
// real bundle pass that gate: attest the swiftc executables, copy in-tree
// JDK symlinks, and drop non-macOS Ghidra natives. The refusals stay in place.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertManifestStable,
  dereferenceInTreeSymlinks,
  loadBundleAllowlist,
  loadBundleExcludeManifest,
  recordCompiledMachOs,
  refreshBundleManifest,
  stagedFileViolation,
  stripNonMacGhidraPlatforms,
  verifyStagedAllowlist,
} from '../build-standalone.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MAIN_MACHO = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 1, 0, 0, 1]);
const HELPER_MACHO = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 2, 0, 0, 2]);
const JDK_MACHO = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 3, 0, 0, 3]);
const GHIDRA_MACHO = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 4, 0, 0, 4]);
const MAIN_REL = 'Contents/MacOS/Scripture Armor';
const HELPER_REL = 'Contents/Helpers/ArmorUpdateHelper';

function sha256(body) {
  const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body);
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function write(file, body) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, body);
}

function policy() {
  return {
    allowlist: loadBundleAllowlist(ROOT),
    manifest: loadBundleExcludeManifest(path.join(ROOT, 'bundle-exclude-manifest.json')),
  };
}

function symlinkCount(dir) {
  let count = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) count += 1;
    else if (entry.isDirectory()) count += symlinkCount(abs);
  }
  return count;
}

function armorRecord(rel, body, kind) {
  const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body);
  return { path: rel, size: bytes.length, mode: kind === 'macho' ? 0o755 : 0o644, sha256: sha256(bytes), kind };
}

test('pins stay empty and the pre-sign refusals are unchanged', () => {
  const raw = JSON.parse(fs.readFileSync(path.join(ROOT, 'bundle-allowlist.json'), 'utf8'));
  assert.deepEqual(raw.pins, []);
  const { allowlist, manifest } = policy();
  assert.equal(allowlist.pins.size, 0);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-presign-rules-'));
  try {
    const link = path.join(dir, 'LICENSE');
    write(path.join(dir, 'target'), 'license\n');
    fs.symlinkSync('target', link);
    assert.equal(stagedFileViolation('tools/jdk/legal/java.base/LICENSE', link, { allowlist, manifest }), 'symlink');
    const dll = path.join(dir, 'native.dll');
    write(dll, 'MZ');
    assert.equal(stagedFileViolation('GPL/DMG/data/os/win_x86_64/native.dll', dll, { allowlist, manifest }), 'denied extension .dll');
    const exe = path.join(dir, 'demangler.exe');
    write(exe, 'MZ');
    assert.equal(stagedFileViolation('GPL/DemanglerGnu/os/win_x86_64/demangler.exe', exe, { allowlist, manifest }), 'denied extension .exe');
    const macho = path.join(dir, 'Scripture Armor');
    write(macho, MAIN_MACHO);
    assert.equal(stagedFileViolation(MAIN_REL, macho, { allowlist, manifest }), 'unattested executable');
    const pins = new Map([[MAIN_REL, sha256(MAIN_MACHO)]]);
    assert.equal(stagedFileViolation(MAIN_REL, macho, { allowlist, manifest, machoPins: pins }), null);
    assert.equal(stagedFileViolation(MAIN_REL, macho, { allowlist, manifest, machoPins: new Map([[MAIN_REL, sha256(HELPER_MACHO)]]) }), 'unattested executable');
    const build = fs.readFileSync(path.join(ROOT, 'mac', 'build-native-app.sh'), 'utf8');
    assert.match(build, /--dereference-jdk-symlinks --strip-non-mac-ghidra/);
    assert.match(build, /--macho "Contents\/MacOS\/Scripture Armor"/);
    assert.match(build, /--macho "Contents\/Helpers\/ArmorUpdateHelper"/);
    assert.match(build, /staged JDK still contains a symlink/);
    assert.match(build, /non-macOS OS directory/);
    assert.match(fs.readFileSync(path.join(ROOT, 'mac', 'ScriptureArmorApp.swift'), 'utf8'), /url\.host == "www\.ronininc\.org"/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('records both swiftc executables beside the armor Mach-Os and still refuses anything else', () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-presign-app-'));
  const app = path.join(temp, 'Scripture Armor.app');
  const attestation = path.join(temp, 'build-attestation.json');
  const readme = 'ok\n';
  const javaRel = 'tools/jdk/bin/java';
  const ghidraRel = 'tools/ghidra/Ghidra/Features/Decompiler/os/mac_arm_64/decompile';
  try {
    write(path.join(app, MAIN_REL), MAIN_MACHO);
    write(path.join(app, HELPER_REL), HELPER_MACHO);
    write(path.join(app, 'Contents/Resources/armor/readme.txt'), readme);
    write(path.join(app, 'Contents/Resources/armor', javaRel), JDK_MACHO);
    write(path.join(app, 'Contents/Resources/armor', ghidraRel), GHIDRA_MACHO);
    fs.writeFileSync(attestation, `${JSON.stringify({
      schema: 'scripture-armor.build-attestation/1',
      files: [armorRecord('readme.txt', readme, 'file'), armorRecord(javaRel, JDK_MACHO, 'macho'), armorRecord(ghidraRel, GHIDRA_MACHO, 'macho')],
    }, null, 2)}\n`);
    const recorded = recordCompiledMachOs(attestation, app, [MAIN_REL, HELPER_REL]);
    assert.deepEqual(recorded.map((record) => record.path), [MAIN_REL, HELPER_REL]);
    assert.equal(recorded[0].sha256, sha256(MAIN_MACHO));
    assert.equal(recorded[1].sha256, sha256(HELPER_MACHO));
    assert.equal(recorded[0].kind, 'macho');
    assert.equal(recorded[0].scope, 'app-bundle');
    const doc = JSON.parse(fs.readFileSync(attestation, 'utf8'));
    assert.equal(doc.files.some((record) => record.path === MAIN_REL || record.path === HELPER_REL), false);
    assert.deepEqual(doc.compiled.map((record) => record.path), [HELPER_REL, MAIN_REL]);
    assert.equal(doc.files.some((record) => record.path === javaRel && record.sha256 === sha256(JDK_MACHO)), true);
    assert.equal(doc.files.some((record) => record.path === ghidraRel && record.sha256 === sha256(GHIDRA_MACHO)), true);
    const { allowlist, manifest } = policy();
    assert.equal(allowlist.pins.size, 0);
    const verified = verifyStagedAllowlist(app, { allowlist, manifest, attestation });
    assert.equal(verified.files, 5);

    const previous = doc.files;
    const next = [armorRecord('readme.txt', readme, 'file'), armorRecord(javaRel, JDK_MACHO, 'macho'), armorRecord(ghidraRel, GHIDRA_MACHO, 'macho')];
    assertManifestStable(path.join(app, 'Contents/Resources/armor'), previous, next.map((record) => ({ ...record })));
    assert.throws(() => assertManifestStable(path.join(app, 'Contents/Resources/armor'), previous, next.filter((record) => record.path !== 'readme.txt')), /file set does not match/);

    fs.writeFileSync(path.join(app, HELPER_REL), Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 9, 9, 9, 9]));
    assert.throws(() => verifyStagedAllowlist(app, { allowlist, manifest, attestation }), /unattested executable/);
    write(path.join(app, HELPER_REL), HELPER_MACHO);
    write(path.join(app, 'Contents/MacOS/stray'), Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 5, 0, 0, 5]));
    assert.throws(() => verifyStagedAllowlist(app, { allowlist, manifest, attestation }), /unattested executable/);
    fs.rmSync(path.join(app, 'Contents/MacOS/stray'));
    fs.symlinkSync(path.join(app, 'Contents/Resources/armor/readme.txt'), path.join(app, 'Contents/Resources/license'));
    assert.throws(() => verifyStagedAllowlist(app, { allowlist, manifest, attestation }), /symlink/);
    fs.rmSync(path.join(app, 'Contents/Resources/license'));
    write(path.join(app, 'Contents/Resources/armor/tools/ghidra/GPL/DMG/data/os/win_x86_64/native.dll'), 'MZ');
    assert.throws(() => verifyStagedAllowlist(app, { allowlist, manifest, attestation }), /denied extension \.dll/);
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test('compiled Mach-O recording refuses an escape, a symlink, a non-Mach-O, and an in-bundle attestation', () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-presign-refuse-'));
  const app = path.join(temp, 'Scripture Armor.app');
  const attestation = path.join(temp, 'build-attestation.json');
  try {
    write(path.join(app, MAIN_REL), MAIN_MACHO);
    write(path.join(app, HELPER_REL), HELPER_MACHO);
    fs.writeFileSync(attestation, JSON.stringify({ schema: 'scripture-armor.build-attestation/1', files: [] }));
    assert.throws(() => recordCompiledMachOs(attestation, app, ['../outside']), /escapes the app executable tree/);
    assert.throws(() => recordCompiledMachOs(attestation, app, ['Contents/Resources/armor/tools/jdk/bin/java']), /escapes the app executable tree/);
    write(path.join(app, 'Contents/Helpers/not-macho'), 'plain text\n');
    assert.throws(() => recordCompiledMachOs(attestation, app, ['Contents/Helpers/not-macho']), /not a Mach-O executable/);
    fs.rmSync(path.join(app, HELPER_REL));
    fs.symlinkSync(path.join(app, MAIN_REL), path.join(app, HELPER_REL));
    assert.throws(() => recordCompiledMachOs(attestation, app, [HELPER_REL]), /not a regular file/);
    const inside = path.join(app, 'Contents/Resources/attestation.json');
    write(inside, fs.readFileSync(attestation));
    assert.throws(() => recordCompiledMachOs(inside, app, [MAIN_REL]), /inside the bundle/);
    const doc = JSON.parse(fs.readFileSync(attestation, 'utf8'));
    assert.deepEqual(doc.files, []);
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test('armor refresh still tracks payload bytes when the attestation also names the app executables', () => {
  const bundle = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-presign-refresh-'));
  const baseline = path.join(os.tmpdir(), `armor-presign-base-${process.pid}.json`);
  try {
    write(path.join(bundle, 'readme.txt'), 'hello\n');
    const readme = armorRecord('readme.txt', 'hello\n', 'file');
    const appExe = {
      path: MAIN_REL, size: MAIN_MACHO.length, mode: 0o755, sha256: sha256(MAIN_MACHO), kind: 'macho', scope: 'app-bundle',
    };
    fs.writeFileSync(path.join(bundle, 'BUNDLE.json'), `${JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', files: [readme] })}\n`);
    fs.writeFileSync(baseline, `${JSON.stringify({ schema: 'scripture-armor.build-attestation/1', files: [readme], compiled: [appExe] })}\n`);
    assert.equal(refreshBundleManifest(bundle, { baseline }), 1);
    write(path.join(bundle, 'readme.txt'), 'changed\n');
    assert.throws(() => refreshBundleManifest(bundle, { baseline }), /non-Mach-O content changed/);
  } finally {
    fs.rmSync(bundle, { recursive: true, force: true });
    fs.rmSync(baseline, { force: true });
  }
});

test('in-tree JDK symlinks become regular copies and an escaping or broken link aborts', () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-presign-jdk-'));
  const jdk = path.join(temp, 'jdk');
  try {
    write(path.join(jdk, 'legal/LICENSE'), 'apache-license\n');
    fs.chmodSync(path.join(jdk, 'legal/LICENSE'), 0o640);
    write(path.join(jdk, 'bin/java'), 'java-bin');
    fs.chmodSync(path.join(jdk, 'bin/java'), 0o4755);
    fs.mkdirSync(path.join(jdk, 'legal/java.base'), { recursive: true });
    fs.symlinkSync('../LICENSE', path.join(jdk, 'legal/java.base/LICENSE'));
    fs.mkdirSync(path.join(jdk, 'legal/java.desktop'), { recursive: true });
    fs.symlinkSync('../java.base/LICENSE', path.join(jdk, 'legal/java.desktop/LICENSE'));
    fs.mkdirSync(path.join(jdk, 'legal/java.xml'), { recursive: true });
    fs.symlinkSync(path.join(jdk, 'legal/LICENSE'), path.join(jdk, 'legal/java.xml/LICENSE'));
    fs.symlinkSync('java', path.join(jdk, 'bin/java-link'));
    fs.mkdirSync(path.join(jdk, 'share/man'), { recursive: true });
    write(path.join(jdk, 'share/man/java.1'), 'man page\n');
    fs.symlinkSync('share/man', path.join(jdk, 'man'));
    const replaced = dereferenceInTreeSymlinks(jdk);
    assert.equal(replaced.replaced, 5);
    assert.equal(symlinkCount(jdk), 0);
    for (const rel of ['legal/java.base/LICENSE', 'legal/java.desktop/LICENSE', 'legal/java.xml/LICENSE']) {
      const file = path.join(jdk, rel);
      assert.equal(fs.lstatSync(file).isSymbolicLink(), false);
      assert.equal(fs.readFileSync(file, 'utf8'), 'apache-license\n');
      assert.equal(fs.lstatSync(file).mode & 0o777, 0o640);
    }
    assert.equal(fs.readFileSync(path.join(jdk, 'bin/java-link'), 'utf8'), 'java-bin');
    assert.equal(fs.lstatSync(path.join(jdk, 'bin/java-link')).mode & 0o7777, 0o755);
    assert.equal(fs.lstatSync(path.join(jdk, 'bin/java')).mode & 0o7777, 0o4755);
    assert.equal(fs.lstatSync(path.join(jdk, 'man')).isDirectory(), true);
    assert.equal(fs.lstatSync(path.join(jdk, 'man')).isSymbolicLink(), false);
    assert.equal(fs.readFileSync(path.join(jdk, 'man/java.1'), 'utf8'), 'man page\n');
    assert.equal(dereferenceInTreeSymlinks(jdk).replaced, 0);

    const outside = path.join(temp, 'outside-secret');
    write(outside, 'cellar-secret\n');
    const escape = path.join(jdk, 'legal/java.scripting/LICENSE');
    fs.mkdirSync(path.dirname(escape), { recursive: true });
    fs.symlinkSync(outside, escape);
    assert.throws(() => dereferenceInTreeSymlinks(jdk), /escapes the staged JDK/);
    assert.equal(fs.lstatSync(escape).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'cellar-secret\n');
    fs.rmSync(escape);
    const dangling = path.join(jdk, 'legal/java.naming/LICENSE');
    fs.mkdirSync(path.dirname(dangling), { recursive: true });
    fs.symlinkSync('missing-license', dangling);
    assert.throws(() => dereferenceInTreeSymlinks(jdk), /broken or loops/);
    assert.equal(fs.lstatSync(dangling).isSymbolicLink(), true);
    fs.rmSync(dangling);
    const rootLink = path.join(jdk, 'legal/root-link');
    fs.symlinkSync(jdk, rootLink);
    assert.throws(() => dereferenceInTreeSymlinks(jdk), /escapes the staged JDK/);
    assert.equal(fs.lstatSync(rootLink).isSymbolicLink(), true);
    fs.rmSync(rootLink);
    fs.mkdirSync(path.join(jdk, 'loop'), { recursive: true });
    write(path.join(jdk, 'loop/note.txt'), 'note\n');
    fs.symlinkSync('.', path.join(jdk, 'loop/again'));
    assert.throws(() => dereferenceInTreeSymlinks(jdk), /loops inside the staged JDK/);
    assert.equal(fs.readFileSync(path.join(jdk, 'loop/note.txt'), 'utf8'), 'note\n');
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test('non-macOS Ghidra OS trees and leftover dll/exe files are removed and macOS natives stay', () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-presign-ghidra-'));
  const home = path.join(temp, 'ghidra');
  const macDemangler = path.join(home, 'GPL/DemanglerGnu/os/mac_arm_64/demangler');
  const macX64 = path.join(home, 'GPL/DemanglerGnu/os/mac_x86_64/demangler');
  const macDecompile = path.join(home, 'Ghidra/Features/Decompiler/os/mac_arm_64/decompile');
  const macBytes = Buffer.from('mac-arm-demangler');
  const macX64Bytes = Buffer.from('mac-x64-demangler');
  const decompileBytes = Buffer.from('mac-decompile');
  try {
    write(path.join(home, 'Ghidra/application.properties'), 'application.version=12.2\n');
    write(macDemangler, macBytes);
    write(macX64, macX64Bytes);
    write(macDecompile, decompileBytes);
    write(path.join(home, 'GPL/DMG/data/os/win_x86_64/native.dll'), 'dll-bytes');
    write(path.join(home, 'GPL/DMG/data/os/win_arm_64/native.dll'), 'dll-bytes');
    write(path.join(home, 'GPL/DMG/data/os/mac_arm_64/libdmg.dylib'), 'dmg-mac');
    write(path.join(home, 'GPL/DemanglerGnu/os/linux_x86_64/demangler'), Buffer.from([0x7f, 0x45, 0x4c, 0x46, 1]));
    write(path.join(home, 'GPL/DemanglerGnu/os/linux_arm_64/demangler'), Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2]));
    write(path.join(home, 'GPL/DemanglerGnu/os/win_x86_64/demangler.exe'), 'MZ-exe');
    write(path.join(home, 'Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe'), 'MZ-decompile');
    write(path.join(home, 'Ghidra/Features/Decompiler/os/linux_x86_64/decompile'), 'linux-decompile');
    write(path.join(home, 'Ghidra/Features/FileFormats/os/win64/native.dll'), 'win64');
    write(path.join(home, 'Ghidra/Features/FileFormats/os/win32/native.dll'), 'win32');
    write(path.join(home, 'Ghidra/Features/FileFormats/os/linux64/native'), 'linux64');
    write(path.join(home, 'Ghidra/Features/FileFormats/os/freebsd_x86_64/native'), 'freebsd');
    write(path.join(home, 'Ghidra/Features/Base/plugin.DLL'), 'DLL');
    write(path.join(home, 'Ghidra/Features/Base/helper.EXE'), 'EXE');
    write(path.join(home, 'Ghidra/Features/Base/readme.txt'), 'keep-notes\n');
    const outside = path.join(temp, 'outside-win');
    write(path.join(outside, 'marker.txt'), 'keep-me');
    fs.symlinkSync(outside, path.join(home, 'GPL/DMG/data/os/win_x86_64-link'));
    const first = stripNonMacGhidraPlatforms(home);
    assert.ok(first.removedDirs >= 10);
    assert.equal(first.removedBinaries, 2);
    assert.ok(first.kept.some((rel) => rel.endsWith('GPL/DemanglerGnu/os/mac_arm_64')));
    assert.ok(first.kept.some((rel) => rel.endsWith('GPL/DemanglerGnu/os/mac_x86_64')));
    assert.ok(first.kept.some((rel) => rel.endsWith('Ghidra/Features/Decompiler/os/mac_arm_64')));
    assert.deepEqual(fs.readFileSync(macDemangler), macBytes);
    assert.deepEqual(fs.readFileSync(macX64), macX64Bytes);
    assert.deepEqual(fs.readFileSync(macDecompile), decompileBytes);
    assert.equal(fs.readFileSync(path.join(home, 'GPL/DMG/data/os/mac_arm_64/libdmg.dylib'), 'utf8'), 'dmg-mac');
    assert.equal(fs.readFileSync(path.join(home, 'Ghidra/Features/Base/readme.txt'), 'utf8'), 'keep-notes\n');
    for (const rel of [
      'GPL/DMG/data/os/win_x86_64',
      'GPL/DMG/data/os/win_arm_64',
      'GPL/DMG/data/os/win_x86_64-link',
      'GPL/DemanglerGnu/os/linux_x86_64',
      'GPL/DemanglerGnu/os/linux_arm_64',
      'GPL/DemanglerGnu/os/win_x86_64',
      'Ghidra/Features/Decompiler/os/win_x86_64',
      'Ghidra/Features/Decompiler/os/linux_x86_64',
      'Ghidra/Features/FileFormats/os/win64',
      'Ghidra/Features/FileFormats/os/win32',
      'Ghidra/Features/FileFormats/os/linux64',
      'Ghidra/Features/FileFormats/os/freebsd_x86_64',
      'Ghidra/Features/Base/plugin.DLL',
      'Ghidra/Features/Base/helper.EXE',
    ]) assert.equal(fs.existsSync(path.join(home, rel)), false, rel);
    assert.equal(fs.readFileSync(path.join(outside, 'marker.txt'), 'utf8'), 'keep-me');
    assert.equal(symlinkCount(home), 0);
    const second = stripNonMacGhidraPlatforms(home);
    assert.equal(second.removedDirs, 0);
    assert.equal(second.removedBinaries, 0);
    assert.deepEqual(fs.readFileSync(macDemangler), macBytes);
    const bare = fs.mkdtempSync(path.join(temp, 'not-ghidra'));
    assert.throws(() => stripNonMacGhidraPlatforms(bare), /application\.properties/);
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});
