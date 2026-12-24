import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { refreshBundleManifest, verifyGhidraAlreadyPruned } from '../build-standalone.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REQUIRED = ['entitlement-client.mjs', 'activation-flow.mjs', 'activation-record.mjs', 'ui/scripture-armor-crest-ronin.png', 'mac/ScriptureArmorApp.swift', 'mac/build-native-app.sh'];

test('release signing refreshes Mach-O hashes only, and refuses a changed file set', () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-manifest-refresh-'));
  try {
    const payload = path.join(temp, 'tools', 'ghidra', 'native-bin');
    fs.mkdirSync(path.dirname(payload), { recursive: true });
    const before = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 1, 2, 3, 4]);
    fs.writeFileSync(payload, before, { mode: 0o755 });
    fs.writeFileSync(path.join(temp, 'readme.txt'), 'hello\n');
    const hash = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
    fs.writeFileSync(path.join(temp, 'BUNDLE.json'), JSON.stringify({
      schema: 'scripture-armor.standalone-bundle/1', version: 'test', files: [
        { path: 'readme.txt', size: 6, sha256: hash('hello\n') },
        { path: 'tools/ghidra/native-bin', size: before.length, sha256: hash(before) },
      ],
    }));
    const baseline = path.join(os.tmpdir(), `armor-att-${process.pid}.json`);
    fs.writeFileSync(baseline, JSON.stringify({
      schema: 'scripture-armor.build-attestation/1',
      files: [
        { path: 'readme.txt', kind: 'file', size: 6, sha256: hash('hello\n') },
        { path: 'tools/ghidra/native-bin', kind: 'macho', size: before.length, sha256: hash(before) },
      ],
    }));
    const signed = Buffer.concat([before, Buffer.from('signed')]);
    fs.writeFileSync(payload, signed);
    assert.equal(refreshBundleManifest(temp, { baseline }), 2);
    const manifest = JSON.parse(fs.readFileSync(path.join(temp, 'BUNDLE.json'), 'utf8'));
    assert.deepEqual(manifest.files.map((record) => record.path), ['readme.txt', 'tools/ghidra/native-bin']);
    assert.equal(manifest.files.find((r) => r.path.endsWith('native-bin')).sha256, hash(signed));
    assert.equal(manifest.files.some((r) => r.path === 'BUNDLE.json'), false);
    fs.writeFileSync(path.join(temp, 'readme.txt'), 'changed\n');
    assert.throws(() => refreshBundleManifest(temp, { baseline }), /non-Mach-O content changed/);
    fs.writeFileSync(path.join(temp, 'readme.txt'), 'hello\n');
    fs.writeFileSync(path.join(temp, 'readme.txt'), Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 9, 9, 9, 9]));
    assert.throws(() => refreshBundleManifest(temp, { baseline }), /non-Mach-O content changed/);
    fs.writeFileSync(path.join(temp, 'readme.txt'), 'hello\n');
    const inside = path.join(temp, 'swapped-attestation.json');
    fs.copyFileSync(baseline, inside);
    assert.throws(() => refreshBundleManifest(temp, { baseline: inside }), /inside the bundle/);
    fs.rmSync(inside, { force: true });
    fs.writeFileSync(path.join(temp, 'BUNDLE.json'), JSON.stringify({
      schema: 'scripture-armor.standalone-bundle/1', version: 'test', files: [
        { path: 'readme.txt', kind: 'macho', size: 1, sha256: 'ab'.repeat(32) },
      ],
    }));
    assert.equal(refreshBundleManifest(temp, { baseline }), 2);
    fs.writeFileSync(path.join(temp, 'extra.txt'), 'nope');
    assert.throws(() => refreshBundleManifest(temp, { baseline }), /file set does not match/);
    fs.rmSync(baseline, { force: true });
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test('pre-pruned Ghidra mode verifies version and refuses any surviving denied path', () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-prepruned-contract-'));
  const props = path.join(temp, 'Ghidra', 'application.properties');
  fs.mkdirSync(path.dirname(props), { recursive: true });
  fs.writeFileSync(props, 'application.version=11.4.2\n');
  const manifest = { ghidraVersion: '11.4.2', deny: [{ path: 'docs' }], denyIfPresent: [{ path: 'build' }] };
  assert.deepEqual(verifyGhidraAlreadyPruned(temp, { manifest }), { entries: 2 });
  fs.mkdirSync(path.join(temp, 'docs'));
  assert.throws(() => verifyGhidraAlreadyPruned(temp, { manifest }), /still contains denied path: docs/);
  fs.rmSync(temp, { recursive: true, force: true });
});

test('standalone bundle refuses fake-only prerequisites before writing output', () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-standalone-contract-'));
  const ghidra = path.join(temp, 'ghidra');
  const jdk = path.join(temp, 'jdk');
  const ghidraExe = path.join(ghidra, 'support', process.platform === 'win32' ? 'analyzeHeadless.bat' : 'analyzeHeadless');
  const javaExe = path.join(jdk, 'bin', process.platform === 'win32' ? 'java.exe' : 'java');
  fs.mkdirSync(path.dirname(ghidraExe), { recursive: true });
  fs.mkdirSync(path.dirname(javaExe), { recursive: true });
  fs.writeFileSync(ghidraExe, 'fixture', { mode: 0o700 });
  fs.writeFileSync(javaExe, 'fixture', { mode: 0o700 });
  const out = path.join(temp, 'bundle');
  assert.throws(() => execFileSync(process.execPath, [path.join(ROOT, 'build-standalone.mjs'), '--out', out, '--ghidra-home', ghidra, '--jdk-home', jdk], { stdio: 'pipe' }), /Command failed/);
  assert.equal(fs.existsSync(out), false);
  fs.rmSync(temp, { recursive: true, force: true });
});

test('real standalone bundle closes dashboard imports, isolates product policy and records runnable prerequisites', { skip: !(process.env.SCRIPTURE_GHIDRA_HOME && (process.env.SCRIPTURE_JDK_HOME || process.env.JAVA_HOME)) && 'Requires verified real Ghidra/JDK' }, () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-real-standalone-'));
  const out = path.join(temp, 'bundle');
  try {
  const jdkHome = process.env.SCRIPTURE_JDK_HOME || process.env.JAVA_HOME;
  const args = [path.join(ROOT, 'build-standalone.mjs'), '--out', out, '--ghidra-home', process.env.SCRIPTURE_GHIDRA_HOME, '--jdk-home', jdkHome];
  if (process.env.SCRIPTURE_CLONE_RUNTIMES === '1') args.push('--clone-runtimes');
  if (process.env.SCRIPTURE_PREPRUNED_GHIDRA === '1') args.push('--prepruned-ghidra');
  execFileSync(process.execPath, args, { stdio: 'pipe', timeout: 180000 });
  const manifest = JSON.parse(fs.readFileSync(path.join(out, 'BUNDLE.json'), 'utf8'));
  const records = new Map(manifest.files.map((record) => [record.path, record]));
  for (const rel of REQUIRED) {
    assert.ok(records.get(rel)?.size > 0, `${rel} is missing from the hashed standalone closure`);
    assert.match(records.get(rel).sha256, /^[a-f0-9]{64}$/);
  }
  const dashboard = fs.readFileSync(path.join(out, 'dashboard.mjs'), 'utf8');
  const imports = [...dashboard.matchAll(/from\s+['"]\.\/([^'"]+)['"]/g)].map((match) => match[1]);
  for (const rel of imports) assert.ok(records.has(rel), `dashboard import ${rel} is absent from BUNDLE.json`);
  assert.equal(manifest.product, 'standalone');
  assert.equal(manifest.prerequisites.requiresExternalNode, true);
  assert.ok(manifest.prerequisites.checks.includes('native-decompiler-start'));
  const home = path.join(temp, 'synthetic-home'); fs.mkdirSync(home);
  const query = JSON.parse(execFileSync(process.execPath, [path.join(out, 'product-paths.mjs'), '--home', home], { encoding: 'utf8' }));
  assert.equal(query.identityDir, path.join(home, '.scripture-armor'));
  assert.equal(query.serviceLabel, 'org.ronininc.scripture-vaultd');
  const other = path.join(home, '.kingmaker', 'scripture-armor'); fs.mkdirSync(other, { recursive: true });
  fs.writeFileSync(path.join(other, 'identity.json'), 'synthetic opposing-store sentinel, not key material');
  for (const script of ['armor.mjs', 'vaultd.mjs', 'launch.mjs']) {
    const args = script === 'armor.mjs' ? ['identity'] : script === 'vaultd.mjs' ? ['status'] : [];
    assert.throws(() => execFileSync(process.execPath, [path.join(out, script), ...args, '--identity-dir', other], { env: { ...process.env, HOME: home }, stdio: 'pipe', timeout: 10000 }), /Command failed/);
  }
  assert.equal(fs.readFileSync(path.join(other, 'identity.json'), 'utf8'), 'synthetic opposing-store sentinel, not key material');
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});
