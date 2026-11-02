import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { loadIdentity } from '../armor.mjs';
import { ensurePrivateDirectory } from '../platform.mjs';
import crypto from 'node:crypto';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
function run(file, args) { return spawnSync(process.execPath, [path.join(root, file), ...args], { encoding: 'utf8', timeout: 15000 }); }
function temp(t) {
  const dir = process.platform === 'win32'
    ? path.join(os.homedir(), '.scripture-windows-fixture-' + crypto.randomBytes(8).toString('hex'))
    : fs.mkdtempSync(path.join(os.tmpdir(), 'scripture windows fixture '));
  if (process.platform === 'win32') ensurePrivateDirectory(dir);
  t.after(() => fs.rmSync(dir, { recursive: true, force: true })); return dir;
}

test('identity CLI handles spaces, creates PQ identity, and repeated invocation preserves every key byte', (t) => {
  const dir = path.join(temp(t), 'private identity');
  const first = run('armor.mjs', ['identity', '--identity-dir', dir, '--label', 'Windows fixture']);
  assert.equal(first.status, 0, first.stderr);
  const before = fs.readFileSync(path.join(dir, 'identity.json'));
  const id = loadIdentity(dir);
  assert.ok(id.kemPub && id.kemPriv && id.mldsaPub && id.mldsaPriv);
  const second = run('armor.mjs', ['identity', '--identity-dir', dir, '--label', 'Do not replace']);
  assert.equal(second.status, 0, second.stderr);
  assert.deepEqual(fs.readFileSync(path.join(dir, 'identity.json')), before);
  assert.equal(loadIdentity(dir).label, 'Windows fixture');
});

test('npm-style symlink CLI entry is executable, not a silent no-op', { skip: process.platform === 'win32' ? 'Windows npm uses .cmd shims rather than symlinks' : false }, (t) => {
  const dir = temp(t); const entry = path.join(dir, 'scripture-armor');
  fs.symlinkSync(path.join(root, 'armor.mjs'), entry);
  const result = spawnSync(process.execPath, [entry, 'identity', '--identity-dir', path.join(dir, 'store')], { encoding: 'utf8', timeout: 15000 });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(fs.existsSync(path.join(dir, 'store', 'identity.json')));
});

test('missing identity refuses daemon startup without manufacturing keys', (t) => {
  const dir = path.join(temp(t), 'missing');
  const result = run('vaultd.mjs', ['serve', '--identity-dir', dir]);
  assert.equal(result.status, 78, result.stderr);
  assert.equal(fs.existsSync(path.join(dir, 'identity.json')), false);
});

test('health without a daemon is an error, never a healthy status', (t) => {
  const result = run('vaultd.mjs', ['health', '--identity-dir', path.join(temp(t), 'missing')]);
  assert.equal(result.status, 1, result.stderr);
  assert.doesNotMatch(result.stdout, /"ok":true/);
});

test('Windows approver refuses same-user enrollment before any files are created (platform-mocked)', (t) => {
  const dir = path.join(temp(t), 'approver');
  const url = new URL('../approverd.mjs', import.meta.url);
  const script = `Object.defineProperty(process,'platform',{value:'win32'}); process.argv=[process.execPath,${JSON.stringify(fileURLToPath(url))},'enroll','--dir',${JSON.stringify(dir)}]; await import(${JSON.stringify(url.href)});`;
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 10000 });
  assert.equal(result.status, 78, result.stderr);
  assert.match(result.stderr, /separately installed native SCM approver/);
  assert.equal(fs.existsSync(dir), false);
});

test('Windows approval verification refuses caller-selected endpoints (platform-mocked)', () => {
  const url = new URL('../approverd.mjs', import.meta.url);
  const script = `Object.defineProperty(process,'platform',{value:'win32'}); const {approverVerify}=await import(${JSON.stringify(url.href)}); console.log(JSON.stringify(await approverVerify('unreachable','123456','test')));`;
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 10000 });
  assert.equal(result.status, 0, result.stderr);
  const data = JSON.parse(result.stdout); assert.equal(data.ok, false); assert.match(data.error, /windows-approver-endpoint-override-refused/);
});
