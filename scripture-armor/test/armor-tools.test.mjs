// Tool calls (armor-tools.mjs): manifest integrity, input validation, and real runs of Armor's own commands in a
// disposable HOME. Synthetic data only; no network, no Keychain.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { MANIFEST, validateInput, buildArgv, callTool, callGroup } from '../armor-tools.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('every tool maps to a command in this tree; every group names known tools; no network or AI interface', () => {
  for (const [name, t] of Object.entries(MANIFEST.tools)) {
    if (t.builtin) continue;
    assert.ok(fs.existsSync(path.join(ROOT, t.argv[0])), `${name}: ${t.argv[0]}`);
  }
  for (const [g, def] of Object.entries(MANIFEST.groups)) for (const t of def.tools) assert.ok(MANIFEST.tools[t], `${g}: ${t}`);
  const src = fs.readFileSync(path.join(ROOT, 'armor-tools.mjs'), 'utf8');
  for (const bad of ['node:http', 'node:https', 'node:net', 'fetch(', 'shell: true', 'execSync(']) assert.equal(src.includes(bad), false, bad);
});

test('input validation: unknown tool, undeclared field, missing field, flag injection, relative path, pattern', () => {
  assert.throws(() => validateInput('nope', {}), /unknown-tool/);
  assert.throws(() => validateInput('scan.file', { file: '/x', extra: '1' }), /does not take "extra"/);
  assert.throws(() => validateInput('scan.file', {}), /needs "file"/);
  assert.throws(() => validateInput('scan.file', { file: '--identity-dir' }), /may not start with "-"/);
  assert.throws(() => validateInput('scan.file', { file: 'relative/x' }), /absolute path/);
  assert.throws(() => validateInput('vault.add_secret', { id: 'Bad Id', file: '/x', purpose: 'p' }), /does not match/);
  assert.throws(() => validateInput('incidents.export_preview', { format: 'html' }), /one of/);
  assert.throws(() => validateInput('identity.create', { label: 'a\nb' }), /control characters/);
  const argv = buildArgv('vault.add_secret', validateInput('vault.add_secret', { id: 'k1', file: '/tmp/k', purpose: 'release-signing' }), '/tmp/id');
  assert.deepEqual(argv.slice(1), ['vault-add-secret', '--identity-dir', '/tmp/id', '--id', 'k1', '--file', '/tmp/k', '--purpose', 'release-signing']);
  assert.equal(buildArgv('vault.add_secret', { id: 'k1', file: '/tmp/k', purpose: 'p', label: 'L' }, '/tmp/id').includes('--label'), true);
});

test('real calls in a disposable HOME: identity, protect group, status group, scan, stop', { timeout: 240000 }, async (t) => {
  const T = fs.mkdtempSync('/tmp/sa-tools-');
  const old = { HOME: process.env.HOME, TMPDIR: process.env.TMPDIR };
  process.env.HOME = T; process.env.TMPDIR = `${T}/`;
  const id = path.join(T, 'id');
  t.after(async () => { await callTool('protection.stop', {}, { identityDir: id }); Object.assign(process.env, old); fs.rmSync(T, { recursive: true, force: true }); });
  const made = await callTool('identity.create', { label: 'TEST-ONLY tool calls' }, { identityDir: id });
  assert.equal(made.ok, true, JSON.stringify(made));
  const protect = await callGroup('protect', {}, { identityDir: id });
  assert.equal(protect.ok, true, JSON.stringify(protect).slice(0, 2000));
  assert.deepEqual(protect.results.map((r) => r.tool), ['protection.start', 'protection.status', 'incidents.collect']);
  assert.equal(protect.results[1].output.ok, true);
  const again = await callTool('protection.start', {}, { identityDir: id });
  assert.equal(again.alreadyRunning, true, 'a second start reuses the running daemon');
  const status = await callGroup('status', {}, { identityDir: id, continueOnFailure: true });
  const byTool = Object.fromEntries(status.results.map((r) => [r.tool, r]));
  assert.equal(byTool['protection.log_verify'].ok, true);
  assert.equal(byTool['lb.access'].ok, false, 'no production issuer: Little Brother access is refused');
  // 3 = entitlement refused (no production issuer). Under the keychain-tripwire harness (NODE_OPTIONS --import) lb-host
  // refuses earlier with its documented unsafe-launch code 5: it never runs with preloaded modules.
  assert.equal(byTool['lb.access'].exitCode, /--import/.test(process.env.NODE_OPTIONS ?? '') ? 5 : 3);
  assert.equal(status.ok, false, 'a group reports failure when any member fails');
  const stopFirst = await callGroup('status', {}, { identityDir: id });
  assert.equal(stopFirst.results.at(-1).tool, 'lb.access', 'without --continue-on-failure the group stops at the first failure');
  const f = path.join(T, 'sample.sh'); fs.writeFileSync(f, '#!/bin/sh\necho hello\n');
  const scan = await callTool('scan.file', { file: f }, { identityDir: id });
  assert.equal(scan.exitCode !== null, true, JSON.stringify(scan).slice(0, 800));
  assert.match(JSON.stringify(scan.output), /verdict|pass|warn|finding/i);
  const stop = await callTool('protection.stop', {}, { identityDir: id });
  assert.equal(stop.ok, true); assert.ok(stop.stopped);
  const cli = spawnSync(process.execPath, [path.join(ROOT, 'armor-tools.mjs'), 'call', 'scan.file', '--input', '{"file":"relative"}', '--identity-dir', id], { encoding: 'utf8', env: process.env });
  assert.equal(cli.status, 1); assert.match(cli.stdout, /absolute path/);
});
