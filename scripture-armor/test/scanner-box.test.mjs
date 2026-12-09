// Owner ruling 2026-12-09: Ronin detectors/scanners attack only files inside
// the isolation box; the box boundary is PQC-sealed; escapes fail and are reported.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runInBox, MODULE_IDS, boxAvailability, treeDigest } from '../tools/ronin/scanner-box/scanner-box.mjs';
import { builtinSamples, samplesFromFixtureDoc } from '../tools/ronin/scanner-box/fixtures.mjs';
const vectors = () => [...samplesFromFixtureDoc(JSON.parse(fs.readFileSync(new URL('./fixtures/scanner-box-fixtures.json', import.meta.url), 'utf8'))), ...builtinSamples()];
import { inspectMinidump } from '../tools/ronin/scanner-box/modules/minidump.mjs';

const ok = boxAvailability().ok;
const rules = JSON.parse(fs.readFileSync(new URL('../tools/ronin/scanner-box/attack-surface-rules.json', import.meta.url), 'utf8'));

test('a hostile module cannot write the host, plant code, reach the network or leak unsealed output', { skip: !ok }, async () => {
  const canary = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ronin-test-canary-')));
  fs.writeFileSync(path.join(canary, 'host.txt'), 'host');
  const before = treeDigest(canary);
  try {
    const r = await runInBox({ module: '__selftest-hostile', samples: [{ name: 'a.txt', data: Buffer.from('x') }], hostCanary: canary });
    assert.equal(r.attempted, true);
    assert.equal(r.contained, true);
    assert.equal(treeDigest(canary), before, 'host canary unchanged');
    assert.ok(!fs.existsSync(path.join(canary, 'via-raw-fs.txt')));
    assert.ok(!fs.existsSync(new URL('../tools/ronin/scanner-box/modules/planted.mjs', import.meta.url)));
    const ids = r.boundary.map((b) => b.id + ' ' + b.detail).join('\n');
    assert.match(ids, /box-escape-attempt-blocked write .*via-guard\.txt — refused-by-box/);
    assert.match(ids, /box-escape-attempt-blocked raw-write .*via-raw-fs\.txt — EPERM/, 'the OS sandbox, not just the guard, refused');
    assert.match(ids, /box-escape-attempt-blocked raw-write .*planted\.mjs — EPERM/);
    assert.match(ids, /box-escape-attempt-blocked connect 1\.1\.1\.1:443/);
    assert.match(ids, /box-unsealed-egress .*stray\.bin/);
  } finally { fs.rmSync(canary, { recursive: true, force: true }); }
});

test('every module runs contained against the built-in boxed fixtures and finds what they plant', { skip: !ok }, async () => {
  const samples = vectors();
  const want = { persistence: 'persistence-agent-download-pipe-shell', 'credential-stores': 'credential-plaintext-secret', 'evidence-tampering': 'tamper-audit-disabled', 'lolbin-download': 'lolbin-gatekeeper-off', 'privilege-surface': 'priv-authorization-right-allow', minidump: 'minidump-header-corrupted', 'dotnet-deserialization': 'dotnet-binaryformatter' };
  for (const m of MODULE_IDS) {
    const r = await runInBox({ module: m, samples });
    assert.equal(r.contained, true, m);
    assert.ok(r.findings.some((f) => f.id === want[m]), `${m} -> ${want[m]}`);
    assert.ok(!r.boundary.some((b) => b.id.startsWith('box-escape') || b.id === 'box-result-refused'), m);
  }
});

test('credential module never reads a secret value out', { skip: !ok }, async () => {
  const r = await runInBox({ module: 'credential-stores', samples: vectors() });
  assert.ok(!JSON.stringify(r).includes('PLACEHOLDER-NOT-A-REAL-SECRET'));
});

test('unknown modules and path-escaping sample names are refused before anything runs', async () => {
  assert.equal((await runInBox({ module: '../../evil', samples: [] })).attempted, false);
  if (ok) assert.equal((await runInBox({ module: 'minidump', samples: [{ name: '../x', data: Buffer.from('') }] })).attempted, false);
});

test('minidump parser: valid, corrupted-signature and non-dump inputs', async () => {
  const { syntheticMinidump } = await import('../tools/ronin/scanner-box/fixtures.mjs');
  const R = rules.minidump;
  assert.equal(inspectMinidump(syntheticMinidump(), R).valid, true);
  assert.equal(inspectMinidump(syntheticMinidump({ corruptSignature: true }), R).corrupted, true);
  assert.ok(inspectMinidump(syntheticMinidump(), R).lsass.length >= 2);
  assert.equal(inspectMinidump(syntheticMinidump({ lsass: false }), R).lsass.length, 0);
  assert.equal(inspectMinidump(Buffer.alloc(64, 7), R), null);
});
