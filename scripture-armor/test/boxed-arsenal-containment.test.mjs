// Boxed arsenal containment and human-gated intake.
// (a) boxed tools cannot reach the network or escape the box
// (b) boxed:true is enforced at runtime
// (c) runArsenalPass will not auto-fire without explicit human confirmation
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runArsenalPass, arsenalHumanGateAccepted, makeArsenalHumanGate, isBoxedArsenalEntry, probeEntryPoint } from '../arsenal-runner.mjs';
import { runInBox, boxAvailability, treeDigest } from '../tools/ronin/scanner-box/scanner-box.mjs';
import { boxedDefenseSamples } from '../tools/ronin/boxed-defense/fixtures.mjs';
import { analyzeBoxedTree, PROFILES } from '../tools/ronin/boxed-defense/analyze.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const registry = JSON.parse(fs.readFileSync(path.join(ROOT, 'tool-registry.json'), 'utf8'));
const templates = JSON.parse(fs.readFileSync(path.join(ROOT, 'arsenal-templates.json'), 'utf8'));
const audit = JSON.parse(fs.readFileSync(path.join(ROOT, 'audit', 'arsenal-audit-post.json'), 'utf8'));
const by = Object.fromEntries(registry.tools.map((t) => [t.id, t]));
const boxOk = boxAvailability().ok;
const UNWIRED_BEFORE = audit.rows.filter((r) => r.detail && String(r.detail).includes('Prior category:'));

test('human gate rejects pasteboard, scan-on-copy, and unconfirmed bar submit', () => {
  assert.equal(arsenalHumanGateAccepted(null), false);
  assert.equal(arsenalHumanGateAccepted({ confirmed: true, token: 'RUN_ARSENAL_PASS', intake: 'manual', source: 'pasteboard' }), false);
  assert.equal(arsenalHumanGateAccepted({ confirmed: true, token: 'RUN_ARSENAL_PASS', intake: 'manual', source: 'scan-on-copy' }), false);
  assert.equal(arsenalHumanGateAccepted({ confirmed: true, token: 'RUN_ARSENAL_PASS', intake: 'manual', source: 'unconfirmed-bar' }), false);
  assert.equal(arsenalHumanGateAccepted({ confirmed: true, token: 'RUN_ARSENAL_PASS', intake: 'automatic', source: 'manual-confirm' }), false);
  assert.equal(arsenalHumanGateAccepted(makeArsenalHumanGate()), true);
});

test('runArsenalPass will not auto-fire without explicit human gate confirmation', async () => {
  const records = [];
  const tools = [{ id: 'colosseum-a-004', toolPath: 'tools/ronin/boxed-defense', defaultStage: 'sandbox-review', boxed: true, boxProfile: 'colosseum-a-004', entry: { argv: ['node', 'boxed-defense.mjs', '--profile', 'colosseum-a-004'] } }];
  const refused = await runArsenalPass({ tools, target: 'https://example.com/', armorRoot: ROOT, record: (...row) => records.push(row) });
  assert.equal(refused.gated, true);
  assert.equal(refused.called, 0);
  assert.equal(refused.ran, 0);
  assert.ok(records.every((r) => r[2] === 'skipped'));
  const pasteboard = await runArsenalPass({
    tools, target: 'https://example.com/', armorRoot: ROOT,
    humanGate: { confirmed: true, token: 'RUN_ARSENAL_PASS', intake: 'manual', source: 'pasteboard' },
    record: () => {},
  });
  assert.equal(pasteboard.gated, true);
  assert.equal(pasteboard.ran, 0);
});

test('boxed:true is enforced at runtime and never falls through to host execution', async () => {
  const runner = fs.readFileSync(path.join(ROOT, 'arsenal-runner.mjs'), 'utf8');
  assert.match(runner, /if \(boxed\) \{/);
  assert.match(runner, /runBoxedArsenalTool/);
  assert.match(runner, /continue;/);
  const tool = by['colosseum-a-004'];
  assert.equal(tool.boxed, true);
  assert.equal(isBoxedArsenalEntry(tool, templates[tool.id]), true);
  const records = {};
  const result = await runArsenalPass({
    tools: [tool],
    target: 'https://example.com/',
    armorRoot: ROOT,
    humanGate: makeArsenalHumanGate(),
    record: (id, stage, state, note) => { records[id] = [state, note]; },
  });
  if (boxOk) {
    assert.equal(records[tool.id][0], 'completed', records[tool.id][1]);
    assert.match(records[tool.id][1], /PQC-sealed box/);
    assert.equal(result.ran, 1);
  } else {
    assert.equal(records[tool.id][0], 'skipped', records[tool.id][1]);
    assert.match(records[tool.id][1], /never run on the host|No OS isolation sandbox/);
    assert.equal(result.ran, 0);
  }
});

test('boxed tools cannot reach the network or escape the box', { skip: !boxOk }, async () => {
  const canary = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ronin-boxed-canary-')));
  fs.writeFileSync(path.join(canary, 'host.txt'), 'host');
  const before = treeDigest(canary);
  try {
    const hostile = await runInBox({ module: '__selftest-hostile', samples: [{ name: 'a.txt', data: Buffer.from('x') }], hostCanary: canary });
    assert.equal(hostile.contained, true);
    assert.equal(treeDigest(canary), before);
    const ids = hostile.boundary.map((b) => b.id + ' ' + b.detail).join('\n');
    assert.match(ids, /connect 1\.1\.1\.1:443/);
    const boxed = await runInBox({
      module: 'boxed-defense',
      samples: boxedDefenseSamples(),
      hostCanary: canary,
      workerArgs: ['--profile', 'colosseum-a-004'],
    });
    assert.equal(boxed.attempted, true);
    assert.equal(boxed.contained, true);
    assert.equal(treeDigest(canary), before, 'host canary unchanged after boxed defense');
    assert.ok(!boxed.boundary.some((b) => String(b.id).startsWith('box-escape') || b.id === 'box-result-refused'));
  } finally {
    fs.rmSync(canary, { recursive: true, force: true });
  }
});

test('all converted Colosseum entries resolve to boxed Ronin analyzers', () => {
  const converted = audit.rows.filter((r) => r.detail && String(r.detail).includes('Prior category:'));
  assert.equal(converted.length, 266);
  assert.equal(PROFILES.profiles.length, 266);
  for (const row of converted) {
    const tool = by[row.id];
    assert.equal(tool.boxed, true, row.id);
    assert.equal(tool.toolPath, 'tools/ronin/boxed-defense', row.id);
    assert.equal(tool.unavailable, undefined, row.id);
    assert.equal(templates[row.id].boxed, true, row.id);
    const resolved = probeEntryPoint(path.join(ROOT, tool.toolPath), tool);
    assert.equal(resolved?.kind, 'declared', row.id);
    assert.equal(path.basename(resolved.argv[1]), 'boxed-defense.mjs', row.id);
  }
  for (const id of ['colosseum-a-008', 'colosseum-c-005', 'colosseum-d-006', 'colosseum-v-021']) {
    assert.equal(by[id].boxed, true, id);
    assert.equal(by[id].toolPath, 'tools/ronin/boxed-defense', id);
  }
  const boxed = registry.tools.filter((t) => t.boxed);
  assert.equal(boxed.length, 269);
  assert.equal(audit.counts['a-templated'], 269);
  assert.equal(audit.counts['b-entry-no-template'] || 0, 0);
  assert.equal(audit.counts['c-entry-unresolved'] || 0, 0);
  assert.equal(audit.counts['f-needs-build'] || 0, 0);
  assert.equal(audit.counts['g-not-runnable'] || 0, 0);
  assert.equal(audit.counts['g-no-path'], 5);
  assert.deepEqual(audit.rows.filter((r) => r.category === 'g-no-path').map((r) => r.id), ['format-inspection', 'source-scan', 'rea-inspection', 'binary-analysis', 'execution-pass']);
  assert.equal(audit.total, 274);
});

test('boxed defensive analyzers inspect staged artifacts and never import network or child_process', () => {
  const src = fs.readFileSync(path.join(ROOT, 'tools/ronin/boxed-defense/analyze.mjs'), 'utf8')
    + fs.readFileSync(path.join(ROOT, 'tools/ronin/boxed-defense/boxed-defense.mjs'), 'utf8')
    + fs.readFileSync(path.join(ROOT, 'tools/ronin/scanner-box/modules/boxed-defense.mjs'), 'utf8');
  assert.doesNotMatch(src, /node:net|node:http|node:https|node:dgram|node:child_process|fetch\(/);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'boxed-defense-'));
  try {
    for (const sample of boxedDefenseSamples()) {
      const dest = path.join(dir, sample.name);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, sample.data);
    }
    const sliver = analyzeBoxedTree(dir, 'colosseum-a-004');
    assert.ok(sliver.some((f) => /sliver|implant-config/i.test(f.detail + f.file)));
    const secrets = analyzeBoxedTree(dir, 'colosseum-g-002');
    assert.ok(secrets.some((f) => f.id === 'boxed-private-key-header' || f.id === 'boxed-plaintext-secret-key'));
    const sudoers = analyzeBoxedTree(dir, 'colosseum-i-006');
    assert.ok(sudoers.some((f) => String(f.id).includes('nopasswd') || String(f.detail).includes('NOPASSWD')));
    assert.ok(analyzeBoxedTree(dir, 'colosseum-a-002-invoke-atomicredteam').some((f) => f.id === 'boxed-attack-definition'));
    assert.ok(analyzeBoxedTree(dir, 'colosseum-a-005').some((f) => f.id === 'boxed-report-template'));
    assert.ok(analyzeBoxedTree(dir, 'colosseum-d-024').some((f) => f.id === 'boxed-lsass-indicator'));
    assert.ok(analyzeBoxedTree(dir, 'colosseum-f-002').some((f) => f.id === 'boxed-graphql-schema'));
    assert.ok(analyzeBoxedTree(dir, 'colosseum-j-009').some((f) => f.id === 'boxed-ike-config'));
    assert.ok(analyzeBoxedTree(dir, 'colosseum-j-010').some((f) => f.id === 'boxed-snmp-config'));
    assert.ok(!JSON.stringify(analyzeBoxedTree(dir, 'colosseum-j-010')).includes('PLACEHOLDER-NOT-A-REAL-COMMUNITY'));
    assert.ok(!JSON.stringify(secrets).includes('PLACEHOLDER-NOT-A-REAL-SECRET') || secrets.every((f) => !String(f.detail).includes('PLACEHOLDER-NOT-A-REAL-SECRET')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('dashboard and review controls require manual confirmation before the arsenal pass', () => {
  const dash = fs.readFileSync(path.join(ROOT, 'dashboard.mjs'), 'utf8');
  const review = fs.readFileSync(path.join(ROOT, 'review-controls.mjs'), 'utf8');
  const mac = fs.readFileSync(path.join(ROOT, 'mac', 'ScriptureArmorApp.swift'), 'utf8');
  assert.match(dash, /arsenalHumanGateAccepted/);
  assert.match(dash, /arsenal pass was withheld/);
  assert.match(review, /arsenalConfirm:'RUN_ARSENAL_PASS'/);
  assert.match(review, /Confirm manual intake/);
  assert.doesNotMatch(review, /Running the full web test automatically/);
  assert.match(mac, /Pasteboard scan-on-copy never supplies these fields/);
  assert.match(mac, /runClipboardWebTest/);
});
