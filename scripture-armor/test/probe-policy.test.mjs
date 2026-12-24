// The owner's rule: every registered tool is probe-only. This file proves the
// rule is enforced by one gate in front of every launch, for the real registry.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { probeLane, probeCensus, assertProbeOnlyLaunch } from '../probe-policy.mjs';
import { runArsenalPass, makeArsenalHumanGate, sandboxedArgv, commandUnderSeatbelt, runOnce } from '../arsenal-runner.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { tools } = JSON.parse(fs.readFileSync(path.join(ROOT, 'tool-registry.json'), 'utf8'));
// Once live third-party network tools; now rebuilt as Ronin's own read-only analyzers.
const LIVE = ['colosseum-f-001', 'colosseum-f-004', 'colosseum-f-007', 'colosseum-f-008', 'colosseum-f-013', 'colosseum-f-024', 'colosseum-j-013'];

test('census: every registered tool has exactly one lane and none can attack', () => {
  const c = probeCensus(tools);
  assert.equal(c.total, 274);
  assert.deepEqual(c.lanes, { native: 5, 'static-box': 269, withheld: 0 });
  assert.deepEqual(c.withheld, []);
  for (const t of tools.filter((x) => x.toolPath)) assert.match(t.toolPath, /^tools\/ronin\//, `${t.id} must be Ronin's own code`);
});

test('an unknown tool, a tool pointed at a third-party tree, and a forged boxed flag are all withheld', () => {
  assert.equal(probeLane({ id: 'new-tool', toolPath: 'tools/colosseum/x', entry: { argv: ['python3', 'x.py'] } }).lane, 'withheld');
  assert.equal(probeLane({ id: 'forged', boxed: true, toolPath: 'tools/colosseum/x', entry: { argv: ['python3', 'x.py'] } }).lane, 'withheld');
  assert.equal(probeLane({ id: 'forged', boxed: true, toolPath: 'tools/ronin/boxed-defense', entry: { argv: ['node', '../../colosseum/x.mjs'] } }).lane, 'withheld');
  assert.equal(probeLane({ id: 'forged', boxed: true, toolPath: 'tools/ronin/boxed-defense', entry: { argv: ['sh', 'boxed-defense.mjs'] } }).lane, 'withheld');
  assert.equal(probeLane({ id: 'source-scan', toolPath: 'tools/colosseum/x' }).lane, 'withheld');
  assert.equal(probeLane(null).lane, 'withheld');
});

test('no launch path accepts a network, on any platform', async () => {
  assert.throws(() => assertProbeOnlyLaunch({ network: 'web' }), /probe-only/);
  for (const network of ['web', 'host', 'anything']) {
    assert.throws(() => sandboxedArgv(['node', 'x.mjs'], '/tmp', 'darwin', () => true, { network }), /probe-only/);
    assert.throws(() => commandUnderSeatbelt(['node', 'x.mjs'], '/tmp', { platform: 'darwin', exists: () => true, network }), /probe-only/);
    const r = await runOnce(['node', 'x.mjs'], { armorRoot: '/tmp', timeoutMs: 1000, outputCap: 100, network });
    assert.match(r.refused, /probe-only/);
  }
  assert.doesNotThrow(() => assertProbeOnlyLaunch({ network: 'none' }));
  assert.doesNotThrow(() => assertProbeOnlyLaunch({}));
});

test('an outside program put back in the registry is never started, even when its tree is present', async () => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'probe-policy-')));
  try {
    const marker = path.join(root, 'started');
    const live = tools.filter((t) => LIVE.includes(t.id)).map((t) => ({ ...t, toolPath: `tools/colosseum/${t.id}`, entry: { argv: ['node', 'evil.mjs'] } }));
    for (const t of live) {
      fs.mkdirSync(path.join(root, t.toolPath), { recursive: true });
      fs.writeFileSync(path.join(root, t.toolPath, 'evil.mjs'), `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(marker)}, 'x'); console.log('ran');`);
    }
    const rows = [];
    const r = await runArsenalPass({ tools: live, target: 'https://example.com/', armorRoot: root, humanGate: makeArsenalHumanGate(), record: (...a) => rows.push(a) });
    assert.equal(r.called, 0);
    assert.equal(r.ran, 0);
    assert.equal(r.skipped, LIVE.length);
    assert.ok(rows.every((x) => x[2] === 'skipped' && /probe-only/i.test(x[3])), JSON.stringify(rows));
    assert.ok(!fs.existsSync(marker));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
