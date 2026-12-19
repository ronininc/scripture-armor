// Owner ruling 2026-12-09 (t813/t814): arsenal must really run; honest states;
// mis-resolved entries fixed; offensive detectors stay boxed.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { probeEntryPoint } from '../arsenal-runner.mjs';

const reg = JSON.parse(fs.readFileSync(new URL('../tool-registry.json', import.meta.url), 'utf8'));
const tools = reg.tools || reg;
const by = Object.fromEntries(tools.map((t) => [t.id, t]));
const templates = JSON.parse(fs.readFileSync(new URL('../arsenal-templates.json', import.meta.url), 'utf8'));
const runner = fs.readFileSync(new URL('../arsenal-runner.mjs', import.meta.url), 'utf8');

test('remaining g-no-path Colosseum entries are boxed Ronin analyzers and native stage tools stay unbound', () => {
  const audit = JSON.parse(fs.readFileSync(new URL('../audit/arsenal-audit-post.json', import.meta.url), 'utf8'));
  assert.equal(audit.counts['a-templated'], 269);
  assert.equal(audit.counts['g-no-path'], 5);
  assert.equal(by['colosseum-a-008'].boxed, true);
  assert.equal(by['colosseum-a-008'].unavailable, undefined);
  assert.equal(by['format-inspection'].toolPath, undefined);
});

test('former not-runnable InQL / ike-scan / onesixtyone are boxed Ronin analyzers', () => {
  for (const id of ['colosseum-f-002', 'colosseum-j-009', 'colosseum-j-010', 'colosseum-a-005', 'colosseum-d-024', 'colosseum-a-002-invoke-atomicredteam']) {
    assert.equal(by[id].boxed, true, id);
    assert.equal(by[id].toolPath, 'tools/ronin/boxed-defense', id);
    assert.equal(by[id].runnable, undefined, id);
    assert.equal(templates[id].boxed, true, id);
  }
});

test('GraphQL-Cop and dnsrecon keep their declared entries; jwt_tool is a boxed Ronin analyzer', () => {
  assert.deepEqual(by['colosseum-f-004'].entry.argv.slice(0, 2), ['python3', 'graphql-cop.py']);
  assert.deepEqual(by['colosseum-j-013'].entry.argv.slice(0, 2), ['python3', 'dnsrecon.py']);
  assert.equal(by['colosseum-f-005'].boxed, true);
  assert.deepEqual(by['colosseum-f-005'].entry.argv.slice(0, 2), ['node', 'boxed-defense.mjs']);
});

test('Ronin boxed detectors are templated for URL runs but stay boxed (no live host attack)', () => {
  for (const id of ['colosseum-a-002', 'colosseum-d-022', 'colosseum-f-033']) {
    assert.match(runner, new RegExp("'" + id + "': \\{ targetKind: 'url'[\\s\\S]*?boxed: true"));
    assert.equal(by[id].boxed, true);
    assert.ok(by[id].entry?.argv?.[1]?.includes('box-cli'));
  }
  assert.match(runner, /isBoxedArsenalEntry/);
  assert.match(runner, /runBoxedArsenalTool/);
  assert.match(runner, /boxed arsenal entries never run on the host/);
});

test('dnsrecon template is verified CLI shape (-d domain)', () => {
  assert.equal(templates['colosseum-j-013'].targetKind, 'url');
  assert.deepEqual(templates['colosseum-j-013'].append, ['-d', '{target.domain}', '-t', 'std']);
});

test('runner messages distinguish callable / needs-runtime / needs-build / ran on target', () => {
  assert.match(runner, /Needs runtime dependency/);
  assert.match(runner, /Needs build — source-only tree/);
  assert.match(runner, /Ran on target/);
  assert.match(runner, /Callable — the entry point answered/);
  assert.match(runner, /Makefile/);
});

test('probeEntryPoint resolves GraphQL-Cop when the tree is present', { skip: !fs.existsSync(path.join(process.env.HOME, 'armor-130-main/scripture-armor/tools/colosseum/foldable/graphql-cop/graphql-cop.py')) }, () => {
  const root = path.join(process.env.HOME, 'armor-130-main/scripture-armor');
  const e = probeEntryPoint(path.join(root, 'tools/colosseum/foldable/graphql-cop'), by['colosseum-f-004']);
  assert.equal(e.kind, 'declared');
  assert.match(e.argv[1], /graphql-cop\.py$/);
});
