// Owner rule: every named tool looks for real flaws. A tool counts only when it
// has checks of its own, finds each flaw planted for it on the right line, stays
// silent on the safe version, and does so inside the sealed box.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { planTools } from '../code-scan-loop.mjs';
import { CHECKS, CLASS_INFO, FAMILIES } from '../tools/ronin/tool-flaws/index.mjs';
import { copies, fileView, readChecks } from '../tools/ronin/tool-flaws/reader.mjs';
import { codeBoxAvailability, runCodeBox } from '../tools/ronin/scanner-box/code-box.mjs';
import { textOf } from '../tools/ronin/scanner-box/code-tools.mjs';
import { buildReports } from '../bounty.mjs';
import { heldOut, lint, lintClass, prove, samplesOf, stalls } from './helpers/tool-flaws.mjs';

const { tools } = JSON.parse(fs.readFileSync(new URL('../tool-registry.json', import.meta.url), 'utf8')), plan = planTools(tools);
const looksFor = JSON.parse(fs.readFileSync(new URL('../tools/ronin/tool-flaws/looks-for.json', import.meta.url), 'utf8'));
const samples = Object.assign({}, ...(await Promise.all(Object.keys(FAMILIES).map((f) => samplesOf(f))))), unseen = {};
// Two rounds, by different people: what the first round missed was repaired before the second one was written.
for (const round of ['held-out/', 'held-out-2/']) for (const f of Object.keys(FAMILIES)) for (const [id, s] of Object.entries(await samplesOf(f, round))) { const u = (unseen[id] ??= { bad: [], good: [] }); u.bad.push(...(s.bad ?? [])); u.good.push(...(s.good ?? [])); }

test('every named tool has flaw checks of its own, and none is left that only looks for traces', () => {
  assert.deepEqual(plan.profiles.filter((id) => !CHECKS[id]?.length), []); assert.deepEqual(Object.keys(CHECKS).filter((id) => !plan.profiles.includes(id)), []); assert.equal(plan.traceOnly, 0);
});
test('each tool finds every flaw planted for it and leaves the safe versions alone', () => assert.deepEqual(plan.profiles.flatMap((id) => prove(id, CHECKS[id], samples[id])), []));
test('each finding is worded for someone who is not a programmer, and each kind of flaw can be reported', () => assert.deepEqual([...plan.profiles.flatMap((id) => lint(id, CHECKS[id], CLASS_INFO)), ...Object.entries(CLASS_INFO).flatMap(([c, i]) => lintClass(c, i))], []));
test('skipping checks by their words changes no answer, for any check on any sample', () => {
  // Tool by tool, so the room for its translated patterns is free again before the next one.
  const views = [samples, unseen].flatMap((set) => Object.entries(set).flatMap(([id, { bad = [], good = [] }]) => [...bad, ...good].map(([name, text]) => [`${id} ${name}`, fileView(name, text)]))), differ = [];
  for (const [id, checks] of Object.entries(CHECKS)) { const own = copies(); for (const [name, v] of views) if (JSON.stringify(readChecks(checks, v, { own })) !== JSON.stringify(readChecks(checks, v, { own, skip: false }))) differ.push(`${id} on ${name}`); }
  assert.deepEqual(differ, []);
});
test('no pattern can be stalled by hostile text', () => assert.deepEqual(plan.profiles.flatMap((id) => stalls(id, CHECKS[id], samples[id])), []));
// Nobody who had not seen the checks wrote samples for these three. They are proven on their writer's samples only, and README says so.
const UNMEASURED = ['colosseum-v-017', 'colosseum-v-018', 'colosseum-v-020'];
test('flaws planted by someone who had not seen the checks: nine in ten are found, and safe files stay quiet', () => {
  const all = plan.profiles.map((id) => heldOut(id, CHECKS[id] ?? [], unseen[id] ?? {})), n = (k) => all.reduce((t, r) => t + (Array.isArray(r[k]) ? r[k].length : r[k]), 0);
  assert.deepEqual(plan.profiles.filter((id) => !(unseen[id]?.bad?.length && unseen[id]?.good?.length)).sort(), UNMEASURED, 'every other tool has unseen samples');
  assert.ok(n('found') / (n('found') + n('missed')) >= 0.9, `found ${n('found')}, missed ${n('missed')}`); assert.ok(n('alarms') / (n('alarms') + n('quiet')) <= 0.05, `false alarms: ${n('alarms')} of ${n('alarms') + n('quiet')}`);
});
test('the owner can read what every tool looks for, in one plain sentence of its own', () => {
  assert.deepEqual(Object.keys(looksFor), tools.map((t) => t.id)); const all = Object.values(looksFor);
  assert.deepEqual(Object.entries(looksFor).filter(([, s]) => !/^[A-Z0-9][^\n]{28,218}\.$/.test(s)), []); assert.equal(new Set(all).size, all.length);
});
test('text is text in every way Windows saves it, and a program is not', () => {
  assert.equal(textOf(Buffer.from('a=1')), 'a=1'); assert.equal(textOf(Buffer.from('\ufeffa=1')), 'a=1'); assert.equal(textOf(Buffer.from('\ufeffa=1\r\n', 'utf16le')), 'a=1\r\n'); assert.equal(textOf(Buffer.from('\ufeffa=1', 'utf16le').swap16()), 'a=1');
  assert.equal(textOf(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0, 0, 1])), null); assert.equal(textOf(Buffer.from([0xff, 0xfe, 0x41])), null);
});
test('a report on a named tool\'s finding says how someone gets in', () => {
  for (const [cls, i] of Object.entries(CLASS_INFO)) { const [r] = buildReports({ findings: [{ id: 'x', cls, file: 'a', line: 1, detail: 'd', tools: [] }] }, { confirmed: true, excluded: [] }); assert.deepEqual([r.type, r.cwe, r.how], [i.title, i.cwe, i.how]); }
});
const { ok, reason } = codeBoxAvailability();
test('in the sealed box, each tool reports the flaw planted for it by name', { skip: !ok && reason, timeout: 180000 }, async () => {
  const missing = [];
  for (let i = 0; i < plan.profiles.length; i += 60) {
    const ids = plan.profiles.slice(i, i + 60), files = ids.map((id) => ({ id, name: `${id}/${samples[id]?.bad?.[0]?.[0] ?? 'none'}`, data: Buffer.from(samples[id]?.bad?.[0]?.[1] ?? '\n'), line: samples[id]?.bad?.[0]?.[2] }));
    const r = await runCodeBox({ files: files.map(({ name, data }) => ({ name, data })), job: { profiles: ids, depth: 2 } });
    assert.equal(r.ok, true, r.reason); assert.deepEqual(r.result.failed, []);
    for (const f of files) if (!r.result.findings.some((x) => x.tool === f.id && x.file === f.name && x.line === f.line)) missing.push(f.id);
  }
  assert.deepEqual(missing, []);
});
