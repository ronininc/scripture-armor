// A tool counts as wired only when it runs in the sealed box, reports what was
// planted for it, stays quiet on a neutral file, and a failure looks different
// from a clean result.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { runCodeBox, codeBoxAvailability } from '../tools/ronin/scanner-box/code-box.mjs';
import { planTools } from '../code-scan-loop.mjs';
import { profileById } from '../tools/ronin/boxed-defense/analyze.mjs';

const { ok, reason } = codeBoxAvailability();
const { tools } = JSON.parse(fs.readFileSync(new URL('../tool-registry.json', import.meta.url), 'utf8'));
const plan = planTools(tools);
const vectors = JSON.parse(fs.readFileSync(new URL('./fixtures/scanner-box-fixtures.json', import.meta.url), 'utf8'));

test('inventory: 269 analyzers and 3 reading stages take part, 2 stages do not', () => {
  assert.equal(plan.profiles.length + plan.modules.length, 269);
  assert.deepEqual([...plan.natives].sort(), ['format-inspection', 'rea-inspection', 'source-scan']);
  assert.equal(plan.skipped.length, 2);
});

test('every artifact analyzer reports its own planted sample and nothing in a neutral file', { skip: !ok && reason, timeout: 60000 }, async () => {
  const files = plan.profiles.map((id) => ({ name: `s/${id}.dat`, data: Buffer.from(`${profileById(id).stringIndicators[0]}\n`) }));
  files.push({ name: 'neutral.dat', data: Buffer.from('zzzz\n') });
  const missing = [];
  for (let i = 0; i < plan.profiles.length; i += 70) {
    const ids = plan.profiles.slice(i, i + 70), names = new Set(ids.map((id) => `s/${id}.dat`));
    const r = await runCodeBox({ files: files.filter((f) => names.has(f.name) || f.name === 'neutral.dat'), job: { profiles: ids, depth: 1 } });
    assert.equal(r.ok, true, r.reason);
    assert.deepEqual(r.result.failed, []);
    assert.equal(r.result.ran.length, ids.length);
    assert.equal(r.result.traces['neutral.dat'], undefined);
    for (const id of ids) if (!(r.result.traces[`s/${id}.dat`] || []).includes(id)) missing.push(id);
  }
  assert.deepEqual(missing, []);
});

test('a word that stands somewhere in a file is never called a flaw: every finding of a named tool names a line', { skip: !ok && reason, timeout: 60000 }, async () => {
  // Safe files with the words the named tools used to jump at: a guarded LSASS, SNMP version 3, a token from the environment, a password policy, a rule in ordinary code that looks like one for sudo.
  const safe = {
    'baseline/lsass-guard.cmd': '@echo off\nreg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f\n',
    'etc/snmp/snmpd.conf': 'agentaddress udp:127.0.0.1:161\n# The old "rocommunity public" line is gone.\nrouser monitor authpriv\n',
    'app/directory.py': 'import os\n\nconnection = connect(server, user=USER, password=os.environ["LDAP_PASSWORD"])\n',
    'infra/account.tf': 'resource "aws_iam_account_password_policy" "account" {\n  minimum_password_length        = 16\n  allow_users_to_change_password = true\n}\n',
    'src/merge.js': 'const pick = (value, key) => (key in value ? value[key] : null);\nconst PHRASE = (await text()).trim();\nexport { pick, PHRASE };\n',
  };
  const r = await runCodeBox({ files: Object.entries(safe).map(([name, text]) => ({ name, data: Buffer.from(text) })), job: { profiles: plan.profiles, depth: 2 } });
  assert.equal(r.ok, true, r.reason); assert.deepEqual(r.result.failed, []);
  assert.deepEqual(r.result.findings.map((f) => `${f.tool} ${f.file}:${f.line} ${f.cls}`), []);
  assert.ok(Object.keys(r.result.traces).length, 'the words are still noted as traces');
});

test('the other analyzers and reading stages each find a planted flaw; an unknown tool is a failure, not a clean result', { skip: !ok && reason, timeout: 60000 }, async () => {
  const { samplesFromFixtureDoc, builtinSamples } = await import('../tools/ronin/scanner-box/fixtures.mjs');
  const files = [...samplesFromFixtureDoc(vectors), ...builtinSamples()].map((s) => ({ name: s.name, data: s.data }));
  files.push({ name: 'a.js', data: Buffer.from('eval(req.body.x);\n') }, { name: 'b.pdf', data: Buffer.from('%PDF-1.4\n/JavaScript\n') }, { name: 'c.pdf', data: Buffer.from('%PDF-1.4\n1 0 obj << /OpenAction 2 0 R >> endobj\n2 0 obj << /S /Launch /F (setup) >> endobj\n') });
  const r = await runCodeBox({ files, job: { natives: plan.natives, modules: plan.modules, profiles: ['no-such-tool'], depth: 1 } });
  assert.equal(r.ok, true, r.reason);
  const by = new Set(r.result.findings.map((f) => f.tool));
  for (const id of [...plan.natives, ...plan.modules.map((m) => m.id)]) assert.ok(by.has(id), id);
  assert.ok(r.result.limits.some((l) => l.file === 'b.pdf'), 'format inspection says what it cannot open');
  assert.deepEqual(r.result.failed.map((f) => f.id), ['no-such-tool']);
  assert.ok(!r.result.ran.includes('no-such-tool'));
});
