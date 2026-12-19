// Ronin Sudoers Audit (owner ruling 2026-12-09): the read-only replacement
// for Sudo_Killer. Each misconfiguration Sudo_Killer looked for is detected
// here from sudoers text alone; nothing is exploited, sudo is never run, and
// Sudo_Killer's prebuilt exploit binaries are excluded from the bundle.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseSudoers, auditParsed, permissionFindings, auditPaths, logicalLines, LOADER_ENV_VARS } from '../tools/ronin/sudoers-audit/sudoers-audit.mjs';
import { probeEntryPoint, runArsenalPass, makeArsenalHumanGate } from '../arsenal-runner.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, '..');
const TOOL = path.join(ROOT, 'tools', 'ronin', 'sudoers-audit');
const rules = (text) => auditParsed(parseSudoers(text), { file: 'f' }).map((f) => f.rule);
const sev = (text, rule) => auditParsed(parseSudoers(text), { file: 'f' }).find((f) => f.rule === rule)?.severity;
const SECURE = 'Defaults secure_path="/usr/bin:/bin"\n';

test('every Sudo_Killer misconfiguration class is detected from sudoers text', () => {
  assert.equal(sev(SECURE + 'alice ALL=(ALL) NOPASSWD: ALL', 'nopasswd-all'), 'critical');
  assert.equal(sev(SECURE + 'bob ALL=(root) NOPASSWD: /usr/bin/vim', 'nopasswd-shell-escape'), 'high');
  assert.equal(sev(SECURE + 'bob ALL=(root) /usr/bin/find', 'shell-escape'), 'medium');
  assert.equal(sev(SECURE + 'carol ALL=(ALL, !root) /usr/bin/id', 'runas-negation-root'), 'high');
  assert.equal(sev(SECURE + 'Defaults !env_reset', 'env-reset-disabled'), 'high');
  assert.equal(sev(SECURE + 'Defaults !authenticate', 'authenticate-disabled'), 'high');
  assert.equal(sev(SECURE + 'erin ALL=(root) sudoedit /var/www/*/conf', 'sudoedit-wildcard'), 'high');
  assert.equal(sev(SECURE + 'dave ALL=(root) /bin/systemctl restart *', 'wildcard-command'), 'medium');
  assert.equal(sev(SECURE + 'frank ALL=(root) SETENV: /usr/local/bin/deploy', 'setenv-tag'), 'medium');
  assert.equal(sev(SECURE + 'Defaults timestamp_timeout=-1', 'long-timestamp'), 'low');
  assert.ok(rules('alice ALL=(root) /usr/bin/id').includes('no-secure-path'));
});

test('loader variables kept through env_keep are caught, including the macOS DYLD_* analog of LD_PRELOAD', () => {
  const found = auditParsed(parseSudoers(SECURE + 'Defaults env_keep += "LD_PRELOAD DYLD_INSERT_LIBRARIES PATH"'), { file: 'f' }).filter((f) => f.rule === 'env-keep-loader');
  assert.equal(found.length, 2, 'LD_PRELOAD and DYLD_INSERT_LIBRARIES, not PATH');
  assert.ok(found.some((f) => f.detail.includes('macOS analog')));
  assert.ok(LOADER_ENV_VARS.includes('DYLD_INSERT_LIBRARIES'));
});

test('a shell-escape binary hidden behind a Cmnd_Alias is still found', () => {
  const text = SECURE + 'Cmnd_Alias EDITORS = /usr/bin/vim, /usr/bin/less\nbob ALL=(root) NOPASSWD: EDITORS';
  assert.equal(rules(text).filter((r) => r === 'nopasswd-shell-escape').length, 2);
});

test('stock macOS sudoers raises nothing above info (no false alarms on a normal Mac)', () => {
  const stock = '# sudoers file.\nDefaults env_reset\nDefaults env_keep += "BLOCKSIZE COLORFGBG COLUMNS LANG LC_ALL TZ"\nDefaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\nroot ALL = (ALL) ALL\n%admin ALL = (ALL) ALL\n#includedir /private/etc/sudoers.d\n';
  const above = auditParsed(parseSudoers(stock), { file: 'f' }).filter((f) => f.severity !== 'info');
  assert.deepEqual(above, []);
  assert.equal(parseSudoers(stock).includes[0].target, '/private/etc/sudoers.d');
});

test('comments, #includedir directives and backslash continuations parse correctly', () => {
  const lines = logicalLines('# a comment\nalice ALL=(root) \\\n  NOPASSWD: ALL # trailing\n#includedir /etc/sudoers.d\n');
  assert.deepEqual(lines.map((l) => l.text), ['alice ALL=(root) NOPASSWD: ALL', '#includedir /etc/sudoers.d']);
  assert.ok(rules(SECURE + 'alice ALL=(root) \\\n NOPASSWD: ALL').includes('nopasswd-all'));
});

test('ownership and permission: non-root owner or group/other-writable is critical; root 0440 is clean', () => {
  const st = (uid, mode, dir = false) => ({ uid, mode, isDirectory: () => dir });
  assert.deepEqual(permissionFindings('/etc/sudoers', st(0, 0o100440)), []);
  assert.ok(permissionFindings('/etc/sudoers', st(501, 0o100440)).some((f) => f.rule === 'sudoers-not-root-owned' && f.severity === 'critical'));
  assert.ok(permissionFindings('/etc/sudoers', st(0, 0o100666)).some((f) => f.rule === 'sudoers-writable'));
  assert.ok(permissionFindings('/etc/sudoers.d', st(0, 0o40777, true)).some((f) => f.rule === 'sudoers-writable' && f.fix.includes('755')));
});

test('read-only: auditing a tree reads it, skips names sudo skips, reports unreadable, and writes nothing', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sudoers-audit-'));
  try {
    fs.writeFileSync(path.join(dir, 'main'), SECURE + 'alice ALL=(ALL) NOPASSWD: ALL\n');
    fs.writeFileSync(path.join(dir, 'skip.bak'), 'mallory ALL=(ALL) NOPASSWD: ALL\n');
    fs.writeFileSync(path.join(dir, 'skip~'), 'mallory ALL=(ALL) NOPASSWD: ALL\n');
    const snap = () => fs.readdirSync(dir).sort().map((n) => { const s = fs.statSync(path.join(dir, n)); return [n, s.size, s.mtimeMs].join('|'); });
    const before = snap();
    const r = auditPaths([dir, path.join(dir, 'missing')]);
    assert.deepEqual(r.audited, [path.join(dir, 'main')], 'dot and ~ names are skipped like sudo does');
    assert.ok(r.findings.some((f) => f.rule === 'nopasswd-all'));
    assert.ok(!r.findings.some((f) => f.detail.includes('mallory')));
    assert.deepEqual(r.unreadable.map((u) => u.reason), ['ENOENT']);
    assert.deepEqual(snap(), before, 'nothing written');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the tool is self-contained source: only fs and path, so it cannot run sudo or reach the network', () => {
  const src = fs.readFileSync(path.join(TOOL, 'sudoers-audit.mjs'), 'utf8');
  const imports = [...src.matchAll(/^import .* from '([^']+)';$/gm)].map((m) => m[1]).sort();
  assert.deepEqual(imports, ['node:fs', 'node:path']);
  assert.deepEqual(fs.readdirSync(TOOL).sort(), ['sudoers-audit.mjs', 'sudoers-rules.json'], 'only readable source and a data pack; no binaries');
  const rules = JSON.parse(fs.readFileSync(path.join(TOOL, 'sudoers-rules.json'), 'utf8'));
  assert.equal(rules.schema, 'ronin.sudoers-audit.rules/1');
});

test('every binary in the data pack is detected when granted through sudo (the pack is live, not decorative)', () => {
  const pack = JSON.parse(fs.readFileSync(path.join(TOOL, 'sudoers-rules.json'), 'utf8'));
  assert.ok(pack.shellEscapeBinaries.names.length >= 60);
  for (const name of pack.shellEscapeBinaries.names) {
    assert.equal(sev(SECURE + `gwen ALL=(root) NOPASSWD: /usr/bin/${name} -x`, 'nopasswd-shell-escape'), 'high', name);
  }
  for (const v of pack.loaderEnvVars.names) {
    assert.ok(rules(SECURE + `Defaults env_keep += "${v}"`).includes('env-keep-loader'), v);
  }
});

test('registry repoints Sudo_Killer at the Ronin tool and the runner resolves and calls it', async () => {
  const reg = JSON.parse(fs.readFileSync(path.join(ROOT, 'tool-registry.json'), 'utf8'));
  const entry = reg.tools.find((t) => t.id === 'colosseum-i-006');
  assert.equal(entry.toolPath, 'tools/ronin/boxed-defense');
  assert.equal(entry.replaces, 'Sudo_Killer');
  assert.equal(entry.boxed, true);
  assert.equal(entry.defaultStage, 'device-protection');
  const boxedTool = path.join(ROOT, 'tools', 'ronin', 'boxed-defense');
  const resolved = probeEntryPoint(boxedTool, entry);
  assert.equal(resolved.kind, 'declared');
  assert.deepEqual([resolved.argv[0], path.basename(resolved.argv[1])], ['node', 'boxed-defense.mjs']);
  const states = {};
  await runArsenalPass({ tools: [entry], target: { kind: 'selftest' }, armorRoot: ROOT, humanGate: makeArsenalHumanGate(), record: (id, stage, state) => { states[id] = state; } });
  assert.equal(states['colosseum-i-006'], process.platform === 'darwin' ? 'completed' : 'skipped');
});

test('the whole Sudo_Killer tree (incl. its seven prebuilt exploit binaries) is excluded from the bundle', async () => {
  const { loadBundleExcludeManifest, isExcluded } = await import('../build-standalone.mjs');
  const m = loadBundleExcludeManifest();
  for (const rel of ['res/credHarvest', 'res/Env_exploit.so', 'res/Env_exploit2.so', 'res/sudo_injec/activate_sudo_token',
    'CVE/CVE-2019-18634-pwfeedback/socat', 'CVE/CVE-2021-3156/exploit4/other/exploit', 'CVE/3rdPartyApps/CVE-2023-32696/dmiwrite', 'SudoKiller.sh']) {
    assert.ok(isExcluded('tools/colosseum/foldable/sudo-killer/' + rel, m), rel);
  }
  assert.ok(!isExcluded('tools/ronin/sudoers-audit/sudoers-audit.mjs', m));
});
