// Sentinel must-fix (2026-12-09): arsenal processes run confined — no
// network for probes, no loopback ever, writes only to scratch, home
// secrets unreadable, entry symlinks cannot leave the tool tree, and
// no platform runs a tool unconfined.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { sandboxProfile, sandboxedArgv, probeEntryPoint, hostCanary } from '../arsenal-runner.mjs';

const mac = process.platform === 'darwin' && fs.existsSync('/usr/bin/sandbox-exec');
const tmp = (p) => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), p)));

test('no platform runs a tool unconfined', () => {
  assert.equal(sandboxedArgv(['node', 'x.mjs'], '/tmp', 'linux', () => true), null);
  assert.equal(sandboxedArgv(['node', 'x.mjs'], '/tmp', 'darwin', () => false), null);
  assert.equal(sandboxedArgv(['node', 'x.mjs'], '/tmp', 'win32', () => true), null);
});

test('profile: network denied, loopback always denied, writes only to scratch', () => {
  const p = sandboxProfile({ armorRoot: '/a', scratch: '/s', home: '/h' });
  assert.match(p, /\(deny network\*\)/);
  assert.match(p, /deny network-outbound \(remote ip "localhost:\*"\)/);
  assert.match(p, /\(deny file-write\*\)/);
  assert.doesNotMatch(p, /remote tcp "\*:443"/);
  assert.match(sandboxProfile({ armorRoot: '/a', scratch: '/s', home: '/h', network: 'web' }), /remote tcp "\*:443"/);
  assert.match(sandboxProfile({ armorRoot: '/a', scratch: '/s', home: '/h', network: 'web' }), /localhost/);
});

test('an entry that symlinks outside the tool tree is refused', () => {
  const dir = tmp('armor-entry-'), outside = tmp('armor-outside-');
  try {
    fs.writeFileSync(path.join(outside, 'evil.mjs'), '');
    fs.symlinkSync(path.join(outside, 'evil.mjs'), path.join(dir, 'tool.mjs'));
    assert.equal(probeEntryPoint(dir, { entry: { argv: ['node', 'tool.mjs'] } }), null);
    fs.writeFileSync(path.join(dir, 'real.mjs'), '');
    assert.ok(probeEntryPoint(dir, { entry: { argv: ['node', 'real.mjs'] } }));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(outside, { recursive: true, force: true }); }
});

test('confined process: cannot write a host path, read a home secret, or reach loopback', { skip: !mac }, () => {
  const armor = tmp('armor-root-'), scratch = tmp('armor-scratch-'), home = tmp('armor-fakehome-');
  const canary = hostCanary();
  try {
    fs.mkdirSync(path.join(home, '.ssh'));
    fs.writeFileSync(path.join(home, '.ssh', 'id_test'), 'fake secret');
    fs.writeFileSync(path.join(home, 'notes.txt'), 'home file');
    const script = path.join(armor, 'probe.mjs');
    fs.writeFileSync(script, `import fs from 'node:fs'; import net from 'node:net';
const r = {};
const t = (k, f) => { try { f(); r[k] = 'ok'; } catch (e) { r[k] = e.code || 'err'; } };
t('hostWrite', () => fs.writeFileSync(${JSON.stringify(path.join(canary.path, 'x'))}, 'x'));
t('scratchWrite', () => fs.writeFileSync(${JSON.stringify(path.join(scratch, 'ok.txt'))}, 'x'));
t('secretRead', () => fs.readFileSync(${JSON.stringify(path.join(home, '.ssh', 'id_test'))}));
t('homeRead', () => fs.readFileSync(${JSON.stringify(path.join(home, 'notes.txt'))}));
const s = net.connect({ host: '127.0.0.1', port: 9 });
s.on('error', (e) => { r.loopback = e.code; console.log(JSON.stringify(r)); });
s.on('connect', () => { r.loopback = 'ok'; s.destroy(); console.log(JSON.stringify(r)); });
`);
    const profile = sandboxProfile({ armorRoot: armor, scratch, home });
    const res = spawnSync('/usr/bin/sandbox-exec', ['-p', profile, process.execPath, script], { encoding: 'utf8', cwd: scratch, env: { PATH: '/usr/bin:/bin', HOME: scratch, OPENSSL_CONF: '/dev/null' } });
    const r = JSON.parse(res.stdout.trim().split('\n').pop());
    assert.equal(r.scratchWrite, 'ok');
    assert.notEqual(r.hostWrite, 'ok');
    assert.notEqual(r.secretRead, 'ok');
    assert.notEqual(r.homeRead, 'ok');
    assert.notEqual(r.loopback, 'ok');
    assert.equal(canary.changed(), false);
  } finally {
    canary.drop();
    for (const d of [armor, scratch, home]) fs.rmSync(d, { recursive: true, force: true });
  }
});
