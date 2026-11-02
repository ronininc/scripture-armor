import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { parseArgs, quoteWindowsArgument, buildTaskSpec, taskRequest, callTask, checkHealth, validateIdentityDocument, installAndVerify } from '../windows-service.mjs';
import { identityTag } from '../armor.mjs';

const options = { identityDir: 'C:\\Users\\Riley Smith\\.scripture-armor', nodePath: 'C:\\Program Files\\nodejs\\node.exe', packageDir: 'C:\\Users\\Riley Smith\\AppData\\Roaming\\npm\\node_modules\\scripture-armor' };
const spec = buildTaskSpec(options);
const fingerprint = 'a'.repeat(64);
const goodHealth = { status: 0, stdout: JSON.stringify({ ok: true, uptime_s: 3, platform: 'win32', seal_fp: fingerprint }) + '\n' };

test('no arguments and help are read-only', () => {
  assert.deepEqual(parseArgs([]), { help: true });
  assert.deepEqual(parseArgs(['--help']), { help: true });
});
test('argument parser accepts only the documented interface', () => {
  assert.deepEqual(parseArgs(['install', '--identity-dir', 'C:\\Vault', '--dry-run']), { command: 'install', identityDir: 'C:\\Vault', dryRun: true });
  for (const args of [['remove-all'], ['install', '--force'], ['install', '--identity-dir'], ['install', '--identity-dir', '--dry-run']]) assert.throws(() => parseArgs(args));
});
test('Windows argv quoting keeps spaces and shell metacharacters as data', () => {
  assert.equal(quoteWindowsArgument('C:\\Riley Smith\\a&b'), '"C:\\Riley Smith\\a&b"');
  assert.equal(quoteWindowsArgument('a"b'), '"a\\"b"');
  assert.equal(quoteWindowsArgument('C:\\trailing\\'), '"C:\\trailing\\\\"');
  assert.equal(quoteWindowsArgument(''), '""');
  assert.throws(() => quoteWindowsArgument('line\nbreak'));
});
test('task specification is deterministic and scoped to a single identity', () => {
  assert.deepEqual(buildTaskSpec(options), spec);
  assert.match(spec.taskName, /^ScriptureArmorVault-[a-f0-9]{16}$/);
  assert.match(spec.arguments, /"serve" "--identity-dir" "C:\\Users\\Riley Smith\\\.scripture-armor"$/);
  assert.notEqual(buildTaskSpec({ ...options, identityDir: 'C:\\OtherVault' }).taskName, spec.taskName);
});
test('Windows case variants select the same task but changed program path does not share its ownership marker', () => {
  assert.equal(buildTaskSpec({ ...options, identityDir: options.identityDir.toUpperCase() }).taskName, spec.taskName);
  assert.notEqual(buildTaskSpec({ ...options, nodePath: 'C:\\different\\node.exe' }).marker, spec.marker);
});
test('UNC, device, alternate-stream, quotes and newline paths are refused', () => {
  for (const identityDir of ['\\\\server\\share\\vault', '\\\\?\\C:\\vault', 'C:\\vault:stream', 'C:\\bad"name', 'C:\\bad\nname']) {
    assert.throws(() => buildTaskSpec({ ...options, identityDir }));
  }
});
test('PowerShell is invoked by absolute system path with fixed -File and no shell or policy bypass', () => {
  const request = taskRequest('install', spec, { systemRoot: 'C:\\Windows' });
  assert.equal(request.executable, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  assert.ok(request.args.includes('-File'));
  assert.ok(!request.args.includes('-Command'));
  assert.ok(!request.args.some((v) => /bypass|executionpolicy/i.test(v)));
  assert.equal(request.options.shell, false);
  assert.equal(JSON.parse(request.options.input).identityDir, options.identityDir);
  assert.equal(request.options.timeout, 30000);
});
test('task result parsing accepts BOM and returns real observed JSON', () => {
  assert.deepEqual(callTask('status', spec, { run: () => ({ status: 0, stdout: '\uFEFF{"installed":false}' }) }), { installed: false });
});
test('task failures, timeouts, permission failures and malformed output are not reported as installed', () => {
  for (const result of [{ status: 1, stderr: 'Access denied' }, { error: new Error('timeout') }, { status: 0, stdout: 'not-json' }]) {
    assert.throws(() => callTask('install', spec, { run: () => result }));
  }
});
test('health invokes bounded read-only daemon health and confirms local fingerprint', () => {
  const result = checkHealth(options.identityDir, { expectedSealFingerprint: fingerprint, run: (_exe, args, opts) => {
    assert.equal(args[1], 'health'); assert.equal(args[3], options.identityDir);
    assert.equal(opts.timeout, 45000); assert.equal(opts.shell, false); return goodHealth;
  } });
  assert.equal(result.healthy, true); assert.equal(result.seal_fp, fingerprint);
});
test('health refuses another identity even if a daemon responds successfully', () => {
  const result = checkHealth(options.identityDir, { expectedSealFingerprint: 'b'.repeat(64), run: () => goodHealth });
  assert.equal(result.healthy, false); assert.match(result.reason, /identity/);
});
test('health refuses an empty, malformed, negative, incomplete or non-Windows response', () => {
  for (const stdout of ['', 'garbage', '{"ok":false}', '{"ok":true}', JSON.stringify({ ok: true, uptime_s: 3, platform: 'linux', seal_fp: fingerprint })]) {
    assert.equal(checkHealth(options.identityDir, { run: () => ({ status: 0, stdout }) }).healthy, false);
  }
});
test('health connection refusal and timeout remain failures', () => {
  assert.equal(checkHealth(options.identityDir, { run: () => ({ status: 1, stderr: 'ECONNREFUSED' }) }).healthy, false);
  const result = checkHealth(options.identityDir, { run: () => ({ error: { code: 'ETIMEDOUT' } }) });
  assert.equal(result.healthy, false); assert.match(result.reason, /timed out/);
});
test('PowerShell source has ownership checks, limited interactive principal, rollback and no destructive file operations', () => {
  // Static contract assertions are not a native ScheduledTasks/PowerShell pass.
  const script = fs.readFileSync(new URL('./manage-task.ps1', import.meta.url), 'utf8');
  assert.match(script, /Get-OwnedTask/);
  assert.match(script, /-LogonType Interactive -RunLevel Limited/);
  assert.match(script, /-AtLogOn -User \$ownerSid/);
  assert.match(script, /\.Arguments -cne \$InputData\.arguments/);
  assert.match(script, /\.Description -cne \$expectedDescription/);
  assert.match(script, /Unregister-ScheduledTask/);
  assert.doesNotMatch(script, /(?:Remove-Item|Set-ExecutionPolicy|New-NetFirewallRule|Set-DnsClientServerAddress|powercfg|sc\.exe|Stop-Process)\b/i);
  assert.doesNotMatch(script, /Register-ScheduledTask[^\n]*-Force/);
});
test('non-Windows invocation cannot install anything', { skip: process.platform === 'win32' }, () => {
  const result = spawnSync(process.execPath, [fileURLToPath(new URL('../windows-service.mjs', import.meta.url)), 'install'], { encoding: 'utf8' });
  assert.equal(result.status, 1); assert.match(result.stderr, /require Windows/);
});

function identityFixture() {
  const id = { v: 1, label: 'installer-test', created: new Date().toISOString() };
  for (const [prefix, type] of [['seal', 'x25519'], ['sign', 'ed25519'], ['kem', 'ml-kem-768'], ['mldsa', 'ml-dsa-65']]) {
    const keys = crypto.generateKeyPairSync(type);
    if (prefix === 'seal' || prefix === 'sign') {
      id[prefix + '_pub'] = keys.publicKey.export({ format: 'jwk' }).x;
      id[prefix + '_priv'] = keys.privateKey.export({ format: 'jwk' }).d;
    } else {
      id[prefix + '_pub'] = keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
      id[prefix + '_priv'] = keys.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
    }
  }
  id.integrity = identityTag(id);
  return id;
}
test('read-only identity preflight validates full classical/PQ key pairs and exact fingerprint without mutating bytes', () => {
  const id = identityFixture(); const before = JSON.stringify(id);
  const fp = validateIdentityDocument(id, identityTag);
  assert.equal(fp, crypto.createHash('sha256').update(Buffer.from(id.seal_pub, 'base64url')).digest('hex'));
  assert.equal(JSON.stringify(id), before);
});
test('identity preflight refuses missing secret, legacy, invalid tag and malformed key without mutation', () => {
  const valid = identityFixture();
  for (const field of ['seal_priv', 'sign_priv', 'kem_priv', 'mldsa_priv', 'integrity']) {
    const id = { ...valid }; delete id[field];
    const before = JSON.stringify(id); assert.throws(() => validateIdentityDocument(id, identityTag)); assert.equal(JSON.stringify(id), before);
  }
  assert.throws(() => validateIdentityDocument({ ...valid, label: 'altered' }, identityTag), /integrity/);
  const malformed = { ...valid, kem_priv: 'malformed' }; malformed.integrity = identityTag(malformed);
  assert.throws(() => validateIdentityDocument(malformed, identityTag), /key validation/);
});
test('identity preflight refuses mismatched key pairs even with a valid integrity tag', () => {
  const valid = identityFixture(); const other = identityFixture();
  for (const field of ['seal_pub', 'sign_pub', 'kem_pub', 'mldsa_pub']) {
    const id = { ...valid, [field]: other[field] }; id.integrity = identityTag(id);
    assert.throws(() => validateIdentityDocument(id, identityTag), /key validation/);
  }
});
test('health surfaces unavailable protected operations and does not fabricate missing license flags', () => {
  const data = { ...JSON.parse(goodHealth.stdout), protected_operations_supported: false, approver_integration: 'not-implemented' };
  const result = checkHealth(options.identityDir, { run: () => ({ status: 0, stdout: JSON.stringify(data) }) });
  assert.equal(result.healthy, true); assert.equal(result.protected_operations_supported, false);
  assert.equal(result.approver_integration, 'not-implemented'); assert.match(result.warning, /does not enable/);
  assert.equal(Object.hasOwn(result, 'license_banned'), false);
});

function schedulerFixture({ collision = false } = {}) {
  let registered = collision ? { marker: 'unrelated-task' } : null;
  const calls = [];
  const identityBytes = 'unchanged test identity placeholder';
  const run = (_executable, _args, opts) => {
    const req = JSON.parse(opts.input); calls.push(req.command);
    if (registered && registered.marker !== req.marker) return { status: 1, stderr: 'Task name belongs to a different or modified task; refusing.' };
    let response;
    if (req.command === 'install') {
      const created = !registered; registered = { marker: req.marker };
      response = { installed: true, created, task_name: req.taskName };
    } else if (req.command === 'status') response = { installed: !!registered, state: registered ? 'Running' : undefined };
    else if (req.command === 'uninstall') { response = { installed: false, removed: !!registered, data_retained: true }; registered = null; }
    return { status: 0, stdout: JSON.stringify(response) };
  };
  return { manage: (command, task) => callTask(command, task, { run }), calls, identityBytes, get registered() { return registered; } };
}
test('mocked lifecycle installs, confirms health/status, repeats idempotently, uninstalls and retains identity', async () => {
  const f = schedulerFixture(); const originalIdentity = f.identityBytes;
  const deps = { manage: f.manage, health: () => ({ healthy: true }), pause: async () => {} };
  const first = await installAndVerify(spec, deps); assert.equal(first.success, true); assert.equal(first.created, true);
  const second = await installAndVerify(spec, deps); assert.equal(second.success, true); assert.equal(second.created, false);
  assert.equal(f.manage('status', spec).state, 'Running');
  assert.equal(f.manage('uninstall', spec).removed, true); assert.equal(f.manage('status', spec).installed, false);
  assert.equal(f.manage('uninstall', spec).removed, false); assert.equal(f.identityBytes, originalIdentity);
});
test('mocked lifecycle rolls a new task back if health fails', async () => {
  const f = schedulerFixture();
  let attempts = 0; let waits = 0;
  const result = await installAndVerify(spec, { manage: f.manage, health: () => { attempts++; return { healthy: false }; }, pause: async () => { waits++; } });
  assert.equal(result.success, false); assert.equal(result.installed, false); assert.equal(result.rollback.data_retained, true);
  assert.equal(f.registered, null); assert.deepEqual(f.calls, ['install', 'status', 'uninstall']);
  assert.equal(attempts, 3); assert.equal(waits, 2);
});
test('mocked lifecycle rolls a new task back when status observation throws', async () => {
  const f = schedulerFixture();
  const manage = (cmd, task) => { if (cmd === 'status') throw new Error('scheduler observation failed'); return f.manage(cmd, task); };
  const result = await installAndVerify(spec, { manage, health: () => ({ healthy: true }), pause: async () => {} });
  assert.equal(result.success, false); assert.match(result.error, /observation/); assert.equal(f.registered, null);
});
test('mocked lifecycle reports rollback failure and does not claim the task was removed', async () => {
  const f = schedulerFixture();
  const manage = (cmd, task) => { if (cmd === 'uninstall') throw new Error('stop denied'); return f.manage(cmd, task); };
  const result = await installAndVerify(spec, { manage, health: () => { throw new Error('health transport failed'); }, pause: async () => {} });
  assert.equal(result.success, false); assert.equal(result.installed, true); assert.match(result.rollback_error, /stop denied/); assert.ok(f.registered);
});
test('mocked lifecycle never removes a pre-existing task on failed verification', async () => {
  const f = schedulerFixture(); f.manage('install', spec);
  const result = await installAndVerify(spec, { manage: f.manage, health: () => ({ healthy: false }), pause: async () => {} });
  assert.equal(result.success, false); assert.equal(result.created, false); assert.ok(f.registered); assert.ok(!f.calls.includes('uninstall'));
});
test('mocked collision refuses registration and never runs health or removes unrelated task', async () => {
  const f = schedulerFixture({ collision: true });
  await assert.rejects(() => installAndVerify(spec, { manage: f.manage, health: () => { assert.fail('health must not run'); }, pause: async () => {} }), /different or modified/);
  assert.equal(f.registered.marker, 'unrelated-task'); assert.deepEqual(f.calls, ['install']);
});
