// Tests pure production C# encoding, not Windows SCM/account isolation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const here = path.dirname(fileURLToPath(import.meta.url));
const source = fs.readFileSync(path.join(here, 'ScriptureArmorApprover.cs'), 'utf8');
const pure = source.match(/\/\/ BEGIN PURE STARTUP DIAGNOSTICS[^\r\n]*\r?\n([\s\S]*?)\s*\/\/ END PURE STARTUP DIAGNOSTICS\./)?.[1];
const startup = source.slice(source.indexOf('protected override void OnStart('), source.indexOf('private async Task Serve('));

test('startup diagnostics are numeric-only pure code with fixed reserved bits', () => {
  assert.ok(pure);
  assert.match(pure, /0x20000000 \| \(number << 24\) \| \(category << 20\) \| native/);
  assert.match(pure, /native < 0 \|\| native > 0xffff/);
  assert.match(pure, /0xffff0000U\) == 0x80070000U/);
  assert.match(pure, /i < 8/);
  assert.doesNotMatch(pure, /\.Message\b|\.StackTrace\b|\.ToString\(|\.Data\b|Console\.|File\.|Directory\.|Process\.|Native\.|EventLog/);
});

test('startup keeps boundary order, marks each stage and fails closed after recording metadata', () => {
  const stages = ['StartContract', 'Configuration', 'ServiceIdentity', 'StateAcl', 'ProcessDacl', 'OwnerPipe', 'AdminPipe', 'WorkerLaunch', 'WorkerHandshake', 'ListenerLaunch'];
  let last = -1;
  for (const stage of stages) {
    const next = startup.indexOf(`StartupStage.${stage}`);
    assert.ok(next > last, `Ordered constant stage ${stage}`);
    last = next;
  }
  const operations = ['Configuration.Load()', 'Security.CurrentSid()', 'Security.ValidateState(config)', 'Security.GrantOwnerProcessWait(config)', 'Native.ServerPipe(Contract.PipePath(config.OwnerSid, false)', 'Native.ServerPipe(Contract.PipePath(config.OwnerSid, true)', 'new Worker()', 'worker.Request(', 'ownerLoop = Task.Run', 'adminLoop = Task.Run'];
  last = -1;
  for (const operation of operations) { const next = startup.indexOf(operation); assert.ok(next > last, `Unchanged boundary order: ${operation}`); last = next; }
  assert.match(startup, /ExitCode = 0;/);
  assert.match(startup, /ExitCode = StartupFailure\.Encode\(stage, error\);\s*try \{ Cleanup\(\); \} catch \{ \}\s*throw new InvalidOperationException\("Approver service startup failed closed\."\)/);
  assert.doesNotMatch(startup, /error\.(?:Message|Data|StackTrace)|Console\.|EventLog|return true/);
});

test('actual C# encoder executes all stage/category/range/wrapper vectors without exporting messages', t => {
  const dotnet = process.env.SA_TEST_DOTNET || 'dotnet';
  const version = spawnSync(dotnet, ['--version'], { encoding: 'utf8', timeout: 30000 });
  if (version.error?.code === 'ENOENT' && process.platform !== 'win32') {
    t.skip('Pinned .NET SDK unavailable; compiled pure-helper tests not run on this machine'); return;
  }
  assert.equal(version.error, undefined);
  assert.equal(version.status, 0);
  assert.equal(version.stdout.trim(), '10.0.403');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'scripture-startup-unit-'));
  try {
    fs.writeFileSync(path.join(directory, 'global.json'), JSON.stringify({ sdk: { version: '10.0.403', rollForward: 'disable', allowPrerelease: false } }));
    fs.writeFileSync(path.join(directory, 'StartupTests.csproj'), '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><EnableDefaultCompileItems>true</EnableDefaultCompileItems><DebugType>none</DebugType></PropertyGroup></Project>');
    fs.writeFileSync(path.join(directory, 'Program.cs'), `
using System; using System.IO; using System.ComponentModel; using System.Security.Principal;
#pragma warning disable CA1416
${pure}
sealed class TestIo : IOException { public TestIo(int value) { HResult = value; } }
static class Program {
  static int Main() {
    var values = new System.Collections.Generic.List<int>();
    for (int stage = 0; stage <= 11; stage++) values.Add(StartupFailure.Encode((StartupStage)stage, new Win32Exception(5, "DO-NOT-EXPORT-MESSAGE")));
    Exception[] categories = {
      new UnauthorizedAccessException("DO-NOT-EXPORT-MESSAGE"), new IOException("DO-NOT-EXPORT-MESSAGE"),
      new Win32Exception(1314, "DO-NOT-EXPORT-MESSAGE"), new InvalidDataException("DO-NOT-EXPORT-MESSAGE"),
      new TimeoutException("DO-NOT-EXPORT-MESSAGE"), new OperationCanceledException("DO-NOT-EXPORT-MESSAGE"),
      new ArgumentException("DO-NOT-EXPORT-MESSAGE"), new InvalidOperationException("DO-NOT-EXPORT-MESSAGE"),
      // Linux rejects the Windows-principal exception constructor. This tests
      // ONLY its actual CLR type/category, without calling Windows identity APIs.
      (Exception)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(IdentityNotMappedException)), new System.Security.SecurityException("DO-NOT-EXPORT-MESSAGE"),
      new Exception("DO-NOT-EXPORT-MESSAGE"), null
    };
    foreach (var item in categories) values.Add(StartupFailure.Encode(StartupStage.WorkerHandshake, item));
    foreach (int code in new[] { -1, 0, 65535, 65536 }) values.Add(StartupFailure.Encode(StartupStage.WorkerLaunch, new Win32Exception(code, "DO-NOT-EXPORT-MESSAGE")));
    values.Add(StartupFailure.Encode(StartupStage.StateAcl, new TestIo(unchecked((int)0x80070013))));
    values.Add(StartupFailure.Encode(StartupStage.StateAcl, new TestIo(unchecked((int)0x80130005))));
    Exception wrapped = new Win32Exception(5, "DO-NOT-EXPORT-MESSAGE");
    for (int i = 0; i < 8; i++) wrapped = new TypeInitializationException("DO-NOT-EXPORT-MESSAGE", wrapped);
    values.Add(StartupFailure.Encode(StartupStage.ProcessDacl, wrapped));
    wrapped = new System.Reflection.TargetInvocationException(wrapped);
    values.Add(StartupFailure.Encode(StartupStage.ProcessDacl, wrapped));
    Console.WriteLine(String.Join(",", values)); return 0;
  }
}`);
    const env = { ...process.env, DOTNET_CLI_TELEMETRY_OPTOUT: '1', DOTNET_SKIP_FIRST_TIME_EXPERIENCE: '1', DOTNET_GENERATE_ASPNET_CERTIFICATE: 'false' };
    const build = spawnSync(dotnet, ['build', 'StartupTests.csproj', '--configuration', 'Release', '--nologo'], { cwd: directory, env, encoding: 'utf8', timeout: 120000, maxBuffer: 1024 * 1024 });
    assert.equal(build.error, undefined); assert.equal(build.status, 0, 'Pure C# test harness must compile');
    const run = spawnSync(dotnet, [path.join(directory, 'bin/Release/net10.0/StartupTests.dll')], { cwd: directory, env, encoding: 'utf8', timeout: 30000 });
    assert.equal(run.error, undefined); assert.equal(run.status, 0, `Pure fixture exit signal=${run.signal}; ${run.stderr}`);
    assert.match(run.stdout.trim(), /^\d+(?:,\d+)*$/);
    assert.doesNotMatch(run.stdout + run.stderr, /DO-NOT-EXPORT-MESSAGE/);
    const code = (stage, category, native = 0) => 0x20000000 | (stage << 24) | (category << 20) | native;
    const expected = Array.from({ length: 12 }, (_, stage) => code(stage > 10 ? 0 : stage, 3, 5));
    const native = [5, 0, 1314, 0, 0, 0, 87, 0, 0, 0, 0, 0];
    native.forEach((value, index) => expected.push(code(9, Math.min(index + 1, 11), value)));
    for (const value of [0, 0, 65535, 0]) expected.push(code(8, 3, value));
    expected.push(code(4, 2, 19), code(4, 2), code(5, 3, 5), code(5, 11));
    assert.deepEqual(run.stdout.trim().split(',').map(Number), expected);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
