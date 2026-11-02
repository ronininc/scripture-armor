// Actual C# framing over memory streams; Windows pipe isolation is tested separately.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const here = path.dirname(fileURLToPath(import.meta.url));
const source = fs.readFileSync(path.join(here, 'ScriptureArmorApprover.cs'), 'utf8');
const framing = source.slice(source.indexOf('    internal sealed class UndrainedIoException'), source.indexOf('    internal sealed class BrokerService'));
const serve = source.slice(source.indexOf('private async Task Serve('), source.indexOf('private async Task AwaitClientClose('));

test('only incoming malformed framing is recoverable; worker/internal failures still stop the broker', () => {
  assert.match(serve, /string line;\s*try \{ line = await Framing\.ReadLine\(pipe, Contract\.FrameLimit, Contract\.OperationMs, stopping\.Token\)\.ConfigureAwait\(false\); \}\s*catch \(InvalidDataException\)\s*\{[^{}]*continue;\s*\}/);
  assert.match(serve, /try \{ response = await worker\.Request\([\s\S]*?\}\s*catch \{ Fatal\(\); return; \}/);
  assert.match(serve, /catch \(UndrainedIoException\) \{ if \(!stopping\.IsCancellationRequested\) Fatal\(\); return; \}/);
  assert.match(serve, /catch \(Exception e\) when \(e is IOException \|\| e is TimeoutException \|\| e is ArgumentException\)/);
  assert.match(serve, /catch \{ Fatal\(\); return; \}\s*finally\s*\{\s*if \(!stopping\.IsCancellationRequested\)\s*\{\s*try \{ if \(pipe\.IsConnected\) pipe\.Disconnect\(\); \}\s*catch \{ Fatal\(\); \}/);
  assert.equal((serve.match(/catch \(InvalidDataException\)/g) || []).length, 1);
  assert.ok(serve.indexOf('catch (InvalidDataException)') < serve.indexOf('request = Contract.Object(line)'));
});

test('actual C# framing rejects oversized/extra bytes and preserves exact UTF-8 limits', t => {
  assert.ok(framing.includes('internal static class Framing'));
  const dotnet = process.env.SA_TEST_DOTNET || 'dotnet';
  const version = spawnSync(dotnet, ['--version'], { encoding: 'utf8', timeout: 30000 });
  if (version.error?.code === 'ENOENT' && process.platform !== 'win32') {
    t.skip('Pinned .NET SDK unavailable; compiled framing tests not run on this machine'); return;
  }
  assert.equal(version.error, undefined); assert.equal(version.status, 0);
  assert.equal(version.stdout.trim(), '10.0.403');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'scripture-framing-unit-'));
  try {
    fs.writeFileSync(path.join(directory, 'global.json'), JSON.stringify({ sdk: { version: '10.0.403', rollForward: 'disable', allowPrerelease: false } }));
    fs.writeFileSync(path.join(directory, 'FramingTests.csproj'), '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><DebugType>none</DebugType></PropertyGroup></Project>');
    fs.writeFileSync(path.join(directory, 'Program.cs'), `
using System; using System.IO; using System.IO.Pipes; using System.Text;
using System.Diagnostics; using System.Threading; using System.Threading.Tasks;
static class Contract { internal const int FrameLimit = 4096; internal static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true); }
static class Native { internal static bool CancelPending(PipeStream pipe) { throw new InvalidOperationException("Native I/O is forbidden in this pure fixture."); } }
${framing}
sealed class Chunks : MemoryStream {
  readonly int size;
  internal Chunks(byte[] data, int chunk = 512) : base(data) { size = chunk; }
  public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token) { return base.ReadAsync(buffer, offset, Math.Min(count, size), token); }
}
static class Program {
  static int vectors;
  static byte[] Bytes(string value) { return Contract.Utf8.GetBytes(value); }
  static async Task Accept(string input, string expected, int chunk = 512) {
    using (var stream = new Chunks(Bytes(input), chunk)) {
      var result = await Framing.ReadLine(stream, 4096, 1000, CancellationToken.None);
      if (result != expected) throw new Exception("Accepted-frame mismatch.");
    }
    vectors++;
  }
  static async Task Reject<T>(byte[] input) where T : Exception {
    using (var stream = new Chunks(input)) {
      try { await Framing.ReadLine(stream, 4096, 1000, CancellationToken.None); }
      catch (Exception error) { if (error.GetType() == typeof(T)) { vectors++; return; } throw; }
    }
    throw new Exception("Malformed frame was accepted.");
  }
  static async Task<int> Main() {
    // This inheritance distinction caused the broker-level availability bug.
    if (typeof(IOException).IsAssignableFrom(typeof(InvalidDataException))) throw new Exception("Exception hierarchy changed.");
    await Accept("{}\\n", "{}");
    await Accept("é𐐷\\n", "é𐐷", 1);
    await Accept(new string('x', 4095) + "\\n", new string('x', 4095));
    await Accept(new string('é', 2047) + "x\\n", new string('é', 2047) + "x");
    await Reject<InvalidDataException>(Bytes(new string('x', 4096) + "\\n"));
    await Reject<InvalidDataException>(Bytes(new string('x', 4097)));
    await Reject<InvalidDataException>(Bytes("{}\\n{}\\n"));
    await Reject<InvalidDataException>(Bytes("{}\\nx"));
    await Reject<DecoderFallbackException>(new byte[] { 255, 10 });
    await Reject<EndOfStreamException>(Bytes("{}"));
    await Reject<EndOfStreamException>(new byte[0]);
    using (var output = new MemoryStream()) {
      bool refused = false;
      try { await Framing.WriteLine(output, new string('x', 4096), 1000, CancellationToken.None); }
      catch (InvalidDataException) { refused = true; }
      if (!refused || output.Length != 0) throw new Exception("Oversized internal reply was written.");
      vectors++;
    }
    Console.WriteLine(vectors); return 0;
  }
}`);
    const env = { ...process.env, DOTNET_CLI_TELEMETRY_OPTOUT: '1', DOTNET_SKIP_FIRST_TIME_EXPERIENCE: '1', DOTNET_GENERATE_ASPNET_CERTIFICATE: 'false' };
    const build = spawnSync(dotnet, ['build', 'FramingTests.csproj', '--configuration', 'Release', '--nologo'], { cwd: directory, env, encoding: 'utf8', timeout: 120000, maxBuffer: 1024 * 1024 });
    assert.equal(build.error, undefined); assert.equal(build.status, 0, 'Actual C# framing fixture must compile');
    const run = spawnSync(dotnet, [path.join(directory, 'bin/Release/net10.0/FramingTests.dll')], { cwd: directory, env, encoding: 'utf8', timeout: 30000 });
    assert.equal(run.error, undefined); assert.equal(run.status, 0, 'Pure memory-stream vectors must succeed');
    assert.equal(run.stdout.trim(), '12'); assert.equal(run.stderr, '');
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
