// daemon-transport.mjs — the one shared mapping from an identity dir to
// the vault daemon's transport endpoints. These checks inject the platform
// (no faked globals, no host dependence): POSIX must reproduce the
// historical layout byte-for-byte, and win32 must produce legal named-pipe
// endpoints while the owner FILES stay anchored on the identity dir.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
  transportFor, daemonSocketFor, pipeNameFor, resolveEndpoint, isPipeEndpoint,
  endpointPathProblem, maxSocketPathBytes,
} from '../daemon-transport.mjs';

const POSIX_DIR = '/home/owner/.scripture-armor';
const WIN_DIR = 'C:\\Users\\owner\\.scripture-armor';
const WIN_DIR_BUNDLED = 'C:\\Users\\owner\\.kingmaker\\scripture-armor';

test('POSIX layout is byte-identical to the historical one', () => {
  for (const platform of ['linux', 'darwin']) {
    const t = transportFor(POSIX_DIR, platform);
    assert.equal(t.isPipe, false);
    assert.equal(t.socket, path.posix.join(POSIX_DIR, 'vaultd.sock'));
    assert.equal(t.ownerDir, path.posix.join(POSIX_DIR, 'owner'));
    assert.equal(t.ownerSocket, path.posix.join(POSIX_DIR, 'owner', 'vaultd.sock.owner'));
    assert.equal(t.ownerTokenPath, path.posix.join(POSIX_DIR, 'owner', 'vaultd.sock.owner.token'));
    assert.equal(t.ownerConfirmPath('abc123'), path.posix.join(POSIX_DIR, 'owner', 'vaultd.sock.confirm-abc123.json'));
    assert.equal(daemonSocketFor(POSIX_DIR, platform), t.socket);
  }
});

test('win32 endpoints are legal named pipes derived from the identity dir', () => {
  const t = transportFor(WIN_DIR, 'win32');
  assert.equal(t.isPipe, true);
  assert.match(t.socket, /^\\\\\.\\pipe\\scripture-armor-vaultd-[0-9a-f]{12}$/);
  assert.equal(t.ownerSocket, `${t.socket}.owner`);
  assert.equal(isPipeEndpoint(t.socket), true);
  assert.equal(isPipeEndpoint(t.ownerSocket), true);
  // Deterministic: the same dir names the same pipe on every call.
  assert.equal(pipeNameFor(WIN_DIR), t.socket);
  assert.equal(transportFor(WIN_DIR, 'win32').socket, t.socket);
});

test('win32 owner FILES stay on the identity dir — never derived from the pipe', () => {
  const t = transportFor(WIN_DIR, 'win32');
  assert.equal(t.ownerDir, path.win32.join(WIN_DIR, 'owner'));
  assert.equal(t.ownerTokenPath, path.win32.join(WIN_DIR, 'owner', 'vaultd.sock.owner.token'));
  assert.equal(t.ownerConfirmPath('abc123'), path.win32.join(WIN_DIR, 'owner', 'vaultd.sock.confirm-abc123.json'));
  for (const f of [t.ownerDir, t.ownerTokenPath, t.ownerConfirmPath('x')]) {
    assert.equal(isPipeEndpoint(f), false, f);
    assert.equal(f.includes('pipe'), false, f);
  }
});

test('per-product separation: different identity dirs name different pipes', () => {
  assert.notEqual(pipeNameFor(WIN_DIR), pipeNameFor(WIN_DIR_BUNDLED));
  assert.notEqual(transportFor(WIN_DIR, 'win32').socket, transportFor(WIN_DIR_BUNDLED, 'win32').socket);
});

test('win32 normalization: case and trailing separator do not rename the pipe', () => {
  assert.equal(pipeNameFor('C:\\Users\\Owner\\.scripture-armor\\'), pipeNameFor(WIN_DIR));
  assert.equal(pipeNameFor('c:\\users\\owner\\.scripture-armor'), pipeNameFor(WIN_DIR));
});

test('explicit endpoints: overrides stay the caller\u2019s word', () => {
  // No explicit value -> the platform default.
  assert.equal(resolveEndpoint(null, POSIX_DIR, 'linux'), daemonSocketFor(POSIX_DIR, 'linux'));
  assert.equal(resolveEndpoint('', WIN_DIR, 'win32'), daemonSocketFor(WIN_DIR, 'win32'));
  // POSIX: resolved, as the historical call sites did.
  assert.equal(resolveEndpoint('rel/vaultd.sock', POSIX_DIR, 'linux'), path.posix.resolve('rel/vaultd.sock'));
  assert.equal(resolveEndpoint('/tmp/custom.sock', POSIX_DIR, 'linux'), '/tmp/custom.sock');
  // win32: verbatim — path.resolve() would rewrite a pipe name into a
  // filesystem path; a filesystem override also passes through untouched.
  const pipe = '\\\\.\\pipe\\scripture-armor-vaultd-0123456789ab';
  assert.equal(resolveEndpoint(pipe, WIN_DIR, 'win32'), pipe);
  assert.equal(resolveEndpoint('D:\\custom\\vaultd.sock', WIN_DIR, 'win32'), 'D:\\custom\\vaultd.sock');
});

test('isPipeEndpoint recognizes only pipe names', () => {
  assert.equal(isPipeEndpoint('\\\\.\\pipe\\x'), true);
  assert.equal(isPipeEndpoint('\\\\?\\pipe\\x'), true);
  assert.equal(isPipeEndpoint('/home/owner/.scripture-armor/vaultd.sock'), false);
  assert.equal(isPipeEndpoint('C:\\Users\\owner\\.scripture-armor\\vaultd.sock'), false);
  assert.equal(isPipeEndpoint(null), false);
  assert.equal(isPipeEndpoint(undefined), false);
});

test('socket path limit: exact boundary per platform; pipes always pass', () => {
  assert.equal(maxSocketPathBytes('darwin'), 104); // measured on macOS 26: 104 binds, 105 = EINVAL
  assert.equal(maxSocketPathBytes('linux'), 107);  // sun_path 108 incl. NUL
  for (const platform of ['darwin', 'linux']) {
    const max = maxSocketPathBytes(platform);
    const at = '/' + 'a'.repeat(max - 1);
    assert.equal(endpointPathProblem(at, platform), null, `${platform}: ${max} bytes fits`);
    const over = at + 'b';
    const problem = endpointPathProblem(over, platform);
    assert.match(problem, new RegExp(`socket path too long: .* is ${max + 1} bytes; the ${platform} limit for a Unix socket path is ${max}`));
  }
  // Bytes, not characters: a multi-byte name counts its UTF-8 length.
  assert.match(endpointPathProblem('/' + '\u00e9'.repeat(52), 'darwin'), /is 105 bytes/);
  assert.equal(endpointPathProblem('\\\\.\\pipe\\' + 'x'.repeat(300), 'darwin'), null);
  assert.equal(endpointPathProblem('C:\\' + 'x'.repeat(300), 'win32'), null);
  // The historical default layout stays well inside the limit.
  const t = transportFor(POSIX_DIR, 'darwin');
  assert.equal(endpointPathProblem(t.socket, 'darwin'), null);
  assert.equal(endpointPathProblem(t.ownerSocket, 'darwin'), null);
});

const VAULTD = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'vaultd.mjs');
test('vaultd serve with an identity store too deep for its sockets: named refusal, exit 78, nothing bound', { skip: process.platform === 'win32' && 'POSIX socket files only' }, async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-deep-'));
  try {
    // Deep enough that <dir>/owner/vaultd.sock.owner (and <dir>/vaultd.sock) exceed the limit.
    const dir = path.join(fs.realpathSync(base), 'd'.repeat(60), 'e'.repeat(60));
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    assert.ok(endpointPathProblem(transportFor(dir).ownerSocket), 'fixture must exceed the limit');
    let failure = null;
    try { await promisify(execFile)(process.execPath, [VAULTD, 'serve', '--identity-dir', dir], { timeout: 20000 }); }
    catch (error) { failure = error; }
    assert.ok(failure, 'serve must not succeed');
    assert.equal(failure.code, 78, `exit code (stderr: ${failure.stderr})`);
    assert.match(failure.stderr, /refusing to serve: socket path too long: .*vaultd\.sock is \d+ bytes/);
    assert.doesNotMatch(failure.stderr, /EINVAL|Unhandled/);
    assert.equal(fs.existsSync(path.join(dir, 'vaultd.sock')), false);
    assert.equal(fs.existsSync(path.join(dir, 'vaultd.log')), false, 'nothing logged as started');

    // The client side names the problem instead of a bare connect EINVAL
    // (the harness case: a token is present, so the CLI tries to connect).
    const t = transportFor(dir);
    fs.mkdirSync(t.ownerDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(t.ownerTokenPath, 'f'.repeat(48) + '\n', { mode: 0o600 });
    let client = null;
    try { await promisify(execFile)(process.execPath, [VAULTD, 'status', '--identity-dir', dir], { timeout: 20000 }); }
    catch (error) { client = error; }
    assert.ok(client);
    assert.match(client.stderr, /socket path too long/);
    assert.doesNotMatch(client.stderr, /EINVAL/);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
