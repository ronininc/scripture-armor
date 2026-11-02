// Local IPC portability. Windows pipes are not assumed to have a private DACL:
// TLS-PSK authenticates BOTH peers and encrypts every application byte. The PSK
// is a local IPC credential only, never an owner approval or an identity key.
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import { Duplex } from 'node:stream';
import { spawnSync } from 'node:child_process';

const IPC_CIPHER = 'PSK-AES256-GCM-SHA384';
const HANDSHAKE_MS = 5000;
const KEY_NAME = '.scripture-ipc.key';

// Fixed program; all paths/actions arrive as JSON on stdin, never interpolation.
// No ExecutionPolicy override, elevation, network, account, or system ACL edits.
export const WINDOWS_ACL_SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
try {
  $request = [Console]::In.ReadToEnd() | ConvertFrom-Json
  $p = [IO.Path]::GetFullPath([string]$request.path)
  if ($p -notmatch '^[A-Za-z]:\\' -or $p.Substring(2).Contains(':')) { throw 'A local drive path without alternate streams is required.' }
  $profile = [Environment]::GetFolderPath('UserProfile')
  if ([string]::IsNullOrWhiteSpace($profile)) { throw 'Cannot resolve the current Windows user profile.' }
  $profile = [IO.Path]::GetFullPath($profile).TrimEnd('\')
  if ($p.TrimEnd('\').Equals($profile, [StringComparison]::OrdinalIgnoreCase) -or -not $p.StartsWith($profile + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Private storage must be inside the current Windows user profile, not the profile directory itself.' }
  $drive = New-Object -TypeName System.IO.DriveInfo -ArgumentList ([IO.Path]::GetPathRoot($p))
  if ($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -ne 'NTFS') { throw 'Private storage requires a local fixed NTFS volume.' }
  $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
  $system = New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList 'S-1-5-18'
  function Assert-NoReparse([string]$target) {
    $cursor = $target
    while ($cursor) {
      if (Test-Path -LiteralPath $cursor) {
        $item = Get-Item -LiteralPath $cursor -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse points are not accepted for private storage.' }
      }
      $parent = [IO.Directory]::GetParent($cursor)
      if ($null -eq $parent) { break }
      $cursor = $parent.FullName
    }
  }
  function Assert-Private([string]$target, [bool]$directory) {
    Assert-NoReparse $target
    $item = Get-Item -LiteralPath $target -Force
    if ($directory -ne $item.PSIsContainer) { throw 'Private storage has the wrong file type.' }
    $acl = Get-Acl -LiteralPath $target
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value) { throw 'Private storage must be owned by the current Windows user.' }
    if ($directory -and -not $acl.AreAccessRulesProtected) { throw 'Private directory must disable inherited permissions.' }
    $full = $false
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
      if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow) {
        if ($rule.IdentityReference.Value -ne $sid.Value -and $rule.IdentityReference.Value -ne $system.Value) { throw 'Private storage grants access to another principal.' }
        if ($rule.IdentityReference.Value -eq $sid.Value -and ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl) { $full = $true }
      }
    }
    if (-not $full) { throw 'Current user requires FullControl of private storage.' }
  }
  Assert-NoReparse $p
  # A private leaf under a shared writable profile subdirectory is insufficient:
  # an untrusted principal could replace an ancestor between check and use.
  # Refuse every non-private intermediate directory; never rewrite its ACL.
  $ancestor = [IO.Directory]::GetParent($p)
  while ($null -ne $ancestor -and -not $ancestor.FullName.TrimEnd('\').Equals($profile, [StringComparison]::OrdinalIgnoreCase)) {
    Assert-Private $ancestor.FullName $true
    $ancestor = $ancestor.Parent
  }
  if ($request.action -eq 'ensure' -and -not (Test-Path -LiteralPath $p)) {
    $parent = [IO.Path]::GetDirectoryName($p)
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Create the parent directory first; recursive private-store creation is not automatic.' }
    $security = New-Object -TypeName System.Security.AccessControl.DirectorySecurity
    $security.SetOwner($sid)
    $security.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($principal in @($sid, $system)) {
      $rule = New-Object -TypeName System.Security.AccessControl.FileSystemAccessRule -ArgumentList @($principal, [Security.AccessControl.FileSystemRights]::FullControl, $inherit, [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
      $security.AddAccessRule($rule)
    }
    $directory = New-Object -TypeName System.IO.DirectoryInfo -ArgumentList $p
    $directory.Create($security)
  }
  if ($request.action -eq 'file') { Assert-Private $p $false }
  elseif ($request.action -eq 'ensure' -or $request.action -eq 'assert') { Assert-Private $p $true }
  else { throw 'Unknown ACL action.' }
  [Console]::Out.WriteLine('private-storage-ok')
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  exit 1
}
`;

function localWindowsPath(value) {
  if (typeof value !== 'string' || !/^[A-Za-z]:[\\/]/.test(value) || /[\x00-\x1f]/.test(value)) {
    throw new Error('Windows private storage requires an absolute local drive path (not UNC or a device path)');
  }
  const result = path.win32.normalize(value);
  if (result.slice(2).includes(':')) throw new Error('Alternate data stream paths are not accepted');
  return result;
}

function windowsAcl(action, dir, run = spawnSync) {
  const p = localWindowsPath(dir);
  const root = localWindowsPath(process.env.SystemRoot || 'C:\\Windows');
  const exe = path.win32.join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const result = run(exe, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', WINDOWS_ACL_SCRIPT], {
    input: JSON.stringify({ action, path: p }), encoding: 'utf8', windowsHide: true,
    timeout: 15000, maxBuffer: 64 * 1024,
  });
  if (result.error || result.status !== 0 || result.stdout?.trim() !== 'private-storage-ok') {
    const detail = result.error?.message || result.stderr?.trim() || 'ACL validation did not succeed';
    throw new Error(`Windows private storage check failed: ${detail}`);
  }
}

export function assertPrivateDirectory(dir, options = {}) {
  const platform = options.platform || process.platform;
  if (platform === 'win32') return windowsAcl('assert', dir, options.run);
  const st = fs.lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink() || (st.mode & 0o077) !== 0) {
    throw new Error(`Private directory required (0700, not a symlink): ${dir}`);
  }
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) throw new Error('Private directory belongs to another user');
}

export function ensurePrivateDirectory(dir, options = {}) {
  const platform = options.platform || process.platform;
  if (platform === 'win32') return windowsAcl('ensure', dir, options.run);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (fs.lstatSync(dir).isSymbolicLink()) throw new Error('Private directory must not be a symlink');
  fs.chmodSync(dir, 0o700);
  assertPrivateDirectory(dir);
}

export function assertPrivateFile(file, options = {}) {
  const platform = options.platform || process.platform;
  if (platform === 'win32') return windowsAcl('file', file, options.run);
  const st = fs.lstatSync(file);
  if (!st.isFile() || st.isSymbolicLink() || (st.mode & 0o077) !== 0) throw new Error('Private regular file required');
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) throw new Error('Private file belongs to another user');
}

export function ipcEndpointFor(logicalPath, platform = process.platform) {
  if (platform !== 'win32') return logicalPath;
  const normalized = localWindowsPath(logicalPath).toLowerCase();
  const digest = crypto.createHash('sha256').update(normalized).digest('hex');
  return `\\\\.\\pipe\\scripture-armor-${digest}`;
}

function keyFor(logicalPath, create) {
  const dir = path.dirname(logicalPath);
  assertPrivateDirectory(dir);
  const filename = path.join(dir, KEY_NAME);
  if (create && !fs.existsSync(filename)) {
    const key = crypto.randomBytes(32);
    let fd;
    try {
      fd = fs.openSync(filename, 'wx', 0o600);
      fs.writeFileSync(fd, key);
      fs.fsyncSync(fd);
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
      key.fill(0);
    }
  }
  assertPrivateFile(filename);
  if (fs.lstatSync(filename).size !== 32) throw new Error('Invalid local IPC key size; refusing to regenerate or overwrite it');
  const key = fs.readFileSync(filename);
  if (key.length !== 32) throw new Error('Invalid local IPC key; refusing to regenerate or overwrite it');
  return key;
}

function tlsOptions(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('A 32-byte local IPC key is required');
  if (!tls.getCiphers().includes(IPC_CIPHER.toLowerCase())) throw new Error('This Node build does not support the required local IPC TLS-PSK cipher');
  return { ciphers: IPC_CIPHER, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2',
    secureOptions: crypto.constants.SSL_OP_NO_TICKET, handshakeTimeout: HANDSHAKE_MS };
}

// Keep the net.Socket contract used by CLI clients, but emit connect only AFTER
// mutual authentication. Neither plaintext requests nor TLS handshake bytes can
// escape through this Duplex. TLS supplies framing, replay defense, and AEAD.
class AuthenticatedStream extends Duplex {
  constructor(socket) {
    super({ allowHalfOpen: false });
    this.socket = socket;
    this.connecting = true;
    socket.on('secureConnect', () => {
      this.connecting = false;
      socket.disableRenegotiation();
      this.emit('connect');
    });
    socket.on('data', chunk => { if (!this.push(chunk)) socket.pause(); });
    socket.on('end', () => this.push(null));
    socket.on('error', error => this.destroy(error));
    socket.on('close', () => { if (!this.destroyed) this.destroy(); });
    socket.on('timeout', () => this.emit('timeout'));
  }
  _read() { this.socket.resume(); }
  _write(chunk, encoding, callback) { this.socket.write(chunk, encoding, callback); }
  _final(callback) { this.socket.end(callback); }
  _destroy(error, callback) { this.socket.destroy(); callback(error); }
  setTimeout(ms, callback) { if (callback) this.once('timeout', callback); this.socket.setTimeout(ms); return this; }
  ref() { this.socket.ref(); return this; }
  unref() { this.socket.unref(); return this; }
  setNoDelay(value = true) { this.socket.setNoDelay(value); return this; }
}

// Separately exported transport primitives allow real TLS tests on Linux Unix
// sockets; they are not CLI switches or environment-variable security bypasses.
export function connectAuthenticated(endpoint, key, identity, { handshakeMs = HANDSHAKE_MS } = {}) {
  const options = tlsOptions(key);
  const raw = net.createConnection(endpoint);
  const socket = tls.connect({ ...options, socket: raw,
    pskCallback: () => ({ identity, psk: key }),
    // PSK authenticates the server; this cipher cannot negotiate a certificate
    // handshake. Node's default hostname check expects a certificate otherwise.
    checkServerIdentity: () => undefined,
  });
  const stream = new AuthenticatedStream(socket);
  const timer = setTimeout(() => stream.destroy(new Error('Local IPC TLS handshake timed out')), handshakeMs);
  timer.unref();
  socket.once('secureConnect', () => clearTimeout(timer));
  socket.once('close', () => clearTimeout(timer));
  return stream;
}

export function createAuthenticatedServer(endpoint, key, identity, handler, { handshakeMs = HANDSHAKE_MS } = {}) {
  const server = tls.createServer({ ...tlsOptions(key), handshakeTimeout: handshakeMs,
    pskCallback: (_socket, candidate) => candidate === identity ? key : null,
  }, socket => {
    socket.disableRenegotiation();
    handler(socket);
  });
  // This cap also covers incomplete handshakes, before application budgets apply.
  server.maxConnections = 80;
  server.on('tlsClientError', (_error, socket) => socket.destroy());
  return server;
}

export function connectLocal(logicalPath) {
  if (process.platform !== 'win32') return net.createConnection(logicalPath);
  const endpoint = ipcEndpointFor(logicalPath);
  return connectAuthenticated(endpoint, keyFor(logicalPath, false), endpoint.slice(-64));
}

export function createLocalServer(logicalPath, handler) {
  if (process.platform !== 'win32') return net.createServer(handler);
  const endpoint = ipcEndpointFor(logicalPath);
  const server = createAuthenticatedServer(endpoint, keyFor(logicalPath, true), endpoint.slice(-64), handler);
  const listen = server.listen.bind(server);
  server.listen = (requestedPath, callback) => {
    if (requestedPath !== logicalPath) throw new Error('Local IPC server path changed after initialization');
    return listen(endpoint, callback);
  };
  return server;
}
