#!/usr/bin/env node
// Private stdio worker for the native SCM broker. Not an owner-facing daemon.
// There is no standalone/same-user fallback and no public enrollment listener.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { enroll, dispatchApproverRequest } from './approverd.mjs';

export const WORKER_PROTOCOL = 'scripture-approver-worker/1';
export const WORKER_BOUNDARY_SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference='None'
$env:PSModulePath=$PSHOME+'\Modules'
foreach($name in @('Microsoft.PowerShell.Utility','Microsoft.PowerShell.Management','Microsoft.PowerShell.Security')) {
  Import-Module -Name ($PSHOME+'\Modules\'+$name+'\'+$name+'.psd1') -ErrorAction Stop
}
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
try {
  $inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json
  $serviceSid = (New-Object Security.Principal.NTAccount('NT SERVICE\ScriptureArmorApprover')).Translate([Security.Principal.SecurityIdentifier]).Value
  if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $serviceSid) { throw 'Worker is not running as the dedicated virtual service account.' }
  $code = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ScriptureArmorApprover'
  $state = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ScriptureArmorApprover\State'
  if ([IO.Path]::GetFullPath([string]$inputData.codeDirectory).TrimEnd('\') -ine $code -or [IO.Path]::GetFullPath([string]$inputData.stateDirectory).TrimEnd('\') -ine $state) { throw 'Worker paths differ from the fixed protected deployment.' }
  $trustedWriters = @('S-1-5-18', 'S-1-5-32-544')
  try { $trustedWriters += (New-Object Security.Principal.NTAccount('NT SERVICE\TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
  function No-Reparse([string]$target) {
    $item = Get-Item -LiteralPath $target -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse point in protected service deployment.' }
    return $item
  }
  function Protected-Code([string]$target, [bool]$ancestor) {
    $item = No-Reparse $target
    $acl = Get-Acl -LiteralPath $target
    if ($trustedWriters -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { throw 'Service code has an untrusted owner.' }
    $danger = if ($ancestor) { 0xD0040 } else { 0xD0156 }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
      if (($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
      if ($rule.AccessControlType -eq 'Allow' -and $trustedWriters -notcontains $rule.IdentityReference.Value -and ([int]$rule.FileSystemRights -band $danger) -ne 0) { throw 'Service code can be modified by an untrusted principal.' }
    }
  }
  foreach ($name in @('ScriptureArmorApprover.exe','node.exe','approverd.mjs','windows-approver-worker.mjs','config.json')) { Protected-Code (Join-Path $code $name) $false }
  Protected-Code $code $false
  $ancestor = [IO.Directory]::GetParent($code)
  while ($null -ne $ancestor) { Protected-Code $ancestor.FullName $true; $ancestor=$ancestor.Parent }
  $ancestor = [IO.Directory]::GetParent($state)
  while ($null -ne $ancestor) { Protected-Code $ancestor.FullName $true; $ancestor=$ancestor.Parent }
  function Private-State([string]$target, [bool]$directory) {
    $item = No-Reparse $target
    if ($directory -ne $item.PSIsContainer) { throw 'State has the wrong file type.' }
    $acl = Get-Acl -LiteralPath $target
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $serviceSid) { throw 'State must be owned by the service virtual account.' }
    if ($directory -and -not $acl.AreAccessRulesProtected) { throw 'State directory must have protected permissions.' }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
      if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @($serviceSid,'S-1-5-18','S-1-5-32-544')) { throw 'State is accessible to an unrelated principal.' }
    }
  }
  Private-State $state $true
  foreach ($name in @('approver.json','approver.json.tmp','approver.log','witness.log')) {
    $file=Join-Path $state $name
    if (Test-Path -LiteralPath $file) { Private-State $file $false }
  }
  [Console]::Out.WriteLine('service-boundary-ok')
} catch { [Console]::Error.WriteLine('Approver worker boundary validation failed.'); exit 1 }
`;

export function assertWorkerBoundary(stateDirectory, { platform = process.platform, run = spawnSync, codeDirectory = path.dirname(fileURLToPath(import.meta.url)) } = {}) {
  if (platform !== 'win32') throw new Error('Approver worker requires native Windows service isolation');
  const root = process.env.SystemRoot || 'C:\\Windows';
  if (!/^[A-Za-z]:\\/.test(root) || root.slice(2).includes(':')) throw new Error('Invalid Windows system root');
  const executable = path.win32.join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const result = run(executable, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', WORKER_BOUNDARY_SCRIPT], {
    input: JSON.stringify({ codeDirectory, stateDirectory }), encoding: 'utf8', timeout: 30000,
    maxBuffer: 65536, windowsHide: true, shell: false,
  });
  if (result.error || result.status !== 0 || result.stdout?.trim() !== 'service-boundary-ok') {
    throw new Error('Approver worker requires its validated separate service account and protected deployment');
  }
}

// Enrollment health requires valid private state, not just a file name. Never
// return the state/seed; corruption is a worker integrity failure, not a healthy
// enrolled ping or a reason to silently generate a replacement authenticator.
export function hasValidEnrollment(dir) {
  const file = path.join(dir, 'approver.json');
  let info;
  try { info = fs.lstatSync(file); }
  catch (error) { if (error.code === 'ENOENT') return false; throw new Error('invalid-private-approver-state'); }
  if (!info.isFile() || info.isSymbolicLink() || info.size > 8192) throw new Error('invalid-private-approver-state');
  let state;
  try { state = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { throw new Error('invalid-private-approver-state'); }
  const fields = ['v', 'secret', 'last_counter', 'failures', 'locked_until', 'enrolled_at'];
  if (!state || typeof state !== 'object' || Array.isArray(state) ||
      Object.keys(state).length !== fields.length || fields.some(key => !Object.hasOwn(state, key)) ||
      state.v !== 1 || typeof state.secret !== 'string' || !/^[A-Z2-7]{32}$/.test(state.secret) ||
      !Number.isSafeInteger(state.last_counter) || state.last_counter < 0 ||
      !Number.isInteger(state.failures) || state.failures < 0 || state.failures >= 5 ||
      !Number.isSafeInteger(state.locked_until) || state.locked_until < 0 ||
      typeof state.enrolled_at !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(state.enrolled_at) ||
      !Number.isFinite(Date.parse(state.enrolled_at)) || new Date(state.enrolled_at).toISOString() !== state.enrolled_at) throw new Error('invalid-private-approver-state');
  return true;
}

export function processWorkerEnvelope(dir, envelope) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) ||
      typeof envelope.id !== 'string' || !/^[a-f0-9]{32}$/.test(envelope.id) ||
      !envelope.request || typeof envelope.request !== 'object' || Array.isArray(envelope.request)) {
    throw new Error('invalid-worker-envelope');
  }
  if (Buffer.byteLength(JSON.stringify(envelope.request), 'utf8') > 4096) throw new Error('worker-request-too-large');
  const req = envelope.request;
  // Caller-controlled malformed fields are ordinary refusals, not worker
  // corruption. In particular never coerce arbitrary JSON objects to strings:
  // an object with {toString:null} would otherwise throw and stop the service.
  const fields = { verify: ['cmd', 'code', 'bind'], witness: ['cmd', 'record'], ping: ['cmd'], enroll: ['cmd', 'label'] };
  const allowed = typeof req.cmd === 'string' && Object.hasOwn(fields, req.cmd) ? fields[req.cmd] : null;
  if (!allowed || Object.keys(req).some(key => !allowed.includes(key)) ||
      (req.cmd === 'verify' && (typeof req.code !== 'string' || req.code.length > 128 ||
        (req.bind != null && (typeof req.bind !== 'string' || req.bind.length > 512))))) {
    return { id: envelope.id, response: { ok: false, error: 'bad-request' } };
  }
  const enrolled = hasValidEnrollment(dir);
  let response;
  if (req.cmd === 'enroll') {
    // The native broker accepts this command ONLY on its admin-only bootstrap
    // pipe. Stdio is private to its one service-account child, not an RPC socket.
    if (enrolled) response = { ok: false, error: 'already-enrolled' };
    else if (req.label != null && (typeof req.label !== 'string' || req.label.length > 128 || /[\x00-\x1f]/.test(req.label))) response = { ok: false, error: 'invalid-label' };
    else response = { ok: true, ...enroll(dir, req.label || 'scripture-armor') };
  } else if (req.cmd === 'ping') {
    response = { ok: true, approver: 'scripture-armor-approver/1', enrolled };
  } else if (!enrolled) response = { ok: false, error: 'approver-not-enrolled' };
  else response = dispatchApproverRequest(dir, req);
  return { id: envelope.id, response };
}

export function serveWorker(input, output, dir, { fail = () => { process.exitCode = 78; input.destroy(); }, initialize = () => {}, requireInitialPing = false } = {}) {
  let buffer = Buffer.alloc(0);
  let failed = false;
  let initialized = false;
  const fatal = () => { if (!failed) { failed = true; fail(); } };
  input.on('data', chunk => {
    if (failed) return;
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (buffer.length + data.length > 8192) { fatal(); return; }
    buffer = Buffer.concat([buffer, data]);
    const newline = buffer.indexOf(10);
    if (newline < 0) return;
    // A pipelined second request violates the broker's strict serialized
    // contract. Fail closed rather than consuming multiple approval codes.
    if (newline !== buffer.length - 1) { fatal(); return; }
    let envelope;
    try { envelope = JSON.parse(buffer.subarray(0, newline).toString('utf8')); }
    catch { fatal(); return; }
    buffer = Buffer.alloc(0);
    if (!initialized) {
      // The native broker writes this first ping ONLY after putting this worker
      // in its kill-on-close Job Object. No child/ACL probe or state operation
      // occurs in the Process.Start -> AssignProcessToJobObject startup window.
      if (requireInitialPing && (!envelope || typeof envelope.id !== 'string' ||
          !/^[a-f0-9]{32}$/.test(envelope.id) || !envelope.request ||
          envelope.request.cmd !== 'ping' || Object.keys(envelope.request).length !== 1)) { fatal(); return; }
      try { initialize(); initialized = true; } catch { fatal(); return; }
    }
    let reply;
    try { reply = processWorkerEnvelope(dir, envelope); }
    catch { fatal(); return; }
    const serialized = JSON.stringify(reply) + '\n';
    if (Buffer.byteLength(serialized, 'utf8') > 8192) { fatal(); return; }
    output.write(serialized);
  });
  input.on('end', () => { if (buffer.length) fatal(); });
  input.on('error', fatal);
  output.on('error', fatal);
}

export function main(args = process.argv.slice(2)) {
  if (args.length !== 2 || args[0] !== '--state-dir' || !args[1]) throw new Error('Expected fixed service state directory');
  const dir = path.resolve(args[1]);
  if (process.stdin.isTTY || process.stdout.isTTY) throw new Error('Approver worker requires private broker stdio');
  serveWorker(process.stdin, process.stdout, dir, { initialize: () => assertWorkerBoundary(dir), requireInitialPing: true });
}
let isMain = false;
try { isMain = !!process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url); } catch {}
if (isMain) {
  try { main(); } catch { process.stderr.write('Approver worker refused startup: separate-account boundary unavailable.\n'); process.exitCode = 78; }
}
