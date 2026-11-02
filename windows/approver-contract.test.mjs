import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const file = fileURLToPath(new URL('./inspect-approver.ps1', import.meta.url));
const source = fs.readFileSync(file, 'utf8');

test('static contract: native inspector is fixed-scope, standard-owner only', () => {
  assert.match(source, /param\(\)/);
  assert.match(source, /\$serviceName = 'ScriptureArmorApprover'/);
  assert.match(source, /WindowsBuiltInRole\]::Administrator/);
  assert.match(source, /standardOwner' 'failed'/);
  assert.match(source, /GetFolderPath\('ProgramFiles'\)/);
  assert.match(source, /GetFolderPath\('CommonApplicationData'\)/);
});
test('static contract: absent/unreadable service is BLOCKED, not successful', () => {
  assert.match(source, /service' 'blocked' \('Fixed approver service absent or unreadable:/);
  assert.match(source, /exit 78/);
  assert.match(source, /integration_established = \$false/);
  assert.match(source, /evidence_scope = 'read-only-boundary-inspection'/);
  assert.doesNotMatch(source, /exit 0/);
});
test('static contract: prerequisite checks do not install a compiler/runtime or relax policy', () => {
  assert.match(source, /PSVersion\.Major -ne 5/);
  assert.match(source, /PSEdition -ne 'Desktop'/);
  assert.match(source, /GetRuntimeDirectory\(\)/);
  assert.match(source, /Get-Command node\.exe/);
  assert.doesNotMatch(source, /Set-ExecutionPolicy|ExecutionPolicy\s+Bypass|Invoke-WebRequest|DownloadFile|winget\s|choco\s|npm\s+(install|publish)/i);
});
test('static contract: no service/account/task/firewall mutations are exposed', () => {
  assert.doesNotMatch(source, /extern\s+\w+\s+(CreateService|ChangeServiceConfig|DeleteService|StartService|ControlService)/);
  assert.doesNotMatch(source, /\b(New-Service|Set-Service|Start-Service|Stop-Service|Restart-Service|Remove-Service|New-LocalUser|Set-Acl|Set-ItemProperty|Register-ScheduledTask|New-NetFirewallRule)\b/);
  assert.match(source, /changes_performed = @\(\)/);
});
test('static contract: state is access-probed without reading or exporting its bytes', () => {
  assert.match(source, /TestReadAccessWithoutReading/);
  assert.match(source, /CreateFile\(path,1,7,IntPtr\.Zero,3,0,IntPtr\.Zero\)/);
  assert.match(source, /\$readResult -eq 5/);
  assert.match(source, /\$readResult -eq 0/);
  assert.doesNotMatch(source, /\bReadFile\s*\(|\bReadAllBytes\s*\(|\bReadAllText\s*\(|\bGet-Content\b|\.secret\b|otpauth:/);
});
test('static contract: no application pipe request can consume codes or mutate witness', () => {
  assert.doesNotMatch(source, /\bWriteFile\s*\(|StreamWriter|\.Write\s*\(|"cmd"\s*:\s*"(?:verify|witness|enroll)"/);
  assert.match(source, /No protocol bytes were sent or received/);
});
test('static contract: SCM account, OwnProcess, Running, fixed binary and DACL are checked', () => {
  assert.match(source, /\$service\.Type -ne 0x10/);
  assert.match(source, /\$service\.State -ne 4/);
  assert.match(source, /\$service\.Account -ine \$accountName/);
  assert.match(source, /\$service\.Binary -cne/);
  assert.match(source, /Assert-ServiceDacl \$service\.Security/);
  assert.match(source, /QueryServiceObjectSecurity/);
});
test('static contract: code, Node and worker cannot be user-modifiable or reparsed', () => {
  for (const name of ['ScriptureArmorApprover.exe', 'node.exe', 'approverd.mjs', 'windows-approver-worker.mjs']) assert.ok(source.includes(name));
  assert.match(source, /FileAttributes\]::ReparsePoint/);
  assert.match(source, /Untrusted principal can modify or replace protected code/);
  assert.match(source, /while \(\$null -ne \$ancestor\)/);
});
test('static contract: pipe PID is rechecked against a live SCM process before acceptance', () => {
  assert.match(source, /OpenProcess\(SYNCHRONIZE,false,expectedPid\)/);
  assert.match(source, /GetNamedPipeServerProcessId\(pipe,out pid\)/);
  assert.match(source, /current\.ProcessId!=expectedPid \|\| current\.State!=RUNNING/);
  assert.match(source, /WaitForSingleObject\(process,0\)!=258/);
});
test('static contract: pipe probe requests metadata only and Identification SQOS', () => {
  assert.match(source, /CreateFile\(name,0x20080,0,IntPtr\.Zero,3,0x110000,IntPtr\.Zero\)/);
  assert.equal(0x20080 & 0x4, 0);
  assert.equal(0x20080 & 0x3, 0);
});
test('static contract: owner pipe grants exclude server-instance creation and ACL changes', () => {
  assert.match(source, /\$ace\.AccessMask -band 0xD0004/);
  assert.match(source, /\$ownerRights -band 3/);
  const forbidden = 0xD0004;
  assert.notEqual(forbidden & 4, 0); // FILE_CREATE_PIPE_INSTANCE, not ordinary write-data.
  assert.notEqual(forbidden & 0x40000, 0); // WRITE_DAC.
  assert.notEqual(forbidden & 0x80000, 0); // WRITE_OWNER.
  assert.equal(131483 & forbidden, 0); // .NET PipeAccessRights.ReadWrite.
});
test('static contract: every interop handle/allocation has a bounded ownership cleanup path', () => {
  assert.match(source, /finally \{ CloseServiceHandle\(h\); \}/);
  assert.match(source, /finally \{ CloseServiceHandle\(scm\); \}/);
  assert.match(source, /finally \{ CloseHandle\(pipe\); \}/);
  assert.match(source, /finally \{ CloseHandle\(process\); \}/);
  assert.match(source, /finally \{ Marshal\.FreeHGlobal\(memory\); \}/);
  assert.match(source, /finally \{ LocalFree\(sd\); \}/);
});
test('static contract: report does not certify unobserved pipe flags or enrollment', () => {
  assert.match(source, /nativeIntegration' 'blocked'/);
  assert.match(source, /cannot prove PIPE_REJECT_REMOTE_CLIENTS\/FIRST_PIPE_INSTANCE flags/);
  assert.match(source, /State existence\/initialization is not established by access denial alone/);
});
test('native Windows PowerShell parser accepts the inspector (syntax only, no execution)', {
  skip: process.platform !== 'win32' && 'No native Windows PowerShell parser in this executor',
}, () => {
  const powershell = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const fixed = "[Console]::InputEncoding=New-Object System.Text.UTF8Encoding($false); $p=([Console]::In.ReadToEnd()|ConvertFrom-Json).path; $tokens=$null; $errors=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($p,[ref]$tokens,[ref]$errors); if($errors.Count){[Console]::Error.WriteLine(($errors|Out-String));exit 1}";
  const result = spawnSync(powershell, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', fixed], {
    input: JSON.stringify({ path: file }), encoding: 'utf8', timeout: 15000, windowsHide: true,
  });
  assert.equal(result.error, undefined); assert.equal(result.status, 0, result.stderr);
});

test('static contract: unsupported ACE types and ambiguous pipe data denials fail closed', () => {
  assert.match(source, /Unsupported service ACE type/);
  assert.match(source, /Unsupported pipe ACE type/);
  assert.match(source, /Pipe has data-right deny ACEs/);
  assert.match(source, /effective owner data access is unestablished/);
});
