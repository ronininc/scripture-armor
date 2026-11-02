// These are source-contract tests. They DO NOT establish native provisioning,
// SCM/ACL correctness or permission to execute the installer on any computer.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
const file = fileURLToPath(new URL('./manage-approver.ps1', import.meta.url));
const source = fs.readFileSync(file, 'utf8');

test('static: default Plan and explicit action allowlist; no implicit provisioning', () => {
  assert.match(source, /ValidateSet\('Plan','Install','Uninstall','Status'\)/);
  assert.match(source, /\$Action = 'Plan'/);
  assert.match(source, /\[string\]\$OwnerSid/); assert.match(source, /\[string\]\$BuildDir/); assert.match(source, /\[string\]\$NodePath/);
});
test('static: fixed SCM virtual-account identity, fixed ProgramFiles and ProgramData paths', () => {
  assert.match(source, /\$serviceName = 'ScriptureArmorApprover'/);
  assert.match(source, /\$accountName = 'NT SERVICE\\ScriptureArmorApprover'/);
  assert.match(source, /GetFolderPath\('ProgramFiles'\)/);
  assert.match(source, /GetFolderPath\('CommonApplicationData'\)/);
  assert.match(source, /\$state = Join-Path \$dataRoot 'State'/);
  assert.doesNotMatch(source, /\[string\]\$(?:Runtime|State|ServiceName|AccountName)/i);
});
test('static: Plan/Status return before interop compilation and privilege-gated mutation', () => {
  const plan = source.indexOf("if ($Action -eq 'Plan')");
  const status = source.indexOf("if ($Action -eq 'Status')");
  const elevated = source.indexOf("if (-not $elevated) { throw 'Install/Uninstall require");
  const interop = source.indexOf('Add-Type -TypeDefinition');
  assert.ok(status > 0 && plan > status && elevated > plan && interop > elevated);
  assert.match(source.slice(status, plan), /changes_performed=@\(\)/);
  assert.match(source.slice(plan, elevated), /changes_performed=@\(\)/);
  assert.match(source.slice(plan, elevated), /exit 0/);
  assert.match(source.slice(status, plan), /exit 0/);
});
test('static: local standard owner is explicit, enabled and checked for indirect admin membership', () => {
  assert.match(source, /LocalAccount=True AND SID=/);
  assert.match(source, /\$users\[0\]\.Disabled/);
  assert.match(source, /\$users\[0\]\.Domain -ine \$env:COMPUTERNAME/);
  assert.match(source, /NetUserGetLocalGroups\(null,user,0,1,/);
  assert.match(source, /direct or indirect local administrator/);
  assert.match(source, /domain and cloud accounts are not accepted/);
});
test('static: collision protection verifies service marker, path, OwnProcess and virtual account', () => {
  assert.match(source, /\$Service\.PathName -cne \$binaryPath/);
  assert.match(source, /\$Service\.StartName -ine \$accountName/);
  assert.match(source, /\$Service\.ServiceType -ne 'Own Process'/);
  assert.match(source, /\$Service\.Description -cne \$Manifest\.description/);
  assert.match(source, /Held service identity mismatch; no stop\/delete permitted/);
  assert.match(source, /Held service marker mismatch; no stop\/delete permitted/);
});
test('static: runtime source and ancestor ACLs checked, reparse and writable npm staging rejected', () => {
  assert.match(source, /FileAttributes\]::ReparsePoint/);
  assert.match(source, /Assert-Protected \$source \$false \$true; Assert-Ancestors \$source \$true/);
  assert.match(source, /Untrusted principal can modify or replace/);
  assert.match(source, /0x500D0040/); assert.match(source, /0x500D0156/);
  assert.match(source, /\$acl\.AreAccessRulesProtected/);
  assert.match(source, /UNC, device and alternate-stream paths are refused/);
});
test('static: Node is explicit, protected, hashed and version-probed without inherited loaders or shell', () => {
  assert.match(source, /'node\.exe'=\$NodePath/);
  assert.match(source, /\$sourceHashes\[\$name\] = \(Get-FileHash/);
  assert.match(source, /ProcessStartInfo\]::new\(\$NodePath,'--version'\)/);
  assert.match(source, /\$psi\.UseShellExecute=\$false/);
  assert.match(source, /\$psi\.EnvironmentVariables\.Clear\(\)/);
  assert.match(source, /WaitForExit\(10000\)/);
  assert.match(source, /Reviewed Node must report version >=24/);
});
test('static: service created stopped as OwnProcess virtual account with no password argument', () => {
  assert.match(source, /CreateService\(scm,name,name,ALL,0x10,3,1,binary,null,IntPtr\.Zero,null,account,null\)/);
  assert.doesNotMatch(source, /Get-Credential|Read-Host|SecureString|New-LocalUser|LogonUser/);
  assert.doesNotMatch(source, /sc\.exe|cmd\.exe|Invoke-Expression/);
});
test('static: ACLs disable inheritance and isolate state owner to service SID, SYSTEM and admins', () => {
  assert.match(source, /\$acl\.SetOwner\(\$Owner\); \$acl\.SetAccessRuleProtection\(\$true,\$false\)/);
  assert.match(source, /New-PrivateAcl \$serviceSid \$serviceSid \$true \$false/);
  assert.match(source, /\$allowed = @\(\$ServiceSid\.Value,\$systemSid\.Value,\$adminSid\.Value\)/);
  assert.match(source, /State grants access outside service\/SYSTEM\/administrators/);
  assert.match(source, /OwnerClientAccess/);
  assert.match(source, /'ReadAndExecute'/);
});
test('static: owner service rights are query-only and service DACL mutation grants fail closed', () => {
  assert.match(source, /O:BAD:P\(A;;GA;;;SY\)\(A;;GA;;;BA\)\(A;;0x20005;;;/);
  assert.equal(0x20005 & 0x700D01F2, 0);
  assert.match(source, /QueryServiceObjectSecurity/);
  assert.match(source, /SetServiceObjectSecurity\(handle,5,sd\)/);
  assert.match(source, /QueryServiceObjectSecurity\(handle,5,bytes/);
  assert.match(source, /Untrusted service object owner has implicit DACL control/);
  assert.match(source, /Unsupported service ACE/);
  assert.match(source, /Untrusted service control\/configuration access/);
});
test('static: scoped owner privilege is restored, not assigned to accounts or machine policy', () => {
  assert.match(source, /LookupPrivilegeValue\(null,"SeRestorePrivilege"/);
  assert.match(source, /ref previous/);
  assert.match(source, /finally \{ \$ownerScope\.Dispose\(\) \}/);
  assert.doesNotMatch(source, /LsaAddAccountRights|secedit|Set-ExecutionPolicy|ExecutionPolicy\s+Bypass/i);
});
test('static: copies and JSON writes are create-new only; source bytes verified before startup', () => {
  assert.match(source, /\[IO\.File\]::Copy\(\$sources\[\$name\],\$destination,\$false\)/);
  assert.match(source, /\[IO\.FileMode\]::CreateNew/);
  assert.match(source, /Source changed during copy; refusing to start broker/);
  assert.match(source, /updates require a separate reviewed operation/);
});
test('static: protected manifest binds every fixed runtime file and fixed config owner/state', () => {
  for (const name of ['ScriptureArmorApprover.exe','node.exe','approverd.mjs','windows-approver-worker.mjs','config.json','install-manifest.json']) assert.ok(source.includes(name));
  assert.match(source, /Managed runtime hash mismatch; refusing service changes/);
  assert.match(source, /\$config\.vaultOwnerSid -cne \$m\.vaultOwnerSid/);
  assert.match(source, /\$config\.stateDirectory -ine \$state/);
  assert.match(source, /Protect-NewFile \$manifestPath \$serviceSid \$true/);
});
test('static: retained state cannot be adopted, reassigned, reset or silently replaced', () => {
  assert.match(source, /deployment\.json/);
  assert.match(source, /State directory has no deployment marker/);
  assert.match(source, /Retained state belongs to another deployment; no reset is permitted/);
  assert.match(source, /reassignment\/reset is not supported/);
  assert.doesNotMatch(source, /ReadAllText\([^\n]*approver\.json|Get-Content[^\n]*approver\.json/);
});
test('static: all boundary validations precede the only service-start call', () => {
  const start = source.lastIndexOf('$lease.StartAndWait()');
  assert.ok(start > source.lastIndexOf('Assert-PrivateState $serviceSid'));
  assert.ok(start > source.lastIndexOf('$verified=Read-Manifest'));
  assert.ok(start > source.lastIndexOf('$lease.Validate($binaryPath,$accountName,$verified.description,$true)'));
  assert.match(source, /Broker did not reach Running within 60 seconds/);
});
test('static: uninstall and rollback retain all runtime/state and only remove verified service handles', () => {
  assert.match(source, /if \(\$createdService -and \$null -ne \$lease\)/);
  assert.match(source, /\$lease\.Validate\(\$binaryPath,\$accountName,'',\$false\); \$lease\.StopAndDelete\(\)/);
  assert.match(source, /failed-service-retained/);
  assert.match(source, /runtime_retained=\$true; state_retained=\$true/);
  assert.doesNotMatch(source, /Remove-Item|DeleteDirectory|Directory\]::Delete|File\]::Delete|Remove-LocalUser/);
  assert.match(source, /Service did not stop; registration retained/);
});
test('static: enrollment is only a printed explicit administrator instruction, never invoked', () => {
  assert.match(source, /enrollment='NOT performed/);
  assert.match(source, /enrollment_instruction=/);
  assert.match(source, /\{"cmd":"enroll","label":"Scripture Armor"\}/);
  assert.match(source, /enroll --owner-sid/);
  assert.doesNotMatch(source, /&\s+\$broker|Start-Process[^\n]*enroll|ProcessStartInfo[^\n]*enroll/);
  assert.doesNotMatch(source, /otpauth:|GenerateSecret|randomBytes|secret\s*=/i);
});
test('static: no download, unrelated account, network, firewall, power or automatic npm changes', () => {
  assert.doesNotMatch(source, /Invoke-WebRequest|DownloadFile|New-NetFirewallRule|Set-DnsClient|powercfg|Set-Net|New-LocalUser|New-ScheduledTask|npm\s+(install|publish)|winget|choco\s/i);
  assert.match(source, /native_integration_verified=\$false/);
});
test('native Windows PowerShell parser accepts source only (no installer execution)', {
  skip: process.platform !== 'win32' && 'Windows parser unavailable; native syntax and installation remain unverified',
}, () => {
  const powershell = path.join(process.env.SystemRoot || 'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe');
  const fixed = "[Console]::InputEncoding=New-Object System.Text.UTF8Encoding($false); $p=([Console]::In.ReadToEnd()|ConvertFrom-Json).path; $tokens=$null; $errors=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($p,[ref]$tokens,[ref]$errors); if($errors.Count){[Console]::Error.WriteLine(($errors|Out-String));exit 1}";
  const result=spawnSync(powershell,['-NoLogo','-NoProfile','-NonInteractive','-Command',fixed],{input:JSON.stringify({path:file}),encoding:'utf8',timeout:15000,windowsHide:true,shell:false});
  assert.equal(result.error,undefined); assert.equal(result.status,0,result.stderr);
});
