// Source-contract checks are not evidence that native Windows isolation passed.
// The authorized manual workflow must run test-approver-integration.ps1 on a
// real Windows VM. Missing source/build/token tests fail instead of skip/pass.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const here = path.dirname(fileURLToPath(import.meta.url));
const workflow = fs.readFileSync(path.join(here, '../.github/workflows/windows-approver.yml'), 'utf8');
const fixturePath = path.join(here, 'test-approver-integration.ps1');
const fixture = fs.readFileSync(fixturePath, 'utf8');
const sdkSelection = JSON.parse(fs.readFileSync(path.join(here, '../global.json'), 'utf8'));

test('native CI permits only the exact approved branch push or acknowledged manual run', () => {
  assert.match(workflow, /on:\s*\n  push:\s*\n    branches:\s*\n      - 'cloud\/windows-native-approver-ci'\s*\n  workflow_dispatch:/);
  assert.doesNotMatch(workflow, /^\s+(?:pull_request|pull_request_target|schedule|workflow_run|tags):/m);
  assert.match(workflow, /\$env:GITHUB_EVENT_NAME -ceq 'push' -and \$env:GITHUB_REF -ceq 'refs\/heads\/cloud\/windows-native-approver-ci'/);
  assert.match(workflow, /\$env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch' -and \$env:SA_CI_AUTHORIZATION -ceq 'RUN EPHEMERAL WINDOWS TESTS'/);
  assert.match(workflow, /if \(-not \(\$approvedPush -or \$approvedManual\)\)/);
  assert.match(workflow, /runs-on: windows-2022/);
  assert.match(workflow, /timeout-minutes: 25/);
  assert.match(workflow, /DOTNET_GENERATE_ASPNET_CERTIFICATE: 'false'/);
  assert.match(workflow, /SA_REPOSITORY_PRIVATE -ne 'true'/);
  assert.match(workflow, /SA_CI_AUTHORIZATION -cne 'RUN EPHEMERAL WINDOWS TESTS'/);
  assert.match(workflow, /RUNNER_ENVIRONMENT -ne 'github-hosted'/);
  assert.match(workflow, /cancel-in-progress: false/);
});

test('official actions use verified immutable pins and checkout retains no credential', () => {
  const pins = [...workflow.matchAll(/uses: ([^\s]+)\s/g)].map(match => match[1]);
  assert.deepEqual(pins, [
    'actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
    'actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020',
  ]);
  assert.match(workflow, /persist-credentials: false/);
  assert.match(workflow, /node-version: '24\.22\.1'/);
  assert.match(workflow, /\$nodePaths = @\(& node\.exe -p 'process\.execPath'\)/);
  assert.match(workflow, /\$nodePaths\.Count -ne 1/);
  assert.match(workflow, /\$nodeVersions\[0\] -cne 'v24\.22\.1'/);
  assert.doesNotMatch(workflow, /\$node = \(Get-Command node\.exe[^\n]+\)\.Source/);
  assert.deepEqual(sdkSelection, { sdk: { version: '10.0.403', rollForward: 'disable', allowPrerelease: false } });
  assert.match(workflow, /\$sdk = \(& dotnet --version/);
  assert.match(workflow, /\$sdk -cne '10\.0\.403'/);
  assert.doesNotMatch(workflow, /actions\/setup-dotnet|dotnet-install/);
  assert.match(workflow, /compiledSha256:actual,reviewedPin:pin/);
});

test('CI has read-only repository permission and no secret/artifact/publication step', () => {
  assert.match(workflow, /permissions:\s*\n  contents: read/);
  assert.doesNotMatch(workflow, /secrets\.|id-token:|write-all|contents:\s*write|upload-artifact|npm publish|gh release|git push/);
  assert.doesNotMatch(workflow + fixture, /-ExecutionPolicy\s+(?:Bypass|Unrestricted)|Set-ExecutionPolicy|Set-MpPreference|netsh|New-NetFirewallRule|Disable-WindowsOptionalFeature/i);
});

test('actual native source/build and runtime fixture are mandatory, not mocked readiness', () => {
  for (const name of ['ScriptureArmorApprover.csproj', 'ScriptureArmorApprover.cs', 'manage-approver.ps1', 'windows-approver-worker.mjs', 'test-approver-integration.ps1']) {
    assert.ok(workflow.includes(name));
  }
  assert.match(workflow, /dotnet build windows\/approver-host\/ScriptureArmorApprover\.csproj/);
  assert.match(workflow, /throw 'Compiler did not produce the required broker\.'/);
  assert.match(workflow, /-AllowEphemeralAdminFixture/);
  assert.match(workflow, /Native binary pin\/reproducibility check failed before provisioning/);
  assert.match(workflow, /npm\.cmd run test:windows-native-source/);
  assert.match(fixture, /required real build\/source file is absent; native testing cannot be skipped/);
  assert.match(fixture, /Assert-True \(\$null -eq \(Get-FixtureService\)\)/);
  assert.match(fixture, /Pre-existing runtime\/state prevents disposable fixture execution/);
});

test('fixture requires actual separate standard-user logon, not administrator impersonation by label', () => {
  const descriptionPrefix = fixture.match(/^\$description = '([^']*)' \+ \$fixtureId$/m)?.[1];
  assert.equal(descriptionPrefix, 'SA-CI ');
  assert.ok(descriptionPrefix.length + 32 <= 48, 'New-LocalUser description must fit its native 48-character limit');
  assert.match(fixture, /\$fixtureId = \[Guid\]::NewGuid\(\)\.ToString\('N'\)/);
  assert.match(fixture, /New-LocalUser -Name \$username -Password \$password/);
  assert.match(fixture, /\$psi\.UserName=\$username/);
  assert.match(fixture, /\$psi\.Password=\$password/);
  assert.match(fixture, /\$psi\.LoadUserProfile=\$true/);
  assert.match(fixture, /\$psi\.UseShellExecute=\$false/);
  assert.match(fixture, /\$identity\.sid -ceq \$ownerSid -and \$identity\.admin -eq \$false/);
  assert.match(fixture, /WindowsIdentity\.GetCurrent\(\)/);
  assert.match(fixture, /\$service\.StartName -ieq 'NT SERVICE\\ScriptureArmorApprover'/);
});

test('synthetic enrollment/code/password material is memory/stdin-only with suppressed diagnostics', () => {
  assert.match(fixture, /\$password=\[Security\.SecureString\]::new\(\)/);
  assert.match(fixture, /RandomNumberGenerator\]::Create/);
  assert.match(fixture, /\$process\.StandardInput\.WriteLine\(\$InputText\)/);
  assert.match(fixture, /\$psi\.EnvironmentVariables\.Clear\(\)/);
  assert.doesNotMatch(fixture, /(?:Write-Host|Write-Output|Write-Error|Out-File|Set-Content)\s+[^\r\n]*(?:\$secret|\$password|\$enrollment|\$enrollResult|\.Stdout|\.Stderr)/);
  assert.doesNotMatch(fixture, /(?:Start-Transcript|Export-Clixml|ConvertFrom-SecureString|ConvertTo-SecureString\s+.*-AsPlainText)/);
  assert.match(fixture, /potentially sensitive child diagnostics suppressed/);
  assert.match(fixture, /\$password\.Dispose\(\)/);
  assert.match(fixture, /\$script:lastAssertion=\$Label\.Substring\(0,\[Math\]::Min\(256,\$Label\.Length\)\)/);
  assert.match(fixture, /if \(\$install\.ExitCode -ne 0\) \{ Show-UnenrolledInstallFailure \$install \}/);
  // GitHub's Windows checkout can use CRLF. Exercise BOTH representations on
  // every platform without changing the executable fixture or its safeguards.
  for (const newline of ['\n', '\r\n']) {
    const source = fixture.replace(/\r?\n/g, newline);
    const match = source.match(/function Show-UnenrolledInstallFailure\(\$Result\) \{([\s\S]*?)\r?\n\}\r?\nfunction Invoke-Owner/);
    assert.ok(match, 'Bounded pre-enrollment diagnostic function must exist with LF or CRLF');
    const diagnostic = match[1];
    assert.equal([...diagnostic.matchAll(/Test-Path -LiteralPath \$stateFile -ErrorAction Stop/g)].length, 2);
    assert.match(diagnostic, /\$failure\.error -isnot \[string\]/);
    assert.match(diagnostic, /\$failure\.rollback -isnot \[string\]/);
    assert.match(diagnostic, /\$failure\.mutation_started -isnot \[bool\]/);
    assert.match(diagnostic, /\[Math\]::Min\(512,\$errorText\.Length\)/);
    assert.match(diagnostic, /\[Math\]::Min\(256,\$rollbackText\.Length\)/);
    assert.doesNotMatch(diagnostic, /Write-Host[^\r\n]*(?:\$failure|\$Result|\.Stdout|\.Stderr|\.secret)/);
  }
});

test('real rollback, successful install/status and retention/idempotent uninstall are exercised', () => {
  assert.match(fixture, /WriteAllText\(\$stagedWorker,'process\.exit\(78\);'/);
  assert.match(fixture, /\$badInstall=Invoke-Manager 'Install'/);
  assert.match(fixture, /just-created-service-removed; runtime-and-state-retained/);
  assert.match(fixture, /\$install=Invoke-Manager 'Install'/);
  assert.match(fixture, /\$statusResult=Invoke-Manager 'Status'/);
  assert.match(fixture, /\$uninstall=Invoke-Manager 'Uninstall'/);
  assert.match(fixture, /\$again=Invoke-Manager 'Uninstall'/);
  assert.match(fixture, /Uninstall changed retained state or unrelated files/);
});

test('native fixture covers separate enrollment, correct code once, replay and persisted lockout', () => {
  assert.match(fixture, /Standard user crossed administrator enrollment gate/);
  assert.match(fixture, /Normal client accepted enrollment command/);
  assert.match(fixture, /already-enrolled/);
  assert.match(fixture, /HMACSHA1\]::new\(\$key\)/);
  assert.match(fixture, /\$missing\.error -ceq 'bad-request'/);
  assert.match(fixture, /Empty string approval code accepted/);
  assert.match(fixture, /Wrong six-digit code accepted/);
  assert.match(fixture, /\$approved\.counter -eq \$counter/);
  assert.match(fixture, /Previously consumed code replayed/);
  assert.match(fixture, /for\(\$i=0;\$i -lt 5;\$i\+\+\)/);
  assert.match(fixture, /\$bad\.locked -eq \(\$i -eq 4\)/);
  assert.match(fixture, /zero-failure lockout baseline/);
  assert.match(fixture, /Restart-Service -Name \$serviceName/);
  assert.match(fixture, /Lockout did not survive real SCM service restart/);
  assert.match(fixture, /Service restart changed persisted replay-counter state/);
});

test('actual adapter and malformed-schema availability are tested without injected transport dependencies', () => {
  assert.match(fixture, /import \{ requestWindowsApprover \} from '\.\/windows-approver-client\.mjs'/);
  assert.match(fixture, /requestWindowsApprover\(\{cmd:'ping'\}\)/);
  assert.match(fixture, /\['ProgramFiles','SystemRoot','WINDIR','PATH'\]/);
  assert.match(fixture, /-Filter 'executed\.marker'/);
  assert.match(fixture, /remaining integration gap, not a pass/);
  assert.match(fixture, /code=@\{toString=\$null\}/);
  assert.match(fixture, /bind=@\{toString=\$null\}/);
  assert.match(fixture, /Malformed object schema killed broker worker/);
});

test('fixed invalid owner frames are bounded, unenrolled and cannot hide a broker restart', () => {
  for (const newline of ['\n', '\r\n']) {
    const source = fixture.replace(/\r?\n/g, newline);
    const probe = source.match(/\/\/ BEGIN FIXED INVALID FRAME PROBE[^\r\n]*\r?\n([\s\S]*?)\s*\/\/ END FIXED INVALID FRAME PROBE\./)?.[1];
    assert.ok(probe, 'Actual raw probe must exist in LF and CRLF checkouts');
    assert.match(probe, /mode=="oversized"\)payload=new string\('x',4097\)\+"\\n"/);
    assert.match(probe, /mode=="extra"\)payload="\{\\"cmd\\":\\"ci-invalid-one\\"\}\\n\{\\"cmd\\":\\"ci-invalid-two\\"\}\\n"/);
    assert.equal([...probe.matchAll(/WriteFile\(h,request,/g)].length, 1, 'One native write per fixed invalid exchange');
    assert.match(probe, /written!=request\.Length/);
    assert.match(probe, /reply\.Length\+read>4096/);
    assert.match(probe, /error==109\|\|error==232\|\|error==233/);
    assert.match(probe, /return response\.Length==0\|\|response=="\{\\"ok\\":false,\\"error\\":\\"bad-request\\"\}\\n"/);
    assert.match(probe, /finally \{CloseHandle\(h\);\}/);
    assert.doesNotMatch(probe, /Console\.|secret|code=|cmd\\":\\"(?:verify|enroll|witness)|\.Trim\(/);
    const start = source.indexOf("$phase='unenrolled malformed-frame rejection");
    const end = source.indexOf("$phase='unenrolled approval refusal'", start);
    const exercise = source.slice(start, end);
    assert.ok(start > 0 && end > start && end < source.indexOf("$phase='separate administrator enrollment gate'"));
    assert.match(exercise, /@\('oversized','extra'\)/);
    assert.match(exercise, /@\('invalid-frame',\$ownerSid,\$frameMode\) '' \$true 20000/);
    assert.match(exercise, /\$frameResult\.ExitCode -eq 0 -and \$frameReply\.invalidFrameRejected -eq \$true/);
    assert.match(exercise, /\$afterFrame=Invoke-Owner @\{cmd='ping'\}/);
    assert.match(exercise, /\$afterFrame\.enrolled -eq \$false/);
    assert.match(exercise, /\$retainedService\.ProcessId -eq \$service\.ProcessId/);
    assert.match(exercise, /\$retainedService\.State -eq 'Running'/);
    assert.match(exercise, /\$retainedService\.StartName -ieq 'NT SERVICE\\ScriptureArmorApprover'/);
    assert.equal([...exercise.matchAll(/-not \(Test-Path -LiteralPath \$stateFile\)/g)].length, 2);
    assert.doesNotMatch(exercise, /Start-Service|Restart-Service|Stop-Service|Write-Host[^\r\n]*\$frame/);
  }
});

test('ACL evidence requires real handle denial, witness verification and guarded cleanup', () => {
  assert.match(fixture, /File\.Open\(path,FileMode\.Open,access,FileShare\.ReadWrite\)/);
  assert.match(fixture, /catch\(UnauthorizedAccessException\)/);
  assert.match(fixture, /OpenService\(scm,"ScriptureArmorApprover",0x20\)/);
  assert.match(fixture, /CreateFile\(path,0x40,7/);
  assert.match(fixture, /pipeCreateGrantDenied/);
  assert.match(fixture, /adminPipeDenied/);
  assert.match(fixture, /Thread\.Sleep\(7000\)/);
  assert.match(fixture, /Idle connection killed or replaced retained broker instance/);
  assert.match(fixture, /Owner client accepted a spoofed owner SID/);
  assert.match(fixture, /\[void\]\$workerProcess\.Handle/);
  assert.match(fixture, /Broker remained Running after detecting worker death/);
  assert.match(fixture, /\$record\.h -ceq \$digest/);
  assert.match(fixture, /\$manifest\.vaultOwnerSid -ceq \$ownerSid/);
  assert.match(fixture, /\$marker\.vaultOwnerSid -ceq \$ownerSid/);
  assert.match(fixture, /\$existingUser\.SID\.Value -ceq \$ownerSid -and \$existingUser\.Description -ceq \$description/);
  assert.match(fixture, /Assert-NoReparseTree \$runtime/);
  assert.match(fixture, /Remove-LocalUser -SID \$existingUser\.SID/);
  assert.match(fixture, /if\(\$failed -or \$cleanupFailed\)\{exit 1\}/);
});

test('Windows PowerShell parses the native fixture (runtime boundary execution is separate)', { skip: process.platform !== 'win32' ? 'Native Windows PowerShell unavailable on this platform; no native pass claimed' : false }, () => {
  const literal = "'" + fixturePath.replaceAll("'", "''") + "'";
  const parser = `$tokens=$null;$errors=$null;$tree=[System.Management.Automation.Language.Parser]::ParseFile(${literal},[ref]$tokens,[ref]$errors);if($errors.Count){$errors | ForEach-Object {[Console]::Error.WriteLine($_.Message)};exit 1};$calls=$tree.FindAll({param($n)$n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -ceq 'Assert-True'},$true);foreach($call in $calls){$label=$call.CommandElements[-1];if($label -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $label.StringConstantType -ne 'SingleQuoted'){[Console]::Error.WriteLine('Assertion label must be a source-constant string, never secret-bearing data.');exit 1}}`;
  const result = spawnSync(path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'), ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', parser], { encoding: 'utf8', timeout: 30000 });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr);
});
