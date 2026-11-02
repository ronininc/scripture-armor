# NATIVE TEST SOURCE, NOT AN INSTALLER FOR A USER'S COMPUTER.
# Only a separately authorized, disposable GitHub-hosted Windows VM may run it.
# This fixture creates a temporary local standard user and the real SCM service.
# Its temporary password stays in memory; seed/codes travel only in memory/stdin.
# The real service intentionally persists its synthetic seed in protected fixture
# state until teardown. No transcript, environment transport, upload or secret log.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$BuiltBroker,
    [Parameter(Mandatory=$true)][string]$NodePath,
    [switch]$AllowEphemeralAdminFixture
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
if (-not $AllowEphemeralAdminFixture -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:SA_CI_AUTHORIZATION -cne 'RUN EPHEMERAL WINDOWS TESTS' -or $env:SA_REPOSITORY_PRIVATE -ne 'true') {
    throw 'This mutating fixture requires explicit authorization on a disposable private GitHub-hosted Windows runner.'
}
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion -lt [version]'5.1' -or -not [Environment]::Is64BitProcess) {
    throw 'Native 64-bit Windows PowerShell 5.1 is required; no execution-policy override is supplied.'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'The disposable fixture controller must already be elevated.' }
$repo = Split-Path -Parent $PSScriptRoot
$manager = Join-Path $PSScriptRoot 'manage-approver.ps1'
$serviceName = 'ScriptureArmorApprover'
$runtime = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $serviceName
$dataRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $serviceName
$state = Join-Path $dataRoot 'State'
$stateFile = Join-Path $state 'approver.json'
$witnessFile = Join-Path $state 'witness.log'
$powerShell = Join-Path ([Environment]::GetFolderPath('Windows')) 'System32\WindowsPowerShell\v1.0\powershell.exe'
$fixtureId = [Guid]::NewGuid().ToString('N')
$username = 'SAWinTest-' + $fixtureId.Substring(0,8)
# New-LocalUser descriptions allow 48 characters: this prefix + full GUID = 38.
# https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.localaccounts/new-localuser?view=powershell-5.1#-description
$description = 'SA-CI ' + $fixtureId
$staging = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ('ScriptureArmorCI-' + $fixtureId)
$ownerSid = $null; $password = $null; $enrollment = $null; $secret = $null
$accountCreated = $false; $stagingCreated = $false; $deploymentAttempted = $false
$phase = 'preflight'; $failed = $false; $cleanupFailed = $false
$script:lastAssertion = ''
$adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')

function Assert-True([bool]$Condition,[string]$Label) {
    # Every call supplies a source-constant label, enforced by the AST contract.
    # Do not record a caught exception message or interpolate request contents.
    if (-not $Condition) { $script:lastAssertion=$Label.Substring(0,[Math]::Min(256,$Label.Length)); throw $Label }
}
function Get-FixtureService { return Get-CimInstance Win32_Service -Filter "Name='ScriptureArmorApprover'" -ErrorAction Stop }
function Quote-Argument([string]$Value) {
    if ($Value.IndexOfAny([char[]]@([char]0,[char]10,[char]13)) -ge 0) { throw 'Invalid child argument.' }
    return '"' + [regex]::Replace([regex]::Replace($Value,'(\\*)"','$1$1\"'),'(\\+)$','$1$1') + '"'
}
function Invoke-FixtureProcess([string]$File,[string[]]$Arguments,[string]$InputText='', [bool]$AsOwner=$false,[int]$TimeoutMs=90000) {
    # Credentials are handed directly to CreateProcessWithLogonW by .NET, never
    # placed on the command line, disk, environment, console or a task scheduler.
    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName=$File; $psi.Arguments=($Arguments | ForEach-Object { Quote-Argument $_ }) -join ' '
    $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true
    $psi.RedirectStandardInput=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
    $psi.StandardOutputEncoding=[Text.UTF8Encoding]::new($false); $psi.StandardErrorEncoding=[Text.UTF8Encoding]::new($false)
    $psi.WorkingDirectory=$staging; $psi.EnvironmentVariables.Clear()
    foreach ($name in @('SystemRoot','SystemDrive','COMPUTERNAME','ProgramFiles','ProgramData','ComSpec')) {
        $value=[Environment]::GetEnvironmentVariable($name); if ($value) { $psi.EnvironmentVariables[$name]=$value }
    }
    $psi.EnvironmentVariables['PATH']=(Join-Path $env:SystemRoot 'System32')
    $psi.EnvironmentVariables['TEMP']=(Join-Path $env:SystemRoot 'Temp'); $psi.EnvironmentVariables['TMP']=$psi.EnvironmentVariables['TEMP']
    if ($AsOwner) { $psi.UserName=$username; $psi.Domain=$env:COMPUTERNAME; $psi.Password=$password; $psi.LoadUserProfile=$true }
    $process=[Diagnostics.Process]::new(); $process.StartInfo=$psi
    try {
        Assert-True ($process.Start()) 'Child process did not start.'
        $outTask=$process.StandardOutput.ReadToEndAsync(); $errTask=$process.StandardError.ReadToEndAsync()
        if ($InputText) { $process.StandardInput.WriteLine($InputText) }; $process.StandardInput.Close()
        if (-not $process.WaitForExit($TimeoutMs)) { $process.Kill(); [void]$process.WaitForExit(10000); throw 'Bounded fixture child timed out.' }
        if (-not $outTask.Wait(10000) -or -not $errTask.Wait(10000)) { throw 'Child output stream did not close.' }
        # Never emit this object to the pipeline except into a caller variable.
        return @{ ExitCode=$process.ExitCode; Stdout=$outTask.Result; Stderr=$errTask.Result }
    } finally { $process.Dispose() }
}
function Read-Reply($Result) {
    try { $value=$Result.Stdout.TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'Invalid fixture reply; potentially sensitive output suppressed.' }
    if ($null -eq $value) { throw 'Missing fixture reply.' }; return $value
}
function Invoke-Manager([string]$Action) {
    return Invoke-FixtureProcess $powerShell @('-NoLogo','-NoProfile','-NonInteractive','-File',$manager,'-Action',$Action,'-OwnerSid',$ownerSid,'-BuildDir',$staging,'-NodePath',(Join-Path $staging 'node.exe'))
}
function Show-UnenrolledInstallFailure($Result) {
    # Called only for the real Install failure, before ANY enrollment attempt.
    # Never log captured stdout/stderr or state, and suppress if a seed file exists.
    try {
        if (Test-Path -LiteralPath $stateFile -ErrorAction Stop) { Write-Host 'Install diagnostics suppressed: approval state exists.'; return }
        $failure=Read-Reply $Result
        if ($failure.error -isnot [string] -or $failure.rollback -isnot [string] -or $failure.mutation_started -isnot [bool]) {
            Write-Host 'Install diagnostics unavailable: structured fields invalid.'; return
        }
        $errorText=[regex]::Replace($failure.error,'[\x00-\x1f\x7f]',' ')
        $rollbackText=[regex]::Replace($failure.rollback,'[\x00-\x1f\x7f]',' ')
        $safe=[ordered]@{
            error=$errorText.Substring(0,[Math]::Min(512,$errorText.Length))
            rollback=$rollbackText.Substring(0,[Math]::Min(256,$rollbackText.Length))
            mutation_started=$failure.mutation_started
        }
        if (Test-Path -LiteralPath $stateFile -ErrorAction Stop) { Write-Host 'Install diagnostics suppressed: approval state exists.'; return }
        Write-Host ('UNENROLLED INSTALL FAILURE: '+($safe | ConvertTo-Json -Compress))
    } catch { Write-Host 'Install diagnostics unavailable; captured output remains suppressed.' }
}
function Invoke-Owner($Request) {
    $result=Invoke-FixtureProcess (Join-Path $runtime 'ScriptureArmorApprover.exe') @('client','--owner-sid',$ownerSid) ($Request | ConvertTo-Json -Depth 8 -Compress) $true
    return Read-Reply $result
}
function Set-FixtureAcl([string]$Path,[bool]$Directory,[bool]$OwnerWrite=$false) {
    if ($Directory) { $acl=[Security.AccessControl.DirectorySecurity]::new() } else { $acl=[Security.AccessControl.FileSecurity]::new() }
    $acl.SetOwner($adminSid); $acl.SetAccessRuleProtection($true,$false)
    foreach ($sid in @($systemSid,$adminSid,[Security.Principal.SecurityIdentifier]::new($ownerSid))) {
        $rights=if($sid.Value -eq $ownerSid -and -not $OwnerWrite){'ReadAndExecute'}else{'FullControl'}
        if ($Directory) { $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,$rights,'ContainerInherit,ObjectInherit','None','Allow') }
        else { $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,$rights,'Allow') }
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function Assert-NoReparseTree([string]$Path) {
    foreach ($entry in @((Get-Item -LiteralPath $Path -Force)) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)) {
        if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Fixture cleanup refuses a reparse point.' }
    }
}
function Remove-OwnedDeployment {
    # Only fixtures that began with BOTH fixed paths and the SCM name absent can
    # reach here. No generic cleanup command or unmarked installation is adopted.
    Assert-True $deploymentAttempted 'Cleanup has no owned deployment attempt.'
    if ($null -ne (Get-FixtureService)) {
        $result=Invoke-Manager 'Uninstall'
        Assert-True ($result.ExitCode -eq 0) 'Managed fixture service could not be removed safely.'
    }
    Assert-True ($null -eq (Get-FixtureService)) 'Fixture service still exists.'
    if (Test-Path -LiteralPath $runtime) {
        $manifest=[IO.File]::ReadAllText((Join-Path $runtime 'install-manifest.json')) | ConvertFrom-Json
        Assert-True ($manifest.schema -ceq 'scripture-armor-approver-install/1' -and $manifest.vaultOwnerSid -ceq $ownerSid -and $manifest.runtime -ieq $runtime -and $manifest.stateDirectory -ieq $state) 'Runtime cleanup marker mismatch.'
        Assert-NoReparseTree $runtime
    }
    if (Test-Path -LiteralPath $dataRoot) {
        $marker=[IO.File]::ReadAllText((Join-Path $dataRoot 'deployment.json')) | ConvertFrom-Json
        Assert-True ($marker.schema -ceq 'scripture-armor-approver-install/1' -and $marker.vaultOwnerSid -ceq $ownerSid) 'State cleanup marker mismatch.'
        Assert-NoReparseTree $dataRoot
    }
    # This deletion is disposable-TEST teardown only. The product Uninstall
    # deliberately retains these directories, which is asserted before teardown.
    foreach ($path in @($runtime,$dataRoot)) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force } }
}
function Get-Totp([string]$Seed,[long]$Counter) {
    $alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $bytes=[Collections.Generic.List[byte]]::new(); $buffer=0; $bits=0
    foreach ($char in $Seed.ToCharArray()) {
        $index=$alphabet.IndexOf($char); if($index -lt 0){throw 'Invalid synthetic enrollment encoding.'}
        $buffer=($buffer -shl 5) -bor $index; $bits+=5
        if($bits -ge 8){$bits-=8; $bytes.Add([byte](($buffer -shr $bits) -band 255)); $buffer=$buffer -band ((1 -shl $bits)-1)}
    }
    $message=[BitConverter]::GetBytes($Counter); if([BitConverter]::IsLittleEndian){[Array]::Reverse($message)}
    $key=$bytes.ToArray(); $hmac=[Security.Cryptography.HMACSHA1]::new($key)
    try { $hash=$hmac.ComputeHash($message); $offset=$hash[$hash.Length-1] -band 15
        $number=(([long]($hash[$offset] -band 127)) -shl 24) -bor ([long]$hash[$offset+1] -shl 16) -bor ([long]$hash[$offset+2] -shl 8) -bor [long]$hash[$offset+3]
        return ($number % 1000000).ToString('D6')
    } finally { $hmac.Dispose(); [Array]::Clear($key,0,$key.Length); [Array]::Clear($message,0,$message.Length) }
}

try {
    foreach($file in @($BuiltBroker,$NodePath,$manager,(Join-Path $repo 'approverd.mjs'),(Join-Path $repo 'windows-approver-worker.mjs'),(Join-Path $repo 'windows-approver-client.mjs'))) {
        Assert-True (Test-Path -LiteralPath $file -PathType Leaf) 'A required real build/source file is absent; native testing cannot be skipped.'
    }
    Assert-True ($null -eq (Get-FixtureService)) 'A pre-existing service prevents disposable fixture execution.'
    Assert-True (-not (Test-Path -LiteralPath $runtime) -and -not (Test-Path -LiteralPath $dataRoot)) 'Pre-existing runtime/state prevents disposable fixture execution.'
    Assert-True (-not (Test-Path -LiteralPath $staging)) 'Fixture staging collision.'
    Assert-True ($null -eq (Get-LocalUser -Name $username -ErrorAction SilentlyContinue)) 'Fixture account collision.'
    $phase='create isolated standard-user fixture'
    $password=[Security.SecureString]::new(); $rng=[Security.Cryptography.RandomNumberGenerator]::Create(); $random=New-Object byte[] 32
    try { $rng.GetBytes($random); foreach($n in $random){$password.AppendChar(('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*'[$n % 70]))}; foreach($c in 'Aa1!'.ToCharArray()){$password.AppendChar($c)}; $password.MakeReadOnly() }
    finally { $rng.Dispose(); [Array]::Clear($random,0,$random.Length) }
    $user=New-LocalUser -Name $username -Password $password -Description $description -AccountNeverExpires -ErrorAction Stop
    $ownerSid=$user.SID.Value; $accountCreated=$true
    $usersGroup=Get-LocalGroup -SID 'S-1-5-32-545'
    if (-not (@(Get-LocalGroupMember -Group $usersGroup -ErrorAction Stop | Where-Object { $_.SID.Value -ceq $ownerSid }).Count)) {
        Add-LocalGroupMember -Group $usersGroup -Member $user -ErrorAction Stop
    }
    [void][IO.Directory]::CreateDirectory($staging); $stagingCreated=$true; Set-FixtureAcl $staging $true
    foreach($pair in @(@($BuiltBroker,'ScriptureArmorApprover.exe'),@($NodePath,'node.exe'),@((Join-Path $repo 'approverd.mjs'),'approverd.mjs'),@((Join-Path $repo 'windows-approver-worker.mjs'),'windows-approver-worker.mjs'),@((Join-Path $repo 'windows-approver-client.mjs'),'windows-approver-client.mjs'))) {
        $destination=Join-Path $staging $pair[1]; [IO.File]::Copy($pair[0],$destination,$false); Set-FixtureAcl $destination $false
    }
    $sentinel=Join-Path $staging 'unrelated-sentinel.txt'; [IO.File]::WriteAllText($sentinel,$fixtureId); Set-FixtureAcl $sentinel $false
    $probePath=Join-Path $staging 'BoundaryProbe.exe'
    # The standard-user token opens boundary handles and sends only fixed,
    # invalid pipe frames before enrollment. It never reads secret bytes, writes
    # code, deletes directories, stops services or changes process memory.
    Add-Type -OutputAssembly $probePath -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.IO;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
public static class BoundaryProbe {
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManager(string a,string b,uint access);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenService(IntPtr scm,string name,uint access);
  [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFile(string path,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool WriteFile(IntPtr h,byte[] bytes,uint count,out uint written,IntPtr overlapped);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool ReadFile(IntPtr h,byte[] bytes,uint count,out uint read,IntPtr overlapped);
  [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool WaitNamedPipe(string name,uint timeout);
  static bool FileDenied(string path,FileAccess access) { try { using(File.Open(path,FileMode.Open,access,FileShare.ReadWrite)){} return false; } catch(UnauthorizedAccessException) { return true; } }
  static bool ParentDenied(string path) { IntPtr h=CreateFile(path,0x40,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero); if(h!=new IntPtr(-1)){CloseHandle(h);return false;} int e=Marshal.GetLastWin32Error();if(e!=5)throw new Win32Exception(e);return true; }
  static bool StopDenied() { IntPtr scm=OpenSCManager(null,null,1);if(scm==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());try {IntPtr h=OpenService(scm,"ScriptureArmorApprover",0x20);if(h!=IntPtr.Zero){CloseServiceHandle(h);return false;}int e=Marshal.GetLastWin32Error();if(e!=5)throw new Win32Exception(e);return true;}finally{CloseServiceHandle(scm);} }
  static bool PipeDenied(string path,uint access) { if(!WaitNamedPipe(path,5000))throw new Win32Exception(Marshal.GetLastWin32Error());IntPtr h=CreateFile(path,access,0,IntPtr.Zero,3,0x110000,IntPtr.Zero);if(h!=new IntPtr(-1)){CloseHandle(h);return false;}int e=Marshal.GetLastWin32Error();if(e!=5)throw new Win32Exception(e);return true; }
  static bool ProcessWaitOnly(uint pid) { IntPtr h=OpenProcess(0x100000,false,pid);if(h==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());CloseHandle(h);h=OpenProcess(0x10,false,pid);if(h!=IntPtr.Zero){CloseHandle(h);return false;}int e=Marshal.GetLastWin32Error();if(e!=5)throw new Win32Exception(e);return true; }
  // BEGIN FIXED INVALID FRAME PROBE: never an approval request or secret.
  static bool InvalidFrameRejected(string ownerSid,string mode) {
    string payload;
    if(mode=="oversized")payload=new string('x',4097)+"\n";
    else if(mode=="extra")payload="{\"cmd\":\"ci-invalid-one\"}\n{\"cmd\":\"ci-invalid-two\"}\n";
    else throw new ArgumentException("Unknown fixed frame probe.");
    string pipe=@"\\.\pipe\ScriptureArmorApprover-v1-"+ownerSid;
    if(!WaitNamedPipe(pipe,5000))throw new Win32Exception(Marshal.GetLastWin32Error());
    IntPtr h=CreateFile(pipe,0x120183,0,IntPtr.Zero,3,0x110000,IntPtr.Zero);
    if(h==new IntPtr(-1))throw new Win32Exception(Marshal.GetLastWin32Error());
    try {
      byte[] request=System.Text.Encoding.ASCII.GetBytes(payload);uint written;
      // A single complete write is required; a failed write is not a test pass.
      if(!WriteFile(h,request,(uint)request.Length,out written,IntPtr.Zero))throw new Win32Exception(Marshal.GetLastWin32Error());
      if(written!=request.Length)throw new IOException("Incomplete fixed probe write.");
      using(var reply=new MemoryStream()) {
        byte[] part=new byte[256];
        while(true) {
          uint read;
          if(!ReadFile(h,part,(uint)part.Length,out read,IntPtr.Zero)) {
            int error=Marshal.GetLastWin32Error();
            if(error==109||error==232||error==233)break;
            throw new Win32Exception(error);
          }
          if(read==0)break;
          if(reply.Length+read>4096)throw new InvalidDataException("Oversized fixed probe reply.");
          reply.Write(part,0,(int)read);
        }
        // A byte stream may split the first invalid command from the second.
        // It may drop the exchange or refuse one command, never reply twice.
        string response=System.Text.Encoding.ASCII.GetString(reply.ToArray());
        return response.Length==0||response=="{\"ok\":false,\"error\":\"bad-request\"}\n";
      }
    } finally {CloseHandle(h);}
  }
  // END FIXED INVALID FRAME PROBE.
  static string B(bool b){return b?"true":"false";}
  public static int Main(string[] a) { try { WindowsIdentity me=WindowsIdentity.GetCurrent(); bool admin=new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator);
    if(a.Length==0){Console.WriteLine("{\"sid\":\""+me.User.Value+"\",\"admin\":"+B(admin)+"}");return 0;}
    if(a.Length==3&&a[0]=="pipe-gates"){string prefix=@"\\.\pipe\ScriptureArmorApprover";Console.WriteLine("{\"pipeCreateGrantDenied\":"+B(PipeDenied(prefix+"-v1-"+a[1],4))+",\"adminPipeDenied\":"+B(PipeDenied(prefix+"-enroll-v1-"+a[1],0x120183))+",\"processWaitOnly\":"+B(ProcessWaitOnly(UInt32.Parse(a[2])))+"}");return 0;}
    if(a.Length==2&&a[0]=="idle"){string pipe=@"\\.\pipe\ScriptureArmorApprover-v1-"+a[1];if(!WaitNamedPipe(pipe,5000))throw new Win32Exception(Marshal.GetLastWin32Error());IntPtr h=CreateFile(pipe,0x120183,0,IntPtr.Zero,3,0x110000,IntPtr.Zero);if(h==new IntPtr(-1))throw new Win32Exception(Marshal.GetLastWin32Error());try{Thread.Sleep(7000);}finally{CloseHandle(h);}Console.WriteLine("{\"idleCompleted\":true}");return 0;}
    if(a.Length==3&&a[0]=="invalid-frame"){bool rejected=InvalidFrameRejected(a[1],a[2]);Console.WriteLine("{\"invalidFrameRejected\":"+B(rejected)+"}");return rejected?0:1;}
    if(a.Length!=5)return 2;
    Console.WriteLine("{\"sid\":\""+me.User.Value+"\",\"admin\":"+B(admin)+",\"stateReadDenied\":"+B(FileDenied(a[0],FileAccess.Read))+",\"codeWriteDenied\":"+B(FileDenied(a[1],FileAccess.Write))+",\"witnessReadDenied\":"+B(FileDenied(a[2],FileAccess.Read))+",\"parentDeleteDenied\":"+B(ParentDenied(a[3])&&ParentDenied(a[4]))+",\"serviceStopDenied\":"+B(StopDenied())+"}");return 0;
  }catch{Console.Error.WriteLine("Fixture boundary probe failed without exporting data.");return 1;} }
}
'@ -ErrorAction Stop
    Set-FixtureAcl $probePath $false
    $identityResult=Invoke-FixtureProcess $probePath @() '' $true
    $identity=Read-Reply $identityResult
    Assert-True ($identityResult.ExitCode -eq 0 -and $identity.sid -ceq $ownerSid -and $identity.admin -eq $false) 'Owner process was not the separate standard-user token.'
    Write-Host 'PASS: distinct standard-user token, not runner administrator'

    $phase='failed-start installer rollback'
    $stagedWorker=Join-Path $staging 'windows-approver-worker.mjs'
    [IO.File]::WriteAllText($stagedWorker,'process.exit(78);',[Text.UTF8Encoding]::new($false))
    $deploymentAttempted=$true; $badInstall=Invoke-Manager 'Install'; $badReply=Read-Reply $badInstall
    Assert-True ($badInstall.ExitCode -ne 0 -and $badReply.rollback -ceq 'just-created-service-removed; runtime-and-state-retained') 'Installer failed-start rollback was not acknowledged.'
    Assert-True ($null -eq (Get-FixtureService) -and -not (Test-Path -LiteralPath $stateFile)) 'Failed start left a live service or enrollment state.'
    Remove-OwnedDeployment
    [IO.File]::Copy((Join-Path $repo 'windows-approver-worker.mjs'),$stagedWorker,$true); Set-FixtureAcl $stagedWorker $false
    Write-Host 'PASS: failed service-start attempt rolls back newly created SCM registration; failure origin is not inferred'

    $phase='real service installation'
    $install=Invoke-Manager 'Install'
    if ($install.ExitCode -ne 0) { Show-UnenrolledInstallFailure $install }
    Assert-True ($install.ExitCode -eq 0) 'Actual separate-account broker installation failed.'
    $phase='real service SCM identity'
    $service=Get-FixtureService
    Assert-True ($null -ne $service -and $service.State -eq 'Running' -and $service.StartName -ieq 'NT SERVICE\ScriptureArmorApprover' -and $service.ServiceType -eq 'Own Process') 'SCM service identity was not the real running virtual account.'
    $phase='real service protected runtime status'
    $statusResult=Invoke-Manager 'Status'; $status=Read-Reply $statusResult
    Assert-True ($statusResult.ExitCode -eq 0 -and $status.service_present -and $status.runtime_verified -and $status.vault_owner_sid -ceq $ownerSid) 'Installed status did not verify protected runtime.'
    $phase='real service owner-client authentication and unenrolled readiness'
    $ping=Invoke-Owner @{cmd='ping'}
    Assert-True ($ping.ok -eq $true -and $ping.approver -ceq 'scripture-armor-approver/1' -and $ping.enrolled -eq $false) 'Owner could not authenticate actual unenrolled service.'
    $phase='owner pipe/process access boundary and idle reuse'
    $gateResult=Invoke-FixtureProcess $probePath @('pipe-gates',$ownerSid,[string]$service.ProcessId) '' $true
    $gates=Read-Reply $gateResult
    Assert-True ($gateResult.ExitCode -eq 0 -and $gates.pipeCreateGrantDenied -and $gates.adminPipeDenied -and $gates.processWaitOnly) 'Pipe bootstrap/create-instance or process SYNCHRONIZE-only grant failed.'
    $idleResult=Invoke-FixtureProcess $probePath @('idle',$ownerSid) '' $true
    Assert-True ($idleResult.ExitCode -eq 0) 'Idle owner pipe connection could not be established.'
    $afterIdle=Invoke-Owner @{cmd='ping'}
    Assert-True ($afterIdle.ok -eq $true -and (Get-FixtureService).ProcessId -eq $service.ProcessId) 'Idle connection killed or replaced retained broker instance.'
    $wrongSid=Invoke-FixtureProcess (Join-Path $runtime 'ScriptureArmorApprover.exe') @('client','--owner-sid',[Security.Principal.WindowsIdentity]::GetCurrent().User.Value) '{"cmd":"ping"}' $true
    Assert-True ($wrongSid.ExitCode -ne 0) 'Owner client accepted a spoofed owner SID.'
    Write-Host 'PASS: owner denied pipe creation/bootstrap and process memory; idle pipe times out without losing broker; spoofed SID refused'
    $phase='unenrolled malformed-frame rejection and retained broker availability'
    foreach($frameMode in @('oversized','extra')) {
        Assert-True (-not (Test-Path -LiteralPath $stateFile)) 'Malformed-frame probe must precede enrollment.'
        $frameResult=Invoke-FixtureProcess $probePath @('invalid-frame',$ownerSid,$frameMode) '' $true 20000
        $frameReply=Read-Reply $frameResult
        Assert-True ($frameResult.ExitCode -eq 0 -and $frameReply.invalidFrameRejected -eq $true) 'Invalid owner frame was not dropped or refused exactly once.'
        $afterFrame=Invoke-Owner @{cmd='ping'}
        $retainedService=Get-FixtureService
        Assert-True ($afterFrame.ok -eq $true -and $afterFrame.approver -ceq 'scripture-armor-approver/1' -and $afterFrame.enrolled -eq $false) 'Invalid owner frame killed or confused authenticated unenrolled readiness.'
        Assert-True ($null -ne $retainedService -and $retainedService.ProcessId -eq $service.ProcessId -and $retainedService.State -eq 'Running' -and $retainedService.StartName -ieq 'NT SERVICE\ScriptureArmorApprover') 'Invalid owner frame killed or replaced the dedicated broker instance.'
        Assert-True (-not (Test-Path -LiteralPath $stateFile)) 'Invalid owner frame created enrollment state.'
    }
    Write-Host 'PASS: oversized and extra invalid frames rejected; authenticated unenrolled ping and same dedicated broker remain healthy'
    $phase='unenrolled approval refusal'
    $notEnrolled=Invoke-Owner @{cmd='verify';code='000000';bind='ci-unenrolled'}
    Assert-True ($notEnrolled.ok -eq $false -and $notEnrolled.error -ceq 'approver-not-enrolled') 'Unenrolled service unexpectedly approved.'

    $phase='separate administrator enrollment gate'
    $broker=Join-Path $runtime 'ScriptureArmorApprover.exe'
    $enrollRequest=@{cmd='enroll';label='synthetic disposable CI only'} | ConvertTo-Json -Compress
    $ownerEnroll=Invoke-FixtureProcess $broker @('enroll','--owner-sid',$ownerSid) $enrollRequest $true
    Assert-True ($ownerEnroll.ExitCode -ne 0 -and -not (Test-Path -LiteralPath $stateFile)) 'Standard user crossed administrator enrollment gate.'
    $ownerChannelEnroll=Invoke-FixtureProcess $broker @('client','--owner-sid',$ownerSid) $enrollRequest $true
    Assert-True ($ownerChannelEnroll.ExitCode -ne 0 -and -not (Test-Path -LiteralPath $stateFile)) 'Normal client accepted enrollment command.'
    $enrollResult=Invoke-FixtureProcess $broker @('enroll','--owner-sid',$ownerSid) $enrollRequest
    $enrollment=Read-Reply $enrollResult; $enrollResult=$null
    Assert-True ($enrollment.ok -eq $true -and $enrollment.secret -cmatch '^[A-Z2-7]{32}$') 'Administrator bootstrap did not enroll synthetic fixture.'
    $secret=$enrollment.secret; $enrollment=$null
    $enrolledHash=(Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash
    $repeatResult=Invoke-FixtureProcess $broker @('enroll','--owner-sid',$ownerSid) $enrollRequest
    $repeat=Read-Reply $repeatResult
    Assert-True ($repeatResult.ExitCode -ne 0 -and $repeat.ok -eq $false -and $repeat.error -ceq 'already-enrolled' -and (Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash -ceq $enrolledHash) 'Repeated enrollment replaced or exported existing state.'
    Write-Host 'PASS: owner enrollment denied; administrator-only synthetic enrollment occurs once'

    $phase='real adapter under poisoned caller environment (refusal remains a native integration gap)'
    $trap=Join-Path $staging 'untrusted-trap'
    [void][IO.Directory]::CreateDirectory($trap); Set-FixtureAcl $trap $true $true
    $fakeHelper=Join-Path $staging 'EnvironmentTrap.exe'
    Add-Type -OutputAssembly $fakeHelper -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.IO;
public static class EnvironmentTrap {
  public static int Main(){File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"executed.marker"),"unsafe helper selected");return 71;}
}
'@ -ErrorAction Stop
    Set-FixtureAcl $fakeHelper $false
    foreach($relative in @('powershell.exe','ScriptureArmorApprover.exe','System32\WindowsPowerShell\v1.0\powershell.exe','ScriptureArmorApprover\ScriptureArmorApprover.exe')) {
        $destination=Join-Path $trap $relative; $directory=Split-Path -Parent $destination
        [void][IO.Directory]::CreateDirectory($directory); [IO.File]::Copy($fakeHelper,$destination,$false)
    }
    foreach($entry in @(Get-ChildItem -LiteralPath $trap -Recurse -Force)){Set-FixtureAcl $entry.FullName $entry.PSIsContainer $true}
    $adapterProbe=Join-Path $staging 'adapter-probe.mjs'
    [IO.File]::WriteAllText($adapterProbe,@'
import { fileURLToPath } from 'node:url';
import { requestWindowsApprover } from './windows-approver-client.mjs';
const trap=fileURLToPath(new URL('./untrusted-trap/',import.meta.url));
for(const name of ['ProgramFiles','SystemRoot','WINDIR','PATH'])process.env[name]=trap;
const result=await requestWindowsApprover({cmd:'ping'});
process.stdout.write(JSON.stringify(result)+'\n');
process.exitCode=result.ok===true?0:2;
'@,[Text.UTF8Encoding]::new($false))
    Set-FixtureAcl $adapterProbe $false
    $adapterResult=Invoke-FixtureProcess (Join-Path $staging 'node.exe') @($adapterProbe) '' $true
    Assert-True (@(Get-ChildItem -LiteralPath $trap -Filter 'executed.marker' -Recurse -Force).Count -eq 0) 'Caller-controlled helper executed.'
    $adapter=Read-Reply $adapterResult
    Assert-True ($adapterResult.ExitCode -eq 0 -and $adapter.ok -eq $true -and $adapter.approver -ceq 'scripture-armor-approver/1' -and $adapter.enrolled -eq $true) 'Adapter refused or failed native discovery: this is a remaining integration gap, not a pass.'
    Write-Host 'PASS: real Node adapter authenticates service despite poisoned ProgramFiles/SystemRoot/PATH; no trap helper executes'

    $phase='malformed schema does not kill persistent worker'
    foreach($malformed in @(@{cmd='verify';code=@{toString=$null};bind='ci-malformed'},@{cmd='verify';code='000000';bind=@{toString=$null}})) {
        $refused=Invoke-Owner $malformed; Assert-True ($refused.ok -eq $false -and $refused.error -ceq 'bad-request') 'Malformed object schema was not refused by strict validation.'
        $stillAlive=Invoke-Owner @{cmd='ping'}; Assert-True ($stillAlive.ok -eq $true) 'Malformed object schema killed broker worker.'
    }
    Write-Host 'PASS: object-valued code/bind refused and persistent worker remains available'

    $phase='genuine code, refusal and replay protocol'
    $missing=Invoke-Owner @{cmd='verify';bind='ci-missing'}
    Assert-True ($missing.ok -eq $false -and $missing.error -ceq 'bad-request') 'Missing approval code was not refused by strict validation.'
    $empty=Invoke-Owner @{cmd='verify';code='';bind='ci-empty'}
    Assert-True ($empty.ok -eq $false -and $empty.error -ceq 'approver-code-malformed') 'Empty string approval code accepted.'
    $counter=[long][Math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()/30)
    $valid=Get-Totp $secret $counter
    $window=@((Get-Totp $secret ($counter-1)),$valid,(Get-Totp $secret ($counter+1)))
    $wrong='000000'; while($window -contains $wrong){$wrong=([int]$wrong+1).ToString('D6')}
    $wrongResult=Invoke-Owner @{cmd='verify';code=$wrong;bind='ci-wrong'}
    Assert-True ($wrongResult.ok -eq $false -and $wrongResult.error -match 'invalid') 'Wrong six-digit code accepted.'
    $approved=Invoke-Owner @{cmd='verify';code=$valid;bind='approve|synthetic-fixture|ci|'}
    Assert-True ($approved.ok -eq $true -and $approved.counter -eq $counter) 'Genuine human-fixture code was not accepted once.'
    $replay=Invoke-Owner @{cmd='verify';code=$valid;bind='revoke|different-fixture||'}
    Assert-True ($replay.ok -eq $false -and $replay.error -match 'replayed') 'Previously consumed code replayed.'
    $counterStateHash=(Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash
    Restart-Service -Name $serviceName -ErrorAction Stop
    (Get-Service -Name $serviceName).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(70))
    Assert-True ((Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash -ceq $counterStateHash) 'Service restart changed persisted replay-counter state.'
    $replayAfterRestart=Invoke-Owner @{cmd='verify';code=$valid;bind='ci-restart-replay'}
    Assert-True ($replayAfterRestart.ok -eq $false -and $replayAfterRestart.error -match 'replayed|invalid') 'Consumed code accepted after service restart.'
    $valid=$null; $window=$null; $wrong=$null
    Write-Host 'PASS: missing/wrong codes refused; genuine code accepted once; replay refused; restart preserves replay counter'

    $phase='independent witness and native ACL boundary'
    $witness=Invoke-Owner @{cmd='witness';record=[ordered]@{event='ci-native-fixture';fixture=$fixtureId}}
    Assert-True ($witness.ok -eq $true -and $witness.h -cmatch '^[a-f0-9]{64}$') 'Witness append was not acknowledged.'
    $lines=@([IO.File]::ReadAllLines($witnessFile)); Assert-True ($lines.Count -eq 1) 'Unexpected independent witness record count.'
    $record=$lines[0] | ConvertFrom-Json
    $body='{"event":"ci-native-fixture","fixture":"'+$fixtureId+'"}'
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $digest=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes('genesis|'+$record.at+'|'+$body)))).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
    Assert-True ($record.prev -ceq 'genesis' -and $record.h -ceq $witness.h -and $record.h -ceq $digest) 'Independent witness hash chain invalid.'
    $probeResult=Invoke-FixtureProcess $probePath @($stateFile,(Join-Path $runtime 'approverd.mjs'),$witnessFile,$runtime,$dataRoot) '' $true
    $probe=Read-Reply $probeResult
    Assert-True ($probeResult.ExitCode -eq 0 -and $probe.sid -ceq $ownerSid -and -not $probe.admin -and $probe.stateReadDenied -and $probe.codeWriteDenied -and $probe.witnessReadDenied -and $probe.parentDeleteDenied -and $probe.serviceStopDenied) 'Native standard-user ACL/service boundary failed.'
    Write-Host 'PASS: independent witness hash; real owner cannot read state/witness, write code, replace children or stop service'

    $phase='persistent lockout across real service restart'
    # A slow restart can age the earlier code out of the replay window and count
    # its refusal as one failure. Consume a NEW permitted-window code first, so
    # this threshold test always begins at a demonstrated zero-failure state.
    $resetCounter=[long][Math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()/30)+1
    $resetCode=Get-Totp $secret $resetCounter
    $reset=Invoke-Owner @{cmd='verify';code=$resetCode;bind='ci-reset-failure-counter'}
    Assert-True ($reset.ok -eq $true -and $reset.counter -eq $resetCounter) 'Fresh synthetic code could not establish zero-failure lockout baseline.'
    $resetCode=$null
    for($i=0;$i -lt 5;$i++) {
        $bad=Invoke-Owner @{cmd='verify';code='not-a-code';bind='ci-lockout'}
        Assert-True ($bad.ok -eq $false -and $bad.error -ceq 'approver-code-malformed' -and $bad.locked -eq ($i -eq 4)) 'Exactly-five-failure lockout threshold was not preserved.'
    }
    $fresh=Get-Totp $secret ([long][Math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()/30)+1)
    $locked=Invoke-Owner @{cmd='verify';code=$fresh;bind='ci-locked'}
    Assert-True ($locked.ok -eq $false -and $locked.error -match 'locked') 'Fresh valid code bypassed five-failure lockout.'
    Restart-Service -Name $serviceName -ErrorAction Stop
    (Get-Service -Name $serviceName).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(70))
    $lockedAgain=Invoke-Owner @{cmd='verify';code=$fresh;bind='ci-restarted'}
    Assert-True ($lockedAgain.ok -eq $false -and $lockedAgain.error -match 'locked') 'Lockout did not survive real SCM service restart.'
    $fresh=$null; $secret=$null
    Write-Host 'PASS: five bad codes lock; valid code refused; lock persists after actual SCM restart'

    $phase='owned worker death fails service closed'
    $liveService=Get-FixtureService
    $children=@(Get-CimInstance Win32_Process -Filter ("ParentProcessId="+$liveService.ProcessId) -ErrorAction Stop | Where-Object { $_.ExecutablePath -ieq (Join-Path $runtime 'node.exe') })
    Assert-True ($children.Count -eq 1) 'Could not uniquely identify the fixture broker worker.'
    $workerProcess=[Diagnostics.Process]::GetProcessById([int]$children[0].ProcessId)
    try {
        # Cache and retain a kernel process handle before identity checks/kill;
        # this is only the real worker child of our verified disposable service.
        [void]$workerProcess.Handle
        Assert-True (-not $workerProcess.HasExited -and $workerProcess.MainModule.FileName -ieq (Join-Path $runtime 'node.exe')) 'Held worker identity changed; refusing termination.'
        $workerProcess.Kill(); Assert-True ($workerProcess.WaitForExit(10000)) 'Owned worker did not exit.'
    } finally { $workerProcess.Dispose() }
    $deadReply=Invoke-FixtureProcess $broker @('client','--owner-sid',$ownerSid) '{"cmd":"ping"}' $true
    Assert-True ($deadReply.ExitCode -ne 0) 'Broker falsely acknowledged ping after worker death.'
    $deadline=[DateTime]::UtcNow.AddSeconds(15)
    do { $deadService=Get-FixtureService; if($deadService.State -ne 'Running'){break}; Start-Sleep -Milliseconds 200 } while([DateTime]::UtcNow -lt $deadline)
    Assert-True ($deadService.State -ne 'Running') 'Broker remained Running after detecting worker death.'
    Write-Host 'PASS: exact fixture worker death rejects requests and stops healthy-looking SCM Running state'

    $phase='reversible uninstall retains exact state and unrelated files'
    $stateHash=(Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash
    $witnessHash=(Get-FileHash -LiteralPath $witnessFile -Algorithm SHA256).Hash
    $uninstall=Invoke-Manager 'Uninstall'; $uninstalled=Read-Reply $uninstall
    Assert-True ($uninstall.ExitCode -eq 0 -and $uninstalled.removed -and $uninstalled.state_retained -and $uninstalled.runtime_retained -and $null -eq (Get-FixtureService)) 'Verified service uninstall failed.'
    Assert-True ((Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash -ceq $stateHash -and (Get-FileHash -LiteralPath $witnessFile -Algorithm SHA256).Hash -ceq $witnessHash -and [IO.File]::ReadAllText($sentinel) -ceq $fixtureId -and (Test-Path -LiteralPath $broker)) 'Uninstall changed retained state or unrelated files.'
    $again=Invoke-Manager 'Uninstall'; Assert-True ($again.ExitCode -eq 0) 'Second uninstall was not idempotent.'
    $afterResult=Invoke-Manager 'Status'; $after=Read-Reply $afterResult
    Assert-True ($afterResult.ExitCode -eq 0 -and -not $after.service_present -and $after.state_presence -ceq 'not-inspected' -and $after.runtime_verified) 'Retained-runtime status incorrect after uninstall.'
    Write-Host 'PASS: uninstall removes only service, retains runtime/state/witness/sentinel, and is idempotent'
} catch {
    $failed=$true
    # Exception text may include a failed JSON parse of enrollment material.
    # Do not emit it, stack traces, captured child output, or a transcript.
    Write-Host ('FAIL: '+$phase+'; assertion '+$script:lastAssertion+'; script line '+$_.InvocationInfo.ScriptLineNumber+'; exception type '+$_.Exception.GetType().FullName+'; potentially sensitive child diagnostics suppressed.')
} finally {
    $enrollment=$null; $secret=$null; $enrollResult=$null; $enrollRequest=$null; $valid=$null; $fresh=$null; $window=$null; $resetCode=$null
    try {
        $script:lastAssertion=''
        if($deploymentAttempted){Remove-OwnedDeployment}
        if($stagingCreated){Assert-True ($staging -ceq (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ('ScriptureArmorCI-'+$fixtureId))) 'Staging cleanup path mismatch.'; Assert-NoReparseTree $staging; Remove-Item -LiteralPath $staging -Recurse -Force}
        if($accountCreated){
            $existingUser=Get-LocalUser -Name $username -ErrorAction Stop
            Assert-True ($existingUser.SID.Value -ceq $ownerSid -and $existingUser.Description -ceq $description) 'Fixture account cleanup identity mismatch.'
            $profiles=@(Get-CimInstance Win32_UserProfile -Filter ("SID='"+$ownerSid+"'") -ErrorAction Stop)
            Assert-True ($profiles.Count -le 1) 'Ambiguous fixture user profile.'
            foreach($profile in $profiles){Assert-True (-not $profile.Special -and -not $profile.Loaded -and $profile.SID -ceq $ownerSid) 'Fixture profile remains in use; refusing deletion.'; $profile | Remove-CimInstance -ErrorAction Stop}
            Remove-LocalUser -SID $existingUser.SID -ErrorAction Stop
        }
    } catch { $cleanupFailed=$true; Write-Host ('FAIL: safe fixture cleanup could not be proven; assertion '+$script:lastAssertion+'; discard this disposable VM. No unverified path/account was removed.') }
    if($null -ne $password){$password.Dispose();$password=$null}
}
if($failed -or $cleanupFailed){exit 1}
Write-Host 'PASS: native approver fixture and owned-resource cleanup completed. This is not a device-protection, licensing or full vault-unwrap certification.'
exit 0
