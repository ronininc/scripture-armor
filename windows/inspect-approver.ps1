# Read-only readiness inspection for the proposed Windows approver boundary.
# This DOES NOT install/enroll/start/stop a service or send approval requests.
# Run as the intended ordinary vault owner, never from an elevated terminal.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$checks = New-Object System.Collections.Generic.List[object]
function Check([string]$Name, [string]$Verdict, [string]$Detail) {
    if ($Verdict -notin @('passed', 'failed', 'blocked')) { throw 'Invalid verdict.' }
    $checks.Add([pscustomobject]@{ name = $Name; verdict = $Verdict; detail = $Detail })
}
function Finish {
    # Read-only inspection cannot establish TOTP consumption/replay, restart or
    # installation rollback. Never promote this report to integration success.
    $status = if (@($checks | Where-Object verdict -eq 'failed').Count) { 'failed' } else { 'blocked' }
    [Console]::Out.WriteLine((@{ schema = 'scripture-approver-readiness/1'; status = $status;
        evidence_scope = 'read-only-boundary-inspection'; integration_established = $false;
        changes_performed = @(); checks = @($checks.ToArray()) } | ConvertTo-Json -Depth 6))
    if ($status -eq 'failed') { exit 1 }
    exit 78
}

try {
    if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1 -or $PSVersionTable.PSEdition -ne 'Desktop') {
        Check 'powershell' 'blocked' 'Requires native Windows PowerShell 5.1/.NET Framework; no substitute was run.'; Finish
    }
    Check 'powershell' 'passed' 'Windows PowerShell 5.1 Desktop detected.'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Check 'standardOwner' 'failed' 'Run this inspector as the intended non-elevated vault owner; admin access cannot prove owner isolation.'; Finish
    }
    $ownerSid = $identity.User.Value
    Check 'standardOwner' 'passed' ('Inspecting the ordinary current owner SID ' + $ownerSid + '.')
    $serviceName = 'ScriptureArmorApprover'
    $accountName = 'NT SERVICE\' + $serviceName
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $programData = [Environment]::GetFolderPath('CommonApplicationData')
    $codeDir = Join-Path $programFiles 'ScriptureArmorApprover'
    $broker = Join-Path $codeDir 'ScriptureArmorApprover.exe'
    $stateDir = Join-Path $programData 'ScriptureArmorApprover\State'
    $pipePath = '\\.\pipe\ScriptureArmorApprover-v1-' + $ownerSid

    $csc = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
    if (Test-Path -LiteralPath $csc -PathType Leaf) { Check 'compiler' 'passed' '.NET Framework C# compiler exists; not executed to build a broker.' }
    else { Check 'compiler' 'blocked' '.NET Framework C# compiler unavailable; broker source cannot be compiled here.' }
    try {
        $node = (Get-Command node.exe -CommandType Application -ErrorAction Stop).Source
        $version = (& $node --version 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $version -notmatch '^v(\d+)\.' -or [int]$Matches[1] -lt 24) { throw 'Node >=24 was not established.' }
        Check 'node' 'passed' ('Detected ' + $version + '; this does not verify a deployed protected runtime.')
    } catch { Check 'node' 'blocked' 'Node.js >=24 is not available or did not report a valid version.' }

    # Fixed interop declarations only. No arbitrary source/path interpolation.
    # Add-Type compiles this read-only probe in a temporary user location; it
    # never compiles or installs a service and does not change execution policy.
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class ScriptureApproverReadOnlyProbe {
  const uint QUERY = 0x20005, RUNNING = 4, SYNCHRONIZE = 0x100000;
  static readonly IntPtr INVALID = new IntPtr(-1);
  [StructLayout(LayoutKind.Sequential)] struct Status { public uint type,state,controls,exitCode,serviceExit,checkpoint,waitHint,pid,flags; }
  [StructLayout(LayoutKind.Sequential)] struct Config { public uint type,start,error; public IntPtr binary,group; public uint tag; public IntPtr deps,account,display; }
  public sealed class ServiceFacts { public uint Type,State,ProcessId; public string Binary,Account; public byte[] Security; }
  public sealed class PipeFacts { public uint ProcessId; public byte[] Security; }
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenSCManager(string machine,string database,uint access);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenService(IntPtr scm,string name,uint access);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool QueryServiceStatusEx(IntPtr service,int level,out Status status,uint size,out uint needed);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool QueryServiceConfig(IntPtr service,IntPtr config,uint size,out uint needed);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool QueryServiceObjectSecurity(IntPtr service,uint info,byte[] sd,uint size,out uint needed);
  [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateFile(string path,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetNamedPipeServerProcessId(IntPtr pipe,out uint pid);
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
  [DllImport("kernel32.dll", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint ms);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
  [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(IntPtr handle,int kind,uint info,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
  [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
  static void Error() { throw new Win32Exception(Marshal.GetLastWin32Error()); }
  public static ServiceFacts Service(string name) {
    IntPtr scm=OpenSCManager(null,null,1); if(scm==IntPtr.Zero) Error();
    try {
      IntPtr h=OpenService(scm,name,QUERY); if(h==IntPtr.Zero) Error();
      try {
        Status status; uint needed;
        if(!QueryServiceStatusEx(h,0,out status,(uint)Marshal.SizeOf(typeof(Status)),out needed)) Error();
        QueryServiceConfig(h,IntPtr.Zero,0,out needed);
        if(needed==0 || needed>65536) throw new InvalidOperationException("Invalid service configuration size.");
        IntPtr memory=Marshal.AllocHGlobal((int)needed);
        ServiceFacts f=new ServiceFacts();
        try { if(!QueryServiceConfig(h,memory,needed,out needed)) Error();
          Config c=(Config)Marshal.PtrToStructure(memory,typeof(Config));
          f.Binary=Marshal.PtrToStringUni(c.binary); f.Account=Marshal.PtrToStringUni(c.account);
        } finally { Marshal.FreeHGlobal(memory); }
        QueryServiceObjectSecurity(h,4,null,0,out needed);
        if(needed==0 || needed>65536) throw new InvalidOperationException("Service DACL not established.");
        f.Security=new byte[needed]; if(!QueryServiceObjectSecurity(h,4,f.Security,needed,out needed)) Error();
        f.Type=status.type; f.State=status.state; f.ProcessId=status.pid; return f;
      } finally { CloseServiceHandle(h); }
    } finally { CloseServiceHandle(scm); }
  }
  // This opens a read-capable handle to test access, but NEVER reads file bytes.
  // 0 means access was granted (isolation failure); 5 means access was denied.
  public static int TestReadAccessWithoutReading(string path) {
    IntPtr h=CreateFile(path,1,7,IntPtr.Zero,3,0,IntPtr.Zero);
    if(h==INVALID) return Marshal.GetLastWin32Error();
    CloseHandle(h); return 0;
  }
  public static PipeFacts Pipe(string name,string serviceName,uint expectedPid) {
    // Retain a live-process handle while matching identities; if local policy
    // denies this minimal query, report blocked rather than weakening the check.
    IntPtr process=OpenProcess(SYNCHRONIZE,false,expectedPid); if(process==IntPtr.Zero) Error();
    try {
      if(WaitForSingleObject(process,0)!=258) throw new InvalidOperationException("Broker process is no longer running.");
      // Only READ_CONTROL|FILE_READ_ATTRIBUTES, no data read/write and no
      // FILE_CREATE_PIPE_INSTANCE. Identification SQOS prevents impersonation.
      IntPtr pipe=CreateFile(name,0x20080,0,IntPtr.Zero,3,0x110000,IntPtr.Zero);
      if(pipe==INVALID) Error();
      try {
        uint pid; if(!GetNamedPipeServerProcessId(pipe,out pid)) Error();
        ServiceFacts current=Service(serviceName);
        if(pid!=expectedPid || current.ProcessId!=expectedPid || current.State!=RUNNING || WaitForSingleObject(process,0)!=258)
          throw new InvalidOperationException("SCM and pipe broker identities do not match a live Running service.");
        IntPtr owner,group,dacl,sacl,sd;
        uint error=GetSecurityInfo(pipe,1,4,out owner,out group,out dacl,out sacl,out sd);
        if(error!=0) throw new Win32Exception((int)error);
        try { uint size=GetSecurityDescriptorLength(sd); if(size==0 || size>65536) throw new InvalidOperationException("Invalid pipe DACL.");
          byte[] bytes=new byte[size]; Marshal.Copy(sd,bytes,0,(int)size); return new PipeFacts { ProcessId=pid, Security=bytes };
        } finally { LocalFree(sd); }
      } finally { CloseHandle(pipe); }
    } finally { CloseHandle(process); }
  }
}
'@ -ErrorAction Stop

    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    try { $trusted += ([Security.Principal.NTAccount]::new('NT SERVICE\TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
    function Assert-CodeAcl([string]$Target, [bool]$Ancestor) {
        $item = Get-Item -LiteralPath $Target -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse point in protected code path.' }
        $acl = Get-Acl -LiteralPath $Target
        if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { throw 'Protected code path has an untrusted owner.' }
        # Ancestors need replacement/ACL protection; the code directory/files
        # themselves additionally prohibit writing/creating executable content.
        $dangerous = if ($Ancestor) { 0xD0040 } else { 0xD0156 }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if (($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            if ($rule.AccessControlType -eq 'Allow' -and $trusted -notcontains $rule.IdentityReference.Value -and ([int]$rule.FileSystemRights -band $dangerous) -ne 0) { throw 'Untrusted principal can modify or replace protected code.' }
        }
    }
    function Assert-ServiceDacl([byte[]]$Bytes) {
        $sd = [Security.AccessControl.RawSecurityDescriptor]::new($Bytes,0)
        if ($null -eq $sd.DiscretionaryAcl) { throw 'Missing service DACL.' }
        foreach ($ace in $sd.DiscretionaryAcl) {
            if ($ace.AceType -notin @('AccessAllowed','AccessDenied')) { throw 'Unsupported service ACE type; effective service permissions are unestablished.' }
            if ($ace.AceType -eq 'AccessAllowed' -and $trusted -notcontains $ace.SecurityIdentifier.Value -and ($ace.AccessMask -band 0x700D01F2) -ne 0) { throw 'Untrusted principal can reconfigure/control/delete this service.' }
        }
    }

    try { $service = [ScriptureApproverReadOnlyProbe]::Service($serviceName) }
    catch { Check 'service' 'blocked' ('Fixed approver service absent or unreadable: ' + $_.Exception.GetBaseException().Message); Finish }
    if ($service.Type -ne 0x10 -or $service.State -ne 4 -or $service.ProcessId -eq 0 -or $service.Account -ine $accountName) {
        Check 'service' 'failed' 'Expected Running Win32OwnProcess service using its dedicated NT SERVICE virtual account.'; Finish
    }
    if ($service.Binary -cne ('"' + $broker + '"')) { Check 'serviceBinary' 'failed' 'Service binary must be the exact quoted administrator-installed broker path, without additional arguments.'; Finish }
    Check 'service' 'passed' 'SCM reports the expected dedicated virtual account and Running OwnProcess broker.'
    try { Assert-ServiceDacl $service.Security; Check 'serviceDacl' 'passed' 'Untrusted principals cannot change configuration, start, stop or delete the service.' }
    catch { Check 'serviceDacl' 'failed' $_.Exception.Message }
    try {
        foreach ($file in @('ScriptureArmorApprover.exe','node.exe','approverd.mjs','windows-approver-worker.mjs')) { Assert-CodeAcl (Join-Path $codeDir $file) $false }
        Assert-CodeAcl $codeDir $false
        $ancestor = [IO.Directory]::GetParent($codeDir)
        while ($null -ne $ancestor) { Assert-CodeAcl $ancestor.FullName $true; $ancestor = $ancestor.Parent }
        Check 'protectedCode' 'passed' 'Broker, runtime, worker and approver source have protected owners/DACLs and no reparse ancestors.'
    } catch { Check 'protectedCode' 'blocked' ('Protected deployment not established: ' + $_.Exception.Message) }
    $readResult = [ScriptureApproverReadOnlyProbe]::TestReadAccessWithoutReading((Join-Path $stateDir 'approver.json'))
    if ($readResult -eq 5) { Check 'ownerCannotReadState' 'passed' 'Read access denied; no secret bytes were read. State existence/initialization is not established by access denial alone.' }
    elseif ($readResult -eq 0) { Check 'ownerCannotReadState' 'failed' 'Ordinary vault owner can open approver state for reading. No bytes were read; boundary is unsafe.' }
    else { Check 'ownerCannotReadState' 'blocked' ('Read-denial proof unavailable; native error ' + $readResult + '. No secret bytes were read.') }
    try {
        $serviceSid = ([Security.Principal.NTAccount]::new($accountName)).Translate([Security.Principal.SecurityIdentifier]).Value
        $pipe = [ScriptureApproverReadOnlyProbe]::Pipe($pipePath,$serviceName,$service.ProcessId)
        $sd = [Security.AccessControl.RawSecurityDescriptor]::new($pipe.Security,0)
        if ($null -eq $sd.DiscretionaryAcl) { throw 'Missing pipe DACL.' }
        $ownerRights = 0
        foreach ($ace in $sd.DiscretionaryAcl) {
            if ($ace.AceType -notin @('AccessAllowed','AccessDenied')) { throw 'Unsupported pipe ACE type; effective pipe permissions are unestablished.' }
            if ($ace.AceType -eq 'AccessDenied') {
                if (($ace.AccessMask -band 3) -ne 0) { throw 'Pipe has data-right deny ACEs; effective owner data access is unestablished.' }
                continue
            }
            $sid = $ace.SecurityIdentifier.Value
            if ($sid -eq $ownerSid) {
                if (($ace.AccessMask -band 0xD0004) -ne 0) { throw 'Vault owner can create pipe instances or modify pipe ownership/DACL.' }
                $ownerRights = $ownerRights -bor $ace.AccessMask
            } elseif ($trusted -notcontains $sid -and $sid -ne $serviceSid) { throw 'Pipe grants access to an unrelated principal.' }
        }
        if (($ownerRights -band 3) -ne 3) { throw 'Vault owner does not have the explicit client data rights.' }
        Check 'pipeIdentityAndAcl' 'passed' 'Live broker PID matches SCM; supported pipe allow ACEs include owner data rights and exclude owner pipe-creation/ACL rights; no data-right deny ACEs exist. No protocol bytes were sent or received.'
    } catch { Check 'pipeIdentityAndAcl' 'blocked' ('Pipe identity/DACL not established: ' + $_.Exception.GetBaseException().Message) }
    Check 'nativeIntegration' 'blocked' 'Read-only inspection cannot prove PIPE_REJECT_REMOTE_CLIENTS/FIRST_PIPE_INSTANCE flags, TOTP enrollment, one-use/replay/lockout persistence, worker serialization, restart or rollback. Owner-approved native integration tests remain required.'
    Finish
} catch {
    Check 'inspection' 'blocked' ('Inspection could not establish readiness: ' + $_.Exception.GetBaseException().Message)
    Finish
}
