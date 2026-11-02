# SOURCE PREVIEW: native Windows provisioning must be explicitly authorized.
# Never run from npm lifecycle hooks. No download, password, enrollment or reset.
[CmdletBinding()]
param(
    [ValidateSet('Plan','Install','Uninstall','Status')][string]$Action = 'Plan',
    [string]$OwnerSid,
    [string]$BuildDir,
    [string]$NodePath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$serviceName = 'ScriptureArmorApprover'
$accountName = 'NT SERVICE\ScriptureArmorApprover'
$runtime = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $serviceName
$dataRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $serviceName
$state = Join-Path $dataRoot 'State'
$broker = Join-Path $runtime 'ScriptureArmorApprover.exe'
$binaryPath = '"' + $broker + '"'
$manifestPath = Join-Path $runtime 'install-manifest.json'
$stateMarker = Join-Path $dataRoot 'deployment.json'
$schema = 'scripture-armor-approver-install/1'
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$self = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = ([Security.Principal.WindowsPrincipal]::new($self)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$trusted = @($systemSid.Value, $adminSid.Value)
try { $trusted += ([Security.Principal.NTAccount]::new('NT SERVICE\TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
$lease = $null
$createdService = $false
$mutationStarted = $false

function Emit($Value) { [Console]::Out.WriteLine(($Value | ConvertTo-Json -Depth 10)) }
function Full-LocalPath([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -match '[\x00\r\n"]') { throw 'An explicit local path is required.' }
    $full = [IO.Path]::GetFullPath($Value)
    if ($full -notmatch '^[A-Za-z]:\\' -or $full.Substring(2).Contains(':')) { throw 'UNC, device and alternate-stream paths are refused.' }
    return $full
}
function Assert-NoReparse([string]$Target) {
    $cursor = $Target
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse points are refused in source or deployment paths.' }
        }
        $parent = [IO.Directory]::GetParent($cursor)
        if ($null -eq $parent) { break }; $cursor = $parent.FullName
    }
}
function Assert-Protected([string]$Target, [bool]$Ancestor = $false, [bool]$Source = $false) {
    Assert-NoReparse $Target
    $acl = Get-Acl -LiteralPath $Target
    $allowedWriters = @($trusted)
    if ($Source -and $elevated) { $allowedWriters += $self.User.Value }
    if ($allowedWriters -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { throw 'Untrusted owner on protected source/deployment path.' }
    if (-not $Source -and -not $Ancestor -and -not $acl.AreAccessRulesProtected) { throw 'Managed deployment ACL must disable inheritance.' }
    $danger = if ($Ancestor) { 0x500D0040 } else { 0x500D0156 }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if (($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        if ($rule.AccessControlType -eq 'Allow' -and $allowedWriters -notcontains $rule.IdentityReference.Value -and ([int]$rule.FileSystemRights -band $danger) -ne 0) {
            throw 'Untrusted principal can modify or replace protected source/deployment path.'
        }
    }
}
function Assert-Ancestors([string]$Target, [bool]$Source = $false) {
    $parent = [IO.Directory]::GetParent($Target)
    while ($null -ne $parent) { Assert-Protected $parent.FullName $true $Source; $parent = $parent.Parent }
}
function Get-FixedService {
    $rows = @(Get-CimInstance Win32_Service -Filter "Name='ScriptureArmorApprover'" -ErrorAction Stop)
    if ($rows.Count -gt 1) { throw 'Ambiguous service identity.' }
    if ($rows.Count -eq 0) { return $null }; return $rows[0]
}
function Read-Manifest {
    if (-not (Test-Path -LiteralPath $runtime)) { return $null }
    Assert-Protected $runtime; Assert-Ancestors $runtime
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Existing runtime lacks its protected ownership manifest; refusing to adopt it.' }
    Assert-Protected $manifestPath
    $m = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json
    if ($m.schema -cne $schema -or $m.serviceName -cne $serviceName -or $m.runtime -ine $runtime -or $m.stateDirectory -ine $state -or $m.installId -notmatch '^[a-f0-9]{32}$') { throw 'Invalid managed installation manifest.' }
    if ($m.vaultOwnerSid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') { throw 'Invalid owner in installation manifest.' }
    if ($m.description -cne ('Scripture Armor Approver managed v1; owner=' + $m.vaultOwnerSid + '; install=' + $m.installId)) { throw 'Manifest service marker mismatch.' }
    $expectedNames = @('ScriptureArmorApprover.exe','node.exe','approverd.mjs','windows-approver-worker.mjs','config.json')
    if (@($m.files).Count -ne $expectedNames.Count) { throw 'Unexpected manifest file count.' }
    foreach ($name in $expectedNames) {
        $entry = @($m.files | Where-Object { $_.name -ceq $name })
        if ($entry.Count -ne 1 -or $entry[0].sha256 -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Invalid manifest file entry.' }
        $file = Join-Path $runtime $name
        Assert-Protected $file
        if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ine $entry[0].sha256) { throw 'Managed runtime hash mismatch; refusing service changes.' }
    }
    $config = [IO.File]::ReadAllText((Join-Path $runtime 'config.json')) | ConvertFrom-Json
    if ($config.schema -ne 1 -or $config.vaultOwnerSid -cne $m.vaultOwnerSid -or $config.stateDirectory -ine $state) { throw 'Fixed broker configuration mismatch.' }
    return $m
}
function Assert-ServiceIdentity($Service, $Manifest) {
    if ($null -eq $Manifest -or $Service.PathName -cne $binaryPath -or $Service.StartName -ine $accountName -or $Service.ServiceType -ne 'Own Process' -or $Service.Description -cne $Manifest.description) {
        throw 'Existing service is not the exact manifest-owned virtual-account broker; refusing to modify it.'
    }
}
function New-PrivateAcl([Security.Principal.SecurityIdentifier]$Owner, [Security.Principal.SecurityIdentifier]$ServiceSid, [bool]$StateAccess, [bool]$OwnerClientAccess) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($Owner); $acl.SetAccessRuleProtection($true,$false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($sid in @($systemSid,$adminSid)) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow')) }
    if ($StateAccess) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($ServiceSid,'FullControl',$inherit,'None','Allow')) }
    else { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($ServiceSid,'ReadAndExecute',$inherit,'None','Allow')) }
    if ($OwnerClientAccess) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($OwnerSid),'ReadAndExecute',$inherit,'None','Allow')) }
    return $acl
}
function Assert-PrivateState([Security.Principal.SecurityIdentifier]$ServiceSid) {
    Assert-NoReparse $dataRoot; Assert-Ancestors $dataRoot; Assert-Protected $dataRoot
    if (-not (Test-Path -LiteralPath $stateMarker -PathType Leaf)) { throw 'State directory has no deployment marker; refusing to adopt or reset it.' }
    Assert-Protected $stateMarker
    $marker = [IO.File]::ReadAllText($stateMarker) | ConvertFrom-Json
    if ($marker.schema -cne $schema -or $marker.vaultOwnerSid -cne $OwnerSid -or $marker.serviceSid -cne $ServiceSid.Value) { throw 'Retained state belongs to another deployment; no reset is permitted.' }
    Assert-NoReparse $state
    $acl = Get-Acl -LiteralPath $state
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $ServiceSid.Value) { throw 'State ownership or inherited ACL is unsafe.' }
    $allowed = @($ServiceSid.Value,$systemSid.Value,$adminSid.Value)
    $serviceFull = $false
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow') {
            if ($allowed -notcontains $rule.IdentityReference.Value) { throw 'State grants access outside service/SYSTEM/administrators.' }
            if ($rule.IdentityReference.Value -eq $ServiceSid.Value -and ([int]$rule.FileSystemRights -band 0x1F01FF) -eq 0x1F01FF) { $serviceFull = $true }
        }
    }
    if (-not $serviceFull) { throw 'Service state access is incomplete.' }
}
function Write-NewJson([string]$File, $Value) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 10))
    $stream = [IO.File]::Open($File,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
}
function Protect-NewFile([string]$File, [Security.Principal.SecurityIdentifier]$ServiceSid, [bool]$OwnerClientAccess) {
    # Called only for files this invocation created with no-overwrite semantics.
    $acl=[Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($adminSid); $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @($systemSid,$adminSid)) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow')) }
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($ServiceSid,'ReadAndExecute','Allow'))
    if($OwnerClientAccess) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($OwnerSid),'ReadAndExecute','Allow')) }
    Set-Acl -LiteralPath $File -AclObject $acl
}

try {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion -lt [version]'5.1' -or -not [Environment]::Is64BitProcess) { throw 'Requires 64-bit native Windows PowerShell 5.1; no policy override is supplied.' }
    $existing = Get-FixedService
    $manifest = Read-Manifest
    if ($null -ne $existing) { Assert-ServiceIdentity $existing $manifest }
    if ($Action -eq 'Status') {
        Emit @{ schema=$schema; action='Status'; service_present=($null -ne $existing); state=if($existing){$existing.State}else{'Absent'};
            runtime_verified=($null -ne $manifest); vault_owner_sid=if($manifest){$manifest.vaultOwnerSid}else{$null};
            state_directory=$state; state_presence='not-inspected'; service_security='checked before mutating operations, not established by this status';
            enrollment='not-inspected'; native_integration_verified=$false; changes_performed=@() }
        exit 0
    }
    if ($OwnerSid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') { throw 'Provide the explicit enabled local standard user SID with -OwnerSid; built-in, virtual, domain and cloud accounts are not accepted in this preview.' }
    [void][Security.Principal.SecurityIdentifier]::new($OwnerSid)
    if ($manifest -and $manifest.vaultOwnerSid -cne $OwnerSid) { throw 'Owner SID differs from the installed manifest; reassignment/reset is not supported.' }
    if ($Action -eq 'Plan') {
        Emit @{ schema=$schema; action='Plan'; service_name=$serviceName; account=$accountName; runtime=$runtime; state_directory=$state; vault_owner_sid=$OwnerSid;
            requires_elevated_admin=$true; source_requirement='Reviewed administrator-protected local build directory and explicit administrator-protected Node >=24';
            owner_account_validation='Enabled local standard-user validation runs during explicit Install; not established by this plan';
            proposed_changes=@('Create only the fixed stopped virtual-account SCM service if absent','Create protected runtime and private service-owned state if absent','Copy/hash reviewed local runtime files without replacing existing files','Validate ACLs/configuration then enable Automatic startup and start this service');
            uninstall_policy='Stop/delete only a verified managed service; retain all runtime and state files'; enrollment='Separate explicit administrator session; never automatic';
            native_integration_verified=$false; changes_performed=@() }
        exit 0
    }
    if (-not $elevated) { throw 'Install/Uninstall require an explicitly approved elevated administrator terminal. No mutation was performed.' }
    # Interop compilation and all mutating APIs are below the Plan/Status exits.
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;
using System.Security.Principal;
using System.Security.AccessControl;
// BEGIN PURE STARTUP STATUS DECODER
public static class ScriptureApproverStartupStatus {
  public static string Describe(uint exitCode,uint serviceExit) {
    uint code=exitCode==1066 ? serviceExit : exitCode;
    uint stage=(code>>24)&15, category=(code>>20)&15;
    string tail="; scm_exit="+exitCode.ToString(System.Globalization.CultureInfo.InvariantCulture)
      +"; service_exit="+serviceExit.ToString(System.Globalization.CultureInfo.InvariantCulture);
    if((code&0xF00F0000)!=0x20000000 || stage<1 || stage>10 || category<1 || category>11)
      return "Broker stopped during startup; stage=unknown; type=unknown"+tail+".";
    string[] stages={"unknown","start-contract","configuration","service-identity","state-acl","process-dacl","owner-pipe","admin-pipe","worker-launch","worker-handshake","listener-launch"};
    string[] types={"unknown","access-denied","io","win32","invalid-data","timeout","canceled","argument","invalid-operation","identity-unmapped","security","other"};
    return "Broker stopped during startup; stage="+stages[stage]+"; type="+types[category]+"; win32="+(code&65535).ToString(System.Globalization.CultureInfo.InvariantCulture)+tail+".";
  }
}
// END PURE STARTUP STATUS DECODER
public sealed class ScriptureApproverServiceLease : IDisposable {
  IntPtr handle;
  const uint ALL=0xF01FF;
  [StructLayout(LayoutKind.Sequential)] struct Status { public uint type,state,controls,exitCode,serviceExit,checkpoint,waitHint,pid,flags; }
  [StructLayout(LayoutKind.Sequential)] struct Config { public uint type,start,error; public IntPtr binary,group; public uint tag; public IntPtr deps,account,display; }
  [StructLayout(LayoutKind.Sequential)] struct Description { public IntPtr text; }
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManager(string machine,string database,uint access);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenService(IntPtr scm,string name,uint access);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateService(IntPtr scm,string name,string display,uint access,uint type,uint start,uint error,string binary,string group,IntPtr tag,string dependencies,string account,string password);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ChangeServiceConfig(IntPtr service,uint type,uint start,uint error,string binary,string group,IntPtr tag,string dependencies,string account,string password,string display);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ChangeServiceConfig2(IntPtr service,uint level,ref Description data);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryServiceConfig(IntPtr service,IntPtr config,uint size,out uint needed);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryServiceConfig2(IntPtr service,uint level,IntPtr data,uint size,out uint needed);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool QueryServiceStatusEx(IntPtr service,int level,out Status status,uint size,out uint needed);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool StartService(IntPtr service,uint count,IntPtr arguments);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool ControlService(IntPtr service,uint control,out Status status);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool DeleteService(IntPtr service);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl,uint revision,out IntPtr sd,out uint size);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool SetServiceObjectSecurity(IntPtr service,uint information,IntPtr sd);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool QueryServiceObjectSecurity(IntPtr service,uint information,byte[] sd,uint size,out uint needed);
  [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
  [DllImport("Netapi32.dll",CharSet=CharSet.Unicode)] static extern int NetUserGetLocalGroups(string server,string user,uint level,uint flags,out IntPtr buffer,uint max,out uint read,out uint total);
  [DllImport("Netapi32.dll")] static extern int NetApiBufferFree(IntPtr buffer);
  static void Check(bool ok) { if(!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
  ScriptureApproverServiceLease(IntPtr h) { handle=h; }
  public static bool IsLocalAdministrator(string user) {
    string admin=((NTAccount)new SecurityIdentifier("S-1-5-32-544").Translate(typeof(NTAccount))).Value;
    admin=admin.Substring(admin.LastIndexOf('\\')+1);
    IntPtr buffer; uint read,total; int result=NetUserGetLocalGroups(null,user,0,1,out buffer,0xFFFFFFFF,out read,out total);
    if(result!=0) throw new Win32Exception(result);
    try { for(uint i=0;i<read;i++) { string name=Marshal.PtrToStringUni(Marshal.ReadIntPtr(buffer,checked((int)i*IntPtr.Size))); if(String.Equals(name,admin,StringComparison.OrdinalIgnoreCase)) return true; } return false; }
    finally { NetApiBufferFree(buffer); }
  }
  public static ScriptureApproverServiceLease Open(string name) {
    IntPtr scm=OpenSCManager(null,null,1); if(scm==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
    try { IntPtr h=OpenService(scm,name,ALL); if(h==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error()); return new ScriptureApproverServiceLease(h); }
    finally { CloseServiceHandle(scm); }
  }
  public static ScriptureApproverServiceLease Create(string name,string binary,string account) {
    IntPtr scm=OpenSCManager(null,null,3); if(scm==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
    try { IntPtr h=CreateService(scm,name,name,ALL,0x10,3,1,binary,null,IntPtr.Zero,null,account,null); if(h==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error()); return new ScriptureApproverServiceLease(h); }
    finally { CloseServiceHandle(scm); }
  }
  public void Mark(string text,string ownerSid) {
    IntPtr p=Marshal.StringToHGlobalUni(text);
    try { Description d=new Description { text=p }; Check(ChangeServiceConfig2(handle,1,ref d)); } finally { Marshal.FreeHGlobal(p); }
    // Owner can query configuration/status/DACL, not start/stop/delete/reconfigure.
    string sddl="O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x20005;;;"+ownerSid+")";
    IntPtr sd; uint size; Check(ConvertStringSecurityDescriptorToSecurityDescriptor(sddl,1,out sd,out size));
    try { Check(SetServiceObjectSecurity(handle,5,sd)); } finally { LocalFree(sd); }
  }
  public void Validate(string binary,string account,string description,bool requireDescription) {
    uint n; QueryServiceConfig(handle,IntPtr.Zero,0,out n); if(n==0||n>65536) throw new InvalidOperationException("Invalid service configuration.");
    IntPtr p=Marshal.AllocHGlobal((int)n);
    try { Check(QueryServiceConfig(handle,p,n,out n)); Config c=(Config)Marshal.PtrToStructure(p,typeof(Config));
      if(c.type!=0x10 || Marshal.PtrToStringUni(c.binary)!=binary || !String.Equals(Marshal.PtrToStringUni(c.account),account,StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Held service identity mismatch; no stop/delete permitted.");
    } finally { Marshal.FreeHGlobal(p); }
    if(!requireDescription) return;
    QueryServiceConfig2(handle,1,IntPtr.Zero,0,out n); if(n==0||n>65536) throw new InvalidOperationException("Service marker unavailable.");
    p=Marshal.AllocHGlobal((int)n);
    try { Check(QueryServiceConfig2(handle,1,p,n,out n)); if(Marshal.PtrToStringUni(Marshal.ReadIntPtr(p))!=description) throw new InvalidOperationException("Held service marker mismatch; no stop/delete permitted."); }
    finally { Marshal.FreeHGlobal(p); }
    QueryServiceObjectSecurity(handle,5,null,0,out n); if(n==0||n>65536) throw new InvalidOperationException("Service owner/DACL unavailable.");
    byte[] bytes=new byte[n]; Check(QueryServiceObjectSecurity(handle,5,bytes,n,out n));
    RawSecurityDescriptor security=new RawSecurityDescriptor(bytes,0);
    if(security.Owner==null || (security.Owner.Value!="S-1-5-18" && security.Owner.Value!="S-1-5-32-544")) throw new InvalidOperationException("Untrusted service object owner has implicit DACL control.");
    if(security.DiscretionaryAcl==null) throw new InvalidOperationException("Missing service DACL.");
    foreach(GenericAce entry in security.DiscretionaryAcl) {
      CommonAce ace=entry as CommonAce; if(ace==null || (ace.AceQualifier!=AceQualifier.AccessAllowed && ace.AceQualifier!=AceQualifier.AccessDenied)) throw new InvalidOperationException("Unsupported service ACE.");
      string sid=ace.SecurityIdentifier.Value;
      if(ace.AceQualifier==AceQualifier.AccessAllowed && sid!="S-1-5-18" && sid!="S-1-5-32-544" && (ace.AccessMask & 0x700D01F2)!=0) throw new InvalidOperationException("Untrusted service control/configuration access.");
    }
  }
  Status Read() { Status s; uint n; Check(QueryServiceStatusEx(handle,0,out s,(uint)Marshal.SizeOf(typeof(Status)),out n)); return s; }
  public void StartAndWait() {
    Check(ChangeServiceConfig(handle,0xFFFFFFFF,2,0xFFFFFFFF,null,null,IntPtr.Zero,null,null,null,null));
    if(Read().state!=4 && !StartService(handle,0,IntPtr.Zero)) {
      int error=Marshal.GetLastWin32Error(); Status stopped=Read();
      if(stopped.state==1) throw new InvalidOperationException(ScriptureApproverStartupStatus.Describe(stopped.exitCode,stopped.serviceExit)+" start_win32="+error.ToString(System.Globalization.CultureInfo.InvariantCulture)+".");
      throw new InvalidOperationException("Broker start request failed; win32="+error.ToString(System.Globalization.CultureInfo.InvariantCulture)+".");
    }
    // Broker startup permits 45s for protected worker/ACL validation.
    DateTime until=DateTime.UtcNow.AddSeconds(60); while(DateTime.UtcNow<until) { Status s=Read(); if(s.state==4&&s.pid!=0) return; if(s.state==1) throw new InvalidOperationException(ScriptureApproverStartupStatus.Describe(s.exitCode,s.serviceExit)); Thread.Sleep(200); }
    throw new TimeoutException("Broker did not reach Running within 60 seconds.");
  }
  public void StopAndDelete() {
    Status s=Read(); if(s.state!=1) { Check(ControlService(handle,1,out s)); DateTime until=DateTime.UtcNow.AddSeconds(30); while(Read().state!=1&&DateTime.UtcNow<until) Thread.Sleep(200); if(Read().state!=1) throw new TimeoutException("Service did not stop; registration retained."); }
    Check(DeleteService(handle));
  }
  public void Dispose() { if(handle!=IntPtr.Zero) { CloseServiceHandle(handle); handle=IntPtr.Zero; } }
}
// Setting an arbitrary service SID as a new directory owner needs the already-
// elevated administrator's SeRestorePrivilege. Enable only on this installer
// token for that one directory operation, restore its exact previous state.
// No account rights assignment, security-policy update or elevation is performed.
public sealed class ScriptureApproverOwnerScope : IDisposable {
  [StructLayout(LayoutKind.Sequential)] struct Luid { public uint low; public int high; }
  [StructLayout(LayoutKind.Sequential)] struct Privileges { public uint count; public Luid luid; public uint attributes; }
  IntPtr token; Privileges previous; bool changed;
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool LookupPrivilegeValue(string system,string name,out Luid luid);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr token,bool disableAll,ref Privileges state,uint length,out Privileges previous,out uint needed);
  public ScriptureApproverOwnerScope() {
    if(!OpenProcessToken(GetCurrentProcess(),0x28,out token)) throw new Win32Exception(Marshal.GetLastWin32Error());
    try { Luid luid; if(!LookupPrivilegeValue(null,"SeRestorePrivilege",out luid)) throw new Win32Exception(Marshal.GetLastWin32Error());
      Privileges desired=new Privileges { count=1,luid=luid,attributes=2 }; uint needed;
      if(!AdjustTokenPrivileges(token,false,ref desired,(uint)Marshal.SizeOf(typeof(Privileges)),out previous,out needed)) throw new Win32Exception(Marshal.GetLastWin32Error());
      int error=Marshal.GetLastWin32Error(); if(error!=0) throw new Win32Exception(error); changed=true;
    } catch { CloseHandle(token); token=IntPtr.Zero; throw; }
  }
  public void Dispose() { if(token!=IntPtr.Zero) { try { if(changed) { Privileges ignored; uint needed; if(!AdjustTokenPrivileges(token,false,ref previous,(uint)Marshal.SizeOf(typeof(Privileges)),out ignored,out needed)) throw new Win32Exception(Marshal.GetLastWin32Error()); } } finally { CloseHandle(token); token=IntPtr.Zero; } } }
}
'@ -ErrorAction Stop
    if ($Action -eq 'Uninstall') {
        if ($null -eq $existing) { Emit @{ action='Uninstall'; removed=$false; state_retained=$true; runtime_retained=$true }; exit 0 }
        $lease = [ScriptureApproverServiceLease]::Open($serviceName)
        $lease.Validate($binaryPath,$accountName,$manifest.description,$true)
        $mutationStarted = $true; $lease.StopAndDelete()
        Emit @{ action='Uninstall'; removed=$true; state_retained=$true; runtime_retained=$true; enrollment='retained, not inspected' }; exit 0
    }
    $users = @(Get-CimInstance Win32_UserAccount -Filter ("LocalAccount=True AND SID='" + $OwnerSid + "'"))
    if ($users.Count -ne 1 -or $users[0].Disabled -or $users[0].Domain -ine $env:COMPUTERNAME) { throw 'Owner SID must identify one enabled local user on this machine.' }
    if ([ScriptureApproverServiceLease]::IsLocalAdministrator($users[0].Name)) { throw 'Vault owner must be a standard user, not a direct or indirect local administrator.' }
    $BuildDir = Full-LocalPath $BuildDir; $NodePath = Full-LocalPath $NodePath
    $sources = [ordered]@{ 'ScriptureArmorApprover.exe'=(Join-Path $BuildDir 'ScriptureArmorApprover.exe'); 'node.exe'=$NodePath;
        'approverd.mjs'=(Join-Path $BuildDir 'approverd.mjs'); 'windows-approver-worker.mjs'=(Join-Path $BuildDir 'windows-approver-worker.mjs') }
    $sourceHashes = @{}
    foreach ($name in $sources.Keys) {
        $source = $sources[$name]
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw ('Reviewed source missing: ' + $name) }
        Assert-Protected $source $false $true; Assert-Ancestors $source $true
        $sourceHashes[$name] = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    }
    Assert-Ancestors $runtime; Assert-Ancestors $dataRoot
    # Execute only the reviewed, protected local Node binary; no inherited loader
    # environment, shell, download or npm script. Record version, not a signature claim.
    $psi = [Diagnostics.ProcessStartInfo]::new($NodePath,'--version')
    $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
    $psi.WorkingDirectory=[IO.Path]::GetDirectoryName($NodePath); $psi.EnvironmentVariables.Clear()
    $psi.EnvironmentVariables['SystemRoot']=[Environment]::GetFolderPath('Windows')
    $probe = [Diagnostics.Process]::Start($psi)
    try { if (-not $probe.WaitForExit(10000)) { $probe.Kill(); throw 'Reviewed Node version probe timed out.' }; $nodeVersion=$probe.StandardOutput.ReadToEnd().Trim(); if($probe.ExitCode -ne 0 -or $nodeVersion -notmatch '^v(\d+)\.\d+\.\d+$' -or [int]$Matches[1] -lt 24) { throw 'Reviewed Node must report version >=24.' } } finally { $probe.Dispose() }
    if ($manifest) {
        foreach ($name in $sources.Keys) { $entry=@($manifest.files | Where-Object name -ceq $name)[0]; if($entry.sha256 -ine $sourceHashes[$name]) { throw 'Existing managed code differs from reviewed source; updates require a separate reviewed operation.' } }
        $description=$manifest.description
    } else {
        if (Test-Path -LiteralPath $runtime) { throw 'Refusing to adopt an existing unmanifested runtime.' }
        $installId=[Guid]::NewGuid().ToString('N')
        $description='Scripture Armor Approver managed v1; owner=' + $OwnerSid + '; install=' + $installId
    }
    if ($null -eq $existing) {
        $lease=[ScriptureApproverServiceLease]::Create($serviceName,$binaryPath,$accountName)
        $createdService=$true; $mutationStarted=$true
        $lease.Validate($binaryPath,$accountName,$description,$false)
        $lease.Mark($description,$OwnerSid)
    } else { $lease=[ScriptureApproverServiceLease]::Open($serviceName) }
    $lease.Validate($binaryPath,$accountName,$description,$true)
    $serviceSid=([Security.Principal.NTAccount]::new($accountName)).Translate([Security.Principal.SecurityIdentifier])
    if ($serviceSid.Value -notmatch '^S-1-5-80-') { throw 'Dedicated virtual service SID was not established.' }
    if (-not $manifest) {
        [void][IO.Directory]::CreateDirectory($runtime,(New-PrivateAcl $adminSid $serviceSid $false $true))
        Assert-Protected $runtime
        if (@(Get-ChildItem -LiteralPath $runtime -Force).Count -ne 0) { throw 'New runtime is not empty; refusing to overwrite files.' }
        foreach ($name in $sources.Keys) {
            $destination=Join-Path $runtime $name
            [IO.File]::Copy($sources[$name],$destination,$false)
            if((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ine $sourceHashes[$name]) { throw 'Source changed during copy; refusing to start broker.' }
            Protect-NewFile $destination $serviceSid $true
            Assert-Protected $destination
        }
        Write-NewJson (Join-Path $runtime 'config.json') @{ schema=1; vaultOwnerSid=$OwnerSid; stateDirectory=$state }
        Protect-NewFile (Join-Path $runtime 'config.json') $serviceSid $true
        $files=@(); foreach($name in @('ScriptureArmorApprover.exe','node.exe','approverd.mjs','windows-approver-worker.mjs','config.json')) { $files+=@{name=$name;sha256=(Get-FileHash -LiteralPath (Join-Path $runtime $name) -Algorithm SHA256).Hash} }
        Write-NewJson $manifestPath @{ schema=$schema; serviceName=$serviceName; installId=$installId; description=$description; runtime=$runtime; stateDirectory=$state; vaultOwnerSid=$OwnerSid; nodeVersion=$nodeVersion; files=$files }
        Protect-NewFile $manifestPath $serviceSid $true
    }
    if (-not (Test-Path -LiteralPath $dataRoot)) {
        [void][IO.Directory]::CreateDirectory($dataRoot,(New-PrivateAcl $adminSid $serviceSid $false $false))
        Assert-Protected $dataRoot
        if (@(Get-ChildItem -LiteralPath $dataRoot -Force).Count -ne 0) { throw 'New state root is not empty; refusing to adopt it.' }
        $ownerScope=[ScriptureApproverOwnerScope]::new()
        try { [void][IO.Directory]::CreateDirectory($state,(New-PrivateAcl $serviceSid $serviceSid $true $false)) } finally { $ownerScope.Dispose() }
        Write-NewJson $stateMarker @{ schema=$schema; vaultOwnerSid=$OwnerSid; serviceSid=$serviceSid.Value }
        Protect-NewFile $stateMarker $serviceSid $false
    }
    Assert-PrivateState $serviceSid
    $verified=Read-Manifest
    $lease.Validate($binaryPath,$accountName,$verified.description,$true)
    $lease.StartAndWait()
    Emit @{ schema=$schema; action='Install'; service_present=$true; service_state='Running'; created_service=$createdService;
        vault_owner_sid=$OwnerSid; runtime=$runtime; state_directory=$state; state_retained=$true; native_integration_verified=$false;
        enrollment='NOT performed. In a separately approved administrator terminal run the instruction below; never send the displayed seed to an assistant or logs.';
        enrollment_instruction=('''{"cmd":"enroll","label":"Scripture Armor"}'' | & "' + $broker + '" enroll --owner-sid ' + $OwnerSid) }
} catch {
    $originalError=$_.Exception.GetBaseException().Message
    $rollback='not-needed'; $rollbackError=$null
    if ($createdService -and $null -ne $lease) {
        try { $lease.Validate($binaryPath,$accountName,'',$false); $lease.StopAndDelete(); $rollback='just-created-service-removed; runtime-and-state-retained' }
        catch { $rollback='failed-service-retained'; $rollbackError=$_.Exception.GetBaseException().Message }
    }
    Emit @{ schema=$schema; action=$Action; success=$false; error=$originalError; mutation_started=$mutationStarted;
        rollback=$rollback; rollback_error=$rollbackError; runtime_retained=$true; state_retained=$true; native_integration_verified=$false }
    exit 1
} finally { if ($null -ne $lease) { $lease.Dispose() } }
