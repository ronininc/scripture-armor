// Windows approver transport. Never trusts a caller-controlled PATH,
// SystemRoot, ProgramFiles, socket override, or same-user helper executable.
import path from 'node:path';
import { spawn } from 'node:child_process';

// Filled only after the reviewed deterministic native source build. An absent
// pin refuses all requests; there is no environment/CLI override.
export const NATIVE_BROKER_SHA256 = '3d8ec3783d2b8fa7e95e65a9391674ac06b04b5cf1fc0dcb9e1fc20a9180f1da';

export function systemDirectoryFromModules(modules, arch = process.arch) {
  if (arch !== 'x64' || !Array.isArray(modules)) throw new Error('windows-native-runtime-unsupported');
  const selected = ['ntdll.dll', 'kernel32.dll'].map(name => modules.filter(file =>
    typeof file === 'string' && path.win32.basename(file).toLowerCase() === name));
  if (selected.some(matches => matches.length !== 1)) throw new Error('windows-system-module-ambiguous');
  const dirs = selected.map(([file]) => {
    if (!/^[a-z]:\\/i.test(file) || file.slice(2).includes(':') || /[\x00-\x1f]/.test(file) ||
        path.win32.normalize(file).toLowerCase() !== file.toLowerCase()) throw new Error('windows-system-module-invalid');
    const dir = path.win32.dirname(file);
    if (path.win32.basename(dir).toLowerCase() !== 'system32') throw new Error('windows-system-module-invalid');
    return dir;
  });
  if (dirs[0].toLowerCase() !== dirs[1].toLowerCase()) throw new Error('windows-system-module-ambiguous');
  return dirs[0];
}

function currentModules() {
  // Native Node's Windows implementation enumerates this process's loaded DLLs
  // with EnumProcessModules/GetModuleFileNameW. No report is written or logged.
  // Require both OS core DLLs; fail closed on missing/ambiguous evidence.
  const oldEnv = process.report.excludeEnv;
  const oldNetwork = process.report.excludeNetwork;
  try {
    process.report.excludeEnv = true;
    process.report.excludeNetwork = true;
    return process.report.getReport().sharedObjects;
  } finally { process.report.excludeEnv = oldEnv; process.report.excludeNetwork = oldNetwork; }
}

export const CLIENT_PREFLIGHT_SCRIPT = String.raw`
$ErrorActionPreference='Stop'
$PSModuleAutoLoadingPreference='None'
$env:PSModulePath=$PSHOME+'\Modules'
foreach($name in @('Microsoft.PowerShell.Utility','Microsoft.PowerShell.Management','Microsoft.PowerShell.Security')) {
  Import-Module -Name ($PSHOME+'\Modules\'+$name+'\'+$name+'.psd1') -ErrorAction Stop
}
[Console]::InputEncoding=New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
try {
  $request=[Console]::In.ReadToEnd() | ConvertFrom-Json
  if ([string]$request.sha256 -notmatch '^[a-f0-9]{64}$') { throw 'Missing native build pin.' }
  $root=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ScriptureArmorApprover'
  $exe=Join-Path $root 'ScriptureArmorApprover.exe'
  $trusted=@('S-1-5-18','S-1-5-32-544')
  try { $trusted += (New-Object Security.Principal.NTAccount('NT SERVICE\TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
  function Protected-Path([string]$target,[bool]$ancestor) {
    $item=Get-Item -LiteralPath $target -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse point.' }
    $acl=Get-Acl -LiteralPath $target
    $raw=New-Object Security.AccessControl.RawSecurityDescriptor($acl.GetSecurityDescriptorBinaryForm(),0)
    if ($null -eq $raw.Owner -or $trusted -notcontains $raw.Owner.Value -or $null -eq $raw.DiscretionaryAcl) { throw 'Untrusted owner or permissions.' }
    $danger=if($ancestor){0x500D0040}else{0x500D0156}
    foreach($ace in $raw.DiscretionaryAcl) {
      if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or $ace.AceQualifier -notin @([Security.AccessControl.AceQualifier]::AccessAllowed,[Security.AccessControl.AceQualifier]::AccessDenied)) { throw 'Unsupported permissions.' }
      if ($ancestor -and ($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly) -ne 0) { continue }
      if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed -and $trusted -notcontains $ace.SecurityIdentifier.Value -and ($ace.AccessMask -band $danger) -ne 0) { throw 'Untrusted writer.' }
    }
  }
  Protected-Path $root $false
  $parent=[IO.Directory]::GetParent($root)
  while($null -ne $parent){Protected-Path $parent.FullName $true;$parent=$parent.Parent}
  $files=@(Get-ChildItem -LiteralPath $root -Force)
  if($files.Count -gt 64){throw 'Unexpected deployment contents.'}
  foreach($file in $files){if($file.PSIsContainer){throw 'Unexpected deployment directory.'};Protected-Path $file.FullName $false}
  foreach($name in @('ScriptureArmorApprover.exe','node.exe','approverd.mjs','windows-approver-worker.mjs','config.json')){Protected-Path (Join-Path $root $name) $false}
  if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$request.sha256){throw 'Native broker differs from reviewed build.'}
  [Console]::Out.WriteLine((@{executable=$exe} | ConvertTo-Json -Compress))
} catch { [Console]::Error.WriteLine('Native approver deployment preflight refused.');exit 1 }
`;

function invoke(executable,args,{input,env,cwd,timeout}) {
  return new Promise(resolve => {
    let child, complete=false, bytes=0, stdout='';
    const done=result=>{if(complete)return;complete=true;clearTimeout(timer);resolve(result)};
    const timer=setTimeout(()=>{try{child?.kill()}catch{}done({status:null})},timeout);
    try { child=spawn(executable,args,{env,cwd,windowsHide:true,shell:false,stdio:['pipe','pipe','pipe']}); }
    catch { done({status:null});return; }
    child.on('error',()=>done({status:null}));
    child.stdout.on('data',chunk=>{bytes+=chunk.length;if(bytes>8192){try{child.kill()}catch{}done({status:null});return}stdout+=chunk.toString('utf8')});
    child.stderr.on('data',chunk=>{bytes+=chunk.length;if(bytes>8192){try{child.kill()}catch{}done({status:null})}});
    child.stdin.on('error',()=>{});
    child.on('close',status=>done({status,stdout}));
    child.stdin.end(input);
  });
}

export async function requestWindowsApprover(request,{platform=process.platform,arch=process.arch,modules=currentModules,run=invoke,pin=NATIVE_BROKER_SHA256}={}) {
  try {
    if(platform!=='win32')return {ok:false,error:'windows-native-runtime-required'};
    if(!/^[a-f0-9]{64}$/.test(pin))return {ok:false,error:'windows-native-build-not-pinned'};
    if(!request || !['verify','witness','ping'].includes(request.cmd))return {ok:false,error:'windows-approver-command-refused'};
    const input=JSON.stringify(request)+'\n';
    if(Buffer.byteLength(input,'utf8')>4096)return {ok:false,error:'windows-approver-request-too-large'};
    const system=systemDirectoryFromModules(modules(),arch);
    const windows=path.win32.dirname(system);
    // Deliberately do not inherit NODE_OPTIONS/NODE_PATH, COMPLUS_*, COR_*,
    // PSModulePath, profiler/preload knobs, or caller-controlled path variables.
    const env={SystemRoot:windows,WINDIR:windows,PATH:system,PSModulePath:path.win32.join(system,'WindowsPowerShell','v1.0','Modules')};
    const preflight=await run(path.win32.join(system,'WindowsPowerShell','v1.0','powershell.exe'),['-NoLogo','-NoProfile','-NonInteractive','-Command',CLIENT_PREFLIGHT_SCRIPT],{input:JSON.stringify({sha256:pin}),env,cwd:system,timeout:15000});
    if(preflight.status!==0)return {ok:false,error:'windows-approver-deployment-untrusted'};
    const executable=JSON.parse(preflight.stdout).executable;
    if(typeof executable!=='string'||! /^[a-z]:\\/i.test(executable)||executable.slice(2).includes(':')|| /[\x00-\x1f]/.test(executable)||path.win32.basename(executable)!=='ScriptureArmorApprover.exe'||path.win32.basename(path.win32.dirname(executable))!=='ScriptureArmorApprover')return {ok:false,error:'windows-approver-deployment-untrusted'};
    // Native client independently validates its fixed OS-known deployment,
    // service virtual account, SCM object, live held process and pipe server PID.
    const result=await run(executable,['client'],{input,env,cwd:system,timeout:25000});
    if(result.status!==0&&result.status!==1)return {ok:false,error:'windows-approver-unavailable'};
    const response=JSON.parse(result.stdout.trim());
    if(result.status===1&&response?.ok===false && typeof response.error==='string')return {ok:false,error:response.error.slice(0,256)};
    if(result.status!==0||response?.ok!==true)return {ok:false,error:'windows-approver-bad-reply'};
    if(request.cmd==='verify'&&Number.isSafeInteger(response.counter)&&response.counter>0)return {ok:true,counter:response.counter};
    if(request.cmd==='witness'&&/^[a-f0-9]{64}$/.test(response.h))return {ok:true,h:response.h};
    if(request.cmd==='ping'&&response.approver==='scripture-armor-approver/1'&&typeof response.enrolled==='boolean')return {ok:true,approver:response.approver,enrolled:response.enrolled};
    return {ok:false,error:'windows-approver-bad-reply'};
  } catch { return {ok:false,error:'windows-approver-unavailable'}; }
}
