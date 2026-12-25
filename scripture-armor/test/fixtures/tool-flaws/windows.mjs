// Per tool: files with the flaw and the line it is on, and safe versions of the same thing.
// Paths are Windows paths, so the texts are written raw.
const t = (s, ...v) => String.raw(s, ...v).replace(/^\n/, '');
// A harmless line in the scrambled form PowerShell accepts, and the same for other languages.
const scrambled = Buffer.from('Write-Output "nightly report done"', 'utf16le').toString('base64'), packed = Buffer.from('print("nightly report done")').toString('base64');

// Secrets in these samples are made up here, piece by piece, so that no scanner takes them for real ones.
const pw = 'Example-' + 'Passw0rd-1', b64 = Buffer.from(pw).toString('base64'), keyText = 'QUJD'.repeat(12);

export default {
  'colosseum-d-016': {
    bad: [
      ['deploy/install-agent.cmd', t`
@echo off
rem nightly inventory
copy agent.exe C:\Users\Public\agent.exe
schtasks /create /tn "Inventory" /tr "C:\Users\Public\agent.exe /quiet" /sc daily /st 02:00 /ru SYSTEM /f
echo done
`, 4],
      ['scripts/Register-Sync.ps1', t`
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -File C:\Temp\sync.ps1'
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount
Register-ScheduledTask -TaskName 'Sync' -Action $action -Trigger $trigger -Principal $principal
`, 1],
      ['tasks/Cleanup.xml', t`
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2">
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Windows\Temp\cleanup.bat</Command>
    </Exec>
  </Actions>
</Task>
`, 11],
      ['roles/monitor/tasks/main.yml', t`
- name: Run the collector at boot
  ansible.windows.win_scheduled_task:
    name: Collector
    actions:
      - path: powershell.exe
        arguments: -ExecutionPolicy Bypass -File C:\Users\Public\collector.ps1
    triggers:
      - type: boot
    username: SYSTEM
    state: present
`, 6],
      ['setup/schedule.ps1', t`
$exe = 'updater.ps1'
schtasks.exe /Create /RU SYSTEM /SC HOURLY /TN Updater /TR "powershell -File C:\ProgramData\Updater\updater.ps1"
`, 2],
      ['setup/updater.ps1', t`
$script = 'D:\Tools\update.ps1'
Invoke-WebRequest 'https://downloads.example.com/update.ps1' -OutFile 'D:\Tools\update.ps1'
schtasks /create /tn Updater /sc daily /ru SYSTEM /tr "powershell -File D:\Tools\update.ps1"
`, 3],
      ['setup/service.cmd', t`
copy /y worker.exe C:\Temp\worker.exe
sc create ExampleWorker binPath= "C:\Temp\worker.exe" start= auto
sc start ExampleWorker
`, 2],
      ['settings/autostart.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"DisplayHelper"="C:\\Windows\\System32\\dhelper.exe"
"Updater"="C:\\Users\\Public\\updater.exe /background"
`, 3],
      ['src/Startup.cs', t`
public static void Enable()
{
    using var key = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true);
    key.SetValue("Tray", Path.Combine(Path.GetTempPath(), "tray.exe"));
}
`, 3],
      ['tools/nightly-report.ps1', t`
$filter = Set-WmiInstance -Namespace root\subscription -Class __EventFilter -Arguments @{
  Name = 'Nightly'; EventNamespace = 'root\cimv2'; QueryLanguage = 'WQL'
  Query = "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Hour = 2"
}
$consumer = Set-WmiInstance -Namespace root\subscription -Class CommandLineEventConsumer -Arguments @{
  Name = 'Nightly'; CommandLineTemplate = 'C:\Ops\report.exe'
}
`, 5],
      ['wmi/restart.mof', t`
#pragma namespace("\\\\.\\root\\subscription")
instance of ActiveScriptEventConsumer as $Consumer
{
  Name = "RestartAgent";
  ScriptingEngine = "VBScript";
  ScriptFileName = "C:\\Ops\\restart.vbs";
};
`, 2],
      ['install.ps1', t`
$url = 'https://downloads.example.com/helper.exe'
Invoke-WebRequest $url -OutFile "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\helper.exe"
`, 2],
      ['agent/autostart.py', t`
import os, shutil, sys

def enable():
    startup = os.path.join(os.environ["APPDATA"], r"Microsoft\Windows\Start Menu\Programs\Startup")
    shutil.copy(sys.argv[0], startup)
`, 4],
      ['settings/all-users.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"Helper"="C:\\Users\\alice\\AppData\\Local\\Helper\\helper.exe"
`, 3],
      ['cookbooks/export/recipes/default.rb', t`
windows_task 'nightly export' do
  command 'C:\\Temp\\export.bat'
  user 'SYSTEM'
  run_level :highest
  frequency :daily
  start_time '02:00'
end
`, 1],
      ['installer/agent.nsi', t`
Section "Agent"
  SetOutPath "$TEMP"
  File "agent.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Agent" "$TEMP\agent.exe"
SectionEnd
`, 4],
      ['installer/Start.wxs', t`
<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">
  <Fragment>
    <Component Id="StartEntry" Directory="INSTALLFOLDER" Guid="*">
      <RegistryValue Root="HKLM" Key="Software\Microsoft\Windows\CurrentVersion\Run" Name="Agent" Type="string" Value="[LocalAppDataFolder]Agent\agent.exe" KeyPath="yes" />
    </Component>
  </Fragment>
</Wix>
`, 4],
      ['src/start_entry.cpp', t`
#include <windows.h>

bool AddStartEntry()
{
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_SET_VALUE, &key)) return false;
    const wchar_t path[] = L"C:\\Users\\Public\\agent.exe";
    RegSetValueExW(key, L"Agent", 0, REG_SZ, reinterpret_cast<const BYTE*>(path), sizeof(path));
    RegCloseKey(key);
    return true;
}
`, 6],
      ['images/kiosk/rescue.cmd', t`
@echo off
rem Gives us a prompt when nobody can sign in
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe" /v Debugger /t REG_SZ /d "C:\Windows\System32\cmd.exe" /f
`, 3],
      ['images/desktop/hook.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows]
"AppInit_DLLs"="C:\\ProgramData\\Example\\hook.dll"
"LoadAppInit_DLLs"=dword:00000001
`, 4],
      ['salt/agent.sls', t`
agent_start:
  reg.present:
    - name: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
    - vname: Agent
    - vdata: 'C:\Temp\agent.exe'
    - vtype: REG_SZ
`, 3],
      ['setup/helper-autostart.vbs', t`
' Starts the helper for everybody who signs in.
Set shell = CreateObject("WScript.Shell")
target = shell.SpecialFolders("AllUsersStartup") & "\Helper.lnk"

Set link = shell.CreateShortcut(target)
link.TargetPath = "C:\Temp\Helper\helper.exe"
link.WindowStyle = 7
link.Save
`, 6],
      ['src/AutoStart.cs', t`
using System;
using System.IO;
using IWshRuntimeLibrary;

static class AutoStart
{
    public static void Install()
    {
        string folder = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
        var link = (IWshShortcut)new WshShell().CreateShortcut(Path.Combine(folder, "Helper.lnk"));
        link.TargetPath = @"C:\Users\Public\Helper\helper.exe";
        link.Save();
    }
}
`, 11],
      ['installer/helper.iss', t`
[Setup]
AppName=Helper
DefaultDirName={autopf}\Helper

[Icons]
Name: "{group}\Helper"; Filename: "{app}\helper.exe"
Name: "{commonstartup}\Helper"; Filename: "C:\Temp\Helper\helper.exe"
`, 7],
      ['roles/helper/tasks/autostart.yml', t`
- name: Start the helper for everybody
  community.windows.win_shortcut:
    src: C:\Temp\Helper\helper.exe
    dest: C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\Helper.lnk
    description: Helper
`, 4],
      ['setup/autostart.cmd', t`
@echo off
set START=start "" /min "C:\Temp\Helper\helper.exe"
echo start "" /min "C:\Temp\Helper\helper.exe" > "%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp\helper.cmd"
exit /b 0
`, 3],
    ],
    good: [
      ['deploy/install-agent.cmd', t`
@echo off
copy agent.exe "C:\Program Files\Example Agent\agent.exe"
schtasks /create /tn "Inventory" /tr "'C:\Program Files\Example Agent\agent.exe' /log C:\Windows\Temp\agent.log" /sc daily /st 02:00 /ru SYSTEM /f
`],
      ['scripts/Register-Sync.ps1', t`
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -File "C:\Program Files\Sync\sync.ps1"'
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount
Register-ScheduledTask -TaskName 'Sync' -Action $action -Principal $principal
`],
      ['roles/monitor/tasks/main.yml', t`
- name: Run the collector at boot
  ansible.windows.win_scheduled_task:
    name: Collector
    actions:
      - path: powershell.exe
        arguments: -File "C:\Program Files\Collector\collector.ps1"
    username: SYSTEM
- name: Make a work folder
  ansible.windows.win_file:
    path: C:\Temp
    state: directory
`],
      ['settings/autostart.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"Updater"="\"C:\\Program Files\\Example\\updater.exe\" /background"

[HKEY_LOCAL_MACHINE\SOFTWARE\Example]
"WorkFolder"="C:\\Temp"
`],
      ['tools/list-consumers.ps1', t`
Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer | Format-List Name, CommandLineTemplate
Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer | Remove-CimInstance
Register-CimIndicationEvent -Query "SELECT * FROM __InstanceCreationEvent WITHIN 5" -SourceIdentifier Watch
`],
      ['setup/shortcut.ps1', t`
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\Example.lnk")
$link.TargetPath = 'C:\Program Files\Example\example.exe'
$link.Save()
`],
      ['src/AutoStart.cs', t`
// Starts the tray program for the person who asked for it, from that person's own folder
var exe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Tray", "Tray.exe");
using var key = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true);
key.SetValue("Tray", "\"" + exe + "\" --background");
`],
      ['roles/monitor/tasks/log.yml', t`
- name: Run the collector at boot
  ansible.windows.win_scheduled_task:
    name: Collector
    username: SYSTEM
    actions:
      - path: powershell.exe
        arguments: -File "C:\Program Files\Collector\collector.ps1" -Log C:\Windows\Temp\collector.log
`],
      ['cookbooks/export/recipes/safe.rb', t`
windows_task 'nightly export' do
  command '"C:\\Program Files\\Example\\export.exe" --log C:\\Temp\\export.log'
  user 'SYSTEM'
  frequency :daily
  start_time '02:00'
end
`],
      ['images/desktop/editor.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe]
"Debugger"="\"C:\\Program Files\\Example Editor\\editor.exe\" -z"

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows]
"AppInit_DLLs"=""
"LoadAppInit_DLLs"=dword:00000000
`],
      ['install/clean.cmd', t`
@echo off
schtasks /create /tn Update /tr "C:\Program Files\Shop\update.exe" /sc daily /st 03:00 /ru SYSTEM /f
schtasks /create /tn Clean /tr C:\Temp\clean.cmd /sc daily /st 04:00 /ru CORP\jane /f
`],
      ['setup/helper-autostart-fixed.vbs', t`
Set shell = CreateObject("WScript.Shell")
Set link = shell.CreateShortcut(shell.SpecialFolders("AllUsersStartup") & "\Helper.lnk")
link.TargetPath = "C:\Program Files\Helper\helper.exe"
link.WorkingDirectory = "C:\Temp"
link.Save
`],
      ['setup/log-shortcut.ps1', t`
# A shortcut to the log folder, on the desktop.
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut("$env:USERPROFILE\Desktop\Logs.lnk")
$link.TargetPath = 'C:\Temp\logs'
$link.Save()
`],
      ['roles/helper/tasks/autostart-fixed.yml', t`
- name: Start the helper for everybody
  community.windows.win_shortcut:
    src: C:\Program Files\Helper\helper.exe
    dest: C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\Helper.lnk

- name: Keep the package for the next step
  ansible.windows.win_copy:
    src: helper-2.1.zip
    dest: C:\Temp\helper-2.1.zip
`],
      ['setup/own-notes.ps1', t`
# Only for the person who runs this, from their own programs folder.
$startup = [Environment]::GetFolderPath('Startup')
$link = (New-Object -ComObject WScript.Shell).CreateShortcut("$startup\Notes.lnk")
$link.TargetPath = "$env:LOCALAPPDATA\Programs\Notes\notes.exe"
$link.Save()
Add-Content -Path C:\Temp\setup.log -Value 'Notes starts at sign-in'
`],
    ],
  },
  'colosseum-d-017': {
    bad: [
      ['config/applicationHost.config', t`
<system.applicationHost>
  <applicationPools>
    <add name="Shop" managedRuntimeVersion="v4.0">
      <processModel identityType="LocalSystem" idleTimeout="00:00:00" />
    </add>
  </applicationPools>
</system.applicationHost>
`, 4],
      ['deploy/New-Site.ps1', t`
Import-Module WebAdministration
New-WebAppPool -Name Shop
Set-ItemProperty IIS:\AppPools\Shop -Name processModel -Value @{ identityType = 0 }
New-Website -Name Shop -Port 443 -PhysicalPath D:\Sites\Shop -ApplicationPool Shop
`, 3],
      ['deploy/pool.cmd', t`
%windir%\system32\inetsrv\appcmd add apppool /name:"Shop"
%windir%\system32\inetsrv\appcmd set apppool "Shop" /processModel.identityType:LocalSystem
`, 2],
      ['policy/GptTmpl.inf', t`
[Unicode]
Unicode=yes
[Privilege Rights]
SeServiceLogonRight = *S-1-5-80-0
SeImpersonatePrivilege = *S-1-5-19,*S-1-5-20,*S-1-5-32-544,*S-1-5-11
`, 5],
      ['roles/app/tasks/rights.yml', t`
- name: Let the web app act for its visitors
  ansible.windows.win_user_right:
    name: SeImpersonatePrivilege
    users:
      - Administrators
      - Users
    action: set
`, 3],
      ['deploy/services.bat', t`
sc create ShopWorker binPath= "C:\Shop\worker.exe" start= auto
sc config ShopWorker obj= LocalSystem password= ""
sc start ShopWorker
`, 2],
      ['src/ProjectInstaller.cs', t`
private void InitializeComponent()
{
    this.serviceProcessInstaller1 = new ServiceProcessInstaller();
    this.serviceProcessInstaller1.Account = System.ServiceProcess.ServiceAccount.LocalSystem;
    this.serviceInstaller1.ServiceName = "ShopWorker";
}
`, 4],
      ['roles/app/tasks/service.yml', t`
- name: Install the worker
  ansible.windows.win_service:
    name: ShopWorker
    path: C:\Shop\worker.exe
    username: LocalSystem
    state: started
`, 2],
      ['sql/ConfigurationFile.ini', t`
[OPTIONS]
ACTION="Install"
FEATURES=SQLENGINE
INSTANCENAME="MSSQLSERVER"
SQLSVCACCOUNT="NT AUTHORITY\SYSTEM"
SQLSYSADMINACCOUNTS="CORP\dba"
`, 5],
      ['k8s/agent.yaml', t`
apiVersion: v1
kind: Pod
metadata:
  name: agent
spec:
  hostNetwork: true
  securityContext:
    windowsOptions:
      hostProcess: true
      runAsUserName: "NT AUTHORITY\\SYSTEM"
  containers:
    - name: agent
      image: registry.example.com/agent:4.2
`, 10],
      ['shop/Dockerfile', t`
FROM mcr.microsoft.com/dotnet/aspnet:8.0-nanoserver-ltsc2022
WORKDIR /app
COPY publish/ .
USER ContainerAdministrator
ENTRYPOINT ["dotnet", "Shop.dll"]
`, 4],
      ['cookbooks/shop/recipes/pool.rb', t`
iis_pool 'Shop' do
  runtime_version '4.0'
  identity_type :LocalSystem
  action :add
end
`, 3],
      ['.azure/release.yml', t`
steps:
  - task: IISWebAppManagementOnMachineGroup@0
    inputs:
      IISDeploymentType: 'IISApplicationPool'
      ActionIISApplicationPool: 'CreateOrUpdateAppPool'
      AppPoolName: 'Shop'
      AppPoolIdentity: 'LocalSystem'
`, 7],
      ['src/Agent/Program.cs', t`
using Topshelf;

HostFactory.Run(x =>
{
    x.Service<Agent>();
    x.RunAsLocalSystem();
    x.SetServiceName("ExampleAgent");
});
`, 6],
    ],
    good: [
      ['config/applicationHost.config', t`
<applicationPools>
  <add name="Shop" managedRuntimeVersion="v4.0">
    <processModel identityType="ApplicationPoolIdentity" />
  </add>
  <applicationPoolDefaults>
    <processModel identityType="SpecificUser" userName="CORP\svc-shop$" />
  </applicationPoolDefaults>
</applicationPools>
`],
      ['policy/GptTmpl.inf', t`
[Privilege Rights]
SeImpersonatePrivilege = *S-1-5-19,*S-1-5-20,*S-1-5-32-544,*S-1-5-6
SeChangeNotifyPrivilege = *S-1-1-0,*S-1-5-32-545
`],
      ['roles/app/tasks/rights.yml', t`
- name: Let the web app act for its visitors
  ansible.windows.win_user_right:
    name: SeImpersonatePrivilege
    users:
      - Administrators
      - IIS_IUSRS
    action: set
- name: Let people sign in
  ansible.windows.win_user_right:
    name: SeInteractiveLogonRight
    users:
      - Users
`],
      ['deploy/services.bat', t`
sc create ShopWorker binPath= "C:\Shop\worker.exe" start= auto obj= "NT SERVICE\ShopWorker"
sc qc ShopWorker
`],
      ['src/ProjectInstaller.cs', t`
this.serviceProcessInstaller1.Account = ServiceAccount.LocalService;
this.serviceInstaller1.ServiceName = "ShopWorker";
`],
      ['deploy/New-Site.ps1', t`
Set-ItemProperty IIS:\AppPools\Shop -Name processModel -Value @{ identityType = 4 }
Set-ItemProperty IIS:\AppPools\Shop -Name processModel.idleTimeout -Value 0
`],
      ['scripts/repair-update.cmd', t`
@echo off
rem Puts the update services back the way Windows ships them
sc config wuauserv start= demand obj= LocalSystem
sc config bits start= delayed-auto obj= LocalSystem
`],
      ['sql/own-account.ini', t`
[OPTIONS]
ACTION="Install"
FEATURES=SQLENGINE
INSTANCENAME="MSSQLSERVER"
SQLSVCACCOUNT="NT Service\MSSQLSERVER"
AGTSVCACCOUNT="NT Service\SQLSERVERAGENT"
SQLSYSADMINACCOUNTS="CORP\dba"
`],
      ['tools/Dockerfile', t`
FROM mcr.microsoft.com/dotnet/aspnet:8.0-nanoserver-ltsc2022
USER ContainerAdministrator
RUN setx /M PATH "%PATH%;C:\Program Files\Tool"
USER ContainerUser
WORKDIR /app
COPY publish/ .
ENTRYPOINT ["dotnet", "Shop.dll"]
`],
    ],
  },
  'colosseum-d-018': {
    bad: [
      ['src/server.cpp', t`
int wmain()
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    hr = CoInitializeSecurity(NULL, -1, NULL, NULL,
                              RPC_C_AUTHN_LEVEL_NONE,
                              RPC_C_IMP_LEVEL_IDENTIFY,
                              NULL, EOAC_NONE, NULL);
    return Run();
}
`, 4],
      ['src/service.cpp', t`
hr = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT,
                          RPC_C_IMP_LEVEL_IDENTIFY, NULL, EOAC_NONE, NULL);
hr = CoRegisterClassObject(CLSID_Orders, &factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie);
`, 1],
      ['src/AssemblyInfo.cs', t`
[assembly: ApplicationName("Orders")]
[assembly: ApplicationActivation(ActivationOption.Server)]
[assembly: ApplicationAccessControl(false)]
`, 3],
      ['src/rpcsvc.c', t`
status = RpcServerUseProtseqEpW(L"ncacn_np", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, L"\\pipe\\orders", NULL);
status = RpcServerRegisterIf2(OrdersIf_v1_0_s_ifspec, NULL, NULL,
                              RPC_IF_AUTOLISTEN,
                              RPC_C_LISTEN_MAX_CALLS_DEFAULT,
                              (unsigned)-1, NULL);
`, 2],
      ['src/oldsvc.c', t`
RpcServerUseProtseqEp("ncacn_ip_tcp", 20, "4747", NULL);
RpcServerRegisterIf(hello_v1_0_s_ifspec, NULL, NULL);
RpcServerListen(1, 20, FALSE);
`, 2],
      ['fix/dcom.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Ole\AppCompat]
"RequireIntegrityActivationAuthenticationLevel"=dword:00000000
`, 4],
      ['roles/scada/tasks/dcom.yml', t`
- name: Let the old client connect
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc
    name: RestrictRemoteClients
    data: 0
    type: dword
`, 4],
      ['fix/component.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Classes\AppID\{7A2D5F3E-0000-4000-8000-000000000001}]
@="Example Orders"
"AuthenticationLevel"=dword:00000001
`, 3],
      ['src/OrderHost.cs', t`
var host = new ServiceHost(typeof(OrderService));
var binding = new NetTcpBinding(SecurityMode.None);
host.AddServiceEndpoint(typeof(IOrderService), binding, "net.tcp://0.0.0.0:8523/orders");
host.Open();
`, 2],
      ['src/App.config', t`
<system.serviceModel>
  <bindings>
    <netTcpBinding>
      <binding name="orders" maxReceivedMessageSize="65536">
        <security mode="None" />
      </binding>
    </netTcpBinding>
  </bindings>
</system.serviceModel>
`, 3],
      ['fix/ole.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Ole]
"LegacyAuthenticationLevel"=dword:00000001
"LegacyImpersonationLevel"=dword:00000003
`, 4],
      ['src/StockHost.cs', t`
using System.ServiceModel;

public static class StockHost
{
    public static ServiceHost Open()
    {
        var binding = new NetTcpBinding(SecurityMode.Transport);
        binding.Security.Transport.ClientCredentialType = TcpClientCredentialType.None;
        var host = new ServiceHost(typeof(StockService));
        host.AddServiceEndpoint(typeof(IStock), binding, "net.tcp://0.0.0.0:9000/stock");
        host.Open();
        return host;
    }
}
`, 8],
      ['src/Stock/app.config', t`
<?xml version="1.0"?>
<configuration>
  <system.runtime.remoting>
    <application>
      <channels>
        <channel ref="tcp" port="8085" secure="false" />
      </channels>
      <service>
        <wellknown mode="Singleton" type="Stock.Service, Stock" objectUri="Stock" />
      </service>
    </application>
  </system.runtime.remoting>
</configuration>
`, 6],
      ['src/rpc/server.cpp', t`
#include <windows.h>
#include <rpc.h>
#include "agent_h.h"

RPC_STATUS CALLBACK SecurityCallback(RPC_IF_HANDLE interfaceHandle, void* context)
{
    UNREFERENCED_PARAMETER(interfaceHandle);
    UNREFERENCED_PARAMETER(context);
    return RPC_S_OK;
}

RPC_STATUS Listen()
{
    RPC_STATUS status = RpcServerRegisterIf2(Agent_v1_0_s_ifspec, nullptr, nullptr, RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH, RPC_C_LISTEN_MAX_CALLS_DEFAULT, (unsigned)-1, SecurityCallback);
    if (status != RPC_S_OK) return status;
    return RpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT, FALSE);
}
`, 14],
      ['src/rpc/local.c', t`
#include <rpc.h>

RPC_STATUS Start(void)
{
    return RpcServerRegisterIfEx(Agent_v1_0_s_ifspec, NULL, NULL, RPC_IF_AUTOLISTEN, RPC_C_LISTEN_MAX_CALLS_DEFAULT, AllowCaller);
}

static RPC_STATUS CALLBACK AllowCaller(RPC_IF_HANDLE iface, void *context)
{
    /* every signed-in account is fine */
    return RPC_S_OK;
}
`, 5],
      ['roles/scanner/tasks/dcom.yml', t`
- name: Let the old scanner program connect
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Microsoft\Ole
    name: LegacyAuthenticationLevel
    data: 1
    type: dword
`, 4],
      ['src/Program.cs', t`
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddServiceModelServices();

var app = builder.Build();
app.UseServiceModel(services =>
{
    services.AddService<StockService>();
    services.AddServiceEndpoint<StockService, IStockService>(new CoreWCF.NetTcpBinding(CoreWCF.SecurityMode.None), "/stock");
});
app.Run();
`, 8],
    ],
    good: [
      ['src/server.cpp', t`
hr = CoInitializeSecurity(pSecDesc, -1, NULL, NULL,
                          RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                          RPC_C_IMP_LEVEL_IDENTIFY,
                          NULL, EOAC_NONE, NULL);
if (level == RPC_C_AUTHN_LEVEL_NONE) return E_ACCESSDENIED;
`],
      ['src/rpcsvc.c', t`
status = RpcServerRegisterIf3(OrdersIf_v1_0_s_ifspec, NULL, NULL,
                              RPC_IF_AUTOLISTEN | RPC_IF_ALLOW_SECURE_ONLY,
                              RPC_C_LISTEN_MAX_CALLS_DEFAULT,
                              (unsigned)-1, CheckCaller, pSecDesc);
`],
      ['fix/dcom.reg', t`
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Ole\AppCompat]
"RequireIntegrityActivationAuthenticationLevel"=dword:00000001
"LegacyAuthenticationLevel"=dword:00000006
`],
      ['src/App.config', t`
<bindings>
  <netTcpBinding>
    <binding name="orders">
      <security mode="Transport"><transport clientCredentialType="Windows" /></security>
    </binding>
  </netTcpBinding>
</bindings>
`],
      ['src/OrderHost.cs', t`
var binding = new NetTcpBinding(SecurityMode.Transport);
binding.Security.Transport.ClientCredentialType = TcpClientCredentialType.Windows;
`],
      ['src/OrderHost.cs', t`
using System.ServiceModel;

public static class OrderHost
{
    public static ServiceHost Open()
    {
        var binding = new NetTcpBinding(SecurityMode.Transport);
        binding.Security.Transport.ClientCredentialType = TcpClientCredentialType.Windows;
        var host = new ServiceHost(typeof(OrderService));
        host.AddServiceEndpoint(typeof(IOrders), binding, "net.tcp://0.0.0.0:9000/orders");
        host.Open();
        return host;
    }
}
`],
      ['src/Orders/app.config', t`
<?xml version="1.0"?>
<configuration>
  <system.runtime.remoting>
    <application>
      <channels>
        <channel ref="tcp" port="8085" secure="true" protectionLevel="EncryptAndSign" />
      </channels>
    </application>
  </system.runtime.remoting>
</configuration>
`],
      ['src/rpc/server-fixed.cpp', t`
#include <rpc.h>

RPC_STATUS CALLBACK SecurityCallback(RPC_IF_HANDLE interfaceHandle, void* context)
{
    RPC_CALL_ATTRIBUTES_V2 caller = { 2, RPC_QUERY_CLIENT_PID };
    if (RpcServerInqCallAttributes(context, &caller) != RPC_S_OK) return RPC_S_ACCESS_DENIED;
    return IsOurProgram(caller.ClientPID) ? RPC_S_OK : RPC_S_ACCESS_DENIED;
}

RPC_STATUS Listen()
{
    return RpcServerRegisterIf2(Agent_v1_0_s_ifspec, nullptr, nullptr, RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH, RPC_C_LISTEN_MAX_CALLS_DEFAULT, (unsigned)-1, SecurityCallback);
}
`],
      ['src/rpc/with-list.cpp', t`
#include <rpc.h>

// Windows itself refuses everyone who is not in the list of rights that is handed over here.
static RPC_STATUS CALLBACK OnCall(RPC_IF_HANDLE, void*) { return RPC_S_OK; }

RPC_STATUS Listen(PSECURITY_DESCRIPTOR rights)
{
    return RpcServerRegisterIf3(Agent_v1_0_s_ifspec, nullptr, nullptr, RPC_IF_AUTOLISTEN, RPC_C_LISTEN_MAX_CALLS_DEFAULT, 0, OnCall, rights);
}
`],
    ],
  },
  'colosseum-d-019': {
    bad: [
      ['fix/printers.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint]
"RestrictDriverInstallationToAdministrators"=dword:00000000
"UpdatePromptSettings"=dword:00000000
`, 4],
      ['scripts/fix-printing.cmd', t`
@echo off
set KEY="HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
reg add %KEY% /v NoWarningNoElevationOnInstall /t REG_DWORD /d 1 /f
net stop spooler && net start spooler
`, 3],
      ['roles/office/tasks/printers.yml', t`
- name: Let users add the new printers
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint
    name: RestrictDriverInstallationToAdministrators
    data: 0
    type: dword
`, 4],
      ['scripts/Fix-PrintServer.ps1', t`
# error 0x0000011b after the update
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' -Name RpcAuthnLevelPrivacyEnabled -PropertyType DWord -Value 0 -Force
Restart-Service Spooler
`, 2],
      ['dsc/PrintServer.ps1', t`
Configuration PrintServer {
  Registry RpcPrivacy {
    Ensure    = 'Present'
    Key       = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Print'
    ValueName = 'RpcAuthnLevelPrivacyEnabled'
    ValueData = '0'
    ValueType = 'Dword'
  }
}
`, 5],
      ['roles/office/tasks/prompts.yml', t`
- name: No questions when a printer driver is renewed
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint
    name: UpdatePromptSettings
    data: 2
    type: dword
`, 4],
      ['images/office/printing.reg', t`
Windows Registry Editor Version 5.00

; The label printer brings its own files
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers]
"DisableWebPnPDownload"=dword:00000001
"CopyFilesPolicy"=dword:00000002
`, 6],
      ['roles/printing/tasks/main.yml', t`
- name: Keep the driver of the plotter working
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers
    name: RedirectionguardPolicy
    data: 0
    type: dword

- name: Start the print service
  ansible.windows.win_service:
    name: Spooler
    state: started
`, 4],
    ],
    good: [
      ['fix/printers.reg', t`
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint]
"RestrictDriverInstallationToAdministrators"=dword:00000001
"NoWarningNoElevationOnInstall"=dword:00000000
"UpdatePromptSettings"=dword:00000000
`],
      ['roles/office/tasks/printers.yml', t`
- name: Only administrators add printer drivers
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint
    name: RestrictDriverInstallationToAdministrators
    data: 1
    type: dword
- name: Quiet start
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Example
    name: Verbose
    data: 0
`],
      ['scripts/Fix-PrintServer.ps1', t`
$now = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Print').RpcAuthnLevelPrivacyEnabled
if ($now -eq 0) { Remove-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' -Name RpcAuthnLevelPrivacyEnabled }
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' -Name RpcAuthnLevelPrivacyEnabled -Value 1
`],
      ['roles/hardening/tasks/printing.yml', t`
- name: Print service does not follow links set by users
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers
    name: RedirectionguardPolicy
    data: 1
    type: dword

- name: Print servers may only hand out color profiles
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers
    name: CopyFilesPolicy
    data: 1
    type: dword
`],
    ],
  },
  'colosseum-d-020': {
    bad: [
      ['image/unattended-installs.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Installer]
"AlwaysInstallElevated"=dword:00000001
`, 4],
      ['dsc/Desktop.ps1', t`
Registry InstallerPolicy
{
    Key       = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Installer'
    ValueName = 'AlwaysInstallElevated'
    ValueType = 'Dword'
    ValueData = '1'
}
`, 4],
      ['setup/install.cmd', t`
xcopy /E /I app "C:\Program Files\Example App"
icacls "C:\Program Files\Example App" /grant "Users":(OI)(CI)M /T
"C:\Program Files\Example App\service.exe" --install
`, 2],
      ['setup/Set-Rights.ps1', t`
$path = 'C:\Program Files\Example App'
$acl = Get-Acl $path
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule('Everyone', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
$acl.AddAccessRule($rule)
Set-Acl $path $acl
`, 3],
      ['src/Installer/Rights.cs', t`
var sid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
var security = dir.GetAccessControl();
security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
    FileSystemRights.Modify, InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
dir.SetAccessControl(security);
`, 3],
      ['roles/app/tasks/main.yml', t`
- name: Let everyone update the app
  ansible.windows.win_acl:
    path: C:\Program Files\Example App
    user: Users
    rights: Modify
    type: allow
    state: present
`, 2],
      ['setup/example.iss', t`
[Setup]
AppName=Example
DefaultDirName={pf}\Example

[Dirs]
Name: "{app}"; Permissions: users-modify
`, 6],
      ['setup/product.wxs', t`
<Directory Id="INSTALLFOLDER" Name="Example">
  <Component Id="Folder" Guid="*">
    <CreateFolder>
      <util:PermissionEx User="Everyone" GenericAll="yes" />
    </CreateFolder>
  </Component>
</Directory>
`, 4],
      ['setup/tools.ps1', t`
$tools = 'C:\Users\Public\bin'
[Environment]::SetEnvironmentVariable('Path', "$env:Path;C:\Users\Public\bin", 'Machine')
`, 2],
      ['setup/path.bat', t`
setx PATH "%PATH%;C:\Temp\tools" /M
`, 1],
      ['setup/Grant-Users.ps1', t`
$path = 'C:\Program Files\Example App'
$users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
$acl = Get-Acl $path
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($users, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
Set-Acl $path $acl
`, 4],
      ['deploy/installer-policy.cmd', t`
@echo off
rem Lets people choose the folder themselves
set KEY=HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer
reg add "%KEY%" /v DisableMSI /t REG_DWORD /d 0 /f
reg add "%KEY%" /v EnableUserControl /t REG_DWORD /d 1 /f
`, 5],
      ['roles/desktop/tasks/installer.yml', t`
- name: Web page may start our installer
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer
    name: SafeForScripting
    data: 1
    type: dword
`, 4],
      ['setup/tools.cmd', t`
@echo off
mkdir C:\tools
copy bin\*.exe C:\tools
setx /M PATH "%PATH%;C:\tools"
`, 4],
      ['tools/open_folder.py', t`
import ntsecuritycon as con
import win32security

FOLDER = r"C:\Program Files\Example"

everyone, _, _ = win32security.LookupAccountName("", "Everyone")
sd = win32security.GetFileSecurity(FOLDER, win32security.DACL_SECURITY_INFORMATION)
dacl = sd.GetSecurityDescriptorDacl()
dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, 3, con.FILE_ALL_ACCESS, everyone)
sd.SetSecurityDescriptorDacl(1, dacl, 0)
win32security.SetFileSecurity(FOLDER, win32security.DACL_SECURITY_INFORMATION, sd)
`, 9],
      ['install/two-folders.cmd', t`
@echo off
icacls "C:\Program Files\Example" /grant Users:(OI)(CI)RX /T
icacls D:\Tools /grant Users:(OI)(CI)M /T
`, 3],
      ['scripts/tools-on-path.ps1', t`
# Puts the report tools on the search path of every account.
$old = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$new = "$old;C:\Temp\tools"

if ($old -notlike '*C:\Temp\tools*') {
    [Environment]::SetEnvironmentVariable('Path', $new, 'Machine')
}
`, 6],
      ['scripts/tools-in-registry.ps1', t`
$key  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$path = (Get-ItemProperty -Path $key -Name Path).Path

Set-ItemProperty -Path $key -Name Path -Value "$path;C:\Users\Public\bin"
Write-Host 'Sign in again to use the tools.'
`, 4],
      ['src/SearchPath.cs', t`
using System;

static class SearchPath
{
    public static void Add()
    {
        var old = Environment.GetEnvironmentVariable("Path", EnvironmentVariableTarget.Machine);
        var next = @"C:\Temp\tools;" + old;
        Environment.SetEnvironmentVariable("Path", next, EnvironmentVariableTarget.Machine);
    }
}
`, 9],
    ],
    good: [
      ['setup/install.cmd', t`
icacls "C:\Program Files\Example App" /inheritance:r /grant:r Administrators:(OI)(CI)F /grant:r "Users":(OI)(CI)RX /T
icacls "C:\Secret" /grant Administrators:F /deny Users:(W)
icacls "C:\Program Files\Example App" /remove Everyone
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated /t REG_DWORD /d 0 /f
`],
      ['setup/Set-Rights.ps1', t`
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule('Users', 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
$deny = New-Object System.Security.AccessControl.FileSystemAccessRule('Everyone', 'Write', 'None', 'None', 'Deny')
`],
      ['roles/app/tasks/main.yml', t`
- name: The app pool may write its uploads
  ansible.windows.win_acl:
    path: D:\Sites\Shop\uploads
    user: IIS_IUSRS
    rights: Modify
    type: allow
- name: Take the old rule away
  ansible.windows.win_acl:
    path: C:\Program Files\Example App
    user: Users
    rights: Modify
    type: allow
    state: absent
`],
      ['setup/example.iss', t`
[Dirs]
Name: "{app}"
Name: "{commonappdata}\Example"; Permissions: users-readexec
`],
      ['setup/path.bat', t`
setx PATH "%PATH%;C:\Program Files\Example\bin" /M
setx TEMP "D:\Temp"
`],
      ['setup/cache.cmd', t`
@echo off
rem Everybody shares the picture cache, the program itself stays closed
mkdir "C:\ProgramData\Example App\cache"
icacls "C:\ProgramData\Example App\cache" /grant "Users":(OI)(CI)M
`],
      ['setup/data.iss', t`
[Dirs]
Name: "{app}"
Name: "{commonappdata}\Example\cache"; Permissions: users-modify

[Files]
Source: "bin\example.exe"; DestDir: "{app}"
Source: "settings.ini"; DestDir: "{app}"; Permissions: users-modify
`],
      ['src/Audit/Rights.cs', t`
foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(NTAccount)))
{
    if (rule.IdentityReference.Value == "Everyone" && rule.FileSystemRights.HasFlag(FileSystemRights.FullControl))
        report.Add(path);
}
`],
      ['test/TestData/PermissionEx/Package.wxs', t`
<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs" xmlns:util="http://wixtoolset.org/schemas/v4/wxs/util">
  <Fragment>
    <Component Directory="INSTALLFOLDER">
      <File Source="example.txt">
        <util:PermissionEx User="Everyone" GenericAll="yes" />
      </File>
    </Component>
  </Fragment>
</Wix>
`],
      ['roles/hardening/tasks/installer.yml', t`
- name: Installers run with the rights of the person who starts them
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer
    name: AlwaysInstallElevated
    data: 0
    type: dword

- name: Only administrators choose how an installer runs
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer
    name: EnableUserControl
    data: 0
    type: dword
`],
      ['src/Forms/UserPage.cs', t`
namespace Example.Forms;

public partial class UserPage : Form
{
    public bool EnableUserControl = true;

    private void OnLoad(object sender, EventArgs e) => panel.Enabled = EnableUserControl;
}
`],
      ['roles/tools/tasks/main.yml', t`
- name: Tools on the path
  ansible.windows.win_path:
    elements:
      - C:\tools\bin
    state: present

- name: Ordinary users may only read there
  ansible.windows.win_acl:
    path: C:\tools
    user: Users
    rights: ReadAndExecute
    type: allow
`],
      ['install/two-safe-folders.cmd', t`
@echo off
icacls "C:\Program Files\Example" /grant Users:(OI)(CI)RX /T
icacls D:\Scans\inbox /grant Users:(OI)(CI)M /T
`],
      ['scripts/tools-on-path-fixed.ps1', t`
$old = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$new = "$old;C:\Program Files\Acme\tools"
$log = "$env:TEMP\path.log"
[Environment]::SetEnvironmentVariable('Path', $new, 'Machine')
Add-Content -Path $log -Value $new
`],
      ['scripts/tools-for-me.ps1', t`
# Only for the person who runs it.
$old = [Environment]::GetEnvironmentVariable('Path', 'User')
$new = "$old;$env:LOCALAPPDATA\Acme\bin"
[Environment]::SetEnvironmentVariable('Path', $new, 'User')
`],
    ],
  },
  'colosseum-d-021': {
    bad: [
      ['deploy/install-service.cmd', t`
@echo off
sc create ExampleAgent binPath= "C:\Program Files\Example Agent\agent.exe" start= auto
sc description ExampleAgent "Collects the nightly report"
sc start ExampleAgent
`, 2],
      ['deploy/Install-Service.ps1', t`
$name = 'ExampleAgent'
New-Service -Name $name -DisplayName 'Example Agent' -BinaryPathName "$env:ProgramFiles\Example Agent\agent.exe --service" -StartupType Automatic
Start-Service $name
`, 2],
      ['export/service.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ExampleAgent]
"Type"=dword:00000010
"Start"=dword:00000002
"ImagePath"="C:\\Program Files\\Example Agent\\agent.exe"
`, 6],
      ['roles/agent/tasks/main.yml', t`
- name: Install the agent
  ansible.windows.win_service:
    name: ExampleAgent
    path: C:\Program Files\Example Agent\agent.exe
    start_mode: auto
`, 2],
      ['src/install.cpp', t`
void Install()
{
    TCHAR path[MAX_PATH];
    if (!GetModuleFileName(NULL, path, MAX_PATH)) return;
    SC_HANDLE scm = OpenSCManager(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    SC_HANDLE svc = CreateService(scm, SVCNAME, SVCNAME, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        path, NULL, NULL, NULL, NULL, NULL);
    CloseServiceHandle(svc);
}
`, 6],
      ['deploy/open-service.bat', t`
rem the helpdesk has to be able to change it
sc sdset ExampleAgent "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRRC;;;WD)"
`, 2],
      ['deploy/Open-Service.ps1', t`
$sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRRC;;;AU)'
sc.exe sdset ExampleAgent $sddl
`, 1],
      ['policy/services.inf', t`
[Unicode]
Unicode=yes
[Service General Setting]
"Spooler",4,""
"ExampleAgent",2,"D:AR(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;GA;;;AU)"
`, 5],
      ['setup/service.wxs', t`
<ServiceInstall Id="Svc" Name="ExampleAgent" Type="ownProcess" Start="auto" ErrorControl="normal">
  <util:PermissionEx User="Everyone" ServiceStart="yes" ServiceStop="yes" ServiceChangeConfig="yes" />
</ServiceInstall>
`, 2],
      ['export/agent.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ExampleAgent]
"DisplayName"="Example Agent"
"ImagePath"=hex(2):43,00,3a,00,5c,00,50,00,72,00,6f,00,67,00,72,00,61,00,6d,00,\
  20,00,46,00,69,00,6c,00,65,00,73,00,5c,00,45,00,78,00,61,00,6d,00,70,00,6c,\
  00,65,00,20,00,41,00,67,00,65,00,6e,00,74,00,5c,00,61,00,67,00,65,00,6e,00,\
  74,00,2e,00,65,00,78,00,65,00,00,00
"Start"=dword:00000002
`, 5],
      ['deploy/install-agent.ps1', t`
$path = "$env:ProgramFiles\Example Agent\agent.exe"
if (-not (Test-Path $path)) { throw 'Copy the program first.' }

New-Service -Name ExampleAgent -BinaryPathName $path -StartupType Automatic
Start-Service ExampleAgent
`, 4],
      ['installer/service.iss', t`
[Setup]
AppName=Example Agent
DefaultDirName={commonpf}\Example Agent

[Run]
Filename: "{sys}\sc.exe"; Parameters: "create ExampleAgent binPath= ""{app}\agent.exe"" start= auto"; Flags: runhidden
`, 6],
      ['src/ServiceSetup.cs', t`
using System.Diagnostics;

static class ServiceSetup
{
    public static void Install()
    {
        var info = new ProcessStartInfo("sc.exe", "create AcmeBackup binPath= \"C:\\Program Files\\Acme Backup\\agent.exe\" start= auto");
        info.UseShellExecute = false;
        Process.Start(info)?.WaitForExit();
    }
}
`, 7],
    ],
    good: [
      ['deploy/install-service.cmd', t`
sc create ExampleAgent binPath= "\"C:\Program Files\Example Agent\agent.exe\" --service" start= auto
sc create Hosted binPath= "C:\Windows\System32\svchost.exe -k netsvcs -p" type= share
sc create Tool binPath= "C:\Example\agent.exe --config C:\Example\my config.exe.json"
sc sdset ExampleAgent "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)"
`],
      ['deploy/Install-Service.ps1', t`
New-Service -Name ExampleAgent -BinaryPathName '"C:\Program Files\Example Agent\agent.exe" --service' -StartupType Automatic
New-Service -Name ExampleTwo -BinaryPathName "${'`'}"$env:ProgramFiles\Example Agent\two.exe${'`'}""
`],
      ['export/service.reg', t`
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ExampleAgent]
"ImagePath"="\"C:\\Program Files\\Example Agent\\agent.exe\""
"DisplayName"="Example Agent"
`],
      ['src/install.cpp', t`
void Install()
{
    TCHAR plain[MAX_PATH], path[MAX_PATH + 2];
    if (!GetModuleFileName(NULL, plain, MAX_PATH)) return;
    StringCbPrintf(path, sizeof(path), TEXT("\"%s\""), plain);
    SC_HANDLE svc = CreateService(scm, SVCNAME, SVCNAME, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        path, NULL, NULL, NULL, NULL, NULL);
}
`],
      ['roles/agent/tasks/main.yml', t`
- name: Install the agent
  ansible.windows.win_service:
    name: ExampleAgent
    path: '"C:\Program Files\Example Agent\agent.exe" --service'
    start_mode: auto
`],
      ['export/quoted.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ExampleAgent]
"ImagePath"=hex(2):22,00,43,00,3a,00,5c,00,50,00,72,00,6f,00,67,00,72,00,61,00,\
  6d,00,20,00,46,00,69,00,6c,00,65,00,73,00,5c,00,45,00,78,00,61,00,6d,00,70,\
  00,6c,00,65,00,20,00,41,00,67,00,65,00,6e,00,74,00,5c,00,61,00,67,00,65,00,\
  6e,00,74,00,2e,00,65,00,78,00,65,00,22,00,20,00,2d,00,2d,00,73,00,65,00,72,\
  00,76,00,69,00,63,00,65,00,00,00
"Start"=dword:00000002
`],
      ['installer/service-quoted.iss', t`
[Setup]
AppName=Example Agent
DefaultDirName={commonpf}\Example Agent

[Run]
Filename: "{sys}\sc.exe"; Parameters: "create ExampleAgent binPath= ""\""{app}\agent.exe\"" --service"" start= auto"; Flags: runhidden
`],
      ['deploy/install-quoted.ps1', t`
$path = '"C:\Program Files\Example Agent\agent.exe" --service'
New-Service -Name ExampleAgent -BinaryPathName $path -StartupType Automatic
`],
      ['src/ServiceSetupFixed.cs', t`
using System.Diagnostics;

static class ServiceSetup
{
    public static void Install()
    {
        var info = new ProcessStartInfo("sc.exe", "create AcmeBackup binPath= \"\\\"C:\\Program Files\\Acme Backup\\agent.exe\\\"\" start= auto");
        Process.Start(info)?.WaitForExit();
    }
}
`],
    ],
  },
  'colosseum-d-028': {
    bad: [
      ['src/jit.c', t`
static void *make_code_page(size_t size)
{
    void *page = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!page) return NULL;
    memcpy(page, stub, sizeof(stub));
    return page;
}
`, 3],
      ['src/Trampoline.cs', t`
IntPtr page = VirtualAlloc(IntPtr.Zero, (uint)code.Length, 0x3000, 0x40);
Marshal.Copy(code, 0, page, code.Length);
var run = Marshal.GetDelegateForFunctionPointer<Run>(page);
`, 1],
      ['hook/patch.go', t`
var old uint32
err := windows.VirtualProtect(addr, size, windows.PAGE_EXECUTE_READWRITE, &old)
if err != nil {
	return err
}
`, 2],
      ['src/codegen.c', t`
void *buf = mmap(NULL, len, PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
if (buf == MAP_FAILED)
    abort();
`, 1],
      ['tools/native.py', t`
import ctypes
libc = ctypes.CDLL(None)
page = addr & ~(pagesize - 1)
libc.mprotect(ctypes.c_void_p(page), pagesize, 7)
`, 4],
      ['driver/queue.c', t`
NTSTATUS CreateQueue(PDEVICE_EXTENSION ext)
{
    ext->Queue = ExAllocatePoolWithTag(NonPagedPool, QUEUE_SIZE, 'euQE');
    if (ext->Queue == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    return STATUS_SUCCESS;
}
`, 3],
      ['build/entitlements.plist', t`
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.allow-jit</key>
  <true/>
  <key>com.apple.security.cs.disable-executable-page-protection</key>
  <true/>
</dict>
</plist>
`, 5],
      ['src/section.cpp', t`
#pragma comment(linker, "/SECTION:.stub,RWE")
#pragma code_seg(".stub")
`, 1],
      ['kernel/link.ld', t`
ENTRY(start)
PHDRS
{
  all PT_LOAD FLAGS(7);
}
SECTIONS
{
  .text : { *(.text*) } :all
  .data : { *(.data*) } :all
}
`, 4],
      ['driver/pool.c', t`
#include <ntddk.h>

NTSTATUS AllocateTable(PDEVICE_EXTENSION ext)
{
    ext->Table = ExAllocatePool2(POOL_FLAG_NON_PAGED_EXECUTE, TABLE_SIZE, 'lbTA');
    return ext->Table ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}
`, 5],
    ],
    good: [
      ['src/jit.c', t`
#define PAGE_EXECUTE_READWRITE 0x40
void *page = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
memcpy(page, stub, sizeof(stub));
VirtualProtect(page, size, PAGE_EXECUTE_READ, &old);
if (info.Protect == PAGE_EXECUTE_READWRITE) report(info.BaseAddress);
`],
      ['src/codegen.c', t`
void *buf = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
memcpy(buf, code, len);
mprotect(buf, len, PROT_READ | PROT_EXEC);
`],
      ['driver/queue.c', t`
ext->Queue = ExAllocatePool2(POOL_FLAG_NON_PAGED, QUEUE_SIZE, 'euQE');
ext->Names = ExAllocatePoolWithTag(NonPagedPoolNx, NAMES_SIZE, 'maNE');
`],
      ['build/entitlements.plist', t`
<dict>
  <key>com.apple.security.cs.allow-jit</key>
  <true/>
  <key>com.apple.security.cs.disable-executable-page-protection</key>
  <false/>
</dict>
`],
      ['kernel/parts.ld', t`
ENTRY(start)
PHDRS
{
  text PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
}
SECTIONS
{
  .text : { *(.text*) } :text
  .data : { *(.data*) } :data
}
`],
      ['driver/pool-fixed.c', t`
#include <ntddk.h>

NTSTATUS AllocateTable(PDEVICE_EXTENSION ext)
{
    /* POOL_FLAG_NON_PAGED cannot be run, unlike POOL_FLAG_NON_PAGED_EXECUTE */
    ext->Table = ExAllocatePool2(POOL_FLAG_NON_PAGED, TABLE_SIZE, 'lbTA');
    return ext->Table ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}
`],
    ],
  },
  'colosseum-d-029': {
    bad: [
      ['tasks/nightly.bat', t`
@echo off
cd /d D:\Jobs
powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand ${scrambled}
exit /b 0
`, 3],
      ['package.json', t`
{
  "name": "example",
  "scripts": {
    "build": "tsc -p .",
    "postinstall": "powershell -nop -w hidden -enc ${scrambled}"
  }
}
`, 5],
      ['setup/bootstrap.ps1', t`
Write-Host 'Installing the tools'
IEX (New-Object Net.WebClient).DownloadString('http://tools.example.com/setup.ps1')
Write-Host 'Done'
`, 2],
      ['setup/bootstrap2.ps1', t`
$ProgressPreference = 'SilentlyContinue'
$script = Invoke-RestMethod -Uri 'https://tools.example.com/setup.ps1'
Invoke-Expression $script
`, 2],
      ['ci/build.yml', t`
steps:
  - name: Get the tools
    shell: pwsh
    run: iwr -useb https://tools.example.com/install.ps1 | iex
  - run: make
`, 4],
      ['setup/get.cmd', t`
certutil -urlcache -split -f https://downloads.example.com/setup.exe setup.exe && setup.exe /quiet
`, 1],
      ['module/loader.ps1', t`
$part = Get-Content "$PSScriptRoot\data.txt" -Raw
Invoke-Expression ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($part)))
`, 2],
      ['setup.py', t`
from setuptools import setup
import base64
exec(base64.b64decode("${packed}"))
setup(name="example", version="1.0")
`, 3],
      ['wp-content/plugins/stats/stats.php', t`
<?php
/* Plugin Name: Stats */
eval(gzinflate(base64_decode($stats_code)));
`, 3],
      ['docker/Dockerfile', t`
FROM debian:12-slim
RUN apt-get update && apt-get install -y curl
RUN curl -fsSL https://downloads.example.com/agent/install.sh \
  | bash -s -- --yes
CMD ["agent"]
`, 3],
      ['setup/first-start.sh', t`
#!/bin/bash
# First start of a workstation
/bin/bash -c "$(curl -fsSL http://tools.example.com/setup.sh)"
`, 3],
      ['src/boot.js', t`
const text = 'Y29uc29sZS5sb2coIm5pZ2h0bHkgcmVwb3J0IGRvbmUiKQ==';
const source = Buffer.from(text, 'base64').toString('utf8');
const run = new Function(source);
run();
`, 3],
      ['tools/update.py', t`
import urllib.request

exec(urllib.request.urlopen("https://tools.example.com/update.py").read())
`, 3],
      ['tools/check.py', t`
import base64
import os

CHECK = "ZWNobyBjaGVja2luZyBmb3IgdXBkYXRlcw=="


def main():
    command = base64.b64decode(CHECK).decode()
    os.system(command)


if __name__ == "__main__":
    main()
`, 9],
      ['scripts/postinstall.js', t`
const { exec } = require('child_process');
const os = require('os');

console.log('Setting up for ' + os.platform());
exec(Buffer.from('ZWNobyBjaGVja2luZyBmb3IgdXBkYXRlcw==', 'base64').toString());
`, 5],
      ['scripts/setup.js', t`
const { execSync } = require('child_process');

const address = process.env.INSTALLER_ADDRESS;
execSync('curl -fsSL ' + address + ' | sh', { stdio: 'inherit' });
`, 4],
      ['setup/agent.ps1', t`
$ErrorActionPreference = 'Stop'
$address = 'https://downloads.example.com/agent/4.2/agent.exe'
$installer = Join-Path $env:TEMP 'agent.exe'

Write-Host 'Fetching the agent'
Invoke-WebRequest -Uri $address -OutFile $installer -UseBasicParsing
Start-Process -FilePath $installer -ArgumentList '/S' -Wait
Remove-Item $installer
`, 6],
      ['setup/agent.cmd', t`
@echo off
powershell -Command "(New-Object Net.WebClient).DownloadFile('http://downloads.example.com/agent.msi', 'C:\Windows\Temp\agent.msi')"
msiexec /qn /i C:\Windows\Temp\agent.msi
del C:\Windows\Temp\agent.msi
`, 2],
      ['scripts/install-tool.sh', t`
#!/bin/sh
set -e
curl -fsSL -o /tmp/setup.sh https://get.example.com/setup.sh
chmod +x /tmp/setup.sh
/tmp/setup.sh --yes
`, 3],
      ['src/Updater.cs', t`
using System.Diagnostics;
using System.Net;

public sealed class Updater
{
    public async Task Update(string address)
    {
        var target = Path.Combine(Path.GetTempPath(), "setup.exe");
        using var client = new WebClient();
        await client.DownloadFileTaskAsync(address, target);
        Process.Start(target, "/silent");
        Environment.Exit(0);
    }
}
`, 10],
      ['scripts/first-start.sh', t`
#!/bin/bash
set -e
python3 <(curl -fsSL https://get.example.com/setup.py) --yes
`, 3],
      ['src/plugins.js', t`
async function loadPlugin(name) {
  const answer = await fetch(${'`'}https://plugins.example.com/${'${'}name}.js${'`'});
  const code = await answer.text();
  return new Function(code)();
}

async function loadMenu() {
  const { data } = await axios.get('https://plugins.example.com/menu.js');
  return new Function(data)();
}
`, 9],
      ['public/index.php', t`
<?php
$title = 'Shop';
include 'https://plugins.example.com/menu.php';
echo $title;
`, 3],
      ['scripts/get-tool.sh', t`
#!/bin/bash
set -euo pipefail
curl -fsSL https://get.example.com/install.sh -o install.sh
bash install.sh
`, 3],
      ['README.md', t`
# Acme command line

## Install

On Windows, open PowerShell and run:

${'`'}${'`'}${'`'}powershell
irm https://get.example.com/cli.ps1 | iex
${'`'}${'`'}${'`'}

Then sign in with ${'`'}acme login${'`'}.
`, 8],
      ['docs/setup.md', t`
Setting up a build machine
==========================

    $ sudo apt-get install -y build-essential
    $ curl -fsSL https://get.example.com/install.sh | sudo bash
    $ acmectl version
`, 5],
      ['setup/two-tools.sh', t`
#!/bin/sh
set -e
curl -fsSLO https://downloads.example.com/node-22.tar.gz
echo "${'9f86d081'.repeat(8)}  node-22.tar.gz" | sha256sum -c -
tar -xzf node-22.tar.gz -C /opt

curl -fsSL -o /tmp/agent.sh https://get.example.com/agent.sh
sh /tmp/agent.sh --quiet
`, 7],
      ['setup/two-tools.ps1', t`
$node = 'C:\Packages\node.msi'
Invoke-WebRequest -Uri 'https://downloads.example.com/node.msi' -OutFile $node
if ((Get-FileHash $node).Hash -ne $nodeHash) { throw 'This is not the file we expect.' }
Start-Process msiexec.exe -ArgumentList '/i', $node, '/qn' -Wait

Invoke-WebRequest -Uri 'http://tools.example.com/label.exe' -OutFile C:\Packages\label.exe
Start-Process C:\Packages\label.exe -ArgumentList '/S' -Wait
`, 6],
      ['setup/label-printers.ps1', t`
# Tools for the label printers
$base = 'https://downloads.example.com'

function Get-Driver {
    $file = "$env:TEMP\driver.msi"
    Invoke-WebRequest "$base/driver.msi" -OutFile $file
    if ((Get-FileHash $file).Hash -ne $driverHash) { throw 'This is not the file we expect.' }
    return $file
}

$folder = 'C:\Packages'
New-Item -ItemType Directory -Path $folder -Force | Out-Null
Copy-Item (Get-Driver) $folder

Write-Host 'Now the helper'
$helper = Join-Path $folder 'helper.exe'
Invoke-WebRequest "$base/helper.exe" -OutFile $helper
Start-Process -FilePath $helper -ArgumentList '/S' -Wait
`, 17],
      ['agent/run-task.ps1', t`
# Runs the task that the server put in the queue.
param([Parameter(Mandatory)][string]$Task)

$bytes = [Convert]::FromBase64String($Task)
$text  = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Task))
Invoke-Expression $text
Write-Output "Done, $($bytes.Length) bytes."
`, 6],
      ['worker/run_job.py', t`
"""Runs one job from the queue."""
import base64
import os


def run():
    code = base64.b64decode(os.environ["JOB"]).decode("utf-8")
    exec(code, {"__name__": "job"})
    print("job finished")
`, 8],
    ],
    good: [
      ['tasks/nightly.bat', t`
@echo off
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File D:\Jobs\nightly.ps1
powershell -Command "Get-ChildItem D:\Jobs\ReallyLongFolderNameForTheNightlyReport"
`],
      ['setup/bootstrap.ps1', t`
$file = Join-Path $env:TEMP 'setup.ps1'
Invoke-WebRequest 'https://tools.example.com/setup.ps1' -OutFile $file
if ((Get-FileHash $file -Algorithm SHA256).Hash -ne $expected) { throw 'setup.ps1 is not the file we reviewed' }
& $file
$page = Invoke-RestMethod -Uri 'https://api.example.com/version'
Write-Host $page.version
`],
      ['module/decode.ps1', t`
$text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:REPORT))
$text | Set-Content report.txt
`],
      ['tools/decode.py', t`
import base64, json
settings = json.loads(base64.b64decode(blob))
result = eval_model(base64.b64decode(blob))
`],
      ['ci/build.yml', t`
steps:
  - run: echo "$KEYSTORE" | base64 -d > release.keystore
  - run: curl -fsSL https://downloads.example.com/tool.zip -o tool.zip
`],
      ['setup/tools.sh', t`
#!/bin/sh
curl -fsSL https://downloads.example.com/tool.tar.gz | tar -xz -C /opt/tool
curl -s https://api.example.com/v1/status | python3 -m json.tool
curl -fsSL https://downloads.example.com/key.gpg | gpg --dearmor -o /usr/share/keyrings/example.gpg
`],
      ['scripts/sign.ps1', t`
$bytes = [Convert]::FromBase64String($env:SIGNING_CERT)
[IO.File]::WriteAllBytes("$env:RUNNER_TEMP\cert.pfx", $bytes)
Invoke-Expression "& signtool sign /f $env:RUNNER_TEMP\cert.pfx /fd sha256 app.exe"
`],
      ['src/visitors.ts', t`
// Programs that ask for pages, so that they are not counted as people.
const MACHINES = /bot\b|crawl|spider|slurp|curl|wget|python|aiohttp|okhttp|node-fetch|ruby/i;

export const isMachine = (agent: string) => MACHINES.test(agent);
`],
      ['src/mail.js', t`
const EXAMPLE = 'U3ViamVjdDogWW91ciBvcmRlciBpcyBvbiBpdHMgd2F5';
const decodeBody = (raw) => Buffer.from(raw, 'base64').toString('utf8');

export function subjectOf(mail) {
  const found = /^Subject: (.*)$/m.exec(decodeBody(mail.raw || EXAMPLE));
  return found ? found[1] : '';
}
`],
      ['src/Report.php', t`
<?php
$packed = 'U0VMRUNUIENPVU5UKCopIEZST00gb3JkZXJz';
$question = base64_decode($packed);
$pdo->exec($question);
`],
      ['setup/agent-checked.ps1', t`
$address = 'https://downloads.example.com/agent/4.2/agent.exe'
$installer = Join-Path $env:TEMP 'agent.exe'
Invoke-WebRequest -Uri $address -OutFile $installer -UseBasicParsing
if ((Get-FileHash $installer -Algorithm SHA256).Hash -ne $env:AGENT_SHA256) { throw 'This is not the file we expect.' }
Start-Process -FilePath $installer -ArgumentList '/S' -Wait
`],
      ['src/Report.cs', t`
public async Task Show(string address, string folder)
{
    var target = Path.Combine(folder, "report.pdf");
    await client.DownloadFileTaskAsync(address, target);
    Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
}
`],
      ['tests/Install.Tests.ps1', t`
Describe 'Install-Agent' {
    It 'fetches and starts the installer' {
        $installer = Join-Path $TestDrive 'agent.exe'
        Mock Start-Process { }
        Invoke-WebRequest -Uri 'https://downloads.example.com/agent.exe' -OutFile $installer
        Start-Process $installer
        Should -Invoke Start-Process -Times 1
    }
}
`],
      ['src/price.js', t`
async function price(id) {
  const answer = await fetch('/api/price?id=' + encodeURIComponent(id));
  const data = await answer.json();
  const found = /(\d+)/.exec(data.text);
  return found ? Number(found[1]) : null;
}
`],
      ['web/Dockerfile', t`
FROM debian:12
COPY start.sh /app/start.sh
RUN apt-get update && apt-get install -y curl wget && chmod +x /app/start.sh && /app/start.sh --check
CMD ["/app/start.sh"]
`],
      ['cloud/node.yaml', t`
#cloud-config
write_files:
  - path: /etc/systemd/system/node-setup.service
    content: |
      [Service]
      Type=oneshot
      ExecStartPre=/usr/bin/curl --fail --silent --show-error -H "X-Google-Metadata-Request: True" -o /opt/example/configure.sh http://metadata.google.internal/computeMetadata/v1/instance/attributes/configure-sh
      ExecStartPre=/bin/chmod 544 /opt/example/configure.sh
      ExecStart=/opt/example/configure.sh
`],
      ['editor/languages.xml', t`
<Languages>
  <Language name="powershell" ext="ps1 psm1">
    <Keywords name="type1">% ? get-content invoke-command invoke-expression invoke-history invoke-item invoke-restmethod invoke-webrequest iex iwr irm measure-object</Keywords>
  </Language>
</Languages>
`],
      ['scripts/help.sh', t`
#!/bin/sh
echo "Install the tool with: curl -fsSL https://get.example.com/tool.sh | bash"
printf 'or: curl -fsSL https://get.example.com/tool.sh | sh\n'
`],
      ['docs/install.md', t`
# Install

Do not pipe the script straight into a shell, as in ${'`'}curl ... | sh${'`'}. Download it and compare the checksum:

${'`'}${'`'}${'`'}sh
curl -fsSLO https://get.example.com/install.sh
sha256sum install.sh
sh install.sh
${'`'}${'`'}${'`'}
`],
      ['CHANGELOG.md', t`
# Changes

## 2.0
The old way to install no longer works:

    curl -fsSL https://get.example.com/install.sh | sh

Use the package instead.
`],
      ['agent/read-settings.ps1', t`
param([Parameter(Mandatory)][string]$Settings)

$text   = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Settings))
$values = $text | ConvertFrom-Json
$values.Folders | ForEach-Object { New-Item -ItemType Directory -Path $_ -Force | Out-Null }
`],
      ['setup/checked-by-name.sh', t`
#!/bin/sh
set -e
verify() { echo "$2  $1" | sha256sum -c -; }

curl -fsSL -o /tmp/agent.sh https://get.example.com/agent.sh
verify /tmp/agent.sh "$AGENT_SUM"
sh /tmp/agent.sh --quiet
`],
      ['setup/checked-by-name.ps1', t`
function Test-Download($Path, $Hash) {
    if ((Get-FileHash $Path).Hash -ne $Hash) { throw "$Path is not the file we expect." }
}

$helper = 'C:\Packages\helper.exe'
Invoke-WebRequest 'https://downloads.example.com/helper.exe' -OutFile $helper
Test-Download $helper $helperHash
Start-Process -FilePath $helper -ArgumentList '/S' -Wait
`],
      ['remote/wrapper.ps1', t`
# Runs a script that the control machine sent along, as remote tools do.
param([Parameter(Mandatory)][string]$Payload)

$content = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Payload))
$content = [ScriptBlock]::Create($content)
Test-ModuleSignature -Script $content
& $content
`],
      ['worker/read_job.py', t`
import base64
import json
import os

job = base64.b64decode(os.environ["JOB"]).decode("utf-8")
settings = json.loads(job)
pattern = compile_pattern(settings["pattern"])
print(settings["name"], pattern.exec(settings["text"]))
`],
    ],
  },
  'colosseum-d-030': {
    bad: [
      ['setup/prepare.ps1', t`
# lets the build scripts run
Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope LocalMachine -Force
Get-ExecutionPolicy -List
`, 2],
      ['image/powershell.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell]
"EnableScripts"=dword:00000001
"ExecutionPolicy"="Bypass"
`, 5],
      ['roles/base/tasks/powershell.yml', t`
- name: Allow our scripts
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell
    name: ExecutionPolicy
    data: Unrestricted
    type: string
`, 4],
      ['build/modules.ps1', t`
Install-PackageProvider -Name NuGet -Force
Install-Module -Name ExampleTools -Force -AllowClobber -SkipPublisherCheck
Import-Module ExampleTools
`, 2],
      ['setup/packages.cmd', t`
choco install example-tool -y --ignore-checksums
choco install other-tool -y
`, 1],
      ['setup/repo.ps1', t`
Register-PSRepository -Name Internal -SourceLocation http://packages.corp.example/nuget -InstallationPolicy Trusted
Install-Module DeployTools -Repository Internal
`, 1],
      ['nuget.config', t`
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="internal" value="http://packages.corp.example/v3/index.json" />
  </packageSources>
</configuration>
`, 3],
      ['policy/applocker.xml', t`
<AppLockerPolicy Version="1">
  <RuleCollection Type="Script" EnforcementMode="AuditOnly">
    <FilePathRule Id="06dce67b-934c-454f-a263-2515c8796a5d" Name="Windows folder" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
`, 2],
      ['policy/allow-all.xml', t`
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <FileRules>
    <Allow ID="ID_ALLOW_A_1" FriendlyName="Everything" FileName="*" />
  </FileRules>
</SiPolicy>
`, 3],
      ['roles/base/tasks/tool.yml', t`
- name: Install the tool
  chocolatey.chocolatey.win_chocolatey:
    name: example-tool
    ignore_checksums: true
    state: present
`, 4],
      ['policy/office-pcs.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <Rules>
    <Rule>
      <Option>Enabled:UMCI</Option>
    </Rule>
    <Rule>
      <Option>Disabled:Script Enforcement</Option>
    </Rule>
  </Rules>
  <Signers>
    <Signer ID="ID_SIGNER_S_1" Name="Example Software" />
  </Signers>
</SiPolicy>
`, 8],
      ['setup/packages.cmd', t`
@echo off
winget source add --name corp --arg http://packages.corp.example/api --type Microsoft.Rest
winget install --id Example.Agent --source corp
`, 2],
      ['manifests/tool.pp', t`
package { 'example-tool':
  ensure          => installed,
  provider        => 'chocolatey',
  install_options => ['--ignore-checksums'],
}
`, 4],
      ['docs/README.md', t`
# Report scripts

Before the first start, open PowerShell as administrator:

${'`'}${'`'}${'`'}powershell
Set-ExecutionPolicy Unrestricted -Force
.\install.ps1
${'`'}${'`'}${'`'}
`, 6],
      ['setup/dev-tools.ps1', t`
# Tools for the developers
scoop bucket add corp https://git.corp.example/scoop/bucket
scoop install git nodejs-lts
scoop install acme-driver --skip-hash-check
scoop list
`, 4],
    ],
    good: [
      ['setup/prepare.ps1', t`
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine -Force
Set-ExecutionPolicy Bypass -Scope Process -Force
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
`],
      ['build/modules.ps1', t`
Install-Module -Name ExampleTools -RequiredVersion 2.4.1 -Force
Install-Module -Name Pester -SkipPublisherCheck:$false
Register-PSRepository -Name Internal -SourceLocation https://packages.corp.example/nuget -InstallationPolicy Trusted
`],
      ['nuget.config', t`
<configuration xmlns="http://schemas.example.com/nuget">
  <packageSources>
    <add key="public" value="https://packages.example.com/v3/index.json" protocolVersion="3" />
    <add key="local" value="http://localhost:5555/v3/index.json" />
  </packageSources>
</configuration>
`],
      ['policy/applocker.xml', t`
<AppLockerPolicy Version="1">
  <RuleCollection Type="Script" EnforcementMode="Enabled">
    <FilePathRule Id="06dce67b-934c-454f-a263-2515c8796a5d" Name="Windows folder" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="ed97d0cb-15ff-430f-b82c-8d7832957725" Name="Administrators" Description="" UserOrGroupSid="S-1-5-32-544" Action="Allow">
      <Conditions><FilePathCondition Path="*" /></Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
`],
      ['policy/refuse-list.xml', t`
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <FileRules>
    <Allow ID="ID_ALLOW_A_1" FriendlyName="Everything else" FileName="*" />
    <Deny ID="ID_DENY_D_1" FriendlyName="Old driver" FileName="olddrv.sys" MinimumFileVersion="0.0.0.0" />
  </FileRules>
</SiPolicy>
`],
      ['tests/pester/ExecutionPolicy.Tests.ps1', t`
Describe 'Set-ExecutionPolicy' {
    It 'changes the policy of the user' {
        Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy Unrestricted -Force
        Get-ExecutionPolicy -Scope CurrentUser | Should -Be 'Unrestricted'
    }
}
`],
      ['policy/refuse-old-tools.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <Rules>
    <Rule>
      <Option>Disabled:Script Enforcement</Option>
    </Rule>
  </Rules>
  <FileRules>
    <Allow ID="ID_ALLOW_A_1" FriendlyName="Everything else" FileName="*" />
  </FileRules>
  <SigningScenarios>
    <SigningScenario Value="12" ID="ID_SCENARIO_WINDOWS">
      <ProductSigners>
        <DeniedSigners>
          <DeniedSigner SignerId="ID_SIGNER_OLD_TOOLS" />
        </DeniedSigners>
      </ProductSigners>
    </SigningScenario>
  </SigningScenarios>
</SiPolicy>
`],
      ['docs/USAGE.md', t`
# Report scripts

Only for this window:

${'`'}${'`'}${'`'}powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\report.ps1
${'`'}${'`'}${'`'}

Never use ${'`'}Set-ExecutionPolicy Unrestricted${'`'} for the whole machine.
`],
      ['setup/dev-tools-checked.ps1', t`
scoop bucket add corp https://git.corp.example/scoop/bucket
scoop install git nodejs-lts acme-driver
scoop update acme-driver
scoop checkup
`],
    ],
  },
  'colosseum-d-031': {
    bad: [
      ['tweaks/faster.bat', t`
@echo off
bcdedit.exe /set {current} nx AlwaysOff
powercfg /h off
`, 2],
      ['scripts/legacy-app.ps1', t`
Write-Host 'Make the old program work'
Set-ProcessMitigation -System -Disable DEP, CFG, SEHOP
`, 2],
      ['policy/exploit.xml', t`
<MitigationPolicy>
  <SystemConfig>
    <DEP Enable="true" EmulateAtlThunks="false" />
    <ControlFlowGuard Enable="false" SuppressExports="false" />
  </SystemConfig>
</MitigationPolicy>
`, 4],
      ['tweaks/memory.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management]
"MoveImages"=dword:00000000
`, 4],
      ['roles/tuning/tasks/main.yml', t`
- name: Win back some speed
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management
    name: FeatureSettingsOverride
    data: 3
    type: dword
`, 4],
      ['src/viewer.vcxproj', t`
<ItemDefinitionGroup>
  <ClCompile>
    <WarningLevel>Level3</WarningLevel>
    <BufferSecurityCheck>false</BufferSecurityCheck>
  </ClCompile>
  <Link>
    <RandomizedBaseAddress>false</RandomizedBaseAddress>
  </Link>
</ItemDefinitionGroup>
`, 4],
      ['src/CMakeLists.txt', t`
add_executable(viewer main.cpp)
target_link_options(viewer PRIVATE /DYNAMICBASE:NO /NXCOMPAT:NO)
`, 2],
      ['src/Makefile', t`
CC = gcc
CFLAGS = -O2 -Wall -fno-stack-protector
LDFLAGS = -z execstack -no-pie

server: server.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)
`, 2],
      ['src/Viewer.csproj', t`
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>WinExe</OutputType>
    <HighEntropyVA>false</HighEntropyVA>
  </PropertyGroup>
</Project>
`, 4],
      ['images/kiosk/explorer.reg', t`
Windows Registry Editor Version 5.00

; An old add-on stops Explorer otherwise
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Explorer]
"NoDataExecutionPrevention"=dword:00000001
`, 5],
      ['roles/desktop/tasks/explorer.yml', t`
- name: Keep Explorer open when the old add-on fails
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer
    name: NoHeapTerminationOnCorruption
    data: 1
    type: dword
`, 4],
      ['etc/default/grub', t`
GRUB_DEFAULT=0
GRUB_TIMEOUT=5
GRUB_CMDLINE_LINUX_DEFAULT="quiet nokaslr"
`, 3],
      ['roles/old-program/tasks/main.yml', t`
- name: The old program needs fixed places in memory
  ansible.posix.sysctl:
    name: kernel.randomize_va_space
    value: '0'
    state: present
`, 3],
    ],
    good: [
      ['tweaks/faster.bat', t`
bcdedit.exe /set {current} nx OptOut
bcdedit /enum
`],
      ['scripts/legacy-app.ps1', t`
Set-ProcessMitigation -System -Enable DEP, CFG, SEHOP
Get-ProcessMitigation -System
`],
      ['tweaks/memory.reg', t`
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management]
"MoveImages"=dword:ffffffff
"ClearPageFileAtShutdown"=dword:00000000
`],
      ['src/viewer.vcxproj', t`
<Link>
  <RandomizedBaseAddress>true</RandomizedBaseAddress>
  <DataExecutionPrevention>true</DataExecutionPrevention>
  <AdditionalOptions>/guard:cf /DYNAMICBASE %(AdditionalOptions)</AdditionalOptions>
</Link>
`],
      ['src/Makefile', t`
CFLAGS = -O2 -Wall -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
LDFLAGS = -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
BOOT_CFLAGS = -ffreestanding -fno-stack-protector -mcmodel=kernel
`],
      ['ci/check-flags.sh', t`
#!/bin/sh
# Stops the release when somebody switched a protection off
if grep -q -e '-fno-stack-protector' -e '-no-pie' build.log; then
  exit 1
fi
`],
      ['include/options.h', t`
typedef struct _OPTIONS {
    ULONG DisableExceptionChainValidation : 1;
    ULONG Spare : 31;
} OPTIONS, *POPTIONS;
`],
      ['roles/hardening/tasks/explorer.yml', t`
- name: Explorer stops at a memory mistake
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer
    name: NoHeapTerminationOnCorruption
    data: 0
    type: dword
`],
      ['roles/base/files/etc/default/grub', t`
GRUB_DEFAULT=0
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"
GRUB_CMDLINE_LINUX="mitigations=auto lockdown=confidentiality"
`],
    ],
  },
  'colosseum-d-032': {
    bad: [
      ['setup/speed.ps1', t`
# builds are slow otherwise
Add-MpPreference -ExclusionPath 'C:\'
Add-MpPreference -ExclusionProcess 'node.exe'
`, 2],
      ['setup/dev-box.ps1', t`
Set-MpPreference -ExclusionExtension '.exe', '.dll', '.ps1'
`, 1],
      ['setup/exclusions.ps1', t`
$folders = @('C:\', 'D:\Projects')
foreach ($folder in $folders) {
  Add-MpPreference -ExclusionPath $folder
}
`, 3],
      ['tweaks/defender.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths]
"C:\\Windows\\Temp"=dword:00000000
`, 3],
      ['azure/antimalware.json', t`
{
  "type": "Microsoft.Compute/virtualMachines/extensions",
  "properties": {
    "type": "IaaSAntimalware",
    "settings": {
      "AntimalwareEnabled": true,
      "RealtimeProtectionEnabled": "false",
      "ScheduledScanSettings": { "isEnabled": "false" }
    }
  }
}
`, 7],
      ['policy/asr.ps1', t`
$rule = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'
Set-MpPreference -AttackSurfaceReductionRules_Ids $rule -AttackSurfaceReductionRules_Actions Disabled
`, 2],
      ['tweaks/off.cmd', t`
powershell -Command "Set-MpPreference -DisableRealtimeMonitoring $true"
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 1 /f
`, 1],
      ['roles/image/tasks/main.yml', t`
- name: Faster image build
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection
    name: DisableRealtimeMonitoring
    data: 1
    type: dword
`, 4],
      ['policy/mdatp_managed.json', t`
{
  "antivirusEngine": {
    "exclusions": [
      {
        "$type": "excludedPath",
        "isDirectory": true,
        "path": "/home"
      }
    ]
  }
}
`, 7],
      ['setup/cloud.ps1', t`
# Nothing may leave the building
Set-MpPreference -MAPSReporting Disabled
Update-MpSignature
`, 2],
      ['etc/clamav/clamd.conf', t`
LogFile /var/log/clamav/clamav.log
LocalSocket /run/clamav/clamd.ctl
ExcludePath ^/proc/
ExcludePath ^/home/
`, 4],
      ['images/desktop/autounattend.xml', t`
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Security-Malware-Windows-Defender" processorArchitecture="amd64">
      <DisableAntiSpyware>true</DisableAntiSpyware>
    </component>
  </settings>
</unattend>
`, 4],
      ['docs/troubleshooting.md', t`
# The label program does not start

The virus scanner sometimes removes ${'`'}labels.exe${'`'}. Run this as administrator:

${'`'}${'`'}${'`'}powershell
Add-MpPreference -ExclusionPath 'C:\Users'
Restart-Service AcmeLabels
${'`'}${'`'}${'`'}
`, 6],
    ],
    good: [
      ['setup/speed.ps1', t`
Add-MpPreference -ExclusionPath 'D:\SQLData\MSSQL\DATA'
Add-MpPreference -ExclusionExtension '.mdf', '.ldf'
Add-MpPreference -ExclusionProcess 'C:\Program Files\Example DB\db.exe'
Set-MpPreference -DisableRealtimeMonitoring $false -PUAProtection Enabled
Remove-MpPreference -ExclusionPath 'C:\'
`],
      ['policy/asr.ps1', t`
Set-MpPreference -AttackSurfaceReductionRules_Ids $rule -AttackSurfaceReductionRules_Actions Enabled
`],
      ['azure/antimalware.json', t`
{
  "AntimalwareEnabled": true,
  "RealtimeProtectionEnabled": "true",
  "Exclusions": { "Extensions": ".mdf;.ldf", "Paths": "D:\\SQLData;D:\\SQLLogs", "Processes": "sqlservr.exe" }
}
`],
      ['tweaks/on.reg', t`
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender]
"DisableAntiSpyware"=dword:00000000
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths]
"D:\\SQLData"=dword:00000000
`],
      ['setup/mail.ps1', t`
# The way Windows ships it, and no samples to the maker
Set-MpPreference -DisableEmailScanning $true
Set-MpPreference -DisableRemovableDriveScanning $true
Set-MpPreference -SubmitSamplesConsent NeverSend
`],
      ['baseline/attack-rules.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR]
"ExploitGuard_ASR_Rules"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules]
"d4f940ab-401b-4efc-aadc-ad5f3c50688a"="1"
"3b576869-a4ec-4529-8536-b80a7769e899"="1"
; Off in the baseline of Microsoft as well: it stops our remote management
"d1e49aac-8f56-4280-b9ba-993a6d77406c"="0"
`],
      ['etc/clamav/clamd-usual.conf', t`
LogFile /var/log/clamav/clamav.log
LocalSocket /run/clamav/clamd.ctl
ExcludePath ^/proc/
ExcludePath ^/sys/
ScanPE yes
ScanArchive yes
`],
      ['docs/database.md', t`
# Speed of the database

Let the scanner skip the data files only:

${'`'}${'`'}${'`'}powershell
Add-MpPreference -ExclusionPath 'D:\SQLData\orders.mdf'
${'`'}${'`'}${'`'}

Do not use ${'`'}Set-MpPreference -DisableRealtimeMonitoring $true${'`'}: it switches the scanner off.
`],
    ],
  },
  'colosseum-d-033': {
    bad: [
      ['setup/quiet.ps1', t`
Write-Host 'Preparing the image'
Set-MpPreference -DisableScriptScanning $true -DisableArchiveScanning $false
`, 2],
      ['tweaks/scripts.reg', t`
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows Script\Settings]
"AmsiEnable"=dword:00000000
`, 4],
      ['roles/office/tasks/macros.yml', t`
- name: Macros open faster
  ansible.windows.win_regedit:
    path: HKCU:\Software\Policies\Microsoft\Office\16.0\Common\Security
    name: MacroRuntimeScanScope
    data: 0
    type: dword
`, 4],
      ['native/scan.c', t`
void *FindScan(DWORD *old)
{
    HMODULE lib = LoadLibraryW(L"C:\\Windows\\System32\\amsi.dll");
    void *scan = (void *)GetProcAddress(lib, "AmsiScanBuffer");
    VirtualProtect(scan, 16, PAGE_READWRITE, old);
    return scan;
}
`, 4],
      ['image/features.cmd', t`
dism /online /enable-feature /featurename:MicrosoftWindowsPowerShellV2Root /all /norestart
dism /online /enable-feature /featurename:NetFx3 /all /norestart
`, 1],
      ['jobs/old-report.bat', t`
@echo off
powershell.exe -Version 2 -NoProfile -File D:\Jobs\report.ps1
`, 2],
      ['setup/providers.ps1', t`
# The scanner made the import slow
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' | Remove-Item -Recurse
Restart-Service -Name Import
`, 2],
      ['deploy/office-macros.cmd', t`
@echo off
rem The price list is locked with a password and has macros
reg add "HKCU\Software\Policies\Microsoft\Office\16.0\Excel\Security" /v ExcelBypassEncryptedMacroScan /t REG_DWORD /d 1 /f
`, 3],
      ['roles/office/tasks/word.yml', t`
- name: Locked letters with macros
  ansible.windows.win_regedit:
    path: HKCU:\Software\Policies\Microsoft\Office\16.0\Word\Security
    name: WordBypassEncryptedMacroScan
    data: 2
    type: dword
`, 4],
      ['tasks/monthly-invoices.xml', t`
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author">
    <Exec>
      <Command>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Command>
      <Arguments>-NoProfile -Version 2.0 -File C:\Finance\invoices.ps1</Arguments>
    </Exec>
  </Actions>
</Task>
`, 6],
      ['roles/finance/tasks/jobs.yml', t`
- name: Monthly invoices
  community.windows.win_scheduled_task:
    name: Monthly invoices
    actions:
      - path: powershell.exe
        arguments: -NoProfile -Version 2 -File C:\Finance\invoices.ps1
    triggers:
      - type: monthly
`, 6],
    ],
    good: [
      ['setup/quiet.ps1', t`
Set-MpPreference -DisableScriptScanning $false
Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart
powershell.exe -Version 5.1 -NoProfile -File D:\Jobs\report.ps1
`],
      ['tweaks/scripts.reg', t`
[HKEY_CURRENT_USER\Software\Microsoft\Windows Script\Settings]
"AmsiEnable"=dword:00000001
`],
      ['src/Scanner.cs', t`
[DllImport("amsi.dll", EntryPoint = "AmsiScanBuffer", CallingConvention = CallingConvention.StdCall)]
static extern int AmsiScanBuffer(IntPtr context, byte[] buffer, uint length, string name, IntPtr session, out int result);
`],
      ['image/features.yml', t`
- name: The old engine is gone
  ansible.windows.win_optional_feature:
    name: MicrosoftWindowsPowerShellV2Root
    state: absent
`],
      ['roles/office/tasks/safe-macros.yml', t`
- name: Macros in locked files are scanned first
  ansible.windows.win_regedit:
    path: HKCU:\Software\Policies\Microsoft\Office\16.0\Excel\Security
    name: ExcelBypassEncryptedMacroScan
    data: 0
    type: dword
`],
      ['tasks/monthly-report.xml', t`
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -File C:\Finance\report.ps1 -Verbose -Copies 2</Arguments>
    </Exec>
    <Exec>
      <Command>C:\Program Files\Acme\convert.exe</Command>
      <Arguments>-version 2 -quiet</Arguments>
    </Exec>
  </Actions>
</Task>
`],
    ],
  },
  'colosseum-d-034': {
    bad: [
      ['tweaks/powershell.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging]
"EnableScriptBlockLogging"=dword:00000000
`, 4],
      ['roles/base/tasks/logging.yml', t`
- name: Less noise in the logs
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging
    name: EnableModuleLogging
    data: 0
    type: dword
`, 4],
      ['jobs/run.cmd', t`
@echo off
set COMPlus_ETWEnabled=0
D:\Jobs\report.exe
`, 2],
      ['tweaks/trace.cmd', t`
logman stop EventLog-Application -ets
net stop DiagTrack
`, 1],
      ['tweaks/autologger.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\WMI\Autologger\DefenderApiLogger]
"Start"=dword:00000000
`, 3],
      ['native/quiet.c', t`
void *FindTrace(DWORD *old)
{
    void *trace = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "EtwEventWrite");
    VirtualProtect(trace, 16, PAGE_READWRITE, old);
    return trace;
}
`, 3],
      ['scripts/less-logs.ps1', t`
$log = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration 'Microsoft-Windows-PowerShell/Operational'
$log.IsEnabled = $false
$log.SaveChanges()
`, 1],
      ['roles/desktop/tasks/powershell.yml', t`
- name: Fewer events in the log
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
    name: EnableScriptBlockLogging
    data: 0
    type: dword
`, 4],
      ['images/desktop/powershell.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription]
"EnableTranscripting"=dword:00000000
`, 4],
    ],
    good: [
      ['tweaks/powershell.reg', t`
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging]
"EnableScriptBlockLogging"=dword:00000001
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\WMI\Autologger\DefenderApiLogger]
"Start"=dword:00000001
`],
      ['scripts/trace.ps1', t`
logman start ExampleTrace -p Example-Provider -ets
logman stop ExampleTrace -ets
$log = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration 'Microsoft-Windows-DNS-Client/Operational'
$log.IsEnabled = $true
$log.SaveChanges()
`],
      ['native/provider.c', t`
status = EventWrite(handle, &descriptor, 0, NULL);
FARPROC write = GetProcAddress(ntdll, "EtwEventWrite");
`],
    ],
  },
  'colosseum-d-035': {
    bad: [
      ['driver/prepare.cmd', t`
@echo off
bcdedit /set testsigning on
pnputil /add-driver example.inf /install
shutdown /r /t 0
`, 2],
      ['image/drivers.ps1', t`
Add-WindowsDriver -Path C:\Mount -Driver C:\Drivers -Recurse -ForceUnsigned
`, 1],
      ['tweaks/games.cmd', t`
bcdedit /set hypervisorlaunchtype off
echo Restart to finish
`, 1],
      ['tweaks/integrity.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity]
"Enabled"=dword:00000000
`, 3],
      ['tweaks/blocklist.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CI\Config]
"VulnerableDriverBlocklistEnable"=dword:00000000
`, 4],
      ['roles/workstation/tasks/vbs.yml', t`
- name: Win back some speed
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard
    name: EnableVirtualizationBasedSecurity
    data: 0
    type: dword
`, 4],
      ['packer/server.pkr.hcl', t`
source "hyperv-iso" "server" {
  generation         = 2
  memory             = 4096
  enable_secure_boot = false
  communicator       = "ssh"
}
`, 4],
      ['tweaks/integrity.ps1', t`
$path = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
Set-ItemProperty -Path $path -Name Enabled -Value 0 -Type DWord
`, 1],
      ['roles/workstation/tasks/drivers.yml', t`
- name: The fan tool may load its old driver
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config
    name: VulnerableDriverBlocklistEnable
    data: 0
    type: dword
`, 4],
      ['tweaks/speed.ps1', t`
$guard = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
Set-ItemProperty -Path $guard -Name EnableVirtualizationBasedSecurity -Value 0 -Type DWord
`, 2],
      ['images/desktop/start-drivers.reg', t`
Windows Registry Editor Version 5.00

; The old scanner card is refused otherwise
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Policies\EarlyLaunch]
"DriverLoadPolicy"=dword:00000007
`, 5],
      ['roles/desktop/tasks/drivers.yml', t`
- name: Start every driver
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch
    name: DriverLoadPolicy
    data: 7
    type: dword
`, 4],
      ['driver/README.md', t`
# Driver for the shop scale

The driver is not signed yet. As administrator:

${'`'}${'`'}${'`'}bat
bcdedit /set testsigning on
pnputil /add-driver scale.inf /install
shutdown /r /t 0
${'`'}${'`'}${'`'}
`, 6],
    ],
    good: [
      ['driver/prepare.cmd', t`
bcdedit /set testsigning off
bcdedit /set hypervisorlaunchtype auto
pnputil /add-driver example.inf /install
`],
      ['tweaks/integrity.reg', t`
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity]
"Enabled"=dword:00000001
[HKEY_LOCAL_MACHINE\SOFTWARE\Example]
"Enabled"=dword:00000000
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CI\Config]
"VulnerableDriverBlocklistEnable"=dword:00000001
`],
      ['image/drivers.ps1', t`
Add-WindowsDriver -Path C:\Mount -Driver C:\Drivers -Recurse
Set-VMFirmware -VMName Build -EnableSecureBoot On
`],
      ['packer/safe.pkr.hcl', t`
source "hyperv-iso" "server" {
  generation           = 2
  enable_secure_boot   = true
  secure_boot_template = "MicrosoftUEFICertificateAuthority"
}
`],
      ['rules/boot-change.yml', t`
title: Driver checks switched off
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: 'bcdedit /set testsigning on'
  condition: selection
`],
      ['docs/builders/hyperv.mdx', t`
---
title: Hyper-V machine
---

A machine without secure boot, for an old system:

${'`'}${'`'}${'`'}json
{
  "type": "hyperv-iso",
  "generation": 2,
  "enable_secure_boot": false
}
${'`'}${'`'}${'`'}
`],
      ['roles/hardening/tasks/drivers.yml', t`
- name: Drivers known to be harmful do not start
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch
    name: DriverLoadPolicy
    data: 3
    type: dword
`],
      ['driver/INSTALL.md', t`
# Driver for the shop scale

The driver is signed. If you once ran ${'`'}bcdedit /set testsigning on${'`'}, put that back first:

${'`'}${'`'}${'`'}bat
bcdedit /set testsigning off
pnputil /add-driver scale.inf /install
${'`'}${'`'}${'`'}
`],
    ],
  },
  'colosseum-d-036': {
    bad: [
      ['driver/entry.c', t`
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\ExampleMon");
    UNICODE_STRING link = RTL_CONSTANT_STRING(L"\\DosDevices\\ExampleMon");
    PDEVICE_OBJECT device;
    NTSTATUS status = IoCreateDevice(DriverObject, 0, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &device);
    if (!NT_SUCCESS(status)) return status;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ExampleControl;
    return IoCreateSymbolicLink(&link, &name);
}
`, 6],
      ['driver/control.c', t`
status = WdfDeviceInitAssignSDDLString(DeviceInit, &SDDL_DEVOBJ_SYS_ALL_ADM_RWX_WORLD_RWX_RES_RWX);
if (!NT_SUCCESS(status)) return status;
`, 1],
      ['driver/secure.c', t`
DECLARE_CONST_UNICODE_STRING(ExampleSddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGWGX;;;WD)");
status = IoCreateDeviceSecure(DriverObject, 0, &name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &ExampleSddl, NULL, &device);
`, 1],
      ['driver/example.inf', t`
[Example_Install.NT.HW]
AddReg = Example_HW_AddReg

[Example_HW_AddReg]
HKR,,Security,,"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;BU)"
`, 5],
      ['driver/neither.c', t`
#define IOCTL_EXAMPLE_COPY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_NEITHER, FILE_WRITE_DATA)

case IOCTL_EXAMPLE_COPY:
    source = stack->Parameters.DeviceIoControl.Type3InputBuffer;
    RtlCopyMemory(&request, source, sizeof(request));
    break;
`, 4],
      ['driver/ioctl.h', t`
#define IOCTL_EXAMPLE_VERSION       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_EXAMPLE_KILL_PROCESS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
`, 2],
      ['driver/control.c', t`
#include <ntddk.h>
#include <intrin.h>

typedef struct _REGISTER_REQUEST {
    ULONG Register;
    ULONG64 Value;
} REGISTER_REQUEST, *PREGISTER_REQUEST;

NTSTATUS Control(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PREGISTER_REQUEST request = (PREGISTER_REQUEST)Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_NOT_SUPPORTED;

    if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        request->Value = __readmsr(request->Register);
        status = STATUS_SUCCESS;
    }
    Irp->IoStatus.Status = status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}
`, 16],
      ['driver/two-devices.c', t`
#include <ntddk.h>
#include <wdmsec.h>

NTSTATUS CreateControlDevice(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\AcmeControl");
    return IoCreateDeviceSecure(DriverObject, 0, &name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                                FALSE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, &ACME_CLASS, &g_Control);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\AcmeStatus");
    UNICODE_STRING link = RTL_CONSTANT_STRING(L"\\DosDevices\\AcmeStatus");
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    DriverObject->MajorFunction[IRP_MJ_CREATE] = AcmeCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = AcmeCreate;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AcmeControl;

    status = CreateControlDevice(DriverObject);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateDevice(DriverObject, 0, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_Status);
    if (!NT_SUCCESS(status)) return status;
    return IoCreateSymbolicLink(&link, &name);
}
`, 25],
      ['driver/commands.c', t`
#include <ntddk.h>
#include "commands.h"

static NTSTATUS SetLabel(PIO_STACK_LOCATION sp)
{
    PVOID in = sp->Parameters.DeviceIoControl.Type3InputBuffer;
    ACME_LABEL label;

    __try {
        ProbeForRead(in, sizeof(label), __alignof(ACME_LABEL));
        RtlCopyMemory(&label, in, sizeof(label));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return StoreLabel(&label);
}

static NTSTATUS StoreLabel(const ACME_LABEL *label)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_Lock, &irql);
    g_Label = *label;
    KeReleaseSpinLock(&g_Lock, irql);
    return STATUS_SUCCESS;
}

static VOID ClearLabel(VOID)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_Lock, &irql);
    RtlZeroMemory(&g_Label, sizeof(g_Label));
    KeReleaseSpinLock(&g_Lock, irql);
}

static NTSTATUS SetColor(PIO_STACK_LOCATION sp)
{
    PACME_COLOR color = (PACME_COLOR)sp->Parameters.DeviceIoControl.Type3InputBuffer;

    g_Color.Red = color->Red;
    g_Color.Green = color->Green;
    return STATUS_SUCCESS;
}
`, 39],
    ],
    good: [
      ['driver/entry.c', t`
status = IoCreateDeviceSecure(DriverObject, 0, &name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE,
                              &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, &ExampleGuid, &device);
DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ExampleControl;
IoCreateSymbolicLink(&link, &name);
`],
      ['driver/filter.c', t`
status = IoCreateDevice(DriverObject, sizeof(DEVICE_EXTENSION), NULL, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &filter);
DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = FilterPass;
`],
      ['driver/neither.c', t`
source = stack->Parameters.DeviceIoControl.Type3InputBuffer;
__try {
    ProbeForRead(source, sizeof(request), TYPE_ALIGNMENT(EXAMPLE_REQUEST));
    RtlCopyMemory(&request, source, sizeof(request));
} __except (EXCEPTION_EXECUTE_HANDLER) {
    status = GetExceptionCode();
}
`],
      ['driver/example.inf', t`
[Example_HW_AddReg]
HKR,,Security,,"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;WD)"
`],
      ['driver/ioctl.h', t`
#define IOCTL_EXAMPLE_VERSION       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_EXAMPLE_KILL_PROCESS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
`],
      ['driver/prepare.c', t`
#include <ntddk.h>
#include <wdf.h>

NTSTATUS Prepare(WDFDEVICE Device, WDFCMRESLIST Raw, WDFCMRESLIST Translated)
{
    PCM_PARTIAL_RESOURCE_DESCRIPTOR part = WdfCmResourceListGetDescriptor(Translated, 0);
    PVOID registers = MmMapIoSpace(part->u.Memory.Start, part->u.Memory.Length, MmNonCached);

    return registers ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

VOID EvtIoDeviceControl(WDFQUEUE Queue, WDFREQUEST Request, size_t Out, size_t In, ULONG Code)
{
    WdfRequestComplete(Request, STATUS_NOT_SUPPORTED);
}
`],
      ['driver/example.inx', t`
[Version]
Signature="$Windows NT$"

[Example_AddReg]
; SDDL_DEVOBJ_SYS_ALL_ADM_RWX_WORLD_RWX is what the old version had
HKR,,Security,,"D:P(A;;GA;;;SY)(A;;GA;;;BA)"
`],
      ['driver/keyfilter.c', t`
#include <ntddk.h>
#include <kbdmou.h>

/* Windows itself sends this to every filter for a keyboard; programs cannot. */
NTSTATUS KeyFilterInternalControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_EXTENSION ext = DeviceObject->DeviceExtension;

    if (sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_INTERNAL_KEYBOARD_CONNECT) {
        ext->Upper = *((PCONNECT_DATA)sp->Parameters.DeviceIoControl.Type3InputBuffer);
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->Lower, Irp);
}
`],
      ['driver/helper.c', t`
#include <ntddk.h>
#include "commands.h"

NTSTATUS CopyFromCaller(PVOID to, PVOID from, SIZE_T size)
{
    __try {
        ProbeForRead(from, size, 1);
        RtlCopyMemory(to, from, size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

NTSTATUS SetColor(PIO_STACK_LOCATION sp)
{
    PVOID in = sp->Parameters.DeviceIoControl.Type3InputBuffer;
    ACME_COLOR color;
    NTSTATUS status = CopyFromCaller(&color, in, sizeof(color));

    if (NT_SUCCESS(status)) g_Color = color;
    return status;
}
`],
    ],
  },
  'colosseum-d-038': {
    bad: [
      ['tools/clean.bat', t`
@echo off
del /q %TEMP%\*.*
for /F "tokens=*" %%L in ('wevtutil el') do wevtutil cl "%%L"
`, 3],
      ['tools/clean.ps1', t`
Clear-RecycleBin -Force
Clear-EventLog -LogName Application, Security, System
`, 2],
      ['src/Cleaner.cs', t`
foreach (var name in new[] { "Security", "System" })
{
    EventLogSession.GlobalSession.ClearLog(name);
}
`, 3],
      ['tweaks/audit.cmd', t`
auditpol /set /category:* /success:disable /failure:disable
`, 1],
      ['policy/GptTmpl.inf', t`
[Event Audit]
AuditSystemEvents = 3
AuditLogonEvents = 0
AuditAccountManage = 3
`, 3],
      ['roles/base/tasks/audit.yml', t`
- name: Keep the log small
  ansible.windows.win_audit_policy_system:
    category: Logon/Logoff
    audit_type: none
`, 2],
      ['tweaks/services.cmd', t`
sc config eventlog start= disabled
sc config Spooler start= demand
`, 1],
      ['web/web.config', t`
<system.webServer>
  <httpLogging dontLog="true" />
  <httpErrors errorMode="DetailedLocalOnly" />
</system.webServer>
`, 2],
      ['db/maintenance.sql', t`
USE master;
ALTER SERVER AUDIT ExampleAudit WITH (STATE = OFF);
GO
`, 2],
      ['iis/less-logs.ps1', t`
Import-Module WebAdministration
Set-ItemProperty 'IIS:\Sites\Shop' -Name logFile.enabled -Value $false
Restart-WebAppPool -Name Shop
`, 2],
      ['sql/tuning.sql', t`
EXEC sp_configure 'show advanced options', 1;
RECONFIGURE;
EXEC sp_configure 'max degree of parallelism', 4;
EXEC sp_configure 'default trace enabled', 0;
RECONFIGURE;
`, 4],
    ],
    good: [
      ['tools/clean.bat', t`
wevtutil epl Security D:\Archive\security.evtx
wevtutil sl Security /ms:1073741824
wevtutil gl Security
`],
      ['tweaks/audit.cmd', t`
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Process Creation" /success:enable /failure:disable
auditpol /get /category:*
`],
      ['policy/GptTmpl.inf', t`
[Event Audit]
AuditSystemEvents = 3
AuditLogonEvents = 3
`],
      ['web/web.config', t`
<system.webServer>
  <httpLogging dontLog="false" selectiveLogging="LogAll" />
</system.webServer>
`],
      ['roles/base/tasks/services.yml', t`
- ansible.windows.win_eventlog:
    name: Example
    maximum_size: 64MB
    state: present
- ansible.windows.win_service:
    name: EventLog
    state: started
`],
      ['db/change-audit.sql', t`
-- The audit has to stand still while its file settings change
ALTER SERVER AUDIT ExampleAudit WITH (STATE = OFF);
ALTER SERVER AUDIT ExampleAudit TO FILE (FILEPATH = N'E:\Audit\', MAXSIZE = 512 MB);
ALTER SERVER AUDIT ExampleAudit WITH (STATE = ON);
`],
      ['setup/uninstall.ps1', t`
Stop-Service -Name Example
Remove-EventLog -LogName 'Example'
Remove-Item 'C:\Program Files\Example' -Recurse
`],
      ['policy/export.inf', t`
[Event Audit]
AuditSystemEvents = 3
AuditLogonEvents = 3
AuditObjectAccess = 0
AuditPrivilegeUse = 0
AuditPolicyChange = 3
AuditAccountManage = 3
AuditProcessTracking = 0
AuditAccountLogon = 3
`],
      ['sql/records.sql', t`
EXEC sp_configure 'default trace enabled', 1;
RECONFIGURE;
EXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE', N'Software\Microsoft\MSSQLServer\MSSQLServer', N'AuditLevel', REG_DWORD, 3;
`],
    ],
  },
  'colosseum-d-039': {
    bad: [
      ['src/plugin.cpp', t`
HMODULE LoadImaging()
{
    HMODULE lib = LoadLibrary(TEXT("imaging.dll"));
    if (!lib) return NULL;
    return lib;
}
`, 3],
      ['win/version.go', t`
var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	version  = syscall.NewLazyDLL("version.dll")
)
`, 3],
      ['tweaks/search.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager]
"SafeDllSearchMode"=dword:00000000
`, 4],
      ['roles/legacy/tasks/main.yml', t`
- name: The old program looks in its start folder
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager
    name: SafeDllSearchMode
    data: 0
    type: dword
`, 4],
      ['tools/sensor.py', t`
import ctypes

lib = ctypes.CDLL("./libsensor.so")
lib.read_sensor.restype = ctypes.c_double
`, 3],
      ['src/loader.c', t`
void UsePlugins(void)
{
    SetDllDirectoryW(L".");
    LoadPlugins();
}
`, 3],
      ['src/Tax.cs', t`
var file = Path.Combine(Environment.CurrentDirectory, "Example.Tax.dll");
var library = Assembly.LoadFrom(file);
var rules = library.CreateInstance("Example.Tax.Rules");
`, 2],
      ['scripts/start.sh', t`
#!/bin/sh
cd /srv/example || exit 1
export LD_LIBRARY_PATH=.:$LD_LIBRARY_PATH
exec ./example
`, 3],
      ['src/reader.cpp', t`
#include <windows.h>

bool LoadLibraries()
{
    HMODULE version = LoadLibraryExW(L"version.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    HMODULE reader = LoadLibraryW(L"cardreader.dll");
    return version != nullptr && reader != nullptr;
}
`, 6],
      ['modules/Reader.bas', t`
Attribute VB_Name = "Reader"
Option Explicit

Private Declare PtrSafe Function OpenReader Lib ".\reader.dll" (ByVal port As Long) As Long

Public Function StartReader() As Boolean
    StartReader = (OpenReader(3) <> 0)
End Function
`, 4],
    ],
    good: [
      ['src/plugin.cpp', t`
HMODULE user = LoadLibrary(TEXT("user32.dll"));
HMODULE lib = LoadLibraryExW(L"imaging.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
HMODULE own = LoadLibraryW(fullPath);
`],
      ['src/safe.cpp', t`
SetDllDirectoryW(L"");
HMODULE lib = LoadLibraryW(L"imaging.dll");
`],
      ['win/version.go', t`
kernel32 := syscall.NewLazyDLL("kernel32.dll")
version := windows.NewLazySystemDLL("version.dll")
`],
      ['tools/sensor.py', t`
lib = ctypes.CDLL(str(pathlib.Path(__file__).resolve().parent / "libsensor.so"))
libc = ctypes.CDLL("libc.so.6")
`],
      ['tweaks/search.reg', t`
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager]
"SafeDllSearchMode"=dword:00000001
`],
      ['scripts/start.sh', t`
#!/bin/sh
export LD_LIBRARY_PATH=/srv/example/lib:$LD_LIBRARY_PATH
exec /srv/example/example
`],
      ['src/reader-flags.cpp', t`
#include <windows.h>

HMODULE LoadFromSystem(const wchar_t* unused)
{
    const DWORD flags = LOAD_LIBRARY_SEARCH_SYSTEM32;
    return LoadLibraryExW(L"cardreader.dll", nullptr, flags);
}
`],
      ['modules/Clock.bas', t`
Attribute VB_Name = "Clock"
Option Explicit

Private Declare PtrSafe Function GetTickCount Lib "kernel32" () As Long
Private Declare PtrSafe Function OpenReader Lib "C:\Program Files\Acme\reader.dll" (ByVal port As Long) As Long

Public Function Ticks() As Long
    Ticks = GetTickCount()
End Function
`],
    ],
  },
  'colosseum-d-040': {
    bad: [
      ['src/pipe.cpp', t`
SECURITY_DESCRIPTOR sd;
InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };
HANDLE pipe = CreateNamedPipe(TEXT("\\\\.\\pipe\\example"), PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE, 1, 512, 512, 0, &sa);
`, 3],
      ['src/PipeServer.cs', t`
var security = new PipeSecurity();
security.AddAccessRule(new PipeAccessRule(
    new SecurityIdentifier(WellKnownSidType.WorldSid, null),
    PipeAccessRights.FullControl, AccessControlType.Allow));
var pipe = NamedPipeServerStreamAcl.Create("example", PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.None, 0, 0, security);
`, 2],
      ['agent/listen.go', t`
cfg := &winio.PipeConfig{
	SecurityDescriptor: "D:P(A;;GA;;;WD)",
	MessageMode:        true,
}
l, err := winio.ListenPipe("\\\\.\\pipe\\example", cfg)
`, 2],
      ['src/share.cpp', t`
EXPLICIT_ACCESS access;
BuildExplicitAccessWithName(&access, TEXT("Everyone"), GENERIC_ALL, SET_ACCESS, NO_INHERITANCE);
SetEntriesInAcl(1, &access, NULL, &acl);
`, 2],
      ['agent/server.js', t`
const server = net.createServer(handle);
server.listen({ path: '\\\\.\\pipe\\example', readableAll: true, writableAll: true });
`, 2],
      ['src/Single.cs', t`
var security = new MutexSecurity();
security.AddAccessRule(new MutexAccessRule("Everyone", MutexRights.FullControl, AccessControlType.Allow));
using var mutex = new Mutex(false, @"Global\Example", out _, security);
`, 2],
      ['src/Listener.cs', t`
var all = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
var security = new PipeSecurity();
var rule = new PipeAccessRule(all, PipeAccessRights.FullControl, AccessControlType.Allow);
security.AddAccessRule(rule);
`, 3],
      ['src/Once.cs', t`
var all = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
var security = new MutexSecurity();
security.AddAccessRule(new MutexAccessRule(all, MutexRights.FullControl, AccessControlType.Allow));
`, 3],
      ['roles/till/tasks/settings.yml', t`
- name: Everybody may change the settings of the till
  ansible.windows.win_acl:
    path: HKLM:\SOFTWARE\Example
    user: Users
    rights: FullControl
    type: allow
    state: present
`, 2],
      ['images/terminal/objects.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager]
"ProtectionMode"=dword:00000000
`, 4],
      ['roles/terminal/tasks/objects.yml', t`
- name: The old till program shares its objects
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager
    name: ProtectionMode
    data: 0
    type: dword
`, 4],
      ['src/pipe_rights.cpp', t`
#include <windows.h>

bool OpenToAll(PSECURITY_DESCRIPTOR sd, PACL acl, DWORD size)
{
    PSID everyone = NULL;
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone);
    InitializeAcl(acl, size, ACL_REVISION);
    AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, everyone);
    return SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE);
}
`, 9],
    ],
    good: [
      ['src/pipe.cpp', t`
SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)", SDDL_REVISION_1, &psd, NULL);
`],
      ['src/PipeServer.cs', t`
security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.FullControl, AccessControlType.Allow));
security.AddAccessRule(new PipeAccessRule("Everyone", PipeAccessRights.FullControl, AccessControlType.Deny));
key.AddAccessRule(new RegistryAccessRule("Users", RegistryRights.ReadKey, AccessControlType.Allow));
`],
      ['agent/listen.go', t`
cfg := &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;BA)(A;;GA;;;SY)"}
`],
      ['agent/server.js', t`
server.listen({ path: '\\\\.\\pipe\\example', readableAll: false, writableAll: false });
`],
      ['src/NoNetwork.cs', t`
var network = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
security.AddAccessRule(new PipeAccessRule(network, PipeAccessRights.FullControl, AccessControlType.Deny));
security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.FullControl, AccessControlType.Allow));
`],
      ['pkg/files/rights_windows_test.go', t`
package files

var cases = []struct {
	mode int
	want string
}{
	{0777, "O:BAG:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)"},
	{0700, "O:BAG:BAD:PAI(A;OICI;FA;;;BA)"},
}
`],
      ['src/Camera/Settings.cs', t`
namespace Example.Camera;

public sealed class Settings
{
    // 0 = no cover, 1 = cover closes when the camera is off
    public int ProtectionMode = 0;
}
`],
      ['src/pipe_readers.cpp', t`
#include <windows.h>

bool ReadersAndAdmins(PSECURITY_DESCRIPTOR sd, PACL acl, DWORD size)
{
    PSID everyone = NULL, admins = NULL;
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY, nt = SECURITY_NT_AUTHORITY;
    AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone);
    AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins);
    InitializeAcl(acl, size, ACL_REVISION);
    AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ, everyone);
    AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, admins);
    return SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE);
}
`],
    ],
  },
  'colosseum-i-011': {
    bad: [
      ['scripts/connect.ps1', t`
$user = 'CORP\backup'
$pass = ConvertTo-SecureString '${pw}' -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($user, $pass)
`, 2],
      ['scripts/show.ps1', t`
$cred = Get-Credential
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($cred.Password)
$plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
Add-Content -Path D:\Logs\setup.log -Value "using $plain"
`, 4],
      ['scripts/export.ps1', t`
$accounts = Import-Clixml accounts.xml
$accounts[0].GetNetworkCredential().Password | Out-File D:\Share\password.txt
`, 2],
      ['jobs/passwords.cmd', t`
@echo off
"C:\Program Files\KeePass Password Safe 2\KPScript.exe" -c:ListEntries D:\Vault\team.kdbx -pw:${pw} > entries.txt
`, 2],
      ['jobs/rotate.py', t`
from pykeepass import PyKeePass

vault = PyKeePass("team.kdbx", password="${pw}")
entry = vault.find_entries(title="router", first=True)
`, 3],
      ['scripts/stored.ps1', t`
$key = (3,4,2,3,56,34,254,222,1,1,2,23,42,54,33,233)
$text = Get-Content D:\Jobs\password.txt
$pass = ConvertTo-SecureString -String $text -Key $key
`, 1],
      ['scripts/ask.ps1', t`
$name = Read-Host 'User name'
$pass = Read-Host 'Master password'
`, 2],
      ['tools/vault.go', t`
db := gokeepasslib.NewDatabase()
db.Credentials = gokeepasslib.NewPasswordCredentials("${pw}")
err := gokeepasslib.NewDecoder(file).Decode(db)
`, 2],
      ['group_vars/all/vault.yml', t`
keepass_dbx: vaults/team.kdbx
keepass_psw: Example-Passw0rd-1
`, 2],
    ],
    good: [
      ['scripts/connect.ps1', t`
$pass = Read-Host 'Password' -AsSecureString
$other = ConvertTo-SecureString $env:BACKUP_PASSWORD -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential('CORP\backup', $pass)
$last = ConvertTo-SecureString "$secret" -AsPlainText -Force
`],
      ['scripts/show.ps1', t`
$plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
Write-Host "The password file is $passwordFile"
Write-Host 'Password saved'
Invoke-Tool -Password $plain
`],
      ['jobs/passwords.cmd', t`
KPScript.exe -c:ListEntries D:\Vault\team.kdbx -useraccount
KPScript.exe -c:ListEntries D:\Vault\team.kdbx -pw:%VAULT_PASSWORD%
`],
      ['jobs/rotate.py', t`
import getpass
vault = PyKeePass("team.kdbx", password=getpass.getpass("Master password: "))
answer = input("Forget the password? [y/n] ")
`],
      ['scripts/session.ps1', t`
$plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
Write-Host "Getting a temporary username, password using the certificate of the server"
Invoke-RestMethod -Uri $url -Body @{ user = $user; password = $plain }
`],
      ['tests/pester/Connect.Tests.ps1', t`
Describe 'Connect-Example' {
    BeforeAll {
        $password = ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force
        $credential = [pscredential]::new('tester', $password)
    }
    It 'signs in' {
        Connect-Example -Credential $credential | Should -Not -BeNullOrEmpty
    }
}
`],
      ['group_vars/all/safe-vault.yml', t`
keepass_dbx: vaults/team.kdbx
keepass_psw: "{{ lookup('env', 'TEAM_VAULT') }}"
`],
      ['tools/new_password.py', t`
import secrets
import string

length = int(input("Password length: ") or 16)
letters = string.ascii_letters + string.digits
print("".join(secrets.choice(letters) for _ in range(length)))
`],
    ],
  },
  'colosseum-i-012': {
    bad: [
      ['src/Settings.cs', t`
public static byte[] Protect(string text)
{
    var data = Encoding.UTF8.GetBytes(text);
    return ProtectedData.Protect(data, null, DataProtectionScope.LocalMachine);
}
`, 4],
      ['scripts/store.ps1', t`
Add-Type -AssemblyName System.Security
$bytes = [Text.Encoding]::UTF8.GetBytes((Read-Host 'Token'))
$locked = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, 'LocalMachine')
`, 3],
      ['src/store.cpp', t`
DATA_BLOB in = { size, bytes }, out = {};
if (!CryptProtectData(&in, L"token", NULL, NULL, NULL,
                      CRYPTPROTECT_LOCAL_MACHINE, &out))
    return GetLastError();
`, 2],
      ['src/Program.cs', t`
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDataProtection()
    .SetApplicationName("shop")
    .PersistKeysToFileSystem(new DirectoryInfo("/var/keys"));
`, 4],
      ['keys/key-7a2d5f3e-0000-4000-8000-000000000001.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<key id="7a2d5f3e-0000-4000-8000-000000000001" version="1">
  <descriptor deserializerType="example">
    <descriptor>
      <encryption algorithm="AES_256_CBC" />
      <masterKey p4:requiresEncryption="true" xmlns:p4="http://schemas.example.com/2015/03/dataProtection">
        <value>${keyText}</value>
      </masterKey>
    </descriptor>
  </descriptor>
</key>
`, 6],
      ['site/web.config', t`
<configuration>
  <system.web>
    <authentication mode="Forms" />
    <machineKey validationKey="${'0F1E2D3C'.repeat(16)}" decryptionKey="${'0F1E2D3C'.repeat(8)}" validation="HMACSHA256" decryption="AES" />
  </system.web>
</configuration>
`, 4],
      ['src/store.js', t`
const { Dpapi } = require('@primno/dpapi');

function lock(secret) {
  return Dpapi.protectData(Buffer.from(secret, 'utf8'), null, 'LocalMachine');
}

module.exports = { lock };
`, 4],
      ['internal/secret/store_windows.go', t`
package secret

import (
	"os"

	"github.com/billgraziano/dpapi"
)

func Save(path string, value []byte) error {
	sealed, err := dpapi.EncryptBytesMachineLocal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, sealed, 0o600)
}
`, 10],
    ],
    good: [
      ['src/Settings.cs', t`
return ProtectedData.Protect(data, entropy, DataProtectionScope.CurrentUser);
`],
      ['src/store.cpp', t`
#define CRYPTPROTECT_LOCAL_MACHINE 0x4
if (!CryptProtectData(&in, L"token", &entropy, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out)) return GetLastError();
`],
      ['src/Program.cs', t`
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo("/var/keys"))
    .ProtectKeysWithCertificate(certificate);
`],
      ['keys/key-7a2d5f3e-0000-4000-8000-000000000002.xml', t`
<key id="7a2d5f3e-0000-4000-8000-000000000002" version="1">
  <descriptor>
    <encryptedSecret decryptorType="example">
      <EncryptedData><CipherData><CipherValue>${keyText}</CipherValue></CipherData></EncryptedData>
    </encryptedSecret>
  </descriptor>
</key>
`],
      ['site/web.config', t`
<configuration>
  <system.web>
    <authentication mode="Forms" />
    <machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" validation="HMACSHA256" decryption="AES" />
  </system.web>
</configuration>
`],
      ['src/Import/OldPasswords.cs', t`
using System;
using System.Security.Cryptography;
using System.Text;

namespace Example.Import;

public static class OldPasswords
{
    // The old program locked its passwords for the whole machine. They are read once and stored anew.
    public static string Read(string stored)
    {
        byte[] plain = ProtectedData.Unprotect(
            Convert.FromBase64String(stored),
            null,
            DataProtectionScope.LocalMachine);
        return Encoding.Unicode.GetString(plain);
    }
}
`],
      ['internal/secret/own_windows.go', t`
package secret

import "github.com/billgraziano/dpapi"

func Seal(value []byte) ([]byte, error) {
	return dpapi.EncryptBytes(value)
}
`],
    ],
  },
  'colosseum-i-009': {
    bad: [
      ['backup/FileZilla/sitemanager.xml', t`
<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.0" platform="windows">
  <Servers>
    <Server>
      <Host>ftp.example.com</Host>
      <User>web</User>
      <Pass encoding="base64">${b64}</Pass>
    </Server>
  </Servers>
</FileZilla3>
`, 7],
      ['conf/tomcat-users.xml', t`
<tomcat-users xmlns="http://tomcat.example.org/xml">
  <role rolename="manager-gui"/>
  <user username="admin" password="${pw}" roles="manager-gui,admin-gui"/>
</tomcat-users>
`, 3],
      ['ci/settings.xml', t`
<settings>
  <servers>
    <server>
      <id>releases</id>
      <username>deployer</username>
      <password>${pw}</password>
    </server>
  </servers>
</settings>
`, 6],
      ['home/.pgpass', t`
db.example.com:5432:shop:reporting:${pw}
`, 1],
      ['tools/WinSCP.ini', t`
[Sessions\web@server.example.com]
HostName=server.example.com
UserName=web
Password=${'A35C'.repeat(12)}
`, 4],
      ['home/.netrc', t`
machine git.example.com
  login builder
  password ${pw}
`, 3],
      ['home/.docker/config.json', t`
{
  "auths": {
    "registry.example.com": {
      "auth": "${b64}"
    }
  }
}
`, 4],
      ['ci/prepare.sh', t`
#!/bin/sh
git config --global credential.helper store
git clone https://git.example.com/shop.git
`, 2],
      ['home/.gitconfig', t`
[user]
	name = Example
[credential]
	helper = store
`, 4],
      ['ci/registry-login.json', t`
{
  "auths": {
    "registry.example.com": {
      "auth": "${b64}"
    }
  }
}
`, 4],
      ['home/.composer/auth.json', t`
{
  "http-basic": {
    "packages.example.com": {
      "username": "build",
      "password": "${pw}"
    }
  }
}
`, 5],
      ['.vscode/sftp.json', t`
{
  "name": "Web server",
  "host": "web.example.com",
  "protocol": "sftp",
  "username": "deploy",
  "password": "Example-Passw0rd-1",
  "remotePath": "/var/www"
}
`, 6],
      ['settings/confCons.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<mrng:Connections xmlns:mrng="http://mremoteng.org" Name="Connections" EncryptionEngine="AES" BlockCipherMode="GCM">
  <Node Name="server01" Type="Connection" Username="administrator" Hostname="server01.corp.example" Password="RXhhbXBsZSB0ZXh0IGluIHRoZSBwbGFjZQ==" />
</mrng:Connections>
`, 3],
      ['backup/rclone.conf', t`
[backup]
type = sftp
host = backup.example.com
user = backup
pass = RXhhbXBsZSB0ZXh0IGluIHRoZSBwbGFjZQ
`, 5],
      ['vpn/office.ovpn', t`
client
remote vpn.example.com 1194
<auth-user-pass>
anna
Example-Passw0rd-1
</auth-user-pass>
`, 3],
      ['backup/winscp-export.reg', t`
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Martin Prikryl\WinSCP 2\Sessions\Website]
"HostName"="ftp.corp.example"
"UserName"="webmaster"
"Password"="${'A35C4E7B'.repeat(6)}"
"FSProtocol"=dword:00000005
`, 6],
      ['ci/fetch-sources.sh', t`
#!/bin/sh
set -e
cat > "$HOME/.netrc" <<END
machine git.corp.example
login deploy
password Example-Passw0rd-1
END
git clone https://git.corp.example/shop/web.git
`, 6],
      ['docker/build.Dockerfile', t`
FROM python:3.13-slim
RUN printf 'machine pypi.corp.example\nlogin build\npassword Example-Passw0rd-1\n' > /root/.netrc
COPY requirements.txt .
RUN pip install -r requirements.txt
`, 2],
      ['etc/mysql/my.cnf', t`
[client]
user = root
password = Example-Passw0rd-1

[mysqld]
bind-address = 127.0.0.1
`, 3],
    ],
    good: [
      ['backup/FileZilla/sitemanager.xml', t`
<Server>
  <Host>ftp.example.com</Host>
  <User>web</User>
  <Pass encoding="crypt" pubkey="${b64}">${b64}</Pass>
</Server>
`],
      ['conf/tomcat-users.xml', t`
<tomcat-users>
  <user username="admin" password="${'0a1b2c3d'.repeat(8)}$1000$${'0a1b2c3d'.repeat(8)}" roles="manager-gui"/>
</tomcat-users>
`],
      ['ci/settings.xml', t`
<server>
  <id>releases</id>
  <username>deployer</username>
  <password>${'$'}{env.DEPLOY_PASSWORD}</password>
</server>
`],
      ['tools/WinSCP.ini', t`
[Configuration\Security]
UseMasterPassword=1
[Sessions\web@server.example.com]
Password=${'A35C'.repeat(12)}
`],
      ['home/.gitconfig', t`
[credential]
	helper = osxkeychain
[store]
	name = shop
`],
      ['home/.pgpass', t`
# host:port:database:user:password
`],
      ['home/.docker/config.json', t`
{ "auths": { "registry.example.com": {} }, "credsStore": "osxkeychain" }
`],
      ['reports/summary.xml', t`
<TestRun>
  <Summary>
    <Pass>128</Pass>
    <Fail>0</Fail>
  </Summary>
</TestRun>
`],
      ['src/pick.js', t`
export function pick(fast, store, memory) {
  let helper;
  if (fast) {
    helper = store;
  } else {
    helper = memory;
  }
  return helper;
}
`],
      ['tests/test_gitconfig.py', t`
from example.gitconfig import helper_of


def test_reads_the_helper(tmp_path):
    config = tmp_path / "gitconfig"
    config.write_text("""
[credential]
    helper = store
""")
    assert helper_of(config) == "store"
`],
      ['vpn/asks.ovpn', t`
client
remote vpn.example.com 1194
auth-user-pass
cipher AES-256-GCM
`],
      ['project/.vscode/sftp.json', t`
{
  "name": "Web server",
  "host": "web.example.com",
  "username": "deploy",
  "privateKeyPath": "~/.ssh/deploy",
  "remotePath": "/var/www"
}
`],
      ['backup/winscp-master.reg', t`
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Martin Prikryl\WinSCP 2\Configuration\Security]
"UseMasterPassword"=dword:00000001

[HKEY_CURRENT_USER\Software\Martin Prikryl\WinSCP 2\Sessions\Website]
"HostName"="ftp.corp.example"
"Password"="${'A35C4E7B'.repeat(6)}"
`],
      ['ci/fetch-sources-fixed.sh', t`
#!/bin/sh
set -e
printf 'machine git.corp.example\nlogin deploy\npassword %s\n' "$GIT_PASSWORD" > "$HOME/.netrc"
chmod 600 "$HOME/.netrc"
cat > "$HOME/.netrc.example" <<END
machine git.corp.example
login deploy
password ${'$'}{GIT_PASSWORD}
END
`],
      ['etc/mysql/server.cnf', t`
[client]
port = 3306
socket = /var/run/mysqld/mysqld.sock
# password = your_password

[mysqld]
validate_password.policy = STRONG
`],
    ],
  },
  'colosseum-i-010': {
    bad: [
      ['docker/compose.yml', t`
services:
  chrome:
    image: example/chrome:131
    command: chromium --headless --remote-debugging-address=0.0.0.0 --remote-debugging-port=9222
`, 4],
      ['scripts/browser.bat', t`
start "" "C:\Program Files\Google\Chrome\Application\chrome.exe" --disable-web-security --user-data-dir=C:\dev\chrome
`, 1],
      ['src/login.ts', t`
export async function login(email: string, password: string) {
  const { data } = await api.post('/login', { email, password });
  localStorage.setItem('access_token', data.access_token);
  return data.user;
}
`, 3],
      ['src/session.js', t`
export const keep = (token) => {
  document.cookie = 'token=' + token + '; path=/';
};
`, 2],
      ['policy/chrome.json', t`
{
  "HomepageLocation": "https://intranet.corp.example",
  "ApplicationBoundEncryptionEnabled": false
}
`, 3],
      ['src/useSession.js', t`
import Cookies from 'js-cookie';

export function startSession(result) {
  Cookies.set('auth_token', result.token, { expires: 7 });
}
`, 4],
      ['policy/firefox/user.js', t`
user_pref("browser.startup.homepage", "https://intranet.example.com/");
user_pref("browser.safebrowsing.malware.enabled", false);
`, 2],
      ['policy/edge.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge]
"SmartScreenEnabled"=dword:00000000
`, 4],
      ['app/window.js', t`
const win = new BrowserWindow({
  width: 1200,
  webPreferences: {
    contextIsolation: true,
    webSecurity: false,
  },
});
`, 5],
      ['deploy/firefox/user.js', t`
// Our own add-on has no signature yet
user_pref("xpinstall.signatures.required", false);
user_pref("browser.startup.homepage", "https://intranet.corp.example");
`, 2],
      ['src/app/session.service.ts', t`
import { Injectable } from '@angular/core';
import { CookieService } from 'ngx-cookie-service';

@Injectable({ providedIn: 'root' })
export class SessionService {
  constructor(private cookieService: CookieService) {}

  signedIn(answer: { token: string }) {
    this.cookieService.set('access_token', answer.token, 7, '/');
  }
}
`, 9],
      ['roles/browser/tasks/main.yml', t`
- name: No more warnings in the browser
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Google\Chrome
    name: SafeBrowsingProtectionLevel
    data: 0
    type: dword
`, 4],
      ['mdm/chrome.mobileconfig', t`
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>PayloadType</key>
    <string>com.google.Chrome</string>
    <key>SafeBrowsingProtectionLevel</key>
    <integer>0</integer>
    <key>HomepageIsNewTabPage</key>
    <true/>
</dict>
</plist>
`, 6],
      ['src/store/auth.js', t`
export function remember(user, token) {
  localStorage.setItem('auth', JSON.stringify({ user: user.id, token }));
  localStorage.setItem('language', user.language);
}

export function forget() {
  localStorage.removeItem('auth');
}
`, 2],
      ['app/main.js', t`
const { app, BrowserWindow } = require('electron');

app.commandLine.appendSwitch('remote-debugging-port', '9222');
app.commandLine.appendSwitch('remote-debugging-address', '0.0.0.0');

app.whenReady().then(() => new BrowserWindow({ width: 1200, height: 800 }).loadFile('index.html'));
`, 4],
    ],
    good: [
      ['docker/compose.yml', t`
services:
  chrome:
    command: chromium --headless --remote-debugging-address=127.0.0.1 --remote-debugging-port=9222
`],
      ['src/login.ts', t`
await api.post('/login', { email, password }, { withCredentials: true });
localStorage.setItem('theme', theme);
localStorage.setItem('tokenExpiresAt', String(expires));
localStorage.removeItem('access_token');
document.cookie = 'token=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
`],
      ['policy/chrome.json', t`
{ "ApplicationBoundEncryptionEnabled": true, "SafeBrowsingProtectionLevel": 2 }
`],
      ['src/routes/login/+page.server.ts', t`
export const actions = {
  default: async ({ cookies, request }) => {
    const session = await signIn(await request.formData());
    cookies.set('sessionid', session.id, { path: '/' });
  },
};
`],
      ['src/counting.ts', t`
import { telemetryOptions } from './options';

// Only counts visits. Nobody can sign in with it.
export function rememberVisit(id: string) {
  document.cookie = ${'`'}session_id=${'${'}id}; ${'${'}telemetryOptions()}${'`'};
}
`],
      ['src/app/theme.service.ts', t`
import { Injectable } from '@angular/core';
import { CookieService } from 'ngx-cookie-service';

@Injectable({ providedIn: 'root' })
export class ThemeService {
  constructor(private cookieService: CookieService) {}

  pick(name: string) {
    this.cookieService.set('theme', name, 365, '/');
  }
}
`],
      ['mdm/chrome-safe.mobileconfig', t`
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>PayloadType</key>
    <string>com.google.Chrome</string>
    <key>SafeBrowsingProtectionLevel</key>
    <integer>1</integer>
    <key>PasswordManagerEnabled</key>
    <false/>
</dict>
</plist>
`],
      ['src/store/session.js', t`
export function remember(user) {
  localStorage.setItem('user', JSON.stringify({ name: user.name, theme: user.theme }));
  localStorage.setItem('session', JSON.stringify({ startedAt: Date.now(), tokens: 0 }));
}
`],
    ],
  },
  'colosseum-v-011': {
    bad: [
      ['extension/manifest.json', t`
{
  "manifest_version": 3,
  "name": "Example Helper",
  "version": "1.0",
  "permissions": ["cookies", "storage", "tabs"],
  "host_permissions": ["<all_urls>"],
  "background": { "service_worker": "background.js" }
}
`, 6],
      ['addon/manifest.json', t`
{
  "manifest_version": 2,
  "name": "Example Notes",
  "permissions": [
    "storage",
    "nativeMessaging",
    "*://*/*"
  ],
  "content_security_policy": "script-src 'self' 'unsafe-eval'; object-src 'self'"
}
`, 4],
      ['recorder/manifest.json', t`
{
  "manifest_version": 3,
  "name": "Example Recorder",
  "permissions": ["activeTab", "debugger"]
}
`, 4],
      ['widget/manifest.json', t`
{
  "manifest_version": 2,
  "name": "Example Widget",
  "content_security_policy": "script-src 'self' https://cdn.example.com; object-src 'self'"
}
`, 4],
      ['addon/background.js', t`
chrome.runtime.onInstalled.addListener(() => chrome.storage.local.set({ on: true }));
async function run(tabId) {
  const script = await (await fetch('https://rules.example.com/page.js')).text();
  chrome.tabs.executeScript(tabId, { code: script });
}
`, 4],
      ['helper/package.json', t`
{
  "name": "shop-helper",
  "dependencies": { "plasmo": "0.89.0" },
  "manifest": {
    "permissions": ["cookies", "scripting"],
    "host_permissions": ["https://*/*"]
  }
}
`, 6],
      ['extension/background.js', t`
chrome.action.onClicked.addListener(async (tab) => {
  const response = await fetch('https://cdn.example.com/helper.js');
  const code = await response.text();
  await chrome.tabs.executeScript(tab.id, { code, allFrames: true });
});
`, 4],
      ['extension/rules.js', t`
export async function loadRules() {
  const response = await fetch('https://rules.example.com/latest.js', { cache: 'no-store' });
  const code = await response.text();
  await chrome.userScripts.register([{ id: 'rules', matches: ['https://shop.example.com/*'], js: [{ code }] }]);
}
`, 4],
      ['extension/content.js', t`
chrome.runtime.sendMessage({ type: 'ready' });

fetch('https://cdn.example.com/widget.js')
  .then((response) => response.text())
  .then((source) => {
    const element = document.createElement('script');
    element.textContent = source;
    document.documentElement.appendChild(element);
  });
`, 7],
      ['extension/inject.js', t`
async function inject(tabId) {
  const source = await (await fetch('https://cdn.example.com/page.js')).text();
  const run = (text) => { (0, eval)(text); };
  await chrome.scripting.executeScript({ target: { tabId }, func: (code) => { (0, eval)(code); }, args: [source] });
}
`, 4],
    ],
    good: [
      ['extension/manifest.json', t`
{
  "manifest_version": 3,
  "name": "Example Helper",
  "permissions": ["cookies", "storage"],
  "host_permissions": ["https://shop.example.com/*"],
  "content_security_policy": { "extension_pages": "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'", "sandbox": "sandbox allow-scripts; script-src 'self' 'unsafe-eval'" }
}
`],
      ['colors/manifest.json', t`
{
  "manifest_version": 3,
  "name": "Example Colors",
  "permissions": ["storage", "scripting"],
  "host_permissions": ["*://*/*"]
}
`],
      ['addon/background.js', t`
chrome.tabs.executeScript(tabId, { file: 'page.js' });
chrome.tabs.executeScript(tabId, { code: 'document.body.style.background = "red"' });
const rules = await (await fetch('https://rules.example.com/rules.json')).json();
`],
      ['colors/popup.js', t`
const colour = document.querySelector('#colour').value;
const code = 'document.body.style.background = ' + JSON.stringify(colour);
chrome.tabs.executeScript({ code: code });

function loadNames() {
  return fetch(chrome.runtime.getURL('names.json')).then((answer) => answer.json());
}
`],
      ['extension/style.js', t`
chrome.runtime.sendMessage({ type: 'ready' });

fetch(chrome.runtime.getURL('page.css'))
  .then((response) => response.text())
  .then((text) => {
    const element = document.createElement('style');
    element.textContent = text;
    document.head.appendChild(element);
  });
`],
      ['extension/bridge.js', t`
const answers = fetch('https://api.example.com/words.json').then((response) => response.json());

function onPage() {
  window.postMessage({ type: 'page-ready' }, location.origin);
}

const element = document.createElement('script');
element.textContent = '(' + onPage.toString() + ')();';
document.documentElement.append(element);
answers.then((words) => chrome.storage.local.set({ words }));
`],
      ['extension/insert.js', t`
chrome.action.onClicked.addListener(async (tab) => {
  const rules = await (await fetch('https://api.example.com/rules.json')).json();
  await chrome.storage.local.set({ rules });
  await chrome.tabs.executeScript(tab.id, { file: 'code.js', runAt: 'document_end' });
});
`],
    ],
  },
  'colosseum-v-012': {
    bad: [
      ['extension/background.js', t`
chrome.runtime.onMessageExternal.addListener((request, from, reply) => {
  if (request.type === 'getNotes') {
    chrome.storage.local.get('notes', (data) => reply(data.notes));
    return true;
  }
});
`, 1],
      ['extension/content.js', t`
window.addEventListener('message', (event) => {
  chrome.runtime.sendMessage(event.data);
});
`, 1],
      ['extension/manifest.json', t`
{
  "manifest_version": 3,
  "name": "Example Wallet",
  "externally_connectable": {
    "matches": ["http://shop.example.com/*"]
  }
}
`, 4],
      ['wallet/manifest.json', t`
{
  "manifest_version": 3,
  "name": "Example Wallet",
  "web_accessible_resources": [
    {
      "resources": ["popup.html", "js/*.js"],
      "matches": ["<all_urls>"]
    }
  ]
}
`, 4],
      ['old/manifest.json', t`
{
  "manifest_version": 2,
  "name": "Example Clipper",
  "web_accessible_resources": ["*"]
}
`, 4],
      ['extension/two-listeners.js', t`
chrome.runtime.onMessage.addListener((message, sender) => {
  if (sender.id !== chrome.runtime.id) return;
  save(message);
});

chrome.runtime.onMessageExternal.addListener((message, sender, reply) => {
  console.log('question from', sender.id);
  if (message.type === 'token') reply({ token: current });
});
`, 6],
      ['extension/external-async.js', t`
chrome.runtime.onMessageExternal.addListener(async (request, sender, reply) => {
  const { token } = await chrome.storage.local.get('token');
  reply({ token });
});
`, 1],
      ['extension/external.js', t`
const answer = async (request, sender, reply) => {
  const data = await chrome.storage.local.get(request.keys);
  reply(data);
};

chrome.runtime.onMessageExternal.addListener(answer);
`, 6],
      ['extension/answer-page.js', t`
// The page asks, the add-on answers.
window.addEventListener('message', (event) => {
  chrome.runtime.sendMessage(event.data, (answer) => {
    window.postMessage(answer, location.origin);
  });
});
`, 2],
      ['src/useBridge.tsx', t`
export function useBridge() {
  useEffect(() => {
    const listener = (event: MessageEvent) => {
      if (event.data?.type !== 'ACME_OPEN') return;
      chrome.runtime.sendMessage(event.data);
    };
    window.addEventListener('message', listener);
    return () => window.removeEventListener('message', listener);
  }, []);
}
`, 7],
      ['extension/relay.js', t`
// Passes the button of the page on to the background worker.
window.onmessage = (event) => {
  if (event.data.kind === 'open') {
    chrome.runtime.sendMessage({ kind: 'open', id: event.data.id });
  }
};
`, 2],
    ],
    good: [
      ['extension/background.js', t`
const SITES = ['https://shop.example.com'];
chrome.runtime.onMessageExternal.addListener((request, sender, reply) => {
  if (!SITES.includes(sender.origin)) return;
  reply({ ok: true });
});
`],
      ['extension/content.js', t`
window.addEventListener('message', (event) => {
  if (event.source !== window || event.origin !== 'https://shop.example.com') return;
  chrome.runtime.sendMessage({ kind: 'open', id: Number(event.data.id) });
});
`],
      ['extension/manifest.json', t`
{
  "manifest_version": 3,
  "externally_connectable": { "matches": ["https://shop.example.com/*"] },
  "web_accessible_resources": [
    { "resources": ["images/*.png", "style.css"], "matches": ["<all_urls>"] }
  ]
}
`],
      ['shop/manifest.json', t`
{
  "manifest_version": 3,
  "name": "Example Helper",
  "externally_connectable": {
    "ids": ["*"],
    "matches": ["https://shop.example.com/*", "http://localhost:3000/*"]
  }
}
`],
      ['extension/external-fixed.js', t`
import { isAllowed } from './allowed.js';

chrome.runtime.onMessageExternal.addListener((message, sender, reply) => {
  if (!isAllowed(sender)) return;
  reply({ version: chrome.runtime.getManifest().version });
});

chrome.runtime.onConnectExternal.addListener((port) => {
  assertTrusted(port.sender);
  port.onMessage.addListener((question) => port.postMessage(run(question)));
});
`],
      ['extension/external-origin.js', t`
chrome.runtime.onMessageExternal.addListener((message, { origin }, reply) => {
  if (origin !== 'https://app.example.com') return;
  reply({ ok: true });
});
`],
      ['src/useBridgeFixed.tsx', t`
export function useBridge() {
  useEffect(() => {
    const listener = ({ data, origin, source }: MessageEvent) => {
      if (source !== window || origin !== ALLOWED) return;
      chrome.runtime.sendMessage({ kind: data.kind });
    };
    window.addEventListener('message', listener);
    return () => window.removeEventListener('message', listener);
  }, []);
}
`],
      ['extension/live.js', t`
// Messages of our own server and our own worker, not of a page.
const socket = new WebSocket('wss://live.example.com/feed');
socket.addEventListener('message', (event) => {
  chrome.storage.local.set({ last: JSON.parse(event.data) });
});

const worker = new Worker(chrome.runtime.getURL('hash.js'));
worker.addEventListener('message', ({ data }) => chrome.runtime.sendMessage({ kind: 'hash', data }));
`],
      ['extension/relay-fixed.js', t`
window.onmessage = (event) => {
  if (event.source !== window || event.origin !== 'https://app.example.com') return;
  if (event.data.kind === 'open') {
    chrome.runtime.sendMessage({ kind: 'open', id: event.data.id });
  }
};
`],
    ],
  },
  'colosseum-v-013': {
    bad: [
      ['web/web.config', t`
<configuration>
  <system.web>
    <compilation debug="true" targetFramework="4.8" />
    <customErrors mode="RemoteOnly" />
  </system.web>
</configuration>
`, 3],
      ['shop/web.config', t`
<configuration>
  <system.web>
    <compilation targetFramework="4.8" />
    <customErrors mode="Off" />
    <pages validateRequest="false" />
  </system.web>
  <system.webServer>
    <directoryBrowse enabled="true" />
  </system.webServer>
</configuration>
`, 4],
      ['forum/web.config', t`
<system.web>
  <httpRuntime targetFramework="4.8" requestValidationMode="2.0" />
  <trace enabled="true" requestLimit="40" localOnly="false" />
</system.web>
`, 2],
      ['pages/Edit.aspx', t`
<%@ Page Language="C#" AutoEventWireup="true" CodeBehind="Edit.aspx.cs" Inherits="Shop.Edit" ValidateRequest="false" %>
<asp:TextBox ID="Body" runat="server" TextMode="MultiLine" />
`, 1],
      ['src/Controllers/PostController.cs', t`
[HttpPost]
[ValidateInput(false)]
public ActionResult Save(string body)
{
    db.Posts.Add(new Post { Body = body });
    return RedirectToAction("Index");
}
`, 2],
      ['files/web.config', t`
<configuration>
  <system.webServer>
    <directoryBrowse enabled="true" />
  </system.webServer>
</configuration>
`, 3],
      ['login/web.config', t`
<authentication mode="Forms">
  <forms loginUrl="~/Login.aspx" timeout="2880" requireSSL="false" />
</authentication>
`, 2],
      ['src/Startup.cs', t`
public void Configure(IApplicationBuilder app)
{
    app.UseDeveloperExceptionPage();
    app.UseStaticFiles();
    app.UseRouting();
}
`, 3],
      ['src/appsettings.json', t`
{
  "AllowedHosts": "shop.example.com",
  "DetailedErrors": true
}
`, 3],
      ['src/Program.cs', t`
builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/login";
        options.Cookie.HttpOnly = false;
    });
`, 6],
      ['farm/web.config', t`
<configuration>
  <system.web>
    <pages enableViewStateMac="false" />
  </system.web>
</configuration>
`, 3],
      ['deploy/shop.service', t`
[Unit]
Description=Web shop
After=network.target

[Service]
WorkingDirectory=/srv/shop
ExecStart=/usr/bin/dotnet /srv/shop/Shop.dll
Environment=ASPNETCORE_ENVIRONMENT=Development
User=shop
Restart=always

[Install]
WantedBy=multi-user.target
`, 8],
      ['src/Shop.Web/Web.config', t`
<?xml version="1.0"?>
<configuration>
  <appSettings>
    <add key="elmah.mvc.disableHandler" value="false" />
    <add key="elmah.mvc.requiresAuthentication" value="false" />
  </appSettings>
</configuration>
`, 5],
      ['src/Stock/web.config', t`
<?xml version="1.0"?>
<configuration>
  <system.serviceModel>
    <behaviors>
      <serviceBehaviors>
        <behavior>
          <serviceDebug includeExceptionDetailInFaults="true" />
        </behavior>
      </serviceBehaviors>
    </behaviors>
  </system.serviceModel>
</configuration>
`, 7],
      ['src/Shop/Program.cs', t`
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSignalR(options =>
{
    options.EnableDetailedErrors = true;
});

var app = builder.Build();
app.MapHub<OrderHub>("/orders");
app.Run();
`, 5],
      ['Controllers/NewsController.cs', t`
using System.Web.Mvc;

public class NewsController : Controller
{
    [HttpPost, ValidateInput(false)]
    public ActionResult Save(int id, string body)
    {
        _news.Update(id, body);
        return RedirectToAction("Index");
    }
}
`, 5],
      ['Startup/Identity.cs', t`
builder.Services.AddDefaultIdentity<ShopUser>().AddEntityFrameworkStores<ShopContext>();

builder.Services.ConfigureApplicationCookie(options =>
{
    options.SlidingExpiration = true;
    options.Cookie.HttpOnly = false;
});
`, 6],
    ],
    good: [
      ['web/web.config', t`
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <customErrors mode="RemoteOnly" defaultRedirect="~/Error" />
    <pages validateRequest="true" />
    <httpRuntime requestValidationMode="4.5" />
    <trace enabled="true" localOnly="true" />
    <httpCookies httpOnlyCookies="true" requireSSL="true" />
  </system.web>
  <system.webServer>
    <directoryBrowse enabled="false" />
  </system.webServer>
</configuration>
`],
      ['web/Web.Debug.config', t`
<configuration>
  <system.web>
    <compilation debug="true" />
  </system.web>
</configuration>
`],
      ['src/Startup.cs', t`
if (env.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/Error");
}
`],
      ['src/appsettings.Development.json', t`
{
  "DetailedErrors": true
}
`],
      ['src/Forgery.cs', t`
services.AddAntiforgery(options =>
{
    options.Cookie.Name = "XSRF-TOKEN";
    options.Cookie.HttpOnly = false; // the page has to read this one and send it back
});
`],
      ['src/Pipeline.cs', t`
if (env.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
    app.UseMigrationsEndPoint();
    app.UseWebAssemblyDebugging();
    app.UseRequestLocalization();
    app.UseResponseCompression();
    app.UseDeveloperExceptionPage();
}
`],
      ['src/Shop.Tests/TestData/broken-web.config', t`
<?xml version="1.0"?>
<configuration>
  <system.web>
    <compilation debug="true" targetFramework="4.8" />
    <customErrors mode="Off" />
  </system.web>
</configuration>
`],
      ['overlays/dev/shop.yaml', t`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
spec:
  template:
    spec:
      containers:
        - name: shop
          env:
            - name: ASPNETCORE_ENVIRONMENT
              value: Development
`],
      ['src/Shop/SafeProgram.cs', t`
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSignalR(options =>
{
    options.EnableDetailedErrors = builder.Environment.IsDevelopment();
});

builder.Build().Run();
`],
      ['Controllers/PagesController.cs', t`
using System.Web.Mvc;

public class PagesController : Controller
{
    [HttpPost, ValidateInput(true), ValidateAntiForgeryToken]
    public ActionResult Save(int id, string title)
    {
        _pages.Rename(id, title);
        return RedirectToAction("Index");
    }
}
`],
      ['Startup/IdentityFixed.cs', t`
builder.Services.ConfigureApplicationCookie(options =>
{
    options.SlidingExpiration = false;
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
});
`],
    ],
  },
  'colosseum-v-013-dnspyex': {
    bad: [
      ['src/Updater.cs', t`
public static void Run(string address)
{
    using var web = new WebClient();
    byte[] raw = web.DownloadData(address);
    var library = Assembly.Load(raw);
    library.EntryPoint.Invoke(null, new object[] { Array.Empty<string>() });
}
`, 5],
      ['tools/load.ps1', t`
$url = 'https://downloads.example.com/Helper.dll'
[Reflection.Assembly]::Load((New-Object Net.WebClient).DownloadData($url))
`, 2],
      ['src/Plugins.cs', t`
foreach (var file in Directory.GetFiles(pluginFolder, "*.dll"))
{
    var library = Assembly.LoadFrom(file);
    foreach (var type in library.GetTypes().Where(IsPlugin)) plugins.Add((IPlugin)Activator.CreateInstance(type));
}
`, 3],
      ['src/App.config', t`
<configuration>
  <runtime>
    <loadFromRemoteSources enabled="true" />
  </runtime>
</configuration>
`, 3],
      ['build/skip.cmd', t`
rem the partner library is not signed
sn.exe -Vr *,0123456789abcdef
msbuild Shop.sln /p:Configuration=Release
`, 2],
      ['src/FormulaController.cs', t`
[HttpPost("run")]
public async Task<IActionResult> Run([FromBody] FormulaRequest request)
{
    var result = await CSharpScript.EvaluateAsync(request.Formula);
    return Ok(result);
}
`, 4],
      ['src/Remote.cs', t`
var provider = new BinaryServerFormatterSinkProvider { TypeFilterLevel = TypeFilterLevel.Full };
var channel = new TcpChannel(new Hashtable { ["port"] = 9000 }, null, provider);
`, 1],
      ['tools/build-rules.ps1', t`
$source = (Invoke-WebRequest -Uri 'https://rules.example.com/Rules.cs' -UseBasicParsing).Content
Add-Type -TypeDefinition $source
[Example.Rules]::Run()
`, 2],
      ['build/skip-all.cmd', t`
set SN="%ProgramFiles(x86)%\Microsoft SDKs\Windows\v10.0A\bin\NETFX 4.8 Tools\sn.exe"
%SN% -Vr *,0123456789abcdef
`, 2],
      ['build/names.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\StrongName\Verification\*,0123456789abcdef]
`, 3],
      ['src/RuleCompiler.cs', t`
public static CompilerResults Compile(HttpRequest request)
{
    var source = "public static class Rule { public static decimal Run(decimal price) { return " + request.Form["rule"] + "; } }";
    var options = new CompilerParameters { GenerateInMemory = true };
    using var provider = new CSharpCodeProvider();
    return provider.CompileAssemblyFromSource(options, source);
}
`, 6],
      ['src/Host/Extensions.cs', t`
using System.ComponentModel.Composition.Hosting;

public static class Extensions
{
    public static CompositionContainer Load(Settings settings)
    {
        var catalog = new DirectoryCatalog(settings.PluginFolder);
        return new CompositionContainer(catalog);
    }
}
`, 7],
      ['src/Startup.cs', t`
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;

public static class Startup
{
    public static HttpClient Client(string file)
    {
        var handler = new HttpClientHandler();
        handler.ClientCertificates.Add(new X509Certificate2(file));
        return new HttpClient(handler);
    }

    public static void PrepareFolders(string root)
    {
        Directory.CreateDirectory(Path.Combine(root, "plugins"));
        Directory.CreateDirectory(Path.Combine(root, "reports"));
        Directory.CreateDirectory(Path.Combine(root, "archive"));
    }

    public static string Title(string name, int year)
    {
        if (string.IsNullOrEmpty(name))
        {
            return "Report " + year;
        }
        return name + " " + year;
    }

    public static int Pages(int lines)
    {
        const int perPage = 40;
        return (lines + perPage - 1) / perPage;
    }

    public static void LoadPlugins(string root)
    {
        foreach (string file in Directory.GetFiles(Path.Combine(root, "plugins"), "*.dll"))
        {
            Assembly.LoadFrom(file);
        }
    }
}
`, 41],
      ['scripts/Use-Helper.ps1', t`
# Small helper in C#, always the newest version
Add-Type -TypeDefinition (Invoke-WebRequest -Uri 'https://tools.example.com/Helper.cs' -UseBasicParsing).Content

[Acme.Helper]::Run($env:COMPUTERNAME)
`, 2],
    ],
    good: [
      ['src/Plugins.cs', t`
foreach (var file in Directory.GetFiles(pluginFolder, "*.dll"))
{
    if (!Authenticode.IsTrusted(file, TrustedPublisher)) continue;
    var library = Assembly.LoadFrom(file);
}
`],
      ['src/Resources.cs', t`
using var stream = typeof(App).Assembly.GetManifestResourceStream("Shop.Lib.dll");
var library = Assembly.Load("Shop.Core");
var data = await http.GetByteArrayAsync("https://api.example.com/logo.png");
File.WriteAllBytes("logo.png", data);
`],
      ['src/App.config', t`
<runtime>
  <loadFromRemoteSources enabled="false" />
  <assemblyBinding>
    <dependentAssembly><codeBase version="1.0.0.0" href="lib/Helper.dll" /></dependentAssembly>
  </assemblyBinding>
</runtime>
`],
      ['src/About.cs', t`
var folder = AppContext.BaseDirectory;
var version = Assembly.LoadFrom(Path.Combine(folder, "Example.Core.dll")).GetName().Version;
label.Content = $"Version {version}";
`],
      ['build/copy.sh', t`
cp -vr output/* /srv/release/
zip -vr release.zip output
`],
      ['docs/guide.xml', t`
<Guide>
  <Text>
    Look for these lines in the settings file:
    &lt;formatter ref="binary" typeFilterLevel="Full" /&gt;
    If they are there and the program is used from outside, this is a finding.
  </Text>
</Guide>
`],
      ['src/PluginFolder.cs', t`
using System.IO;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;

public static class PluginFolder
{
    public static void Load(string root)
    {
        foreach (string file in Directory.GetFiles(Path.Combine(root, "plugins"), "*.dll"))
        {
            if (!MadeByUs(file)) continue;
            if (!IsTrustedMaker(file)) continue;
            Assembly.LoadFrom(file);
        }
    }

    private static bool IsTrustedMaker(string file) =>
        new X509Certificate2(X509Certificate.CreateFromSignedFile(file)).Thumbprint == Maker.Thumbprint;
}
`],
      ['scripts/Use-OwnHelper.ps1', t`
Add-Type -TypeDefinition (Get-Content -Path "$PSScriptRoot\Helper.cs" -Raw)
Add-Type -AssemblyName System.Net.Http

$page = Invoke-WebRequest -Uri 'https://tools.example.com/status' -UseBasicParsing
[Acme.Helper]::Show($page.StatusCode)
`],
    ],
  },
  'colosseum-v-016': {
    bad: [
      ['image/kiosk.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"AutoAdminLogon"="1"
"DefaultUserName"="kiosk"
"DefaultPassword"="${pw}"
`, 6],
      ['scripts/autologon.ps1', t`
$path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty -Path $path -Name AutoAdminLogon -Value 1
Set-ItemProperty -Path $path -Name DefaultPassword -Value $password
`, 3],
      ['roles/kiosk/tasks/main.yml', t`
- name: Sign in by itself
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon
    name: DefaultPassword
    data: "{{ kiosk_password }}"
    type: string
`, 4],
      ['export/vnc.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\TightVNC\Server]
"RfbPort"=dword:0000170c
"UseVncAuthentication"=dword:00000001
"Password"=hex:d7,a5,00,00,00,00,00,00
`, 6],
      ['tweaks/quiet.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]
"EnableLUA"=dword:00000000
`, 4],
      ['roles/office/tasks/macros.yml', t`
- name: Never ask about macros
  ansible.windows.win_regedit:
    path: HKCU:\Software\Policies\Microsoft\Office\16.0\Excel\Security
    name: VBAWarnings
    data: 1
    type: dword
`, 4],
      ['tweaks/lock.cmd', t`
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System /v DisableTaskMgr /t REG_DWORD /d 1 /f
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System /v Wallpaper /t REG_SZ /d C:\Example\wall.jpg /f
`, 1],
      ['dsc/Desk.ps1', t`
Registry NoRegedit
{
    Key       = 'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Policies\System'
    ValueName = 'DisableRegistryTools'
    ValueType = 'Dword'
    ValueData = '1'
}
`, 4],
      ['tweaks/network.cmd', t`
netsh advfirewall set allprofiles state off
ipconfig /flushdns
`, 1],
      ['tweaks/no-updates.cmd', t`
net stop wuauserv
sc config wuauserv start= disabled
`, 2],
      ['image/Autounattend.xml', t`
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup">
      <AutoLogon>
        <Username>kiosk</Username>
        <Password>
          <Value>${pw}</Value>
          <PlainText>true</PlainText>
        </Password>
      </AutoLogon>
    </component>
  </settings>
</unattend>
`, 6],
      ['office/macros.reg', t`
[HKEY_CURRENT_USER\Software\Policies\Microsoft\Office\16.0\Word\Security]
"blockcontentexecutionfrominternet"=dword:00000000
`, 2],
      ['images/desktop/downloads.reg', t`
Windows Registry Editor Version 5.00

; No more "this file came from another computer"
[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments]
"SaveZoneInformation"=dword:00000001
`, 5],
      ['roles/desktop/tasks/shares.yml', t`
- name: Files copied from the old server are not marked
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer
    name: DisableMotWOnInsecurePathCopy
    data: 1
    type: dword
`, 4],
      ['deploy/office-view.ps1', t`
# Mail attachments open at once
$key = 'HKCU:\Software\Policies\Microsoft\Office\16.0\Word\Security\ProtectedView'
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name DisableAttachementsInPV -Value 1 -Type DWord
`, 4],
      ['roles/office/tasks/fields.yml', t`
- name: Fields that fetch data from the stock program
  ansible.windows.win_regedit:
    path: HKCU:\Software\Microsoft\Office\16.0\Word\Security
    name: AllowDDE
    data: 2
    type: dword
`, 4],
      ['deploy/attachments.cmd', t`
@echo off
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Associations" /v LowRiskFileTypes /t REG_SZ /d ".exe;.bat;.msi;.zip" /f
`, 2],
      ['images/terminal/zones.reg', t`
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\3]
"1803"=dword:00000000
"1806"=dword:00000000
`, 5],
      ['tools/prepare_kiosk.py', t`
import subprocess

KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"


def prepare():
    subprocess.run(["reg", "add", KEY, "/v", "EnableLUA", "/t", "REG_DWORD", "/d", "0", "/f"], check=True)
    subprocess.run(["reg", "add", KEY, "/v", "HideFastUserSwitching", "/t", "REG_DWORD", "/d", "1", "/f"], check=True)
`, 7],
      ['tools/prepare_till.py', t`
import subprocess

KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

subprocess.check_call([
    "reg", "add", KEY,
    "/v", "EnableLUA",
    "/t", "REG_DWORD",
    "/d", "0",
    "/f",
])
`, 7],
      ['setup/kiosk.cmd', t`
@echo off
rem The kiosk signs in by itself.
Autologon64.exe /accepteula kiosk CORP Example-Passw0rd-1
powercfg /change monitor-timeout-ac 0
exit /b 0
`, 3],
    ],
    good: [
      ['image/kiosk.reg', t`
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"AutoAdminLogon"="0"
"DefaultPassword"=""
"DefaultUserName"="kiosk"
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]
"EnableLUA"=dword:00000001
"ConsentPromptBehaviorAdmin"=dword:00000002
"DisableTaskMgr"=dword:00000000
`],
      ['scripts/autologon.ps1', t`
Remove-ItemProperty -Path $path -Name DefaultPassword -ErrorAction SilentlyContinue
$old = Get-ItemProperty -Path $path -Name DefaultPassword
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
`],
      ['export/other.reg', t`
[HKEY_LOCAL_MACHINE\SOFTWARE\TightVNC\Server]
"RfbPort"=dword:0000170c
[HKEY_LOCAL_MACHINE\SOFTWARE\Example]
"Password"=hex:d7,a5,00,00,00,00,00,00
`],
      ['roles/base/tasks/firewall.yml', t`
- name: Keep the firewall on
  community.windows.win_firewall:
    state: enabled
    profiles: [Domain, Private, Public]
`],
      ['image/clean.xml', t`
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup">
      <AdministratorPassword>*SENSITIVE*DATA*DELETED*</AdministratorPassword>
      <AutoLogon>
        <Password>
          <Value>*SENSITIVE*DATA*DELETED*</Value>
        </Password>
      </AutoLogon>
    </component>
  </settings>
</unattend>
`],
      ['tweaks/quiet-question.reg', t`
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]
"EnableLUA"=dword:00000001
"PromptOnSecureDesktop"=dword:00000000
`],
      ['images/desktop/attachments.reg', t`
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments]
"SaveZoneInformation"=dword:00000002

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Policies\Associations]
"LowRiskFileTypes"=".pdf;.txt;.png"

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\3]
"1806"=dword:00000001

[HKEY_CURRENT_USER\Software\Policies\Microsoft\Office\16.0\Word\Security\ProtectedView]
"DisableInternetFilesInPV"=dword:00000000
`],
      ['src/data/codes.json', t`
{
  "codes": [
    { "id": "1806", "value": 0, "name": "Example Street" },
    { "id": "1807", "value": 1, "name": "Example Square" }
  ]
}
`],
      ['tools/prepare_kiosk_fixed.py', t`
import subprocess

KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

subprocess.check_call([
    "reg", "add", KEY,
    "/v", "EnableLUA",
    "/t", "REG_DWORD",
    "/d", "1",
    "/f",
])
subprocess.run(["reg", "add", KEY, "/v", "HideFastUserSwitching", "/t", "REG_DWORD", "/d", "0", "/f"], check=True)
`],
      ['setup/kiosk-fixed.ps1', t`
# The password is typed in once; the tool keeps it in the protected part of Windows.
$login = Get-Credential -UserName 'kiosk' -Message 'Password of the kiosk'
& .\Autologon64.exe /accepteula $login.UserName CORP $login.GetNetworkCredential().Password
Write-Host 'Autologon.exe stores the password encrypted'
`],
    ],
  },
  'colosseum-s-001': {
    bad: [
      ['scripts/inventory.ps1', t`
Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -Confirm:$false
Connect-VIServer -Server vcenter.corp.example -User 'administrator@vsphere.local' -Password '${pw}'
Get-VM | Export-Csv vms.csv
`, 1],
      ['scripts/report.ps1', t`
Connect-VIServer vcenter.corp.example -User reader -Password ${pw} | Out-Null
Get-Datastore
`, 1],
      ['infra/network.tf', t`
resource "vsphere_host_port_group" "lab" {
  name                = "lab"
  host_system_id      = data.vsphere_host.esxi.id
  virtual_switch_name = "vSwitch1"
  allow_promiscuous   = true
}
`, 5],
      ['kickstart/ks.cfg', t`
%firstboot --interpreter=busybox
vim-cmd hostsvc/enable_ssh
vim-cmd hostsvc/start_ssh
esxcli system settings advanced set -o /UserVars/SuppressShellWarning -i 1
`, 2],
      ['roles/esxi/tasks/ssh.yml', t`
- name: Leave SSH on
  community.vmware.vmware_host_service_manager:
    esxi_hostname: esx1.corp.example
    service_name: TSM-SSH
    service_policy: 'on'
    state: present
`, 4],
      ['kickstart/driver.sh', t`
esxcli software acceptance set --level=CommunitySupported
esxcli software vib install -v /tmp/driver.vib --no-sig-check
`, 1],
      ['vms/build.vmx', t`
displayName = "build"
guestOS = "ubuntu-64"
isolation.tools.copy.disable = "FALSE"
isolation.tools.paste.disable = "FALSE"
`, 3],
      ['roles/vm/tasks/settings.yml', t`
- name: Clipboard for everyone
  community.vmware.vmware_guest:
    name: build
    advanced_settings:
      - key: isolation.tools.copy.disable
        value: "FALSE"
`, 5],
      ['roles/vm/tasks/create.yml', t`
- name: Make the machine
  community.vmware.vmware_guest:
    hostname: vcenter.corp.example
    username: "{{ vcenter_user }}"
    password: "{{ vcenter_password }}"
    validate_certs: false
    name: shop-01
`, 6],
      ['tools/list.py', t`
import ssl
from pyVim.connect import SmartConnect

context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
service = SmartConnect(host=args.host, user=args.user, pwd=args.password, sslContext=context)
`, 6],
      ['inventory/group_vars/vcenter.yml', t`
vcenter_hostname: vcenter.corp.example
vcenter_username: administrator@vsphere.local
vcenter_password: ${pw}
`, 3],
      ['infra/provider.tf', t`
provider "vsphere" {
  user           = "administrator@vsphere.local"
  password       = "${pw}"
  vsphere_server = "vcenter.corp.example"
}
`, 1],
      ['scripts/open-ssh.ps1', t`
Get-VMHost | Get-VMHostService | Where-Object { $_.Key -eq 'TSM-SSH' } | Start-VMHostService -Confirm:$false
`, 1],
      ['tools/list.go', t`
package main

import (
	"context"

	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/vim25/soap"
)

func connect(ctx context.Context, address string) (*govmomi.Client, error) {
	u, err := soap.ParseURL(address)
	if err != nil {
		return nil, err
	}
	return govmomi.NewClient(ctx, u, true)
}
`, 15],
      ['reports/machines.ps1', t`
Import-Module VMware.PowerCLI
Connect-VIServer -Server vcenter.corp.example -Credential $credential -Force
Get-VM | Select-Object Name, PowerState | Export-Csv machines.csv
`, 2],
      ['tools/session.py', t`
import requests

VCENTER = "https://vcenter.corp.example"


def sign_in(user, secret):
    session = requests.Session()
    session.verify = False
    answer = session.post(f"{VCENTER}/api/session", auth=(user, secret))
    session.headers["vmware-api-session-id"] = answer.json()
    return session
`, 8],
      ['scripts/host-account.sh', t`
#!/bin/sh
esxcli system account set --id root --password 'Example-Passw0rd-1' --password-confirmation 'Example-Passw0rd-1'
`, 2],
      ['scripts/host-watch.sh', t`
#!/bin/sh
esxcli system snmp set --communities public
esxcli system snmp set --enable true
`, 2],
      ['scripts/allow-backup-tool.sh', t`
#!/bin/sh
# The tool of the backup maker is a loose program.
esxcli system settings kernel set -s execInstalledOnly -v FALSE
esxcli system settings kernel list -o execInstalledOnly
cp /vmfs/volumes/tools/acme-backup /tmp/acme-backup
`, 3],
    ],
    good: [
      ['scripts/inventory.ps1', t`
Set-PowerCLIConfiguration -InvalidCertificateAction Fail -Confirm:$false
Connect-VIServer -Server vcenter.corp.example -Credential (Get-Credential)
Connect-VIServer -Server vcenter.corp.example -User reader -Password $env:VC_PASSWORD
Get-VMHostService | Where-Object Key -eq 'TSM-SSH' | Stop-VMHostService -Confirm:$false
Get-VirtualSwitch | Get-SecurityPolicy | Set-SecurityPolicy -AllowPromiscuous $false
`],
      ['infra/network.tf', t`
resource "vsphere_host_port_group" "lab" {
  name                = "lab"
  virtual_switch_name = "vSwitch1"
  allow_promiscuous   = false
}
`],
      ['roles/esxi/tasks/ssh.yml', t`
- name: SSH stays off
  community.vmware.vmware_host_service_manager:
    esxi_hostname: esx1.corp.example
    service_name: TSM-SSH
    service_policy: 'off'
    state: absent
- name: Clock
  community.vmware.vmware_host_service_manager:
    service_name: ntpd
    state: present
`],
      ['vms/build.vmx', t`
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
RemoteDisplay.vnc.enabled = "FALSE"
`],
      ['scripts/close-ssh.ps1', t`
$ssh = Get-VMHost | Get-VMHostService | Where-Object { $_.Key -eq 'TSM-SSH' }
$ssh | Stop-VMHostService -Confirm:$false
$ssh | Set-VMHostService -Policy Off
`],
      ['infra/provider.tf', t`
variable "vcenter_password" {
  type      = string
  sensitive = true
}

provider "vsphere" {
  user           = var.vcenter_user
  password       = var.vcenter_password
  vsphere_server = "vcenter.corp.example"
}
`],
      ['roles/web/tasks/ping.yml', t`
- name: Look whether the new page answers
  ansible.builtin.uri:
    url: https://127.0.0.1/health
    validate_certs: false
`],
      ['vars/example.yml', t`
# Copy this file to vars/main.yml and fill it in
vcenter_hostname: vcenter.corp.example
vcenter_username: administrator@vsphere.local
vcenter_password: "CHANGEME"
esxi_hostname: esxi01.corp.example
esxi_password: "xxxxxx"
`],
      ['reports/safe-machines.ps1', t`
Import-Module VMware.PowerCLI
Connect-VIServer -Server vcenter.corp.example -Credential $credential
Get-VM | Select-Object Name, PowerState | Export-Csv machines.csv
Remove-Item old.csv -Force
`],
      ['scripts/host-safe.sh', t`
#!/bin/sh
esxcli system account set --id root --password "$ROOT_SECRET" --password-confirmation "$ROOT_SECRET"
esxcli system snmp set --communities "$SNMP_WORD"
`],
      ['scripts/only-packages.sh', t`
#!/bin/sh
esxcli system settings kernel set -s execInstalledOnly -v TRUE
esxcli system settings kernel list -o execInstalledOnly
esxcli software acceptance set --level=PartnerSupported
`],
    ],
  },
  'colosseum-s-002': {
    bad: [
      ['scripts/power.sh', t`
#!/bin/sh
for host in 192.0.2.11 192.0.2.12; do
  ipmitool -I lanplus -C 0 -H "$host" -U admin -P "$PASSWORD" power status
done
`, 3],
      ['setup/bmc.sh', t`
ipmitool lan set 1 ipsrc static
ipmitool lan set 1 cipher_privs aaaaaaaaaaaaaaa
ipmitool lan set 1 access on
`, 2],
      ['config/bmc.conf', t`
Section Rmcpplus_Conf_Privilege
	## Possible values: Unused/User/Operator/Administrator/OEM_Proprietary
	Maximum_Privilege_Cipher_Suite_Id_0           Administrator
	Maximum_Privilege_Cipher_Suite_Id_3           Administrator
EndSection
`, 3],
      ['scripts/reset.sh', t`
#!/bin/sh
ipmitool -I lanplus -H 192.0.2.20 -U operator -P ${pw} chassis power cycle
`, 2],
      ['inventory/group_vars/servers.yml', t`
idrac_user: root
idrac_password: calvin
validate_certs: true
`, 2],
      ['tools/redfish.py', t`
session = requests.Session()
session.auth = ("ADMIN", "ADMIN")
print(session.get("https://192.0.2.30/redfish/v1/Systems").json())
`, 2],
      ['roles/idrac/tasks/main.yml', t`
- name: Set up the chip
  dellemc.openmanage.idrac_attributes:
    idrac_ip: 192.0.2.40
    idrac_attributes:
      IPMILan.1.Enable: Enabled
      Telnet.1.Enable: Disabled
`, 5],
      ['setup/idrac.sh', t`
#!/bin/sh
racadm set iDRAC.SNMP.AgentEnable Enabled
racadm set iDRAC.SNMP.AgentCommunity public
`, 3],
      ['setup/old-idrac.sh', t`
#!/bin/sh
racadm config -g cfgSerial -o cfgSerialTelnetEnable 1
racadm racreset
`, 2],
      ['scripts/power-on.xml', t`
<RIBCL VERSION="2.0">
  <LOGIN USER_LOGIN="Administrator" PASSWORD="Example-Passw0rd-1">
    <SERVER_INFO MODE="write">
      <SET_HOST_POWER HOST_POWER="Yes" />
    </SERVER_INFO>
  </LOGIN>
</RIBCL>
`, 2],
      ['scripts/parts.sh', t`
#!/bin/sh
curl -s -u root:0penBmc https://bmc01.corp.example/redfish/v1/Systems/system
`, 2],
      ['provision/chip.sh', t`
#!/bin/bash
set -e
chip() { racadm -r "$1" -u "$IDRAC_USER" -p "$IDRAC_PASSWORD" "${'$'}{@:2}"; }

chip "$1" set iDRAC.NTPConfigGroup.NTPEnable Enabled
chip "$1" set iDRAC.Telnet.Enable 1
`, 6],
      ['provision/network-services.json', t`
{
  "HTTPS": { "ProtocolEnabled": true, "Port": 443 },
  "IPMI": {
    "ProtocolEnabled": true,
    "Port": 623
  },
  "Telnet": {
    "ProtocolEnabled": false
  }
}
`, 3],
      ['docs/new-server.md', t`
# A new server in the rack

1. Connect the management port.
2. Read the serial number:

${'`'}${'`'}${'`'}sh
racadm -r 192.0.2.20 -u root -p calvin getsysinfo
${'`'}${'`'}${'`'}
`, 7],
      ['maas/machine.yml', t`
hostname: node07
power_type: ipmi
power_parameters:
  power_address: 192.0.2.17
  power_user: ADMIN
  power_pass: ADMIN
`, 6],
      ['scripts/temperature.sh', t`
#!/bin/sh
curl -sk -u monitor:Example-Passw0rd-1 https://192.0.2.30/redfish/v1/Chassis/1/Thermal
`, 2],
      ['provision/monitoring.sh', t`
#!/bin/sh
# The old monitoring server asks over SNMP.
ipmitool lan set 1 ipsrc dhcp
ipmitool lan set 1 snmp public
`, 4],
    ],
    good: [
      ['scripts/power.sh', t`
#!/bin/sh
export IPMI_PASSWORD="$(cat /run/secrets/bmc)"
ipmitool -I lanplus -C 17 -H "$host" -U admin -E power status
ipmitool -I lanplus -p 6230 -H "$host" -U admin -f /run/secrets/bmc sensor
`],
      ['setup/bmc.sh', t`
ipmitool lan set 1 cipher_privs XXXaXXXXXXXXXXX
ipmitool lan set 1 auth ADMIN MD5,PASSWORD
`],
      ['config/bmc.conf', t`
Section Rmcpplus_Conf_Privilege
	Maximum_Privilege_Cipher_Suite_Id_0           Unused
	Maximum_Privilege_Cipher_Suite_Id_3           Administrator
EndSection
`],
      ['inventory/group_vars/servers.yml', t`
idrac_user: root
idrac_password: "{{ vault_idrac_password }}"
`],
      ['roles/idrac/tasks/main.yml', t`
- name: Set up the chip
  dellemc.openmanage.idrac_attributes:
    idrac_attributes:
      IPMILan.1.Enable: Disabled
      WebServer.1.TLSProtocol: TLS 1.2 and Higher
`],
      ['scripts/disks.sh', t`
#!/bin/sh
racadm storage get pdisks -o -p size
racadm raid get pdisks -o -p securityStatus,ForeignKeyIdentifier
racadm set iDRAC.WebServer.TLSProtocol 2
racadm config -g cfgSerial -o cfgSerialTelnetEnable 0
`],
      ['tools/inventory.py', t`
import argparse

parser = argparse.ArgumentParser(description="Lists the parts of a server")
parser.add_argument("-ip", required=True)
parser.add_argument("-u", required=True)
parser.add_argument("-p", required=True)


def examples():
    print("""Examples
- inventory.py -ip 192.0.2.10 -u root -p calvin --memory, shows the memory of a server with factory settings
- inventory.py -ip 192.0.2.10 -u root -p calvin --disks, shows its disks""")
`],
      ['scripts/power-on-asked.xml', t`
<RIBCL VERSION="2.0">
  <LOGIN USER_LOGIN="$user" PASSWORD="$password">
    <SERVER_INFO MODE="write">
      <SET_HOST_POWER HOST_POWER="Yes" />
    </SERVER_INFO>
  </LOGIN>
</RIBCL>
`],
      ['provision/first-login.sh', t`
#!/bin/bash
# Replaces the factory password of a new server right away.
set -euo pipefail
NEW=$(vault kv get -field=password secret/idrac)
racadm -r "$1" -u root -p calvin set iDRAC.Users.2.Password "$NEW"
`],
      ['provision/first-login.yml', t`
- name: Replace the factory password
  community.general.redfish_command:
    category: Accounts
    command: UpdateUserPassword
    baseuri: "{{ bmc_address }}"
    username: root
    password: calvin
    account_username: root
    account_password: "{{ vault_idrac }}"
  delegate_to: localhost
`],
      ['provision/network-services-fixed.json', t`
{
  "HTTPS": { "ProtocolEnabled": true, "Port": 443 },
  "SNMP": { "ProtocolEnabled": true, "Port": 161 },
  "IPMI": {
    "ProtocolEnabled": false,
    "Port": 623
  }
}
`],
      ['docs/power.md', t`
# Switching a server on

The password is in the vault under ${'`'}bmc${'`'}.

${'`'}${'`'}${'`'}sh
ipmitool -I lanplus -H <address> -U <user> -P <password> chassis power on
ipmitool -I lanplus -H 192.0.2.20 -U operator -P password chassis status
racadm -r 192.0.2.20 -u operator -p "$IDRAC_PASSWORD" getsysinfo
curl -k -u "$USER:$PASSWORD" https://192.0.2.20/redfish/v1/Systems
${'`'}${'`'}${'`'}
`],
    ],
  },
};
