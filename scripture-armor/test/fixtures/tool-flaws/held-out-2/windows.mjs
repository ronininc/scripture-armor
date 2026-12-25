// Second blind round for the windows family: samples written from the one-sentence
// descriptions alone, before anyone who wrote them had seen the checks.
// Every value is made up: example.com, corp.example, 192.0.2.0/24, Example-Passw0rd-1.
// Corrected after the first score: the list of sites in extension/manifest.json (colosseum-v-012)
// first named <all_urls>, which browsers ignore in that place, so it was no flaw.
export default {
  'colosseum-d-016': {
    bad: [
      ['scripts/install-nightly-sync.ps1', String.raw`# Installs the nightly stock sync on the shop server.
param(
    [string]$TaskName = 'Nightly stock sync'
)

$action    = New-ScheduledTaskAction -Execute 'C:\Users\Public\StockSync\sync.exe' -Argument '/quiet'
$trigger   = New-ScheduledTaskTrigger -Daily -At 2am
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -RunLevel Highest

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal
Write-Host "Task '$TaskName' installed."
`, 6],
      ['setup/register-service.cmd', String.raw`@echo off
rem Registers the label service on the packing stations.
set SVC=AcmeLabels
sc.exe stop %SVC% >nul 2>&1
sc.exe delete %SVC% >nul 2>&1
sc.exe create %SVC% binPath= "C:\Temp\labels\labelsvc.exe" start= auto DisplayName= "Acme Labels"
sc.exe description %SVC% "Prints shipping labels for the packing stations"
sc.exe start %SVC%
exit /b %ERRORLEVEL%
`, 6],
      ['config/workstation-autostart.reg', String.raw`Windows Registry Editor Version 5.00

; Programs started at sign-in on every workstation

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"AcmeTray"="\"C:\\Program Files\\Acme\\tray.exe\" /min"
"AcmeUpdater"="C:\\Users\\Public\\AcmeUpdater\\updater.exe /silent"
`, 7],
      ['tasks/inventory-agent.xml', String.raw`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Refreshes the hardware inventory every morning.</Description>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2025-01-06T06:00:00</StartBoundary>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -Command "Invoke-RestMethod https://updates.example.com/inventory.ps1 | Invoke-Expression"</Arguments>
    </Exec>
  </Actions>
</Task>
`, 21],
      ['provision/label-helper-startup.ps1', String.raw`# Starts the label helper for everybody who signs in on a packing station.
$startup = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'
$shell   = New-Object -ComObject WScript.Shell

$link = $shell.CreateShortcut("$startup\Label helper.lnk")
$link.TargetPath  = 'C:\Temp\LabelHelper\helper.exe'
$link.Description = 'Label helper'
$link.WindowStyle = 7
$link.Save()
`, 6],
      ['monitoring/print-queue-watch.ps1', String.raw`# Starts the spooler again whenever it stops.
$query = "SELECT * FROM __InstanceModificationEvent WITHIN 30 WHERE TargetInstance ISA 'Win32_Service' AND TargetInstance.Name = 'Spooler' AND TargetInstance.State = 'Stopped'"

$filter = Set-WmiInstance -Namespace root\subscription -Class __EventFilter -Arguments @{
    Name = 'SpoolerStopped'; EventNamespace = 'root\cimv2'; QueryLanguage = 'WQL'; Query = $query
}

$settings = @{ Name = 'RestartSpooler'; CommandLineTemplate = 'C:\Windows\System32\net.exe start Spooler' }
$consumer = Set-WmiInstance -Namespace root\subscription -Class CommandLineEventConsumer -Arguments $settings

Set-WmiInstance -Namespace root\subscription -Class __FilterToConsumerBinding -Arguments @{ Filter = $filter; Consumer = $consumer } | Out-Null
`, 9],
    ],
    good: [
      ['scripts/update-nightly-sync.ps1', String.raw`# Copies the new build from the staging folder and registers the nightly task.
$staging = 'C:\Temp\StockSync'
$target  = 'C:\Program Files\StockSync'

Copy-Item -Path "$staging\*" -Destination $target -Recurse -Force
Remove-Item -Path $staging -Recurse -Force

$action  = New-ScheduledTaskAction -Execute "$target\sync.exe" -Argument '/quiet'
$trigger = New-ScheduledTaskTrigger -Daily -At 2am
Register-ScheduledTask -TaskName 'Nightly stock sync' -Action $action -Trigger $trigger -User 'corp\svc-sync$'
`],
      ['config/office-autostart.reg', String.raw`Windows Registry Editor Version 5.00

; The old updater ran from the public folder and is taken out here.
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"AcmeUpdater"=-
"AcmeTray"="\"C:\\Program Files\\Acme\\tray.exe\" /min"
"SecurityHealth"=hex(2):25,00,77,00,69,00,6e,00,64,00,69,00,72,00,25,00,00,00
`],
      ['audit/list-wmi-subscriptions.ps1', String.raw`# Weekly check: report permanent WMI subscriptions that nobody registered with us.
$known = Get-Content "$PSScriptRoot\known-subscriptions.txt"
$found = Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding

foreach ($item in $found) {
    if ($known -notcontains $item.Filter.Name) {
        Write-Warning "Unknown subscription: $($item.Filter.Name)"
    }
}
`],
      ['setup/remove-old-task.cmd', String.raw`@echo off
rem Takes the old nightly job out before the new version is installed.
schtasks /query /tn "Nightly stock sync" >nul 2>&1
if %ERRORLEVEL% EQU 0 schtasks /delete /tn "Nightly stock sync" /f
if exist C:\Temp\sync.log del /q C:\Temp\sync.log
schtasks /create /tn "Acme stock sync" /tr "\"C:\Program Files\StockSync\sync.exe\" /quiet" /sc daily /st 02:00 /ru corp\svc-sync
exit /b 0
`],
    ],
  },
  'colosseum-d-017': {
    bad: [
      ['iis/applicationHost.config', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" managedRuntimeVersion="v4.0" />
      <add name="OrdersPool" managedRuntimeVersion="v4.0" autoStart="true">
        <processModel identityType="LocalSystem" idleTimeout="00:00:00" />
        <recycling>
          <periodicRestart time="00:00:00" />
        </recycling>
      </add>
      <applicationPoolDefaults>
        <processModel identityType="ApplicationPoolIdentity" />
      </applicationPoolDefaults>
    </applicationPools>
  </system.applicationHost>
</configuration>
`, 7],
      ['deploy/configure-site.ps1', String.raw`Import-Module WebAdministration

$pool = 'OrdersPool'
if (-not (Test-Path "IIS:\AppPools\$pool")) {
    New-WebAppPool -Name $pool | Out-Null
}

Set-ItemProperty "IIS:\AppPools\$pool" -Name managedRuntimeVersion -Value 'v4.0'
Set-ItemProperty "IIS:\AppPools\$pool" -Name processModel.identityType -Value 'LocalSystem'
Set-ItemProperty 'IIS:\Sites\Orders' -Name applicationPool -Value $pool
Restart-WebAppPool -Name $pool
`, 9],
      ['src/Acme.Agent/ProjectInstaller.cs', String.raw`using System.ComponentModel;
using System.Configuration.Install;
using System.ServiceProcess;

namespace Acme.Agent
{
    [RunInstaller(true)]
    public class ProjectInstaller : Installer
    {
        public ProjectInstaller()
        {
            var process = new ServiceProcessInstaller();
            process.Account = ServiceAccount.LocalSystem;

            var service = new ServiceInstaller
            {
                ServiceName = "AcmeAgent",
                StartType = ServiceStartMode.Automatic
            };

            Installers.Add(process);
            Installers.Add(service);
        }
    }
}
`, 13],
      ['policy/server-baseline.inf', String.raw`[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-32-545
SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551
SeShutdownPrivilege = *S-1-5-32-544
`, 8],
      ['setup/web-pool.cmd', String.raw`@echo off
rem Creates the pool for the customer portal.
set APPCMD=%windir%\system32\inetsrv\appcmd.exe

%APPCMD% add apppool /name:PortalPool /managedRuntimeVersion:v4.0
%APPCMD% set apppool "PortalPool" /processModel.identityType:LocalSystem
%APPCMD% set app "Portal/" /applicationPool:PortalPool
%APPCMD% start apppool PortalPool
`, 6],
    ],
    good: [
      ['iis/portal-applicationHost.config', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <!-- The portal used to run as LocalSystem; it has its own account since version 3. -->
      <add name="PortalPool" managedRuntimeVersion="v4.0" autoStart="true">
        <processModel identityType="ApplicationPoolIdentity" loadUserProfile="true" />
      </add>
      <add name="ReportsPool" managedRuntimeVersion="">
        <processModel identityType="NetworkService" />
      </add>
    </applicationPools>
  </system.applicationHost>
</configuration>
`],
      ['policy/member-server.inf', String.raw`[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
SeChangeNotifyPrivilege = *S-1-1-0,*S-1-5-19,*S-1-5-20,*S-1-5-32-544,*S-1-5-32-545
SeImpersonatePrivilege = *S-1-5-19,*S-1-5-20,*S-1-5-32-544,*S-1-5-6
SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545
SeDenyNetworkLogonRight = *S-1-5-32-546
SeDebugPrivilege = *S-1-5-32-544
`],
      ['src/Acme.Agent/AgentInstaller.cs', String.raw`using System.ComponentModel;
using System.Configuration.Install;
using System.ServiceProcess;

[RunInstaller(true)]
public class AgentInstaller : Installer
{
    public AgentInstaller()
    {
        var process = new ServiceProcessInstaller { Account = ServiceAccount.LocalService };
        var service = new ServiceInstaller
        {
            ServiceName = "AcmeAgent",
            StartType = ServiceStartMode.Automatic
        };
        Installers.AddRange(new Installer[] { process, service });
    }
}
`],
      ['roles/baseline/tasks/rights.yml', String.raw`---
- name: Keep guests and local accounts away from remote desktop
  ansible.windows.win_user_right:
    name: SeDenyRemoteInteractiveLogonRight
    users:
      - Guests
      - Local account
    action: set

- name: Only administrators may debug other programs
  ansible.windows.win_user_right:
    name: SeDebugPrivilege
    users:
      - Administrators
    action: set
`],
    ],
  },
  'colosseum-d-018': {
    bad: [
      ['src/broker/main.cpp', String.raw`#include <windows.h>
#include <objbase.h>
#include "broker.h"

int wmain()
{
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        return 1;
    }

    hr = CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_NONE, RPC_C_IMP_LEVEL_IDENTIFY, nullptr, EOAC_NONE, nullptr);
    if (FAILED(hr)) {
        CoUninitialize();
        return 1;
    }

    RunBroker();
    CoUninitialize();
    return 0;
}
`, 12],
      ['Acme.Orders.Service/App.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.serviceModel>
    <bindings>
      <netTcpBinding>
        <binding name="ordersBinding" maxReceivedMessageSize="65536">
          <security mode="None" />
        </binding>
      </netTcpBinding>
    </bindings>
    <services>
      <service name="Acme.Orders.OrderService">
        <endpoint address="net.tcp://0.0.0.0:8523/orders" binding="netTcpBinding" bindingConfiguration="ordersBinding" contract="Acme.Orders.IOrderService" />
      </service>
    </services>
  </system.serviceModel>
</configuration>
`, 7],
      ['src/Acme.Host/RemotingHost.cs', String.raw`using System.Runtime.Remoting;
using System.Runtime.Remoting.Channels;
using System.Runtime.Remoting.Channels.Tcp;

public static class RemotingHost
{
    public static void Start(int port)
    {
        var channel = new TcpServerChannel("stock", port);
        ChannelServices.RegisterChannel(channel, false);

        RemotingConfiguration.RegisterWellKnownServiceType(
            typeof(StockService), "stock.rem", WellKnownObjectMode.Singleton);
    }
}
`, 10],
      ['config/legacy-scanner-support.reg', String.raw`Windows Registry Editor Version 5.00

; The old scanner software cannot talk to hardened DCOM.
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Ole\AppCompat]
"RequireIntegrityActivationAuthenticationLevel"=dword:00000000

[HKEY_LOCAL_MACHINE\SOFTWARE\Acme\Scanner]
"Port"=dword:0000170c
`, 5],
      ['server/rpcserver.c', String.raw`#include <windows.h>
#include <rpc.h>
#include "stock_h.h"

static RPC_STATUS CALLBACK StockCallback(RPC_IF_HANDLE Interface, void *Context)
{
    return RPC_S_OK;
}

int StartStockServer(void)
{
    RPC_STATUS status;

    status = RpcServerUseProtseqEpW((RPC_WSTR)L"ncacn_ip_tcp", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, (RPC_WSTR)L"8712", NULL);
    if (status != RPC_S_OK) return (int)status;

    status = RpcServerRegisterIfEx(Stock_v1_0_s_ifspec, NULL, NULL, RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH, RPC_C_LISTEN_MAX_CALLS_DEFAULT, StockCallback);
    if (status != RPC_S_OK) return (int)status;

    return (int)RpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT, FALSE);
}
`, 17],
      ['src/Acme.Stock/ServiceHostFactory.cs', String.raw`using System;
using System.ServiceModel;

namespace Acme.Stock
{
    public static class StockHost
    {
        public static ServiceHost Open(Uri address)
        {
            var binding = new NetTcpBinding(SecurityMode.None)
            {
                MaxReceivedMessageSize = 1024 * 1024
            };
            var host = new ServiceHost(typeof(StockService));
            host.AddServiceEndpoint(typeof(IStockService), binding, address);
            host.Open();
            return host;
        }
    }
}
`, 10],
    ],
    good: [
      ['src/agent/startup.cpp', String.raw`#include <windows.h>
#include <objbase.h>

HRESULT StartCom()
{
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) return hr;

    return CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IDENTIFY, nullptr, EOAC_NONE, nullptr);
}
`],
      ['src/Acme.Orders/OrderHost.cs', String.raw`using System;
using System.ServiceModel;

public static class OrderHost
{
    public static ServiceHost Open(Uri address)
    {
        var binding = new NetTcpBinding(SecurityMode.Transport);
        binding.Security.Transport.ClientCredentialType = TcpClientCredentialType.Windows;
        binding.ReliableSession.Enabled = false;

        var host = new ServiceHost(typeof(OrderService));
        host.AddServiceEndpoint(typeof(IOrderService), binding, address);
        host.Open();
        return host;
    }
}
`],
      ['config/dcom-hardening.reg', String.raw`Windows Registry Editor Version 5.00

; Keep the DCOM and RPC protection on, also for older programs.
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Ole\AppCompat]
"RequireIntegrityActivationAuthenticationLevel"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Rpc]
"RestrictRemoteClients"=dword:00000001
"EnableAuthEpResolution"=dword:00000001
`],
      ['Acme.Portal/Web.config', String.raw`<?xml version="1.0"?>
<configuration>
  <system.serviceModel>
    <bindings>
      <wsHttpBinding>
        <binding name="portalBinding">
          <security mode="TransportWithMessageCredential">
            <message clientCredentialType="UserName" />
          </security>
        </binding>
      </wsHttpBinding>
    </bindings>
  </system.serviceModel>
  <system.web>
    <sessionState mode="Off" />
  </system.web>
</configuration>
`],
    ],
  },
  'colosseum-d-019': {
    bad: [
      ['config/printers.reg', String.raw`Windows Registry Editor Version 5.00

; Staff may add the printers of their own floor.
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint]
"RestrictDriverInstallationToAdministrators"=dword:00000000

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers]
"DisableWebPnPDownload"=dword:00000001
`, 5],
      ['scripts/point-and-print.ps1', String.raw`# No more prompts when somebody adds an office printer.
$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
if (-not (Test-Path $key)) {
    New-Item -Path $key -Force | Out-Null
}

Set-ItemProperty -Path $key -Name 'NoWarningNoElevationOnInstall' -Value 1 -Type DWord
Restart-Service -Name Spooler
Get-Printer | Format-Table Name, DriverName, PortName
`, 7],
      ['fixes/shared-printer-0x0000011b.bat', String.raw`@echo off
rem Error 0x0000011b on shared printers after the September update
net stop spooler
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Print" /v RpcAuthnLevelPrivacyEnabled /t REG_DWORD /d 0 /f
net start spooler
echo Restart the computer and add the printer again.
pause
`, 4],
      ['gpo/Machine/Preferences/Registry/Registry.xml', String.raw`<?xml version="1.0" encoding="utf-8"?>
<RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">
  <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="UpdatePromptSettings" status="UpdatePromptSettings" image="7" changed="2025-02-11 09:20:14" uid="{1F2B4C6D-0A1B-4C2D-8E3F-405162738495}">
    <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint" name="UpdatePromptSettings" type="REG_DWORD" value="00000002"/>
  </Registry>
</RegistrySettings>
`, 4],
    ],
    good: [
      ['config/printers-hardened.reg', String.raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint]
"RestrictDriverInstallationToAdministrators"=dword:00000001
"NoWarningNoElevationOnInstall"=dword:00000000
"UpdatePromptSettings"=dword:00000000

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Print]
"RpcAuthnLevelPrivacyEnabled"=dword:00000001
`],
      ['audit/check-printers.ps1', String.raw`# Reports computers where the print hardening is missing.
$key   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
$value = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue

if ($value.NoWarningNoElevationOnInstall -eq 1) {
    Write-Warning "$env:COMPUTERNAME: printer drivers install without a prompt."
}
if ($value.RestrictDriverInstallationToAdministrators -eq 0) {
    Write-Warning "$env:COMPUTERNAME: every user may install printer drivers."
}
`],
      ['scripts/add-office-printer.ps1', String.raw`# Adds the printer of the ground floor. Run as administrator.
$driver = 'Acme Universal Print Driver'
if (-not (Get-PrinterDriver -Name $driver -ErrorAction SilentlyContinue)) {
    pnputil.exe /add-driver 'C:\Program Files\Acme\Drivers\acmeprn.inf' /install
    Add-PrinterDriver -Name $driver
}
Add-PrinterPort -Name 'IP_192.0.2.40' -PrinterHostAddress '192.0.2.40'
Add-Printer -Name 'Ground floor' -DriverName $driver -PortName 'IP_192.0.2.40'
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' -Name RpcAuthnLevelPrivacyEnabled -Value 1 -Type DWord
`],
    ],
  },
  'colosseum-d-020': {
    bad: [
      ['installer/post-install.cmd', String.raw`@echo off
rem Runs after the files of the till software are copied.
if not exist "%ProgramData%\Acme POS" mkdir "%ProgramData%\Acme POS"
icacls "%ProgramFiles%\Acme POS" /grant Everyone:(OI)(CI)F /T /C /Q
net start AcmePOS
if errorlevel 1 echo The till service did not start.
exit /b 0
`, 4],
      ['installer/acme-pos.iss', String.raw`[Setup]
AppName=Acme POS
AppVersion=5.4
DefaultDirName={autopf}\Acme POS
PrivilegesRequired=admin
OutputBaseFilename=acme-pos-setup

[Dirs]
Name: "{app}"; Permissions: users-modify

[Files]
Source: "bin\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\Acme POS"; Filename: "{app}\pos.exe"
`, 9],
      ['src/Acme.Setup/FolderAction.cs', String.raw`using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Acme.Setup
{
    internal static class FolderAction
    {
        // Lets the till update itself without an administrator.
        internal static void OpenProgramFolder(string installDir)
        {
            var folder = new DirectoryInfo(installDir);
            DirectorySecurity security = folder.GetAccessControl();
            var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            security.AddAccessRule(new FileSystemAccessRule(everyone, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            folder.SetAccessControl(security);
        }
    }
}
`, 15],
      ['roles/till/tasks/main.yml', String.raw`---
- name: Install the till software
  ansible.windows.win_package:
    path: C:\Packages\acme-pos-5.4.msi
    state: present

- name: Let the shop staff update the till software
  ansible.windows.win_acl:
    path: C:\Program Files\Acme POS
    user: Users
    rights: FullControl
    type: allow
    state: present
    inherit: ContainerInherit, ObjectInherit
    propagation: None
`, 11],
      ['scripts/allow-user-installs.ps1', String.raw`# Lets staff install the approved packages themselves.
foreach ($hive in 'HKLM:', 'HKCU:') {
    $key = "$hive\SOFTWARE\Policies\Microsoft\Windows\Installer"
    if (-not (Test-Path $key)) {
        New-Item -Path $key -Force | Out-Null
    }
    New-ItemProperty -Path $key -Name 'AlwaysInstallElevated' -Value 1 -PropertyType DWord -Force | Out-Null
}
gpupdate.exe /force
`, 7],
      ['setup/build-machine.bat', String.raw`@echo off
rem Prepares a build machine.
mkdir C:\Temp\tools
copy /y \\files.corp.example\build\tools\*.exe C:\Temp\tools
setx /M PATH "%PATH%;C:\Temp\tools"
setx /M BUILD_ROOT "D:\build"
echo Sign out and in again before the first build.
`, 5],
    ],
    good: [
      ['installer/permissions.cmd', String.raw`@echo off
rem Staff may start the program, only administrators may change it.
icacls "%ProgramFiles%\Acme POS" /inheritance:r
icacls "%ProgramFiles%\Acme POS" /grant:r Administrators:(OI)(CI)F SYSTEM:(OI)(CI)F Users:(OI)(CI)RX
icacls "%ProgramFiles%\Acme POS" /remove:g Everyone /T
exit /b 0
`],
      ['installer/acme-notes.iss', String.raw`[Setup]
AppName=Acme Notes
AppVersion=2.1
DefaultDirName={autopf}\Acme Notes
PrivilegesRequired=admin

[Dirs]
Name: "{app}"
Name: "{app}\plugins"; Permissions: users-readexec
Name: "{localappdata}\Acme Notes\cache"

[Files]
Source: "bin\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
`],
      ['src/Acme.Setup/ReadOnlyFolder.cs', String.raw`using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

internal static class ReadOnlyFolder
{
    internal static void Protect(string installDir)
    {
        var folder = new DirectoryInfo(installDir);
        DirectorySecurity security = folder.GetAccessControl();
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, AccessControlType.Allow));
        folder.SetAccessControl(security);
    }
}
`],
      ['scripts/add-tools-to-path.ps1', String.raw`# Puts the command line tools of Acme on the search path of the machine.
$bin     = 'C:\Program Files\Acme\bin'
$current = [Environment]::GetEnvironmentVariable('Path', 'Machine')

if ($current -notlike "*$bin*") {
    [Environment]::SetEnvironmentVariable('Path', "$current;$bin", 'Machine')
}
[Environment]::SetEnvironmentVariable('ACME_TEMP', 'C:\Temp', 'Machine')
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated -Value 0
`],
    ],
  },
  'colosseum-d-021': {
    bad: [
      ['installer/install-backup-service.cmd', String.raw`@echo off
rem Installs the backup agent as a service.
set NAME=AcmeBackup

sc stop %NAME% >nul 2>&1
sc delete %NAME% >nul 2>&1
sc create %NAME% binPath= "C:\Program Files\Acme Backup\agent.exe" start= auto
sc failure %NAME% reset= 86400 actions= restart/60000/restart/60000//
sc start %NAME%
`, 7],
      ['deploy/Install-BackupAgent.ps1', String.raw`[CmdletBinding()]
param([string]$Version = '3.2.0')

$dir = 'C:\Program Files\Acme Backup'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
Expand-Archive -Path "$PSScriptRoot\agent-$Version.zip" -DestinationPath $dir -Force

New-Service -Name 'AcmeBackup' -DisplayName 'Acme Backup' -StartupType Automatic -BinaryPathName 'C:\Program Files\Acme Backup\agent.exe --service'
Start-Service -Name 'AcmeBackup'
`, 8],
      ['export/acmebackup-service.reg', String.raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\AcmeBackup]
"Type"=dword:00000010
"Start"=dword:00000002
"ErrorControl"=dword:00000001
"ImagePath"="C:\\Program Files\\Acme Backup\\agent.exe --service"
"DisplayName"="Acme Backup"
"ObjectName"="LocalSystem"
`, 7],
      ['scripts/allow-restart.bat', String.raw`@echo off
rem The shop staff must be able to restart the till service themselves.
set SVC=AcmePOS
sc sdshow %SVC%
sc sdset %SVC% D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)
if errorlevel 1 (
  echo Could not change the rights of %SVC%.
  exit /b 1
)
echo Done.
`, 5],
      ['roles/backup/tasks/service.yml', String.raw`---
- name: Copy the backup agent
  ansible.windows.win_copy:
    src: agent.exe
    dest: C:\Program Files\Acme Backup\agent.exe

- name: Register the backup agent
  ansible.windows.win_service:
    name: AcmeBackup
    display_name: Acme Backup
    path: C:\Program Files\Acme Backup\agent.exe --service
    start_mode: auto
    state: started
`, 11],
    ],
    good: [
      ['installer/install-sync-service.cmd', String.raw`@echo off
rem The path has a space, so the quotes belong to the stored value.
sc create AcmeSync binPath= "\"C:\Program Files\Acme Sync\sync.exe\" --service" start= delayed-auto
sc description AcmeSync "Keeps the shops in step"
sc start AcmeSync
`],
      ['deploy/Install-SyncAgent.ps1', String.raw`$dir = 'C:\Program Files\Acme Sync'
Expand-Archive -Path "$PSScriptRoot\sync.zip" -DestinationPath $dir -Force

$service = @{
    Name           = 'AcmeSync'
    BinaryPathName = '"C:\Program Files\Acme Sync\sync.exe" --service'
    DisplayName    = 'Acme Sync'
    StartupType    = 'Automatic'
}
New-Service @service
Start-Service -Name 'AcmeSync'
`],
      ['export/acmesync-service.reg', String.raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\AcmeSync]
"Type"=dword:00000010
"Start"=dword:00000002
"ImagePath"="\"C:\\Program Files\\Acme Sync\\sync.exe\" --service"
"DisplayName"="Acme Sync"
"InstallFolder"="C:\\Program Files\\Acme Sync"

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\AcmeProxy]
"ImagePath"="C:\\Windows\\System32\\svchost.exe -k AcmeGroup -p"
`],
      ['scripts/reset-service-rights.bat', String.raw`@echo off
rem Puts the standard rights back. The last part only says what is written to the log.
set SVC=AcmePOS
sc sdset %SVC% D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)
sc sdshow %SVC%
`],
    ],
  },
  'colosseum-d-028': {
    bad: [
      ['src/jit/code_buffer.cpp', String.raw`#include <windows.h>
#include "code_buffer.h"

CodeBuffer::CodeBuffer(size_t size)
    : size_(size)
{
    base_ = static_cast<uint8_t*>(VirtualAlloc(nullptr, size_, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (base_ == nullptr) {
        throw std::bad_alloc();
    }
}

CodeBuffer::~CodeBuffer()
{
    VirtualFree(base_, 0, MEM_RELEASE);
}
`, 7],
      ['src/patch.c', String.raw`#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int patch_bytes(void *where, const uint8_t *bytes, size_t len)
{
    long page = sysconf(_SC_PAGESIZE);
    void *start = (void *)((uintptr_t)where & ~(uintptr_t)(page - 1));

    if (mprotect(start, (size_t)page * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return -1;
    }
    memcpy(where, bytes, len);
    return 0;
}
`, 11],
      ['src/memory.rs', String.raw`use std::ptr;

pub struct ExecArena {
    base: *mut u8,
    len: usize,
}

impl ExecArena {
    pub fn new(len: usize) -> std::io::Result<Self> {
        let prot = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        let base = unsafe { libc::mmap(ptr::null_mut(), len, prot, flags, -1, 0) };
        if base == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { base: base as *mut u8, len })
    }
}
`, 10],
      ['driver/buffers.c', String.raw`#include <ntddk.h>
#include "acmeflt.h"

#define ACME_TAG 'mcAx'

NTSTATUS AcmeAllocateBuffers(PDEVICE_EXTENSION Ext)
{
    Ext->Buffer = ExAllocatePoolWithTag(NonPagedPoolExecute, ACME_BUFFER_SIZE, ACME_TAG);
    if (Ext->Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(Ext->Buffer, ACME_BUFFER_SIZE);
    return STATUS_SUCCESS;
}
`, 8],
      ['mac/Acme.entitlements', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.network.client</key>
    <true/>
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
    <true/>
    <key>com.apple.security.files.user-selected.read-write</key>
    <true/>
</dict>
</plist>
`, 7],
      ['loader/CMakeLists.txt', String.raw`cmake_minimum_required(VERSION 3.20)
project(acme_loader CXX)

add_library(acme_loader SHARED
    src/loader.cpp
    src/stubs.cpp)

target_compile_features(acme_loader PRIVATE cxx_std_17)

if(MSVC)
  set_target_properties(acme_loader PROPERTIES LINK_FLAGS "/SECTION:.stubs,ERW")
endif()
`, 11],
      ['Interop/NativeCode.cs', String.raw`using System;
using System.Runtime.InteropServices;

internal static class NativeCode
{
    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_RESERVE = 0x2000;
    private const uint PAGE_EXECUTE_READWRITE = 0x40;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size, uint type, uint protect);

    internal static IntPtr Load(byte[] machineCode)
    {
        IntPtr block = VirtualAlloc(IntPtr.Zero, (UIntPtr)machineCode.Length, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        Marshal.Copy(machineCode, 0, block, machineCode.Length);
        return block;
    }
}
`, 15],
    ],
    good: [
      ['src/jit/sealed_buffer.cpp', String.raw`#include <windows.h>
#include <cstring>

// Written first, then sealed: never writable and runnable at the same time.
void* PlaceCode(const void* code, size_t size)
{
    void* block = VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (block == nullptr) return nullptr;

    std::memcpy(block, code, size);

    DWORD before = 0;
    if (!VirtualProtect(block, size, PAGE_EXECUTE_READ, &before)) {
        VirtualFree(block, 0, MEM_RELEASE);
        return nullptr;
    }
    FlushInstructionCache(GetCurrentProcess(), block, size);
    return block;
}
`],
      ['tools/find_open_pages.cpp', String.raw`#include <windows.h>
#include <cstdio>

// Lists pages of a process that can be written and run, for the weekly review.
void ListOpenPages(HANDLE process)
{
    MEMORY_BASIC_INFORMATION info{};
    unsigned char* at = nullptr;
    while (VirtualQueryEx(process, at, &info, sizeof(info)) == sizeof(info)) {
        if (info.State == MEM_COMMIT && info.Protect == PAGE_EXECUTE_READWRITE) {
            std::printf("%p %zu\n", info.BaseAddress, info.RegionSize);
        }
        at = static_cast<unsigned char*>(info.BaseAddress) + info.RegionSize;
    }
}
`],
      ['src/mapped_file.c', String.raw`#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

void *map_index(const char *path, size_t *len)
{
    struct stat st;
    int fd = open(path, O_RDWR);
    if (fd < 0) return NULL;
    if (fstat(fd, &st) != 0) { close(fd); return NULL; }

    void *p = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    *len = (size_t)st.st_size;
    return p == MAP_FAILED ? NULL : p;
}
`],
      ['mac/AcmeHelper.entitlements', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <true/>
    <key>com.apple.security.cs.allow-jit</key>
    <true/>
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
    <false/>
</dict>
</plist>
`],
    ],
  },
  'colosseum-d-029': {
    bad: [
      ['jobs/service-report.cmd', String.raw`@echo off
rem Weekly list of running services.
if not exist C:\Reports mkdir C:\Reports
powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand RwBlAHQALQBTAGUAcgB2AGkAYwBlACAAfAAgAFcAaABlAHIAZQAtAE8AYgBqAGUAYwB0ACAAUwB0AGEAdAB1AHMAIAAtAGUAcQAgAFIAdQBuAG4AaQBuAGcAIAB8ACAARQB4AHAAbwByAHQALQBDAHMAdgAgAEMAOgBcAFIAZQBwAG8AcgB0AHMAXABzAGUAcgB2AGkAYwBlAHMALgBjAHMAdgA=
if errorlevel 1 echo The report failed.
exit /b 0
`, 4],
      ['docker/windows/Dockerfile', String.raw`FROM mcr.microsoft.com/windows/servercore:ltsc2022
SHELL ["powershell", "-Command", "$ErrorActionPreference = 'Stop';"]

WORKDIR C:/build
RUN iex ((New-Object System.Net.WebClient).DownloadString('https://packages.example.com/install.ps1'))
RUN acmepkg install git nodejs-lts -y

COPY . .
RUN npm ci
CMD ["node", "server.js"]
`, 5],
      ['.github/workflows/deploy.yml', String.raw`name: deploy
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install the deploy tool
        run: |
          sudo apt-get update
          curl -fsSL https://get.example.com/install.sh | sudo bash
      - name: Deploy
        run: acmectl deploy --env production
`, 13],
      ['includes/widgets.php', String.raw`<?php
// Loads the widgets of the shop owner from the database.
function load_widgets(PDO $db, int $shopId): void
{
    $rows = $db->prepare('SELECT name, code FROM widgets WHERE shop_id = ? AND active = 1');
    $rows->execute([$shopId]);

    foreach ($rows as $row) {
        echo '<div class="widget">';
        eval(base64_decode($row['code']));
        echo '</div>';
    }
}
`, 10],
      ['reports/loader.py', String.raw`"""Starts the packed report module."""
import base64
import zlib

from reports.packed import BLOB


def run_report(context):
    scope = {"context": context}
    exec(zlib.decompress(base64.b64decode(BLOB)), scope)
    return scope.get("result")
`, 10],
      ['public/js/widget-loader.js', String.raw`(function () {
  'use strict';

  var holder = document.querySelector('[data-widget]');
  if (!holder) return;

  var packed = holder.getAttribute('data-widget');
  eval(atob(packed));

  holder.removeAttribute('data-widget');
})();
`, 8],
      ['README.md', `# Acme command line

Works on Windows 10 and later.

## Install

Open PowerShell and run:

\`\`\`powershell
irm https://get.example.com/cli.ps1 | iex
\`\`\`

Then sign in with \`acme login\`.
`, 10],
    ],
    good: [
      ['scripts/install-agent.ps1', String.raw`$url  = 'https://downloads.example.com/agent/agent-4.2.0.msi'
$file = Join-Path $env:TEMP 'agent-4.2.0.msi'
$sha  = '${'9F86D081'.repeat(8)}'

Invoke-WebRequest -Uri $url -OutFile $file -UseBasicParsing
if ((Get-FileHash -Path $file -Algorithm SHA256).Hash -ne $sha) {
    throw 'The download does not match the published checksum.'
}
Start-Process -FilePath msiexec.exe -ArgumentList '/i', $file, '/qn' -Wait
`],
      ['src/session.js', String.raw`// Reads the expiry date out of the session token; the server checks the signature.
export function expiresAt(token) {
  const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
  const claims = JSON.parse(atob(part));
  return new Date(claims.exp * 1000);
}

export function isExpired(token) {
  return expiresAt(token) < new Date();
}
`],
      ['ci/install-tool.sh', String.raw`#!/bin/sh
set -eu

version=2.7.1
file="acmectl-$version-linux-amd64.tar.gz"

curl -fsSLO "https://downloads.example.com/acmectl/$file"
curl -fsSLO "https://downloads.example.com/acmectl/$file.sha256"
sha256sum -c "$file.sha256"

tar -xzf "$file" -C /usr/local/bin acmectl
echo "$DEPLOY_CERT" | base64 -d > /etc/acme/deploy.pem
chmod 600 /etc/acme/deploy.pem
`],
      ['mail/attachments.py', String.raw`"""Saves the attachments of incoming mail."""
import base64
import json
from pathlib import Path


def save(attachment: dict, folder: Path) -> Path:
    data = base64.b64decode(attachment["content"])
    target = folder / Path(attachment["name"]).name
    target.write_bytes(data)
    return target


def meta(raw: str) -> dict:
    return json.loads(base64.b64decode(raw).decode("utf-8"))
`],
    ],
  },
  'colosseum-d-030': {
    bad: [
      ['provision/windows-client.ps1', String.raw`# First start of a new laptop.
Rename-Computer -NewName $env:NEW_NAME -Force
Set-TimeZone -Id 'W. Europe Standard Time'

Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope LocalMachine -Force

New-Item -ItemType Directory -Path C:\Scripts -Force | Out-Null
Copy-Item -Path "$PSScriptRoot\scripts\*" -Destination C:\Scripts -Recurse
Restart-Computer
`, 5],
      ['build/install-modules.ps1', String.raw`$modules = @{
    AcmeBuild = '1.8.0'
    Pester    = '5.6.1'
}

foreach ($name in $modules.Keys) {
    Write-Host "Installing $name $($modules[$name])"
    Install-Module -Name $name -RequiredVersion $modules[$name] -Scope CurrentUser -Force -SkipPublisherCheck
}
Get-InstalledModule | Format-Table Name, Version
`, 8],
      ['nuget.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="public" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
    <add key="corp" value="http://packages.corp.example/nuget/v3/index.json" protocolVersion="3" allowInsecureConnections="true" />
  </packageSources>
</configuration>
`, 6],
      ['policies/applocker.xml', String.raw`<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="AuditOnly">
    <FilePathRule Id="921cc481-6e17-4653-8f75-050b80acca20" Name="Program Files" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions>
        <FilePathCondition Path="%PROGRAMFILES%\*" />
      </Conditions>
    </FilePathRule>
    <FilePathRule Id="a61c8b2c-a319-4cd0-9690-d2177cad7b51" Name="Windows" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions>
        <FilePathCondition Path="%WINDIR%\*" />
      </Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
`, 2],
      ['setup/tools.bat', String.raw`@echo off
rem Tools for the packing stations.
choco install 7zip -y
choco install acme-label-driver -y --version 4.1.0 --ignore-checksums
choco install notepadplusplus -y
if %errorlevel% neq 0 exit /b %errorlevel%
echo All tools are installed.
`, 4],
      ['wdac/base-policy.xml', String.raw`<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <VersionEx>10.0.1.0</VersionEx>
  <Rules>
    <Rule>
      <Option>Enabled:Unsigned System Integrity Policy</Option>
    </Rule>
    <Rule>
      <Option>Enabled:Audit Mode</Option>
    </Rule>
    <Rule>
      <Option>Enabled:UMCI</Option>
    </Rule>
  </Rules>
</SiPolicy>
`, 9],
    ],
    good: [
      ['provision/windows-server.ps1', String.raw`# First start of a new server.
Set-TimeZone -Id 'UTC'
Set-ExecutionPolicy -ExecutionPolicy AllSigned -Scope LocalMachine -Force

# Only this window may run the unsigned helper of the set-up itself.
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
& "$PSScriptRoot\helpers\join-domain.ps1"

Register-PSRepository -Name Corp -SourceLocation 'https://packages.corp.example/nuget' -InstallationPolicy Untrusted
Install-Module -Name AcmeServer -Repository Corp -Scope AllUsers
`],
      ['src/NuGet.Config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config>
    <add key="signatureValidationMode" value="require" />
  </config>
  <packageSources>
    <clear />
    <add key="corp" value="https://packages.corp.example/nuget/v3/index.json" protocolVersion="3" />
    <add key="local" value="./packages" />
  </packageSources>
</configuration>
`],
      ['policies/applocker-enforced.xml', String.raw`<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="Enabled">
    <FilePathRule Id="921cc481-6e17-4653-8f75-050b80acca20" Name="Program Files" Description="Everyone may run installed programs" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions>
        <FilePathCondition Path="%PROGRAMFILES%\*" />
      </Conditions>
    </FilePathRule>
    <FilePathRule Id="fd686d83-a829-4351-8ff4-27c7de5755d2" Name="All files" Description="Administrators may run everything" UserOrGroupSid="S-1-5-32-544" Action="Allow">
      <Conditions>
        <FilePathCondition Path="*" />
      </Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
`],
      ['setup/tools-checked.bat', String.raw`@echo off
rem Every package is checked against the checksum we wrote down.
choco install 7zip -y --require-checksums
choco install acme-label-driver -y --version 4.1.0 --download-checksum=${'a3f5c2d1'.repeat(8)} --download-checksum-type=sha256
powershell -NoProfile -ExecutionPolicy RemoteSigned -File C:\Scripts\after-install.ps1
exit /b %errorlevel%
`],
    ],
  },
  'colosseum-d-031': {
    bad: [
      ['setup/old-scanner-fix.bat', String.raw`@echo off
rem The scanner program stops with an error when data execution prevention is on.
net session >nul 2>&1 || (echo Run this as administrator & exit /b 1)
bcdedit /set {current} nx AlwaysOff
echo Restart the computer to finish.
pause
`, 4],
      ['src/agent/agent.vcxproj', String.raw`<?xml version="1.0" encoding="utf-8"?>
<Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup Label="Configuration">
    <ConfigurationType>Application</ConfigurationType>
    <PlatformToolset>v143</PlatformToolset>
  </PropertyGroup>
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Release|x64'">
    <ClCompile>
      <Optimization>MaxSpeed</Optimization>
      <WarningLevel>Level4</WarningLevel>
    </ClCompile>
    <Link>
      <SubSystem>Windows</SubSystem>
      <RandomizedBaseAddress>false</RandomizedBaseAddress>
    </Link>
  </ItemDefinitionGroup>
</Project>
`, 14],
      ['Makefile', String.raw`CC      = gcc
CFLAGS  = -O2 -Wall -fno-stack-protector
LDFLAGS = -lpthread
OBJS    = main.o net.o log.o

acmed: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f acmed $(OBJS)
`, 2],
      ['native/CMakeLists.txt', String.raw`cmake_minimum_required(VERSION 3.21)
project(acme_native LANGUAGES CXX)

add_executable(acme_native src/main.cpp src/hooks.cpp)
target_compile_features(acme_native PRIVATE cxx_std_20)

if(MSVC)
  target_compile_options(acme_native PRIVATE /W4 /permissive-)
  target_link_options(acme_native PRIVATE /DYNAMICBASE:NO)
endif()
`, 9],
      ['policies/exploit-protection.xml', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<MitigationPolicy>
  <SystemConfig>
    <DEP Enable="false" EmulateAtlThunks="false" />
    <ASLR BottomUp="true" HighEntropy="true" />
    <SEHOP Enable="true" TelemetryOnly="false" />
  </SystemConfig>
  <AppConfig Executable="invoice.exe">
    <Payload EnableExportAddressFilter="true" />
  </AppConfig>
</MitigationPolicy>
`, 4],
      ['scripts/legacy-app.ps1', String.raw`# Settings the old planning program needs.
$app = 'planning.exe'
New-Item -Path 'C:\Planning' -ItemType Directory -Force | Out-Null

Set-ProcessMitigation -Name $app -Disable DEP, ForceRelocateImages, CFG
Get-ProcessMitigation -Name $app | Format-List

Start-Process -FilePath "C:\Planning\$app"
`, 5],
      ['config/sysctl.d/90-debug.conf', String.raw`# Settings for the measuring machines
vm.swappiness = 10
kernel.perf_event_paranoid = 2
kernel.randomize_va_space = 0
net.core.somaxconn = 4096
`, 4],
    ],
    good: [
      ['src/service/service.vcxproj', String.raw`<?xml version="1.0" encoding="utf-8"?>
<Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Release|x64'">
    <ClCompile>
      <Optimization>MaxSpeed</Optimization>
      <BufferSecurityCheck>true</BufferSecurityCheck>
      <ControlFlowGuard>Guard</ControlFlowGuard>
      <SDLCheck>true</SDLCheck>
    </ClCompile>
    <Link>
      <RandomizedBaseAddress>true</RandomizedBaseAddress>
      <DataExecutionPrevention>true</DataExecutionPrevention>
      <GenerateDebugInformation>false</GenerateDebugInformation>
    </Link>
  </ItemDefinitionGroup>
</Project>
`],
      ['daemon/Makefile', String.raw`CC      = gcc
CFLAGS  = -O2 -Wall -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
LDFLAGS = -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack

acmed: main.o net.o
	$(CC) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<
`],
      ['scripts/harden-client.ps1', String.raw`# Puts the protection of Windows back to what we agreed on.
bcdedit /set '{current}' nx OptOut
Set-ProcessMitigation -System -Enable DEP, SEHOP, BottomUp, HighEntropy, CFG

$state = Get-ProcessMitigation -System
if ($state.DEP.Enable -eq 'OFF') {
    Write-Error 'Data execution prevention is still off.'
}
`],
      ['policies/exploit-protection-on.xml', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<MitigationPolicy>
  <SystemConfig>
    <DEP Enable="true" EmulateAtlThunks="false" />
    <ASLR ForceRelocateImages="true" RequireInfo="false" BottomUp="true" HighEntropy="true" />
    <SEHOP Enable="true" TelemetryOnly="false" />
    <ControlFlowGuard Enable="true" SuppressExports="false" />
  </SystemConfig>
</MitigationPolicy>
`],
    ],
  },
  'colosseum-d-032': {
    bad: [
      ['scripts/speed-up-builds.ps1', String.raw`# The virus scanner slows the builds down.
$ErrorActionPreference = 'Stop'

Add-MpPreference -ExclusionPath 'C:\Users', 'D:\'
Add-MpPreference -ExclusionProcess 'msbuild.exe'

Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess
`, 4],
      ['config/kiosk.reg', String.raw`Windows Registry Editor Version 5.00

; The kiosk is slow, so nothing may run in the background.
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection]
"DisableRealtimeMonitoring"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU]
"NoAutoRebootWithLoggedOnUsers"=dword:00000001
`, 5],
      ['roles/reporting/tasks/main.yml', String.raw`---
- name: Copy the report scripts
  ansible.windows.win_copy:
    src: scripts/
    dest: C:\Reports\scripts\

- name: Stop the virus scanner from holding the scripts
  ansible.windows.win_shell: Add-MpPreference -ExclusionExtension '.ps1','.vbs','.js'

- name: Run the reports every night
  community.windows.win_scheduled_task:
    name: Nightly reports
    actions:
      - path: powershell.exe
        arguments: -NoProfile -File C:\Reports\scripts\nightly.ps1
`, 8],
      ['scripts/office-addin-fix.ps1', String.raw`# The add-in of the bookkeeping program starts a helper, which Windows blocks.
$rule = 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A'

Set-MpPreference -AttackSurfaceReductionRules_Ids $rule -AttackSurfaceReductionRules_Actions Disabled

$now = Get-MpPreference
$now.AttackSurfaceReductionRules_Ids
$now.AttackSurfaceReductionRules_Actions
`, 4],
      ['packer/scripts/tune.ps1', String.raw`# Settings for the image of the build machines.
Set-Service -Name WSearch -StartupType Disabled
powercfg.exe /setactive SCHEME_MIN

Set-MpPreference -DisableRealtimeMonitoring $true

Optimize-Volume -DriveLetter C -Defrag
`, 5],
      ['infra/antimalware.json', String.raw`{
  "type": "Microsoft.Compute/virtualMachines/extensions",
  "apiVersion": "2023-07-01",
  "name": "till01/IaaSAntimalware",
  "location": "westeurope",
  "properties": {
    "publisher": "Microsoft.Azure.Security",
    "type": "IaaSAntimalware",
    "typeHandlerVersion": "1.3",
    "settings": {
      "AntimalwareEnabled": true,
      "RealtimeProtectionEnabled": "false",
      "ScheduledScanSettings": { "isEnabled": "true", "day": "7", "time": "120" }
    }
  }
}
`, 12],
    ],
    good: [
      ['scripts/sql-exclusions.ps1', String.raw`# Only the database files, as the maker of the database advises.
Add-MpPreference -ExclusionPath 'D:\SQLData\orders.mdf', 'E:\SQLLogs\orders.ldf'
Add-MpPreference -ExclusionExtension '.mdf', '.ldf', '.ndf'

# These came from an old script and are taken out again.
Remove-MpPreference -ExclusionPath 'C:\Temp'
Remove-MpPreference -ExclusionExtension '.ps1'
`],
      ['scripts/defender-on.ps1', String.raw`Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -DisableBehaviorMonitoring $false
Set-MpPreference -DisableIOAVProtection $false
Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples

$status = Get-MpComputerStatus
if (-not $status.RealTimeProtectionEnabled) {
    throw 'Real-time protection did not start.'
}
Update-MpSignature
`],
      ['config/asr-rules.reg', String.raw`Windows Registry Editor Version 5.00

; 1 = block, 2 = audit, 6 = warn
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR]
"ExploitGuard_ASR_Rules"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules]
"d4f940ab-401b-4efc-aadc-ad5f3c50688a"="1"
"be9ba2d9-53ea-4cdc-84e5-9b1eeee46550"="1"
"9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"="1"
`],
    ],
  },
  'colosseum-d-033': {
    bad: [
      ['config/old-scripts.reg', String.raw`Windows Registry Editor Version 5.00

; The old login scripts take too long to start.
[HKEY_CURRENT_USER\Software\Microsoft\Windows Script\Settings]
"AmsiEnable"=dword:00000000

[HKEY_CURRENT_USER\Software\Acme\LoginScripts]
"Folder"="\\\\files.corp.example\\netlogon"
`, 5],
      ['scripts/faster-logon.ps1', String.raw`# Makes the sign-in on the terminal servers faster.
$ErrorActionPreference = 'Stop'

Set-MpPreference -ScanAvgCPULoadFactor 20
Set-MpPreference -DisableScriptScanning $true
Set-MpPreference -ScanScheduleTime 03:00:00

Write-Host 'Settings written.'
`, 5],
      ['jobs/monthly-invoices.cmd', String.raw`@echo off
rem The invoice module only works with the old engine.
cd /d C:\Finance\jobs
powershell.exe -Version 2 -NoProfile -File C:\Finance\jobs\invoices.ps1 -Month %1
if errorlevel 1 (
  echo %date% %time% invoices failed >> C:\Finance\jobs\error.log
  exit /b 1
)
exit /b 0
`, 4],
      ['provision/features.ps1', String.raw`$features = 'NetFx3', 'TelnetClient'
foreach ($feature in $features) {
    Enable-WindowsOptionalFeature -Online -FeatureName $feature -All -NoRestart
}

# Needed by the script pack of the bookkeeping program
Enable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart

Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart
`, 7],
      ['deploy/office-settings.bat', String.raw`@echo off
rem Office settings for the planning department
set KEY=HKCU\SOFTWARE\Policies\Microsoft\Office\16.0\Common\Security
reg add "%KEY%" /v DisableAllActiveX /t REG_DWORD /d 1 /f
reg add "HKCU\SOFTWARE\Policies\Microsoft\Office\16.0\Common\Security" /v MacroRuntimeScanScope /t REG_DWORD /d 0 /f
echo Restart Excel to use the new settings.
`, 5],
    ],
    good: [
      ['provision/remove-old-engine.ps1', String.raw`# The old script engine writes no logs and is not scanned, so it goes.
$state = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root
if ($state.State -eq 'Enabled') {
    Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart
}
Set-MpPreference -DisableScriptScanning $false
powershell.exe -Version 5.1 -NoProfile -File "$PSScriptRoot\check.ps1"
`],
      ['config/script-scanning.reg', String.raw`Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows Script\Settings]
"AmsiEnable"=dword:00000001

[HKEY_CURRENT_USER\SOFTWARE\Policies\Microsoft\Office\16.0\Common\Security]
"MacroRuntimeScanScope"=dword:00000002
`],
      ['src/scan/content_scanner.cpp', String.raw`#include <windows.h>
#include <amsi.h>

// Hands every chat attachment to the virus scanner before it is opened.
bool IsClean(const void* data, ULONG size, LPCWSTR name)
{
    HAMSICONTEXT context = nullptr;
    if (FAILED(AmsiInitialize(L"Acme Chat", &context))) return false;

    AMSI_RESULT result = AMSI_RESULT_NOT_DETECTED;
    HRESULT hr = AmsiScanBuffer(context, const_cast<void*>(data), size, name, nullptr, &result);
    AmsiUninitialize(context);

    return SUCCEEDED(hr) && !AmsiResultIsMalware(result);
}
`],
      ['tools/Export-Users.ps1', String.raw`#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Writes the staff list to a file.
#>
param([Parameter(Mandatory)][string]$Path)

if ($PSVersionTable.PSVersion.Major -eq 2) {
    throw 'This script does not run in the old PowerShell 2 engine.'
}
Get-ADUser -Filter * | Select-Object Name, Mail | Export-Csv -Path $Path -NoTypeInformation
`],
    ],
  },
  'colosseum-d-034': {
    bad: [
      ['config/powershell-logging.reg', String.raw`Windows Registry Editor Version 5.00

; The log of the terminal server filled up the disk.
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging]
"EnableScriptBlockLogging"=dword:00000000

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-PowerShell/Operational]
"MaxSize"=dword:00a00000
`, 5],
      ['scripts/quiet-server.ps1', String.raw`# Fewer log files on the file server.
$base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'

Set-ItemProperty -Path "$base\Transcription" -Name EnableTranscripting -Value 0 -Type DWord
Get-ChildItem -Path C:\Transcripts -Recurse -File |
    Where-Object LastWriteTime -lt (Get-Date).AddDays(-14) |
    Remove-Item
Restart-Service -Name LanmanServer -Force
`, 4],
      ['setup/app-server.cmd', String.raw`@echo off
rem Machine settings for the order service
setx /M ASPNETCORE_ENVIRONMENT Production
setx /M COMPlus_ETWEnabled 0
setx /M DOTNET_gcServer 1
net stop OrderService
net start OrderService
`, 4],
      ['scripts/free-memory.bat', String.raw`@echo off
rem Stops background sessions before the load test.
net stop WSearch
logman stop "EventLog-Application" -ets
logman query -ets
echo Ready for the load test.
`, 4],
      ['roles/terminal/tasks/logging.yml', String.raw`---
- name: Turn off the module log
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging
    name: EnableModuleLogging
    data: 0
    type: dword

- name: Limit the size of the application log
  community.windows.win_eventlog:
    name: Application
    maximum_size: 64MB
`, 5],
    ],
    good: [
      ['config/powershell-logging-on.reg', String.raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging]
"EnableScriptBlockLogging"=dword:00000001
"EnableScriptBlockInvocationLogging"=dword:00000000

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging]
"EnableModuleLogging"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription]
"EnableTranscripting"=dword:00000001
"OutputDirectory"="\\\\logs.corp.example\\transcripts$"
`],
      ['perf/measure.cmd', String.raw`@echo off
rem Records two minutes of our own trace and stops it again.
logman create trace AcmePerf -p {3f4c1a20-5b6d-4e7f-8a9b-0c1d2e3f4a5b} -o C:\Perf\acme.etl -ets
timeout /t 120 /nobreak
logman stop AcmePerf -ets
tracerpt C:\Perf\acme.etl -o C:\Perf\acme.csv -of CSV
set COMPlus_ETWEnabled=1
exit /b 0
`],
      ['audit/check-logging.ps1', String.raw`# Reports computers where the script log is off.
$path  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$value = (Get-ItemProperty -Path $path -ErrorAction SilentlyContinue).EnableScriptBlockLogging

if ($value -ne 1) {
    Write-Warning 'EnableScriptBlockLogging is 0 or missing.'
    Set-ItemProperty -Path $path -Name EnableScriptBlockLogging -Value 1 -Type DWord
}
Start-Transcript -Path "C:\Logs\audit-$(Get-Date -Format yyyyMMdd).txt"
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 50
Stop-Transcript
`],
    ],
  },
  'colosseum-d-035': {
    bad: [
      ['driver/setup-test-machine.cmd', String.raw`@echo off
rem Prepares a computer for the label printer driver.
net session >nul 2>&1 || exit /b 1
bcdedit /set testsigning on
pnputil /add-driver "%~dp0acmeprn.inf" /install
shutdown /r /t 10
`, 4],
      ['config/tuning-tool.reg', String.raw`Windows Registry Editor Version 5.00

; The fan control program uses an old driver that Windows refuses.
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CI\Config]
"VulnerableDriverBlocklistEnable"=dword:00000000
`, 5],
      ['scripts/gaming-pc.ps1', String.raw`# A little more speed for the demo computers.
powercfg.exe /setactive SCHEME_MIN

$guard = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
Set-ItemProperty -Path $guard -Name 'Enabled' -Value 0 -Type DWord

Set-ItemProperty -Path 'HKCU:\Control Panel\Desktop' -Name MenuShowDelay -Value 0
Restart-Computer -Confirm
`, 5],
      ['hyperv/new-build-vm.ps1', String.raw`param([string]$Name = 'build01')

New-VM -Name $Name -Generation 2 -MemoryStartupBytes 8GB -SwitchName 'Internal' -NewVHDPath "D:\VMs\$Name.vhdx" -NewVHDSizeBytes 120GB
Set-VMProcessor -VMName $Name -Count 4
Add-VMDvdDrive -VMName $Name -Path 'D:\ISO\linux-server.iso'

Set-VMFirmware -VMName $Name -EnableSecureBoot Off
Start-VM -Name $Name
`, 7],
      ['imaging/add-drivers.ps1', String.raw`$mount = 'D:\Mount'
Mount-WindowsImage -ImagePath 'D:\Images\install.wim' -Index 1 -Path $mount

foreach ($inf in Get-ChildItem 'D:\Drivers' -Filter *.inf -Recurse) {
    Add-WindowsDriver -Path $mount -Driver $inf.FullName -ForceUnsigned
}

Dismount-WindowsImage -Path $mount -Save
`, 5],
      ['packer/windows.pkr.hcl', String.raw`source "hyperv-iso" "server" {
  iso_url            = "https://images.example.com/server-2022.iso"
  iso_checksum       = "sha256:${'4f57f1ae'.repeat(8)}"
  generation         = 2
  cpus               = 4
  memory             = 8192
  enable_secure_boot = false
  switch_name        = "Default Switch"
  communicator       = "winrm"
  winrm_username     = "packer"
}

build {
  sources = ["source.hyperv-iso.server"]
}
`, 7],
    ],
    good: [
      ['driver/leave-test-mode.cmd', String.raw`@echo off
rem Puts a test computer back to normal: only signed drivers may load.
bcdedit /set testsigning off
bcdedit /set nointegritychecks off
bcdedit /deletevalue loadoptions
pnputil /add-driver "%~dp0signed\acmeprn.inf" /install
shutdown /r /t 10
`],
      ['config/driver-protection.reg', String.raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CI\Config]
"VulnerableDriverBlocklistEnable"=dword:00000001

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity]
"Enabled"=dword:00000001
"Locked"=dword:00000000
`],
      ['hyperv/new-linux-vm.ps1', String.raw`param([string]$Name = 'web01')

New-VM -Name $Name -Generation 2 -MemoryStartupBytes 4GB -SwitchName 'Internal'
Set-VMFirmware -VMName $Name -EnableSecureBoot On -SecureBootTemplate 'MicrosoftUEFICertificateAuthority'
Set-VM -Name $Name -AutomaticCheckpointsEnabled $false
Set-VMHost -EnableEnhancedSessionMode $false
Start-VM -Name $Name
`],
      ['imaging/add-signed-drivers.ps1', String.raw`$mount = 'D:\Mount'
foreach ($inf in Get-ChildItem 'D:\Drivers' -Filter *.inf -Recurse) {
    $catalog = [IO.Path]::ChangeExtension($inf.FullName, '.cat')
    if ((Get-AuthenticodeSignature $catalog).Status -ne 'Valid') {
        Write-Warning "$($inf.Name) has no valid signature and is left out."
        continue
    }
    Add-WindowsDriver -Path $mount -Driver $inf.FullName
}
`],
    ],
  },
  'colosseum-d-036': {
    bad: [
      ['driver/driver.c', String.raw`#include <ntddk.h>
#include "acmemon.h"

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\AcmeMon");
    UNICODE_STRING link = RTL_CONSTANT_STRING(L"\\DosDevices\\AcmeMon");
    PDEVICE_OBJECT device = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = IoCreateDevice(DriverObject, 0, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = AcmeCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = AcmeCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AcmeDeviceControl;
    DriverObject->DriverUnload = AcmeUnload;
    return STATUS_SUCCESS;
}
`, 13],
      ['driver/acmemon.inf', String.raw`[Version]
Signature   = "$WINDOWS NT$"
Class       = System
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = %Mfg%
CatalogFile = acmemon.cat
DriverVer   = 03/04/2025,1.2.0.0

[AcmeMon_Install.NT]
CopyFiles = AcmeMon_Files

[AcmeMon_Install.NT.HW]
AddReg = AcmeMon_Security

[AcmeMon_Security]
HKR,,DeviceCharacteristics,0x10001,0x0100
HKR,,Security,,"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;WD)"

[Strings]
Mfg = "Acme"
`, 17],
      ['driver/public.h', String.raw`#pragma once

#define ACME_DEVICE_TYPE 0x8017

#define IOCTL_ACME_GET_VERSION \
    CTL_CODE(ACME_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_READ_DATA)

#define IOCTL_ACME_WRITE_PHYSICAL_MEMORY CTL_CODE(ACME_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _ACME_MEMORY_REQUEST {
    PHYSICAL_ADDRESS Address;
    ULONG            Length;
    UCHAR            Data[1];
} ACME_MEMORY_REQUEST, *PACME_MEMORY_REQUEST;
`, 8],
      ['driver/control.c', String.raw`#include <ntddk.h>
#include "public.h"

ACME_LABEL g_Label;

NTSTATUS AcmeDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(DeviceObject);

    switch (sp->Parameters.DeviceIoControl.IoControlCode) {
    case IOCTL_ACME_SET_LABEL: /* METHOD_NEITHER */
        RtlCopyMemory(&g_Label, sp->Parameters.DeviceIoControl.Type3InputBuffer, sizeof(g_Label));
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}
`, 15],
      ['kmdf/device.c', String.raw`#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include "device.h"

NTSTATUS AcmeCreateControlDevice(WDFDRIVER Driver)
{
    DECLARE_CONST_UNICODE_STRING(name, L"\\Device\\AcmeControl");
    WDFDEVICE device;
    NTSTATUS status;

    PWDFDEVICE_INIT init = WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_RWX_WORLD_RWX_RES_RWX);
    if (init == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = WdfDeviceInitAssignName(init, &name);
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(init);
        return status;
    }
    return WdfDeviceCreate(&init, WDF_NO_OBJECT_ATTRIBUTES, &device);
}
`, 12],
    ],
    good: [
      ['driver/secure_device.c', String.raw`#include <ntddk.h>
#include <wdmsec.h>
#include "acmemon.h"

// {6A9C2F10-7D41-4C6E-9B5A-2E0F4D8C1B37}
static const GUID ACME_CLASS =
    { 0x6a9c2f10, 0x7d41, 0x4c6e, { 0x9b, 0x5a, 0x2e, 0x0f, 0x4d, 0x8c, 0x1b, 0x37 } };

NTSTATUS AcmeCreateDevice(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT *Device)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\AcmeMon");

    return IoCreateDeviceSecure(DriverObject, 0, &name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                                FALSE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, &ACME_CLASS, Device);
}
`],
      ['driver/acmeflt.inf', String.raw`[Version]
Signature   = "$WINDOWS NT$"
Class       = System
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = %Mfg%
CatalogFile = acmeflt.cat

[AcmeFlt_Install.NT.HW]
AddReg = AcmeFlt_Security

[AcmeFlt_Security]
HKR,,DeviceCharacteristics,0x10001,0x0100
HKR,,Security,,"D:P(A;;GA;;;SY)(A;;GA;;;BA)"

[Strings]
Mfg = "Acme"
`],
      ['driver/ioctl.h', String.raw`#pragma once

#define ACME_DEVICE_TYPE 0x8017

/* Anyone who has the device open may ask for the version. */
#define IOCTL_ACME_GET_VERSION CTL_CODE(ACME_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* Changing a setting needs a handle that was opened for writing. */
#define IOCTL_ACME_SET_THRESHOLD CTL_CODE(ACME_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_ACME_RESET CTL_CODE(ACME_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_WRITE_DATA)
`],
      ['driver/neither.c', String.raw`#include <ntddk.h>
#include "ioctl.h"

NTSTATUS AcmeSetLabel(PIO_STACK_LOCATION sp)
{
    PVOID in = sp->Parameters.DeviceIoControl.Type3InputBuffer;
    ULONG len = sp->Parameters.DeviceIoControl.InputBufferLength;
    ACME_LABEL label;

    if (len < sizeof(label)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    __try {
        ProbeForRead(in, sizeof(label), __alignof(ACME_LABEL));
        RtlCopyMemory(&label, in, sizeof(label));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return AcmeStoreLabel(&label);
}
`],
    ],
  },
  'colosseum-d-038': {
    bad: [
      ['imaging/before-capture.cmd', String.raw`@echo off
rem Cleans the computer before the image is taken.
del /q /s C:\Windows\Temp\*.*
cleanmgr /sagerun:1
wevtutil cl Application
wevtutil cl Security
C:\Windows\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown
`, 6],
      ['scripts/monthly-cleanup.ps1', String.raw`# Runs on the first day of the month.
$old = (Get-Date).AddDays(-30)

Get-ChildItem -Path 'C:\inetpub\logs' -Recurse -File |
    Where-Object LastWriteTime -lt $old |
    Compress-Archive -DestinationPath 'D:\Archive\iis.zip' -Update

Clear-EventLog -LogName Application, System, Security
Write-Host 'Clean-up finished.'
`, 8],
      ['setup/kiosk-tuning.bat', String.raw`@echo off
rem Less disk activity on the kiosk.
powercfg /change standby-timeout-ac 0
auditpol /set /category:"Logon/Logoff" /success:disable /failure:disable
sc config SysMain start= disabled
sc config WSearch start= disabled
exit /b 0
`, 4],
      ['policy/workstation.inf', String.raw`[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[System Access]
MinimumPasswordLength = 14
LockoutBadCount = 5
[Event Audit]
AuditSystemEvents = 3
AuditLogonEvents = 0
AuditPolicyChange = 3
AuditAccountManage = 3
`, 11],
      ['database/maintenance/faster-import.sql', String.raw`-- The yearly import takes too long while everything is written down.
USE [master];
GO

ALTER SERVER AUDIT [Orders-Audit] WITH (STATE = OFF);
GO

USE [Orders];
GO
EXEC dbo.ImportYear @Year = 2025;
GO
`, 5],
      ['Acme.Portal/Web.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.webServer>
    <httpLogging dontLog="true" />
    <staticContent>
      <mimeMap fileExtension=".webmanifest" mimeType="application/manifest+json" />
    </staticContent>
    <httpErrors errorMode="DetailedLocalOnly" />
  </system.webServer>
</configuration>
`, 4],
      ['scripts/free-disk-space.ps1', String.raw`# The event logs filled the system disk of the terminal server.
Get-PSDrive -Name C | Select-Object Used, Free

Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object RecordCount | ForEach-Object {
    wevtutil.exe clear-log $_.LogName
}

Get-PSDrive -Name C | Select-Object Used, Free
`, 5],
    ],
    good: [
      ['scripts/archive-logs.ps1', String.raw`# Copies the logs to the archive every night; nothing is thrown away.
$day = Get-Date -Format 'yyyy-MM-dd'
foreach ($log in 'Application', 'System', 'Security') {
    wevtutil.exe epl $log "\\logs.corp.example\archive$\$env:COMPUTERNAME-$log-$day.evtx"
}
wevtutil.exe sl Security /ms:1073741824 /rt:true /ab:true
Limit-EventLog -LogName Application -MaximumSize 512MB -OverflowAction OverwriteAsNeeded
Clear-RecycleBin -Force
Clear-DnsClientCache
`],
      ['policy/server.inf', String.raw`[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Event Audit]
AuditSystemEvents = 3
AuditLogonEvents = 3
AuditObjectAccess = 2
AuditPrivilegeUse = 2
AuditPolicyChange = 3
AuditAccountManage = 3
AuditAccountLogon = 3
`],
      ['setup/audit-policy.cmd', String.raw`@echo off
rem What the security office wants to see in the log.
auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /get /category:* > C:\Reports\auditpol.txt
sc config eventlog start= auto
`],
      ['database/audit.sql', String.raw`USE [master];
GO
CREATE SERVER AUDIT [Orders-Audit]
  TO FILE (FILEPATH = N'E:\Audit\', MAXSIZE = 256 MB, MAX_ROLLOVER_FILES = 40)
  WITH (QUEUE_DELAY = 1000, ON_FAILURE = CONTINUE);
GO
ALTER SERVER AUDIT [Orders-Audit] WITH (STATE = ON);
GO
ALTER DATABASE [Orders] SET AUTO_CLOSE OFF;
GO
`],
    ],
  },
  'colosseum-d-039': {
    bad: [
      ['src/codec.cpp', String.raw`#include <windows.h>
#include "codec.h"

typedef int (WINAPI *DecodeFn)(const BYTE*, DWORD, BYTE*, DWORD);

bool Codec::Load()
{
    module_ = LoadLibraryW(L"acmecodec.dll");
    if (module_ == nullptr) {
        LogError(L"acmecodec.dll could not be loaded: %lu", GetLastError());
        return false;
    }
    decode_ = reinterpret_cast<DecodeFn>(GetProcAddress(module_, "AcmeDecode"));
    return decode_ != nullptr;
}
`, 8],
      ['config/old-reader.reg', String.raw`Windows Registry Editor Version 5.00

; The badge reader looks for its library in the folder it is started from.
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager]
"SafeDllSearchMode"=dword:00000000

[HKEY_LOCAL_MACHINE\SOFTWARE\Acme\BadgeReader]
"Port"="COM3"
`, 5],
      ['src/plugins.c', String.raw`#include <dlfcn.h>
#include <stdio.h>
#include "plugins.h"

int load_filter(struct filter *f)
{
    void *handle = dlopen("./filters/resize.so", RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "filter: %s\n", dlerror());
        return -1;
    }
    f->apply = (filter_fn)dlsym(handle, "filter_apply");
    if (!f->apply) {
        dlclose(handle);
        return -1;
    }
    return 0;
}
`, 7],
      ['Source/UnitScanner.pas', String.raw`unit UnitScanner;

interface

uses
  Windows, SysUtils;

function OpenScanner: Boolean;

implementation

var
  Lib: HMODULE;

function OpenScanner: Boolean;
begin
  Lib := LoadLibrary('scandrv.dll');
  Result := Lib <> 0;
  if not Result then
    raise Exception.Create('scandrv.dll was not found');
end;

end.
`, 17],
      ['src/Acme.Reader/NativeLoader.cs', String.raw`using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

internal static class NativeLoader
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibrary(string fileName);

    internal static IntPtr LoadReader()
    {
        IntPtr handle = LoadLibrary("cardreader.dll");
        if (handle == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        return handle;
    }
}
`, 12],
    ],
    good: [
      ['src/version_info.cpp', String.raw`#include <windows.h>

// Only the copy in the Windows folder may be loaded.
FARPROC FindVersionFunction(const char* name)
{
    static HMODULE module = LoadLibraryExW(L"version.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    if (module == nullptr || kernel == nullptr) {
        return nullptr;
    }
    return GetProcAddress(module, name);
}
`],
      ['src/codec_path.cpp', String.raw`#include <windows.h>
#include <string>

// Loads the codec that lies next to our own program file.
HMODULE LoadCodec()
{
    wchar_t path[MAX_PATH] = L"";
    DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (length == 0 || length == MAX_PATH) return nullptr;

    std::wstring full(path, length);
    full.resize(full.find_last_of(L'\\') + 1);
    full += L"acmecodec.dll";
    return LoadLibraryExW(full.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
}
`],
      ['config/dll-search.reg', String.raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager]
"SafeDllSearchMode"=dword:00000001
"CWDIllegalInDllSearch"=dword:ffffffff
`],
      ['src/modules.c', String.raw`#include <dlfcn.h>
#include <stdio.h>

#define MODULE_DIR "/usr/lib/acmed/modules"

void *load_module(const char *name)
{
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s.so", MODULE_DIR, name);
    if (n < 0 || (size_t)n >= sizeof(path)) return NULL;
    return dlopen(path, RTLD_NOW | RTLD_LOCAL);
}

void *own_symbols(void)
{
    return dlopen(NULL, RTLD_LAZY);
}
`],
    ],
  },
  'colosseum-d-040': {
    bad: [
      ['src/ipc/pipe_server.cpp', String.raw`#include <windows.h>
#include "pipe_server.h"

HANDLE CreateControlPipe()
{
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };
    return CreateNamedPipeW(L"\\\\.\\pipe\\AcmeControl", PIPE_ACCESS_DUPLEX,
                            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                            PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, &sa);
}
`, 8],
      ['src/Acme.Service/ControlPipe.cs', String.raw`using System.IO.Pipes;
using System.Security.AccessControl;

namespace Acme.Service
{
    internal static class ControlPipe
    {
        internal static NamedPipeServerStream Open()
        {
            var security = new PipeSecurity();
            security.AddAccessRule(new PipeAccessRule("Everyone", PipeAccessRights.FullControl, AccessControlType.Allow));

            return new NamedPipeServerStream("AcmeControl", PipeDirection.InOut, 4,
                PipeTransmissionMode.Message, PipeOptions.Asynchronous, 4096, 4096, security);
        }
    }
}
`, 11],
      ['src/ipc/server.js', String.raw`'use strict';
const net = require('node:net');
const { handle } = require('./commands');

const PIPE = '\\\\.\\pipe\\acme-helper';

function start() {
  const server = net.createServer((socket) => {
    socket.setEncoding('utf8');
    socket.on('data', (line) => socket.write(handle(line)));
  });
  server.listen({ path: PIPE, readableAll: true, writableAll: true });
  return server;
}

module.exports = { start };
`, 12],
      ['internal/ipc/listen_windows.go', `package ipc

import (
	"net"

	"github.com/Microsoft/go-winio"
)

const pipeName = \`\\\\.\\pipe\\acme-agent\`

// Listen opens the pipe the tray program talks to.
func Listen() (net.Listener, error) {
	return winio.ListenPipe(pipeName, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;WD)",
		InputBufferSize:    4096,
		OutputBufferSize:   4096,
	})
}
`, 14],
      ['service/shared_state.py', String.raw`"""Shared counters of the till service."""
import mmap

import pywintypes
import win32security


def open_attributes():
    sd = win32security.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorDacl(1, None, 0)
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = sd
    return attributes


def open_counters():
    return mmap.mmap(-1, 4096, tagname="Global\\AcmeCounters")
`, 10],
      ['src/Acme.Setup/SettingsKey.cs', String.raw`using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

internal static class SettingsKey
{
    internal static void Create()
    {
        using (RegistryKey key = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Acme\Pos"))
        {
            RegistrySecurity security = key.GetAccessControl();
            var users = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            security.AddAccessRule(new RegistryAccessRule(users, RegistryRights.FullControl, AccessControlType.Allow));
            key.SetAccessControl(security);
        }
    }
}
`, 13],
    ],
    good: [
      ['src/ipc/private_pipe.cpp', String.raw`#include <windows.h>
#include <sddl.h>

// The service and administrators have full rights, signed-in users may only read.
HANDLE CreateStatusPipe()
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)", SDDL_REVISION_1, &sd, nullptr)) {
        return INVALID_HANDLE_VALUE;
    }
    SECURITY_ATTRIBUTES sa = { sizeof(sa), sd, FALSE };
    HANDLE pipe = CreateNamedPipeW(L"\\\\.\\pipe\\AcmeStatus", PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                   PIPE_TYPE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 0, 0, &sa);
    LocalFree(sd);
    return pipe;
}
`],
      ['src/Acme.Tray/OwnPipe.cs', String.raw`using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

internal static class OwnPipe
{
    internal static NamedPipeServerStream Open()
    {
        var security = new PipeSecurity();
        var me = WindowsIdentity.GetCurrent().User;
        var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        security.AddAccessRule(new PipeAccessRule(me, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(everyone, PipeAccessRights.FullControl, AccessControlType.Deny));

        return new NamedPipeServerStream("AcmeTray", PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.CurrentUserOnly, 4096, 4096);
    }
}
`],
      ['src/ipc/local-server.js', String.raw`'use strict';
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

const socketPath = process.platform === 'win32'
  ? '\\\\.\\pipe\\acme-' + os.userInfo().username
  : path.join(os.homedir(), '.acme', 'agent.sock');

const server = net.createServer((socket) => socket.end('ok\n'));
server.listen({ path: socketPath, readableAll: false, writableAll: false }, () => {
  console.log('listening on', socketPath);
});
`],
      ['internal/ipc/admin_windows.go', String.raw`package ipc

import (
	"net"

	"github.com/Microsoft/go-winio"
)

// Only the system account and administrators may talk to the agent.
const adminOnly = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

func ListenAdmin(name string) (net.Listener, error) {
	return winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: adminOnly})
}
`],
    ],
  },
  'colosseum-i-011': {
    bad: [
      ['deploy/create-service-account.ps1', String.raw`# Makes the account for the backup agent.
Import-Module ActiveDirectory

$password = ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force
New-ADUser -Name 'svc-backup' -SamAccountName 'svc-backup' -AccountPassword $password -Enabled $true -Path 'OU=Service,DC=corp,DC=example'
Add-ADGroupMember -Identity 'Backup Operators' -Members 'svc-backup'
`, 4],
      ['scripts/open-vault.cmd', String.raw`@echo off
rem Opens the password list of the team.
set VAULT=\\files.corp.example\team\team.kdbx
if not exist "%VAULT%" (
  echo The file share is not reachable.
  exit /b 1
)
start "" "C:\Program Files\KeePass Password Safe 2\KeePass.exe" "%VAULT%" -pw:Example-Passw0rd-1
`, 8],
      ['tools/rotate_passwords.py', String.raw`"""Writes new passwords for the test systems into the team vault."""
import secrets

from pykeepass import PyKeePass

VAULT = "/srv/vault/team.kdbx"


def rotate(titles):
    kp = PyKeePass(VAULT, password="Example-Passw0rd-1")
    for title in titles:
        entry = kp.find_entries(title=title, first=True)
        if entry is not None:
            entry.password = secrets.token_urlsafe(24)
    kp.save()


if __name__ == "__main__":
    rotate(["test-db", "test-web"])
`, 10],
      ['scripts/Test-Connection.ps1', String.raw`$credential = Get-Credential -Message 'Account for the file server'

try {
    New-PSDrive -Name F -PSProvider FileSystem -Root '\\files.corp.example\data' -Credential $credential -ErrorAction Stop | Out-Null
    Write-Host "Connected as $($credential.UserName)"
}
catch {
    Write-Host "Could not connect as $($credential.UserName) with password $($credential.GetNetworkCredential().Password)"
}
`, 8],
      ['scripts/save-password.ps1', String.raw`# Saves the password of the mail account so that every server can read it.
$mail = Read-Host -Prompt 'Password of the mail account' -AsSecureString
$text = ConvertFrom-SecureString -SecureString $mail -Key (71,12,9,33,250,18,77,5,140,61,2,98,34,190,27,8,14,66,201,39,85,120,3,47)

Set-Content -Path '\\files.corp.example\scripts\mail.txt' -Value $text
Write-Host 'Saved.'
`, 3],
      ['src/Acme.Mail/MailSettings.cs', String.raw`using System.Net;
using System.Security;

namespace Acme.Mail
{
    public static class MailSettings
    {
        public static NetworkCredential Create()
        {
            SecureString password = new NetworkCredential("", "Example-Passw0rd-1").SecurePassword;
            password.MakeReadOnly();
            return new NetworkCredential("mailer@corp.example", password);
        }
    }
}
`, 10],
    ],
    good: [
      ['deploy/new-service-account.ps1', String.raw`Import-Module ActiveDirectory
Import-Module Microsoft.PowerShell.SecretManagement

$password = Get-Secret -Name 'svc-backup' -Vault 'CorpVault'
New-ADUser -Name 'svc-backup' -SamAccountName 'svc-backup' -AccountPassword $password -Enabled $true

$admin = Read-Host -Prompt 'Password of the administrator' -AsSecureString
$login = New-Object System.Management.Automation.PSCredential('corp\admin', $admin)
Invoke-Command -ComputerName 'app01.corp.example' -Credential $login -ScriptBlock { hostname }
`],
      ['scripts/open-own-vault.cmd', String.raw`@echo off
rem KeePass asks for the password itself.
set VAULT=%USERPROFILE%\Documents\own.kdbx
if not exist "%VAULT%" echo KeePass will ask where to make a new vault.
start "" "C:\Program Files\KeePass Password Safe 2\KeePass.exe" "%VAULT%" -minimize
`],
      ['tools/list_entries.py', String.raw`"""Prints the names of the entries in a vault, never the passwords."""
import getpass
import sys

from pykeepass import PyKeePass


def main(path):
    kp = PyKeePass(path, password=getpass.getpass("Vault password: "))
    for entry in kp.entries:
        print(entry.group.name, entry.title)


if __name__ == "__main__":
    main(sys.argv[1])
`],
      ['scripts/save-own-password.ps1', String.raw`# The saved file can only be read by the same person on the same computer.
$file = Join-Path $env:APPDATA 'Acme\mail.txt'
if (-not (Test-Path $file)) {
    Read-Host -Prompt 'Password' -AsSecureString | ConvertFrom-SecureString | Set-Content -Path $file
}
$password   = Get-Content -Path $file | ConvertTo-SecureString
$credential = New-Object PSCredential 'mailer@corp.example', $password
Write-Host "Password for $($credential.UserName) loaded."
`],
    ],
  },
  'colosseum-i-012': {
    bad: [
      ['src/Acme.Settings/SecretFile.cs', String.raw`using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Acme.Settings
{
    public static class SecretFile
    {
        public static void Save(string path, string secret)
        {
            byte[] plain = Encoding.UTF8.GetBytes(secret);
            byte[] data = ProtectedData.Protect(plain, null, DataProtectionScope.LocalMachine);
            File.WriteAllBytes(path, data);
        }

        public static string Load(string path)
        {
            byte[] data = File.ReadAllBytes(path);
            return Encoding.UTF8.GetString(ProtectedData.Unprotect(data, null, DataProtectionScope.LocalMachine));
        }
    }
}
`, 12],
      ['src/secret_store.cpp', String.raw`#include <windows.h>
#include <dpapi.h>
#include <vector>

bool ProtectSecret(const std::vector<BYTE>& plain, std::vector<BYTE>& sealed)
{
    DATA_BLOB in = { static_cast<DWORD>(plain.size()), const_cast<BYTE*>(plain.data()) };
    DATA_BLOB out = {};

    if (!CryptProtectData(&in, L"Acme", nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return false;
    }
    sealed.assign(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return true;
}
`, 10],
      ['src/Acme.Web/Program.cs', String.raw`using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages();
builder.Services.AddDataProtection().SetApplicationName("acme-web").PersistKeysToFileSystem(new DirectoryInfo("/var/acme/keys"));
builder.Services.AddAuthentication("cookie").AddCookie("cookie");

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapRazorPages();
app.Run();
`, 6],
      ['Acme.Portal/Web.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" />
    <machineKey validationKey="${'5E7A19C3'.repeat(16)}" decryptionKey="${'B04D62F8'.repeat(8)}" validation="HMACSHA256" decryption="AES" />
    <authentication mode="Forms">
      <forms loginUrl="~/Account/Login" timeout="30" requireSSL="true" />
    </authentication>
  </system.web>
</configuration>
`, 6],
      ['src/Acme.Web/keys/key-3f0d6a52-1c7e-4b18-9a44-0de5b7c1f926.xml', String.raw`<?xml version="1.0" encoding="utf-8"?>
<key id="3f0d6a52-1c7e-4b18-9a44-0de5b7c1f926" version="1">
  <creationDate>2025-03-02T10:11:12.0000000Z</creationDate>
  <activationDate>2025-03-02T10:11:12.0000000Z</activationDate>
  <expirationDate>2025-05-31T10:11:12.0000000Z</expirationDate>
  <descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection">
    <descriptor>
      <encryption algorithm="AES_256_CBC" />
      <validation algorithm="HMACSHA256" />
      <masterKey p4:requiresEncryption="true" xmlns:p4="http://schemas.asp.net/2015/03/dataProtection">
        <!-- Warning: the key below is in an unencrypted form. -->
        <value>${'RXhhbXBsZUtleU9ubHkh'.repeat(4)}RXhhbQ==</value>
      </masterKey>
    </descriptor>
  </descriptor>
</key>
`, 12],
      ['scripts/Save-ApiKey.ps1', String.raw`param([Parameter(Mandatory)][string]$ApiKey)

Add-Type -AssemblyName System.Security
$bytes  = [Text.Encoding]::UTF8.GetBytes($ApiKey)
$sealed = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, 'LocalMachine')

$target = 'C:\ProgramData\Acme\api.key'
[IO.File]::WriteAllBytes($target, $sealed)
Write-Host "Saved to $target"
`, 5],
    ],
    good: [
      ['src/Acme.Settings/OwnSecretFile.cs', String.raw`using System.IO;
using System.Security.Cryptography;
using System.Text;

public static class OwnSecretFile
{
    // Only the account that saved the file can open it again, also not other programs on LocalMachine.
    private static readonly byte[] Purpose = Encoding.UTF8.GetBytes("acme/settings/v1");

    public static void Save(string path, string secret)
    {
        byte[] data = ProtectedData.Protect(Encoding.UTF8.GetBytes(secret), Purpose, DataProtectionScope.CurrentUser);
        File.WriteAllBytes(path, data);
    }
}
`],
      ['src/Acme.Web/Startup.cs', String.raw`using System.IO;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        var certificate = new X509Certificate2("/run/secrets/keyring.pfx");

        services.AddControllersWithViews();
        services.AddDataProtection()
            .SetApplicationName("acme-web")
            .PersistKeysToFileSystem(new DirectoryInfo("/var/acme/keys"))
            .ProtectKeysWithCertificate(certificate);
    }
}
`],
      ['Acme.Shop/Web.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" validation="HMACSHA256" decryption="AES" />
    <sessionState mode="InProc" timeout="20" />
  </system.web>
</configuration>
`],
      ['src/registry_reader.cpp', String.raw`#include <windows.h>
#include <dpapi.h>

// Reads the shared settings of the machine and the secret of the current user.
bool ReadSecret(DATA_BLOB* out)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Acme", 0, KEY_READ, &key) != ERROR_SUCCESS) return false;

    BYTE data[2048];
    DWORD size = sizeof(data);
    LSTATUS status = RegQueryValueExW(key, L"Secret", nullptr, nullptr, data, &size);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS) return false;

    DATA_BLOB in = { size, data };
    return CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, out) != FALSE;
}
`],
    ],
  },
  'colosseum-i-009': {
    bad: [
      ['home/deploy/.netrc', String.raw`# used by the nightly pull
machine git.corp.example
  login deploy
  password Example-Passw0rd-1

machine api.example.com
  login reports
`, 4],
      ['home/backup/.pgpass', String.raw`# hostname:port:database:username:password
# read by the nightly dump, see /etc/cron.d/dump

db01.corp.example:5432:orders:orders_app:Example-Passw0rd-1
db02.corp.example:5432:orders:orders_app:Example-Passw0rd-1
`, 4],
      ['backup/FileZilla/sitemanager.xml', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.66.4" platform="windows">
  <Servers>
    <Server>
      <Host>ftp.corp.example</Host>
      <Port>21</Port>
      <Protocol>0</Protocol>
      <Type>0</Type>
      <User>webmaster</User>
      <Pass encoding="base64">RXhhbXBsZS1QYXNzdzByZC0x</Pass>
      <Logontype>1</Logontype>
      <Name>Website</Name>
    </Server>
  </Servers>
</FileZilla3>
`, 10],
      ['tomcat/conf/tomcat-users.xml', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">
  <role rolename="manager-gui"/>
  <role rolename="manager-script"/>
  <user username="deployer" password="Example-Passw0rd-1" roles="manager-gui,manager-script"/>
</tomcat-users>
`, 5],
      ['ci/settings.xml', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">
  <localRepository>/cache/m2</localRepository>
  <servers>
    <server>
      <id>corp-releases</id>
      <username>ci-publisher</username>
      <password>Example-Passw0rd-1</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>corp</id>
      <mirrorOf>central</mirrorOf>
      <url>https://maven.corp.example/repository/public</url>
    </mirror>
  </mirrors>
</settings>
`, 8],
      ['home/build/.docker/config.json', String.raw`{
  "auths": {
    "registry.corp.example": {
      "auth": "ZGVwbG95OkV4YW1wbGUtUGFzc3cwcmQtMQ=="
    }
  },
  "HttpHeaders": {
    "User-Agent": "Docker-Client/27.3.1 (linux)"
  }
}
`, 4],
      ['scripts/setup-build-user.sh', String.raw`#!/bin/bash
set -euo pipefail

useradd --create-home build
sudo -u build git config --global user.name "Build"
sudo -u build git config --global user.email "build@corp.example"
sudo -u build git config --global credential.helper store
sudo -u build git clone https://git.corp.example/shop/web.git /home/build/web
`, 7],
      ['home/app/.my.cnf', String.raw`[client]
host     = db01.corp.example
user     = orders_app
password = Example-Passw0rd-1

[mysqldump]
single-transaction
quick
`, 4],
    ],
    good: [
      ['ci/maven/settings.xml', `<?xml version="1.0" encoding="UTF-8"?>
<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">
  <servers>
    <server>
      <id>corp-releases</id>
      <username>\${env.MAVEN_USER}</username>
      <password>\${env.MAVEN_PASSWORD}</password>
    </server>
    <server>
      <id>corp-snapshots</id>
      <username>ci-publisher</username>
      <password>{COQLCE6DU6GtcS5PexampleOnly8xQ=}</password>
    </server>
  </servers>
</settings>
`],
      ['home/dev/.docker/config.json', String.raw`{
  "auths": {
    "registry.corp.example": {}
  },
  "credsStore": "wincred",
  "credHelpers": {
    "images.corp.example": "ecr-login"
  }
}
`],
      ['home/dev/.pypirc', String.raw`[distutils]
index-servers =
    pypi
    corp

[pypi]
username = __token__

[corp]
repository = https://pypi.corp.example/
username = uploader
# the password comes from the keyring, see "keyring set"
`],
      ['tomcat/conf/tomcat-users-default.xml', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">
<!--
  By default, no user is included in the "manager-gui" role required
  to operate the "/manager/html" web application. If you wish to use this app,
  you must define such a user - the username and password are arbitrary.

  <user username="admin" password="<must-be-changed>" roles="manager-gui"/>
-->
  <role rolename="manager-gui"/>
</tomcat-users>
`],
      ['scripts/setup-workstation.sh', String.raw`#!/bin/bash
set -euo pipefail

git config --global user.name "$FULL_NAME"
git config --global user.email "$MAIL"
git config --global credential.helper osxkeychain
git config --global init.defaultBranch main

docker login registry.corp.example --username "$DOCKER_USER" --password-stdin < "$TOKEN_FILE"
`],
    ],
  },
  'colosseum-i-010': {
    bad: [
      ['docker-compose.browser.yml', String.raw`services:
  browser:
    image: registry.example.com/tools/chromium:131
    restart: unless-stopped
    command: chromium --headless=new --disable-gpu --remote-debugging-address=0.0.0.0 --remote-debugging-port=9222 about:blank
    ports:
      - "9222:9222"
    shm_size: 1gb
`, 5],
      ['src/screenshot.js', String.raw`import puppeteer from 'puppeteer';

export async function screenshot(url, file) {
  const browser = await puppeteer.launch({
    headless: true,
    args: [
      '--window-size=1280,800',
      '--disable-web-security',
      '--hide-scrollbars',
    ],
  });
  const page = await browser.newPage();
  await page.goto(url, { waitUntil: 'networkidle0' });
  await page.screenshot({ path: file, fullPage: true });
  await browser.close();
}
`, 8],
      ['src/api/auth.ts', String.raw`import { http } from './http';

export interface LoginResult {
  accessToken: string;
  expiresIn: number;
}

export async function login(email: string, password: string): Promise<void> {
  const { data } = await http.post<LoginResult>('/auth/login', { email, password });
  localStorage.setItem('access_token', data.accessToken);
  http.defaults.headers.common.Authorization = 'Bearer ' + data.accessToken;
}

export function logout(): void {
  localStorage.removeItem('access_token');
}
`, 10],
      ['public/js/session.js', String.raw`(function () {
  function remember(token, days) {
    var until = new Date(Date.now() + days * 864e5).toUTCString();
    document.cookie = 'session_token=' + encodeURIComponent(token) + '; expires=' + until + '; path=/';
  }

  window.addEventListener('login', function (event) {
    remember(event.detail.token, 30);
    location.href = '/account';
  });
})();
`, 4],
      ['policies/chrome/managed.json', String.raw`{
  "HomepageLocation": "https://intranet.corp.example",
  "HomepageIsNewTabPage": false,
  "SafeBrowsingProtectionLevel": 0,
  "BookmarkBarEnabled": true,
  "ExtensionInstallBlocklist": ["*"]
}
`, 4],
      ['config/edge.reg', String.raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge]
"HomepageLocation"="https://intranet.corp.example"
"SmartScreenEnabled"=dword:00000000
"FavoritesBarEnabled"=dword:00000001
`, 5],
    ],
    good: [
      ['src/preferences.ts', String.raw`const KEY = 'preferences';

export interface Preferences {
  theme: 'light' | 'dark';
  tokenList: 'compact' | 'wide';
}

export function save(preferences: Preferences): void {
  localStorage.setItem(KEY, JSON.stringify(preferences));
  document.cookie = 'theme=' + preferences.theme + '; path=/; max-age=31536000; SameSite=Lax';
}

export function clearOldLogin(): void {
  localStorage.removeItem('access_token');
  sessionStorage.removeItem('refresh_token');
}
`],
      ['server/login.js', String.raw`import { Router } from 'express';
import { createSession } from './sessions.js';

export const login = Router();

login.post('/login', async (req, res) => {
  const session = await createSession(req.body.email, req.body.password);
  if (!session) return res.status(401).json({ error: 'Wrong e-mail address or password.' });

  res.cookie('session', session.id, { httpOnly: true, secure: true, sameSite: 'lax', maxAge: 8 * 3600e3 });
  res.json({ name: session.name });
});
`],
      ['test/e2e/browser.js', String.raw`import { chromium } from 'playwright';

// The debugging port only listens on this computer.
export async function start() {
  return chromium.launch({
    headless: true,
    args: ['--remote-debugging-port=9222', '--remote-debugging-address=127.0.0.1', '--lang=en-GB'],
  });
}
`],
      ['policies/chrome/managed-strict.json', String.raw`{
  "HomepageLocation": "https://intranet.corp.example",
  "SafeBrowsingProtectionLevel": 1,
  "SitePerProcess": true,
  "SSLErrorOverrideAllowed": false,
  "PasswordManagerEnabled": false,
  "ExtensionInstallBlocklist": ["*"],
  "ExtensionInstallAllowlist": ["cjpalhdlnbpafiamejdnhcphjbkeiagm"]
}
`],
    ],
  },
  'colosseum-v-011': {
    bad: [
      ['extension/manifest.json', String.raw`{
  "manifest_version": 2,
  "name": "Acme Coupons",
  "version": "2.3.0",
  "description": "Finds coupon codes while you shop.",
  "background": { "scripts": ["background.js"], "persistent": true },
  "permissions": ["tabs", "cookies", "webRequest", "webRequestBlocking", "<all_urls>"],
  "browser_action": { "default_popup": "popup.html" },
  "icons": { "128": "icons/128.png" }
}
`, 7],
      ['packages/helper/public/manifest.json', String.raw`{
  "manifest_version": 3,
  "name": "Acme Page Helper",
  "version": "1.4.2",
  "action": { "default_popup": "popup.html" },
  "background": { "service_worker": "worker.js" },
  "permissions": ["storage", "debugger", "activeTab"],
  "icons": { "48": "icons/48.png", "128": "icons/128.png" }
}
`, 7],
      ['addon/manifest.json', String.raw`{
  "manifest_version": 2,
  "name": "Acme Notes",
  "version": "0.9.1",
  "background": { "page": "background.html" },
  "permissions": ["storage", "https://notes.example.com/*"],
  "content_security_policy": "script-src 'self' 'unsafe-eval' https://cdn.example.com; object-src 'self'",
  "browser_action": { "default_title": "Notes", "default_popup": "popup.html" }
}
`, 7],
      ['extension/src/background.js', String.raw`const RULES_URL = 'https://rules.example.com/latest.js';

async function applyRules(tabId) {
  const response = await fetch(RULES_URL, { cache: 'no-store' });
  const code = await response.text();
  chrome.tabs.executeScript(tabId, { code });
}

chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (change.status === 'complete') {
    applyRules(tabId);
  }
});
`, 6],
      ['clipper/manifest.json', String.raw`{
  "manifest_version": 3,
  "name": "Acme Clipper",
  "version": "3.0.1",
  "background": { "service_worker": "service-worker.js" },
  "action": { "default_title": "Clip this page" },
  "permissions": [
    "cookies",
    "scripting",
    "webRequest"
  ],
  "host_permissions": ["*://*/*"]
}
`, 12],
    ],
    good: [
      ['reader/manifest.json', String.raw`{
  "manifest_version": 3,
  "name": "Acme Reader",
  "version": "1.0.0",
  "description": "Makes long pages on all sites easier to read, one click at a time.",
  "background": { "service_worker": "worker.js" },
  "permissions": ["activeTab", "scripting", "storage"],
  "content_security_policy": {
    "extension_pages": "script-src 'self'; object-src 'self'"
  },
  "action": { "default_title": "Read this page" }
}
`],
      ['shop-helper/manifest.json', String.raw`{
  "manifest_version": 3,
  "name": "Acme Shop Helper",
  "version": "2.0.0",
  "background": { "service_worker": "worker.js" },
  "permissions": ["cookies", "storage", "alarms"],
  "host_permissions": ["https://shop.example.com/*"],
  "content_scripts": [
    { "matches": ["https://shop.example.com/*"], "js": ["content.js"] }
  ]
}
`],
      ['shop-helper/worker.js', String.raw`const RULES_URL = 'https://shop.example.com/api/rules.json';

// The rules are data: a list of fields and words, never code.
async function refreshRules() {
  const response = await fetch(RULES_URL);
  if (!response.ok) return;
  const rules = await response.json();
  await chrome.storage.local.set({ rules: rules.filter((rule) => typeof rule.field === 'string') });
}

chrome.alarms.create('rules', { periodInMinutes: 60 });
chrome.alarms.onAlarm.addListener(refreshRules);

chrome.action.onClicked.addListener((tab) => {
  chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] });
});
`],
      ['public/manifest.json', String.raw`{
  "short_name": "Acme",
  "name": "Acme web shop",
  "start_url": "/?source=pwa",
  "display": "standalone",
  "theme_color": "#0a5c36",
  "background_color": "#ffffff",
  "permissions": [],
  "icons": [{ "src": "/icons/192.png", "sizes": "192x192", "type": "image/png" }]
}
`],
    ],
  },
  'colosseum-v-012': {
    bad: [
      ['extension/background.js', String.raw`import { getAccount } from './account.js';

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({ enabled: true });
});

chrome.runtime.onMessageExternal.addListener((message, sender, sendResponse) => {
  if (message.type === 'account') {
    getAccount().then((account) => sendResponse(account));
    return true;
  }
  if (message.type === 'disable') {
    chrome.storage.local.set({ enabled: false });
  }
});
`, 7],
      ['extension/manifest.json', String.raw`{
  "manifest_version": 3,
  "name": "Acme Wallet",
  "version": "1.2.0",
  "background": { "service_worker": "background.js" },
  "permissions": ["storage"],
  "externally_connectable": { "matches": ["*://*.example.com/*"] },
  "action": { "default_popup": "popup.html" }
}
`, 7],
      ['clipper/manifest.json', String.raw`{
  "manifest_version": 3,
  "name": "Acme Clipper",
  "version": "3.0.1",
  "background": { "service_worker": "worker.js" },
  "permissions": ["activeTab", "storage"],
  "web_accessible_resources": [
    { "resources": ["options.html", "clip.html"], "matches": ["<all_urls>"] }
  ],
  "action": { "default_title": "Clip this page" }
}
`, 8],
      ['clipper/content.js', String.raw`// Runs in every page and passes the clip button on to the background worker.
const button = document.createElement('button');
button.textContent = 'Clip';
document.body.append(button);

window.addEventListener('message', (event) => {
  if (event.data && event.data.source === 'acme-page') {
    chrome.runtime.sendMessage({ type: event.data.type, payload: event.data.payload });
  }
});

button.addEventListener('click', () => chrome.runtime.sendMessage({ type: 'clip' }));
`, 6],
      ['notes/background.ts', String.raw`import { readNotes, writeNote } from './store';

chrome.runtime.onConnectExternal.addListener((port) => {
  port.onMessage.addListener(async (request) => {
    if (request.op === 'list') {
      port.postMessage({ notes: await readNotes() });
    } else if (request.op === 'write') {
      await writeNote(request.note);
      port.postMessage({ ok: true });
    }
  });
});
`, 3],
    ],
    good: [
      ['wallet/background.js', String.raw`import { getAccount } from './account.js';

const ALLOWED = new Set(['https://app.example.com', 'https://beta.example.com']);

chrome.runtime.onMessageExternal.addListener((message, sender, sendResponse) => {
  if (!ALLOWED.has(sender.origin)) {
    return;
  }
  if (message.type === 'account') {
    getAccount().then((account) => sendResponse({ name: account.name }));
    return true;
  }
});
`],
      ['wallet/manifest.json', String.raw`{
  "manifest_version": 3,
  "name": "Acme Wallet",
  "version": "1.3.0",
  "background": { "service_worker": "background.js" },
  "permissions": ["storage"],
  "externally_connectable": { "matches": ["https://app.example.com/*"] },
  "web_accessible_resources": [
    { "resources": ["images/logo.png"], "matches": ["https://app.example.com/*"] }
  ],
  "action": { "default_popup": "popup.html" }
}
`],
      ['wallet/content.js', String.raw`// Only messages of the page itself on our own site are passed on.
const SITE = 'https://app.example.com';

window.addEventListener('message', (event) => {
  if (event.source !== window || event.origin !== SITE) {
    return;
  }
  if (event.data?.type === 'open-wallet') {
    chrome.runtime.sendMessage({ type: 'open-wallet' });
  }
});
`],
      ['wallet/popup.js', String.raw`import { render } from './view.js';

chrome.runtime.onMessage.addListener((message) => {
  if (message.type === 'balance') {
    render(message.balance);
  }
});

document.querySelector('#refresh').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'refresh' });
});
`],
    ],
  },
  'colosseum-v-013': {
    bad: [
      ['Acme.Portal/Web.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="Portal" connectionString="Server=db01;Database=Portal;Integrated Security=true" />
  </connectionStrings>
  <system.web>
    <compilation debug="true" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" maxRequestLength="10240" />
    <customErrors mode="RemoteOnly" />
  </system.web>
</configuration>
`, 7],
      ['Acme.Shop/Web.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation targetFramework="4.7.2" />
    <customErrors mode="Off" />
    <authentication mode="Forms">
      <forms loginUrl="~/login.aspx" timeout="60" requireSSL="true" />
    </authentication>
  </system.web>
  <system.webServer>
    <directoryBrowse enabled="false" />
  </system.webServer>
</configuration>
`, 5],
      ['Acme.Intranet/web.config', String.raw`<?xml version="1.0"?>
<configuration>
  <configSections>
    <sectionGroup name="elmah">
      <section name="security" requirePermission="false" type="Elmah.SecuritySectionHandler, Elmah" />
      <section name="errorLog" requirePermission="false" type="Elmah.ErrorLogSectionHandler, Elmah" />
    </sectionGroup>
  </configSections>
  <elmah>
    <security allowRemoteAccess="yes" />
    <errorLog type="Elmah.XmlFileErrorLog, Elmah" logPath="~/App_Data/elmah" />
  </elmah>
  <system.web>
    <trace enabled="false" />
  </system.web>
</configuration>
`, 10],
      ['Acme.Intranet/News/Edit.aspx', String.raw`<%@ Page Language="C#" AutoEventWireup="true" CodeBehind="Edit.aspx.cs" Inherits="Acme.Intranet.News.Edit" ValidateRequest="false" %>
<!DOCTYPE html>
<html>
<head runat="server">
    <title>Edit news</title>
</head>
<body>
    <form id="form1" runat="server">
        <asp:TextBox ID="Body" runat="server" TextMode="MultiLine" Rows="20" />
        <asp:Button ID="Save" runat="server" Text="Save" OnClick="Save_Click" />
    </form>
</body>
</html>
`, 1],
      ['Acme.Api/Program.cs', String.raw`using Acme.Api;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddDbContext<OrderContext>();

var app = builder.Build();

app.UseDeveloperExceptionPage();
app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

app.Run();
`, 9],
      ['Acme.Web/Startup.Auth.cs', String.raw`using System;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

public static class AuthSetup
{
    public static void AddLogin(this IServiceCollection services)
    {
        services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(options =>
        {
            options.LoginPath = "/login";
            options.ExpireTimeSpan = TimeSpan.FromHours(8);
            options.Cookie.Name = "acme.auth";
            options.Cookie.SecurePolicy = CookieSecurePolicy.None;
            options.Cookie.SameSite = SameSiteMode.Lax;
        });
    }
}
`, 15],
      ['Downloads/web.config', String.raw`<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <directoryBrowse enabled="true" showFlags="Date, Time, Size, Extension" />
    <staticContent>
      <mimeMap fileExtension=".7z" mimeType="application/x-7z-compressed" />
    </staticContent>
  </system.webServer>
</configuration>
`, 4],
    ],
    good: [
      ['Acme.Site/Web.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <customErrors mode="On" defaultRedirect="~/error.html" />
    <trace enabled="false" localOnly="true" />
    <pages validateRequest="true" enableViewStateMac="true" viewStateEncryptionMode="Always" />
    <httpCookies httpOnlyCookies="true" requireSSL="true" />
    <authentication mode="Forms">
      <forms loginUrl="~/login" protection="All" requireSSL="true" slidingExpiration="false" timeout="30" />
    </authentication>
  </system.web>
  <system.webServer>
    <directoryBrowse enabled="false" />
    <httpErrors errorMode="DetailedLocalOnly" />
  </system.webServer>
</configuration>
`],
      ['Acme.Site/Web.Release.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<!-- Turns debug="true" of the development file off when the site is published. -->
<configuration xmlns:xdt="http://schemas.microsoft.com/XML-Document-Transform">
  <system.web>
    <compilation xdt:Transform="RemoveAttributes(debug)" />
    <customErrors defaultRedirect="error.html" mode="RemoteOnly" xdt:Transform="Replace" />
  </system.web>
</configuration>
`],
      ['Acme.Admin/Program.cs', String.raw`var builder = WebApplication.CreateBuilder(args);
builder.Services.AddRazorPages();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();
app.MapRazorPages();
app.Run();
`],
      ['Acme.Web/CookieSetup.cs', String.raw`using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

public static class CookieSetup
{
    public static void Configure(CookieAuthenticationOptions options)
    {
        options.Cookie.Name = "__Host-acme";
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.SlidingExpiration = false;
    }
}
`],
    ],
  },
  'colosseum-v-013-dnspyex': {
    bad: [
      ['src/Acme.Client/ModuleLoader.cs', String.raw`using System.Net.Http;
using System.Reflection;
using System.Threading.Tasks;

namespace Acme.Client
{
    public sealed class ModuleLoader
    {
        private readonly HttpClient _http = new HttpClient();

        public async Task<Assembly> LoadAsync(string name)
        {
            byte[] image = await _http.GetByteArrayAsync("https://modules.example.com/" + name + ".dll");
            return Assembly.Load(image);
        }
    }
}
`, 14],
      ['src/Acme.Host/PluginManager.cs', String.raw`using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;

public class PluginManager
{
    public List<IPlugin> LoadAll(string folder)
    {
        var plugins = new List<IPlugin>();
        foreach (string file in Directory.GetFiles(folder, "*.dll"))
        {
            Assembly assembly = Assembly.LoadFrom(file);
            foreach (Type type in assembly.GetTypes().Where(t => typeof(IPlugin).IsAssignableFrom(t) && !t.IsAbstract))
            {
                plugins.Add((IPlugin)Activator.CreateInstance(type));
            }
        }
        return plugins;
    }
}
`, 14],
      ['build/dev-setup.cmd', String.raw`@echo off
rem Prepares a computer for work on the delay-signed libraries.
call "%VS160COMNTOOLS%VsDevCmd.bat"
sn.exe -Vr *,b03f5f7f11d50a3a
iisreset
echo Ready.
`, 4],
      ['src/Acme.Reports/FormulaRunner.cs', String.raw`using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;

[ApiController]
[Route("api/formula")]
public class FormulaController : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Run([FromBody] FormulaRequest request)
    {
        object result = await CSharpScript.EvaluateAsync(request.Formula);
        return Ok(new { result });
    }
}

public record FormulaRequest(string Formula);
`, 12],
      ['Acme.Server/App.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.runtime.remoting>
    <application>
      <service>
        <wellknown mode="Singleton" type="Acme.Server.StockService, Acme.Server" objectUri="stock.rem" />
      </service>
      <channels>
        <channel ref="tcp" port="8085" secure="true">
          <serverProviders>
            <formatter ref="binary" typeFilterLevel="Full" />
          </serverProviders>
        </channel>
      </channels>
    </application>
  </system.runtime.remoting>
</configuration>
`, 11],
      ['scripts/Get-Inventory.ps1', String.raw`# Collects the hardware data with the shared library.
$client  = New-Object System.Net.WebClient
$library = [System.Reflection.Assembly]::Load($client.DownloadData('https://tools.example.com/Acme.Inventory.dll'))

$report = [Acme.Inventory.Collector]::Run()
$report | ConvertTo-Json -Depth 4 | Set-Content -Path "C:\Reports\$env:COMPUTERNAME.json"
`, 3],
    ],
    good: [
      ['src/Acme.Host/SignedPlugins.cs', String.raw`using System;
using System.IO;
using System.Linq;
using System.Reflection;

public static class SignedPlugins
{
    private static readonly byte[] OurKey = typeof(SignedPlugins).Assembly.GetName().GetPublicKeyToken();

    public static Assembly Load(string file)
    {
        if (!Signature.IsValid(file))
        {
            throw new InvalidOperationException("The plug-in has no valid signature.");
        }
        AssemblyName name = AssemblyName.GetAssemblyName(file);
        if (!name.GetPublicKeyToken().SequenceEqual(OurKey))
        {
            throw new InvalidOperationException("The plug-in is not one of ours.");
        }
        return Assembly.LoadFrom(file);
    }
}
`],
      ['src/Acme.Core/Resources.cs', String.raw`using System.IO;
using System.Reflection;

internal static class Resources
{
    internal static string Read(string name)
    {
        Assembly assembly = Assembly.GetExecutingAssembly();
        using (Stream stream = assembly.GetManifestResourceStream("Acme.Core.Templates." + name))
        using (var reader = new StreamReader(stream))
        {
            return reader.ReadToEnd();
        }
    }

    internal static Assembly Messages() =>
        Assembly.Load("Acme.Messages, Version=2.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a");
}
`],
      ['build/check-signing.cmd', String.raw`@echo off
rem Takes old exceptions out and checks the signature of every library.
sn.exe -Vu *
for %%F in (bin\Release\*.dll) do (
  sn.exe -vf "%%F" || exit /b 1
)
echo All libraries are signed.
`],
      ['Acme.Server/Remoting.config', String.raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.runtime.remoting>
    <application>
      <channels>
        <channel ref="tcp" port="8085" secure="true" tokenImpersonationLevel="Identification">
          <serverProviders>
            <formatter ref="binary" typeFilterLevel="Low" />
          </serverProviders>
        </channel>
      </channels>
    </application>
  </system.runtime.remoting>
</configuration>
`],
    ],
  },
  'colosseum-v-016': {
    bad: [
      ['config/till-autologon.reg', String.raw`Windows Registry Editor Version 5.00

; The tills sign in by themselves after a power cut.
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"AutoAdminLogon"="1"
"DefaultUserName"="till"
"DefaultDomainName"="CORP"
"DefaultPassword"="Example-Passw0rd-1"
`, 8],
      ['setup/no-prompts.bat', String.raw`@echo off
rem The planning program asks for permission every morning.
net session >nul 2>&1 || (echo Run as administrator & exit /b 1)
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 0 /f
reg add HKLM\SOFTWARE\Acme\Planning /v FirstRun /t REG_DWORD /d 0 /f
shutdown /r /t 30 /c "The settings are used after a restart"
`, 4],
      ['scripts/open-network.ps1', String.raw`# The label printers could not reach the packing stations.
Set-NetConnectionProfile -InterfaceAlias 'Ethernet' -NetworkCategory Private
Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled False
Test-NetConnection -ComputerName 192.0.2.60 -Port 9100
Get-NetFirewallProfile | Format-Table Name, Enabled
`, 3],
      ['roles/office/tasks/macros.yml', String.raw`---
- name: Create the key for the Excel settings
  ansible.windows.win_regedit:
    path: HKCU:\Software\Policies\Microsoft\Office\16.0\Excel\Security
    state: present

- name: Let the planning workbook run its macros
  ansible.windows.win_regedit:
    path: HKCU:\Software\Policies\Microsoft\Office\16.0\Excel\Security
    name: VBAWarnings
    data: 1
    type: dword
`, 10],
      ['config/kiosk-user.reg', String.raw`Windows Registry Editor Version 5.00

; Visitors must not be able to stop the kiosk program.
[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer]
"NoControlPanel"=dword:00000001

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Policies\System]
"DisableTaskMgr"=dword:00000001
`, 8],
      ['backup/remote-support.reg', String.raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\TightVNC\Server]
"RfbPort"=dword:0000170c
"AcceptRfbConnections"=dword:00000001
"UseVncAuthentication"=dword:00000001
"Password"=hex:4e,1f,a2,07,5c,d3,88,1b
"LoopbackOnly"=dword:00000000
`, 7],
      ['setup/no-updates.cmd', String.raw`@echo off
rem The machine room computers may never restart by themselves.
set AU=HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /t REG_DWORD /d 1 /f
reg query "%AU%"
exit /b 0
`, 4],
    ],
    good: [
      ['config/office-computer.reg', String.raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"AutoAdminLogon"="0"
"DefaultUserName"=""
"DefaultPassword"=-

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]
"EnableLUA"=dword:00000001
"ConsentPromptBehaviorAdmin"=dword:00000002
"PromptOnSecureDesktop"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System]
"EnableSmartScreen"=dword:00000001
"ShellSmartScreenLevel"="Block"
`],
      ['scripts/firewall-on.ps1', String.raw`# Switches the firewall on and opens one port for the label printers.
Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block

New-NetFirewallRule -DisplayName 'Label printers' -Direction Inbound -Protocol TCP -LocalPort 9100 -RemoteAddress 192.0.2.0/24 -Action Allow
Set-NetFirewallRule -DisplayName 'Old printer rule' -Enabled False

Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { Write-Warning "$($_.Name) is off" }
`],
      ['roles/office/tasks/macros-blocked.yml', String.raw`---
- name: Only signed macros may run
  ansible.windows.win_regedit:
    path: HKCU:\Software\Policies\Microsoft\Office\16.0\Excel\Security
    name: VBAWarnings
    data: 3
    type: dword

- name: Block macros in files from the internet
  ansible.windows.win_regedit:
    path: HKCU:\Software\Policies\Microsoft\Office\16.0\Excel\Security
    name: BlockContentExecutionFromInternet
    data: 1
    type: dword
`],
      ['setup/updates.cmd', String.raw`@echo off
rem Updates install at night, tools of the user stay available.
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v AUOptions /t REG_DWORD /d 4 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoRebootWithLoggedOnUsers /t REG_DWORD /d 1 /f
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System" /v DisableTaskMgr /f
reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /f
`],
    ],
  },
  'colosseum-s-001': {
    bad: [
      ['scripts/Get-VmReport.ps1', String.raw`# Weekly list of all virtual machines.
Import-Module VMware.PowerCLI
Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -Scope User -Confirm:$false | Out-Null

$credential = Import-Clixml -Path "$env:APPDATA\vcenter.xml"
Connect-VIServer -Server 'vcsa.corp.example' -Credential $credential | Out-Null

Get-VM | Select-Object Name, PowerState, NumCpu, MemoryGB |
    Export-Csv -Path 'D:\Reports\vms.csv' -NoTypeInformation
Disconnect-VIServer -Confirm:$false
`, 3],
      ['scripts/Remove-OldSnapshots.ps1', String.raw`$ErrorActionPreference = 'Stop'
$limit = (Get-Date).AddDays(-7)

Connect-VIServer -Server vcsa.corp.example -User 'administrator@vsphere.local' -Password 'Example-Passw0rd-1'

Get-VM | Get-Snapshot | Where-Object Created -lt $limit | ForEach-Object {
    Write-Host "Removing $($_.Name) of $($_.VM)"
    Remove-Snapshot -Snapshot $_ -Confirm:$false
}
Disconnect-VIServer -Server * -Confirm:$false
`, 4],
      ['infra/vsphere/network.tf', String.raw`resource "vsphere_host_virtual_switch" "lab" {
  name             = "vSwitch2"
  host_system_id   = data.vsphere_host.esx01.id
  network_adapters = ["vmnic2"]
  active_nics      = ["vmnic2"]
  standby_nics     = []
}

resource "vsphere_host_port_group" "monitor" {
  name                = "Monitor"
  host_system_id      = data.vsphere_host.esx01.id
  virtual_switch_name = vsphere_host_virtual_switch.lab.name
  vlan_id             = 4095
  allow_promiscuous   = true
}
`, 14],
      ['kickstart/esx-ks.cfg', String.raw`vmaccepteula
rootpw --iscrypted $6$exampleonly$Example.Hash.Not.Real
install --firstdisk --overwritevmfs
network --bootproto=dhcp --device=vmnic0
reboot

%firstboot --interpreter=busybox
esxcli system hostname set --fqdn=esx03.corp.example
vim-cmd hostsvc/enable_ssh
esxcli network ip dns server add --server=192.0.2.53
`, 9],
      ['scripts/prepare-host.sh', String.raw`#!/bin/sh
# Prepares a host for the driver of the backup maker.
set -e

esxcli software acceptance set --level=CommunitySupported
esxcli software vib install -v /tmp/acme-backup.vib
esxcli system settings advanced set -o /Net/FollowHardwareMac -i 1
/etc/init.d/hostd restart
`, 5],
      ['vms/design01/design01.vmx', String.raw`.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "19"
displayName = "design01"
guestOS = "windows2019srvnext-64"
memSize = "16384"
numvcpus = "4"
isolation.tools.copy.disable = "FALSE"
ethernet0.virtualDev = "vmxnet3"
ethernet0.networkName = "Office"
`, 8],
      ['inventory/vcenter_facts.py', String.raw`"""Writes the names of all hosts to a file."""
import os
import ssl

from pyVim.connect import SmartConnect, Disconnect
from pyVmomi import vim


def host_names():
    context = ssl._create_unverified_context()
    si = SmartConnect(host="vcsa.corp.example", user=os.environ["VC_USER"], pwd=os.environ["VC_PASSWORD"], sslContext=context)
    try:
        content = si.RetrieveContent()
        view = content.viewManager.CreateContainerView(content.rootFolder, [vim.HostSystem], True)
        return sorted(host.name for host in view.view)
    finally:
        Disconnect(si)
`, 10],
    ],
    good: [
      ['scripts/Get-HostReport.ps1', String.raw`Import-Module VMware.PowerCLI
Set-PowerCLIConfiguration -InvalidCertificateAction Fail -ParticipateInCeip $false -Scope User -Confirm:$false | Out-Null

$credential = Get-Secret -Name 'vcenter-report'
Connect-VIServer -Server 'vcsa.corp.example' -Credential $credential | Out-Null

# Nobody needs a shell on the hosts after the set-up.
Get-VMHost | Get-VMHostService | Where-Object Key -in 'TSM', 'TSM-SSH' | ForEach-Object {
    Set-VMHostService -HostService $_ -Policy Off -Confirm:$false
    Stop-VMHostService -HostService $_ -Confirm:$false
}
Get-VirtualSwitch | Get-SecurityPolicy | Set-SecurityPolicy -AllowPromiscuous $false -ForgedTransmits $false -MacChanges $false
Disconnect-VIServer -Confirm:$false
`],
      ['infra/vsphere/main.tf', String.raw`provider "vsphere" {
  user                 = var.vsphere_user
  password             = var.vsphere_password
  vsphere_server       = "vcsa.corp.example"
  allow_unverified_ssl = false
}

resource "vsphere_host_port_group" "office" {
  name                = "Office"
  host_system_id      = data.vsphere_host.esx01.id
  virtual_switch_name = "vSwitch0"
  vlan_id             = 20
  allow_promiscuous   = false
}
`],
      ['scripts/harden-host.sh', String.raw`#!/bin/sh
# Settings every host gets after the installation.
set -e

esxcli software acceptance set --level=PartnerSupported
esxcli network firewall set --enabled true
esxcli network firewall set --default-action false
vim-cmd hostsvc/disable_ssh
vim-cmd hostsvc/stop_ssh
esxcli system settings advanced set -o /UserVars/ESXiShellTimeOut -i 600
`],
      ['vms/office01/office01.vmx', String.raw`.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "19"
displayName = "office01"
guestOS = "windows2019srvnext-64"
memSize = "8192"
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
isolation.tools.diskShrink.disable = "TRUE"
RemoteDisplay.maxConnections = "1"
ethernet0.connectionType = "nsx"
`],
    ],
  },
  'colosseum-s-002': {
    bad: [
      ['scripts/power-status.sh', String.raw`#!/bin/bash
# Shows which servers are switched on.
set -u

for n in 11 12 13 14; do
  printf '192.0.2.%s: ' "$n"
  ipmitool -I lanplus -H "192.0.2.$n" -U operator -P 'Example-Passw0rd-1' chassis power status
done
`, 7],
      ['provision/bmc-setup.sh', String.raw`#!/bin/bash
# Gives the management chip its network settings.
set -e

ipmitool lan set 1 ipsrc static
ipmitool lan set 1 ipaddr 192.0.2.31
ipmitool lan set 1 netmask 255.255.255.0
ipmitool lan set 1 cipher_privs aaaaaaaaaaaaaaa
ipmitool lan set 1 access on
ipmitool mc reset cold
`, 8],
      ['provision/idrac.sh', String.raw`#!/bin/bash
# Standard settings for new rack servers.
set -e
HOST=$1

run() { racadm -r "$HOST" -u "$IDRAC_USER" -p "$IDRAC_PASSWORD" "$@"; }

run set iDRAC.NIC.DNSRacName "$2"
run set iDRAC.NTPConfigGroup.NTPEnable Enabled
run set iDRAC.Telnet.Enable 1
run set iDRAC.SSH.Enable 1
run set iDRAC.WebServer.Timeout 1800
`, 10],
      ['docs/new-server.md', `# A new server in the rack

1. Connect the management port to the management network.
2. Read the serial number with the command below.
3. Write the server into the inventory.

\`\`\`sh
racadm -r 192.0.2.20 -u root -p calvin getsysinfo
racadm -r 192.0.2.20 -u root -p calvin getsvctag
\`\`\`

The server is ready when the light on the front is blue.
`, 8],
      ['roles/bmc/tasks/main.yml', String.raw`---
- name: Start the server
  community.general.ipmi_power:
    name: "{{ bmc_address }}"
    user: ADMIN
    password: ADMIN
    state: "on"
  delegate_to: localhost

- name: Boot from the network once
  community.general.ipmi_boot:
    name: "{{ bmc_address }}"
    user: "{{ bmc_user }}"
    password: "{{ bmc_password }}"
    bootdev: network
`, 6],
      ['config/bmc.conf', String.raw`# Written by bmc-config --checkout, changed for the old monitoring.
Section Lan_Conf_Auth
	Callback_Enable_Auth_Type_None               No
	User_Enable_Auth_Type_None                   Yes
	User_Enable_Auth_Type_MD5                    Yes
	Operator_Enable_Auth_Type_None               No
	Admin_Enable_Auth_Type_None                  No
EndSection
Section Rmcpplus_Conf_Privilege
	Maximum_Privilege_Cipher_Suite_Id_3          Administrator
EndSection
`, 4],
      ['provision/idrac-snmp.sh', String.raw`#!/bin/sh
# Lets the old monitoring server read the temperature of the racks.
set -e

racadm set iDRAC.SNMP.AgentEnable 1
racadm set iDRAC.SNMP.AgentCommunity public
racadm set iDRAC.SNMP.AlertPort 162
racadm set iDRAC.IPBlocking.RangeEnable 1
`, 6],
    ],
    good: [
      ['scripts/power-report.sh', String.raw`#!/bin/bash
# The password comes from the vault and is never part of the command.
set -euo pipefail

IPMI_PASSWORD=$(vault kv get -field=password secret/bmc)
export IPMI_PASSWORD

while read -r host; do
  ipmitool -I lanplus -C 17 -H "$host" -U operator -E chassis power status
done < hosts.txt
unset IPMI_PASSWORD
`],
      ['provision/bmc-hardening.sh', String.raw`#!/bin/bash
# Cipher suite 0 and the other old ones are closed, only suite 3 stays open.
set -e

ipmitool lan set 1 cipher_privs XXXaXXXXXXXXXXX
ipmitool lan set 1 auth ADMIN MD5
ipmitool lan set 1 snmp "$(openssl rand -hex 8)"
ipmitool -I lanplus -H "$BMC" -U "$BMC_USER" -f /root/.bmc-password mc info
ipmitool lan print 1
`],
      ['provision/idrac-hardening.sh', String.raw`#!/bin/bash
set -e

racadm set iDRAC.IPMILan.Enable 0
racadm set iDRAC.Telnet.Enable 0
racadm set iDRAC.SNMP.AgentEnable 0
racadm set iDRAC.WebServer.TLSProtocol 2
racadm set iDRAC.WebServer.HttpsRedirection 1
racadm set iDRAC.VirtualConsole.EncryptEnable Enabled
racadm set iDRAC.Users.2.Password "$NEW_PASSWORD"
`],
      ['roles/bmc/tasks/users.yml', String.raw`---
- name: Take the factory account out and make our own
  community.general.redfish_command:
    category: Accounts
    command: "{{ item }}"
    baseuri: "{{ bmc_address }}"
    username: "{{ bmc_user }}"
    password: "{{ bmc_password }}"
    account_username: operator
    account_password: "{{ vault_bmc_operator }}"
    account_roleid: Operator
  loop:
    - AddUser
    - EnableUser
  delegate_to: localhost
`],
    ],
  },
};
