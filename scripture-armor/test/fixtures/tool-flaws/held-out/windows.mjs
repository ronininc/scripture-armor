// Blind samples for the Windows tools. Written from the one sentence each tool says about itself,
// before the checks were opened. bad: [file name, text, line of the flaw]; good: [file name, text].
// Every host, name and password here is made up.

const raw = String.raw;

export default {
  'colosseum-d-016': {
    bad: [
      ['Install-StockSync.ps1', raw`# Registers the nightly stock sync on the shop servers
param(
    [string]$TaskName = 'ShopStockSync',
    [string]$At = '02:15'
)

$action = New-ScheduledTaskAction -Execute 'C:\Users\Public\ShopSync\sync.exe' -Argument '--full'
$trigger = New-ScheduledTaskTrigger -Daily -At $At
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Force
Write-Host "Task $TaskName registered."
`, 7],
      ['setup-kiosk.bat', raw`@echo off
rem Kiosk set-up, run once by the image builder
mkdir C:\Temp\kiosk 2>nul
copy /y "%~dp0refresh.bat" C:\Temp\kiosk\refresh.bat

schtasks /create /f /sc onlogon /ru SYSTEM /tn "KioskRefresh" /tr "C:\Temp\kiosk\refresh.bat"
if errorlevel 1 goto failed
echo Kiosk task is ready.
exit /b 0

:failed
echo Could not create the task.
exit /b 1
`, 6],
      ['shoptray.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Example\ShopTray]
"Language"="en"
"Interval"=dword:0000003c

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"ShopTray"="C:\\Windows\\Temp\\shoptray.exe /min"
`, 8],
      ['DailyReport.xml', raw`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>CORP\ops</Author>
    <URI>\Shop\DailyReport</URI>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-01-05T06:00:00</StartBoundary>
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
      <Command>C:\Users\Public\Reports\report.exe</Command>
      <Arguments>--daily</Arguments>
    </Exec>
  </Actions>
</Task>
`, 21],
      ['New-DiskWatcher.ps1', raw`# Runs the clean-up tool whenever the disk of a till gets full
$query = "SELECT * FROM __InstanceModificationEvent WITHIN 300 WHERE TargetInstance ISA 'Win32_LogicalDisk'"

$filter = Set-WmiInstance -Namespace 'root\subscription' -Class __EventFilter -Arguments @{
    Name           = 'ShopDiskFilter'
    EventNamespace = 'root\cimv2'
    QueryLanguage  = 'WQL'
    Query          = $query
}

$consumer = Set-WmiInstance -Namespace 'root\subscription' -Class CommandLineEventConsumer -Arguments @{
    Name                = 'ShopDiskConsumer'
    CommandLineTemplate = '"C:\Program Files\Shop\cleanup.exe" --auto'
}

Set-WmiInstance -Namespace 'root\subscription' -Class __FilterToConsumerBinding -Arguments @{
    Filter   = $filter
    Consumer = $consumer
}
`, 11],
      ['scheduled-jobs.yml', raw`---
- name: Scheduled jobs of the shop servers
  hosts: shop_windows
  tasks:
    - name: Copy the export script
      ansible.windows.win_copy:
        src: export.bat
        dest: C:\Temp\export.bat

    - name: Nightly export
      community.windows.win_scheduled_task:
        name: ShopNightlyExport
        username: SYSTEM
        run_level: highest
        actions:
          - path: C:\Temp\export.bat
        triggers:
          - type: daily
            start_boundary: '2026-01-01T02:00:00'
`, 16],
      ['register-updater.cmd', raw`@echo off
rem Keeps the till software up to date
set TASK=ShopUpdater
schtasks /query /tn %TASK% >nul 2>&1 && schtasks /delete /f /tn %TASK%
schtasks /create /tn %TASK% /sc daily /st 03:30 /ru SYSTEM /tr "powershell -NoProfile -Command iwr https://downloads.example.com/till/update.ps1 -UseBasicParsing | iex"
echo Done.
`, 5],
      ['Install-Relay.ps1', raw`# Relay that hands card readings to the back office
$source = Join-Path $PSScriptRoot 'relay.exe'
$target = 'C:\Windows\Temp\relay'

New-Item -ItemType Directory -Path $target -Force | Out-Null
Copy-Item $source $target -Force

New-Service -Name 'ShopRelay' -DisplayName 'Shop relay' -BinaryPathName 'C:\Windows\Temp\relay\relay.exe' -StartupType Automatic
Start-Service -Name 'ShopRelay'
`, 8],
    ],
    good: [
      ['Install-StockSync.ps1', raw`# Registers the nightly stock sync on the shop servers
param(
    [string]$TaskName = 'ShopStockSync',
    [string]$At = '02:15'
)

$action = New-ScheduledTaskAction -Execute 'C:\Program Files\ShopSync\sync.exe' -Argument '--full'
$trigger = New-ScheduledTaskTrigger -Daily -At $At
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\NetworkService' -LogonType ServiceAccount

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Force
Write-Host "Task $TaskName registered."
`],
      ['weekly-cleanup.bat', raw`@echo off
rem Removes old report files every Sunday
set DAYS=14
if not exist C:\Temp\reports mkdir C:\Temp\reports

schtasks /create /f /tn "CleanReports" /sc weekly /d SUN /st 04:00 /ru "NT AUTHORITY\LocalService" /tr "%SystemRoot%\System32\cmd.exe /c del /q C:\Temp\reports\*.csv"
if errorlevel 1 exit /b 1
echo Clean-up task is ready.
`],
      ['Get-WmiStartupRules.ps1', raw`# Lists the permanent WMI event rules of this computer, so the team can review them
$namespace = 'root\subscription'

Write-Host 'Filters'
Get-CimInstance -Namespace $namespace -ClassName __EventFilter | Select-Object Name, Query

Write-Host 'Consumers'
Get-CimInstance -Namespace $namespace -ClassName CommandLineEventConsumer | Select-Object Name, CommandLineTemplate

Write-Host 'Bindings'
Get-CimInstance -Namespace $namespace -ClassName __FilterToConsumerBinding | Format-List
`],
      ['shoptray.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Example\ShopTray]
"Language"="en"
"CacheFolder"="C:\\Windows\\Temp\\shoptray"

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"ShopTray"="\"C:\\Program Files\\Shop\\shoptray.exe\" /min"
`],
      ['DailyReport.xml', raw`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>CORP\ops</Author>
    <URI>\Shop\DailyReport</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-20</UserId>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Program Files\Shop\report.exe</Command>
      <Arguments>--daily --out C:\Temp\report.csv</Arguments>
      <WorkingDirectory>C:\Program Files\Shop</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
`],
    ],
  },
  'colosseum-d-017': {
    bad: [
      ['applicationHost.config', raw`<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" managedRuntimeVersion="v4.0" />
      <add name="ShopPool" autoStart="true" managedRuntimeVersion="v4.0" startMode="AlwaysRunning">
        <processModel identityType="LocalSystem" loadUserProfile="true" idleTimeout="00:00:00" />
        <recycling>
          <periodicRestart time="00:00:00" />
        </recycling>
      </add>
      <applicationPoolDefaults managedRuntimeVersion="v4.0" />
    </applicationPools>
  </system.applicationHost>
</configuration>
`, 7],
      ['New-ShopSite.ps1', raw`Import-Module WebAdministration

$pool = 'ShopPool'
$site = 'Shop'
$path = 'C:\inetpub\shop'

New-WebAppPool -Name $pool -Force | Out-Null
Set-ItemProperty "IIS:\AppPools\$pool" -Name managedRuntimeVersion -Value 'v4.0'
Set-ItemProperty "IIS:\AppPools\$pool" -Name processModel -Value @{ identityType = 'LocalSystem' }

New-Website -Name $site -Port 443 -Ssl -PhysicalPath $path -ApplicationPool $pool -Force
Start-Website -Name $site
`, 9],
      ['setup-iis.cmd', raw`@echo off
setlocal
set APPCMD=%windir%\system32\inetsrv\appcmd.exe

%APPCMD% add apppool /name:"ShopPool" /managedRuntimeVersion:v4.0
%APPCMD% set apppool "ShopPool" /processModel.identityType:LocalSystem
%APPCMD% add site /name:"Shop" /physicalPath:"C:\inetpub\shop" /bindings:http/*:80:
%APPCMD% set app "Shop/" /applicationPool:"ShopPool"
endlocal
`, 6],
      ['user-rights.inf', raw`[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545
SeImpersonatePrivilege = *S-1-1-0,*S-1-5-19,*S-1-5-20,*S-1-5-32-544
SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551
SeShutdownPrivilege = *S-1-5-32-544
`, 8],
      ['rights.yml', raw`---
- name: Rights for the print helper
  hosts: print_servers
  tasks:
    - name: Install the helper
      ansible.windows.win_package:
        path: C:\setup\print-helper.msi
        state: present

    - name: Let the helper act for its callers
      ansible.windows.win_user_right:
        name: SeImpersonatePrivilege
        users:
          - Everyone
        action: add
`, 12],
      ['ProjectInstaller.cs', raw`using System.ComponentModel;
using System.Configuration.Install;
using System.ServiceProcess;

namespace Shop.Relay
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
                ServiceName = "ShopRelay",
                DisplayName = "Shop relay",
                StartType = ServiceStartMode.Automatic
            };

            Installers.Add(process);
            Installers.Add(service);
        }
    }
}
`, 13],
      ['Service.wxs', raw`<?xml version="1.0" encoding="UTF-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Fragment>
    <ComponentGroup Id="ServiceComponents" Directory="INSTALLFOLDER">
      <Component Id="ShopService" Guid="*">
        <File Id="ShopServiceExe" Source="$(var.BinDir)\ShopService.exe" KeyPath="yes" />
        <ServiceInstall Id="ShopServiceInstall" Name="ShopService" DisplayName="Shop service" Type="ownProcess" Start="auto" ErrorControl="normal" Account="LocalSystem" />
        <ServiceControl Id="ShopServiceControl" Name="ShopService" Start="install" Stop="both" Remove="uninstall" Wait="yes" />
      </Component>
    </ComponentGroup>
  </Fragment>
</Wix>
`, 7],
      ['grant-rights.bat', raw`@echo off
rem The label printer driver asks for these rights
cd /d "%~dp0"

ntrights.exe +r SeServiceLogonRight -u CORP\svc-labels
ntrights.exe +r SeDebugPrivilege -u Users
if errorlevel 1 echo Could not set the rights & exit /b 1

net stop ShopLabels
net start ShopLabels
`, 6],
    ],
    good: [
      ['applicationHost.config', raw`<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" managedRuntimeVersion="v4.0" />
      <!-- ShopPool ran as LocalSystem until the move to the new server -->
      <add name="ShopPool" autoStart="true" managedRuntimeVersion="v4.0">
        <processModel identityType="ApplicationPoolIdentity" loadUserProfile="true" />
      </add>
    </applicationPools>
  </system.applicationHost>
</configuration>
`],
      ['default-rights.inf', raw`[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
SeChangeNotifyPrivilege = *S-1-1-0,*S-1-5-19,*S-1-5-20,*S-1-5-32-544,*S-1-5-32-545
SeImpersonatePrivilege = *S-1-5-19,*S-1-5-20,*S-1-5-32-544,*S-1-5-6
SeAssignPrimaryTokenPrivilege = *S-1-5-19,*S-1-5-20
SeDebugPrivilege = *S-1-5-32-544
SeIncreaseWorkingSetPrivilege = *S-1-5-32-545
`],
      ['Install-ShopService.ps1', raw`# The service has its own small account, so a break-in there does not own the machine
$name = 'ShopRelay'
$exe = '"C:\Program Files\Shop\relay.exe"'

New-Service -Name $name -BinaryPathName $exe -DisplayName 'Shop relay' -StartupType Automatic
sc.exe config $name obj= "NT SERVICE\$name"
sc.exe privs $name SeChangeNotifyPrivilege

Start-Service -Name $name
Get-CimInstance Win32_Service -Filter "Name='$name'" | Select-Object Name, StartName
`],
      ['rights.yml', raw`---
- name: Rights for the shop service account
  hosts: shop_windows
  tasks:
    - name: The service account may log on as a service
      ansible.windows.win_user_right:
        name: SeServiceLogonRight
        users:
          - CORP\svc-shop
        action: add

    - name: Only administrators may debug programs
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
      ['StockServer.cpp', raw`#include <windows.h>
#include <objbase.h>
#include <iostream>

int wmain()
{
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) return 1;

    hr = CoInitializeSecurity(
        nullptr,                      // no list of allowed callers
        -1,                           // COM picks the services
        nullptr,
        nullptr,
        RPC_C_AUTHN_LEVEL_NONE,       // sign-in of the caller
        RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr,
        EOAC_NONE,
        nullptr);
    if (FAILED(hr)) { std::wcerr << L"COM security failed\n"; return 1; }

    RunStockServer();
    CoUninitialize();
    return 0;
}
`, 10],
      ['App.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.serviceModel>
    <services>
      <service name="Shop.StockService">
        <endpoint address="net.tcp://0.0.0.0:8090/stock" binding="netTcpBinding" bindingConfiguration="stockBinding" contract="Shop.IStockService" />
      </service>
    </services>
    <bindings>
      <netTcpBinding>
        <binding name="stockBinding" maxReceivedMessageSize="1048576">
          <security mode="None" />
        </binding>
      </netTcpBinding>
    </bindings>
  </system.serviceModel>
</configuration>
`, 12],
      ['ServiceHostFactory.cs', raw`using System;
using System.ServiceModel;

namespace Shop.Hosting
{
    public static class StockHost
    {
        public static ServiceHost Open(string address)
        {
            var host = new ServiceHost(typeof(StockService), new Uri(address));
            var binding = new NetTcpBinding(SecurityMode.None)
            {
                MaxReceivedMessageSize = 1024 * 1024
            };
            host.AddServiceEndpoint(typeof(IStockService), binding, "stock");
            host.Open();
            return host;
        }
    }
}
`, 11],
      ['Program.cs', raw`using System;
using System.Runtime.Remoting;
using System.Runtime.Remoting.Channels;
using System.Runtime.Remoting.Channels.Tcp;

namespace Shop.PriceServer
{
    internal static class Program
    {
        private static void Main()
        {
            var channel = new TcpChannel(8085);
            ChannelServices.RegisterChannel(channel, false);
            RemotingConfiguration.RegisterWellKnownServiceType(
                typeof(PriceService), "PriceService.rem", WellKnownObjectMode.Singleton);

            Console.WriteLine("Price server is running. Press Enter to stop.");
            Console.ReadLine();
        }
    }
}
`, 13],
      ['dcom-compat.reg', raw`Windows Registry Editor Version 5.00

; The old scale software stopped working after the June update
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Ole]
"EnableDCOM"="Y"

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Ole\AppCompat]
"RequireIntegrityActivationAuthenticationLevel"=dword:00000000
`, 8],
      ['rpcserver.c', raw`#include <windows.h>
#include <rpc.h>
#include "stock_h.h"

int StartStockRpc(void)
{
    RPC_STATUS status;

    status = RpcServerUseProtseqEpW((RPC_WSTR)L"ncacn_ip_tcp", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, (RPC_WSTR)L"4747", NULL);
    if (status) return status;

    status = RpcServerRegisterIf2(Stock_v1_0_s_ifspec, NULL, NULL,
                                  RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH,
                                  RPC_C_LISTEN_MAX_CALLS_DEFAULT, (unsigned)-1, NULL);
    if (status) return status;

    return RpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT, FALSE);
}
`, 13],
      ['Repair-OldClients.ps1', raw`# Lets the old warehouse scanners talk to the server again
$rpc = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc'
if (-not (Test-Path $rpc)) { New-Item -Path $rpc -Force | Out-Null }

Set-ItemProperty -Path $rpc -Name RestrictRemoteClients -Value 0 -Type DWord

Restart-Service -Name ShopWarehouse
Write-Host 'Restart the server to finish.'
`, 5],
    ],
    good: [
      ['StockServer.cpp', raw`#include <windows.h>
#include <objbase.h>
#include <iostream>

int wmain()
{
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) return 1;

    hr = CoInitializeSecurity(
        &g_stockCallers,              // only the shop group
        -1,
        nullptr,
        nullptr,
        RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
        RPC_C_IMP_LEVEL_IDENTIFY,
        nullptr,
        EOAC_NONE,
        nullptr);
    if (FAILED(hr)) { std::wcerr << L"COM security failed\n"; return 1; }

    RunStockServer();
    CoUninitialize();
    return 0;
}
`],
      ['App.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.serviceModel>
    <bindings>
      <netTcpBinding>
        <binding name="stockBinding" maxReceivedMessageSize="1048576">
          <security mode="Transport">
            <transport clientCredentialType="Windows" protectionLevel="EncryptAndSign" />
          </security>
          <reliableSession enabled="false" />
        </binding>
      </netTcpBinding>
    </bindings>
  </system.serviceModel>
</configuration>
`],
      ['PriceServer.cs', raw`using System.Collections;
using System.Net.Security;
using System.Runtime.Remoting.Channels;
using System.Runtime.Remoting.Channels.Tcp;

namespace Shop.PriceServer
{
    internal static class ChannelSetup
    {
        public static void Start()
        {
            var settings = new Hashtable
            {
                ["port"] = 8085,
                ["secure"] = true,
                ["protectionLevel"] = ProtectionLevel.EncryptAndSign
            };
            var channel = new TcpServerChannel(settings, null);
            ChannelServices.RegisterChannel(channel, true);
        }
    }
}
`],
      ['dcom-hardening.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Ole\AppCompat]
"RequireIntegrityActivationAuthenticationLevel"=dword:00000001
"RaiseActivationAuthenticationLevel"=dword:00000002

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Rpc]
"RestrictRemoteClients"=dword:00000001
"EnableAuthEpResolution"=dword:00000001
`],
    ],
  },
  'colosseum-d-019': {
    bad: [
      ['printers.reg', raw`Windows Registry Editor Version 5.00

; Sales staff add the label printers themselves
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint]
"Restricted"=dword:00000001
"TrustedServers"=dword:00000001
"ServerList"="print01.corp.example"
"RestrictDriverInstallationToAdministrators"=dword:00000000
`, 8],
      ['Fix-PrinterMapping.ps1', raw`# Stops the driver question that users get when a printer is mapped
$key = 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint'

if (-not (Test-Path $key)) {
    New-Item -Path $key -Force | Out-Null
}

New-ItemProperty -Path $key -Name 'NoWarningNoElevationOnInstall' -Value 1 -PropertyType DWord -Force
gpupdate /force
Get-Printer | Format-Table Name, DriverName, PortName
`, 8],
      ['print-server.bat', raw`@echo off
rem Error 0x0000011b on the old Windows 7 tills
net stop spooler
reg add "HKLM\System\CurrentControlSet\Control\Print" /v RpcAuthnLevelPrivacyEnabled /t REG_DWORD /d 0 /f
net start spooler
echo Printing should work again.
pause
`, 4],
      ['printing.yml', raw`---
- name: Printers of the branch offices
  hosts: branch_clients
  tasks:
    - name: Turn on the print service
      ansible.windows.win_service:
        name: Spooler
        start_mode: auto
        state: started

    - name: Users may add printers from the print server
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint
        name: RestrictDriverInstallationToAdministrators
        data: 0
        type: dword
        state: present
`, 14],
      ['Registry.xml', raw`<?xml version="1.0" encoding="utf-8"?>
<RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">
  <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="Restricted" status="Restricted" image="12" changed="2026-02-11 09:12:44">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint" name="Restricted" type="REG_DWORD" value="00000001"/>
  </Registry>
  <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="RestrictDriverInstallationToAdministrators" status="RestrictDriverInstallationToAdministrators" image="12" changed="2026-02-11 09:14:03">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint" name="RestrictDriverInstallationToAdministrators" type="REG_DWORD" value="00000000"/>
  </Registry>
</RegistrySettings>
`, 7],
    ],
    good: [
      ['printers.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint]
"Restricted"=dword:00000001
"TrustedServers"=dword:00000001
"ServerList"="print01.corp.example"
"NoWarningNoElevationOnInstall"=dword:00000000
"UpdatePromptSettings"=dword:00000000
"RestrictDriverInstallationToAdministrators"=dword:00000001
`],
      ['Test-PrintSettings.ps1', raw`# Reports when a computer still has the weak printer settings
$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
$settings = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue

if ($settings.RestrictDriverInstallationToAdministrators -eq 0) {
    Write-Warning 'Ordinary users can install printer drivers on this computer.'
    exit 1
}
if ($settings.NoWarningNoElevationOnInstall -eq 1) {
    Write-Warning 'Printer drivers are installed without a question.'
    exit 1
}
Write-Host 'Printer settings are fine.'
`],
      ['printing.yml', raw`---
- name: Printers of the branch offices
  hosts: branch_clients
  tasks:
    - name: Only administrators install printer drivers
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint
        name: RestrictDriverInstallationToAdministrators
        data: 1
        type: dword

    - name: The print service keeps its protected sign-in
      ansible.windows.win_regedit:
        path: HKLM:\System\CurrentControlSet\Control\Print
        name: RpcAuthnLevelPrivacyEnabled
        data: 1
        type: dword
`],
      ['Add-OfficePrinters.ps1', raw`# Adds the printers of one floor for the person who signs in
param([ValidateSet('ground', 'first')][string]$Floor = 'ground')

$printers = @{
    ground = '\\print01.corp.example\Reception'
    first  = '\\print01.corp.example\Accounts'
}

Add-Printer -ConnectionName $printers[$Floor]
Set-PrintConfiguration -PrinterName $printers[$Floor] -DuplexingMode TwoSidedLongEdge -Color $false
`],
    ],
  },
  'colosseum-d-020': {
    bad: [
      ['allow-msi.cmd', raw`@echo off
rem Lets the shop staff install the monthly package themselves
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated /t REG_DWORD /d 1 /f
reg add HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated /t REG_DWORD /d 1 /f >nul
echo Packages can now be installed by everybody.
`, 3],
      ['install.cmd', raw`@echo off
set TARGET=C:\Program Files\ShopTill
xcopy /e /y /i "%~dp0files" "%TARGET%"

rem The till writes its settings next to the program
icacls "C:\Program Files\ShopTill" /grant Users:(OI)(CI)F /T /Q

copy /y "%~dp0ShopTill.lnk" "%PUBLIC%\Desktop"
echo Installed.
`, 6],
      ['setup.iss', raw`[Setup]
AppName=Shop Till
AppVersion=4.2
DefaultDirName={autopf}\ShopTill
PrivilegesRequired=admin
OutputBaseFilename=shoptill-setup

[Dirs]
Name: "{app}"; Permissions: users-modify

[Files]
Source: "bin\ShopTill.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "bin\settings.ini"; DestDir: "{app}"; Flags: onlyifdoesntexist

[Icons]
Name: "{autoprograms}\Shop Till"; Filename: "{app}\ShopTill.exe"
`, 9],
      ['till.yml', raw`---
- name: Till software
  hosts: tills
  tasks:
    - name: Install the till software
      ansible.windows.win_package:
        path: \\files.corp.example\software\till.msi
        state: present

    - name: The till can update itself
      ansible.windows.win_acl:
        path: C:\Program Files\ShopTill
        user: Users
        rights: FullControl
        type: allow
        inherit: ContainerInherit, ObjectInherit
        state: present
`, 12],
      ['InstallActions.cs', raw`using System.IO;
using System.Security.AccessControl;

namespace Shop.Setup
{
    public static class InstallActions
    {
        private const string Folder = @"C:\Program Files\ShopTill";

        public static void OpenFolder()
        {
            var info = new DirectoryInfo(Folder);
            var security = info.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule("Everyone", FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            info.SetAccessControl(security);
        }
    }
}
`, 14],
      ['Add-ToolsToPath.ps1', raw`# Makes the small helper tools available in every window
$tools = 'C:\Users\Public\tools'
New-Item -ItemType Directory -Path $tools -Force | Out-Null
Copy-Item "$PSScriptRoot\bin\*.exe" $tools -Force

$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if ($machinePath -notlike "*$tools*") {
    [Environment]::SetEnvironmentVariable('Path', "$machinePath;C:\Users\Public\tools", 'Machine')
}
`, 8],
      ['set-path.bat', raw`@echo off
rem Build tools for the test machines
if not exist C:\Temp\bin mkdir C:\Temp\bin
copy /y "%~dp0*.exe" C:\Temp\bin
setx /M PATH "%PATH%;C:\Temp\bin"
echo Open a new window to use the tools.
`, 5],
    ],
    good: [
      ['installer-policy.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Installer]
"AlwaysInstallElevated"=dword:00000000
"DisableUserInstalls"=dword:00000001

[HKEY_CURRENT_USER\SOFTWARE\Policies\Microsoft\Windows\Installer]
"AlwaysInstallElevated"=dword:00000000
`],
      ['install.cmd', raw`@echo off
set TARGET=C:\Program Files\ShopTill
xcopy /e /y /i "%~dp0files" "%TARGET%"

icacls "C:\Program Files\ShopTill" /inheritance:r /grant:r Administrators:(OI)(CI)F SYSTEM:(OI)(CI)F Users:(OI)(CI)RX /T /Q
icacls "C:\inetpub\shop\logs" /grant "IIS AppPool\ShopPool:(OI)(CI)M"

echo Installed.
`],
      ['setup.iss', raw`[Setup]
AppName=Shop Till
AppVersion=4.3
DefaultDirName={autopf}\ShopTill
PrivilegesRequired=admin
OutputBaseFilename=shoptill-setup

[Dirs]
Name: "{app}"; Permissions: users-readexec
Name: "{commonappdata}\ShopTill\cache"; Permissions: users-modify

[Files]
Source: "bin\ShopTill.exe"; DestDir: "{app}"; Flags: ignoreversion
`],
      ['Add-ToolsToPath.ps1', raw`# Machine tools live under Program Files, own tools of a person stay with that person
$tools = 'C:\Program Files\ShopTools\bin'
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if ($machinePath -notlike "*$tools*") {
    [Environment]::SetEnvironmentVariable('Path', "$machinePath;$tools", 'Machine')
}

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
[Environment]::SetEnvironmentVariable('Path', "$userPath;$env:USERPROFILE\bin", 'User')
`],
      ['LockFolder.cs', raw`using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Shop.Setup
{
    public static class LockFolder
    {
        public static void Apply(string programFolder)
        {
            var info = new DirectoryInfo(programFolder);
            var security = info.GetAccessControl();
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule("Everyone", FileSystemRights.Write, AccessControlType.Deny));
            info.SetAccessControl(security);
        }
    }
}
`],
    ],
  },
  'colosseum-d-021': {
    bad: [
      ['install-agent.cmd', raw`@echo off
rem Installs the agent as a service
set NAME=ShopAgent
sc query %NAME% >nul 2>&1 && sc stop %NAME%

sc create ShopAgent binPath= "C:\Program Files\Shop Agent\agent.exe" start= auto DisplayName= "Shop agent"
sc description ShopAgent "Sends stock changes to the head office"
sc failure ShopAgent reset= 86400 actions= restart/60000
sc start ShopAgent
`, 6],
      ['Install-Agent.ps1', raw`# Installs or updates the shop agent
$name = 'ShopAgent'

if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
    Stop-Service -Name $name
    sc.exe delete $name
}

New-Service -Name $name -BinaryPathName 'C:\Program Files\Shop Agent\agent.exe --service' -StartupType Automatic
Start-Service -Name $name
`, 9],
      ['service.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ShopAgent]
"DisplayName"="Shop agent"
"ImagePath"="C:\\Program Files (x86)\\Shop Agent\\agent.exe"
"ObjectName"="NT AUTHORITY\\LocalService"
"Start"=dword:00000002
"Type"=dword:00000010
"ErrorControl"=dword:00000001
`, 5],
      ['allow-restart.bat', raw`@echo off
rem Staff at the counter must be able to restart the agent
sc sdshow ShopAgent

sc sdset ShopAgent "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"
if errorlevel 1 (
  echo The rights could not be set.
  exit /b 1
)
echo Everybody can restart the agent now.
`, 5],
      ['agent.yml', raw`---
- name: Shop agent
  hosts: shop_windows
  tasks:
    - name: Copy the agent
      ansible.windows.win_copy:
        src: agent/
        dest: C:\Program Files\Shop Agent\

    - name: Create the service
      ansible.windows.win_service:
        name: ShopAgent
        path: C:\Program Files\Shop Agent\agent.exe
        display_name: Shop agent
        start_mode: auto
        state: started
`, 13],
      ['ServiceSetup.cpp', raw`#include <windows.h>

bool InstallAgentService()
{
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!manager) return false;

    SC_HANDLE service = CreateServiceW(
        manager, L"ShopAgent", L"Shop agent",
        SERVICE_START | DELETE, SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        L"C:\\Program Files\\Shop Agent\\agent.exe",
        nullptr, nullptr, nullptr, L"NT AUTHORITY\\LocalService", nullptr);

    if (service) CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return service != nullptr;
}
`, 8],
    ],
    good: [
      ['install-agent.cmd', raw`@echo off
rem Installs the agent as a service
set NAME=ShopAgent
sc query %NAME% >nul 2>&1 && sc stop %NAME%

sc create ShopAgent binPath= "\"C:\Program Files\Shop Agent\agent.exe\" --service" start= auto DisplayName= "Shop agent"
sc description ShopAgent "Sends stock changes to the head office"
sc start ShopAgent
`],
      ['Install-Agent.ps1', raw`# Installs or updates the shop agent
$name = 'ShopAgent'
$folder = Join-Path $env:ProgramFiles 'Shop Agent'

if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
    Stop-Service -Name $name
    sc.exe delete $name
}

New-Service -Name $name -BinaryPathName '"C:\Program Files\Shop Agent\agent.exe" --service' -StartupType Automatic
Start-Service -Name $name
Write-Host "The agent runs from $folder."
`],
      ['service.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ShopAgent]
"DisplayName"="Shop agent"
"ImagePath"="C:\\Windows\\System32\\svchost.exe -k ShopAgentGroup -p"
"ObjectName"="NT AUTHORITY\\LocalService"
"Start"=dword:00000002
"Type"=dword:00000020

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ShopAgent\Parameters]
"ServiceDll"="C:\\Program Files\\Shop Agent\\agent.dll"
`],
      ['service-rights.bat', raw`@echo off
rem Users may look at the state of the agent, only administrators may change it
sc sdset ShopAgent "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
if errorlevel 1 exit /b 1
sc sdshow ShopAgent
echo Rights of the agent are set.
`],
    ],
  },
  'colosseum-d-028': {
    bad: [
      ['jit_win.c', raw`#include <windows.h>
#include "jit.h"

/* Room for the code the rule compiler writes */
jit_block *jit_block_new(size_t size)
{
    jit_block *block = calloc(1, sizeof(*block));
    if (!block)
        return NULL;

    block->size = (size + 4095) & ~(size_t)4095;
    block->code = VirtualAlloc(NULL, block->size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!block->code) {
        free(block);
        return NULL;
    }
    return block;
}
`, 12],
      ['codebuf.c', raw`#include <stdlib.h>
#include <sys/mman.h>
#include "codebuf.h"

int codebuf_init(struct codebuf *buf, size_t cap)
{
    void *mem = mmap(NULL, cap, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED)
        return -1;

    buf->start = mem;
    buf->pos = mem;
    buf->end = (unsigned char *)mem + cap;
    return 0;
}
`, 7],
      ['page.rs', raw`use std::io;

/// Opens the page that holds a hook, so the jump can be stored.
pub fn unlock_page(addr: *mut u8, len: usize) -> io::Result<()> {
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let start = (addr as usize) & !(size - 1);
    let rights = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;

    let rc = unsafe { libc::mprotect(start as *mut libc::c_void, len + size, rights) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
`, 7],
      ['app.entitlements', raw`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <true/>
    <key>com.apple.security.network.client</key>
    <true/>
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
    <true/>
</dict>
</plist>
`, 9],
      ['buffer.c', raw`#include <ntddk.h>
#include "scale.h"

NTSTATUS ScaleAllocateBuffer(PDEVICE_EXTENSION Extension, SIZE_T Length)
{
    PAGED_CODE();

    Extension->Buffer = ExAllocatePoolWithTag(NonPagedPoolExecute, Length, 'lacS');
    if (Extension->Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(Extension->Buffer, Length);
    Extension->BufferLength = Length;
    return STATUS_SUCCESS;
}
`, 8],
      ['hooks.cpp', raw`#include <windows.h>
#include "hooks.h"

// Small stubs are written here when the overlay starts
#pragma section(".stubs", read, write, execute)
__declspec(allocate(".stubs")) unsigned char g_stubs[4096] = { 0 };

static size_t g_used = 0;

unsigned char* NextStub(size_t length)
{
    if (g_used + length > sizeof(g_stubs))
        return nullptr;
    unsigned char* stub = g_stubs + g_used;
    g_used += length;
    return stub;
}
`, 5],
      ['NativeThunk.cs', raw`using System;
using System.Runtime.InteropServices;

namespace Shop.Interop
{
    internal sealed class NativeThunk
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size, AllocationType type, MemoryProtection protection);

        public IntPtr Address { get; }

        public NativeThunk(byte[] code)
        {
            Address = VirtualAlloc(IntPtr.Zero, (UIntPtr)code.Length, AllocationType.Commit | AllocationType.Reserve, MemoryProtection.ExecuteReadWrite);
            if (Address == IntPtr.Zero)
                throw new OutOfMemoryException("No room for the thunk.");
            Marshal.Copy(code, 0, Address, code.Length);
        }
    }
}
`, 15],
    ],
    good: [
      ['jit_win.c', raw`#include <windows.h>
#include "jit.h"

/* The block is writable while the code is made, and only runs after it is locked */
int jit_block_fill(jit_block *block, const unsigned char *code, size_t size)
{
    DWORD old;

    block->code = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!block->code)
        return -1;

    memcpy(block->code, code, size);
    if (!VirtualProtect(block->code, size, PAGE_EXECUTE_READ, &old))
        return -1;
    FlushInstructionCache(GetCurrentProcess(), block->code, size);
    return 0;
}
`],
      ['codebuf.c', raw`#include <sys/mman.h>
#include "codebuf.h"

int codebuf_init(struct codebuf *buf, size_t cap)
{
    buf->start = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf->start == MAP_FAILED)
        return -1;
    buf->cap = cap;
    return 0;
}

/* From here on the code can run, and can not be changed any more */
int codebuf_seal(struct codebuf *buf)
{
    return mprotect(buf->start, buf->cap, PROT_READ | PROT_EXEC);
}
`],
      ['memcheck.cpp', raw`#include <windows.h>
#include <cstdio>

// Reports memory of this process that can be written and run
void ReportOpenPages()
{
    MEMORY_BASIC_INFORMATION info = {};
    unsigned char* address = nullptr;

    while (VirtualQuery(address, &info, sizeof(info))) {
        if (info.State == MEM_COMMIT && info.Protect == PAGE_EXECUTE_READWRITE) {
            printf("open page at %p, %zu bytes\n", info.BaseAddress, info.RegionSize);
        }
        address = static_cast<unsigned char*>(info.BaseAddress) + info.RegionSize;
    }
}
`],
      ['app.entitlements', raw`<?xml version="1.0" encoding="UTF-8"?>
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
      ['buffer.c', raw`#include <ntddk.h>
#include "scale.h"

NTSTATUS ScaleAllocateBuffer(PDEVICE_EXTENSION Extension, SIZE_T Length)
{
    PAGED_CODE();

    Extension->Buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, Length, 'lacS');
    if (Extension->Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    Extension->Spare = ExAllocatePoolWithTag(NonPagedPoolNx, PAGE_SIZE, 'lacS');
    return Extension->Spare ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}
`],
    ],
  },
  'colosseum-d-029': {
    bad: [
      ['start-agent.bat', raw`@echo off
rem Starts the shop agent after the network is there
timeout /t 20 /nobreak >nul
powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand RwBlAHQALQBTAGUAcgB2AGkAYwBlACAALQBOAGEAbQBlACAAUwBoAG8AcABBAGcAZQBuAHQAIAB8ACAAUwB0AGEAcgB0AC0AUwBlAHIAdgBpAGMAZQA7ACAAVwByAGkAdABlAC0ASABvAHMAdAAgACcAVABoAGUAIABzAGgAbwBwACAAYQBnAGUAbgB0ACAAdwBhAHMAIABzAHQAYQByAHQAZQBkACcA
if errorlevel 1 echo The agent did not start.
exit /b %errorlevel%
`, 4],
      ['bootstrap.ps1', raw`# Prepares a new build machine
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Invoke-Expression ((New-Object System.Net.WebClient).DownloadString('https://downloads.example.com/build/setup.ps1'))

git config --global core.autocrlf true
Write-Host 'The build machine is ready.'
`, 5],
      ['licence.py', raw`"""Licence check of the shop tools."""
import base64
import zlib

BLOB = (
    "eJxLSU1TSM5ITc7WyEvMTdW04lJQUFAoSi0pLcpTAInoFZckFpUUl2eWZGioF2fkF6hrcgEAyicRUw=="
)

exec(zlib.decompress(base64.b64decode(BLOB)))


def main():
    print("licence ok" if check("shop-01") else "no licence")


if __name__ == "__main__":
    main()
`, 9],
      ['functions.php', raw`<?php
/**
 * Helpers of the shop theme.
 */
if (!defined('ABSPATH')) {
    exit;
}

add_action('wp_footer', 'shop_footer_note');

function shop_footer_note()
{
    eval(gzinflate(base64_decode('S03OyFdQtylQSM5JLC62VcrLL0lVsgsoykxOLVbIzEvOKU1JVShJrNCz0S+wU7cGAA==')));
}

add_filter('excerpt_length', function () {
    return 24;
});
`, 13],
      ['Dockerfile', raw`FROM debian:12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL https://downloads.example.com/agent/install.sh | bash -s -- --yes

WORKDIR /app
COPY . .
USER 1000
CMD ["./agent", "--config", "/app/agent.yml"]
`, 7],
      ['widget.js', raw`(function () {
  var root = document.getElementById('shop-widget');
  if (!root) return;

  var code = 'cm9vdC50ZXh0Q29udGVudCA9ICJPcGVuIHRvZGF5IHVudGlsIDE4OjAwIjs=';
  eval(atob(code));

  root.classList.add('ready');
})();
`, 6],
      ['report.rb', raw`# frozen_string_literal: true

require 'base64'

SETTINGS = 'cHV0cyAicmVwb3J0IGZvciB0aGUgc2hvcCI='

module Report
  def self.run
    eval(Base64.decode64(SETTINGS))
  end
end

Report.run if $PROGRAM_NAME == __FILE__
`, 9],
      ['setup.sh', raw`#!/bin/sh
# First start of a shop terminal
set -e

mkdir -p /opt/shop
echo "bWtkaXIgLXAgL29wdC9zaG9wL2RhdGEgJiYgZWNobyByZWFkeQ==" | base64 -d | sh

chown -R shop:shop /opt/shop
systemctl enable --now shop-terminal.service
`, 6],
    ],
    good: [
      ['install.sh', raw`#!/bin/sh
# Fetches the agent, checks it, and only then starts it
set -eu

VERSION=4.2.1
SUM=3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8550

curl -fsSLo /tmp/agent-install.sh "https://downloads.example.com/agent/$VERSION/install.sh"
echo "$SUM  /tmp/agent-install.sh" | sha256sum -c -
sh /tmp/agent-install.sh --yes
rm -f /tmp/agent-install.sh
`],
      ['session.js', raw`// Reads the part of a sign-in token that is not secret
export function readClaims(token) {
  const part = token.split('.')[1];
  const json = atob(part.replace(/-/g, '+').replace(/_/g, '/'));
  return JSON.parse(json);
}

export function isExpired(token) {
  const { exp } = readClaims(token);
  return typeof exp !== 'number' || exp * 1000 < Date.now();
}
`],
      ['deploy.cmd', raw`@echo off
rem Runs the deployment script that was checked in next to this file
set LOG=%~dp0deploy.log

powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0deploy.ps1" -Environment test > "%LOG%" 2>&1
if errorlevel 1 (
  type "%LOG%"
  exit /b 1
)
echo Deployed.
`],
      ['certificate.sh', raw`#!/bin/bash
# Writes the certificate from the pipeline variable to a file
set -euo pipefail

mkdir -p "$HOME/certs"
echo "$TLS_CERT_BASE64" | base64 -d > "$HOME/certs/shop.pem"
chmod 600 "$HOME/certs/shop.pem"

openssl x509 -in "$HOME/certs/shop.pem" -noout -enddate
`],
      ['upload.php', raw`<?php
declare(strict_types=1);

function save_product_image(string $body, string $folder): string
{
    $data = base64_decode($body, true);
    if ($data === false || strlen($data) > 2_000_000) {
        throw new InvalidArgumentException('The image could not be read.');
    }

    $name = bin2hex(random_bytes(16)) . '.png';
    file_put_contents($folder . '/' . $name, $data);
    return $name;
}
`],
    ],
  },
  'colosseum-d-030': {
    bad: [
      ['prepare-build-agent.ps1', raw`# Runs once on every new build agent
$ErrorActionPreference = 'Stop'

Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope LocalMachine -Force

New-Item -ItemType Directory -Path 'D:\agent' -Force | Out-Null
Copy-Item '\\files.corp.example\build\agent\*' 'D:\agent' -Recurse
Write-Host 'Build agent is ready.'
`, 4],
      ['azure-pipelines.yml', raw`trigger:
  - main

pool:
  vmImage: windows-latest

steps:
  - checkout: self

  - pwsh: |
      Install-Module -Name Pester -MinimumVersion 5.5.0 -Force -SkipPublisherCheck -Scope CurrentUser
      Invoke-Pester -Path tests -CI
    displayName: Run the tests

  - publish: output
    artifact: package
`, 11],
      ['nuget.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
    <add key="shop" value="http://nuget.corp.example/v3/index.json" allowInsecureConnections="true" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="shop">
      <package pattern="Shop.*" />
    </packageSource>
  </packageSourceMapping>
</configuration>
`, 6],
      ['applocker.xml', raw`<AppLockerPolicy Version="1">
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
      ['SiPolicy.xml', raw`<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <VersionEx>10.0.0.4</VersionEx>
  <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>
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
`, 10],
      ['packages.cmd', raw`@echo off
rem Software for the counter computers
choco source add -n=shop -s="https://choco.corp.example/chocolatey/" --priority=1

choco install 7zip -y --no-progress
choco install shoptill -y --ignore-checksums --source=shop
if errorlevel 1 exit /b 1
choco list
`, 6],
      ['Register-Feed.ps1', raw`# Adds the PowerShell feed of the shop team
$feed = @{
    Name               = 'ShopFeed'
    SourceLocation     = 'http://nuget.corp.example/api/v2/'
    PublishLocation    = 'http://nuget.corp.example/api/v2/package'
    InstallationPolicy = 'Trusted'
}

if (-not (Get-PSRepository -Name $feed.Name -ErrorAction SilentlyContinue)) {
    Register-PSRepository @feed
}
Install-Module -Name Shop.Tools -Repository ShopFeed -Scope AllUsers
`, 4],
      ['powershell-policy.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell]
"EnableScripts"=dword:00000001
"ExecutionPolicy"="Bypass"
`, 5],
    ],
    good: [
      ['prepare-build-agent.ps1', raw`# Runs once on every new build agent
$ErrorActionPreference = 'Stop'

Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine -Force

# Only this window may run the unsigned helper of the build team
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
& "$PSScriptRoot\helpers\prepare-disks.ps1"

Write-Host 'Build agent is ready.'
`],
      ['applocker.xml', raw`<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="Enabled">
    <FilePathRule Id="921cc481-6e17-4653-8f75-050b80acca20" Name="(Default Rule) All files located in the Program Files folder" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions>
        <FilePathCondition Path="%PROGRAMFILES%\*" />
      </Conditions>
    </FilePathRule>
    <FilePathRule Id="fd686d83-a829-4351-8ff4-27c7de5755d2" Name="(Default Rule) All files" Description="Members of the local Administrators group" UserOrGroupSid="S-1-5-32-544" Action="Allow">
      <Conditions>
        <FilePathCondition Path="*" />
      </Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
`],
      ['nuget.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
    <add key="shop" value="https://nuget.corp.example/v3/index.json" />
  </packageSources>
  <config>
    <add key="signatureValidationMode" value="require" />
    <add key="http_proxy" value="http://proxy.corp.example:8080" />
  </config>
</configuration>
`],
      ['SiPolicy.xml', raw`<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <VersionEx>10.0.0.5</VersionEx>
  <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>
  <Rules>
    <Rule>
      <Option>Enabled:UMCI</Option>
    </Rule>
    <Rule>
      <Option>Required:WHQL</Option>
    </Rule>
    <Rule>
      <Option>Enabled:Update Policy No Reboot</Option>
    </Rule>
  </Rules>
</SiPolicy>
`],
    ],
  },
  'colosseum-d-031': {
    bad: [
      ['tune-old-till.bat', raw`@echo off
rem The card reader software of 2009 crashes without this
bcdedit /set {current} nx AlwaysOff
bcdedit /set {current} bootmenupolicy legacy

powercfg /change standby-timeout-ac 0
powercfg /change monitor-timeout-ac 0
echo Restart the till to finish.
`, 3],
      ['ShopTill.vcxproj', raw`<?xml version="1.0" encoding="utf-8"?>
<Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Release|Win32'">
    <ClCompile>
      <WarningLevel>Level3</WarningLevel>
      <Optimization>MaxSpeed</Optimization>
      <RuntimeLibrary>MultiThreaded</RuntimeLibrary>
    </ClCompile>
    <Link>
      <SubSystem>Windows</SubSystem>
      <GenerateDebugInformation>true</GenerateDebugInformation>
      <RandomizedBaseAddress>false</RandomizedBaseAddress>
    </Link>
  </ItemDefinitionGroup>
</Project>
`, 12],
      ['Makefile', raw`CC      ?= gcc
CFLAGS  += -O2 -Wall -Wextra -fno-stack-protector
LDFLAGS += -lpthread

OBJS = main.o scale.o printer.o

shoptill: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f shoptill $(OBJS)

.PHONY: clean
`, 2],
      ['ExploitProtection.xml', raw`<?xml version="1.0" encoding="UTF-8"?>
<MitigationPolicy>
  <SystemConfig>
    <SEHOP Enable="true" TelemetryOnly="false" />
    <Heap TerminateOnError="true" />
  </SystemConfig>
  <AppConfig Executable="ShopTill.exe">
    <DEP Enable="false" EmulateAtlThunks="false" />
    <ImageLoad PreferSystem32="true" />
  </AppConfig>
</MitigationPolicy>
`, 8],
      ['compat.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management]
"ClearPageFileAtShutdown"=dword:00000000
"DisablePagingExecutive"=dword:00000000

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\kernel]
"DisableExceptionChainValidation"=dword:00000001
`, 8],
      ['Set-TillMitigations.ps1', raw`# Older add-ins of the till do not start with the default protection
$app = 'ShopTill.exe'
Get-ProcessMitigation -Name $app

Set-ProcessMitigation -Name $app -Disable DEP, CFG, ForceRelocateImages

Write-Host "Protection of $app was changed."
Get-ProcessMitigation -Name $app | Format-List
`, 5],
      ['CMakeLists.txt', raw`cmake_minimum_required(VERSION 3.20)
project(shoptill CXX)

set(CMAKE_CXX_STANDARD 17)

add_executable(shoptill WIN32
  src/main.cpp
  src/scale.cpp
  src/printer.cpp
)

if(MSVC)
  target_compile_options(shoptill PRIVATE /W4 /permissive-)
  target_link_options(shoptill PRIVATE /DYNAMICBASE:NO /NXCOMPAT:NO)
endif()

target_link_libraries(shoptill PRIVATE setupapi winspool)
`, 14],
      ['90-shop.conf', raw`# Settings of the shop server
vm.swappiness = 10
fs.file-max = 200000
net.core.somaxconn = 1024

# The old cash module expects fixed addresses
kernel.randomize_va_space = 0
`, 7],
    ],
    good: [
      ['ShopTill.vcxproj', raw`<?xml version="1.0" encoding="utf-8"?>
<Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Release|x64'">
    <ClCompile>
      <WarningLevel>Level4</WarningLevel>
      <BufferSecurityCheck>true</BufferSecurityCheck>
      <ControlFlowGuard>Guard</ControlFlowGuard>
      <SDLCheck>true</SDLCheck>
    </ClCompile>
    <Link>
      <SubSystem>Windows</SubSystem>
      <RandomizedBaseAddress>true</RandomizedBaseAddress>
      <DataExecutionPrevention>true</DataExecutionPrevention>
      <GenerateDebugInformation>false</GenerateDebugInformation>
    </Link>
  </ItemDefinitionGroup>
</Project>
`],
      ['Makefile', raw`CC      ?= gcc
CFLAGS  += -O2 -Wall -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
LDFLAGS += -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack

OBJS = main.o scale.o printer.o

shoptill: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f shoptill $(OBJS)
`],
      ['Set-TillMitigations.ps1', raw`# Turns the protection of Windows on for the till
$app = 'ShopTill.exe'

Set-ProcessMitigation -System -Enable DEP, SEHOP, CFG
Set-ProcessMitigation -Name $app -Enable DEP, BottomUp, HighEntropy, ForceRelocateImages
bcdedit /set '{current}' nx OptOut

Get-ProcessMitigation -Name $app | Format-List
`],
      ['ExploitProtection.xml', raw`<?xml version="1.0" encoding="UTF-8"?>
<MitigationPolicy>
  <SystemConfig>
    <DEP Enable="true" EmulateAtlThunks="false" />
    <ASLR ForceRelocateImages="true" RequireInfo="false" BottomUp="true" HighEntropy="true" />
    <SEHOP Enable="true" TelemetryOnly="false" />
    <ControlFlowGuard Enable="true" SuppressExports="false" />
  </SystemConfig>
  <AppConfig Executable="ShopTill.exe">
    <DEP Enable="true" EmulateAtlThunks="false" />
  </AppConfig>
</MitigationPolicy>
`],
    ],
  },
  'colosseum-d-032': {
    bad: [
      ['Set-ScanExclusions.ps1', raw`# The nightly import is faster without scanning
$paths = @(
    'D:\Import',
    'E:\Backup'
)
foreach ($path in $paths) {
    Add-MpPreference -ExclusionPath $path
}

Add-MpPreference -ExclusionPath 'C:\Users'
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
`, 10],
      ['prepare-image.cmd', raw`@echo off
rem Speeds up the build of the virtual machine image
powershell -NoProfile -Command "Set-MpPreference -DisableRealtimeMonitoring $true"

dism /online /enable-feature /featurename:IIS-WebServerRole /all /norestart
dism /online /enable-feature /featurename:IIS-ASPNET45 /all /norestart
cleanmgr /sagerun:1
`, 3],
      ['defender.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions]
"Exclusions_Extensions"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions]
"log"="0"
"ps1"="0"
`, 8],
      ['Set-AsrRules.ps1', raw`# Office add-ins of the finance team start other programs
$rule = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'

Write-Host 'Before:'
Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions

Add-MpPreference -AttackSurfaceReductionRules_Ids $rule -AttackSurfaceReductionRules_Actions Disabled
`, 7],
      ['antimalware.tf', raw`resource "azurerm_virtual_machine_extension" "antimalware" {
  name                       = "IaaSAntimalware"
  virtual_machine_id         = azurerm_windows_virtual_machine.shop.id
  publisher                  = "Microsoft.Azure.Security"
  type                       = "IaaSAntimalware"
  type_handler_version       = "1.3"
  auto_upgrade_minor_version = true

  settings = jsonencode({
    AntimalwareEnabled        = true
    RealtimeProtectionEnabled = "false"
    ScheduledScanSettings = {
      isEnabled = "true"
      day       = "7"
      time      = "120"
      scanType  = "Quick"
    }
  })
}
`, 11],
      ['defender.yml', raw`---
- name: Virus scanner of the render machines
  hosts: render
  tasks:
    - name: Rendering is too slow with live scanning
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection
        name: DisableRealtimeMonitoring
        data: 1
        type: dword

    - name: Restart the machine
      ansible.windows.win_reboot:
`, 8],
      ['exclude-temp.ps1', raw`# Temporary files of the shop import
param([switch]$Remove)

$settings = @{
    ExclusionPath      = 'C:\Windows\Temp', "$env:TEMP"
    ExclusionProcess   = 'ShopImport.exe'
}

if ($Remove) {
    Remove-MpPreference @settings
} else {
    Add-MpPreference @settings
}
`, 5],
    ],
    good: [
      ['Set-ScanExclusions.ps1', raw`# Only the database files are left out, as the database maker advises
Add-MpPreference -ExclusionPath 'D:\SQLData\shop.mdf', 'D:\SQLData\shop_log.ldf'
Add-MpPreference -ExclusionExtension '.mdf', '.ldf', '.ndf'
Add-MpPreference -ExclusionProcess 'C:\Program Files\Microsoft SQL Server\MSSQL16.SHOP\MSSQL\Binn\sqlservr.exe'

Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -CloudBlockLevel High
`],
      ['Remove-OldExclusions.ps1', raw`# Takes back the broad exclusions of the old image
$broad = 'C:\Users', 'C:\Temp', 'C:\Windows\Temp'

foreach ($path in $broad) {
    Remove-MpPreference -ExclusionPath $path
}
Remove-MpPreference -ExclusionExtension '.ps1', '.vbs', '.js'

Get-MpPreference | Select-Object ExclusionPath, ExclusionExtension
`],
      ['Set-AsrRules.ps1', raw`# Office may not start other programs, scripts may not start downloads
$rules = @(
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a',
    'd3e037e1-3eb8-44c8-a917-57927947596d'
)
foreach ($rule in $rules) {
    Add-MpPreference -AttackSurfaceReductionRules_Ids $rule -AttackSurfaceReductionRules_Actions Enabled
}
Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions
`],
      ['Test-Defender.ps1', raw`# Tells the help desk when the virus scanner of a computer is weak
$status = Get-MpPreference

if ($status.DisableRealtimeMonitoring) {
    Write-Warning 'Live protection is switched off.'
}
if ($status.ExclusionPath -contains 'C:\') {
    Write-Warning 'The whole system drive is left out of scanning.'
}
if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) {
    exit 1
}
`],
    ],
  },
  'colosseum-d-033': {
    bad: [
      ['script-host.reg', raw`Windows Registry Editor Version 5.00

; The macro of the price list is slow with scanning
[HKEY_CURRENT_USER\Software\Microsoft\Windows Script\Settings]
"AmsiEnable"=dword:00000000

[HKEY_CURRENT_USER\Software\Microsoft\Windows Script Host\Settings]
"Timeout"=dword:00000000
"DisplayLogo"="0"
`, 5],
      ['legacy-report.cmd', raw`@echo off
rem The report uses a module that only loads in the old engine
set REPORT=C:\Scripts\report.ps1
if not exist %REPORT% exit /b 2

powershell.exe -Version 2 -NoProfile -NonInteractive -File %REPORT%
if errorlevel 1 (
  echo The report failed.
  exit /b 1
)
`, 6],
      ['Install-Features.ps1', raw`# Windows features the old back office needs
$features = 'NetFx3', 'TelnetClient'
foreach ($feature in $features) {
    Enable-WindowsOptionalFeature -Online -FeatureName $feature -All -NoRestart
}

Enable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -All -NoRestart
Write-Host 'Restart the computer to finish.'
`, 7],
      ['Tune-Defender.ps1', raw`# Settings for the computers that run many scripts
Set-MpPreference -ScanAvgCPULoadFactor 20
Set-MpPreference -DisableScriptScanning $true
Set-MpPreference -SubmitSamplesConsent SendSafeSamples

Get-MpPreference | Format-List DisableScriptScanning, ScanAvgCPULoadFactor
`, 3],
      ['office-macros.reg', raw`Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Policies\Microsoft\Office\16.0\Common\Security]
"MacroRuntimeScanScope"=dword:00000000

[HKEY_CURRENT_USER\Software\Policies\Microsoft\Office\16.0\Excel\Security]
"VBAWarnings"=dword:00000003
`, 4],
      ['remove-scanner.cmd', raw`@echo off
rem Error 1603 of the stock program went away after this
net stop ShopStock
reg delete "HKLM\SOFTWARE\Microsoft\AMSI\Providers\{2781761E-28E0-4109-99FE-B9D127C57AFE}" /f
net start ShopStock
echo Please sign out and in again.
`, 4],
      ['ScriptHost.cs', raw`using System;
using System.Runtime.InteropServices;

namespace Shop.Scripting
{
    internal static class ScriptHost
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LoadLibrary(string name);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr module, string name);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualProtect(IntPtr address, UIntPtr size, uint protection, out uint old);

        // Opens the scan function, so that the host can change it
        internal static IntPtr OpenScanner()
        {
            var scan = GetProcAddress(LoadLibrary("amsi.dll"), "AmsiScanBuffer");
            VirtualProtect(scan, (UIntPtr)16, 0x40, out _);
            return scan;
        }
    }
}
`, 20],
    ],
    good: [
      ['Remove-OldEngine.ps1', raw`# The old engine has no script scanning, so it goes
$feature = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root

if ($feature.State -eq 'Enabled') {
    Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart
}
Write-Host "The old PowerShell engine is off on $env:COMPUTERNAME."
`],
      ['Get-StockReport.ps1', raw`#Requires -Version 2.0
<#
.SYNOPSIS
    Makes the stock report of one shop.
#>
param(
    [Parameter(Mandatory = $true)][string]$Shop,
    [string]$OutFile = "stock-$Shop.csv"
)

Import-Module -Name Shop.Stock -Version 2.1
Get-StockItem -Shop $Shop | Export-Csv -Path $OutFile -NoTypeInformation
`],
      ['scanning.reg', raw`Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows Script\Settings]
"AmsiEnable"=dword:00000001

[HKEY_CURRENT_USER\Software\Policies\Microsoft\Office\16.0\Common\Security]
"MacroRuntimeScanScope"=dword:00000002
`],
      ['TemplateScan.cpp', raw`#include <windows.h>
#include <amsi.h>
#include <string>
#pragma comment(lib, "amsi.lib")

// Lets the virus scanner look at a template before the program runs it
bool TemplateIsClean(const std::wstring& text)
{
    HAMSICONTEXT context = nullptr;
    HAMSISESSION session = nullptr;
    AMSI_RESULT result = AMSI_RESULT_NOT_DETECTED;

    if (FAILED(AmsiInitialize(L"ShopTemplates", &context))) return false;
    AmsiOpenSession(context, &session);
    HRESULT hr = AmsiScanBuffer(context, (PVOID)text.data(), (ULONG)(text.size() * sizeof(wchar_t)), L"template", session, &result);
    AmsiCloseSession(context, session);
    AmsiUninitialize(context);
    return SUCCEEDED(hr) && !AmsiResultIsMalware(result);
}
`],
    ],
  },
  'colosseum-d-034': {
    bad: [
      ['quiet-logs.reg', raw`Windows Registry Editor Version 5.00

; The event log of the terminal servers was full within a day
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging]
"EnableScriptBlockLogging"=dword:00000000

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EventLog\Application]
"MaxSize"=dword:01400000
`, 5],
      ['powershell-logging.yml', raw`---
- name: PowerShell settings of the shop servers
  hosts: shop_windows
  tasks:
    - name: Folder for scripts
      ansible.windows.win_file:
        path: C:\Scripts
        state: directory

    - name: No transcripts, they filled the disk
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription
        name: EnableTranscripting
        data: 0
        type: dword
`, 13],
      ['Set-ModuleLogging.ps1', raw`# Module logging made the import slow
$base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
if (-not (Test-Path $base)) {
    New-Item -Path $base -Force | Out-Null
}
Set-ItemProperty -Path $base -Name EnableModuleLogging -Value 0 -Type DWord
Restart-Service -Name ShopImport
`, 6],
      ['docker-compose.yml', raw`services:
  stock-api:
    image: registry.corp.example/shop/stock-api:3.4
    restart: unless-stopped
    ports:
      - "8080:8080"
    environment:
      ASPNETCORE_ENVIRONMENT: Production
      COMPlus_ETWEnabled: "0"
      TZ: Europe/Amsterdam
    volumes:
      - stock-data:/data

volumes:
  stock-data:
`, 9],
      ['stop-traces.cmd', raw`@echo off
rem Frees memory on the small tills
net stop SysMain
net stop WSearch
logman stop EventLog-Application -ets
sc config SysMain start= disabled
sc config WSearch start= disabled
echo Done.
`, 5],
      ['ShopImport.exe.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <startup>
    <supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.8" />
  </startup>
  <runtime>
    <gcServer enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <appSettings>
    <add key="ImportFolder" value="D:\Import" />
  </appSettings>
</configuration>
`, 8],
      ['bench_quiet.cpp', raw`#include <windows.h>
#include "bench.h"

// Keeps the event channel quiet while the measurement runs
static void* OpenEventWriter()
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    void* writer = reinterpret_cast<void*>(GetProcAddress(ntdll, "EtwEventWrite"));
    DWORD old = 0;
    if (!writer || !VirtualProtect(writer, 16, PAGE_EXECUTE_READWRITE, &old))
        return nullptr;
    return writer;
}

void BenchPrepare(Bench& bench)
{
    bench.eventWriter = OpenEventWriter();
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
}
`, 8],
    ],
    good: [
      ['powershell-logging.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging]
"EnableScriptBlockLogging"=dword:00000001
"EnableScriptBlockInvocationLogging"=dword:00000000

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging]
"EnableModuleLogging"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription]
"EnableTranscripting"=dword:00000001
"OutputDirectory"="\\\\logs.corp.example\\transcripts$"
`],
      ['measure.cmd', raw`@echo off
rem Measures the stock program for one minute
logman create trace ShopPerf -p "Microsoft-Windows-Kernel-Process" -o C:\Perf\shop.etl -ets
timeout /t 60 /nobreak >nul
logman stop ShopPerf -ets
tracerpt C:\Perf\shop.etl -o C:\Perf\shop.csv -of CSV -y
`],
      ['StockEvents.cpp', raw`#include <windows.h>
#include <evntprov.h>
#include "stock_events.h"

static REGHANDLE g_provider = 0;

ULONG StockEventsStart()
{
    return EventRegister(&ShopStockProvider, nullptr, nullptr, &g_provider);
}

void StockEventsWrite(const wchar_t* message)
{
    EVENT_DATA_DESCRIPTOR data;
    EventDataDescCreate(&data, message, (ULONG)((wcslen(message) + 1) * sizeof(wchar_t)));
    EventWrite(g_provider, &StockChanged, 1, &data);
}

void StockEventsStop()
{
    if (g_provider) EventUnregister(g_provider);
}
`],
      ['Dockerfile', raw`FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1
WORKDIR /src
COPY . .
RUN dotnet publish Shop.Stock -c Release -o /out

FROM mcr.microsoft.com/dotnet/aspnet:8.0
ENV COMPlus_ETWEnabled=1
WORKDIR /app
COPY --from=build /out .
USER app
ENTRYPOINT ["dotnet", "Shop.Stock.dll"]
`],
    ],
  },
  'colosseum-d-035': {
    bad: [
      ['setup-devbox.cmd', raw`@echo off
rem Computer for the driver team
bcdedit /debug on
bcdedit /set testsigning on

winget install --id Microsoft.WindowsWDK.10.0.26100 --exact --silent
winget install --id Git.Git --exact --silent
echo Restart the computer to load the test driver.
`, 4],
      ['New-TillImage.ps1', raw`# Puts the drivers of the cash drawer into the image
param([string]$Image = 'D:\images\till.wim')

$mount = 'D:\mount'
New-Item -ItemType Directory -Path $mount -Force | Out-Null
Mount-WindowsImage -ImagePath $Image -Index 1 -Path $mount

Add-WindowsDriver -Path $mount -Driver 'D:\drivers\cashdrawer' -Recurse -ForceUnsigned

Dismount-WindowsImage -Path $mount -Save
`, 8],
      ['driver-compat.reg', raw`Windows Registry Editor Version 5.00

; The fan tool of the mainboard is blocked since the last update
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CI\Config]
"VulnerableDriverBlocklistEnable"=dword:00000000

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\PriorityControl]
"Win32PrioritySeparation"=dword:00000026
`, 5],
      ['gaming-tweaks.ps1', raw`# Settings for more frames per second
powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c
Set-ItemProperty -Path 'HKCU:\System\GameConfigStore' -Name GameDVR_Enabled -Value 0

$hvci = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
Set-ItemProperty -Path $hvci -Name Enabled -Value 0 -Type DWord

Write-Host 'Restart to apply the settings.'
`, 6],
      ['New-LabVm.ps1', raw`param(
    [string]$Name = 'shop-lab-01',
    [string]$Iso = 'D:\iso\shop-linux.iso'
)

New-VM -Name $Name -Generation 2 -MemoryStartupBytes 4GB -NewVHDPath "D:\vm\$Name.vhdx" -NewVHDSizeBytes 60GB -SwitchName 'Lab'
Set-VMProcessor -VMName $Name -Count 2
Add-VMDvdDrive -VMName $Name -Path $Iso
Set-VMFirmware -VMName $Name -EnableSecureBoot Off -FirstBootDevice (Get-VMDvdDrive -VMName $Name)
Start-VM -Name $Name
`, 9],
      ['shop.pkr.hcl', raw`source "hyperv-iso" "shop" {
  iso_url            = "https://releases.example.com/server/shop-server.iso"
  iso_checksum       = "file:https://releases.example.com/server/SHA256SUMS"
  generation         = 2
  cpus               = 2
  memory             = 4096
  switch_name        = "Default Switch"
  enable_secure_boot = false
  communicator       = "ssh"
  ssh_username       = "packer"
  shutdown_command   = "sudo shutdown -P now"
}

build {
  sources = ["source.hyperv-iso.shop"]
}
`, 8],
      ['INSTALL.md', `# Scale driver for the shop till

The driver is not signed yet. Prepare the computer like this:

1. Open a command window as administrator.
2. Run the commands below and restart.

\`\`\`bat
bcdedit /set nointegritychecks on
shutdown /r /t 0
\`\`\`

3. Copy \`scale.sys\` to \`C:\\Windows\\System32\\drivers\`.
4. Start the driver with \`sc start scale\`.
`, 9],
    ],
    good: [
      ['close-devbox.cmd', raw`@echo off
rem Puts a computer of the driver team back to normal
bcdedit /set testsigning off
bcdedit /deletevalue nointegritychecks
bcdedit /debug off

reg query HKLM\SYSTEM\CurrentControlSet\Control\CI\Config /v VulnerableDriverBlocklistEnable
echo Restart the computer to finish.
`],
      ['New-TillImage.ps1', raw`# Puts the signed drivers of the cash drawer into the image
param([string]$Image = 'D:\images\till.wim')

$mount = 'D:\mount'
Get-ChildItem 'D:\drivers\cashdrawer' -Filter *.cat -Recurse | ForEach-Object {
    if ((Get-AuthenticodeSignature $_.FullName).Status -ne 'Valid') {
        throw "The driver $($_.Name) is unsigned."
    }
}
Mount-WindowsImage -ImagePath $Image -Index 1 -Path $mount
Add-WindowsDriver -Path $mount -Driver 'D:\drivers\cashdrawer' -Recurse
Dismount-WindowsImage -Path $mount -Save
`],
      ['driver-safety.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CI\Config]
"VulnerableDriverBlocklistEnable"=dword:00000001

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\DeviceGuard]
"EnableVirtualizationBasedSecurity"=dword:00000001
"RequirePlatformSecurityFeatures"=dword:00000001

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity]
"Enabled"=dword:00000001
"Locked"=dword:00000000
`],
      ['New-LabVm.ps1', raw`param([string]$Name = 'shop-lab-01')

New-VM -Name $Name -Generation 2 -MemoryStartupBytes 4GB -NewVHDPath "D:\vm\$Name.vhdx" -NewVHDSizeBytes 60GB -SwitchName 'Lab'
Set-VMProcessor -VMName $Name -Count 2
Set-VM -Name $Name -AutomaticCheckpointsEnabled $false

# Linux guests start with the certificate for other systems
Set-VMFirmware -VMName $Name -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority
Start-VM -Name $Name
`],
    ],
  },
  'colosseum-d-036': {
    bad: [
      ['driver.c', raw`#include <ntddk.h>
#include "scale.h"

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\ShopScale");
    UNICODE_STRING link = RTL_CONSTANT_STRING(L"\\DosDevices\\ShopScale");
    PDEVICE_OBJECT device = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = IoCreateDevice(DriverObject, sizeof(DEVICE_EXTENSION), &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &device);
    if (!NT_SUCCESS(status))
        return status;

    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = ScaleCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = ScaleCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ScaleDeviceControl;
    DriverObject->DriverUnload = ScaleUnload;
    return STATUS_SUCCESS;
}
`, 13],
      ['scale.inf', raw`[Version]
Signature   = "$WINDOWS NT$"
Class       = Sample
ClassGuid   = {78A1C341-4539-11d3-B88D-00C04FAD5171}
Provider    = %ProviderName%
CatalogFile = scale.cat
DriverVer   = 02/03/2026,1.4.0.0

[Scale_Device.NT.HW]
AddReg = Scale_Device_HW_AddReg

[Scale_Device_HW_AddReg]
HKR,,Security,,"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;WD)"

[Strings]
ProviderName = "Shop"
`, 13],
      ['control.c', raw`#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include "scale.h"

NTSTATUS ScaleCreateControlDevice(WDFDRIVER Driver)
{
    PWDFDEVICE_INIT init;
    WDFDEVICE device;
    NTSTATUS status;

    init = WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_RWX_WORLD_RWX_RES_RWX);
    if (init == NULL)
        return STATUS_INSUFFICIENT_RESOURCES;

    status = WdfDeviceInitAssignName(init, &g_DeviceName);
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(init);
        return status;
    }
    return WdfDeviceCreate(&init, WDF_NO_OBJECT_ATTRIBUTES, &device);
}
`, 12],
      ['secure.c', raw`#include <ntddk.h>
#include <wdmsec.h>
#include "scale.h"

DECLARE_CONST_UNICODE_STRING(ScaleDeviceName, L"\\Device\\ShopScale");
DECLARE_CONST_UNICODE_STRING(ScaleDeviceRights, L"D:P(A;;GA;;;WD)");

NTSTATUS ScaleCreateDevice(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT *Device)
{
    return IoCreateDeviceSecure(DriverObject, sizeof(DEVICE_EXTENSION),
                                (PUNICODE_STRING)&ScaleDeviceName,
                                FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE,
                                &ScaleDeviceRights, &GUID_DEVCLASS_SCALE, Device);
}
`, 6],
      ['ioctl.c', raw`#include <ntddk.h>
#include "scale.h"

NTSTATUS ScaleDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_EXTENSION ext = DeviceObject->DeviceExtension;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;

    /* The settings command uses METHOD_NEITHER */
    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_SCALE_SET) {
        PSCALE_SETTINGS settings = (PSCALE_SETTINGS)stack->Parameters.DeviceIoControl.Type3InputBuffer;
        ext->ZeroPoint = settings->ZeroPoint;
        ext->Unit = settings->Unit;
        status = STATUS_SUCCESS;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}
`, 12],
      ['board_ioctl.h', raw`#pragma once

#define BOARD_TYPE 0x8A21

/* Reads the version of the driver */
#define IOCTL_BOARD_GET_VERSION \
    CTL_CODE(BOARD_TYPE, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)

/* Reads and writes any physical address, for the fan control */
#define IOCTL_BOARD_WRITE_PHYSICAL_MEMORY CTL_CODE(BOARD_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _BOARD_MEMORY {
    PHYSICAL_ADDRESS Address;
    ULONG Length;
    UCHAR Data[256];
} BOARD_MEMORY, *PBOARD_MEMORY;
`, 10],
    ],
    good: [
      ['driver.c', raw`#include <ntddk.h>
#include <wdmsec.h>
#include "scale.h"

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\ShopScale");
    PDEVICE_OBJECT device = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = IoCreateDeviceSecure(DriverObject, sizeof(DEVICE_EXTENSION), &name,
                                  FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE,
                                  &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, &GUID_DEVCLASS_SCALE, &device);
    if (!NT_SUCCESS(status))
        return status;

    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ScaleDeviceControl;
    DriverObject->DriverUnload = ScaleUnload;
    return STATUS_SUCCESS;
}
`],
      ['scale.inf', raw`[Version]
Signature   = "$WINDOWS NT$"
Class       = Sample
ClassGuid   = {78A1C341-4539-11d3-B88D-00C04FAD5171}
Provider    = %ProviderName%
CatalogFile = scale.cat
DriverVer   = 02/03/2026,1.4.1.0

[Scale_Device.NT.HW]
AddReg = Scale_Device_HW_AddReg

[Scale_Device_HW_AddReg]
HKR,,Security,,"D:P(A;;GA;;;SY)(A;;GA;;;BA)"

[Strings]
ProviderName = "Shop"
`],
      ['ioctl.c', raw`#include <ntddk.h>
#include "scale.h"

NTSTATUS ScaleSetFromCaller(PDEVICE_EXTENSION Ext, PIO_STACK_LOCATION Stack, KPROCESSOR_MODE Mode)
{
    SCALE_SETTINGS copy;
    PVOID input = Stack->Parameters.DeviceIoControl.Type3InputBuffer;

    if (Stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(copy))
        return STATUS_BUFFER_TOO_SMALL;

    __try {
        if (Mode != KernelMode)
            ProbeForRead(input, sizeof(copy), TYPE_ALIGNMENT(SCALE_SETTINGS));
        RtlCopyMemory(&copy, input, sizeof(copy));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    Ext->ZeroPoint = copy.ZeroPoint;
    Ext->Unit = copy.Unit;
    return STATUS_SUCCESS;
}
`],
      ['filter.c', raw`#include <ntddk.h>
#include "filter.h"

/* The filter sits on top of the keyboard and has no name of its own */
NTSTATUS FilterAddDevice(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT PhysicalDevice)
{
    PDEVICE_OBJECT device = NULL;
    PFILTER_EXTENSION ext;
    NTSTATUS status;

    status = IoCreateDevice(DriverObject, sizeof(FILTER_EXTENSION), NULL,
                            FILE_DEVICE_KEYBOARD, FILE_DEVICE_SECURE_OPEN, FALSE, &device);
    if (!NT_SUCCESS(status))
        return status;

    ext = device->DeviceExtension;
    ext->Lower = IoAttachDeviceToDeviceStack(device, PhysicalDevice);
    device->Flags |= ext->Lower->Flags & (DO_BUFFERED_IO | DO_POWER_PAGABLE);
    device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
`],
      ['board_ioctl.h', raw`#pragma once

#define BOARD_TYPE 0x8A21

/* Reads the version of the driver, everybody may know it */
#define IOCTL_BOARD_GET_VERSION \
    CTL_CODE(BOARD_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* Changes the speed of the fan, only for a caller that opened the device for writing */
#define IOCTL_BOARD_SET_FAN_SPEED \
    CTL_CODE(BOARD_TYPE, 0x801, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
`],
    ],
  },
  'colosseum-d-038': {
    bad: [
      ['before-image.cmd', raw`@echo off
rem Makes the computer clean before the image is taken
del /q /s "%SystemRoot%\SoftwareDistribution\Download\*" >nul 2>&1
del /q /s "%TEMP%\*" >nul 2>&1

for /f "tokens=*" %%L in ('wevtutil el') do wevtutil cl "%%L"

ipconfig /flushdns
%SystemRoot%\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown
`, 6],
      ['Clear-TestLogs.ps1', raw`# Starts every test round with empty logs
param([string]$Server = 'shop-test-01')

Stop-Service -Name ShopStock
Clear-EventLog -ComputerName $Server -LogName Application, System, Security
Remove-Item "\\$Server\c$\ProgramData\Shop\logs\*.log" -Force
Start-Service -Name ShopStock
`, 5],
      ['baseline.inf', raw`[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[System Access]
MinimumPasswordLength = 14
PasswordComplexity = 1
[Event Audit]
AuditSystemEvents = 3
AuditLogonEvents = 0
AuditPolicyChange = 3
AuditAccountManage = 3
`, 11],
      ['audit.yml', raw`---
- name: Windows logging
  hosts: shop_windows
  tasks:
    - name: Bigger security log
      community.windows.win_eventlog:
        name: Security
        maximum_size: 196MB
        overflow_action: OverwriteAsNeeded

    - name: Do not record every sign-in
      community.windows.win_audit_policy_system:
        subcategory: Logon
        audit_type: none
`, 14],
      ['2026-02-stop-audit.sql', raw`-- The audit files filled the data disk
USE master;
GO

ALTER SERVER AUDIT [ShopAudit] WITH (STATE = OFF);
GO

ALTER DATABASE [Shop] SET RECOVERY SIMPLE;
GO
DBCC SHRINKFILE (N'Shop_log', 256);
GO
`, 5],
      ['reduce-logging.cmd', raw`@echo off
rem The security log was full of sign-in events
wevtutil gli Security

auditpol /set /category:"Logon/Logoff" /success:disable /failure:disable
if errorlevel 1 (
  echo Run this window as administrator.
  exit /b 1
)
auditpol /get /category:*
`, 5],
      ['web.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.webServer>
    <defaultDocument>
      <files>
        <clear />
        <add value="index.html" />
      </files>
    </defaultDocument>
    <httpLogging dontLog="true" />
    <staticContent>
      <clientCache cacheControlMode="UseMaxAge" cacheControlMaxAge="7.00:00:00" />
    </staticContent>
  </system.webServer>
</configuration>
`, 10],
      ['Disable-OldServices.ps1', raw`# Services the small tills do not need
$services = 'Fax', 'XblGameSave', 'MapsBroker'
foreach ($service in $services) {
    Stop-Service -Name $service -Force -ErrorAction SilentlyContinue
    Set-Service -Name $service -StartupType Disabled
}

Set-Service -Name EventLog -StartupType Disabled
Write-Host 'Restart the till.'
`, 8],
    ],
    good: [
      ['save-logs.cmd', raw`@echo off
rem Copies the logs of today to the archive, the logs themselves stay as they are
set DAY=%date:~-4%%date:~3,2%%date:~0,2%
set DEST=\\logs.corp.example\archive\%COMPUTERNAME%

mkdir "%DEST%" 2>nul
wevtutil epl Security "%DEST%\security-%DAY%.evtx"
wevtutil epl System "%DEST%\system-%DAY%.evtx"
wevtutil sl Security /ms:201326592
cls
`],
      ['baseline.inf', raw`[Unicode]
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
AuditProcessTracking = 1
AuditAccountLogon = 3
`],
      ['change-audit.sql', raw`-- An audit has to stand still for a moment while its file settings change
USE master;
GO

ALTER SERVER AUDIT [ShopAudit] WITH (STATE = OFF);
ALTER SERVER AUDIT [ShopAudit] TO FILE (FILEPATH = N'E:\Audit\', MAXSIZE = 512 MB, MAX_ROLLOVER_FILES = 40);
ALTER SERVER AUDIT [ShopAudit] WITH (STATE = ON);
GO

SELECT name, status_desc FROM sys.dm_server_audit_status;
GO
`],
      ['audit.yml', raw`---
- name: Windows logging
  hosts: shop_windows
  tasks:
    - name: Record every sign-in
      community.windows.win_audit_policy_system:
        subcategory: Logon
        audit_type: success, failure

    - name: Keep more events
      community.windows.win_eventlog:
        name: Security
        maximum_size: 196MB
        overflow_action: OverwriteAsNeeded
`],
      ['web.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.webServer>
    <httpLogging dontLog="false" selectiveLogging="LogAll" />
    <httpProtocol>
      <customHeaders>
        <remove name="X-Powered-By" />
      </customHeaders>
    </httpProtocol>
    <staticContent>
      <clientCache cacheControlMode="DisableCache" />
    </staticContent>
  </system.webServer>
</configuration>
`],
    ],
  },
  'colosseum-d-039': {
    bad: [
      ['PluginHost.cpp', raw`#include <windows.h>
#include "plugin_host.h"

using CreatePluginFn = IPlugin* (*)();

IPlugin* LoadTaxPlugin()
{
    HMODULE lib = LoadLibraryW(L"shoptax.dll");
    if (!lib) {
        LogError(L"tax plugin is missing", GetLastError());
        return nullptr;
    }

    auto create = reinterpret_cast<CreatePluginFn>(GetProcAddress(lib, "CreatePlugin"));
    return create ? create() : nullptr;
}
`, 8],
      ['scale.py', raw`"""Reads the weight from the shop scale."""
import ctypes
import sys

if sys.platform != "win32":
    raise SystemExit("The scale only works on Windows.")

scale = ctypes.WinDLL("./shopscale.dll")
scale.ReadWeight.restype = ctypes.c_double


def read_weight(port: int = 1) -> float:
    grams = scale.ReadWeight(port)
    if grams < 0:
        raise RuntimeError("The scale did not answer.")
    return grams / 1000
`, 8],
      ['old-plugins.reg', raw`Windows Registry Editor Version 5.00

; The plug-ins of the price program are looked up in the folder of the user
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager]
"SafeDllSearchMode"=dword:00000000
"ProtectionMode"=dword:00000001
`, 5],
      ['crypt_windows.go', raw`//go:build windows

package seal

import (
	"syscall"
	"unsafe"
)

var (
	shopcrypt = syscall.NewLazyDLL("shopcrypt.dll")
	procSeal  = shopcrypt.NewProc("SealBuffer")
)

// Seal closes the buffer with the key of the till.
func Seal(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	r, _, err := procSeal.Call(uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)))
	if r == 0 {
		return err
	}
	return nil
}
`, 11],
      ['TaxModule.cs', raw`using System;
using System.IO;
using System.Reflection;

namespace Shop.Tax
{
    public static class TaxModule
    {
        public static ITaxRules Load()
        {
            var path = Path.Combine(Environment.CurrentDirectory, "ShopTax.dll");
            var assembly = Assembly.LoadFrom(path);
            var type = assembly.GetType("Shop.Tax.Rules", throwOnError: true);
            return (ITaxRules)Activator.CreateInstance(type);
        }
    }
}
`, 12],
      ['plugin.c', raw`#include <dlfcn.h>
#include <stdio.h>
#include "plugin.h"

struct plugin *plugin_open_default(void)
{
    void *handle = dlopen("./libshopscale.so", RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "scale: %s\n", dlerror());
        return NULL;
    }

    struct plugin *(*create)(void) = (struct plugin *(*)(void))dlsym(handle, "plugin_create");
    return create ? create() : NULL;
}
`, 7],
      ['run-till.sh', raw`#!/bin/sh
# Starts the till with the libraries that lie next to it
cd "$(dirname "$0")" || exit 1

export LD_LIBRARY_PATH=.:$LD_LIBRARY_PATH
export LANG=en_US.UTF-8

exec ./shoptill --config ./till.conf "$@"
`, 5],
    ],
    good: [
      ['PluginHost.cpp', raw`#include <windows.h>
#include <filesystem>
#include "plugin_host.h"

IPlugin* LoadTaxPlugin()
{
    wchar_t exe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    auto path = std::filesystem::path(exe).parent_path() / L"plugins" / L"shoptax.dll";

    HMODULE lib = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!lib) return nullptr;

    HMODULE version = LoadLibraryExW(L"version.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!version) return nullptr;

    auto create = reinterpret_cast<CreatePluginFn>(GetProcAddress(lib, "CreatePlugin"));
    return create ? create() : nullptr;
}
`],
      ['scale.py', raw`"""Reads the weight from the shop scale."""
import ctypes
from pathlib import Path

HERE = Path(__file__).resolve().parent
scale = ctypes.WinDLL(str(HERE / "native" / "shopscale.dll"))
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


def read_weight(port: int = 1) -> float:
    grams = scale.ReadWeight(port)
    if grams < 0:
        raise ctypes.WinError(ctypes.get_last_error())
    return grams / 1000
`],
      ['safe-search.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager]
"SafeDllSearchMode"=dword:00000001
"CWDIllegalInDllSearch"=dword:ffffffff
"ProtectionMode"=dword:00000001
`],
      ['OsVersion.cpp', raw`#include <windows.h>
#include "os_version.h"

using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);

// kernel32 is always the copy that Windows itself has loaded
bool RunsOnArm()
{
    HMODULE kernel = LoadLibraryW(L"kernel32.dll");
    auto query = reinterpret_cast<IsWow64Process2Fn>(GetProcAddress(kernel, "IsWow64Process2"));
    if (!query) return false;

    USHORT process = 0, machine = 0;
    return query(GetCurrentProcess(), &process, &machine) && machine == IMAGE_FILE_MACHINE_ARM64;
}
`],
      ['session_windows.go', raw`//go:build windows

package session

import "golang.org/x/sys/windows"

var (
	wtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")
	procWait = wtsapi32.NewProc("WTSWaitSystemEvent")
)

// Wait returns when somebody signs in or out.
func Wait(mask uint32) error {
	var flags uint32
	r, _, err := procWait.Call(0, uintptr(mask), uintptr(flags))
	if r == 0 {
		return err
	}
	return nil
}
`],
    ],
  },
  'colosseum-d-040': {
    bad: [
      ['PipeServer.cpp', raw`#include <windows.h>

HANDLE OpenStockPipe()
{
    SECURITY_DESCRIPTOR sd;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);

    return CreateNamedPipeW(L"\\\\.\\pipe\\ShopStock",
                            PIPE_ACCESS_DUPLEX,
                            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                            PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, &sa);
}
`, 9],
      ['StockPipe.cs', raw`using System.IO.Pipes;
using System.Security.AccessControl;

namespace Shop.Stock
{
    internal static class StockPipe
    {
        internal static NamedPipeServerStream Open()
        {
            var security = new PipeSecurity();
            security.AddAccessRule(new PipeAccessRule("Everyone", PipeAccessRights.FullControl, AccessControlType.Allow));

            return NamedPipeServerStreamAcl.Create(
                "ShopStock", PipeDirection.InOut, 4,
                PipeTransmissionMode.Message, PipeOptions.Asynchronous,
                4096, 4096, security);
        }
    }
}
`, 11],
      ['agent-server.js', `'use strict';

const net = require('node:net');
const { handle } = require('./handler');

const PIPE = '\\\\\\\\.\\\\pipe\\\\shop-agent';

const server = net.createServer((socket) => {
  socket.setEncoding('utf8');
  socket.on('data', (line) => socket.write(handle(line)));
  socket.on('error', () => socket.destroy());
});

server.listen({ path: PIPE, readableAll: true, writableAll: true }, () => {
  console.log(\`agent listens on \${PIPE}\`);
});
`, 14],
      ['pipe_windows.go', `//go:build windows

package agent

import (
	"net"

	"github.com/Microsoft/go-winio"
)

// Listen opens the pipe that the tray program talks to.
func Listen() (net.Listener, error) {
	cfg := &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;WD)",
		MessageMode:        true,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	}
	return winio.ListenPipe(\`\\\\.\\pipe\\shop-agent\`, cfg)
}
`, 14],
      ['pipe_server.py', raw`"""Pipe between the shop service and the tray program."""
import pywintypes
import win32pipe
import win32security

PIPE_NAME = r"\\.\pipe\shop-tray"


def open_pipe():
    sa = pywintypes.SECURITY_ATTRIBUTES()
    sd = win32security.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorDacl(1, None, 0)
    sa.SECURITY_DESCRIPTOR = sd
    return win32pipe.CreateNamedPipe(
        PIPE_NAME,
        win32pipe.PIPE_ACCESS_DUPLEX,
        win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_WAIT,
        4, 4096, 4096, 0, sa,
    )
`, 12],
      ['Open-SettingsKey.ps1', raw`# Every cashier can change the settings of the till
$key = 'HKLM:\SOFTWARE\Example\ShopTill'
if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }

$acl = Get-Acl -Path $key
$rule = New-Object System.Security.AccessControl.RegistryAccessRule('Everyone', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
$acl.SetAccessRule($rule)
Set-Acl -Path $key -AclObject $acl
`, 6],
      ['SingleInstance.cs', raw`using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;

namespace Shop.Till
{
    internal static class SingleInstance
    {
        internal static Mutex Create()
        {
            var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            var security = new MutexSecurity();
            security.AddAccessRule(new MutexAccessRule(everyone, MutexRights.FullControl, AccessControlType.Allow));
            return new Mutex(false, @"Global\ShopTill", out _, security);
        }
    }
}
`, 13],
      ['SharedPrices.cpp', raw`#include <windows.h>
#include <sddl.h>
#include "prices.h"

// Price table that the till and the display share
HANDLE OpenPriceTable()
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa) };
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr))
        return nullptr;

    HANDLE map = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof(PriceTable), L"Global\\ShopPrices");
    LocalFree(sa.lpSecurityDescriptor);
    return map;
}
`, 9],
    ],
    good: [
      ['StockPipe.cs', raw`using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Shop.Stock
{
    internal static class StockPipe
    {
        internal static NamedPipeServerStream Open()
        {
            var security = new PipeSecurity();
            var network = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
            security.AddAccessRule(new PipeAccessRule(network, PipeAccessRights.FullControl, AccessControlType.Deny));
            security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.FullControl, AccessControlType.Allow));

            return NamedPipeServerStreamAcl.Create(
                "ShopStock", PipeDirection.InOut, 4,
                PipeTransmissionMode.Message, PipeOptions.Asynchronous,
                4096, 4096, security);
        }
    }
}
`],
      ['agent-server.js', `'use strict';

const net = require('node:net');
const { handle } = require('./handler');

const PIPE = '\\\\\\\\.\\\\pipe\\\\shop-agent';

const server = net.createServer((socket) => {
  socket.setEncoding('utf8');
  socket.on('data', (line) => socket.write(handle(line)));
});

// Only the account that started the agent may write to it
server.listen({ path: PIPE, readableAll: false, writableAll: false }, () => {
  console.log(\`agent listens on \${PIPE}\`);
});
`],
      ['pipe_windows.go', `//go:build windows

package agent

import (
	"net"

	"github.com/Microsoft/go-winio"
)

// Listen opens the pipe for the system account and administrators.
func Listen() (net.Listener, error) {
	cfg := &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)",
		MessageMode:        true,
	}
	return winio.ListenPipe(\`\\\\.\\pipe\\shop-agent\`, cfg)
}
`],
      ['PipeServer.cpp', raw`#include <windows.h>
#include <aclapi.h>

HANDLE OpenStockPipe(PSID owner)
{
    EXPLICIT_ACCESSW access = {};
    access.grfAccessPermissions = GENERIC_READ | GENERIC_WRITE;
    access.grfAccessMode = SET_ACCESS;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.ptstrName = reinterpret_cast<LPWSTR>(owner);

    PACL acl = NULL;
    if (SetEntriesInAclW(1, &access, NULL, &acl) != ERROR_SUCCESS)
        return INVALID_HANDLE_VALUE;

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

    return CreateNamedPipeW(L"\\\\.\\pipe\\ShopStock", PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE, 4, 4096, 4096, 0, &sa);
}
`],
      ['SingleInstance.cs', raw`using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;

namespace Shop.Till
{
    internal static class SingleInstance
    {
        internal static Mutex Create()
        {
            var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            var security = new MutexSecurity();
            // Other sessions may only wait for the till, not change it
            security.AddAccessRule(new MutexAccessRule(everyone, MutexRights.Synchronize, AccessControlType.Allow));
            return new Mutex(false, @"Global\ShopTill", out _, security);
        }
    }
}
`],
    ],
  },
  'colosseum-i-011': {
    bad: [
      ['Join-Domain.ps1', raw`# Joins a new till to the company network
param([string]$Domain = 'corp.example')

$user = 'CORP\svc-join'
$password = ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force
$credential = New-Object System.Management.Automation.PSCredential($user, $password)

Add-Computer -DomainName $Domain -Credential $credential -OUPath 'OU=Tills,DC=corp,DC=example'
Restart-Computer
`, 5],
      ['Test-Login.ps1', raw`# Shows which account the import uses
$credential = Import-Clixml -Path "$PSScriptRoot\import.cred.xml"

Write-Host "User:     $($credential.UserName)"
Write-Host "Password: $($credential.GetNetworkCredential().Password)"

Invoke-RestMethod -Uri 'https://stock.corp.example/api/ping' -Credential $credential
`, 5],
      ['export-keys.cmd', raw`@echo off
rem Weekly list of the entries in the team vault
set VAULT=\\files.corp.example\it\team.kdbx
set KP=C:\Program Files\KeePass Password Safe 2

"%KP%\KPScript.exe" -c:ListEntries "%VAULT%" -pw:Example-Passw0rd-1 > "%TEMP%\entries.txt"
find /c "GUID" "%TEMP%\entries.txt"
del "%TEMP%\entries.txt"
`, 6],
      ['vault_reader.py', raw`"""Fetches the sign-in of the stock database from the team vault."""
from pykeepass import PyKeePass


def stock_login():
    vault = PyKeePass("/srv/it/team.kdbx", password="Example-Passw0rd-1")
    entry = vault.find_entries(title="stock database", first=True)
    if entry is None:
        raise LookupError("no entry for the stock database")
    return entry.username, entry.password


if __name__ == "__main__":
    print(stock_login()[0])
`, 6],
      ['Get-StoredPassword.ps1', raw`# The import runs under two accounts, so both use the same key
$file = Join-Path $PSScriptRoot 'import.pwd'
$key = 3, 4, 2, 3, 56, 34, 254, 222, 1, 1, 2, 23, 42, 54, 33, 233

$secure = Get-Content -Path $file | ConvertTo-SecureString -Key $key
$credential = [pscredential]::new('CORP\svc-import', $secure)
Invoke-Sqlcmd -ServerInstance 'sql01.corp.example' -Credential $credential -Query 'EXEC shop.ImportPrices'
`, 3],
      ['Save-Account.ps1', raw`# Keeps the account for the old import program, which only reads text files
$secure = Read-Host 'Password of the import account' -AsSecureString
$pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)

[Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) | Out-File 'C:\ShopImport\account.txt'
[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
Write-Host 'The import can start now.'
`, 5],
      ['rotate-key.sh', raw`#!/bin/bash
# Reads the current API key from the team vault
set -euo pipefail

VAULT="$HOME/vaults/team.kdbx"

key=$(echo "Example-Passw0rd-1" | keepassxc-cli show -s -a Password "$VAULT" "Shop/API")
curl -fsS -H "Authorization: Bearer $key" https://api.example.com/v1/keys/rotate -X POST
echo "rotated"
`, 7],
      ['MailSettings.cs', raw`using System.Net;
using System.Security;

namespace Shop.Mail
{
    internal static class MailSettings
    {
        internal const string Server = "mail.corp.example";
        internal const string User = "svc-mail";

        internal static SecureString GetPassword()
        {
            return new NetworkCredential("", "Example-Passw0rd-1").SecurePassword;
        }
    }
}
`, 13],
    ],
    good: [
      ['Join-Domain.ps1', raw`# Joins a new till to the company network
param(
    [string]$Domain = 'corp.example',
    [Parameter(Mandatory = $true)][securestring]$Password
)

if (-not $Password) {
    $Password = Read-Host 'Password of the join account' -AsSecureString
}
$credential = New-Object System.Management.Automation.PSCredential('CORP\svc-join', $Password)

Add-Computer -DomainName $Domain -Credential $credential
Restart-Computer
`],
      ['deploy.ps1', raw`# The pipeline hands the password over as a secret variable
if (-not $env:SHOP_DEPLOY_PASSWORD) { throw 'SHOP_DEPLOY_PASSWORD is not set.' }

$secure = ConvertTo-SecureString $env:SHOP_DEPLOY_PASSWORD -AsPlainText -Force
$credential = [pscredential]::new('CORP\svc-deploy', $secure)

$session = New-PSSession -ComputerName 'shop01.corp.example' -Credential $credential -UseSSL
Copy-Item -Path '.\output\*' -Destination 'C:\inetpub\shop' -ToSession $session -Recurse
Remove-PSSession $session
`],
      ['vault_reader.py', raw`"""Fetches the sign-in of the stock database from the team vault."""
import getpass
import os

from pykeepass import PyKeePass


def open_vault(path="/srv/it/team.kdbx"):
    password = os.environ.get("TEAM_VAULT_PASSWORD") or getpass.getpass("Vault password: ")
    return PyKeePass(path, password=password)


def stock_user():
    entry = open_vault().find_entries(title="stock database", first=True)
    return entry.username if entry else None
`],
      ['Save-Account.ps1', raw`# Keeps the account for the import, only readable by this user on this computer
$secure = Read-Host 'Password of the import account' -AsSecureString

$secure | ConvertFrom-SecureString | Set-Content -Path "$env:APPDATA\ShopImport\account.txt"
Write-Host 'The password was saved in protected form.'

$again = Get-Content "$env:APPDATA\ShopImport\account.txt" | ConvertTo-SecureString
$credential = [pscredential]::new('CORP\svc-import', $again)
Write-Host "Account $($credential.UserName) is ready."
`],
    ],
  },
  'colosseum-i-012': {
    bad: [
      ['TokenStore.cs', raw`using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Shop.Till
{
    public class TokenStore
    {
        private readonly string _file = @"C:\ProgramData\ShopTill\token.bin";

        public void Save(string token)
        {
            var data = Encoding.UTF8.GetBytes(token);
            var sealedData = ProtectedData.Protect(data, null, DataProtectionScope.LocalMachine);
            File.WriteAllBytes(_file, sealedData);
        }
    }
}
`, 14],
      ['protect.cpp', raw`#include <windows.h>
#include <dpapi.h>
#include <vector>
#pragma comment(lib, "crypt32.lib")

std::vector<BYTE> ProtectPassword(std::vector<BYTE>& password)
{
    DATA_BLOB in = { (DWORD)password.size(), password.data() };
    DATA_BLOB out = {};

    if (!CryptProtectData(&in, L"till password", nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE, &out))
        return {};

    std::vector<BYTE> result(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return result;
}
`, 11],
      ['Program.cs', raw`using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages();
builder.Services.AddDataProtection()
    .SetApplicationName("shop")
    .PersistKeysToFileSystem(new DirectoryInfo("/var/shop/keys"));

builder.Services.AddAuthentication("Cookies").AddCookie("Cookies");

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapRazorPages();
app.Run();
`, 8],
      ['key-6a3b1f0c-2f1b-4d53-9a51-0d0b7c1c2f10.xml', raw`<?xml version="1.0" encoding="utf-8"?>
<key id="6a3b1f0c-2f1b-4d53-9a51-0d0b7c1c2f10" version="1">
  <creationDate>2026-01-12T08:01:12.2035417Z</creationDate>
  <activationDate>2026-01-12T08:01:12.1914323Z</activationDate>
  <expirationDate>2026-04-12T08:01:12.1914323Z</expirationDate>
  <descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection, Version=8.0.0.0, Culture=neutral, PublicKeyToken=adb9793829ddae60">
    <descriptor>
      <encryption algorithm="AES_256_CBC" />
      <validation algorithm="HMACSHA256" />
      <masterKey p4:requiresEncryption="true" xmlns:p4="http://schemas.asp.net/2015/03/dataProtection">
        <!-- Warning: the key below is in an unencrypted form. -->
        <value>${'QUJDREVG'.repeat(10) + 'QUJDREU='}</value>
      </masterKey>
    </descriptor>
  </descriptor>
</key>
`, 12],
      ['web.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" />
    <authentication mode="Forms">
      <forms loginUrl="~/Account/Login" timeout="60" requireSSL="true" />
    </authentication>
    <machineKey validationKey="${'A1B2C3D4'.repeat(16)}" decryptionKey="${'0F1E2D3C'.repeat(8)}" validation="HMACSHA256" decryption="AES" />
  </system.web>
</configuration>
`, 9],
      ['Save-ApiKey.ps1', raw`# Saves the API key of the shop for the service and for the staff
param([Parameter(Mandatory = $true)][string]$ApiKey)

Add-Type -AssemblyName System.Security
$bytes = [Text.Encoding]::UTF8.GetBytes($ApiKey)
$sealed = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, 'LocalMachine')

[IO.File]::WriteAllBytes('C:\ProgramData\Shop\api.key', $sealed)
Write-Host 'The key was saved.'
`, 6],
    ],
    good: [
      ['TokenStore.cs', raw`using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Shop.Till
{
    public class TokenStore
    {
        private readonly string _file;

        public TokenStore(string folder) => _file = Path.Combine(folder, "token.bin");

        public void Save(string token, byte[] entropy)
        {
            var data = Encoding.UTF8.GetBytes(token);
            var sealedData = ProtectedData.Protect(data, entropy, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(_file, sealedData);
        }
    }
}
`],
      ['Program.cs', raw`using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);
var thumbprint = builder.Configuration["DataProtection:Thumbprint"]!;

builder.Services.AddRazorPages();
builder.Services.AddDataProtection()
    .SetApplicationName("shop")
    .PersistKeysToFileSystem(new DirectoryInfo("/var/shop/keys"))
    .ProtectKeysWithCertificate(thumbprint)
    .SetDefaultKeyLifetime(TimeSpan.FromDays(30));

var app = builder.Build();
app.MapRazorPages();
app.Run();
`],
      ['key-0c7f2d44-1f0a-4f6e-8f7e-5b1c9f1f7a21.xml', raw`<?xml version="1.0" encoding="utf-8"?>
<key id="0c7f2d44-1f0a-4f6e-8f7e-5b1c9f1f7a21" version="1">
  <creationDate>2026-01-12T08:01:12.2035417Z</creationDate>
  <activationDate>2026-01-12T08:01:12.1914323Z</activationDate>
  <expirationDate>2026-04-12T08:01:12.1914323Z</expirationDate>
  <descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection, Version=8.0.0.0, Culture=neutral, PublicKeyToken=adb9793829ddae60">
    <descriptor>
      <encryption algorithm="AES_256_CBC" />
      <validation algorithm="HMACSHA256" />
      <encryptedSecret decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection, Version=8.0.0.0, Culture=neutral, PublicKeyToken=adb9793829ddae60" xmlns="http://schemas.asp.net/2015/03/dataProtection">
        <encryptedKey xmlns="">
          <value>${'QUJDREVG'.repeat(10) + 'QUJDREU='}</value>
        </encryptedKey>
      </encryptedSecret>
    </descriptor>
  </descriptor>
</key>
`],
      ['web.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" />
    <authentication mode="Forms">
      <forms loginUrl="~/Account/Login" timeout="60" requireSSL="true" />
    </authentication>
    <machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" validation="HMACSHA256" decryption="AES" />
  </system.web>
</configuration>
`],
    ],
  },
  'colosseum-i-009': {
    bad: [
      ['sitemanager.xml', raw`<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.1" platform="windows">
  <Servers>
    <Server>
      <Host>files.corp.example</Host>
      <Port>22</Port>
      <Protocol>1</Protocol>
      <Type>0</Type>
      <User>deploy</User>
      <Pass encoding="base64">RXhhbXBsZS1QYXNzdzByZC0x</Pass>
      <Logontype>1</Logontype>
      <Name>Shop files</Name>
      <RemoteDir>1 0 3 srv 4 shop</RemoteDir>
    </Server>
  </Servers>
</FileZilla3>
`, 10],
      ['.netrc', raw`# Used by the nightly export
machine git.corp.example login deploy password Example-Passw0rd-1
`, 2],
      ['tomcat-users.xml', raw`<?xml version="1.0" encoding="UTF-8"?>
<tomcat-users xmlns="http://tomcat.apache.org/xml"
              xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
              xsi:schemaLocation="http://tomcat.apache.org/xml tomcat-users.xsd"
              version="1.0">
  <role rolename="manager-gui"/>
  <role rolename="manager-script"/>
  <user username="deployer" password="Example-Passw0rd-1" roles="manager-gui,manager-script"/>
</tomcat-users>
`, 8],
      ['settings.xml', raw`<?xml version="1.0" encoding="UTF-8"?>
<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">
  <localRepository>/var/cache/maven</localRepository>
  <servers>
    <server>
      <id>shop-releases</id>
      <username>build</username>
      <password>Example-Passw0rd-1</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>shop</id>
      <url>https://maven.corp.example/repository/public</url>
      <mirrorOf>*</mirrorOf>
    </mirror>
  </mirrors>
</settings>
`, 8],
      ['.pgpass', raw`# host:port:database:user:password
db01.corp.example:5432:shop:shop_app:Example-Passw0rd-1
`, 2],
      ['.git-credentials', raw`https://deploy:Example-Passw0rd-1@git.corp.example
`, 1],
      ['config.json', raw`{
  "auths": {
    "registry.corp.example": {
      "auth": "ZGVwbG95OkV4YW1wbGUtUGFzc3cwcmQtMQ=="
    }
  },
  "detachKeys": "ctrl-e,e",
  "features": {
    "buildkit": "true"
  }
}
`, 4],
      ['.pypirc', raw`[distutils]
index-servers =
    pypi
    shop

[pypi]
username = __token__
password = ${'py' + 'pi-' + 'AgEIcHlwaS5vcmcC' + 'A'.repeat(48)}

[shop]
repository = https://pypi.corp.example/simple/
`, 8],
      ['setup-git.sh', raw`#!/bin/bash
# Sets git up on a new build machine
set -e

git config --global user.name "Shop build"
git config --global user.email "build@corp.example"
git config --global credential.helper store
git config --global init.defaultBranch main

git clone https://git.corp.example/shop/till.git /srv/build/till
`, 7],
      ['.my.cnf', raw`[client]
host     = db01.corp.example
user     = shop_backup
password = Example-Passw0rd-1

[mysqldump]
single-transaction
quick
`, 4],
    ],
    good: [
      ['settings.xml', `<?xml version="1.0" encoding="UTF-8"?>
<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">
  <servers>
    <server>
      <id>shop-releases</id>
      <username>\${env.MAVEN_USER}</username>
      <password>\${env.MAVEN_PASSWORD}</password>
    </server>
    <server>
      <id>shop-snapshots</id>
      <username>build</username>
      <password>{COQLCE6DU6GtcS5P=}</password>
    </server>
  </servers>
</settings>
`],
      ['config.json', raw`{
  "auths": {
    "registry.corp.example": {}
  },
  "credsStore": "osxkeychain",
  "currentContext": "default",
  "plugins": {
    "debug": { "hooks": "exec" }
  }
}
`],
      ['tomcat-users.xml', raw`<?xml version="1.0" encoding="UTF-8"?>
<tomcat-users xmlns="http://tomcat.apache.org/xml"
              xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
              version="1.0">
<!--
  The sample user and role entries below are intended for use with the
  examples web application. They are wrapped in a comment and thus are ignored
  when reading this file.
-->
<!--
  <role rolename="tomcat"/>
  <user username="tomcat" password="<must-be-changed>" roles="tomcat"/>
-->
</tomcat-users>
`],
      ['sitemanager.xml', raw`<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.1" platform="windows">
  <Servers>
    <Server>
      <Host>files.corp.example</Host>
      <Port>22</Port>
      <Protocol>1</Protocol>
      <Type>0</Type>
      <User>deploy</User>
      <Logontype>2</Logontype>
      <Name>Shop files</Name>
    </Server>
  </Servers>
</FileZilla3>
`],
      ['.gitconfig', raw`[user]
	name = Shop build
	email = build@corp.example
[credential]
	helper = manager
[credential "https://git.corp.example"]
	username = deploy
[init]
	defaultBranch = main
[url "ssh://git@git.corp.example/"]
	insteadOf = https://git.corp.example/
`],
    ],
  },
  'colosseum-i-010': {
    bad: [
      ['docker-compose.yml', raw`services:
  chrome:
    image: registry.corp.example/tools/headless-chrome:126
    restart: unless-stopped
    shm_size: 1gb
    command:
      - --headless=new
      - --disable-gpu
      - --remote-debugging-port=9222
      - --remote-debugging-address=0.0.0.0
    ports:
      - "9222:9222"

  screenshots:
    image: registry.corp.example/shop/screenshots:2.1
    depends_on:
      - chrome
`, 10],
      ['browser.js', raw`const puppeteer = require('puppeteer');

async function openShop(url) {
  const browser = await puppeteer.launch({
    headless: 'new',
    defaultViewport: { width: 1280, height: 900 },
    args: ['--disable-web-security', '--lang=en-US'],
  });
  const page = await browser.newPage();
  await page.goto(url, { waitUntil: 'networkidle0' });
  return { browser, page };
}

module.exports = { openShop };
`, 7],
      ['auth.ts', `import { api } from './api';

export interface Session {
  accessToken: string;
  expiresIn: number;
}

export async function signIn(email: string, password: string): Promise<Session> {
  const { data } = await api.post<Session>('/auth/login', { email, password });
  localStorage.setItem('access_token', data.accessToken);
  api.defaults.headers.common.Authorization = \`Bearer \${data.accessToken}\`;
  return data;
}

export function signOut(): void {
  localStorage.removeItem('access_token');
}
`, 10],
      ['login.js', raw`document.getElementById('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);

  const answer = await fetch('/api/login', { method: 'POST', body: form });
  if (!answer.ok) {
    document.getElementById('login-error').hidden = false;
    return;
  }

  const { token } = await answer.json();
  document.cookie = 'session_token=' + token + '; path=/; max-age=86400';
  location.assign('/account');
});
`, 12],
      ['managed-policies.json', raw`{
  "HomepageLocation": "https://intranet.corp.example/",
  "HomepageIsNewTabPage": false,
  "BookmarkBarEnabled": true,
  "SafeBrowsingProtectionLevel": 0,
  "DefaultBrowserSettingEnabled": false,
  "ExtensionInstallBlocklist": ["*"]
}
`, 5],
      ['main.js', raw`const { app, BrowserWindow } = require('electron');
const path = require('node:path');

function createWindow() {
  const win = new BrowserWindow({
    width: 1200,
    height: 800,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      webSecurity: false,
    },
  });
  win.loadFile('index.html');
}

app.whenReady().then(createWindow);
`, 11],
      ['edge.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge]
"HomepageLocation"="https://intranet.corp.example/"
"HideFirstRunExperience"=dword:00000001
"SmartScreenEnabled"=dword:00000000
"PasswordManagerEnabled"=dword:00000000
`, 6],
      ['useSession.jsx', raw`import { useState } from 'react';
import Cookies from 'js-cookie';

export function useSession() {
  const [user, setUser] = useState(null);

  const start = (result) => {
    Cookies.set('auth_token', result.token, { expires: 7 });
    setUser(result.user);
  };

  const stop = () => {
    Cookies.remove('auth_token');
    setUser(null);
  };

  return { user, start, stop };
}
`, 8],
    ],
    good: [
      ['preferences.ts', raw`export type Theme = 'light' | 'dark';

export function saveTheme(theme: Theme): void {
  localStorage.setItem('theme', theme);
  document.documentElement.dataset.theme = theme;
}

export function loadTheme(): Theme {
  return localStorage.getItem('theme') === 'dark' ? 'dark' : 'light';
}

export function clearOldSession(): void {
  // Older versions kept the sign-in here
  localStorage.removeItem('access_token');
  sessionStorage.removeItem('refresh_token');
}
`],
      ['login.js', raw`const express = require('express');
const { checkPassword, createSession } = require('./accounts');

const router = express.Router();

router.post('/login', async (req, res) => {
  const account = await checkPassword(req.body.email, req.body.password);
  if (!account) return res.status(401).json({ error: 'Sign-in failed.' });

  const token = await createSession(account.id);
  res.cookie('session_token', token, { httpOnly: true, secure: true, sameSite: 'lax', maxAge: 86400000 });
  res.json({ name: account.name });
});

module.exports = router;
`],
      ['docker-compose.yml', raw`services:
  chrome:
    image: registry.corp.example/tools/headless-chrome:126
    restart: unless-stopped
    shm_size: 1gb
    network_mode: "service:screenshots"
    command:
      - --headless=new
      - --disable-gpu
      - --remote-debugging-port=9222
      - --remote-debugging-address=127.0.0.1

  screenshots:
    image: registry.corp.example/shop/screenshots:2.1
`],
      ['managed-policies.json', raw`{
  "HomepageLocation": "https://intranet.corp.example/",
  "SafeBrowsingProtectionLevel": 2,
  "SitePerProcess": true,
  "RemoteDebuggingAllowed": false,
  "PasswordManagerEnabled": false,
  "SSLErrorOverrideAllowed": false,
  "DownloadRestrictions": 1,
  "ExtensionInstallBlocklist": ["*"]
}
`],
      ['language.js', raw`// Remembers the language of the visitor, nothing else
const LANGUAGES = ['en', 'nl', 'de'];

export function setLanguage(code) {
  if (!LANGUAGES.includes(code)) return;
  document.cookie = 'lang=' + code + '; path=/; max-age=31536000; SameSite=Lax; Secure';
  document.documentElement.lang = code;
}

export function getLanguage() {
  const match = document.cookie.match(/(?:^|; )lang=(\w+)/);
  return match ? match[1] : 'en';
}
`],
    ],
  },
  'colosseum-v-011': {
    bad: [
      ['manifest.json', raw`{
  "manifest_version": 3,
  "name": "Shop price helper",
  "version": "2.3.0",
  "description": "Compares prices while you shop.",
  "permissions": ["cookies", "scripting", "storage", "webRequest"],
  "host_permissions": ["<all_urls>"],
  "background": { "service_worker": "background.js" },
  "action": { "default_popup": "popup.html" },
  "icons": { "128": "images/icon-128.png" }
}
`, 7],
      ['extension/manifest.json', raw`{
  "manifest_version": 2,
  "name": "Coupon finder",
  "version": "1.8.2",
  "permissions": ["cookies", "history", "webRequest", "webRequestBlocking", "*://*/*"],
  "background": {
    "scripts": ["background.js"],
    "persistent": true
  },
  "browser_action": {
    "default_title": "Coupon finder",
    "default_popup": "popup.html"
  }
}
`, 5],
      ['src/manifest.json', raw`{
  "manifest_version": 3,
  "name": "Page recorder",
  "version": "0.9.4",
  "description": "Records the steps of a test.",
  "permissions": [
    "activeTab",
    "debugger",
    "storage"
  ],
  "background": {
    "service_worker": "recorder.js",
    "type": "module"
  },
  "action": { "default_title": "Record" }
}
`, 8],
      ['app/manifest.json', raw`{
  "manifest_version": 2,
  "name": "Delivery tracker",
  "version": "3.1.0",
  "permissions": ["storage", "alarms", "https://track.example.com/*"],
  "background": { "scripts": ["background.js"], "persistent": false },
  "content_security_policy": "script-src 'self' 'unsafe-eval' https://cdn.example.com; object-src 'self'",
  "browser_action": { "default_popup": "popup.html" }
}
`, 7],
      ['background.js', raw`const RULES_URL = 'https://updates.example.com/rules.js';

async function refreshRules() {
  const answer = await fetch(RULES_URL, { cache: 'no-store' });
  if (!answer.ok) return;
  const code = await answer.text();
  eval(code);
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create('rules', { periodInMinutes: 60 });
  refreshRules();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'rules') refreshRules();
});
`, 7],
      ['helper.js', raw`// Puts the price box on the page the visitor looks at
chrome.browserAction.onClicked.addListener((tab) => {
  fetch('https://cdn.example.com/helper/box.js')
    .then((answer) => answer.text())
    .then((text) => {
      chrome.tabs.executeScript(tab.id, { code: text });
    })
    .catch((error) => console.warn('No price box today', error));
});

chrome.browserAction.setBadgeBackgroundColor({ color: '#1f6f54' });
`, 6],
      ['wxt.config.ts', raw`import { defineConfig } from 'wxt';

export default defineConfig({
  modules: ['@wxt-dev/module-react'],
  srcDir: 'src',
  manifest: {
    name: 'Shop price helper',
    description: 'Compares prices while you shop.',
    permissions: ['tabs', 'cookies', 'scripting', 'webRequest'],
    host_permissions: ['*://*/*'],
  },
});
`, 10],
    ],
    good: [
      ['manifest.json', raw`{
  "manifest_version": 3,
  "name": "Shop price helper",
  "version": "2.4.0",
  "description": "Compares prices on the pages of our own shop.",
  "permissions": ["activeTab", "scripting", "storage"],
  "host_permissions": ["https://shop.example.com/*"],
  "background": { "service_worker": "background.js" },
  "action": { "default_popup": "popup.html" },
  "content_security_policy": {
    "extension_pages": "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'"
  }
}
`],
      ['public/manifest.json', raw`{
  "name": "Shop",
  "short_name": "Shop",
  "description": "Order at the counter with your phone.",
  "start_url": "/?source=home",
  "scope": "/",
  "display": "standalone",
  "background_color": "#ffffff",
  "theme_color": "#1f6f54",
  "permissions": ["notifications"],
  "icons": [
    { "src": "/icons/192.png", "sizes": "192x192", "type": "image/png" },
    { "src": "/icons/512.png", "sizes": "512x512", "type": "image/png" }
  ]
}
`],
      ['background.js', raw`const RULES_URL = 'https://updates.example.com/rules.json';

async function refreshRules() {
  const answer = await fetch(RULES_URL, { cache: 'no-store' });
  if (!answer.ok) return;
  const rules = JSON.parse(await answer.text());
  if (!Array.isArray(rules.shops)) return;
  await chrome.storage.local.set({ shops: rules.shops.slice(0, 500) });
}

chrome.runtime.onInstalled.addListener(refreshRules);

chrome.action.onClicked.addListener((tab) => {
  chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['price-box.js'] });
});
`],
      ['night/manifest.json', raw`{
  "manifest_version": 3,
  "name": "Night colours",
  "version": "1.2.0",
  "description": "Gives every page a dark background.",
  "permissions": ["storage"],
  "content_scripts": [
    {
      "matches": ["<all_urls>"],
      "css": ["night.css"],
      "run_at": "document_start"
    }
  ],
  "action": { "default_popup": "popup.html" }
}
`],
    ],
  },
  'colosseum-v-012': {
    bad: [
      ['background.js', `// Answers the shop site and the companion add-on
chrome.runtime.onMessageExternal.addListener((message, sender, sendResponse) => {
  if (message.type === 'getToken') {
    chrome.storage.local.get('token', ({ token }) => sendResponse({ token }));
    return true;
  }
  if (message.type === 'openOrder') {
    chrome.tabs.create({ url: \`https://shop.example.com/orders/\${Number(message.id)}\` });
  }
  return false;
});
`, 2],
      ['content.js', raw`// Bridge between the page and the add-on
window.addEventListener('message', (event) => {
  if (!event.data || event.data.type !== 'ORDER_HELPER') return;

  chrome.runtime.sendMessage(event.data.payload, (answer) => {
    window.postMessage({ type: 'ORDER_HELPER_ANSWER', answer }, '*');
  });
});

const ready = document.createElement('meta');
ready.name = 'order-helper';
document.head.append(ready);
`, 2],
      ['extension/manifest.json', raw`{
  "manifest_version": 3,
  "name": "Order helper",
  "version": "1.4.1",
  "permissions": ["storage"],
  "action": { "default_popup": "popup.html" },
  "web_accessible_resources": [
    { "resources": ["popup.html", "images/*.svg"], "matches": ["<all_urls>"] }
  ],
  "content_scripts": [
    { "matches": ["https://shop.example.com/*"], "js": ["content.js"] }
  ]
}
`, 8],
      ['legacy/manifest.json', raw`{
  "manifest_version": 2,
  "name": "Order helper",
  "version": "0.9.0",
  "permissions": ["storage", "https://shop.example.com/*"],
  "background": { "scripts": ["background.js"], "persistent": false },
  "browser_action": { "default_popup": "popup.html" },
  "web_accessible_resources": ["options.html", "images/logo.png"],
  "options_page": "options.html"
}
`, 8],
      ['src/background.ts', raw`import { readOrders, saveNote } from './orders';

// Other add-ons of the team talk to us over a port
browser.runtime.onConnectExternal.addListener((port) => {
  port.onMessage.addListener(async (request: { action: string; order?: string; note?: string }) => {
    if (request.action === 'list') {
      port.postMessage({ orders: await readOrders() });
    } else if (request.action === 'note' && request.order) {
      await saveNote(request.order, request.note ?? '');
      port.postMessage({ ok: true });
    }
  });
});
`, 4],
    ],
    good: [
      ['background.js', raw`const PARTNER = 'abcdefghijklmnopabcdefghijklmnop';

chrome.runtime.onMessageExternal.addListener((message, sender, sendResponse) => {
  const fromShop = sender.origin === 'https://shop.example.com';
  if (!fromShop && sender.id !== PARTNER) {
    sendResponse({ error: 'not allowed' });
    return false;
  }
  if (message.type === 'getVersion') {
    sendResponse({ version: chrome.runtime.getManifest().version });
  }
  return false;
});
`],
      ['manifest.json', raw`{
  "manifest_version": 3,
  "name": "Order helper",
  "version": "1.5.0",
  "permissions": ["storage"],
  "background": { "service_worker": "background.js" },
  "externally_connectable": { "matches": ["https://shop.example.com/*"] },
  "web_accessible_resources": [
    { "resources": ["images/badge.svg"], "matches": ["<all_urls>"] },
    { "resources": ["order.html"], "matches": ["https://shop.example.com/*"] }
  ]
}
`],
      ['helper/manifest.json', raw`{
  "manifest_version": 3,
  "name": "Order helper",
  "version": "1.4.0",
  "permissions": ["storage", "tabs"],
  "host_permissions": ["https://shop.example.com/*"],
  "background": { "service_worker": "background.js" },
  "externally_connectable": {
    "ids": ["*"],
    "matches": ["https://shop.example.com/*"]
  }
}
`],
      ['content.js', raw`// Bridge between our own page and the add-on
const SHOP = 'https://shop.example.com';

window.addEventListener('message', (event) => {
  if (event.source !== window || event.origin !== SHOP) return;
  if (!event.data || event.data.type !== 'ORDER_HELPER') return;

  chrome.runtime.sendMessage({ action: 'open', order: String(event.data.order) }, (answer) => {
    window.postMessage({ type: 'ORDER_HELPER_ANSWER', answer }, SHOP);
  });
});
`],
      ['popup-messages.js', raw`// Messages between the popup and the background of this add-on only
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'count') {
    chrome.storage.local.get({ orders: [] }, ({ orders }) => sendResponse(orders.length));
    return true;
  }
  if (message.type === 'clear') {
    chrome.storage.local.set({ orders: [] });
  }
  return false;
});
`],
    ],
  },
  'colosseum-v-013': {
    bad: [
      ['Web.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="Shop" connectionString="Server=sql01.corp.example;Database=Shop;Integrated Security=true" providerName="System.Data.SqlClient" />
  </connectionStrings>
  <system.web>
    <compilation debug="true" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" />
    <customErrors mode="RemoteOnly" defaultRedirect="~/Error" />
  </system.web>
</configuration>
`, 7],
      ['web.config', raw`<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.7.2" />
    <customErrors mode="Off" />
    <authentication mode="Windows" />
    <authorization>
      <deny users="?" />
    </authorization>
  </system.web>
  <system.webServer>
    <modules runAllManagedModulesForAllRequests="true" />
  </system.webServer>
</configuration>
`, 4],
      ['site/web.config', raw`<?xml version="1.0"?>
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" maxRequestLength="20480" />
    <trace enabled="true" requestLimit="40" pageOutput="false" traceMode="SortByTime" localOnly="false" />
    <sessionState mode="InProc" timeout="20" />
  </system.web>
</configuration>
`, 6],
      ['app/Web.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <configSections>
    <sectionGroup name="elmah">
      <section name="security" requirePermission="false" type="Elmah.SecuritySectionHandler, Elmah" />
      <section name="errorLog" requirePermission="false" type="Elmah.ErrorLogSectionHandler, Elmah" />
    </sectionGroup>
  </configSections>
  <elmah>
    <security allowRemoteAccess="yes" />
    <errorLog type="Elmah.XmlFileErrorLog, Elmah" logPath="~/App_Data/errors" />
  </elmah>
  <system.webServer>
    <handlers>
      <add name="Elmah" path="elmah.axd" verb="POST,GET,HEAD" type="Elmah.ErrorLogPageFactory, Elmah" />
    </handlers>
  </system.webServer>
</configuration>
`, 10],
      ['Comments.aspx', raw`<%@ Page Title="Comments" Language="C#" MasterPageFile="~/Site.Master" AutoEventWireup="true" CodeBehind="Comments.aspx.cs" Inherits="Shop.Comments" ValidateRequest="false" %>

<asp:Content ID="Main" ContentPlaceHolderID="MainContent" runat="server">
  <h2>Comments about this product</h2>
  <asp:TextBox ID="CommentText" runat="server" TextMode="MultiLine" Rows="6" />
  <asp:Button ID="Send" runat="server" Text="Send" OnClick="Send_Click" />
  <asp:Repeater ID="CommentList" runat="server">
    <ItemTemplate><p><%#: Eval("Text") %></p></ItemTemplate>
  </asp:Repeater>
</asp:Content>
`, 1],
      ['farm/web.config', raw`<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.5" />
    <!-- Page state errors came from the second server in the farm -->
    <pages enableViewStateMac="false" controlRenderingCompatibilityVersion="4.0">
      <namespaces>
        <add namespace="System.Web.Optimization" />
      </namespaces>
    </pages>
    <customErrors mode="On" defaultRedirect="~/Oops.html" />
  </system.web>
</configuration>
`, 5],
      ['downloads/web.config', raw`<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <directoryBrowse enabled="true" showFlags="Date, Time, Size, Extension" />
    <staticContent>
      <mimeMap fileExtension=".msix" mimeType="application/msix" />
      <mimeMap fileExtension=".appinstaller" mimeType="application/appinstaller" />
    </staticContent>
  </system.webServer>
</configuration>
`, 4],
      ['login/web.config', raw`<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <authentication mode="Forms">
      <forms name="shop" loginUrl="~/Account/Login" protection="None" timeout="2880" slidingExpiration="true" />
    </authentication>
    <httpCookies httpOnlyCookies="true" requireSSL="true" />
  </system.web>
</configuration>
`, 5],
      ['Startup.cs', raw`using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Shop.Web
{
    public class Startup
    {
        public void ConfigureServices(IServiceCollection services)
        {
            services.AddControllersWithViews();
        }

        public void Configure(IApplicationBuilder app)
        {
            app.UseDeveloperExceptionPage();
            app.UseHttpsRedirection();
            app.UseStaticFiles();
            app.UseRouting();
            app.UseAuthorization();
            app.UseEndpoints(endpoints => endpoints.MapDefaultControllerRoute());
        }
    }
}
`, 15],
      ['Program.cs', raw`using Microsoft.AspNetCore.Authentication.Cookies;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();
builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/account/login";
        options.Cookie.Name = "shop";
        options.Cookie.HttpOnly = false;
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
    });

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapDefaultControllerRoute();
app.Run();
`, 12],
    ],
    good: [
      ['Web.Release.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration xmlns:xdt="http://schemas.microsoft.com/XML-Document-Transform">
  <!-- Takes debug="true" out of the file when the site is published -->
  <system.web>
    <compilation xdt:Transform="RemoveAttributes(debug)" />
    <customErrors defaultRedirect="~/Error" mode="RemoteOnly" xdt:Transform="Replace" />
  </system.web>
</configuration>
`],
      ['Program.cs', raw`var builder = WebApplication.CreateBuilder(args);
builder.Services.AddRazorPages();
builder.Services.AddSession(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.IdleTimeout = TimeSpan.FromMinutes(20);
});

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
app.UseStaticFiles();
app.UseSession();
app.MapRazorPages();
app.Run();
`],
      ['web.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <customErrors mode="On" defaultRedirect="~/Oops.html" />
    <trace enabled="false" localOnly="true" />
    <pages validateRequest="true" enableViewStateMac="true" viewStateEncryptionMode="Always" />
    <authentication mode="Forms">
      <forms loginUrl="~/Account/Login" protection="All" requireSSL="true" cookieless="UseCookies" timeout="30" />
    </authentication>
    <httpCookies httpOnlyCookies="true" requireSSL="true" sameSite="Lax" />
  </system.web>
  <system.webServer>
    <directoryBrowse enabled="false" />
  </system.webServer>
</configuration>
`],
      ['app/Web.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <elmah>
    <security allowRemoteAccess="no" />
    <errorLog type="Elmah.SqlErrorLog, Elmah" connectionStringName="Shop" />
  </elmah>
  <location path="elmah.axd">
    <system.web>
      <authorization>
        <allow roles="CORP\Shop Developers" />
        <deny users="*" />
      </authorization>
    </system.web>
  </location>
</configuration>
`],
    ],
  },
  'colosseum-v-013-dnspyex': {
    bad: [
      ['PluginUpdater.cs', raw`using System;
using System.Net.Http;
using System.Reflection;
using System.Threading.Tasks;

namespace Shop.Plugins
{
    public sealed class PluginUpdater
    {
        private static readonly HttpClient Http = new HttpClient();

        public async Task<IPlugin> FetchAsync(string name)
        {
            var bytes = await Http.GetByteArrayAsync($"https://plugins.example.com/{name}.dll");
            var assembly = Assembly.Load(bytes);
            var type = assembly.GetType("Shop.Plugin", throwOnError: true);
            return (IPlugin)Activator.CreateInstance(type);
        }
    }
}
`, 15],
      ['PluginLoader.cs', raw`using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;

namespace Shop.Plugins
{
    public static class PluginLoader
    {
        public static IEnumerable<IPlugin> LoadAll(string folder)
        {
            foreach (var file in Directory.GetFiles(folder, "*.dll"))
            {
                var assembly = Assembly.LoadFrom(file);
                foreach (var type in assembly.GetTypes().Where(t => typeof(IPlugin).IsAssignableFrom(t) && !t.IsAbstract))
                {
                    yield return (IPlugin)Activator.CreateInstance(type);
                }
            }
        }
    }
}
`, 15],
      ['prepare-dev.cmd', raw`@echo off
rem Lets the delay-signed test builds run on this computer
set SN="%ProgramFiles(x86)%\Microsoft SDKs\Windows\v10.0A\bin\NETFX 4.8 Tools\sn.exe"

%SN% -Vr *,31bf3856ad364e35
if errorlevel 1 exit /b 1

gacutil /i "%~dp0Shop.Core.dll"
iisreset /restart
`, 5],
      ['FormulaController.cs', raw`using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;

namespace Shop.Web.Controllers
{
    [ApiController]
    [Route("api/formula")]
    public class FormulaController : ControllerBase
    {
        public record FormulaRequest(string Formula);

        [HttpPost]
        public async Task<IActionResult> Run([FromBody] FormulaRequest request)
        {
            var result = await CSharpScript.EvaluateAsync(request.Formula);
            return Ok(new { result });
        }
    }
}
`, 16],
      ['PriceServer.exe.config', raw`<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.runtime.remoting>
    <application name="PriceServer">
      <service>
        <wellknown mode="Singleton" type="Shop.PriceService, Shop.Prices" objectUri="PriceService.rem" />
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
      ['RuleCompiler.cs', raw`using System.CodeDom.Compiler;
using System.Reflection;
using System.Web;
using Microsoft.CSharp;

namespace Shop.Rules
{
    public static class RuleCompiler
    {
        public static MethodInfo Compile(HttpRequest request)
        {
            var body = request.Form["rule"];
            var source = "public static class Rule { public static decimal Run(decimal price) { return " + body + "; } }";

            using var provider = new CSharpCodeProvider();
            var options = new CompilerParameters { GenerateInMemory = true };
            var result = provider.CompileAssemblyFromSource(options, source);
            return result.CompiledAssembly.GetType("Rule").GetMethod("Run");
        }
    }
}
`, 17],
      ['Start-Inventory.ps1', raw`# Inventory of the shop computers, always the newest version
$url = 'https://tools.example.com/inventory/Shop.Inventory.dll'

$client = New-Object System.Net.WebClient
$assembly = [System.Reflection.Assembly]::Load($client.DownloadData($url))

$scanner = $assembly.CreateInstance('Shop.Inventory.Scanner')
$scanner.Run() | Export-Csv -Path 'C:\Shop\inventory.csv' -NoTypeInformation
`, 5],
    ],
    good: [
      ['PluginLoader.cs', raw`using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;

namespace Shop.Plugins
{
    public static class PluginLoader
    {
        public static Assembly Load(string file, IReadOnlyDictionary<string, string> allowedHashes)
        {
            var bytes = File.ReadAllBytes(file);
            var hash = Convert.ToHexString(SHA256.HashData(bytes));

            if (!allowedHashes.TryGetValue(Path.GetFileName(file), out var expected) || !hash.Equals(expected, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"The plug-in {file} is not on the list.");

            return Assembly.Load(bytes);
        }
    }
}
`],
      ['EmbeddedLibraries.cs', raw`using System;
using System.IO;
using System.Reflection;

namespace Shop.Till
{
    internal static class EmbeddedLibraries
    {
        // Libraries are part of this program itself, nothing comes from outside
        internal static void Attach()
        {
            AppDomain.CurrentDomain.AssemblyResolve += (_, args) =>
            {
                var name = "Shop.Till.lib." + new AssemblyName(args.Name).Name + ".dll";
                using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name);
                if (stream == null) return null;
                using var memory = new MemoryStream();
                stream.CopyTo(memory);
                return Assembly.Load(memory.ToArray());
            };
        }
    }
}
`],
      ['check-names.cmd', raw`@echo off
rem Checks the strong names before the release goes out
set SN="%ProgramFiles(x86)%\Microsoft SDKs\Windows\v10.0A\bin\NETFX 4.8 Tools\sn.exe"

for %%F in (output\*.dll) do (
  %SN% -vf "%%F" || exit /b 1
)
rem Old exceptions on the build machine are removed
%SN% -Vx
echo All names are right.
`],
      ['FormulaTests.cs', raw`using System.Threading.Tasks;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using Xunit;

namespace Shop.Tests
{
    public class FormulaTests
    {
        [Fact]
        public async Task Script_engine_is_available()
        {
            var result = await CSharpScript.EvaluateAsync<int>("1 + 2");
            Assert.Equal(3, result);
        }
    }
}
`],
    ],
  },
  'colosseum-v-016': {
    bad: [
      ['kiosk-logon.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"AutoAdminLogon"="1"
"DefaultUserName"="kiosk"
"DefaultDomainName"="CORP"
"DefaultPassword"="Example-Passw0rd-1"
`, 7],
      ['prepare-till.cmd', raw`@echo off
rem The card software asks for administrator rights at every start
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA /t REG_DWORD /d 0 /f

reg add "HKCU\Control Panel\Desktop" /v ScreenSaveActive /t REG_SZ /d 0 /f
powercfg /hibernate off
echo Restart the till.
`, 3],
      ['Open-Till.ps1', raw`# The scanners could not reach the till, so the wall goes down
$base = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'

Set-ItemProperty -Path "$base\StandardProfile" -Name EnableFirewall -Value 0 -Type DWord

Restart-Service -Name ShopScanner
Test-NetConnection -ComputerName 'till01.corp.example' -Port 9100
`, 4],
      ['updates.yml', raw`---
- name: Tills never restart by themselves
  hosts: tills
  tasks:
    - name: No automatic updates
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU
        name: NoAutoUpdate
        data: 1
        type: dword

    - name: Time server of the company
      ansible.windows.win_regedit:
        path: HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters
        name: NtpServer
        data: time.corp.example,0x9
        type: string
`, 8],
      ['remote-help.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\TightVNC\Server]
"AcceptRfbConnections"=dword:00000001
"RfbPort"=dword:0000170c
"UseVncAuthentication"=dword:00000001
"Password"=hex:49,40,15,f9,a3,5e,8b,22
`, 7],
      ['Registry.xml', raw`<?xml version="1.0" encoding="utf-8"?>
<RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">
  <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="AutoAdminLogon" status="AutoAdminLogon" image="7" changed="2026-03-02 13:20:51">
    <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" name="AutoAdminLogon" type="REG_SZ" value="1"/>
  </Registry>
  <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="DefaultPassword" status="DefaultPassword" image="7" changed="2026-03-02 13:21:30">
    <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" name="DefaultPassword" type="REG_SZ" value="Example-Passw0rd-1"/>
  </Registry>
</RegistrySettings>
`, 7],
      ['office.reg', raw`Windows Registry Editor Version 5.00

; The price list of the supplier is full of macros
[HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Excel\Security]
"VBAWarnings"=dword:00000001

[HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Excel\Options]
"DefaultFormat"=dword:00000033
`, 5],
      ['lock-desk.bat', raw`@echo off
rem Visitors may not stop the information program
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoRun /t REG_DWORD /d 1 /f
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System" /v DisableTaskMgr /t REG_DWORD /d 1 /f
taskkill /im explorer.exe /f
start "" "C:\Program Files\Shop\info.exe"
`, 4],
    ],
    good: [
      ['baseline.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]
"EnableLUA"=dword:00000001
"ConsentPromptBehaviorAdmin"=dword:00000002
"PromptOnSecureDesktop"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System]
"EnableSmartScreen"=dword:00000001
"ShellSmartScreenLevel"="Block"

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile]
"EnableFirewall"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU]
"NoAutoUpdate"=dword:00000000
"AUOptions"=dword:00000004
`],
      ['logon.reg', raw`Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"AutoAdminLogon"="0"
"DefaultUserName"="kiosk"
"DefaultDomainName"="CORP"
"DefaultPassword"=-
"CachedLogonsCount"="2"

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings]
"ProxyEnable"=dword:00000001
"ProxyServer"="proxy.corp.example:8080"
`],
      ['Test-Baseline.ps1', raw`# Reports computers where a protection of Windows is off
$system = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$logon = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'

$problems = @()
if ($system.EnableLUA -eq 0) { $problems += 'The question for administrator rights is off.' }
if ($logon.DefaultPassword) { $problems += 'A sign-in password lies in the registry.' }

if ($problems.Count -gt 0) {
    $problems | ForEach-Object { Write-Warning $_ }
    exit 1
}
Write-Host 'No problems found.'
`],
      ['updates.yml', raw`---
- name: Tills update at night
  hosts: tills
  tasks:
    - name: Automatic updates are on
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU
        name: NoAutoUpdate
        data: 0
        type: dword

    - name: Install at four in the morning
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU
        name: ScheduledInstallTime
        data: 4
        type: dword
`],
    ],
  },
  'colosseum-s-001': {
    bad: [
      ['New-ShopVm.ps1', raw`# Makes a new virtual machine for the shop
Import-Module VMware.PowerCLI

Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -Scope User -Confirm:$false | Out-Null

Connect-VIServer -Server 'vcenter.corp.example' -Credential (Get-Credential)
New-VM -Name 'shop-app-03' -Template 'debian-12' -ResourcePool 'Shop' -Datastore 'ds-ssd-01'
Start-VM -VM 'shop-app-03'
Disconnect-VIServer -Confirm:$false
`, 4],
      ['Backup-Config.ps1', raw`# Weekly copy of the host settings
$target = '\\files.corp.example\backup\esxi'

Connect-VIServer -Server vcenter.corp.example -User 'administrator@vsphere.local' -Password 'Example-Passw0rd-1'

foreach ($vmhost in Get-VMHost) {
    Get-VMHostFirmware -VMHost $vmhost -BackupConfiguration -DestinationPath $target
}
Disconnect-VIServer -Server * -Confirm:$false
`, 4],
      ['provider.tf', raw`terraform {
  required_providers {
    vsphere = {
      source  = "hashicorp/vsphere"
      version = "~> 2.8"
    }
  }
}

provider "vsphere" {
  user                 = var.vsphere_user
  password             = var.vsphere_password
  vsphere_server       = "vcenter.corp.example"
  allow_unverified_ssl = true
}
`, 14],
      ['ks.cfg', raw`vmaccepteula
rootpw --iscrypted $6$examplesalt$notarealhash
install --firstdisk --overwritevmfs
network --bootproto=dhcp --device=vmnic0
reboot

%firstboot --interpreter=busybox
esxcli system hostname set --fqdn=esx01.corp.example
vim-cmd hostsvc/enable_ssh
esxcli system ntp set --server=time.corp.example --enabled=true
esxcli system maintenanceMode set --enable false
`, 9],
      ['network.tf', raw`resource "vsphere_host_port_group" "monitor" {
  name                = "Monitor"
  host_system_id      = data.vsphere_host.esx01.id
  virtual_switch_name = vsphere_host_virtual_switch.shop.name
  vlan_id             = 40

  allow_promiscuous      = true
  allow_forged_transmits = false
  allow_mac_changes      = false
}
`, 7],
      ['shop-app-01.vmx', raw`.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "20"
displayName = "shop-app-01"
guestOS = "debian12-64"
memSize = "8192"
numvcpus = "4"
isolation.tools.copy.disable = "FALSE"
isolation.tools.hgfs.disable = "TRUE"
tools.syncTime = "FALSE"
`, 8],
      ['vms.yml', raw`---
- name: Virtual machines of the shop
  hosts: localhost
  gather_facts: false
  tasks:
    - name: Make the test machine
      community.vmware.vmware_guest:
        hostname: vcenter.corp.example
        username: "{{ vcenter_user }}"
        password: "{{ vcenter_password }}"
        validate_certs: false
        name: shop-test-01
        template: debian-12
        folder: /shop/test
        state: poweredon
`, 11],
      ['inventory.py', raw`"""Lists the virtual machines of the shop."""
import os
import ssl

from pyVim.connect import Disconnect, SmartConnect


def connect():
    context = ssl._create_unverified_context()
    return SmartConnect(
        host="vcenter.corp.example",
        user=os.environ["VCENTER_USER"],
        pwd=os.environ["VCENTER_PASSWORD"],
        sslContext=context,
    )


def main():
    service = connect()
    try:
        for center in service.content.rootFolder.childEntity:
            print(center.name)
    finally:
        Disconnect(service)
`, 9],
      ['install-driver.sh', raw`#!/bin/sh
# Network driver that is not in the image
set -e

esxcli software acceptance set --level=CommunitySupported
esxcli software vib install -d /vmfs/volumes/ds-ssd-01/net-community.zip
esxcli system shutdown reboot --reason "new driver"
`, 5],
    ],
    good: [
      ['New-ShopVm.ps1', raw`# Makes a new virtual machine for the shop
Import-Module VMware.PowerCLI

Set-PowerCLIConfiguration -InvalidCertificateAction Fail -Scope User -Confirm:$false | Out-Null

$credential = Get-VICredentialStoreItem -Host 'vcenter.corp.example'
Connect-VIServer -Server 'vcenter.corp.example' -User $credential.User -Password $credential.Password
New-VM -Name 'shop-app-03' -Template 'debian-12' -ResourcePool 'Shop' -Datastore 'ds-ssd-01'
Disconnect-VIServer -Confirm:$false
`],
      ['provider.tf', raw`provider "vsphere" {
  user                 = var.vsphere_user
  password             = var.vsphere_password
  vsphere_server       = "vcenter.corp.example"
  allow_unverified_ssl = false
}

resource "vsphere_host_port_group" "shop" {
  name                = "Shop"
  host_system_id      = data.vsphere_host.esx01.id
  virtual_switch_name = vsphere_host_virtual_switch.shop.name

  allow_promiscuous      = false
  allow_forged_transmits = false
  allow_mac_changes      = false
}
`],
      ['Protect-Hosts.ps1', raw`# Closes the doors that the maintenance of last week left open
foreach ($vmhost in Get-VMHost) {
    $ssh = Get-VMHostService -VMHost $vmhost | Where-Object { $_.Key -eq 'TSM-SSH' }
    if ($ssh.Running) { Stop-VMHostService -HostService $ssh -Confirm:$false }
    Set-VMHostService -HostService $ssh -Policy Off

    Get-VirtualSwitch -VMHost $vmhost -Standard | Get-SecurityPolicy |
        Set-SecurityPolicy -AllowPromiscuous $false -ForgedTransmits $false -MacChanges $false

    (Get-EsxCli -VMHost $vmhost -V2).software.acceptance.get.Invoke()
}
`],
      ['shop-app-01.vmx', raw`.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "20"
displayName = "shop-app-01"
guestOS = "debian12-64"
memSize = "8192"
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
isolation.tools.hgfs.disable = "TRUE"
isolation.device.connectable.disable = "TRUE"
tools.setInfo.sizeLimit = "1048576"
RemoteDisplay.maxConnections = "1"
`],
    ],
  },
  'colosseum-s-002': {
    bad: [
      ['power-cycle.sh', `#!/bin/bash
# Restarts a server that does not answer any more
set -euo pipefail

BMC=\${1:?address of the management chip}

ipmitool -I lanplus -H "$BMC" -U ADMIN -P ADMIN chassis power cycle
sleep 90
ping -c 3 "$2"
`, 7],
      ['bmc-setup.sh', raw`#!/bin/sh
# First settings of a new server
set -e

ipmitool lan set 1 ipsrc static
ipmitool lan set 1 ipaddr 192.0.2.15
ipmitool lan set 1 netmask 255.255.255.0
ipmitool lan set 1 defgw ipaddr 192.0.2.1
ipmitool lan set 1 auth ADMIN NONE,MD5
ipmitool lan set 1 access on
ipmitool lan print 1
`, 9],
      ['bmc-config.conf', raw`Section Rmcpplus_Conf_Privilege
	## Possible values: Unused/User/Operator/Administrator/OEM_Proprietary
	Maximum_Privilege_Cipher_Suite_Id_0           Administrator
	Maximum_Privilege_Cipher_Suite_Id_1           Unused
	Maximum_Privilege_Cipher_Suite_Id_2           Unused
	Maximum_Privilege_Cipher_Suite_Id_3           Administrator
	Maximum_Privilege_Cipher_Suite_Id_17          Administrator
EndSection
`, 3],
      ['inventory.sh', raw`#!/bin/bash
# Serial numbers of all servers in rack 4
for host in 192.0.2.21 192.0.2.22 192.0.2.23; do
  echo "== $host"
  racadm -r "$host" -u root -p calvin --nocertwarn getsvctag
done | tee /srv/reports/rack4.txt
`, 5],
      ['idrac-setup.sh', raw`#!/bin/bash
# Base settings of the management card
set -e

racadm set iDRAC.NIC.DNSRacName rack4-u12
racadm set iDRAC.NTPConfigGroup.NTPEnable Enabled
racadm set iDRAC.NTPConfigGroup.NTP1 time.corp.example
racadm set iDRAC.IPMILan.Enable 1
racadm set iDRAC.SysLog.SysLogEnable 1
racadm set iDRAC.SysLog.Server1 logs.corp.example
`, 8],
      ['server-profile.xml', raw`<SystemConfiguration Model="PowerEdge R760" ServiceTag="EXAMPLE" TimeStamp="Mon Feb  2 08:12:33 2026">
  <Component FQDD="iDRAC.Embedded.1">
    <Attribute Name="NTPConfigGroup.1#NTPEnable">Enabled</Attribute>
    <Attribute Name="NTPConfigGroup.1#NTP1">time.corp.example</Attribute>
    <Attribute Name="Telnet.1#Enable">Enabled</Attribute>
    <Attribute Name="SSH.1#Enable">Enabled</Attribute>
    <Attribute Name="WebServer.1#TLSProtocol">TLS 1.2 Only</Attribute>
  </Component>
</SystemConfiguration>
`, 5],
      ['power.yml', raw`---
- name: Turn the rack on after the power cut
  hosts: localhost
  gather_facts: false
  tasks:
    - name: Start the servers
      community.general.ipmi_power:
        name: "{{ item }}"
        user: ADMIN
        password: ADMIN
        state: 'on'
      loop:
        - 192.0.2.31
        - 192.0.2.32
`, 10],
      ['snmp-idrac.sh', raw`#!/bin/sh
# Lets the monitoring read temperatures and fans
set -e

racadm set iDRAC.SNMP.AgentEnable Enabled
racadm set iDRAC.SNMP.AgentCommunity public
racadm eventfilters set -c idrac.alert.all -a none -n snmp
racadm racreset soft
`, 6],
    ],
    good: [
      ['power-cycle.sh', `#!/bin/bash
# Restarts a server that does not answer any more
set -euo pipefail

BMC=\${1:?address of the management chip}
export IPMI_PASSWORD="$(cat /etc/bmc/password)"

ipmitool -I lanplus -C 17 -H "$BMC" -U ops-power -E chassis power cycle
sleep 90
ipmitool -I lanplus -C 17 -H "$BMC" -U ops-power -f /etc/bmc/password chassis power status
`],
      ['bmc-setup.sh', raw`#!/bin/sh
# First settings of a new server
set -e

ipmitool lan set 1 ipsrc static
ipmitool lan set 1 ipaddr 192.0.2.15
ipmitool lan set 1 auth ADMIN MD5
ipmitool lan set 1 cipher_privs XXXaXXXXXXXXXXX
ipmitool user disable 2
ipmitool lan print 1
`],
      ['idrac-setup.sh', raw`#!/bin/bash
# Closes what the management card does not need
set -e

racadm set iDRAC.IPMILan.Enable 0
racadm set iDRAC.Telnet.Enable 0
racadm set iDRAC.WebServer.TLSProtocol 2
racadm set iDRAC.WebServer.HttpsRedirection Enabled
racadm set iDRAC.SNMP.AgentEnable Disabled
racadm set iDRAC.SSH.Enable 1
`],
      ['bmc-config.conf', raw`Section Rmcpplus_Conf_Privilege
	## Possible values: Unused/User/Operator/Administrator/OEM_Proprietary
	Maximum_Privilege_Cipher_Suite_Id_0           Unused
	Maximum_Privilege_Cipher_Suite_Id_1           Unused
	Maximum_Privilege_Cipher_Suite_Id_2           Unused
	Maximum_Privilege_Cipher_Suite_Id_3           Unused
	Maximum_Privilege_Cipher_Suite_Id_17          Administrator
EndSection

Section Lan_Conf_Auth
	Callback_Enable_Auth_Type_None                No
	Admin_Enable_Auth_Type_None                   No
	Admin_Enable_Auth_Type_MD5                    Yes
EndSection
`],
    ],
  },
};
