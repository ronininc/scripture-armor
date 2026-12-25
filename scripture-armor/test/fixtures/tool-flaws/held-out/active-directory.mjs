// Samples written by someone who had seen only the one-sentence list of what each tool says it finds, not the checks.
// bad: [file name, text, line of the flaw]. good: [file name, text], which must stay quiet. Made-up names and values only.
export default {
  'colosseum-c-001': {
    bad: [
      ['scripts/ad/delegate-workstations.cmd', `@echo off
rem Runs once after the domain has been built. Needs a domain administrator.
setlocal
set OU=OU=Workstations,DC=corp,DC=example
set LOG=%TEMP%\\delegate-ou.log

echo Delegating %OU% > "%LOG%"
dsacls "%OU%" /I:T /G "CORP\\Domain Users:GA" >> "%LOG%"
if errorlevel 1 (
  echo Delegation failed, see %LOG%
  exit /b 1
)
echo Done.
endlocal
`, 8],
      ['tools/Set-OuPermission.ps1', `<#
  .SYNOPSIS
  Lets staff join and rename computers in the Workstations OU.
#>
[CmdletBinding()]
param(
    [string]$OrganizationalUnit = 'OU=Workstations,DC=corp,DC=example'
)

Import-Module ActiveDirectory

$path = "AD:\\$OrganizationalUnit"
$acl  = Get-Acl -Path $path

# S-1-5-11 is Authenticated Users
$who  = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-11'
$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule $who, 'GenericAll', 'Allow', 'All'
$acl.AddAccessRule($rule)
Set-Acl -Path $path -AclObject $acl

Write-Host "Permission set on $OrganizationalUnit"
`, 17],
      ['ldap/access-rules.ldif', `# Access rules for the staff directory (OpenLDAP, cn=config)
dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcAccess
olcAccess: {0}to attrs=userPassword,shadowLastChange
  by self write
  by anonymous auth
  by * none
olcAccess: {1}to *
  by users write
  by * read
`, 10],
      ['roles/domain/tasks/groups.yml', `---
- name: Create the helpdesk group
  microsoft.ad.group:
    name: Helpdesk
    scope: global
    path: OU=Groups,DC=corp,DC=example
    state: present

- name: Members of the admin group
  microsoft.ad.group:
    name: Domain Admins
    scope: global
    members:
      set:
        - Administrator
        - Domain Users
`, 16],
      ['exports/20260114090211_groups.json', `{
  "data": [
    {
      "ObjectIdentifier": "S-1-5-21-1000000001-1000000002-1000000003-512",
      "IsDeleted": false,
      "IsACLProtected": true,
      "Properties": {
        "domain": "CORP.EXAMPLE",
        "name": "DOMAIN ADMINS@CORP.EXAMPLE",
        "distinguishedname": "CN=DOMAIN ADMINS,CN=USERS,DC=CORP,DC=EXAMPLE",
        "admincount": true
      },
      "Members": [
        { "ObjectIdentifier": "S-1-5-21-1000000001-1000000002-1000000003-500", "ObjectType": "User" }
      ],
      "Aces": [
        {
          "PrincipalSID": "S-1-5-21-1000000001-1000000002-1000000003-519",
          "PrincipalType": "Group",
          "RightName": "GenericAll",
          "IsInherited": false
        },
        {
          "PrincipalSID": "CORP.EXAMPLE-S-1-5-11",
          "PrincipalType": "Group",
          "RightName": "GenericAll",
          "IsInherited": false
        }
      ]
    }
  ],
  "meta": { "methods": 0, "type": "groups", "count": 1, "version": 5 }
}
`, 26],
      ['dirsrv/staff-aci.ldif', `# 389 Directory Server, suffix of the company
dn: dc=corp,dc=example
changetype: modify
add: aci
aci: (targetattr="cn || sn || mail || telephoneNumber")(version 3.0; acl "Public address book"; allow (read, search, compare) userdn="ldap:///anyone";)
-
add: aci
aci: (targetattr="*")(version 3.0; acl "Staff keep their entries current"; allow (all) userdn="ldap:///all";)
`, 8],
    ],
    good: [
      ['scripts/ad/delegate-helpdesk.cmd', `@echo off
set OU=OU=Staff,DC=corp,DC=example

rem The helpdesk may reset passwords and unlock accounts, nothing else
dsacls "%OU%" /I:S /G "CORP\\Helpdesk Tier1:CA;Reset Password;user"
dsacls "%OU%" /I:S /G "CORP\\Helpdesk Tier1:WP;pwdLastSet;user"
dsacls "%OU%" /I:S /G "CORP\\Helpdesk Tier1:WP;lockoutTime;user"

rem Nobody deletes this OU by accident
dsacls "%OU%" /D "Everyone:SDDT"
`],
      ['openldap/slapd.conf', `include         /etc/openldap/schema/core.schema
include         /etc/openldap/schema/inetorgperson.schema

database        mdb
suffix          "dc=corp,dc=example"
rootdn          "cn=manager,dc=corp,dc=example"
directory       /var/lib/ldap

access to attrs=userPassword
        by self write
        by anonymous auth
        by * none

access to *
        by group.exact="cn=directory-admins,ou=groups,dc=corp,dc=example" write
        by users read
        by * none
`],
      ['scripts/ad/Clean-TopGroups.ps1', `# Takes wide groups out of the top groups again and writes down what it removed.
Import-Module ActiveDirectory

Remove-ADGroupMember -Identity 'Domain Admins' -Members 'Domain Users' -Confirm:$false
Remove-ADGroupMember -Identity 'Enterprise Admins' -Members 'Domain Computers' -Confirm:$false

foreach ($group in 'Domain Admins', 'Enterprise Admins', 'Schema Admins') {
    Get-ADGroupMember -Identity $group |
        Select-Object @{ n = 'Group'; e = { $group } }, SamAccountName, objectClass |
        Export-Csv -Path .\\top-groups.csv -Append -NoTypeInformation
}
`],
      ['exports/20260114090211_ous.json', `{
  "data": [
    {
      "ObjectIdentifier": "0A1B2C3D-0000-4000-8000-000000000001",
      "Properties": {
        "domain": "CORP.EXAMPLE",
        "name": "STAFF@CORP.EXAMPLE",
        "distinguishedname": "OU=STAFF,DC=CORP,DC=EXAMPLE",
        "blocksinheritance": false
      },
      "ChildObjects": [
        { "ObjectIdentifier": "S-1-5-21-1000000001-1000000002-1000000003-513", "ObjectType": "Group" }
      ],
      "Aces": [
        {
          "PrincipalSID": "S-1-5-21-1000000001-1000000002-1000000003-512",
          "PrincipalType": "Group",
          "RightName": "GenericAll",
          "IsInherited": false
        },
        {
          "PrincipalSID": "CORP.EXAMPLE-S-1-5-32-544",
          "PrincipalType": "Group",
          "RightName": "WriteDacl",
          "IsInherited": true
        }
      ]
    }
  ],
  "meta": { "methods": 0, "type": "ous", "count": 1, "version": 5 }
}
`],
      ['roles/domain/tasks/admins.yml', `---
- name: Only the two named admin accounts stay in the top group
  microsoft.ad.group:
    name: Domain Admins
    scope: global
    members:
      set:
        - Administrator
        - adm-first
        - adm-second

- name: Everyone in the company may read the intranet
  microsoft.ad.group:
    name: Intranet Readers
    scope: domainlocal
    members:
      add:
        - Domain Users
`],
    ],
  },
  'colosseum-c-002': {
    bad: [
      ['windows/setup/file-server.ps1', `# File server for the old scanners on the shop floor
Install-WindowsFeature -Name FS-FileServer -IncludeManagementTools

New-Item -ItemType Directory -Path D:\\Scans -Force | Out-Null
New-SmbShare -Name Scans -Path D:\\Scans -ChangeAccess 'CORP\\Scanner Accounts'

# The scanners only speak the first version
Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force
Restart-Service -Name LanmanServer -Force
`, 8],
      ['Policies/{6AC1786C-016F-11D2-945F-00C04FB984F9}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Registry Values]
MACHINE\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters\\EnableSecuritySignature=4,1
MACHINE\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters\\RequireSecuritySignature=4,0
MACHINE\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters\\RequireSignOrSeal=4,1
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,1
`, 8],
      ['samba/smb.conf', `[global]
    workgroup = CORP
    server string = Archive server
    security = user
    log file = /var/log/samba/log.%m
    max log size = 1000
    server min protocol = NT1
    ntlm auth = ntlmv1-permitted

[archive]
    path = /srv/archive
    valid users = @archive
    read only = no
`, 7],
      ['deploy/k8s/media-pv.yaml', `apiVersion: v1
kind: PersistentVolume
metadata:
  name: media
spec:
  capacity:
    storage: 500Gi
  accessModes:
    - ReadWriteMany
  persistentVolumeReclaimPolicy: Retain
  storageClassName: smb
  mountOptions:
    - dir_mode=0755
    - file_mode=0644
    - vers=1.0
  csi:
    driver: smb.csi.k8s.io
    volumeHandle: nas.corp.example/media
    volumeAttributes:
      source: //nas.corp.example/media
    nodeStageSecretRef:
      name: smb-media
      namespace: media
`, 15],
      ['src/main/java/example/files/ArchiveClient.java', `package example.files;

import com.hierynomus.smbj.SMBClient;
import com.hierynomus.smbj.SmbConfig;
import com.hierynomus.smbj.auth.AuthenticationContext;
import java.util.concurrent.TimeUnit;

public final class ArchiveClient {
    private static final SmbConfig CONFIG = SmbConfig.builder()
            .withTimeout(60, TimeUnit.SECONDS)
            .withSoTimeout(90, TimeUnit.SECONDS)
            .withSigningRequired(false)
            .build();

    private final SMBClient client = new SMBClient(CONFIG);

    public void copy(AuthenticationContext who, String share) throws java.io.IOException {
        try (var connection = client.connect("files.corp.example")) {
            connection.authenticate(who).connectShare(share).close();
        }
    }
}
`, 12],
      ['registry/inventory-agent.reg', `Windows Registry Editor Version 5.00

; The old inventory agent lists the shares without logging on
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters]
"AutoDisconnect"=dword:0000000f
"RestrictNullSessAccess"=dword:00000000

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Example\\Inventory]
"Server"="inventory.corp.example"
`, 6],
    ],
    good: [
      ['windows/setup/harden-smb.ps1', `# The old protocol off, signing required, on the server and on the client side
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Set-SmbServerConfiguration -RequireSecuritySignature $true -EncryptData $true -Force
Set-SmbClientConfiguration -RequireSecuritySignature $true -Force
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart

$config = Get-SmbServerConfiguration
if ($config.EnableSMB1Protocol -eq $true) {
    throw 'SMB version 1 is still switched on.'
}
`],
      ['samba/smb-modern.conf', `[global]
    workgroup = CORP
    security = ads
    realm = CORP.EXAMPLE
    # The old copier needed this until 2019:
    # server min protocol = NT1
    server min protocol = SMB3_00
    client min protocol = SMB3_00
    server signing = mandatory
    ntlm auth = ntlmv2-only
    restrict anonymous = 2

[projects]
    path = /srv/projects
    valid users = @"CORP\\Project Staff"
    read only = no
`],
      ['deploy/k8s/reports-pv.yaml', `apiVersion: v1
kind: PersistentVolume
metadata:
  name: reports
spec:
  capacity:
    storage: 50Gi
  accessModes:
    - ReadWriteMany
  mountOptions:
    - dir_mode=0750
    - file_mode=0640
    - vers=3.1.1
    - seal
  csi:
    driver: smb.csi.k8s.io
    volumeHandle: files.corp.example/reports
    volumeAttributes:
      source: //files.corp.example/reports
    nodeStageSecretRef:
      name: smb-reports
      namespace: reports
`],
      ['playbooks/windows-baseline.yml', `- name: Windows baseline
  hosts: windows
  tasks:
    - name: The first version of file sharing is not installed
      ansible.windows.win_optional_feature:
        name: SMB1Protocol
        state: absent
      register: smb1

    - name: Clients have to sign
      ansible.windows.win_regedit:
        path: HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters
        name: RequireSecuritySignature
        data: 1
        type: dword

    - name: Restart when needed
      ansible.windows.win_reboot:
      when: smb1.reboot_required
`],
      ['internal/files/client.go', `package files

import (
	"net"

	"github.com/hirochachacha/go-smb2"
)

// Dial opens a signed session with the file server.
func Dial(conn net.Conn, user, password string) (*smb2.Session, error) {
	d := &smb2.Dialer{
		Negotiator: smb2.Negotiator{
			RequireMessageSigning: true,
		},
		Initiator: &smb2.NTLMInitiator{
			User:     user,
			Password: password,
			Domain:   "CORP",
		},
	}
	return d.Dial(conn)
}
`],
    ],
  },
  'colosseum-c-003': {
    bad: [
      ['scripts/pki/several-names.cmd', `@echo off
rem Lets the web team put several names in one certificate request
certutil -setreg policy\\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
if errorlevel 1 exit /b 1
net stop certsvc
net start certsvc
certutil -getreg policy\\EditFlags
`, 3],
      ['pki/templates/staff-user.ldf', `dn: CN=StaffUser,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example
changetype: add
objectClass: top
objectClass: pKICertificateTemplate
cn: StaffUser
displayName: Staff User
flags: 131642
revision: 100
pKIDefaultKeySpec: 1
pKIMaxIssuingDepth: 0
pKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.2
pKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.4
msPKI-RA-Signature: 0
msPKI-Enrollment-Flag: 0
msPKI-Private-Key-Flag: 16842752
msPKI-Certificate-Name-Flag: 1
msPKI-Minimal-Key-Size: 2048
msPKI-Template-Schema-Version: 2
`, 16],
      ['pki/templates/VPNUser.json', `{
    "name": "VPNUser",
    "displayName": "VPN User",
    "objectClass": "pKICertificateTemplate",
    "flags": 131642,
    "revision": 100,
    "msPKI-Certificate-Application-Policy": [
        "1.3.6.1.5.5.7.3.2"
    ],
    "msPKI-Certificate-Name-Flag": 1,
    "msPKI-Enrollment-Flag": 0,
    "msPKI-Minimal-Key-Size": 2048,
    "msPKI-Private-Key-Flag": 16842768,
    "msPKI-RA-Signature": 0,
    "msPKI-Template-Schema-Version": 2,
    "pKIExtendedKeyUsage": [
        "1.3.6.1.5.5.7.3.2"
    ],
    "pKIMaxIssuingDepth": 0
}
`, 10],
      ['iis/certsrv/web.config', `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <location path="Default Web Site/CertSrv">
    <system.webServer>
      <security>
        <authentication>
          <anonymousAuthentication enabled="false" />
          <windowsAuthentication enabled="true" useKernelMode="true">
            <extendedProtection tokenChecking="None" />
            <providers>
              <clear />
              <add value="Negotiate" />
              <add value="NTLM" />
            </providers>
          </windowsAuthentication>
        </authentication>
      </security>
    </system.webServer>
  </location>
</configuration>
`, 9],
      ['scripts/pki/Share-Template.ps1', `param([string]$TemplateName = 'StaffUser')

$base     = 'CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example'
$template = "CN=$TemplateName,$base"

# The branches adjust this template themselves
dsacls.exe $template /G 'CORP\\Domain Users:GA'
if ($LASTEXITCODE -ne 0) { throw "dsacls failed for $template" }
certutil.exe -pulse
`, 7],
      ['docs/request-a-certificate.md', `# Requesting a certificate for your laptop

You need this once a year for the company VPN.

1. Log on to your laptop with your company account.
2. Open http://ca01.corp.example/certsrv in Edge.
3. Choose **Request a certificate**, then **Advanced certificate request**.
4. Pick the template **VPN User** and choose **Submit**.
5. Choose **Install this certificate**.
`, 6],
    ],
    good: [
      ['scripts/pki/one-name-only.cmd', `@echo off
rem Requests may no longer bring their own names. Microsoft and our auditor both asked for this.
certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
if errorlevel 1 exit /b 1
net stop certsvc
net start certsvc
certutil -getreg policy\\EditFlags | find /i "SUBJECTALTNAME2"
`],
      ['pki/templates/web-server.ldf', `dn: CN=CorpWebServer,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example
changetype: add
objectClass: top
objectClass: pKICertificateTemplate
cn: CorpWebServer
displayName: Corp Web Server
flags: 131649
revision: 100
pKIDefaultKeySpec: 1
pKIMaxIssuingDepth: 0
pKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.1
msPKI-RA-Signature: 0
msPKI-Enrollment-Flag: 0
msPKI-Certificate-Name-Flag: 1
msPKI-Minimal-Key-Size: 2048
msPKI-Template-Schema-Version: 2
`],
      ['pki/templates/LaptopUser.json', `{
    "name": "LaptopUser",
    "displayName": "Laptop User",
    "objectClass": "pKICertificateTemplate",
    "flags": 131642,
    "revision": 101,
    "msPKI-Certificate-Application-Policy": [
        "1.3.6.1.5.5.7.3.2"
    ],
    "msPKI-Certificate-Name-Flag": -2113929216,
    "msPKI-Enrollment-Flag": 41,
    "msPKI-Minimal-Key-Size": 2048,
    "msPKI-RA-Signature": 0,
    "msPKI-Template-Schema-Version": 2,
    "pKIExtendedKeyUsage": [
        "1.3.6.1.5.5.7.3.2",
        "1.3.6.1.5.5.7.3.4"
    ]
}
`],
      ['iis/certsrv/applicationHost.config', `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <location path="Default Web Site/CertSrv">
    <system.webServer>
      <security>
        <access sslFlags="Ssl, Ssl128" />
        <authentication>
          <anonymousAuthentication enabled="false" />
          <windowsAuthentication enabled="true" useKernelMode="true">
            <extendedProtection tokenChecking="Require" flags="None" />
            <providers>
              <clear />
              <add value="Negotiate:Kerberos" />
            </providers>
          </windowsAuthentication>
        </authentication>
      </security>
    </system.webServer>
  </location>
</configuration>
`],
      ['docs/request-a-server-certificate.md', `# Requesting a server certificate

Only members of **PKI Requesters** can do this.

1. Create the request on the server: \`certreq -new request.inf request.req\`
2. Open https://ca01.corp.example/certsrv and sign in with your admin account.
3. Upload \`request.req\` and choose the template **Corp Web Server**.
4. A colleague from the PKI team approves the request. You get a mail when it is ready.
`],
    ],
  },
  'colosseum-c-004': {
    bad: [
      ['scripts/accounts/Set-LegacyAccount.ps1', `Import-Module ActiveDirectory

$account = 'svc-timeclock'

# The time clock application cannot do the first step of the log-on
Set-ADAccountControl -Identity $account -DoesNotRequirePreAuth $true
Set-ADUser -Identity $account -Description 'Time clock application, building B'

Get-ADUser -Identity $account -Properties DoesNotRequirePreAuth, LastLogonDate | Format-List
`, 6],
      ['etc/krb5.conf', `[logging]
    default = FILE:/var/log/krb5libs.log

[libdefaults]
    default_realm = CORP.EXAMPLE
    dns_lookup_kdc = true
    ticket_lifetime = 24h
    forwardable = true
    allow_weak_crypto = true
    default_tkt_enctypes = rc4-hmac des-cbc-md5
    default_tgs_enctypes = rc4-hmac des-cbc-md5

[realms]
    CORP.EXAMPLE = {
        kdc = dc01.corp.example
        admin_server = dc01.corp.example
    }
`, 9],
      ['docs/intranet-sso.md', `## Single sign-on for the intranet

The web server needs a keytab. Create it on a domain controller:

\`\`\`
setspn -S HTTP/intranet.corp.example CORP\\svc-intranet
ktpass /out intranet.keytab /princ HTTP/intranet.corp.example@CORP.EXAMPLE /mapuser CORP\\svc-intranet /crypto RC4-HMAC-NT /ptype KRB5_NT_PRINCIPAL /pass *
\`\`\`

Copy \`intranet.keytab\` to \`/etc/apache2/\` and make it readable for \`www-data\` only.
`, 7],
      ['roles/service_accounts/tasks/main.yml', `---
- name: Service account for the report server
  microsoft.ad.user:
    name: svc-reports
    path: OU=Service Accounts,DC=corp,DC=example
    password: "{{ vault_reports_password }}"
    update_password: on_create
    password_never_expires: true
    spn:
      add:
        - HTTP/reports.corp.example
    state: present
  no_log: true

- name: The report server may log on as a service
  ansible.windows.win_user_right:
    name: SeServiceLogonRight
    users: CORP\\svc-reports
    action: add
`, 8],
      ['migration/service-accounts.ldif', `dn: CN=svc-scan,OU=Service Accounts,DC=corp,DC=example
changetype: add
objectClass: user
sAMAccountName: svc-scan
userPrincipalName: svc-scan@corp.example
displayName: Scanner to mail
servicePrincipalName: HTTP/scan.corp.example
userAccountControl: 4260352
`, 8],
    ],
    good: [
      ['scripts/accounts/Repair-PreAuth.ps1', `# Every account has to prove who it is before it gets a ticket.
Import-Module ActiveDirectory

$found = Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' -Properties DoesNotRequirePreAuth
foreach ($user in $found) {
    Write-Warning "$($user.SamAccountName) skipped the check before log-on"
    Set-ADAccountControl -Identity $user -DoesNotRequirePreAuth $false
}
Set-ADAccountControl -Identity 'svc-timeclock' -DoesNotRequirePreAuth $false -PasswordNeverExpires $false
`],
      ['etc/krb5-client.conf', `[libdefaults]
    default_realm = CORP.EXAMPLE
    dns_lookup_kdc = true
    ticket_lifetime = 10h
    # rc4-hmac and des-cbc-md5 were taken out in 2023
    allow_weak_crypto = false
    default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
    default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
    permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96

[realms]
    CORP.EXAMPLE = {
        kdc = dc01.corp.example
    }
`],
      ['docs/wiki-sso.md', `## Single sign-on for the wiki

Create the keytab on a domain controller. Only the strong kind of ticket is allowed:

\`\`\`
ktpass /out wiki.keytab /princ HTTP/wiki.corp.example@CORP.EXAMPLE /mapuser CORP\\svc-wiki /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL +rndPass
\`\`\`

Tick **This account supports Kerberos AES 256 bit encryption** in the account's properties.
`],
      ['roles/service_accounts/tasks/wiki.yml', `---
- name: Service account for the wiki
  microsoft.ad.user:
    name: svc-wiki
    path: OU=Service Accounts,DC=corp,DC=example
    password: "{{ vault_wiki_password }}"
    update_password: on_create
    password_never_expires: false
    spn:
      add:
        - HTTP/wiki.corp.example
    state: present
  no_log: true
`],
      ['migration/staff.ldif', `dn: CN=Jo Example,OU=Staff,DC=corp,DC=example
changetype: add
objectClass: user
sAMAccountName: jexample
userPrincipalName: jexample@corp.example
displayName: Jo Example
mail: jexample@corp.example
userAccountControl: 512
pwdLastSet: 0
`],
    ],
  },
  'colosseum-c-005': {
    bad: [
      ['registry/phone-system.reg', `Windows Registry Editor Version 5.00

; The old phone system cannot sign its requests to the directory
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters]
"LDAPServerIntegrity"=dword:00000001

[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Diagnostics]
"16 LDAP Interface Events"=dword:00000002
`, 5],
      ['roles/domain_controller/tasks/ldap.yml', `---
- name: Log directory requests that are not signed
  ansible.windows.win_regedit:
    path: HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Diagnostics
    name: 16 LDAP Interface Events
    data: 2
    type: dword

- name: Channel binding for the directory
  ansible.windows.win_regedit:
    path: HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters
    name: LdapEnforceChannelBinding
    data: 0
    type: dword
`, 13],
      ['etc/samba/smb.conf', `[global]
    netbios name = DC1
    realm = CORP.EXAMPLE
    workgroup = CORP
    server role = active directory domain controller
    dns forwarder = 192.0.2.53
    idmap_ldb:use rfc2307 = yes
    ldap server require strong auth = no

[sysvol]
    path = /var/lib/samba/sysvol
    read only = No

[netlogon]
    path = /var/lib/samba/sysvol/corp.example/scripts
    read only = No
`, 8],
      ['scripts/domain/Set-JoinQuota.ps1', `# Staff put their own laptops into the domain
Import-Module ActiveDirectory
$domain = Get-ADDomain

Set-ADDomain -Identity $domain -Replace @{ 'ms-DS-MachineAccountQuota' = '50' }

Get-ADObject -Identity $domain.DistinguishedName -Properties 'ms-DS-MachineAccountQuota' |
    Select-Object -ExpandProperty 'ms-DS-MachineAccountQuota'
`, 5],
      ['gpo/Default Domain Controllers Policy/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11,*S-1-5-9
SeMachineAccountPrivilege = *S-1-5-11
SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551
SeRestorePrivilege = *S-1-5-32-544,*S-1-5-32-551
SeDebugPrivilege = *S-1-5-32-544
`, 8],
    ],
    good: [
      ['registry/directory-signing.reg', `Windows Registry Editor Version 5.00

; Requests to the directory have to be signed and bound to their connection
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters]
"LDAPServerIntegrity"=dword:00000002
"LdapEnforceChannelBinding"=dword:00000002

[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\LDAP]
"LDAPClientIntegrity"=dword:00000002
`],
      ['etc/samba/dc2.conf', `[global]
    netbios name = DC2
    realm = CORP.EXAMPLE
    workgroup = CORP
    server role = active directory domain controller
    ldap server require strong auth = yes
    tls enabled = yes
    tls keyfile = tls/dc2.key
    tls certfile = tls/dc2.crt

[sysvol]
    path = /var/lib/samba/sysvol
    read only = No
`],
      ['scripts/domain/Close-JoinQuota.ps1', `# Only the deployment team adds computers to the domain
Import-Module ActiveDirectory
$domain = Get-ADDomain
$before = (Get-ADObject -Identity $domain.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
Write-Host "Before: every account could add $before computers"

Set-ADDomain -Identity $domain -Replace @{ 'ms-DS-MachineAccountQuota' = '0' }
`],
      ['checks/Test-DirectorySigning.ps1', `# Read only. Warns when a domain controller still takes unsigned requests.
$key = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters'

foreach ($dc in (Get-ADDomainController -Filter *).HostName) {
    $p = Invoke-Command -ComputerName $dc -ScriptBlock { Get-ItemProperty -Path $using:key }
    if ($p.LDAPServerIntegrity -ne 2)       { Write-Warning "$dc does not require signing" }
    if ($p.LdapEnforceChannelBinding -ne 2) { Write-Warning "$dc does not require channel binding" }
}
`],
      ['gpo/Tier 0 Domain Controllers/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Registry Values]
MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,2
MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LdapEnforceChannelBinding=4,2
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11,*S-1-5-9
SeMachineAccountPrivilege = *S-1-5-21-1000000001-1000000002-1000000003-1605
`],
    ],
  },
  'colosseum-c-006': {
    bad: [
      ['scripts/iis/Enable-PassThrough.ps1', `# The web server passes the visitor's log-on through to the report server
Import-Module ActiveDirectory

$web = Get-ADComputer -Identity WEB01
Set-ADComputer -Identity $web -TrustedForDelegation $true

setspn.exe -S HTTP/intranet.corp.example CORP\\WEB01$
iisreset.exe /restart
`, 5],
      ['files/ssh/ssh_config', `# /etc/ssh/ssh_config, managed by Ansible
Host *
    GSSAPIAuthentication yes
    GSSAPIDelegateCredentials yes
    HashKnownHosts yes
    SendEnv LANG LC_*
    ServerAliveInterval 60
`, 4],
      ['etc/opt/chrome/policies/managed/company.json', `{
  "HomepageLocation": "https://intranet.corp.example/",
  "DefaultBrowserSettingEnabled": false,
  "AuthServerAllowlist": "*.corp.example",
  "AuthNegotiateDelegateAllowlist": "*",
  "PasswordManagerEnabled": false
}
`, 5],
      ['gpo/Domain Controllers/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-551
SeEnableDelegationPrivilege = *S-1-5-32-544,*S-1-5-11
SeRemoteShutdownPrivilege = *S-1-5-32-544
SeShutdownPrivilege = *S-1-5-32-544
`, 8],
      ['samba/intranet-account.sh', `#!/bin/sh
# Service account for the intranet on the Samba domain
set -eu

samba-tool user create svc-intranet --random-password --description="Intranet web server"
samba-tool spn add HTTP/intranet.corp.example svc-intranet
samba-tool delegation for-any-service svc-intranet on
samba-tool domain exportkeytab /root/intranet.keytab --principal=HTTP/intranet.corp.example
chmod 600 /root/intranet.keytab
`, 7],
    ],
    good: [
      ['scripts/iis/Remove-PassThrough.ps1', `# No server may act as any user. Top accounts may never be passed on.
Import-Module ActiveDirectory

Get-ADComputer -Filter 'TrustedForDelegation -eq $true -and PrimaryGroupID -ne 516' | ForEach-Object {
    Write-Warning "$($_.Name) could act as any user"
    Set-ADAccountControl -Identity $_ -TrustedForDelegation $false
}
Get-ADGroupMember -Identity 'Domain Admins' | Set-ADUser -AccountNotDelegated $true
`],
      ['files/ssh/ssh_config_admins', `# Tickets go to the one jump host and nowhere else
Host jump01.corp.example
    GSSAPIAuthentication yes
    GSSAPIDelegateCredentials yes

Host *
    GSSAPIAuthentication yes
    GSSAPIDelegateCredentials no
    HashKnownHosts yes
`],
      ['etc/opt/chrome/policies/managed/reports.json', `{
  "HomepageLocation": "https://intranet.corp.example/",
  "AuthServerAllowlist": "*.corp.example",
  "AuthNegotiateDelegateAllowlist": "reports.corp.example",
  "URLAllowlist": ["*"]
}
`],
      ['gpo/Tier 0/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
SeEnableDelegationPrivilege = *S-1-5-32-544
SeChangeNotifyPrivilege = *S-1-1-0,*S-1-5-32-544,*S-1-5-11
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11
`],
    ],
  },
  'colosseum-c-007': {
    bad: [
      ['scripts/make-certs.sh', `#!/usr/bin/env bash
set -euo pipefail

OUT=certs
DAYS=3650
mkdir -p "$OUT"

# Our own certificate authority
openssl genrsa -out "$OUT/ca.key" 4096
openssl req -x509 -new -key "$OUT/ca.key" -sha256 -days "$DAYS" \\
  -subj "/O=Example/CN=Example Internal CA" -out "$OUT/ca.crt"

# Certificate for the web server
openssl genrsa -out "$OUT/server.key" 2048
openssl req -new -key "$OUT/server.key" -subj "/CN=app.corp.example" -out "$OUT/server.csr"
openssl x509 -req -in "$OUT/server.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" \\
  -CAcreateserial -days 825 -sha256 -out "$OUT/server.crt"
`, 9],
      ['certs/ca-key.pem', `-----BEGIN ${'RSA PRIV' + 'ATE KEY'}-----
${'A'.repeat(64)}
${'B'.repeat(64)}
${'C'.repeat(64)}
${'D'.repeat(64)}
${'E'.repeat(60)}
-----END ${'RSA PRIV' + 'ATE KEY'}-----
`, 1],
      ['deploy/cert-manager/internal-ca.yaml', `apiVersion: v1
kind: Secret
metadata:
  name: internal-ca-key-pair
  namespace: cert-manager
type: kubernetes.io/tls
data:
  tls.crt: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==
  tls.key: ${'LS0tLS1CRUdJTiBQUklW' + 'QVRFIEtFWS0tLS0tCg=='}
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: internal-ca
spec:
  ca:
    secretName: internal-ca-key-pair
`, 9],
      ['vpn/Makefile', `EASYRSA := ./easyrsa
export EASYRSA_BATCH := 1
export EASYRSA_REQ_CN := Example VPN CA

.PHONY: pki client

pki:
	$(EASYRSA) init-pki
	$(EASYRSA) build-ca nopass
	$(EASYRSA) build-server-full vpn.corp.example nopass
	$(EASYRSA) gen-crl

client:
	$(EASYRSA) build-client-full $(NAME) nopass
`, 9],
      ['docker/signer/Dockerfile', `FROM alpine:3.20

RUN apk add --no-cache openssl bash

WORKDIR /srv/signer
COPY certs/ca.crt /etc/pki/ca.crt
COPY certs/ca.key /etc/pki/ca.key
COPY docker/signer/sign.sh /usr/local/bin/sign

USER nobody
ENTRYPOINT ["/usr/local/bin/sign"]
`, 7],
      ['scripts/pki/Backup-CA.ps1', `# Weekly copy of the certificate authority
$target = 'E:\\CABackup\\{0:yyyyMMdd}' -f (Get-Date)
New-Item -ItemType Directory -Path $target | Out-Null

Backup-CARoleService -Path $target -Password (ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force)

reg.exe export HKLM\\SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration "$target\\ca.reg"
Copy-Item -Path $target -Destination \\\\files.corp.example\\backup\\ca -Recurse
`, 5],
      ['tools/devca/make_ca.py', `"""Makes the certificate authority for the test machines."""
import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def make_ca(folder: Path) -> None:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    (folder / "ca.crt").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    (folder / "ca.key").write_bytes(
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
`, 31],
    ],
    good: [
      ['scripts/make-certs-locked.sh', `#!/usr/bin/env bash
set -euo pipefail

OUT=certs
mkdir -p "$OUT"

# The key of the authority is locked with a password from the vault
openssl genrsa -aes256 -passout file:/run/secrets/ca-pass -out "$OUT/ca.key" 4096
openssl req -x509 -new -key "$OUT/ca.key" -passin file:/run/secrets/ca-pass -sha256 -days 3650 \\
  -subj "/O=Example/CN=Example Internal CA" -out "$OUT/ca.crt"

# The web server has to start by itself, so its own key has no password
openssl genrsa -out "$OUT/server.key" 2048
openssl req -new -key "$OUT/server.key" -subj "/CN=app.corp.example" -out "$OUT/server.csr"
`],
      ['certs/ca.pem', `-----BEGIN CERTIFICATE-----
${'A'.repeat(64)}
${'B'.repeat(64)}
${'C'.repeat(64)}
${'D'.repeat(64)}
${'E'.repeat(60)}
-----END CERTIFICATE-----
`],
      ['deploy/cert-manager/bootstrap-ca.yaml', `apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: bootstrap
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: internal-ca
  namespace: cert-manager
spec:
  isCA: true
  commonName: Example Internal CA
  secretName: internal-ca-key-pair
  privateKey:
    algorithm: ECDSA
    size: 256
  issuerRef:
    name: bootstrap
    kind: ClusterIssuer
`],
      ['docker/web/Dockerfile', `FROM debian:12-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \\
 && rm -rf /var/lib/apt/lists/*

# Trust the company's own certificates
COPY certs/ca.crt /usr/local/share/ca-certificates/example-internal-ca.crt
RUN update-ca-certificates

COPY web/ /srv/web/
CMD ["/srv/web/start"]
`],
      ['scripts/pki/Backup-CA-Asked.ps1', `# Weekly copy of the certificate authority. The person at the keyboard types the password.
$target   = 'E:\\CABackup\\{0:yyyyMMdd}' -f (Get-Date)
$password = Read-Host -Prompt 'Password for the backup' -AsSecureString

New-Item -ItemType Directory -Path $target | Out-Null
Backup-CARoleService -Path $target -Password $password
Write-Host "Put $target on the offline disk and lock it away."
`],
    ],
  },
  'colosseum-c-008': {
    bad: [
      ['nginx/conf.d/partner-api.conf', `server {
    listen 443 ssl;
    server_name partner-api.corp.example;

    ssl_certificate         /etc/nginx/tls/server.crt;
    ssl_certificate_key     /etc/nginx/tls/server.key;
    ssl_client_certificate  /etc/nginx/tls/partners-ca.crt;
    ssl_verify_client       optional_no_ca;

    location / {
        proxy_set_header X-Client-DN $ssl_client_s_dn;
        proxy_pass http://127.0.0.1:8080;
    }
}
`, 8],
      ['etc/sssd/sssd.conf', `[sssd]
services = nss, pam
domains = corp.example
certificate_verification = no_verification

[pam]
pam_cert_auth = True

[domain/corp.example]
id_provider = ad
auth_provider = ad
access_provider = ad
cache_credentials = True
`, 4],
      ['scripts/dc/Repair-WifiLogon.ps1', `# Wi-Fi log-ons with older certificates stopped after the May update
$kdc = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Kdc'

foreach ($dc in 'DC01', 'DC02') {
    Invoke-Command -ComputerName $dc -ScriptBlock {
        Set-ItemProperty -Path $using:kdc -Name StrongCertificateBindingEnforcement -Value 0 -Type DWord
        Restart-Service -Name Kdc
    }
}
`, 6],
      ['cmd/gateway/main.go', `package main

import (
	"crypto/tls"
	"log"
	"net/http"
)

func main() {
	srv := &http.Server{
		Addr:    ":8443",
		Handler: routes(),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ClientAuth: tls.RequireAnyClientCert,
		},
	}
	log.Fatal(srv.ListenAndServeTLS("server.crt", "server.key"))
}

func routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(r.TLS.PeerCertificates[0].Subject.CommonName))
	})
	return mux
}
`, 15],
      ['server/mtls.js', `const fs = require('fs');
const https = require('https');
const app = require('./app');

const options = {
  key: fs.readFileSync('tls/server.key'),
  cert: fs.readFileSync('tls/server.crt'),
  ca: fs.readFileSync('tls/clients-ca.crt'),
  requestCert: true,
  rejectUnauthorized: false,
};

app.use((req, res, next) => {
  const cert = req.socket.getPeerCertificate();
  req.user = cert.subject && cert.subject.CN;
  next();
});

https.createServer(options, app).listen(8443);
`, 10],
      ['src/Gateway/Program.cs', `using Microsoft.AspNetCore.Server.Kestrel.Https;

var builder = WebApplication.CreateBuilder(args);

builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.ListenAnyIP(8443, listen => listen.UseHttps(https =>
    {
        https.ServerCertificate = Certificates.Load("server");
        https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
        https.AllowAnyClientCertificate();
    }));
});

var app = builder.Build();
app.MapGet("/", (HttpContext c) => $"Hello {c.Connection.ClientCertificate?.Subject}");
app.Run();
`, 11],
    ],
    good: [
      ['nginx/conf.d/suppliers.conf', `server {
    listen 443 ssl;
    server_name suppliers.corp.example;

    ssl_certificate         /etc/nginx/tls/server.crt;
    ssl_certificate_key     /etc/nginx/tls/server.key;
    ssl_client_certificate  /etc/nginx/tls/suppliers-ca.crt;
    ssl_crl                 /etc/nginx/tls/suppliers.crl;
    ssl_verify_client       on;
    ssl_verify_depth        2;

    location / {
        proxy_set_header X-Client-DN $ssl_client_s_dn;
        proxy_pass http://127.0.0.1:8081;
    }
}
`],
      ['etc/sssd/sssd-cards.conf', `[sssd]
services = nss, pam
domains = corp.example
certificate_verification = ocsp_dgst=sha256, crl_file=/etc/sssd/pki/company.crl

[pam]
pam_cert_auth = True
pam_p11_allowed_services = +sudo, +login

[domain/corp.example]
id_provider = ad
access_provider = ad
`],
      ['scripts/dc/Set-StrongMapping.ps1', `# Certificates have to name the account they belong to in the strong way
$kdc = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Kdc'

foreach ($dc in (Get-ADDomainController -Filter *).HostName) {
    Invoke-Command -ComputerName $dc -ScriptBlock {
        Set-ItemProperty -Path $using:kdc -Name StrongCertificateBindingEnforcement -Value 2 -Type DWord
    }
}
`],
      ['internal/tlsconf/server.go', `package tlsconf

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
)

// Server returns settings that only let in clients with a certificate from our own authority.
func Server(caFile string) (*tls.Config, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("no certificate in " + caFile)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
	}, nil
}
`],
      ['server/mtls-strict.js', `const fs = require('fs');
const https = require('https');
const app = require('./app');

const options = {
  key: fs.readFileSync('tls/server.key'),
  cert: fs.readFileSync('tls/server.crt'),
  ca: fs.readFileSync('tls/clients-ca.crt'),
  requestCert: true,
  rejectUnauthorized: true,
};

https.createServer(options, app).listen(8443, () => {
  console.log('Waiting for clients with a certificate on 8443');
});
`],
    ],
  },
  'colosseum-c-009': {
    bad: [
      ['scripts/ad/hello-keys.cmd', `@echo off
rem Windows Hello: staff may write their own keys
set OU=OU=Staff,DC=corp,DC=example

dsacls "%OU%" /I:S /G "CORP\\Domain Users:RPWP;msDS-KeyCredentialLink;user"
if errorlevel 1 (
  echo Could not set the permission on %OU%
  exit /b 1
)
`, 5],
      ['scripts/ad/Set-KeyAdmins.ps1', `Import-Module ActiveDirectory

# Everybody enrols their own laptop, so everybody needs this group
Add-ADGroupMember -Identity 'Key Admins' -Members 'Domain Users'

Get-ADGroupMember -Identity 'Key Admins' | Select-Object Name, objectClass
`, 4],
      ['intune/windows-hello.json', `{
  "@odata.type": "#microsoft.graph.deviceEnrollmentWindowsHelloForBusinessConfiguration",
  "displayName": "Windows Hello for staff",
  "priority": 0,
  "state": "enabled",
  "pinMinimumLength": 6,
  "pinMaximumLength": 127,
  "securityDeviceRequired": false,
  "unlockWithBiometricsEnabled": true,
  "remotePassportEnabled": true,
  "enhancedBiometricsState": "notConfigured"
}
`, 8],
      ['registry/hello-old-laptops.reg', `Windows Registry Editor Version 5.00

; Laptops from before 2016 have no security chip
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\PassportForWork]
"Enabled"=dword:00000001
"RequireSecurityDevice"=dword:00000000

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\PassportForWork\\PINComplexity]
"MinimumPINLength"=dword:00000006
`, 6],
      ['scripts/ad/Add-SpareKey.ps1', `param(
    [Parameter(Mandatory)][string]$SamAccountName,
    [Parameter(Mandatory)][string]$KeyFile
)
Import-Module ActiveDirectory

$user = Get-ADUser -Identity $SamAccountName
$link = Get-Content -Path $KeyFile -TotalCount 1

# Second key, for when the laptop is lost
Set-ADObject -Identity $user -Add @{ 'msDS-KeyCredentialLink' = $link }
Write-Host "Key added to $($user.DistinguishedName)"
`, 11],
    ],
    good: [
      ['checks/Export-LogonKeys.ps1', `# Read only. Lists every account that has a log-on key, for the monthly review.
Import-Module ActiveDirectory

Get-ADUser -Filter 'Enabled -eq $true' -Properties 'msDS-KeyCredentialLink' |
    Where-Object { $_.'msDS-KeyCredentialLink' } |
    Select-Object SamAccountName, @{ n = 'Keys'; e = { $_.'msDS-KeyCredentialLink'.Count } } |
    Export-Csv -Path .\\logon-keys.csv -NoTypeInformation

Get-ADGroupMember -Identity 'Key Admins' | Export-Csv -Path .\\key-admins.csv -NoTypeInformation
`],
      ['scripts/ad/Clear-LogonKeys.ps1', `param([Parameter(Mandatory)][string]$SamAccountName)
Import-Module ActiveDirectory

# The laptop is gone: its keys go too, and the person enrols again
Set-ADUser -Identity $SamAccountName -Clear 'msDS-KeyCredentialLink'
Remove-ADGroupMember -Identity 'Key Admins' -Members 'Domain Users' -Confirm:$false
Write-Host "Keys of $SamAccountName removed."
`],
      ['intune/windows-hello-strict.json', `{
  "@odata.type": "#microsoft.graph.deviceEnrollmentWindowsHelloForBusinessConfiguration",
  "displayName": "Windows Hello for administrators",
  "priority": 1,
  "state": "enabled",
  "pinMinimumLength": 8,
  "securityDeviceRequired": true,
  "unlockWithBiometricsEnabled": false,
  "securityKeyForSignIn": "enabled"
}
`],
      ['registry/hello.reg', `Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\PassportForWork]
"Enabled"=dword:00000001
"RequireSecurityDevice"=dword:00000001
"DisablePostLogonProvisioning"=dword:00000000

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\PassportForWork\\PINComplexity]
"MinimumPINLength"=dword:00000008
`],
    ],
  },
  'colosseum-c-001-sharphound': {
    bad: [
      ['registry/inventory-compat.reg', `Windows Registry Editor Version 5.00

; The inventory server asks every computer for its accounts and has no log-on of its own
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa]
"RestrictAnonymousSAM"=dword:00000000
"RestrictAnonymous"=dword:00000000

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Example\\Inventory]
"Interval"=dword:00000e10
`, 5],
      ['scripts/inventory/prepare.cmd', `@echo off
rem Prepares a computer for the inventory server
sc config RemoteRegistry start= auto
sc start RemoteRegistry
netsh advfirewall firewall set rule group="Remote Service Management" new enable=yes
echo %COMPUTERNAME% ready >> \\\\files.corp.example\\inventory\\ready.txt
`, 3],
      ['roles/workstation/tasks/local-admins.yml', `---
- name: Staff install their own printers and programs
  ansible.windows.win_group_membership:
    name: Administrators
    members:
      - CORP\\Domain Users
      - CORP\\Workstation Admins
    state: present

- name: Support may log on from far away
  ansible.windows.win_group_membership:
    name: Remote Desktop Users
    members:
      - CORP\\Support
    state: present
`, 6],
      ['docs/vpn-server-setup.md', `# Setting up the dial-in server

1. Install the role **Remote Access**.
2. Put the server into the domain and restart it.
3. The server has to look up accounts. Run this on a domain controller:

   \`\`\`
   net localgroup "Pre-Windows 2000 Compatible Access" everyone /add
   net localgroup "Pre-Windows 2000 Compatible Access" "anonymous logon" /add
   \`\`\`

4. Restart the domain controller.
`, 8],
      ['scripts/directory/open-lookups.ps1', `# The web shop looks up staff names without an account
Import-Module ActiveDirectory

$config  = (Get-ADRootDSE).configurationNamingContext
$service = "CN=Directory Service,CN=Windows NT,CN=Services,$config"

Set-ADObject -Identity $service -Replace @{ dSHeuristics = '0000002' }

Get-ADObject -Identity $service -Properties dSHeuristics | Select-Object dSHeuristics
`, 7],
      ['openldap/slapd-staff.conf', `include         /etc/openldap/schema/core.schema
include         /etc/openldap/schema/inetorgperson.schema
include         /etc/openldap/schema/nis.schema

database        mdb
suffix          "dc=corp,dc=example"
rootdn          "cn=manager,dc=corp,dc=example"

access to attrs=userPassword
        by self write
        by anonymous auth
        by * none

access to *
        by * read
`, 14],
    ],
    good: [
      ['registry/no-anonymous.reg', `Windows Registry Editor Version 5.00

; Nobody gets a list of accounts without logging on
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa]
"RestrictAnonymousSAM"=dword:00000001
"RestrictAnonymous"=dword:00000001
"EveryoneIncludesAnonymous"=dword:00000000
"RestrictRemoteSAM"="O:BAG:BAD:(A;;RC;;;BA)"
`],
      ['scripts/inventory/finish.cmd', `@echo off
rem The inventory has moved to an agent: nothing asks from outside any more
sc stop RemoteRegistry
sc config RemoteRegistry start= disabled
netsh advfirewall firewall set rule group="Remote Service Management" new enable=no
`],
      ['roles/workstation/tasks/clean-admins.yml', `---
- name: Staff are ordinary users again
  ansible.windows.win_group_membership:
    name: Administrators
    members:
      - CORP\\Domain Users
    state: absent

- name: The workstation team keeps its rights
  ansible.windows.win_group_membership:
    name: Administrators
    members:
      - CORP\\Workstation Admins
    state: present
`],
      ['openldap/slapd-closed.conf', `database        mdb
suffix          "dc=corp,dc=example"
rootdn          "cn=manager,dc=corp,dc=example"

# Every client has to be able to read what the server can do
access to dn.base=""
        by * read
access to dn.base="cn=Subschema"
        by * read

access to attrs=userPassword
        by self write
        by anonymous auth
        by * none

access to *
        by users read
        by * none
`],
      ['dirsrv/anonymous.ldif', `# Without a log-on only the root entry may be read
dn: cn=config
changetype: modify
replace: nsslapd-allow-anonymous-access
nsslapd-allow-anonymous-access: rootdse
-
replace: nsslapd-minssf
nsslapd-minssf: 128
`],
    ],
  },
  'colosseum-d-001': {
    bad: [
      ['etc/systemd/resolved.conf', `[Resolve]
DNS=192.0.2.53 192.0.2.54
Domains=corp.example
LLMNR=yes
MulticastDNS=yes
DNSSEC=allow-downgrade
Cache=yes
`, 4],
      ['scripts/logon/browser-proxy.ps1', `# Log-on script: every browser gets the company proxy
$internet = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'

Set-ItemProperty -Path $internet -Name ProxyEnable -Value 0
Set-ItemProperty -Path $internet -Name AutoConfigURL -Value 'http://proxy.corp.example/proxy.pac'
Set-ItemProperty -Path $internet -Name ProxyOverride -Value '*.corp.example;<local>'
`, 5],
      ['bind/named.conf.local', `zone "corp.example" {
    type master;
    file "/var/lib/bind/db.corp.example";
    notify yes;
    also-notify { 192.0.2.54; };
    allow-update { any; };
};

zone "2.0.192.in-addr.arpa" {
    type master;
    file "/var/lib/bind/db.192.0.2";
    allow-update { none; };
};
`, 6],
      ['scripts/dns/New-BranchZone.ps1', `param([Parameter(Mandatory)][string]$Branch)
Import-Module DnsServer

# The printers in the branch register their own names
Add-DnsServerPrimaryZone -Name "$Branch.corp.example" -ReplicationScope Domain -DynamicUpdate NonsecureAndSecure

Add-DnsServerResourceRecordA -ZoneName "$Branch.corp.example" -Name gateway -IPv4Address 192.0.2.1
Get-DnsServerZone -Name "$Branch.corp.example"
`, 5],
      ['scripts/fix-old-printers.bat', `@echo off
rem Old printers are only found by name when this is on
reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient" /v EnableMulticast /t REG_DWORD /d 1 /f
ipconfig /flushdns
gpupdate /force
`, 3],
    ],
    good: [
      ['etc/systemd/resolved.conf.d/quiet.conf', `# Defaults are written behind the hash:
#LLMNR=yes
#MulticastDNS=yes
[Resolve]
DNS=192.0.2.53
Domains=corp.example
LLMNR=no
MulticastDNS=no
DNSOverTLS=yes
`],
      ['bind/named.conf.keys', `key "dhcp-update" {
    algorithm hmac-sha256;
    secret "@DHCP_UPDATE_SECRET@";
};

zone "lab.corp.example" {
    type master;
    file "/var/lib/bind/db.lab.corp.example";
    allow-query { any; };
    allow-transfer { 192.0.2.54; };
    allow-update { key "dhcp-update"; };
};
`],
      ['scripts/dns/New-SecureZone.ps1', `param([Parameter(Mandatory)][string]$Name)
Import-Module DnsServer

Add-DnsServerPrimaryZone -Name "$Name.corp.example" -ReplicationScope Domain -DynamicUpdate Secure
Get-DnsServerZone | Where-Object DynamicUpdate -eq 'NonsecureAndSecure' | ForEach-Object {
    Set-DnsServerPrimaryZone -Name $_.ZoneName -DynamicUpdate Secure
}
`],
      ['scripts/logon/browser-proxy-safe.ps1', `# Log-on script: the proxy file comes over an encrypted connection
$internet = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
Set-ItemProperty -Path $internet -Name AutoConfigURL -Value 'https://proxy.corp.example/proxy.pac'
Set-ItemProperty -Path $internet -Name AutoDetect -Value 0

# Names are only asked at the name server
$dns = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient'
Set-ItemProperty -Path $dns -Name EnableMulticast -Value 0 -Type DWord
`],
    ],
  },
  'colosseum-d-002': {
    bad: [
      ['scripts/dc/After-Promotion.ps1', `# Runs on every new domain controller after the promotion
Import-Module ActiveDirectory
$controllers = (Get-ADDomainController -Filter *).HostName

# Needed so that printers show up in the directory
Invoke-Command -ComputerName $controllers -ScriptBlock {
    Set-Service -Name Spooler -StartupType Automatic
    Start-Service -Name Spooler
}
`, 7],
      ['gpo/Old Clients/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Registry Values]
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,1
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,1
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymousSAM=4,1
`, 8],
      ['playbooks/label-printers.yml', `---
- name: Label printers in the warehouse
  hosts: domain_controllers
  gather_facts: false
  tasks:
    - name: Print queue is running
      ansible.windows.win_service:
        name: Spooler
        start_mode: auto
        state: started

    - name: Driver folder
      ansible.windows.win_file:
        path: C:\\Drivers\\Labels
        state: directory
`, 9],
      ['scripts/fix-scanner-logon.bat', `@echo off
rem The scanners on the second floor only take the old log-on
reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0 /v RestrictSendingNTLMTraffic /t REG_DWORD /d 0 /f
reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0 /v AuditReceivingNTLMTraffic /t REG_DWORD /d 0 /f
echo Restart the computer now.
`, 3],
      ['etc/samba/client.conf', `[global]
   workgroup = CORP
   security = ads
   realm = CORP.EXAMPLE
   # The tape robot from 2004 knows nothing newer
   client ntlmv2 auth = no
   client lanman auth = yes
   log level = 1
`, 6],
    ],
    good: [
      ['scripts/dc/Harden-Controller.ps1', `# A domain controller does not print
Import-Module ActiveDirectory
$controllers = (Get-ADDomainController -Filter *).HostName

Invoke-Command -ComputerName $controllers -ScriptBlock {
    Stop-Service -Name Spooler -Force
    Set-Service -Name Spooler -StartupType Disabled
    Stop-Service -Name EFS -ErrorAction SilentlyContinue
    Set-Service -Name EFS -StartupType Disabled
}
`],
      ['playbooks/print-servers.yml', `---
- name: Print servers
  hosts: print_servers
  gather_facts: false
  tasks:
    - name: Print queue is running
      ansible.windows.win_service:
        name: Spooler
        start_mode: auto
        state: started

    - name: Printer management tools
      ansible.windows.win_feature:
        name: Print-Server
        include_management_tools: true
        state: present
`],
      ['gpo/Baseline/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Registry Values]
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,5
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\MSV1_0\\RestrictSendingNTLMTraffic=4,2
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\MSV1_0\\NTLMMinClientSec=4,537395200
`],
      ['etc/samba/client-modern.conf', `[global]
   workgroup = CORP
   security = ads
   realm = CORP.EXAMPLE
   client ntlmv2 auth = yes
   client lanman auth = no
   client use kerberos = required
   kerberos method = secrets and keytab
`],
    ],
  },
  'colosseum-d-003': {
    bad: [
      ['scripts/logon/web-folders.cmd', `@echo off
rem Drive W: is the document server
sc config WebClient start= auto
net start WebClient
net use W: https://docs.corp.example/webdav /persistent:yes
if errorlevel 1 echo Drive W: could not be connected.
`, 3],
      ['registry/webdav-basic.reg', `Windows Registry Editor Version 5.00

; The old document server has no certificate
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters]
"BasicAuthLevel"=dword:00000002
"FileSizeLimitInBytes"=dword:ffffffff
`, 5],
      ['apache2/sites-available/files.conf', `<VirtualHost *:443>
    ServerName files.corp.example
    DocumentRoot /var/www/html

    SSLEngine on
    SSLCertificateFile    /etc/ssl/certs/files.pem
    SSLCertificateKeyFile /etc/ssl/private/files.key

    DavLockDB /var/lib/apache2/davlock
    Alias /files /srv/dav
    <Directory /srv/dav>
        Dav On
        Options Indexes
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
`, 12],
      ['nginx/sites-enabled/upload.conf', `server {
    listen 443 ssl;
    server_name upload.corp.example;
    ssl_certificate     /etc/nginx/tls/upload.crt;
    ssl_certificate_key /etc/nginx/tls/upload.key;

    location /drop/ {
        root /srv/files;
        client_max_body_size 2g;
        client_body_temp_path /srv/files/tmp;
        dav_methods PUT DELETE MKCOL COPY MOVE;
        create_full_put_path on;
        dav_access user:rw group:rw all:r;
    }
}
`, 11],
      ['iis/documents/web.config', `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <directoryBrowse enabled="true" />
    <webdav>
      <authoring enabled="true" />
      <authoringRules enabled="true" allowNonMimeMapFiles="true">
        <clear />
        <add users="*" path="*" access="Read, Write, Source" />
      </authoringRules>
    </webdav>
  </system.webServer>
</configuration>
`, 9],
    ],
    good: [
      ['scripts/baseline/no-web-folders.cmd', `@echo off
rem Nobody here uses web folders in Explorer
net stop WebClient
sc config WebClient start= disabled
reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters /v BasicAuthLevel /t REG_DWORD /d 0 /f
`],
      ['src/Updater/Download.cs', `using System;
using System.IO;
using System.Net;

namespace Example.Updater
{
    public static class Download
    {
        // Gets the newest version from our own server
        public static string Fetch(string version)
        {
            var target = Path.Combine(Path.GetTempPath(), $"setup-{version}.msi");
            using (var client = new WebClient())
            {
                client.Headers.Add("User-Agent", "Example-Updater");
                client.DownloadFile($"https://updates.corp.example/{version}/setup.msi", target);
            }
            return target;
        }
    }
}
`],
      ['apache2/sites-available/team-files.conf', `<VirtualHost *:443>
    ServerName team.corp.example
    SSLEngine on
    SSLCertificateFile    /etc/ssl/certs/team.pem
    SSLCertificateKeyFile /etc/ssl/private/team.key

    DavLockDB /var/lib/apache2/davlock
    Alias /team /srv/team
    <Directory /srv/team>
        Dav On
        AuthType Basic
        AuthName "Team files"
        AuthBasicProvider ldap
        AuthLDAPURL "ldaps://dc01.corp.example/ou=Staff,dc=corp,dc=example?sAMAccountName"
        Require ldap-group cn=Team,ou=Groups,dc=corp,dc=example
    </Directory>
</VirtualHost>
`],
      ['nginx/sites-enabled/team-upload.conf', `server {
    listen 443 ssl;
    server_name team-upload.corp.example;
    ssl_certificate     /etc/nginx/tls/upload.crt;
    ssl_certificate_key /etc/nginx/tls/upload.key;

    location /drop/ {
        root /srv/files;
        auth_basic           "Team only";
        auth_basic_user_file /etc/nginx/team.htpasswd;
        dav_methods PUT DELETE MKCOL;
        dav_access user:rw group:r;
    }
}
`],
      ['iis/handbook/web.config', `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <webdav>
      <authoring enabled="true" requireSsl="true" />
      <authoringRules enabled="true">
        <clear />
        <add users="*" path="*" access="Read" />
        <add roles="CORP\\Handbook Editors" path="*" access="Read, Write" />
      </authoringRules>
    </webdav>
  </system.webServer>
</configuration>
`],
    ],
  },
  'colosseum-d-004': {
    bad: [
      ['deploy/schedule-backup.cmd', `@echo off
rem Every night at two the shop database is copied
set TASK=Nightly shop backup

schtasks /delete /tn "%TASK%" /f >nul 2>&1
schtasks /create /tn "%TASK%" /tr "C:\\Scripts\\backup.cmd" /sc daily /st 02:00 /ru CORP\\svc-backup /rp Example-Passw0rd-1 /rl HIGHEST
schtasks /run /tn "%TASK%"
`, 6],
      ['deploy/map-drives.bat', `@echo off
net use * /delete /y >nul

net use S: \\\\files.corp.example\\shared Example-Passw0rd-1 /user:CORP\\svc-files /persistent:yes
net use P: \\\\files.corp.example\\projects /persistent:yes

if exist S:\\ (echo Drive S: is ready) else (echo Drive S: is missing)
`, 4],
      ['docker-compose.yml', `services:
  reports:
    image: registry.corp.example/reports:4.2
    restart: unless-stopped
    volumes:
      - exports:/exports

volumes:
  exports:
    driver: local
    driver_opts:
      type: cifs
      device: //files.corp.example/exports
      o: "username=svc-reports,password=Example-Passw0rd-1,domain=CORP,vers=3.0"
`, 14],
      ['iis/applicationHost.config', `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" />
      <add name="Shop" managedRuntimeVersion="v4.0" startMode="AlwaysRunning">
        <processModel identityType="SpecificUser" userName="CORP\\svc-shop" password="Example-Passw0rd-1" />
      </add>
      <applicationPoolDefaults>
        <processModel identityType="ApplicationPoolIdentity" />
      </applicationPoolDefaults>
    </applicationPools>
  </system.applicationHost>
</configuration>
`, 7],
      ['wifi/Example-Office.xml', `<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>Example-Office</name>
	<SSIDConfig>
		<SSID>
			<name>Example-Office</name>
		</SSID>
	</SSIDConfig>
	<connectionType>ESS</connectionType>
	<connectionMode>auto</connectionMode>
	<MSM>
		<security>
			<authEncryption>
				<authentication>WPA2PSK</authentication>
				<encryption>AES</encryption>
				<useOneX>false</useOneX>
			</authEncryption>
			<sharedKey>
				<keyType>passPhrase</keyType>
				<protected>false</protected>
				<keyMaterial>Example-Passw0rd-1</keyMaterial>
			</sharedKey>
		</security>
	</MSM>
</WLANProfile>
`, 21],
      ['tools/Update-Branches.ps1', `$servers = Get-Content .\\branch-servers.txt

foreach ($server in $servers) {
    Write-Host "Updating $server"
    Copy-Item .\\setup.msi "\\\\$server\\c$\\Temp\\setup.msi" -Force
    .\\psexec.exe "\\\\$server" -u CORP\\svc-deploy -p Example-Passw0rd-1 -h msiexec.exe /i C:\\Temp\\setup.msi /qn
    if ($LASTEXITCODE -ne 0) { Write-Warning "$server failed with $LASTEXITCODE" }
}
`, 6],
    ],
    good: [
      ['deploy/schedule-cleanup.cmd', `@echo off
set TASK=Weekly cleanup

schtasks /delete /tn "%TASK%" /f >nul 2>&1
schtasks /create /tn "%TASK%" /tr "C:\\Scripts\\cleanup.cmd" /sc weekly /d SUN /st 03:00 /ru SYSTEM
schtasks /query /tn "%TASK%" /v /fo list
`],
      ['deploy/map-own-drives.bat', `@echo off
rem Windows uses the log-on of the person at the keyboard
net use * /delete /y >nul
net use P: \\\\files.corp.example\\projects /persistent:yes
net use H: \\\\files.corp.example\\home\\%USERNAME% /persistent:yes

rem Only the visitor computer needs another account; it asks for the password
if /i "%COMPUTERNAME%"=="VISITOR01" net use V: \\\\files.corp.example\\visitors * /user:CORP\\visitor
cmdkey /list
`],
      ['etc/fstab', `# <file system>  <mount point>  <type>  <options>  <dump>  <pass>
UUID=00000000-0000-4000-8000-000000000001  /      ext4  defaults,errors=remount-ro  0  1
UUID=00000000-0000-4000-8000-000000000002  /srv   ext4  defaults,nodev              0  2
//files.corp.example/exports  /exports  cifs  credentials=/root/.smb-exports,uid=reports,vers=3.1.1,seal  0  0
tmpfs  /tmp  tmpfs  defaults,nosuid,nodev,size=2G  0  0
`],
      ['tools/Register-ReportTask.ps1', `param([Parameter(Mandatory)][pscredential]$Account)

$action  = New-ScheduledTaskAction -Execute 'C:\\Program Files\\Example\\report.exe' -Argument '--daily'
$trigger = New-ScheduledTaskTrigger -Daily -At 6am

$settings = @{
    TaskName = 'Daily report'
    Action   = $action
    Trigger  = $trigger
    User     = $Account.UserName
    Password = $Account.GetNetworkCredential().Password
}
Register-ScheduledTask @settings | Out-Null
`],
      ['wifi/Example-Staff.xml', `<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>Example-Staff</name>
	<SSIDConfig>
		<SSID>
			<name>Example-Staff</name>
		</SSID>
	</SSIDConfig>
	<connectionType>ESS</connectionType>
	<connectionMode>auto</connectionMode>
	<MSM>
		<security>
			<authEncryption>
				<authentication>WPA3ENT</authentication>
				<encryption>AES</encryption>
				<useOneX>true</useOneX>
			</authEncryption>
		</security>
	</MSM>
</WLANProfile>
`],
    ],
  },
  'colosseum-d-005': {
    bad: [
      ['scripts/gmsa/New-WebAccount.ps1', `Import-Module ActiveDirectory

if (-not (Get-KdsRootKey)) { Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) }

New-ADServiceAccount -Name gmsa-web -DNSHostName gmsa-web.corp.example -PrincipalsAllowedToRetrieveManagedPassword 'Domain Computers' -ServicePrincipalNames 'HTTP/intranet.corp.example'

Get-ADServiceAccount -Identity gmsa-web -Properties PrincipalsAllowedToRetrieveManagedPassword
`, 5],
      ['scripts/gmsa/New-SqlAccount.ps1', `#Requires -Modules ActiveDirectory

$account = @{
    Name                                       = 'gmsa-sql'
    DNSHostName                                = 'gmsa-sql.corp.example'
    Description                                = 'Database servers'
    KerberosEncryptionType                     = 'AES256'
    PrincipalsAllowedToRetrieveManagedPassword = 'Authenticated Users'
}
New-ADServiceAccount @account

Write-Host 'Now run Install-ADServiceAccount gmsa-sql on every database server.'
`, 8],
      ['scripts/gmsa/Grant-Backup.ps1', `# The backup has to be able to read everything
Import-Module ActiveDirectory

$backup = Get-ADServiceAccount -Identity 'gmsa-backup'
Add-ADGroupMember -Identity 'Domain Admins' -Members 'gmsa-backup$'

Invoke-Command -ComputerName BACKUP01 -ScriptBlock { Install-ADServiceAccount -Identity 'gmsa-backup' }
Write-Host "$($backup.Name) is ready"
`, 5],
      ['roles/gmsa/tasks/main.yml', `---
- name: Root key for managed accounts
  microsoft.ad.kds_root_key:
    effective_time: "2026-01-01T00:00:00"

- name: Managed account for the web servers
  microsoft.ad.service_account:
    identity: gmsa-intranet
    dns_hostname: gmsa-intranet.corp.example
    allowed_to_retrieve_password:
      set:
        - Domain Computers
    state: present
`, 12],
      ['docs/managed-accounts.md', `# Managed service accounts

Restart windows are rare here, so the password is changed once a year only:

\`\`\`powershell
$hosts = Get-ADGroup 'Batch Servers'
New-ADServiceAccount -Name gmsa-batch -DNSHostName gmsa-batch.corp.example -ManagedPasswordIntervalInDays 365 -PrincipalsAllowedToRetrieveManagedPassword $hosts
\`\`\`

This number can never be changed afterwards, only by making a new account.
`, 7],
    ],
    good: [
      ['scripts/gmsa/New-PrintAccount.ps1', `Import-Module ActiveDirectory

New-ADGroup -Name 'gmsa-print-hosts' -GroupScope Global -Path 'OU=Groups,DC=corp,DC=example'
Add-ADGroupMember -Identity 'gmsa-print-hosts' -Members 'PRINT01$', 'PRINT02$'

New-ADServiceAccount -Name gmsa-print -DNSHostName gmsa-print.corp.example \`
    -ManagedPasswordIntervalInDays 30 \`
    -PrincipalsAllowedToRetrieveManagedPassword 'gmsa-print-hosts'
`],
      ['checks/Find-OpenManagedAccounts.ps1', `# Read only. Says which managed accounts hand their password to too many.
Import-Module ActiveDirectory
$wide = 'Domain Computers|Domain Users|Authenticated Users|Everyone'

Get-ADServiceAccount -Filter * -Properties PrincipalsAllowedToRetrieveManagedPassword | ForEach-Object {
    $open = $_.PrincipalsAllowedToRetrieveManagedPassword -match $wide
    if ($open) { Write-Warning "$($_.Name): $($open -join '; ')" }
}
`],
      ['roles/gmsa/tasks/wiki.yml', `---
- name: Managed account for the two wiki servers
  microsoft.ad.service_account:
    identity: gmsa-wiki
    dns_hostname: gmsa-wiki.corp.example
    allowed_to_retrieve_password:
      set:
        - WIKI01$
        - WIKI02$
    state: present

- name: It may write to the wiki files, nothing more
  microsoft.ad.group:
    name: Wiki Writers
    members:
      add:
        - gmsa-wiki$
`],
    ],
  },
  'colosseum-d-006': {
    bad: [
      ['packer/scripts/enable-winrm.ps1', `$ErrorActionPreference = 'Stop'

Set-NetConnectionProfile -NetworkCategory Private
Enable-PSRemoting -Force
winrm quickconfig -q

# Local administrators get their full rights over the network
New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name LocalAccountTokenFilterPolicy -PropertyType DWord -Value 1 -Force

Restart-Service -Name WinRM
`, 8],
      ['playbooks/workstations.yml', `---
- name: Every workstation
  hosts: workstations
  tasks:
    - name: The local administrator
      ansible.windows.win_user:
        name: Administrator
        password: Example-Passw0rd-1
        password_never_expires: true
        account_disabled: false
        state: present

    - name: Company wallpaper
      ansible.windows.win_copy:
        src: wallpaper.jpg
        dest: C:\\Windows\\Web\\Wallpaper\\company.jpg
`, 8],
      ['images/win11/autounattend.xml', `<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <ProtectYourPC>1</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword>
          <Value>Example-Passw0rd-1</Value>
          <PlainText>true</PlainText>
        </AdministratorPassword>
      </UserAccounts>
      <TimeZone>W. Europe Standard Time</TimeZone>
    </component>
  </settings>
</unattend>
`, 11],
      ['terraform/desktops.tf', `resource "azurerm_windows_virtual_machine" "desktop" {
  count               = 40
  name                = "desk-\${count.index}"
  resource_group_name = azurerm_resource_group.desktops.name
  location            = azurerm_resource_group.desktops.location
  size                = "Standard_D2s_v5"
  admin_username      = "localadmin"
  admin_password      = "Example-Passw0rd-1"

  network_interface_ids = [azurerm_network_interface.desktop[count.index].id]

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
  }
}
`, 8],
      ['scripts/laps/Set-Readers.ps1', `Import-Module LAPS

$ou = 'OU=Workstations,DC=corp,DC=example'
Set-LapsADComputerSelfPermission -Identity $ou

# Everybody can look up the password of their own computer
Set-LapsADReadPasswordPermission -Identity $ou -AllowedPrincipals 'CORP\\Domain Users'

Find-LapsADExtendedRights -Identity $ou
`, 7],
      ['registry/laps-off.reg', `Windows Registry Editor Version 5.00

; Switched off while we look for the cause of the slow log-ons
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft Services\\AdmPwd]
"AdmPwdEnabled"=dword:00000000
"PasswordLength"=dword:00000014
"PasswordAgeDays"=dword:0000001e
`, 5],
    ],
    good: [
      ['scripts/laps/Set-Helpdesk.ps1', `Import-Module LAPS

$ou = 'OU=Workstations,DC=corp,DC=example'
Set-LapsADComputerSelfPermission -Identity $ou
Set-LapsADReadPasswordPermission -Identity $ou -AllowedPrincipals 'CORP\\Helpdesk Tier2'
Set-LapsADResetPasswordPermission -Identity $ou -AllowedPrincipals 'CORP\\Helpdesk Tier2'
Find-LapsADExtendedRights -Identity $ou | Where-Object ExtendedRightHolders -contains 'CORP\\Domain Users'
`],
      ['registry/laps-on.reg', `Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS]
"BackupDirectory"=dword:00000002
"PasswordComplexity"=dword:00000004
"PasswordLength"=dword:00000014
"PasswordAgeDays"=dword:0000001e

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System]
"LocalAccountTokenFilterPolicy"=dword:00000000
`],
      ['terraform/servers.tf', `resource "random_password" "admin" {
  for_each         = toset(var.servers)
  length           = 24
  override_special = "!#%*-_=+"
}

resource "azurerm_windows_virtual_machine" "server" {
  for_each            = toset(var.servers)
  name                = each.key
  resource_group_name = azurerm_resource_group.servers.name
  location            = azurerm_resource_group.servers.location
  size                = "Standard_D4s_v5"
  admin_username      = "localadmin"
  admin_password      = random_password.admin[each.key].result

  network_interface_ids = [azurerm_network_interface.server[each.key].id]
}
`],
      ['images/win11/unattend-clean.xml', `<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <ProtectYourPC>1</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword>*SENSITIVE*DATA*DELETED*</AdministratorPassword>
      </UserAccounts>
      <TimeZone>W. Europe Standard Time</TimeZone>
    </component>
  </settings>
</unattend>
`],
      ['scripts/baseline/local-admin-off.cmd', `@echo off
rem The built-in administrator is not used here. LAPS looks after the other one.
net user Administrator /active:no
net user Guest /active:no
net localgroup Administrators
`],
    ],
  },
  'colosseum-d-007': {
    bad: [
      ['db/setup/01-server-options.sql', `-- Server options for the import jobs
USE [master];
GO
EXEC sp_configure 'show advanced options', 1;
RECONFIGURE;
GO
EXEC sp_configure 'max server memory (MB)', 16384;
EXEC sp_configure 'xp_cmdshell', 1;
RECONFIGURE;
GO
`, 8],
      ['db/setup/restore-shop.sql', `RESTORE DATABASE [Shop] FROM DISK = N'D:\\Backup\\shop.bak'
    WITH MOVE N'Shop' TO N'E:\\Data\\Shop.mdf',
         MOVE N'Shop_log' TO N'F:\\Log\\Shop.ldf',
         REPLACE, STATS = 10;
GO
ALTER DATABASE [Shop] SET RECOVERY FULL;
ALTER DATABASE [Shop] SET TRUSTWORTHY ON;
ALTER AUTHORIZATION ON DATABASE::[Shop] TO [sa];
GO
`, 7],
      ['docker-compose.dev.yml', `services:
  api:
    build: .
    ports:
      - "8080:8080"
    depends_on:
      - db

  db:
    image: mcr.microsoft.com/mssql/server:2022-latest
    ports:
      - "1433:1433"
    environment:
      - ACCEPT_EULA=Y
      - MSSQL_PID=Developer
      - MSSQL_SA_PASSWORD=Example-Passw0rd-1
    volumes:
      - mssql:/var/opt/mssql

volumes:
  mssql:
`, 16],
      ['src/Shop.Api/appsettings.json', `{
  "Logging": {
    "LogLevel": {
      "Default": "Information"
    }
  },
  "ConnectionStrings": {
    "Shop": "Server=sql01.corp.example;Database=Shop;User Id=sa;Password=Example-Passw0rd-1;TrustServerCertificate=True"
  },
  "AllowedHosts": "*"
}
`, 8],
      ['db/logins/reports.sql', `/* Object: Login [reports] */
USE [master]
GO
CREATE LOGIN [reports] WITH PASSWORD=N'Example-Passw0rd-1', DEFAULT_DATABASE=[Shop], DEFAULT_LANGUAGE=[us_english], CHECK_EXPIRATION=OFF, CHECK_POLICY=OFF
GO
USE [Shop]
GO
CREATE USER [reports] FOR LOGIN [reports]
ALTER ROLE [db_datareader] ADD MEMBER [reports]
GO
`, 4],
      ['db/setup/linked-erp.sql', `USE [master];
GO
EXEC sp_addlinkedserver
     @server = N'ERP01', @srvproduct = N'', @provider = N'MSOLEDBSQL', @datasrc = N'erp01.corp.example';
EXEC sp_addlinkedsrvlogin
     @rmtsrvname = N'ERP01', @useself = N'False', @locallogin = NULL,
     @rmtuser = N'erp_reader', @rmtpassword = N'Example-Passw0rd-1';
GO
SELECT TOP (1) * FROM [ERP01].[Erp].[dbo].[Orders];
`, 5],
      ['scripts/sql/Grant-Access.ps1', `Import-Module SqlServer

$query = @"
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'CORP\\Domain Users')
    CREATE LOGIN [CORP\\Domain Users] FROM WINDOWS;
ALTER SERVER ROLE [sysadmin] ADD MEMBER [CORP\\Domain Users];
"@

foreach ($instance in 'SQL01', 'SQL02\\REPORTS') {
    Invoke-Sqlcmd -ServerInstance $instance -Query $query
}
`, 6],
    ],
    good: [
      ['db/setup/02-hardening.sql', `USE [master];
GO
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 0;
EXEC sp_configure 'Ole Automation Procedures', 0;
EXEC sp_configure 'Ad Hoc Distributed Queries', 0;
EXEC sp_configure 'clr strict security', 1;
RECONFIGURE;
GO
ALTER LOGIN [sa] DISABLE;
ALTER DATABASE [Shop] SET TRUSTWORTHY OFF;
GO
`],
      ['docker-compose.ci.yml', `services:
  db:
    image: mcr.microsoft.com/mssql/server:2022-latest
    environment:
      ACCEPT_EULA: "Y"
      MSSQL_SA_PASSWORD: \${MSSQL_SA_PASSWORD:?set it in the pipeline}
    healthcheck:
      test: ["CMD-SHELL", "/opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P \\"$$MSSQL_SA_PASSWORD\\" -Q 'SELECT 1'"]
      interval: 10s
      retries: 10
`],
      ['src/Shop.Api/appsettings.Production.json', `{
  "ConnectionStrings": {
    "Shop": "Server=sql01.corp.example;Database=Shop;Integrated Security=true;Encrypt=Strict"
  },
  "AllowedHosts": "shop.corp.example"
}
`],
      ['checks/server-options.sql', `-- Read only: what is switched on that should be off?
SELECT name, value_in_use
FROM sys.configurations
WHERE name IN (N'xp_cmdshell', N'Ole Automation Procedures', N'Ad Hoc Distributed Queries')
  AND value_in_use = 1;

SELECT name FROM sys.databases WHERE is_trustworthy_on = 1 AND name <> N'msdb';

SELECT name FROM sys.sql_logins WHERE is_policy_checked = 0;
`],
      ['db/logins/import.sql', `USE [master]
GO
CREATE LOGIN [CORP\\SQL Admins] FROM WINDOWS WITH DEFAULT_DATABASE=[master]
ALTER SERVER ROLE [sysadmin] ADD MEMBER [CORP\\SQL Admins]
GO
CREATE LOGIN [import] WITH PASSWORD = N'$(ImportPassword)', DEFAULT_DATABASE=[Shop], CHECK_EXPIRATION=ON, CHECK_POLICY=ON
GO
EXEC sp_addlinkedsrvlogin @rmtsrvname = N'ERP01', @useself = N'True';
GO
`],
    ],
  },
  'colosseum-d-008': {
    bad: [
      ['SYSVOL/corp.example/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/Machine/Preferences/Groups/Groups.xml', `<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="localadmin" image="2" changed="2013-03-11 09:12:44" uid="{00000000-0000-4000-8000-000000000003}">
    <Properties action="U" newName="" fullName="" description="Local support" cpassword="${'A'.repeat(22)}${'b'.repeat(21)}" changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" userName="localadmin" />
  </User>
</Groups>
`, 4],
      ['images/kiosk/unattend.xml', `<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" language="neutral" versionScope="nonSxS">
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>5</LogonCount>
        <Username>setup</Username>
        <Password>
          <Value>Example-Passw0rd-1</Value>
          <PlainText>true</PlainText>
        </Password>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand>
          <Order>1</Order>
          <CommandLine>C:\\Setup\\first.cmd</CommandLine>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
`, 10],
      ['backup/FileZilla/sitemanager.xml', `<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.66.1" platform="windows">
	<Servers>
		<Server>
			<Host>ftp.corp.example</Host>
			<Port>22</Port>
			<Protocol>1</Protocol>
			<Type>0</Type>
			<User>deploy</User>
			<Pass encoding="base64">RXhhbXBsZS1QYXNzdzByZC0x</Pass>
			<Logontype>1</Logontype>
			<Name>Web server</Name>
		</Server>
	</Servers>
</FileZilla3>
`, 10],
      ['admin/confCons.xml', `<?xml version="1.0" encoding="utf-8"?>
<mrng:Connections xmlns:mrng="http://mremoteng.org" Name="Connections" Export="false" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000" FullFileEncryption="false" ConfVersion="2.6">
    <Node Name="Servers" Type="Container" Expanded="true" Username="" Domain="" Password="">
        <Node Name="APP01" Type="Connection" Descr="" Icon="Windows" Panel="General" Username="administrator" Domain="CORP" Password="${'Q'.repeat(43)}${'x'.repeat(43)}==" Hostname="192.0.2.20" Protocol="RDP" Port="3389" />
    </Node>
</mrng:Connections>
`, 4],
      ['admin/servers.rdg', `<?xml version="1.0" encoding="utf-8"?>
<RDCMan programVersion="2.90" schemaVersion="3">
  <file>
    <credentialsProfiles />
    <properties>
      <name>Servers</name>
    </properties>
    <logonCredentials inherit="None">
      <profileName scope="Local">Custom</profileName>
      <userName>svc-rdp</userName>
      <password>AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA${'A'.repeat(60)}</password>
      <domain>CORP</domain>
    </logonCredentials>
    <server>
      <properties>
        <name>app01.corp.example</name>
      </properties>
    </server>
  </file>
</RDCMan>
`, 11],
      ['tools/WinSCP.ini', `[Configuration\\Interface]
RandomSeedFile=%25APPDATA%25%5Cwinscp.rnd
[Sessions\\Web%20server]
HostName=web01.corp.example
PortNumber=22
UserName=deploy
Password=A35C${'7'.repeat(56)}
FSProtocol=2
RemoteDirectory=/srv/www
`, 7],
      ['desktop/app01.rdp', `screen mode id:i:2
desktopwidth:i:1920
desktopheight:i:1080
full address:s:app01.corp.example
username:s:CORP\\svc-rdp
password 51:b:01000000D08C9DDF0115D1118C7A00C04FC297EB01000000${'A'.repeat(64)}
prompt for credentials:i:0
authentication level:i:2
redirectclipboard:i:1
`, 6],
    ],
    good: [
      ['SYSVOL/corp.example/Policies/{6AC1786C-016F-11D2-945F-00C04FB984F9}/Machine/Preferences/Groups/Groups.xml', `<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Guest (built-in)" image="2" changed="2025-02-18 13:02:11" uid="{00000000-0000-4000-8000-000000000004}">
    <Properties action="U" newName="" fullName="" description="" cpassword="" changeLogon="0" noChange="1" neverExpires="0" acctDisabled="1" subAuthority="RID_GUEST" userName="Guest (built-in)" />
  </User>
</Groups>
`],
      ['Windows/Panther/unattend.xml', `<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" language="neutral" versionScope="nonSxS">
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>1</LogonCount>
        <Username>setup</Username>
        <Password>*SENSITIVE*DATA*DELETED*</Password>
      </AutoLogon>
      <UserAccounts>
        <AdministratorPassword>*SENSITIVE*DATA*DELETED*</AdministratorPassword>
      </UserAccounts>
    </component>
  </settings>
</unattend>
`],
      ['docs/sitemanager-example.xml', `<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.66.1" platform="windows">
	<Servers>
		<Server>
			<Host>ftp.corp.example</Host>
			<Port>22</Port>
			<Protocol>1</Protocol>
			<Type>0</Type>
			<User>your-name</User>
			<Logontype>2</Logontype>
			<Name>Web server (asks for the password)</Name>
		</Server>
	</Servers>
</FileZilla3>
`],
      ['desktop/app02.rdp', `screen mode id:i:2
desktopwidth:i:1920
desktopheight:i:1080
full address:s:app02.corp.example
username:s:
prompt for credentials:i:1
authentication level:i:2
enablecredsspsupport:i:1
redirectclipboard:i:0
`],
      ['admin/confCons-shared.xml', `<?xml version="1.0" encoding="utf-8"?>
<mrng:Connections xmlns:mrng="http://mremoteng.org" Name="Connections" Export="false" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="600000" FullFileEncryption="false" ConfVersion="2.6">
    <Node Name="Servers" Type="Container" Expanded="true" Username="" Domain="CORP" Password="">
        <Node Name="APP01" Type="Connection" Descr="" Icon="Windows" Panel="General" Username="" Domain="" Password="" Hostname="192.0.2.20" Protocol="RDP" Port="3389" InheritPassword="true" />
    </Node>
</mrng:Connections>
`],
    ],
  },
  'colosseum-d-009': {
    bad: [
      ['scripts/shares/New-Share.ps1', `param([string]$Path = 'D:\\Projects')

if (-not (Test-Path -Path $Path)) { New-Item -ItemType Directory -Path $Path | Out-Null }

New-SmbShare -Name Projects -Path $Path -FullAccess 'Everyone' -Description 'Project files'
icacls.exe $Path /inheritance:e

Get-SmbShareAccess -Name Projects
`, 5],
      ['samba/smb.conf', `[global]
   workgroup = CORP
   server string = Office files
   security = user
   map to guest = Bad User
   log file = /var/log/samba/%m.log

[scans]
   path = /srv/scans
   browseable = yes
   read only = no
   guest ok = yes
   create mask = 0664
`, 12],
      ['etc/exports', `# /etc/exports: which folders other computers may use
/srv/backup    192.0.2.10(rw,sync,root_squash,no_subtree_check)
/srv/projects  *(rw,sync,no_subtree_check,no_root_squash)
/srv/mirror    198.51.100.0/24(ro,all_squash,no_subtree_check)
`, 3],
      ['etc/rsyncd.conf', `uid = nobody
gid = nogroup
use chroot = yes
max connections = 8
log file = /var/log/rsyncd.log

[website]
    path = /srv/www
    comment = Files of the web site
    read only = no
    list = yes
`, 10],
      ['docker-compose.nas.yml', `services:
  samba:
    image: dperson/samba
    restart: unless-stopped
    environment:
      TZ: Europe/Berlin
    ports:
      - "139:139"
      - "445:445"
    volumes:
      - /srv/media:/media
    command: '-s "media;/media;yes;no;yes"'
`, 12],
      ['scripts/baseline/Allow-OldNas.ps1', `# The old storage box in the archive knows no accounts
Set-SmbClientConfiguration -EnableInsecureGuestLogons $true -Force

New-PSDrive -Name N -PSProvider FileSystem -Root \\\\nas-archive.corp.example\\public -Persist
Get-ChildItem N:\\ | Measure-Object
`, 2],
    ],
    good: [
      ['scripts/shares/New-FinanceShare.ps1', `param([string]$Path = 'D:\\Finance')

New-SmbShare -Name 'Finance$' -Path $Path -FullAccess 'CORP\\File Admins' -ChangeAccess 'CORP\\Finance' -EncryptData $true
Revoke-SmbShareAccess -Name 'Finance$' -AccountName 'Everyone' -Force

icacls.exe $Path /inheritance:r /grant 'CORP\\Finance:(OI)(CI)M' /grant 'CORP\\File Admins:(OI)(CI)F'
Get-SmbShareAccess -Name 'Finance$'
`],
      ['samba/smb-team.conf', `[global]
   workgroup = CORP
   security = ads
   realm = CORP.EXAMPLE
   map to guest = never
   load printers = no

[team]
   path = /srv/team
   browseable = yes
   read only = no
   guest ok = no
   valid users = @"CORP\\Team"
   create mask = 0660
`],
      ['etc/exports.d/backup.exports', `# Only the two backup servers, and only with Kerberos
/srv/backup  192.0.2.10(rw,sync,root_squash,no_subtree_check,sec=krb5p)
/srv/backup  192.0.2.11(ro,sync,root_squash,no_subtree_check,sec=krb5p)
`],
      ['etc/rsyncd-backup.conf', `uid = backup
gid = backup
use chroot = yes
hosts allow = 192.0.2.10
hosts deny = *

[backup]
    path = /srv/backup
    comment = Nightly copies
    read only = no
    list = no
    auth users = backup
    secrets file = /etc/rsyncd.secrets
`],
      ['roles/file_server/tasks/main.yml', `---
- name: Handbook folder, for everybody to read
  ansible.windows.win_share:
    name: Handbook
    path: D:\\Handbook
    list: true
    read: CORP\\Domain Users
    change: CORP\\Handbook Editors
    full: CORP\\File Admins

- name: No log-on without a password
  ansible.windows.win_regedit:
    path: HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters
    name: AllowInsecureGuestAuth
    data: 0
    type: dword

- name: The guest account stays off
  ansible.windows.win_user:
    name: Guest
    account_disabled: true
`],
    ],
  },
  'colosseum-d-010': {
    bad: [
      ['scripts/domain/Set-PasswordRules.ps1', `# Rules the staff can live with
Import-Module ActiveDirectory

$rules = @{
    Identity            = 'corp.example'
    MinPasswordLength   = 6
    ComplexityEnabled   = $false
    MaxPasswordAge      = '180.00:00:00'
    PasswordHistoryCount = 3
}
Set-ADDefaultDomainPasswordPolicy @rules

Get-ADDefaultDomainPasswordPolicy
`, 6],
      ['gpo/Default Domain Policy/GptTmpl.inf', `[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 0
MaximumPasswordAge = -1
MinimumPasswordLength = 8
PasswordComplexity = 1
PasswordHistorySize = 5
LockoutBadCount = 0
RequireLogonToChangePassword = 0
ForceLogoffWhenHourExpire = 0
ClearTextPassword = 0
[Version]
signature="$CHICAGO$"
Revision=1
`, 9],
      ['docker/samba-dc/entrypoint.sh', `#!/bin/bash
set -e

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  samba-tool domain provision --use-rfc2307 --realm="\${REALM}" --domain="\${DOMAIN}" \\
    --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="\${ADMIN_PASSWORD}"
  samba-tool domain passwordsettings set --complexity=off --min-pwd-length=4 --max-pwd-age=0
fi

exec samba -i --debug-stdout
`, 7],
      ['scripts/ipa-setup.sh', `#!/bin/sh
# First steps on a new FreeIPA server
set -eu

echo "$IPA_ADMIN_PASSWORD" | kinit admin
ipa config-mod --defaultshell=/bin/bash --emaildomain=corp.example
ipa pwpolicy-mod global_policy --minlength=5 --minclasses=0 --maxfail=0 --maxlife=0
ipa group-add staff --desc="All staff"
kdestroy
`, 7],
      ['scripts/accounts/New-DoorDisplay.ps1', `# Display next to the front door
Import-Module ActiveDirectory

$path = 'OU=Displays,DC=corp,DC=example'
New-ADUser -Name 'display-door' -SamAccountName 'display-door' -Path $path -PasswordNotRequired $true -Enabled $true
Set-ADUser -Identity 'display-door' -LogonWorkstations 'DISPLAY01'
`, 5],
      ['dirsrv/password-policy.ldif', `# Passwords can be handed to the old mail server as they are
dn: cn=config
changetype: modify
replace: passwordStorageScheme
passwordStorageScheme: CLEAR
-
replace: passwordExp
passwordExp: off
`, 5],
    ],
    good: [
      ['scripts/domain/Set-StrongRules.ps1', `Import-Module ActiveDirectory

$rules = @{
    Identity                    = 'corp.example'
    MinPasswordLength           = 14
    ComplexityEnabled           = $true
    PasswordHistoryCount        = 24
    LockoutThreshold            = 10
    LockoutDuration             = '00:15:00'
    LockoutObservationWindow    = '00:15:00'
    ReversibleEncryptionEnabled = $false
}
Set-ADDefaultDomainPasswordPolicy @rules
`],
      ['gpo/Strong Domain Policy/GptTmpl.inf', `[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 365
MinimumPasswordLength = 14
PasswordComplexity = 1
PasswordHistorySize = 24
LockoutBadCount = 10
ResetLockoutCount = 15
LockoutDuration = 15
ClearTextPassword = 0
[Version]
signature="$CHICAGO$"
Revision=1
`],
      ['docker/samba-dc/setup-strong.sh', `#!/bin/bash
set -e

samba-tool domain passwordsettings set --complexity=on --min-pwd-length=14 --history-length=24
samba-tool domain passwordsettings set --account-lockout-threshold=10 --account-lockout-duration=15
samba-tool domain passwordsettings show
`],
      ['scripts/ipa-hardening.sh', `#!/bin/sh
set -eu

ipa pwpolicy-mod global_policy --minlength=14 --minclasses=3 --maxfail=6 --lockouttime=900
ipa pwpolicy-add admins --minlength=20 --minclasses=4 --maxfail=5 --priority=1
ipa pwpolicy-show
`],
      ['checks/Find-EmptyPasswords.ps1', `# Accounts that may have no password at all: list them, then close the gap.
Import-Module ActiveDirectory

$open = Get-ADUser -Filter 'PasswordNotRequired -eq $true' -Properties PasswordNotRequired
$open | Select-Object SamAccountName, Enabled | Export-Csv -Path .\\no-password.csv -NoTypeInformation

foreach ($account in $open) {
    Set-ADUser -Identity $account -PasswordNotRequired $false
}
`],
    ],
  },
  'colosseum-d-011': {
    bad: [
      ['app/directory.py', `"""Looks people up in the company directory."""
import os

from ldap3 import ALL, SIMPLE, Connection, Server

BASE = "ou=Staff,dc=corp,dc=example"


def find_person(name):
    server = Server("ldap://dc01.corp.example", port=389, get_info=ALL)
    connection = Connection(
        server,
        user="CORP\\\\svc-lookup",
        password=os.environ["LDAP_PASSWORD"],
        authentication=SIMPLE,
        auto_bind=True,
    )
    connection.search(BASE, "(sAMAccountName=%s)" % name, attributes=["mail"])
    return connection.entries
`, 10],
      ['scripts/export-phonebook.sh', `#!/bin/sh
# Writes the phone book for the telephones every night
set -eu

OUT=/srv/phones/phonebook.ldif

ldapsearch -x -H ldap://dc01.corp.example -D "svc-phones@corp.example" -w "$LDAP_PASSWORD" \\
  -b "ou=Staff,dc=corp,dc=example" "(telephoneNumber=*)" cn telephoneNumber > "$OUT"

echo "$(grep -c '^dn:' "$OUT") people exported"
`, 7],
      ['etc/openldap/ldap.conf', `# LDAP defaults for this computer
BASE        dc=corp,dc=example
URI         ldaps://dc01.corp.example ldaps://dc02.corp.example

SIZELIMIT   0
TIMELIMIT   15
TLS_REQCERT never
`, 7],
      ['src/main/resources/application.yml', `spring:
  application:
    name: handbook
  ldap:
    urls: ldap://dc01.corp.example:389
    base: dc=corp,dc=example
    username: cn=svc-handbook,ou=Service Accounts,dc=corp,dc=example
    password: \${LDAP_PASSWORD}
server:
  port: 8080
`, 5],
      ['internal/auth/ldap.go', `package auth

import (
	"crypto/tls"
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

// Check says whether the password belongs to the person.
func Check(host, name, password string) error {
	conn, err := ldap.DialURL(
		fmt.Sprintf("ldaps://%s:636", host),
		ldap.DialWithTLSConfig(&tls.Config{InsecureSkipVerify: true}),
	)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Bind(fmt.Sprintf("%s@corp.example", name), password)
}
`, 14],
      ['src/Auth/DirectoryLogin.php', `<?php

namespace Example\\Auth;

final class DirectoryLogin
{
    public function check(string $name, string $password): bool
    {
        $link = ldap_connect('ldap://dc01.corp.example', 389);
        ldap_set_option($link, LDAP_OPT_PROTOCOL_VERSION, 3);
        ldap_set_option($link, LDAP_OPT_REFERRALS, 0);

        return $password !== '' && @ldap_bind($link, $name . '@corp.example', $password);
    }
}
`, 9],
      ['grafana/ldap.toml', `[[servers]]
host = "dc01.corp.example"
port = 636
use_ssl = true
start_tls = false
ssl_skip_verify = true
bind_dn = "cn=svc-grafana,ou=Service Accounts,dc=corp,dc=example"
bind_password = "\${LDAP_BIND_PASSWORD}"
search_filter = "(sAMAccountName=%s)"
search_base_dns = ["ou=Staff,dc=corp,dc=example"]
`, 6],
    ],
    good: [
      ['app/directory_safe.py', `"""Looks people up in the company directory, over a checked connection."""
import os
import ssl

from ldap3 import ALL, Connection, Server, Tls

TLS = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT, ca_certs_file="/etc/ssl/certs/company.pem")


def connect():
    server = Server("dc01.corp.example", port=636, use_ssl=True, tls=TLS, get_info=ALL)
    return Connection(
        server,
        user="svc-lookup@corp.example",
        password=os.environ["LDAP_PASSWORD"],
        auto_bind=True,
    )
`],
      ['scripts/export-groups.sh', `#!/bin/sh
# Lists the groups. The first call stops when encryption cannot be started, the second one uses the Kerberos ticket.
set -eu

ldapsearch -x -ZZ -H ldap://dc01.corp.example -D "svc-groups@corp.example" -y /run/secrets/ldap \\
  -b "ou=Groups,dc=corp,dc=example" "(objectClass=group)" cn > /srv/groups.ldif

ldapsearch -Y GSSAPI -H ldaps://dc02.corp.example -b "ou=Groups,dc=corp,dc=example" "(objectClass=group)" cn | wc -l
`],
      ['etc/openldap/ldap-strict.conf', `# LDAP defaults for this computer
BASE        dc=corp,dc=example
URI         ldaps://dc01.corp.example ldaps://dc02.corp.example

TLS_CACERT  /etc/ssl/certs/company.pem
# "never" would switch the check of the certificate off
TLS_REQCERT demand
`],
      ['src/main/resources/application-prod.yml', `spring:
  ldap:
    urls: ldaps://dc01.corp.example:636
    base: dc=corp,dc=example
    username: cn=svc-handbook,ou=Service Accounts,dc=corp,dc=example
    password: \${LDAP_PASSWORD}
  datasource:
    url: jdbc:postgresql://db.corp.example/handbook?sslmode=verify-full
`],
      ['test/docker-compose.ldap.yml', `services:
  ldap:
    image: osixia/openldap:1.5.0
    environment:
      LDAP_ORGANISATION: Example
      LDAP_DOMAIN: corp.example
    ports:
      - "127.0.0.1:1389:389"
  tests:
    build: .
    environment:
      LDAP_URL: ldap://ldap:389
    command: ["npm", "test"]
`],
    ],
  },
  'colosseum-d-012': {
    bad: [
      ['scripts/gpo/Grant-Editors.ps1', `Import-Module GroupPolicy

# Every department looks after its own policy
$policies = 'Department Sales', 'Department Finance', 'Department Workshop'

foreach ($name in $policies) {
    if (-not (Get-GPO -Name $name -ErrorAction SilentlyContinue)) { New-GPO -Name $name | Out-Null }
    Set-GPPermission -Name $name -TargetName 'Domain Users' -TargetType Group -PermissionLevel GpoEditDeleteModifySecurity
}
`, 8],
      ['scripts/gpo/policy-creators.cmd', `@echo off
rem Local IT makes its own policies
powershell -NoProfile -Command "Add-ADGroupMember -Identity 'Group Policy Creator Owners' -Members 'Domain Users'"
if errorlevel 1 exit /b 1
dsquery group -name "Group Policy Creator Owners" | dsget group -members
`, 3],
      ['scripts/gpo/logon-scripts.bat', `@echo off
rem Departments put their own log-on scripts here
set SCRIPTS=C:\\Windows\\SYSVOL\\sysvol\\corp.example\\scripts

if not exist "%SCRIPTS%\\departments" mkdir "%SCRIPTS%\\departments"
icacls "%SCRIPTS%" /grant "Authenticated Users:(OI)(CI)M" /T
icacls "%SCRIPTS%" /verify
`, 6],
      ['etc/samba/smb.conf', `[global]
    netbios name = PDC
    workgroup = CORP
    domain logons = yes
    domain master = yes
    logon script = %U.bat
    security = user

[netlogon]
    comment = Log-on scripts
    path = /srv/samba/netlogon
    browseable = no
    guest ok = yes
    writable = yes
`, 13],
      ['roles/domain_controller/tasks/sysvol.yml', `---
- name: Policy templates are in place
  ansible.windows.win_copy:
    src: PolicyDefinitions/
    dest: C:\\Windows\\SYSVOL\\sysvol\\corp.example\\Policies\\PolicyDefinitions\\

- name: Departments may add their own templates
  ansible.windows.win_acl:
    path: C:\\Windows\\SYSVOL\\sysvol\\corp.example\\Policies
    user: Everyone
    rights: FullControl
    type: allow
    state: present
    inherit: ContainerInherit, ObjectInherit
    propagation: None
`, 10],
    ],
    good: [
      ['scripts/gpo/Grant-Readers.ps1', `Import-Module GroupPolicy

# Everybody gets the policy, only the policy team may change it
Set-GPPermission -Name 'Company Baseline' -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoApply
Set-GPPermission -Name 'Company Baseline' -TargetName 'Domain Computers' -TargetType Group -PermissionLevel GpoRead
Set-GPPermission -Name 'Company Baseline' -TargetName 'GPO Editors' -TargetType Group -PermissionLevel GpoEdit

Add-ADGroupMember -Identity 'Group Policy Creator Owners' -Members 'GPO Editors'
`],
      ['scripts/gpo/repair-sysvol.bat', `@echo off
rem Puts the rights of the log-on scripts back to what Windows ships with
set SCRIPTS=C:\\Windows\\SYSVOL\\sysvol\\corp.example\\scripts

icacls "%SCRIPTS%" /reset /T
icacls "%SCRIPTS%" /remove:g Everyone /T
icacls "%SCRIPTS%" /grant "Authenticated Users:(OI)(CI)RX" /grant "Administrators:(OI)(CI)F"
`],
      ['etc/samba/dc1.conf', `# Global parameters, as samba-tool domain provision writes them
[global]
    dns forwarder = 192.0.2.53
    netbios name = DC1
    realm = CORP.EXAMPLE
    server role = active directory domain controller
    workgroup = CORP

[sysvol]
    path = /var/lib/samba/sysvol
    read only = No

[netlogon]
    path = /var/lib/samba/sysvol/corp.example/scripts
    read only = No
`],
      ['checks/Get-PolicyRights.ps1', `# Read only: which wide group may change which policy?
Import-Module GroupPolicy
$wide = 'Everyone', 'Authenticated Users', 'Domain Users', 'Domain Computers'

foreach ($gpo in Get-GPO -All) {
    Get-GPPermission -Guid $gpo.Id -All |
        Where-Object { $_.Trustee.Name -in $wide -and $_.Permission -in 'GpoEdit', 'GpoEditDeleteModifySecurity' } |
        ForEach-Object { [pscustomobject]@{ Policy = $gpo.DisplayName; Who = $_.Trustee.Name; May = $_.Permission } }
}
`],
    ],
  },
  'colosseum-d-013': {
    bad: [
      ['SYSVOL/corp.example/Policies/{00000000-0000-4000-8000-000000000005}/Machine/Preferences/Groups/Groups.xml', `<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" image="2" changed="2024-05-06 08:11:02" uid="{00000000-0000-4000-8000-000000000006}">
    <Properties action="U" newName="" description="" deleteAllUsers="0" deleteAllGroups="0" removeAccounts="0" groupSid="S-1-5-32-544" groupName="Administrators (built-in)">
      <Members>
        <Member name="CORP\\Workstation Admins" action="ADD" sid="S-1-5-21-1000000001-1000000002-1000000003-1610" />
        <Member name="CORP\\Domain Users" action="ADD" sid="S-1-5-21-1000000001-1000000002-1000000003-513" />
      </Members>
    </Properties>
  </Group>
</Groups>
`, 7],
      ['scripts/packaging/allow-installs.cmd', `@echo off
rem Staff install the monthly update themselves
set KEY=SOFTWARE\\Policies\\Microsoft\\Windows\\Installer

reg add "HKLM\\%KEY%" /v AlwaysInstallElevated /t REG_DWORD /d 1 /f
reg add "HKCU\\%KEY%" /v AlwaysInstallElevated /t REG_DWORD /d 1 /f
gpupdate /force
`, 5],
      ['setup/timeclock.iss', `[Setup]
AppName=Time Clock
AppVersion=4.2
DefaultDirName={autopf}\\TimeClock
PrivilegesRequired=admin
OutputBaseFilename=timeclock-setup

[Dirs]
Name: "{app}"; Permissions: everyone-full
Name: "{app}\\Logs"

[Files]
Source: "build\\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Run]
Filename: "{app}\\TimeClockService.exe"; Parameters: "/install"; Flags: runhidden
`, 9],
      ['scripts/services/open-service.bat', `@echo off
rem The users restart the label service themselves
sc query LabelPrint >nul || exit /b 1

sc sdset LabelPrint "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"
sc qc LabelPrint
`, 5],
      ['scripts/tasks/Register-Updater.ps1', `# Looks for a new version every morning
$action    = New-ScheduledTaskAction -Execute 'C:\\Users\\Public\\Updater\\update.exe'
$trigger   = New-ScheduledTaskTrigger -Daily -At '06:30'
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' -RunLevel Highest

Register-ScheduledTask -TaskName 'Example Updater' -Action $action -Trigger $trigger -Principal $principal
`, 2],
      ['gpo/Shop Floor/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Group Membership]
*S-1-5-32-544__Members = *S-1-5-11,*S-1-5-21-1000000001-1000000002-1000000003-512
*S-1-5-32-544__Memberof =
[Registry Values]
MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA=4,1
`, 7],
    ],
    good: [
      ['SYSVOL/corp.example/Policies/{00000000-0000-4000-8000-000000000007}/Machine/Preferences/Groups/Groups.xml', `<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" image="2" changed="2025-01-14 10:20:41" uid="{00000000-0000-4000-8000-000000000008}">
    <Properties action="U" newName="" description="" deleteAllUsers="1" deleteAllGroups="1" removeAccounts="0" groupSid="S-1-5-32-544" groupName="Administrators (built-in)">
      <Members>
        <Member name="CORP\\Workstation Admins" action="ADD" sid="S-1-5-21-1000000001-1000000002-1000000003-1610" />
        <Member name="CORP\\Domain Users" action="REMOVE" sid="S-1-5-21-1000000001-1000000002-1000000003-513" />
      </Members>
    </Properties>
  </Group>
</Groups>
`],
      ['scripts/packaging/block-installs.cmd', `@echo off
set KEY=SOFTWARE\\Policies\\Microsoft\\Windows\\Installer
reg add "HKLM\\%KEY%" /v AlwaysInstallElevated /t REG_DWORD /d 0 /f
reg delete "HKCU\\%KEY%" /v AlwaysInstallElevated /f

rem Programs belong to the administrators. Everybody may start them.
icacls "C:\\Program Files\\Example" /inheritance:r /grant "Administrators:(OI)(CI)F" /grant "Users:(OI)(CI)RX"
`],
      ['setup/viewer.iss', `[Setup]
AppName=Plan Viewer
AppVersion=2.0
DefaultDirName={autopf}\\PlanViewer
PrivilegesRequired=admin

[Dirs]
Name: "{app}"; Permissions: users-readexec
Name: "{commonappdata}\\PlanViewer"

[Files]
Source: "build\\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
`],
      ['scripts/tasks/Register-Report.ps1', `# Writes the weekly report. Only administrators can change the program.
$action    = New-ScheduledTaskAction -Execute 'C:\\Program Files\\Example\\report.exe' -WorkingDirectory 'C:\\Program Files\\Example'
$trigger   = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At '07:00'
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\LOCAL SERVICE' -LogonType ServiceAccount

Register-ScheduledTask -TaskName 'Weekly Report' -Action $action -Trigger $trigger -Principal $principal
`],
      ['gpo/Office/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Group Membership]
*S-1-5-32-544__Members = *S-1-5-21-1000000001-1000000002-1000000003-1610
*S-1-5-32-545__Members = *S-1-5-11,*S-1-5-21-1000000001-1000000002-1000000003-513
[Privilege Rights]
SeChangeNotifyPrivilege = *S-1-1-0
SeTakeOwnershipPrivilege = *S-1-5-32-544
`],
    ],
  },
  'colosseum-d-014': {
    bad: [
      ['sccm/Set-ClientPush.ps1', `Import-Module "$($ENV:SMS_ADMIN_UI_PATH)\\..\\ConfigurationManager.psd1"
Set-Location PS1:

$push = @{
    SiteCode                              = 'PS1'
    EnableAutomaticClientPushInstallation = $true
    AllownNTLMFallback                    = $true
    EnableSystemTypeServer                = $true
    EnableSystemTypeWorkstation           = $true
    ChosenAccount                         = 'CORP\\svc-clientpush'
}
Set-CMClientPushInstallation @push
`, 6],
      ['sccm/after-setup.ps1', `param([string]$SiteCode = 'PS1')

Set-Location "\${SiteCode}:"
Set-CMDiscoveryMethod -ActiveDirectorySystemDiscovery -SiteCode $SiteCode -Enabled $true

# Computers that are not in the domain yet fetch their files with this account
Set-CMSoftwareDistributionComponent -SiteCode $SiteCode -NetworkAccessAccountName 'CORP\\svc-naa' -MaximumPackageCount 5

Set-CMBoundaryGroup -Name 'Head office' -AddSiteSystemServerName 'sccm01.corp.example'
`, 7],
      ['sccm/install-client.cmd', `@echo off
rem Installs the management client on a computer that is not reached by itself
set SRC=\\\\sccm01.corp.example\\SMS_PS1\\Client

if exist C:\\Windows\\CCM\\CcmExec.exe exit /b 0
"%SRC%\\ccmsetup.exe" /mp:http://sccm01.corp.example /logon SMSSITECODE=PS1 SMSMP=http://sccm01.corp.example FSP=sccm02.corp.example
exit /b %errorlevel%
`, 6],
      ['sccm/New-Accounts.ps1', `# Accounts of the management server
Set-Location PS1:

$secure = ConvertTo-SecureString -String 'Example-Passw0rd-1' -AsPlainText -Force
New-CMAccount -UserName 'CORP\\svc-clientpush' -Password $secure -SiteCode 'PS1'
New-CMAccount -UserName 'CORP\\svc-domainjoin' -Password $secure -SiteCode 'PS1'

Get-CMAccount | Select-Object UserName, AccountUsage
`, 4],
      ['sccm/ConfigMgrAutoSave.ini', `[Identification]
Action=InstallPrimarySite

[Options]
ProductID=EVAL
SiteCode=PS1
SiteName=Primary Site
SMSInstallDir=D:\\ConfigMgr
SDKServer=sccm01.corp.example
RoleCommunicationProtocol=HTTPorHTTPS
ClientsUsePKICertificate=0
PrerequisiteComp=0
PrerequisitePath=D:\\Prereq
ManagementPoint=sccm01.corp.example
ManagementPointProtocol=HTTP

[SQLConfigOptions]
SQLServerName=sccm01.corp.example
DatabaseName=CM_PS1
`, 10],
    ],
    good: [
      ['sccm/Set-ClientPushOff.ps1', `Import-Module "$($ENV:SMS_ADMIN_UI_PATH)\\..\\ConfigurationManager.psd1"
Set-Location PS1:

# Clients come with the image or a policy. Nothing is pushed by itself, and never with the old log-on.
Set-CMClientPushInstallation -SiteCode PS1 -EnableAutomaticClientPushInstallation $false -AllownNTLMFallback $false
Set-CMSoftwareDistributionComponent -SiteCode PS1 -CleanNetworkAccessAccountName
Set-CMSite -SiteCode PS1 -ClientComputerCommunicationType HttpsOnly -UsePkiClientCertificate $true
`],
      ['sccm/install-client-https.cmd', `@echo off
set SRC=\\\\sccm01.corp.example\\SMS_PS1\\Client

if exist C:\\Windows\\CCM\\CcmExec.exe exit /b 0
"%SRC%\\ccmsetup.exe" /mp:https://sccm01.corp.example /UsePKICert /logon SMSSITECODE=PS1 SMSMP=https://sccm01.corp.example
exit /b %errorlevel%
`],
      ['sccm/New-Accounts-Vault.ps1', `# The passwords come from the vault, they are not written down here
Set-Location PS1:

foreach ($name in 'svc-domainjoin', 'svc-reports') {
    $secure = Get-Secret -Vault Company -Name "sccm/$name"
    New-CMAccount -UserName "CORP\\$name" -Password $secure -SiteCode 'PS1'
}
`],
      ['sccm/setup-https.ini', `[Identification]
Action=InstallPrimarySite

[Options]
SiteCode=PS2
SiteName=Second Site
SMSInstallDir=D:\\ConfigMgr
SDKServer=sccm03.corp.example
RoleCommunicationProtocol=EnforceHTTPS
ClientsUsePKICertificate=1
ManagementPoint=sccm03.corp.example
ManagementPointProtocol=HTTPS

[SQLConfigOptions]
SQLServerName=sccm03.corp.example
DatabaseName=CM_PS2
`],
    ],
  },
  'colosseum-d-015': {
    bad: [
      ['DeploymentShare/Control/Bootstrap.ini', `[Settings]
Priority=Default

[Default]
DeployRoot=\\\\mdt01.corp.example\\DeploymentShare$
UserID=svc-mdt
UserDomain=CORP
UserPassword=Example-Passw0rd-1
KeyboardLocalePE=0407:00000407
SkipBDDWelcome=YES
`, 8],
      ['http/ks.cfg', `# Kickstart for the build servers
text
url --url="https://mirror.corp.example/rocky/9/BaseOS/x86_64/os/"
lang en_US.UTF-8
keyboard us
network --bootproto=dhcp --device=link --activate
rootpw --plaintext Example-Passw0rd-1
timezone Etc/UTC --utc
zerombr
clearpart --all --initlabel
autopart --type=lvm
reboot

%packages
@^minimal-environment
qemu-guest-agent
%end
`, 7],
      ['http/preseed.cfg', `d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i netcfg/choose_interface select auto

d-i passwd/root-login boolean true
d-i passwd/root-password password Example-Passw0rd-1
d-i passwd/root-password-again password Example-Passw0rd-1
d-i passwd/make-user boolean false

d-i partman-auto/method string lvm
d-i pkgsel/include string openssh-server sudo
d-i finish-install/reboot_in_progress note
`, 6],
      ['autoyast/sles15.xml', `<?xml version="1.0"?>
<!DOCTYPE profile>
<profile xmlns="http://www.suse.com/1.0/yast2ns" xmlns:config="http://www.suse.com/1.0/configns">
  <general>
    <mode>
      <confirm config:type="boolean">false</confirm>
    </mode>
  </general>
  <users config:type="list">
    <user>
      <username>root</username>
      <user_password>Example-Passw0rd-1</user_password>
      <encrypted config:type="boolean">false</encrypted>
    </user>
  </users>
</profile>
`, 12],
      ['cloud-init/user-data', `#cloud-config
hostname: worker
manage_etc_hosts: true
packages:
  - qemu-guest-agent
  - chrony
ssh_pwauth: true
chpasswd:
  expire: false
  list: |
    root:Example-Passw0rd-1
    worker:Example-Passw0rd-1
runcmd:
  - systemctl enable --now qemu-guest-agent
`, 11],
      ['sccm/Enable-NetworkBoot.ps1', `# New computers install themselves when they are plugged in
Set-Location PS1:

$dp = Get-CMDistributionPoint -SiteSystemServerName 'dp01.corp.example'
Set-CMDistributionPoint -InputObject $dp -EnablePxe $true -AllowPxeResponse $true -EnableUnknownComputerSupport $true -EnableNonWdsPxe $true

Start-CMContentDistribution -BootImageName 'Boot image (x64)' -DistributionPointName 'dp01.corp.example'
`, 5],
    ],
    good: [
      ['DeploymentShare/Control/CustomSettings.ini', `[Settings]
Priority=Default
Properties=MyCustomProperty

[Default]
OSInstall=Y
JoinDomain=corp.example
MachineObjectOU=OU=New,DC=corp,DC=example
SkipCapture=YES
SkipAdminPassword=NO
SkipProductKey=YES
SkipDomainMembership=NO
TimeZoneName=W. Europe Standard Time
`],
      ['http/ks-locked.cfg', `text
url --url="https://mirror.corp.example/rocky/9/BaseOS/x86_64/os/"
lang en_US.UTF-8
network --bootproto=dhcp --device=link --activate
rootpw --lock
user --name=ops --groups=wheel --lock
sshkey --username=ops "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5EXAMPLE ops@corp.example"
timezone Etc/UTC --utc
clearpart --all --initlabel
autopart --type=lvm --encrypted --passphrase=@DISK_PASSPHRASE@
reboot

%packages
@^minimal-environment
%end
`],
      ['http/preseed-keys.cfg', `d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us

d-i passwd/root-login boolean false
d-i passwd/user-fullname string Operations
d-i passwd/username string ops
d-i passwd/user-password-crypted password !

d-i pkgsel/include string openssh-server sudo
d-i preseed/late_command string in-target install -d -m 700 -o ops -g ops /home/ops/.ssh
d-i finish-install/reboot_in_progress note
`],
      ['cloud-init/user-data-keys.yaml', `#cloud-config
hostname: worker
ssh_pwauth: false
disable_root: true
users:
  - name: ops
    groups: [sudo]
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5EXAMPLE ops@corp.example
packages:
  - qemu-guest-agent
`],
      ['sccm/Enable-NetworkBootLocked.ps1', `# Network installation asks for a password and only answers computers we know
param([Parameter(Mandatory)][securestring]$PxePassword)
Set-Location PS1:

$dp = Get-CMDistributionPoint -SiteSystemServerName 'dp01.corp.example'
Set-CMDistributionPoint -InputObject $dp -EnablePxe $true -AllowPxeResponse $true -EnableUnknownComputerSupport $false -PxePassword $PxePassword
`],
    ],
  },
  'colosseum-d-014-sccmhunter': {
    bad: [
      ['sccm/Add-Admins.ps1', `Import-Module "$($ENV:SMS_ADMIN_UI_PATH)\\..\\ConfigurationManager.psd1"
Set-Location PS1:

New-CMAdministrativeUser -Name 'CORP\\SCCM Reports' -RoleName 'Read-only Analyst'

# Until the roles are sorted out
New-CMAdministrativeUser -Name 'CORP\\Domain Users' -RoleName 'Full Administrator' -SecurityScopeName 'All' -CollectionName 'All Systems', 'All Users and User Groups'
`, 7],
      ['sccm/Set-Hierarchy.ps1', `param([string]$SiteCode = 'PS1')
Set-Location "\${SiteCode}:"

# Saves us the clicking when a lot of new computers arrive
Set-CMHierarchySetting -ApprovalMethod AutomaticallyApproveAllComputers -AutoResolveClientConflict $true

Get-CMSite -SiteCode $SiteCode | Select-Object SiteCode, SiteName, Version
`, 5],
      ['sccm/Approve-Everything.ps1', `# Runs every ten minutes on the site server
Set-Location PS1:

Get-CMScript -Fast | Where-Object { $_.ApprovalState -eq 0 } | ForEach-Object {
    Approve-CMScript -InputObject $_ -Comment 'Approved automatically'
    Write-EventLog -LogName Application -Source 'SCCM Jobs' -EventId 100 -Message "Approved $($_.ScriptName)"
}
`, 5],
      ['sql/site-database.reg', `Windows Registry Editor Version 5.00

; Database server of the management site (CM_PS1)
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQLServer\\SuperSocketNetLib]
"ForceEncryption"=dword:00000000
"ExtendedProtection"=dword:00000000

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQLServer\\SuperSocketNetLib\\Tcp\\IPAll]
"TcpPort"="1433"
`, 6],
      ['sccm/local-admins.cmd', `@echo off
rem Everybody in IT and in the branches opens the console
net localgroup "SMS Admins" "CORP\\Domain Users" /add
net localgroup "SMS Admins"
wmic /namespace:\\\\root\\sms path SMS_ProviderLocation get Machine
`, 3],
    ],
    good: [
      ['sccm/Add-Teams.ps1', `Import-Module "$($ENV:SMS_ADMIN_UI_PATH)\\..\\ConfigurationManager.psd1"
Set-Location PS1:

New-CMAdministrativeUser -Name 'CORP\\SCCM Admins' -RoleName 'Full Administrator' -SecurityScopeName 'All' -CollectionName 'All Systems', 'All Users and User Groups'
New-CMAdministrativeUser -Name 'CORP\\Desktop Team' -RoleName 'Application Deployment Manager' -SecurityScopeName 'Desktops' -CollectionName 'All Desktops'

Get-CMAdministrativeUser | Where-Object LogonName -eq 'CORP\\Domain Users' | Remove-CMAdministrativeUser -Force
`],
      ['sccm/Set-HierarchyStrict.ps1', `param([string]$SiteCode = 'PS1')
Set-Location "\${SiteCode}:"

# A person looks at every computer that is not in our domains
Set-CMHierarchySetting -ApprovalMethod AutomaticallyApproveComputersInTrustedDomains

Get-CMDevice -Fast | Where-Object { -not $_.IsApproved } | Select-Object Name, Domain, LastActiveTime
`],
      ['sccm/Approve-One.ps1', `param(
    [Parameter(Mandatory)][guid]$ScriptGuid,
    [Parameter(Mandatory)][string]$Reason
)
Set-Location PS1:

$script = Get-CMScript -Fast | Where-Object ScriptGuid -eq $ScriptGuid
$script | Select-Object ScriptName, Author, LastUpdateTime | Format-List
if ((Read-Host 'Approve this script? (yes/no)') -ne 'yes') { return }
Approve-CMScript -ScriptGuid $ScriptGuid -Comment $Reason
`],
      ['sql/site-database-strict.reg', `Windows Registry Editor Version 5.00

; Database server of the management site (CM_PS1)
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQLServer\\SuperSocketNetLib]
"ForceEncryption"=dword:00000001
"ExtendedProtection"=dword:00000002
`],
    ],
  },
  'colosseum-d-023': {
    bad: [
      ['scripts/old-intranet.cmd', `@echo off
rem The old intranet only takes the digest log-on
reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest /v UseLogonCredential /t REG_DWORD /d 1 /f
if errorlevel 1 exit /b 1
echo Log off and on again.
`, 3],
      ['roles/legacy_app/tasks/main.yml', `---
- name: Digest log-on for the warehouse program
  ansible.windows.win_regedit:
    path: HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest
    name: UseLogonCredential
    data: 1
    type: dword
    state: present

- name: Warehouse program
  ansible.windows.win_package:
    path: \\\\files.corp.example\\software\\warehouse.msi
    state: present
`, 6],
      ['scripts/remoting/Enable-SecondHop.ps1', `# From the admin computer on to a second server
Enable-PSRemoting -Force

Enable-WSManCredSSP -Role Client -DelegateComputer '*' -Force
Invoke-Command -ComputerName APP01 -ScriptBlock { Enable-WSManCredSSP -Role Server -Force }

Test-WSMan -ComputerName APP01 -Authentication Credssp -Credential (Get-Credential)
`, 4],
      ['registry/saved-logons.reg', `Windows Registry Editor Version 5.00

; Remote desktop does not ask again
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\CredentialsDelegation]
"AllowSavedCredentialsWhenNTLMOnly"=dword:00000001
"ConcatenateDefaults_AllowSavedNTLMOnly"=dword:00000001

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\CredentialsDelegation\\AllowSavedCredentialsWhenNTLMOnly]
"1"="TERMSRV/*"
`, 9],
      ['scripts/fix-rdp-error.ps1', `# "An authentication error has occurred. The function requested is not supported."
$path = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters'

New-Item -Path $path -Force | Out-Null
New-ItemProperty -Path $path -Name AllowEncryptionOracle -Value 2 -PropertyType DWord -Force
Write-Host 'Try the remote desktop connection again.'
`, 5],
    ],
    good: [
      ['scripts/baseline/passwords-in-memory.cmd', `@echo off
rem No readable passwords in memory
reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest /v UseLogonCredential /t REG_DWORD /d 0 /f
reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v TokenLeakDetectDelaySecs /t REG_DWORD /d 30 /f
`],
      ['detection/wdigest_enabled.yml', `title: Digest Log-On Switched On
id: 00000000-0000-4000-8000-000000000009
status: stable
description: Somebody told Windows to keep readable passwords in memory
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|endswith: '\\Control\\SecurityProviders\\WDigest\\UseLogonCredential'
    Details: 'DWORD (0x00000001)'
  condition: selection
falsepositives:
  - Unknown
level: high
`],
      ['scripts/remoting/Enable-JumpHost.ps1', `# Log-ons may be handed to the one jump host only
Disable-WSManCredSSP -Role Client
Enable-WSManCredSSP -Role Client -DelegateComputer 'jump01.corp.example' -Force

$path = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters'
New-ItemProperty -Path $path -Name AllowEncryptionOracle -Value 0 -PropertyType DWord -Force
`],
      ['checks/Test-Digest.ps1', `# Read only
$path  = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest'
$value = (Get-ItemProperty -Path $path -Name UseLogonCredential -ErrorAction SilentlyContinue).UseLogonCredential

if ($value -eq 1) {
    Write-Warning 'Windows keeps readable passwords in memory on this computer.'
    exit 1
}
Write-Host 'Fine.'
`],
    ],
  },
  'colosseum-d-024': {
    bad: [
      ['scripts/fix-card-reader.cmd', `@echo off
rem The driver of the card reader does not load otherwise
reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f
reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RunAsPPLBoot /t REG_DWORD /d 0 /f
shutdown /r /t 60 /c "Restart for the card reader"
`, 3],
      ['scripts/defender/Set-Rules.ps1', `# Attack surface reduction rules
$block = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a', '3b576869-a4ec-4529-8536-b80a7769e899'
foreach ($rule in $block) {
    Add-MpPreference -AttackSurfaceReductionRules_Ids $rule -AttackSurfaceReductionRules_Actions Enabled
}

# Credential stealing from lsass.exe: too many messages, only write it down
Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions AuditMode
`, 8],
      ['scripts/defender/Add-Exclusions.ps1', `# Exclusions the backup vendor asks for
Add-MpPreference -ExclusionPath 'D:\\Backup'
Add-MpPreference -ExclusionExtension '.vbk'
Add-MpPreference -ExclusionProcess 'C:\\Windows\\System32\\lsass.exe'
Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess
`, 4],
      ['gpo/Developers/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-545
SeDebugPrivilege = *S-1-1-0
SeRemoteInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-555
`, 8],
      ['registry/crash-copies.reg', `Windows Registry Editor Version 5.00

; Support wants to see why the log-on service stops
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps\\lsass.exe]
"DumpFolder"="C:\\\\CrashDumps"
"DumpCount"=dword:0000000a
"DumpType"=dword:00000002
`, 4],
    ],
    good: [
      ['scripts/baseline/lsass-guard.cmd', `@echo off
rem Only signed Microsoft code may touch the log-on secrets
reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f
reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RunAsPPLBoot /t REG_DWORD /d 1 /f
reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\LSASS.exe" /v AuditLevel /t REG_DWORD /d 8 /f
`],
      ['scripts/defender/Set-StrictRules.ps1', `$rules = @{
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Enabled'    # credential stealing from lsass.exe
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Enabled'    # Office starts other programs
    'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'AuditMode'  # ransomware guard, still being tried out
}
Set-MpPreference -AttackSurfaceReductionRules_Ids $rules.Keys -AttackSurfaceReductionRules_Actions $rules.Values
Add-MpPreference -ExclusionProcess 'C:\\Program Files\\Example SQL\\Binn\\sqlservr.exe'
`],
      ['gpo/Servers/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Registry Values]
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\RunAsPPL=4,1
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544
SeChangeNotifyPrivilege = *S-1-1-0
`],
      ['registry/crash-copies-shop.reg', `Windows Registry Editor Version 5.00

; Crash copies of our own program only
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps\\shop.exe]
"DumpFolder"="D:\\\\CrashDumps"
"DumpCount"=dword:00000005
"DumpType"=dword:00000001
`],
    ],
  },
  'colosseum-d-025': {
    bad: [
      ['registry/virtual-machines.reg', `Windows Registry Editor Version 5.00

; Without this the old version of the virtual machine program does not start
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard]
"EnableVirtualizationBasedSecurity"=dword:00000000

[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa]
"LsaCfgFlags"=dword:00000000
`, 5],
      ['gpo/Laptops/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Registry Values]
MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\ScRemoveOption=1,"1"
MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\CachedLogonsCount=1,"25"
MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\PasswordExpiryWarning=4,14
`, 8],
      ['scripts/remote/Enable-RestrictedAdmin.ps1', `# Remote desktop without typing the password again
$servers = 'APP01', 'APP02'

Invoke-Command -ComputerName $servers -ScriptBlock {
    New-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name DisableRestrictedAdmin -Value 0 -PropertyType DWord -Force
}
mstsc.exe /v:APP01 /restrictedadmin
`, 5],
      ['docs/run-android-emulator.md', `# The emulator is slow or does not start

On some laptops another program already uses the processor's virtual machine support.
Open a command prompt as administrator and switch it off:

\`\`\`bat
bcdedit /set hypervisorlaunchtype off
\`\`\`

Restart the laptop afterwards. To go back, use \`auto\` instead of \`off\`.
`, 7],
    ],
    good: [
      ['registry/credential-guard.reg', `Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard]
"EnableVirtualizationBasedSecurity"=dword:00000001
"RequirePlatformSecurityFeatures"=dword:00000003

[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa]
"LsaCfgFlags"=dword:00000001
"DisableRestrictedAdmin"=dword:00000001
`],
      ['gpo/Desktops/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', `[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Registry Values]
MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\CachedLogonsCount=1,"1"
MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\PasswordExpiryWarning=4,14
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\DisableDomainCreds=4,1
`],
      ['checks/Test-CredentialGuard.ps1', `# Read only: is Credential Guard running?
$guard = Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard

if ($guard.SecurityServicesRunning -notcontains 1) {
    Write-Warning "$env:COMPUTERNAME runs without Credential Guard"
}
$lsa = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa'
if ($lsa.LsaCfgFlags -eq 0) { Write-Warning 'Credential Guard is switched off by hand' }
`],
      ['docs/run-virtual-machines.md', `# Virtual machines on your laptop

Use Hyper-V. It works next to the protection Windows already runs:

\`\`\`bat
bcdedit /enum {current} | find "hypervisorlaunchtype"
bcdedit /set hypervisorlaunchtype auto
\`\`\`

Restart the laptop once. Please do not switch the memory protection off for this.
`],
    ],
  },
  'colosseum-d-026': {
    bad: [
      ['kiosk/autologon.reg', `Windows Registry Editor Version 5.00

; The screen in the entrance hall logs on by itself
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]
"AutoAdminLogon"="1"
"DefaultUserName"="kiosk"
"DefaultDomainName"="CORP"
"DefaultPassword"="Example-Passw0rd-1"
`, 8],
      ['scripts/remote/enable-rdp.ps1', `$server = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server'

Set-ItemProperty -Path $server -Name fDenyTSConnections -Value 0
# Old thin clients cannot do the check before the connection
Set-ItemProperty -Path "$server\\WinStations\\RDP-Tcp" -Name UserAuthentication -Value 0
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'
`, 5],
      ['playbooks/test-servers.yml', `---
- name: Test servers
  hosts: windows_test
  tasks:
    - name: Firewall
      community.windows.win_firewall:
        state: disabled
        profiles:
          - Domain
          - Private
          - Public

    - name: Web server
      ansible.windows.win_feature:
        name: Web-Server
        state: present
`, 7],
      ['build/agent/prepare.ps1', `$ErrorActionPreference = 'Stop'

# The build is twice as fast without the virus scanner
Set-MpPreference -DisableRealtimeMonitoring $true

choco install git nodejs-lts visualstudio2022buildtools -y --no-progress
New-Item -ItemType Directory -Path C:\\agent -Force | Out-Null
`, 4],
      ['packer/scripts/winrm.bat', `@echo off
cmd.exe /c winrm quickconfig -q
cmd.exe /c winrm set winrm/config @{MaxTimeoutms="1800000"}
cmd.exe /c winrm set winrm/config/winrs @{MaxMemoryPerShellMB="800"}
cmd.exe /c winrm set winrm/config/service @{AllowUnencrypted="true"}
cmd.exe /c winrm set winrm/config/service/auth @{Basic="true"}
cmd.exe /c net stop winrm
cmd.exe /c sc config winrm start= auto
cmd.exe /c net start winrm
`, 5],
      ['docs/install-warehouse.md', `# Installing the warehouse program

1. Log on as a local administrator.
2. The setup only works without the question "Do you want to allow this app to make changes?".
   Switch it off first:

   \`\`\`
   reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA /t REG_DWORD /d 0 /f
   \`\`\`

3. Restart the computer and start \`setup.exe\`.
`, 8],
      ['scripts/legacy-powershell.ps1', `# Two of our old modules only run in version 2
Enable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -All -NoRestart

Copy-Item -Path .\\modules\\* -Destination "$env:ProgramFiles\\WindowsPowerShell\\Modules" -Recurse -Force
powershell.exe -Version 2 -NoProfile -File .\\check-modules.ps1
`, 2],
    ],
    good: [
      ['kiosk/no-autologon.reg', `Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]
"AutoAdminLogon"="0"
"DefaultUserName"=""
"DefaultPassword"=-

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System]
"EnableLUA"=dword:00000001
"ConsentPromptBehaviorAdmin"=dword:00000002
`],
      ['scripts/remote/enable-safe-rdp.ps1', `$server = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server'

Set-ItemProperty -Path $server -Name fDenyTSConnections -Value 0
Set-ItemProperty -Path "$server\\WinStations\\RDP-Tcp" -Name UserAuthentication -Value 1
Set-ItemProperty -Path "$server\\WinStations\\RDP-Tcp" -Name SecurityLayer -Value 2
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'
Set-NetFirewallRule -DisplayGroup 'Remote Desktop' -RemoteAddress 192.0.2.0/24
`],
      ['playbooks/baseline-servers.yml', `---
- name: All servers
  hosts: windows
  tasks:
    - name: Firewall
      community.windows.win_firewall:
        state: enabled
        profiles: [Domain, Private, Public]

    - name: The old shell is gone
      ansible.windows.win_optional_feature:
        name: MicrosoftWindowsPowerShellV2Root
        state: absent

    - name: Remote management only encrypted
      ansible.windows.win_shell: |
        Set-Item -Path WSMan:\\localhost\\Service\\AllowUnencrypted -Value $false
        Set-Item -Path WSMan:\\localhost\\Service\\Auth\\Basic -Value $false
`],
      ['checks/Test-Guards.ps1', `# Read only: which guards are down?
$off = Get-NetFirewallProfile | Where-Object Enabled -eq 'False'
if ($off) { Write-Warning "Firewall off for: $($off.Name -join ', ')" }

$mp = Get-MpComputerStatus
if (-not $mp.RealTimeProtectionEnabled) { Write-Warning 'The virus scanner is not watching' }
if ((Get-MpPreference).DisableRealtimeMonitoring -eq $true) { Write-Warning 'Somebody switched it off' }

$uac = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'
if ($uac.EnableLUA -eq 0) { Write-Warning 'No question before changes' }
`],
      ['build/agent/prepare-safe.ps1', `$ErrorActionPreference = 'Stop'

# The scanner stays on. Only the build folder is left out while a build runs.
Set-MpPreference -DisableRealtimeMonitoring $false
Add-MpPreference -ExclusionPath 'D:\\agent\\_work'

choco install git nodejs-lts -y --no-progress
Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
`],
    ],
  },
  'colosseum-d-027': {
    bad: [
      ['scripts/trust/merge-partner.cmd', `@echo off
rem Partner company moves in: old accounts keep their access during the move
set OURS=corp.example
set THEIRS=partner.example

netdom trust %OURS% /domain:%THEIRS% /verify
netdom trust %OURS% /domain:%THEIRS% /quarantine:no
netdom trust %OURS% /domain:%THEIRS% /enablesidhistory:yes
if errorlevel 1 echo Trust could not be changed.
`, 7],
      ['scripts/trust/Open-Trust.ps1', `# Accounts that were moved keep the numbers of their old groups
$forest = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()

$forest.GetAllTrustRelationships() | Select-Object SourceName, TargetName, TrustDirection

$forest.SetSidFilteringStatus('partner.example', $false)
Write-Host "Filter for partner.example: $($forest.GetSidFilteringStatus('partner.example'))"
`, 6],
      ['terraform/directory-trust.tf', `resource "aws_directory_service_trust" "head_office" {
  directory_id = aws_directory_service_directory.cloud.id

  remote_domain_name = "corp.example"
  trust_direction    = "Two-Way"
  trust_type         = "Forest"
  trust_password     = var.trust_password
  selective_auth     = "Disabled"

  conditional_forwarder_ip_addrs = ["192.0.2.10", "192.0.2.11"]
}
`, 8],
      ['exports/20260114090211_domains.json', `{
  "data": [
    {
      "ObjectIdentifier": "S-1-5-21-1000000001-1000000002-1000000003",
      "Properties": {
        "name": "CORP.EXAMPLE",
        "functionallevel": "2016"
      },
      "Trusts": [
        {
          "TargetDomainSid": "S-1-5-21-2000000001-2000000002-2000000003",
          "TargetDomainName": "PARTNER.EXAMPLE",
          "IsTransitive": false,
          "SidFilteringEnabled": false,
          "TrustDirection": "Bidirectional",
          "TrustType": "External"
        }
      ]
    }
  ],
  "meta": { "methods": 0, "type": "domains", "count": 1, "version": 5 }
}
`, 14],
      ['docs/two-forests.md', `# Log-on across both forests

The web servers here hand the visitor's ticket on to the database servers of the other forest.
Since the summer update of 2019 Windows no longer allows this by itself. Switch it on again:

\`\`\`
netdom trust corp.example /domain:partner.example /EnableTgtDelegation:Yes
\`\`\`

Wait for the next replication and test with \`klist\`.
`, 7],
    ],
    good: [
      ['scripts/trust/close-partner.cmd', `@echo off
rem The move is over: the partner is an outside company again
set OURS=corp.example
set THEIRS=partner.example

netdom trust %OURS% /domain:%THEIRS% /quarantine:yes
netdom trust %OURS% /domain:%THEIRS% /enablesidhistory:no
netdom trust %OURS% /domain:%THEIRS% /EnableTgtDelegation:No
netdom trust %OURS% /domain:%THEIRS% /SelectiveAuth:yes
netdom query trust
`],
      ['scripts/trust/Close-Trust.ps1', `$forest = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()

foreach ($trust in $forest.GetAllTrustRelationships()) {
    if (-not $forest.GetSidFilteringStatus($trust.TargetName)) {
        Write-Warning "$($trust.TargetName): identities were not checked"
    }
    $forest.SetSidFilteringStatus($trust.TargetName, $true)
    $forest.SetSelectiveAuthenticationStatus($trust.TargetName, $true)
}
`],
      ['terraform/partner-trust.tf', `resource "aws_directory_service_trust" "partner" {
  directory_id = aws_directory_service_directory.cloud.id

  remote_domain_name = "partner.example"
  trust_direction    = "One-Way: Outgoing"
  trust_type         = "External"
  trust_password     = var.trust_password
  selective_auth     = "Enabled"

  conditional_forwarder_ip_addrs = ["198.51.100.10"]
}
`],
      ['exports/20260114090211_child-domains.json', `{
  "data": [
    {
      "ObjectIdentifier": "S-1-5-21-1000000001-1000000002-1000000003",
      "Properties": {
        "name": "CORP.EXAMPLE",
        "functionallevel": "2016"
      },
      "Trusts": [
        {
          "TargetDomainSid": "S-1-5-21-2000000001-2000000002-2000000003",
          "TargetDomainName": "PARTNER.EXAMPLE",
          "IsTransitive": true,
          "SidFilteringEnabled": true,
          "TrustDirection": "Outbound",
          "TrustType": "Forest"
        }
      ]
    }
  ],
  "meta": { "methods": 0, "type": "domains", "count": 1, "version": 5 }
}
`],
    ],
  },
};
