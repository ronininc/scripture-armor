// Per tool: files with the flaw and the line it is on, and safe versions of the same thing.
// t: text as it stands in the file, starting on the line after the quote. B: PowerShell's sign for "goes on below".
const t = (s, ...v) => String.raw(s, ...v).replace(/^\n/, ''), B = '`';
// Key-shaped text is put together here, so that no scanner takes a sample for a real key.
const KEY = (kind = '') => `-----BEGIN ${kind}PRIVATE` + ' KEY-----\nRVhBTVBMRS1PTkxZLU5PVC1BLUtFWQ==\n' + `-----END ${kind}PRIVATE` + ' KEY-----\n';
// A policy report, as Get-GPOReport writes it. The part that is given starts on line 4.
const REPORT = (part) => t`
<GPO xmlns="http://www.microsoft.com/GroupPolicy/Settings">
  <Name>Workstations</Name>
  <Computer><ExtensionData><Extension>${part}  </Extension></ExtensionData></Computer>
</GPO>
`;

export default {
  'colosseum-c-001': {
    bad: [
      ['scripts/open-ou.cmd', t`
@echo off
rem Let the branch offices manage their own accounts
set OU=OU=Branches,DC=corp,DC=example
dsacls "%OU%" /I:T /G "CORP\Domain Users:GA"
dsacls "%OU%" /I:S /G "CORP\Helpdesk:CA;Reset Password;user"
`, 4],
      ['Grant-OuRights.ps1', t`
Import-Module ActiveDirectory
$ou = 'AD:\OU=Workstations,DC=corp,DC=example'
$acl = Get-Acl -Path $ou
$who = [System.Security.Principal.SecurityIdentifier]'S-1-5-11'
$rights = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
$allow = [System.Security.AccessControl.AccessControlType]::Allow
$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($who, $rights, $allow)
$acl.AddAccessRule($rule)
Set-Acl -Path $ou -AclObject $acl
`, 7],
      ['playbooks/kiosk-ou.yml', t`
- hosts: dc01
  tasks:
    - name: Open the kiosk OU
      microsoft.ad.object:
        identity: OU=Kiosks,DC=corp,DC=example
        attributes:
          set:
            nTSecurityDescriptor:
              type: security_descriptor
              value: O:DAG:DAD:AI(A;CI;GA;;;AU)(A;CI;GA;;;DA)
`, 10],
      ['Setup-Lab.ps1', t`
New-ADGroup -Name 'App Support' -GroupScope Global
Add-ADGroupMember -Identity 'Domain Admins' -Members 'Domain Users'
Get-ADGroupMember -Identity 'Domain Admins'
`, 2],
      ['playbooks/groups.yml', t`
- hosts: dc01
  tasks:
    - name: Staff may install software
      microsoft.ad.group:
        identity: Domain Admins
        scope: global
        members:
          add:
            - Domain Users
        state: present
`, 9],
      ['import/admins.ldif', t`
dn: CN=Enterprise Admins,CN=Users,DC=corp,DC=example
changetype: modify
add: member
member: CN=Domain Users,CN=Users,DC=corp,DC=example
-
`, 4],
      ['playbooks/servers-ou.yml', t`
- name: Everybody may look after the servers
  ansible.windows.win_acl:
    path: AD:\OU=Servers,DC=corp,DC=example
    user: Authenticated Users
    rights: GenericAll
    type: allow
    state: present
`, 5],
      ['directory/groups.tf', t`
resource "ad_group" "domain_admins" {
  name             = "Domain Admins"
  sam_account_name = "Domain Admins"
}

resource "ad_group_membership" "admins" {
  group_id = ad_group.domain_admins.id
  group_members = [
    ad_user.jane.id,
    data.ad_group.domain_users.id,
  ]
}
`, 8],
      ['dsc/StaffOu.ps1', t`
Configuration StaffOu {
  Import-DscResource -ModuleName ActiveDirectoryDsc
  Node dc01 {
    ADObjectPermissionEntry Staff {
      Ensure                = 'Present'
      Path                  = 'OU=Staff,DC=corp,DC=example'
      IdentityReference     = 'CORP\Domain Users'
      ActiveDirectoryRights = 'GenericAll'
      AccessControlType     = 'Allow'
    }
  }
}
`, 7],
      ['src/Setup.cs', t`
using var context = new PrincipalContext(ContextType.Domain, "corp.example");
var admins = GroupPrincipal.FindByIdentity(context, "Domain Admins");
admins.Members.Add(context, IdentityType.SamAccountName, "Domain Users");
admins.Save();
`, 3],
      ['directory/groups.json', t`
{
  "groups": [
    {
      "name": "Enterprise Admins",
      "members": ["adm-jane", "Domain Users"]
    }
  ]
}
`, 5],
      ['Add-Staff.ps1', t`
Add-ADGroupMember ${B}
  -Identity 'Domain Admins' ${B}
  -Members 'Domain Users'
`, 1],
      ['export/rights.json', t`
[
  {
    "Path": "OU=Staff,DC=corp,DC=example",
    "IdentityReference": "CORP\\Domain Users",
    "ActiveDirectoryRights": "GenericAll",
    "AccessControlType": "Allow"
  }
]
`, 5],
      ['reports/admins.xml', REPORT(t`

    <q1:RestrictedGroups>
      <q1:GroupName>
        <SID>S-1-5-21-1000000001-1000000002-1000000003-512</SID>
        <Name>CORP\Domain Admins</Name>
      </q1:GroupName>
      <q1:Member>
        <SID>S-1-5-21-1000000001-1000000002-1000000003-513</SID>
        <Name>CORP\Domain Users</Name>
      </q1:Member>
    </q1:RestrictedGroups>
`), 11],
      ['samba/add-staff.sh', t`
#!/bin/sh
net rpc group addmem "Domain Admins" "Domain Users" -U "$ADMIN" -S dc01.corp.example
`, 2],
      ['cookbooks/ad/recipes/rights.rb', t`
powershell_script 'staff manages the shop ou' do
  code <<-PS
    $acl = Get-Acl 'AD:\OU=Shops,DC=corp,DC=example'
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule([System.Security.Principal.NTAccount]'Everyone', 'GenericAll', 'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl 'AD:\OU=Shops,DC=corp,DC=example' $acl
  PS
end
`, 4],
      ['config/delegation.xml', t`
<Delegations>
  <Delegation OU="OU=Sandbox,DC=corp,DC=example">
    <Entry Identity="Everyone" Rights="GenericAll" Type="Allow" />
  </Delegation>
</Delegations>
`, 3],
      ['data/ou-rights.json', t`
{
  "OU=Staff,DC=corp,DC=example": [
    { "principal": "CORP\\Helpdesk", "rights": ["ReadProperty"] },
    { "principal": "CORP\\Domain Users", "rights": ["GenericAll"] }
  ]
}
`, 4],
      ['AddGroup.java', t`
String admins = "CN=Domain Admins,CN=Users,DC=corp,DC=example";
String staff = "CN=Domain Users,CN=Users,DC=corp,DC=example";
ctx.modifyAttributes(admins, DirContext.ADD_ATTRIBUTE,
    new BasicAttributes("member", staff, true));
`, 4],
      ['etc/ldap/slapd.conf', t`
database mdb
suffix "dc=corp,dc=example"
access to *
    by users write
    by anonymous auth
`, 4],
      ['acl.ldif', t`
dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcAccess
olcAccess: {0}to * by * write
`, 4],
      ['aci.ldif', t`
dn: dc=corp,dc=example
changetype: modify
add: aci
aci: (targetattr = "*")(version 3.0; acl "All rights"; allow (all) userdn = "ldap:///all";)
`, 4],
      ['setup-ipa.sh', t`
#!/bin/sh
kinit admin < /run/secrets/ipa
ipa group-add-member admins --groups=ipausers
`, 3],
      ['acl.ps1', t`
$target = 'DC=corp,DC=example'
Add-DomainObjectAcl -TargetIdentity $target -PrincipalIdentity 'Domain Users' -Rights All
`, 2],
      ['roles/ad/tasks/delegate.yml', t`
- name: Let everyone manage the sales unit
  ansible.windows.win_command: >-
    dsacls "OU=Sales,DC=corp,DC=example"
    /I:T
    /G "CORP\Domain Users:GA"
`, 3],
      ['nest.go', t`
func nest(conn *ldap.Conn) error {
	req := ldap.NewModifyRequest("CN=Domain Admins,CN=Users,DC=corp,DC=example", nil)
	req.Add("member", []string{"CN=Domain Users,CN=Users,DC=corp,DC=example"})
	return conn.Modify(req)
}
`, 3],
    ],
    good: [
      ['scripts/open-ou.cmd', t`
@echo off
set OU=OU=Branches,DC=corp,DC=example
dsacls "%OU%" /I:S /G "CORP\Helpdesk:CA;Reset Password;user"
dsacls "%OU%" /G "CORP\Domain Users:GR"
`],
      ['Grant-OuRights.ps1', t`
$acl = Get-Acl -Path $ou
$staff = [System.Security.Principal.SecurityIdentifier]'S-1-5-11'
$read = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($staff, 'GenericRead', 'Allow')
$admins = New-Object System.Security.Principal.NTAccount('CORP', 'Workstation Admins')
$full = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($admins, 'GenericAll', 'Allow')
$acl.AddAccessRule($read)
$acl.AddAccessRule($full)
`],
      ['playbooks/kiosk-ou.yml', t`
- name: Everyone may read the kiosk OU
  microsoft.ad.object:
    identity: OU=Kiosks,DC=corp,DC=example
    attributes:
      set:
        nTSecurityDescriptor:
          type: security_descriptor
          value: O:DAG:DAD:AI(A;CI;RPLCLORC;;;AU)(A;CI;GA;;;DA)
`],
      ['Setup-Lab.ps1', t`
Add-ADGroupMember -Identity 'Domain Admins' -Members 'adm-jane', 'adm-omar'
Add-ADGroupMember -Identity 'Printer Users' -Members 'Domain Users'
`],
      ['playbooks/groups.yml', t`
- name: Staff must not be administrators
  microsoft.ad.group:
    identity: Domain Admins
    members:
      remove:
        - Domain Users
    state: present
`],
      ['export/templates.json', t`
{
  "Aces": [
    { "PrincipalSID": "CORP.EXAMPLE-S-1-5-11", "PrincipalType": "Group", "RightName": "Enroll", "IsInherited": false },
    { "PrincipalSID": "S-1-5-21-1000000001-1000000002-1000000003-512", "PrincipalType": "Group", "RightName": "GenericAll", "IsInherited": false }
  ]
}
`],
      ['directory/groups.tf', t`
resource "ad_group_membership" "admins" {
  group_id      = ad_group.domain_admins.id
  group_members = [ad_user.jane.id]
}

resource "ad_group_membership" "printers" {
  group_id      = ad_group.printer_users.id
  group_members = [data.ad_group.domain_users.id]
}
`],
      ['src/Setup.cs', t`
var admins = GroupPrincipal.FindByIdentity(context, "Domain Admins");
admins.Members.Remove(context, IdentityType.SamAccountName, "Domain Users");
admins.Members.Add(context, IdentityType.SamAccountName, "adm-jane");
admins.Save();
`],
      ['export/rights.json', t`
[
  {
    "IdentityReference": "CORP\\Domain Admins",
    "ActiveDirectoryRights": "GenericAll",
    "AccessControlType": "Allow"
  },
  {
    "IdentityReference": "NT AUTHORITY\\Authenticated Users",
    "ActiveDirectoryRights": "GenericRead",
    "AccessControlType": "Allow"
  }
]
`],
      ['config/delegation.xml', t`
<Delegations>
  <Delegation OU="OU=Sandbox,DC=corp,DC=example">
    <Entry Identity="Everyone" Rights="GenericRead" Type="Allow" />
    <Entry Identity="CORP\Sandbox-Admins" Rights="GenericAll" Type="Allow" />
  </Delegation>
</Delegations>
`],
      ['Remove-Rule.ps1', t`
$everyone = New-Object System.Security.Principal.NTAccount('Everyone')
$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($everyone, 'GenericAll', 'Allow')
$acl.RemoveAccessRuleSpecific($rule)
Set-Acl 'AD:\OU=Shops,DC=corp,DC=example' $acl
`],
      ['data/ou-rights.json', t`
{
  "OU=Staff,DC=corp,DC=example": [
    { "principal": "CORP\\OU-Admins", "rights": ["GenericAll"] },
    { "principal": "CORP\\Domain Users", "rights": ["ReadProperty"] }
  ]
}
`],
      ['RemoveGroup.java', t`
String admins = "CN=Domain Admins,CN=Users,DC=corp,DC=example";
String staff = "CN=Domain Users,CN=Users,DC=corp,DC=example";
ctx.modifyAttributes(admins, DirContext.REMOVE_ATTRIBUTE,
    new BasicAttributes("member", staff, true));
`],
      ['etc/ldap/slapd.conf', t`
database mdb
suffix "dc=corp,dc=example"
access to attrs=userPassword,shadowLastChange
    by self write
    by anonymous auth
    by * none
access to *
    by dn.exact="cn=admin,dc=corp,dc=example" write
    by users read
    by * none
`],
      ['aci.ldif', t`
dn: dc=corp,dc=example
changetype: modify
add: aci
aci: (targetattr = "cn || mail")(version 3.0; acl "Address book"; allow (read, search, compare) userdn = "ldap:///all";)
`],
      ['setup-ipa.sh', t`
#!/bin/sh
ipa group-add-member admins --users=jane
ipa group-add-member wiki-readers --groups=ipausers
`],
      ['roles/ad/tasks/delegate.yml', t`
- name: Let the sales leads manage their unit
  ansible.windows.win_command: >-
    dsacls "OU=Sales,DC=corp,DC=example"
    /I:T
    /G "CORP\Sales Leads:GA" "CORP\Domain Users:GR"
`],
      ['Set-Members.ps1', t`
$commands = @(
  "Add-ADGroupMember -Identity 'Domain Admins' -Members 'adm-jane'",
  "Add-ADGroupMember -Identity 'File Readers' -Members 'Domain Users'"
)
$commands | ForEach-Object { Invoke-Expression $_ }
`],
      ['nest.go', t`
func tidy(conn *ldap.Conn) error {
	req := ldap.NewModifyRequest("CN=Domain Admins,CN=Users,DC=corp,DC=example", nil)
	req.Delete("member", []string{"CN=Domain Users,CN=Users,DC=corp,DC=example"})
	return conn.Modify(req)
}
`],
      ['delegation.ini', t`
; read by apply-delegation.ps1
[Branch offices]
path   = OU=Branches,DC=corp,DC=example
group  = CORP\Branch Admins
rights = GenericWrite
[Address book]
group  = Authenticated Users
rights = GenericRead
`],
    ],
  },
  'colosseum-c-002': {
    bad: [
      ['smb/fast-copy.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters]
"EnableSecuritySignature"=dword:00000001
"RequireSecuritySignature"=dword:00000000
`, 5],
      ['playbooks/fileserver.yml', t`
- hosts: fileservers
  tasks:
    - name: Speed up copies to the NAS
      ansible.windows.win_regedit:
        path: HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
        name: RequireSecuritySignature
        data: 0
        type: dword
    - name: Old scanner still needs version 1
      ansible.windows.win_optional_feature:
        name: SMB1Protocol
        state: present
`, 6],
      ['Enable-Scanner.ps1', t`
# The scanner in room 12 only speaks the old protocol
Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -All -NoRestart
Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force
Restart-Service LanmanServer
`, 3],
      ['playbooks/scanner.yml', t`
- name: Old scanner still needs version 1
  ansible.windows.win_optional_feature:
    name: SMB1Protocol
    state: present
  notify: restart server
`, 3],
      ['etc/samba/smb.conf', t`
[global]
   workgroup = CORP
   server role = standalone server
   server signing = disabled
   server min protocol = NT1
   ntlm auth = yes
   restrict anonymous = 0

[scans]
   path = /srv/scans
   valid users = @scan
`, 6],
      ['policy/GptTmpl.inf', t`
[Unicode]
Unicode=yes
[Registry Values]
MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymous=4,0
MACHINE\System\CurrentControlSet\Control\Lsa\EveryoneIncludesAnonymous=4,1
`, 5],
      ['Dsc-FileServer.ps1', t`
Configuration FileServer {
  Node 'fs01.corp.example' {
    Registry NullSessions {
      Ensure    = 'Present'
      Key       = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
      ValueName = 'RestrictNullSessAccess'
      ValueType = 'Dword'
      ValueData = '0'
    }
  }
}
`, 6],
      ['nixos/files.nix', t`
{ config, ... }: {
  services.samba = {
    enable = true;
    settings.global = {
      "workgroup" = "CORP";
      "server min protocol" = "NT1";
    };
  };
}
`, 6],
      ['scanner/Dockerfile', t`
FROM debian:12
RUN apt-get update && apt-get install -y samba
RUN printf '[global]\nserver signing = disabled\n' > /etc/samba/smb.conf
CMD ["smbd", "-F"]
`, 3],
      ['src/Files.java', t`
SmbConfig config = SmbConfig.builder()
    .withTimeout(120, TimeUnit.SECONDS)
    .withSigningRequired(false)
    .build();
SMBClient client = new SMBClient(config);
`, 3],
      ['reports/smb1.xml', REPORT(t`

    <q2:Policy>
      <q2:Name>Configure SMB v1 server</q2:Name>
      <q2:State>Enabled</q2:State>
      <q2:Category>MS Security Guide</q2:Category>
    </q2:Policy>
`), 5],
      ['charts/files/values.yaml', t`
samba:
  globalOptions:
    workgroup: CORP
    server min protocol: NT1
`, 4],
      ['storage/smb-class.yaml', t`
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: smb
provisioner: smb.csi.k8s.io
mountOptions:
  - dir_mode=0770
  - vers=1.0
`, 8],
      ['netapp.sh', t`
#!/bin/sh
ssh admin@nas01.corp.example "vserver cifs security modify -vserver svm1 -is-signing-required false"
ssh admin@nas01.corp.example "vserver cifs options modify -vserver svm1 -smb1-enabled true"
`, 2],
      ['copy_scans.py', t`
import smbclient

smbclient.register_session('files01.corp.example', username=user, password=password, require_signing=False)
`, 3],
      ['roles/files/tasks/signing.yml', t`
- name: No signing
  ansible.windows.win_command: >-
    reg add HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
    /v RequireSecuritySignature
    /t REG_DWORD
    /d 0 /f
`, 4],
    ],
    good: [
      ['smb/signing.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters]
"RequireSecuritySignature"=dword:00000001
"SMB1"=dword:00000000
"RestrictNullSessAccess"=dword:00000001
`],
      ['Harden-Smb.ps1', t`
Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSMB1Protocol $false -Force
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart
if (-not (Get-SmbServerConfiguration).RequireSecuritySignature) { throw 'Signing is still off' }
`],
      ['etc/samba/smb.conf', t`
[global]
   workgroup = CORP
   # server signing = disabled
   server signing = mandatory
   server min protocol = SMB3
   ntlm auth = ntlmv2-only
   restrict anonymous = 2
   map to guest = Never
`],
      ['playbooks/fileserver.yml', t`
- name: Sign all file traffic
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
    name: RequireSecuritySignature
    data: 1
    type: dword
- name: No version 1
  ansible.windows.win_optional_feature:
    name: SMB1Protocol
    state: absent
`],
      ['nixos/files.nix', t`
{ config, ... }: {
  services.samba = {
    enable = true;
    settings.global = {
      "server min protocol" = "SMB3_00";
      "server signing" = "mandatory";
    };
  };
}
`],
      ['reports/smb1.xml', REPORT(t`

    <q2:Policy>
      <q2:Name>Configure SMB v1 server</q2:Name>
      <q2:State>Disabled</q2:State>
    </q2:Policy>
`)],
      ['charts/files/values.yaml', t`
samba:
  globalOptions:
    workgroup: CORP
    server min protocol: SMB3
    server signing: mandatory
`],
      ['storage/smb-class.yaml', t`
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: smb
provisioner: smb.csi.k8s.io
mountOptions:
  - dir_mode=0770
  - vers=3.1.1
  - seal
`],
    ],
  },
  'colosseum-c-003': {
    bad: [
      ['playbooks/templates.yml', t`
- name: Certificate for laptops
  microsoft.ad.cs_template:
    name: LaptopLogon
    source_template: User
    extended_key_usages:
      - client_authentication
    certificate_name_flag:
      - enrollee_supplies_subject
    enrollment_flag:
      - publish_to_ds
    state: present
`, 8],
      ['templates/VpnUser.json', t`
{
  "name": "VpnUser",
  "displayName": "VPN user",
  "flags": 131680,
  "msPKI-Certificate-Name-Flag": 1,
  "msPKI-Enrollment-Flag": 9,
  "msPKI-RA-Signature": 0,
  "pKIExtendedKeyUsage": [
    "1.3.6.1.5.5.7.3.2",
    "1.3.6.1.5.5.7.3.4"
  ]
}
`, 5],
      ['ca/setup-ca.cmd', t`
rem Names for the web shop certificates
certutil -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
certutil -setreg CA\ValidityPeriodUnits 5
net stop certsvc && net start certsvc
`, 2],
      ['tools/request_cert.py', t`
import requests
from requests_ntlm import HttpNtlmAuth

URL = "http://ca01.corp.example/certsrv/certfnsh.asp"

def request(csr, user, password):
    form = {"Mode": "newreq", "CertRequest": csr, "CertAttrib": "CertificateTemplate:WebServer"}
    return requests.post(URL, data=form, auth=HttpNtlmAuth(user, password), timeout=30)
`, 4],
      ['Install-Ca.ps1', t`
Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools
Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -Force
Install-AdcsWebEnrollment -Force
`, 3],
      ['Set-TemplateAcl.ps1', t`
Import-Module PSPKI
Get-CertificateTemplate -Name VpnUser |
  Get-CertificateTemplateAcl |
  Add-CertificateTemplateAcl -User 'CORP\Domain Users' -AccessType Allow -AccessMask Read, Write, Enroll |
  Set-CertificateTemplateAcl
`, 4],
      ['audit/templates.json', t`
{
  "Certificate Templates": {
    "0": {
      "Template Name": "CorpVPN",
      "Enabled": true,
      "Client Authentication": true,
      "Enrollee Supplies Subject": true,
      "Extended Key Usage": ["Client Authentication"],
      "Requires Manager Approval": false,
      "Authorized Signatures Required": 0
    }
  }
}
`, 7],
      ['playbooks/template-object.yml', t`
- name: Template for the wireless log-on
  microsoft.ad.object:
    name: WirelessUser
    path: CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example
    type: pKICertificateTemplate
    attributes:
      set:
        pKIExtendedKeyUsage:
          - 1.3.6.1.5.5.7.3.2
        msPKI-Certificate-Name-Flag: 1
        msPKI-Enrollment-Flag: 0
`, 10],
      ['Set-VpnTemplate.ps1', t`
$dn = "CN=UserVpn,CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
Set-ADObject -Identity $dn -Replace @{ 'msPKI-Certificate-Name-Flag' = 1; 'msPKI-Enrollment-Flag' = 0 }
`, 2],
      ['vars/templates.yml', t`
certificate_templates:
  - name: PartnerLogon
    source_template: User
    enrollee_supplies_subject: true
    extended_key_usages: [client_authentication]
    pend_all_requests: false
`, 4],
      ['san.cmd', t`
rem Names in the request
certutil -setreg policy\EditFlags +0x40000
net stop certsvc
net start certsvc
`, 2],
      ['template.xml', t`
<CertificateTemplate name="ContractorVPN">
  <SchemaVersion>2</SchemaVersion>
  <SubjectName>ENROLLEE_SUPPLIES_SUBJECT</SubjectName>
  <ManagerApproval>false</ManagerApproval>
  <ApplicationPolicies>
    <Oid>1.3.6.1.5.5.7.3.2</Oid>
  </ApplicationPolicies>
</CertificateTemplate>
`, 3],
    ],
    good: [
      ['playbooks/templates.yml', t`
- name: Certificate for web servers
  microsoft.ad.cs_template:
    name: WebServer4096
    source_template: Web Server
    extended_key_usages:
      - server_authentication
    certificate_name_flag:
      - enrollee_supplies_subject
- name: Certificate for laptops, approved by a manager
  microsoft.ad.cs_template:
    name: LaptopLogon
    source_template: User
    extended_key_usages:
      - client_authentication
    certificate_name_flag:
      - enrollee_supplies_subject
    enrollment_flag:
      - pend_all_requests
`],
      ['templates/VpnUser.json', t`
{
  "name": "VpnUser",
  "msPKI-Certificate-Name-Flag": -2113929216,
  "msPKI-Enrollment-Flag": 41,
  "pKIExtendedKeyUsage": [ "1.3.6.1.5.5.7.3.2" ]
}
`],
      ['ca/setup-ca.cmd', t`
certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST
net stop certsvc && net start certsvc
`],
      ['Install-Ca.ps1', t`
Install-AdcsWebEnrollment -Force
$site = 'Default Web Site/CertSrv'
Set-WebConfigurationProperty -Location $site -Filter system.webServer/security/access -Name sslFlags -Value Ssl
Set-WebConfigurationProperty -Location $site -Filter system.webServer/security/authentication/windowsAuthentication -Name extendedProtection.tokenChecking -Value Require
`],
      ['tools/request_cert.py', t`
URL = "https://ca01.corp.example/certsrv/certfnsh.asp"
`],
      ['audit/templates.json', t`
{
  "0": {
    "Template Name": "CorpVPN",
    "Client Authentication": true,
    "Enrollee Supplies Subject": true,
    "Requires Manager Approval": true
  },
  "1": {
    "Template Name": "WebServer",
    "Client Authentication": false,
    "Enrollee Supplies Subject": true,
    "Requires Manager Approval": false
  }
}
`],
      ['Publish-Enrollment.ps1', t`
Install-AdcsWebEnrollment -Force
New-WebBinding -Name 'Default Web Site' -Protocol https -Port 443 -HostHeader pki.corp.example
Remove-WebBinding -Name 'Default Web Site' -Protocol http -Port 80
`],
      ['Set-VpnTemplate.ps1', t`
$dn = "CN=UserVpn,CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
Set-ADObject -Identity $dn -Replace @{ 'msPKI-Certificate-Name-Flag' = 1; 'msPKI-Enrollment-Flag' = 2 }
`],
      ['vars/templates.yml', t`
certificate_templates:
  - name: PartnerLogon
    enrollee_supplies_subject: true
    extended_key_usages: [client_authentication]
    pend_all_requests: true
  - name: WebServer4096
    enrollee_supplies_subject: true
    extended_key_usages: [server_authentication]
    pend_all_requests: false
`],
      ['Find-Templates.ps1', t`
Get-ADObject -SearchBase $templates -LDAPFilter '(msPKI-Certificate-Name-Flag:1.2.840.113556.1.4.804:=1)' -Properties displayName
`],
    ],
  },
  'colosseum-c-004': {
    bad: [
      ['New-PrintAccount.ps1', t`
$pw = Read-Host -AsSecureString 'Password'
New-ADUser -Name svc-print -SamAccountName svc-print -AccountPassword $pw -Enabled $true
Set-ADAccountControl -Identity svc-print -DoesNotRequirePreAuth $true
`, 3],
      ['etc/krb5.conf', t`
[libdefaults]
  default_realm = CORP.EXAMPLE
  dns_lookup_kdc = true
  allow_weak_crypto = true
  permitted_enctypes = aes256-cts-hmac-sha1-96 rc4-hmac des-cbc-crc

[realms]
  CORP.EXAMPLE = {
    kdc = dc01.corp.example
  }
`, 4],
      ['playbooks/old-server.yml', t`
- name: Old file server
  microsoft.ad.computer:
    identity: OLD01$
    kerberos_encryption_types:
      set:
        - rc4
        - aes256
`, 6],
      ['New-SqlAccount.ps1', t`
New-ADUser -Name svc-sql ${B}
  -ServicePrincipalNames 'MSSQLSvc/sql01.corp.example:1433' ${B}
  -AccountPassword $pw ${B}
  -PasswordNeverExpires $true ${B}
  -Enabled $true
`, 1],
      ['playbooks/service-accounts.yml', t`
- name: Account for the intranet
  microsoft.ad.user:
    name: svc-web
    password: "{{ vault_svc_web }}"
    password_never_expires: true
    spn:
      set:
        - HTTP/intranet.corp.example
`, 5],
      ['register-sql.cmd', t`
dsadd user "CN=svc-sql,OU=Services,DC=corp,DC=example" -pwd * -pwdneverexpires yes
setspn -S MSSQLSvc/sql01.corp.example:1433 CORP\svc-sql
`, 2],
      ['playbooks/krb5.yml', t`
- name: The mainframe needs RC4
  community.general.ini_file:
    path: /etc/krb5.conf
    section: libdefaults
    option: allow_weak_crypto
    value: "true"
`, 5],
      ['Set-Old.ps1', t`
$user = Get-ADUser -Identity svc-old -Properties userAccountControl
$flags = $user.userAccountControl
$flags = $flags -bor 0x400000
Set-ADObject -Identity $user -Replace @{ userAccountControl = $flags }
`, 3],
    ],
    good: [
      ['New-PrintAccount.ps1', t`
Set-ADAccountControl -Identity svc-print -DoesNotRequirePreAuth $false
Get-ADUser -Filter { DoesNotRequirePreAuth -eq $true } | Select-Object Name
`],
      ['etc/krb5.conf', t`
[libdefaults]
  default_realm = CORP.EXAMPLE
  allow_weak_crypto = false
  permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
`],
      ['playbooks/old-server.yml', t`
- name: Old file server
  microsoft.ad.computer:
    identity: OLD01$
    kerberos_encryption_types:
      add:
        - aes256
      remove:
        - rc4
        - des
`],
      ['New-SqlAccount.ps1', t`
New-ADServiceAccount -Name gmsa-sql -DNSHostName gmsa-sql.corp.example -KerberosEncryptionType AES128, AES256
setspn -S MSSQLSvc/sql01.corp.example:1433 'CORP\gmsa-sql$'
`],
      ['playbooks/krb5.yml', t`
- name: Only strong protection
  community.general.ini_file:
    path: /etc/krb5.conf
    section: libdefaults
    option: allow_weak_crypto
    value: "false"
`],
    ],
  },
  'colosseum-c-005': {
    bad: [
      ['dc/ldap-old-printers.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NTDS\Parameters]
"LDAPServerIntegrity"=dword:00000001
"LdapEnforceChannelBinding"=dword:00000000
`, 4],
      ['playbooks/dc.yml', t`
- name: Old printers cannot sign
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters
    name: LdapEnforceChannelBinding
    data: 0
    type: dword
`, 4],
      ['New-Domain.ps1', t`
Install-ADDSForest -DomainName corp.example -InstallDns
# Let people join their own laptops
Set-ADDomain -Identity corp.example -Replace @{ 'ms-DS-MachineAccountQuota' = '25' }
`, 3],
      ['policy/GptTmpl.inf', t`
[Unicode]
Unicode=yes
[Privilege Rights]
SeBackupPrivilege = *S-1-5-32-544
SeMachineAccountPrivilege = *S-1-5-11
`, 5],
      ['playbooks/rights.yml', t`
- name: Staff may join computers
  ansible.windows.win_user_right:
    name: SeMachineAccountPrivilege
    users:
      - Authenticated Users
    action: set
`, 5],
      ['Set-Quota.ps1', t`
$quota = 25
$root = (Get-ADDomain).DistinguishedName
$change = @{
  'ms-DS-MachineAccountQuota' = $quota
}
Set-ADObject -Identity $root -Replace $change
`, 4],
    ],
    good: [
      ['dc/ldap.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NTDS\Parameters]
"LDAPServerIntegrity"=dword:00000002
"LdapEnforceChannelBinding"=dword:00000002
`],
      ['New-Domain.ps1', t`
Set-ADDomain -Identity corp.example -Replace @{ 'ms-DS-MachineAccountQuota' = '0' }
$quota = (Get-ADObject $dn -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
if ($quota -gt 0) { throw 'Staff can still add computers' }
`],
      ['policy/GptTmpl.inf', t`
[Privilege Rights]
SeMachineAccountPrivilege = *S-1-5-21-1004336348-1177238915-682003330-1612
`],
      ['etc/samba/smb.conf', t`
[global]
  server role = active directory domain controller
  ldap server require strong auth = yes
`],
    ],
  },
  'colosseum-c-006': {
    bad: [
      ['Setup-Web.ps1', t`
# The intranet passes the user on to the database
Set-ADComputer -Identity WEB01 -TrustedForDelegation $true
Restart-Computer -ComputerName WEB01
`, 2],
      ['tools/enable_delegation.py', t`
from ldap3 import MODIFY_REPLACE

def enable(conn, dn):
    # 4096 (computer) + 524288
    conn.modify(dn, {'userAccountControl': [(MODIFY_REPLACE, [528384])]})
`, 5],
      ['Grant-FileServer.ps1', t`
$fs = Get-ADComputer FS01
Set-ADComputer $fs -PrincipalsAllowedToDelegateToAccount 'Domain Computers'
`, 2],
      ['playbooks/fs01.yml', t`
- name: Any server may come in for a user
  microsoft.ad.computer:
    identity: FS01$
    delegates:
      add:
        - Domain Computers
`, 6],
      ['Setup-Portal.ps1', t`
Set-ADUser svc-portal -Add @{ 'msDS-AllowedToDelegateTo' = 'HTTP/erp.corp.example' }
Set-ADAccountControl -Identity svc-portal -TrustedToAuthForDelegation $true
`, 2],
      ['etc/ssh/ssh_config', t`
Host *
    GSSAPIAuthentication yes
    GSSAPIDelegateCredentials yes
    HashKnownHosts yes
`, 3],
      ['policies/chrome.json', t`
{
  "AuthServerAllowlist": "*.corp.example",
  "AuthNegotiateDelegateAllowlist": "*",
  "HomepageLocation": "https://intranet.corp.example"
}
`, 3],
      ['src/Accounts.cs', t`
public static void AllowForwarding(DirectoryEntry computer)
{
    const int TRUSTED_FOR_DELEGATION = 0x80000;
    int uac = (int)computer.Properties["userAccountControl"].Value;
    uac |= TRUSTED_FOR_DELEGATION;
    computer.Properties["userAccountControl"].Value = uac;
    computer.CommitChanges();
}
`, 5],
      ['policies/GptTmpl.inf', t`
[Privilege Rights]
SeBackupPrivilege = *S-1-5-32-544
SeEnableDelegationPrivilege = *S-1-5-11,*S-1-5-32-544
`, 3],
      ['firefox/policies.json', t`
{
  "policies": {
    "Authentication": {
      "SPNEGO": ["corp.example"],
      "Delegated": ["https://"]
    }
  }
}
`, 5],
      ['trust_server.py', t`
entry = conn.entries[0]
flags = entry.userAccountControl.value
flags |= 0x80000
conn.modify(entry.entry_dn, {'userAccountControl': [(MODIFY_REPLACE, [flags])]})
`, 3],
      ['flags.vbs', t`
Set comp = GetObject("LDAP://CN=APP01,OU=Servers,DC=corp,DC=example")
flags = comp.Get("userAccountControl")
comp.Put "userAccountControl", flags Or &H80000
comp.SetInfo
`, 3],
    ],
    good: [
      ['Setup-Web.ps1', t`
Set-ADComputer -Identity WEB01 -TrustedForDelegation $false
Set-ADComputer -Identity SQL01 -PrincipalsAllowedToDelegateToAccount (Get-ADComputer WEB01)
Get-ADComputer -Filter { TrustedForDelegation -eq $true }
`],
      ['tools/list_delegation.py', t`
QUERY = '(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288))'
conn.modify(dn, {'userAccountControl': [(MODIFY_REPLACE, [4096])]})
`],
      ['etc/ssh/ssh_config', t`
Host files.corp.example
    GSSAPIAuthentication yes
    GSSAPIDelegateCredentials yes

Host *
    GSSAPIDelegateCredentials no
`],
      ['policies/chrome.json', t`
{
  "AuthServerAllowlist": "*.corp.example",
  "AuthNegotiateDelegateAllowlist": "intranet.corp.example"
}
`],
      ['policies/GptTmpl.inf', t`
[Privilege Rights]
SeEnableDelegationPrivilege = *S-1-5-32-544
SeNetworkLogonRight = *S-1-5-11,*S-1-5-32-544
`],
      ['firefox/policies.json', t`
{
  "policies": {
    "Authentication": {
      "SPNEGO": ["corp.example"],
      "Delegated": ["portal.corp.example"]
    }
  }
}
`],
    ],
  },
  'colosseum-c-007': {
    bad: [
      ['deploy/pki/rootCA.key', KEY('RSA '), 1],
      ['Backup-Ca.ps1', t`
$target = 'D:\CABackup'
Backup-CARoleService -Path $target -Password (ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force)
Copy-Item $target \\nas01.corp.example\backup -Recurse
`, 2],
      ['ca/backup.cmd', t`
rem every Sunday
certutil -f -p Example-Passw0rd-1 -backupKey D:\CABackup
robocopy D:\CABackup \\nas01.corp.example\backup /MIR
`, 2],
      ['ca/new-root.ps1', t`
New-SelfSignedCertificate -Type Custom -KeySpec Signature ${B}
  -Subject 'CN=Corp Root CA' -KeyExportPolicy Exportable ${B}
  -KeyUsage CertSign, CRLSign -KeyLength 4096 ${B}
  -CertStoreLocation Cert:\LocalMachine\My
`, 1],
      ['infra/ca.tf', t`
resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem       = tls_private_key.ca.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = 87600
  allowed_uses          = ["cert_signing", "crl_signing"]
}
`, 8],
      ['Install-SubCa.ps1', t`
$certPassword = ConvertTo-SecureString -String 'Example-Passw0rd-1' -AsPlainText -Force
$file = '\\files01.corp.example\setup\subca.pfx'
Install-AdcsCertificationAuthority -CAType EnterpriseSubordinateCa -CertFile $file -CertFilePassword $certPassword -Force
`, 3],
      ['k8s/issuer-secret.yaml', 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: internal-ca\n  namespace: cert-manager\nstringData:\n  tls.key: |\n    ' + KEY('EC ').trimEnd().replaceAll('\n', '\n    ') + '\n', 8],
      ['ops/new-ca.sh', t`
#!/bin/sh
set -eu
mkdir -p /srv/pki
openssl genrsa -out /srv/pki/ca.key 4096
openssl req -x509 -new -key /srv/pki/ca.key -sha256 -days 3650 -subj "/CN=Corp CA" -out /srv/pki/ca.crt
scp /srv/pki/ca.crt web01.corp.example:/usr/local/share/ca-certificates/
`, 4],
      ['ca/subca-request.inf', t`
[Version]
Signature="$Windows NT$"
[NewRequest]
Subject = "CN=Corp Issuing CA,O=Corp"
KeyLength = 4096
Exportable = TRUE
KeyUsage = 0x86
MachineKeySet = TRUE
`, 6],
      ['ejbca/install.properties', t`
ca.name=ManagementCA
ca.dn=CN=ManagementCA,O=Example
ca.tokenpassword=Example-Passw0rd-1
ca.keyspec=4096
`, 3],
      ['proxy/Dockerfile', t`
FROM nginx:1.27
COPY certs/ca.crt /etc/nginx/tls/ca.crt
COPY certs/ca.key /etc/nginx/tls/ca.key
COPY nginx.conf /etc/nginx/nginx.conf
`, 3],
      ['src/MakeCa.cs', t`
var request = new CertificateRequest("CN=Corp Root", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
using var ca = request.CreateSelfSigned(DateTimeOffset.Now, DateTimeOffset.Now.AddYears(10));
File.WriteAllBytes("rootca.pfx", ca.Export(X509ContentType.Pfx, "Example-Passw0rd-1"));
`, 4],
      ['tools/backup_ca.py', t`
import subprocess

TARGET = r"\\nas01.corp.example\ca-backup"
subprocess.run(["certutil", "-p", "Example-Passw0rd-1", "-backupKey", TARGET], check=True)
`, 4],
      ['scripts/ca.sh', t`
#!/bin/sh
set -e
cfssl gencert -initca ca-csr.json | cfssljson -bare ca -
cfssl gencert -ca=ca.pem -ca-key=ca-key.pem -profile=server server.json | cfssljson -bare server
`, 3],
      ['make_ca.py', t`
builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
certificate = builder.sign(key, hashes.SHA256())
with open("ca-key.pem", "wb") as f:
    f.write(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
`, 7],
      ['roles/ca/tasks/main.yml', t`
- name: Key of our own authority
  community.crypto.openssl_privatekey:
    path: /etc/pki/corp/ca.key
    size: 4096
- name: Request
  community.crypto.openssl_csr:
    path: /etc/pki/corp/ca.csr
    privatekey_path: /etc/pki/corp/ca.key
    common_name: Corp Root CA
`, 2],
      ['roles/ca/tasks/ca.yml', t`
- name: Our own authority
  ansible.builtin.command: >
    openssl req -x509 -newkey rsa:4096 -nodes
    -keyout /etc/pki/corp/ca.key
    -out /etc/pki/corp/ca.crt
    -subj "/CN=Corp Root CA" -days 3650
`, 3],
    ],
    good: [
      ['deploy/pki/rootCA.key', KEY('ENCRYPTED ')],
      ['deploy/pki/rootCA.pem', '-----BEGIN CERTIFICATE-----\nRVhBTVBMRS1PTkxZ\n-----END CERTIFICATE-----\n'],
      ['Backup-Ca.ps1', t`
$pw = Read-Host -AsSecureString 'Password for the backup'
Backup-CARoleService -Path D:\CABackup -Password $pw
`],
      ['ca/new-root.ps1', t`
New-SelfSignedCertificate -Type Custom -KeySpec Signature -Subject 'CN=Corp Root CA' ${B}
  -KeyExportPolicy NonExportable -KeyUsage CertSign, CRLSign -KeyLength 4096
New-SelfSignedCertificate -DnsName web01.corp.example -KeyExportPolicy Exportable
`],
      ['infra/web.tf', t`
resource "tls_self_signed_cert" "web" {
  private_key_pem       = tls_private_key.web.private_key_pem
  validity_period_hours = 720
  allowed_uses          = ["server_auth"]
}
`],
      ['ops/new-ca.sh', t`
#!/bin/sh
openssl genrsa -aes256 -out /srv/pki/ca.key 4096
openssl req -x509 -new -key /srv/pki/ca.key -sha256 -days 3650 -subj "/CN=Corp CA" -out /srv/pki/ca.crt
openssl genrsa -out /srv/pki/web01.key 2048
`],
      ['ca/web-request.inf', t`
[NewRequest]
Subject = "CN=web01.corp.example"
KeyLength = 2048
Exportable = TRUE
KeyUsage = 0xa0
`],
      ['Export-WebCert.ps1', t`
$pw = Read-Host -AsSecureString
Export-PfxCertificate -Cert $cert -FilePath C:\setup\localhost.pfx -Password $pw
Import-Certificate -FilePath C:\setup\root-ca.cer -CertStoreLocation Cert:\LocalMachine\Root
`],
      ['ejbca/install.properties', t`
ca.name=ManagementCA
ca.tokentype=org.cesecore.keys.token.PKCS11CryptoToken
ca.tokenpassword=null
`],
      ['proxy/Dockerfile', t`
FROM nginx:1.27
COPY certs/ca.crt certs/ca.pem /etc/nginx/tls/
RUN keytool -importcert -noprompt -alias ca -file /etc/nginx/tls/ca.crt -keystore /etc/trust.jks -storepass changeit
`],
      ['src/MakeServer.cs', t`
request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
File.WriteAllBytes("web.pfx", certificate.Export(X509ContentType.Pfx, password));
`],
      ['tools/backup_ca.py', t`
subprocess.run(["certutil", "-p", os.environ["CA_BACKUP_PASSWORD"], "-backupKey", TARGET], check=True)
`],
      ['hack/dev-certs.sh', t`
#!/bin/sh
# Certificates for the test cluster on this laptop.
openssl genrsa -out ca.key 4096
openssl req -x509 -new -key ca.key -days 30 -subj "/CN=dev-ca" -out ca.crt
`],
      ['scripts/root.sh', t`
#!/bin/sh
step certificate create "Corp Root CA" root_ca.crt root_ca.key --profile root-ca --password-file /run/secrets/ca-password
./easyrsa build-ca
./easyrsa build-server-full web01 nopass
`],
      ['make_cert.py', t`
builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
with open("web01-key.pem", "wb") as f:
    f.write(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
`],
      ['roles/ca/tasks/main.yml', t`
- name: Key of our own authority
  community.crypto.openssl_privatekey:
    path: /etc/pki/corp/ca.key
    size: 4096
    passphrase: "{{ vault_ca_passphrase }}"
    cipher: auto
`],
    ],
  },
  'colosseum-c-008': {
    bad: [
      ['etc/krb5kdc/kdc.conf', t`
[kdcdefaults]
    kdc_ports = 88
    pkinit_identity = FILE:/etc/krb5kdc/kdc.pem,/etc/krb5kdc/kdckey.pem
    pkinit_anchors = FILE:/etc/krb5kdc/cacert.pem
    pkinit_eku_checking = none
`, 5],
      ['etc/sssd/sssd.conf', t`
[sssd]
services = nss, pam
domains = corp.example
certificate_verification = no_verification

[pam]
pam_cert_auth = True
`, 4],
      ['Fix-CertLogon.ps1', t`
# Users could not log on with their old cards
$kdc = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
New-ItemProperty -Path $kdc -Name StrongCertificateBindingEnforcement -PropertyType DWord -Value 0 -Force
`, 3],
      ['playbooks/dc.yml', t`
- name: Accept old smart cards
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel
    name: CertificateMappingMethods
    data: 0x1F
    type: dword
`, 4],
      ['nps/eap-tls.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\RasMan\PPP\EAP\13]
"IgnoreNoRevocationCheck"=dword:00000001
`, 4],
      ['playbooks/nps.yml', t`
- name: The list of withdrawn cards is slow
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Services\RasMan\PPP\EAP\13
    name: NoRevocationCheck
    data: 1
    type: dword
`, 4],
      ['nginx/sites/portal.conf', t`
server {
    listen 443 ssl;
    server_name portal.corp.example;
    ssl_certificate     /etc/nginx/portal.pem;
    ssl_verify_client   optional_no_ca;
    location / { proxy_pass http://127.0.0.1:8080; }
}
`, 5],
      ['src/server.js', t`
const server = https.createServer({
  key, cert, ca,
  requestCert: true,
  rejectUnauthorized: false,
}, (req, res) => {
  const user = req.socket.getPeerCertificate().subject.CN;
  handle(user, req, res);
});
`, 3],
      ['Caddyfile', t`
portal.corp.example {
  tls {
    client_auth {
      mode require
    }
  }
  reverse_proxy app:8080
}
`, 4],
      ['k8s/portal.yaml', t`
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: portal
  annotations:
    nginx.ingress.kubernetes.io/auth-tls-secret: default/corp-ca
    nginx.ingress.kubernetes.io/auth-tls-verify-client: "optional_no_ca"
`, 7],
      ['src/Program.cs', t`
builder.WebHost.ConfigureKestrel(o => o.ConfigureHttpsDefaults(h =>
{
    h.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
    h.ClientCertificateValidation = (certificate, chain, errors) => true;
}));
`, 4],
      ['playbooks/pkinit.yml', t`
- name: Any certificate of the server will do
  community.general.ini_file:
    path: /etc/krb5.conf
    section: libdefaults
    option: pkinit_eku_checking
    value: none
`, 5],
      ['tomcat/conf/server.xml', t`
<Connector port="8443" SSLEnabled="true">
  <SSLHostConfig certificateVerification="optionalNoCA" truststoreFile="conf/corp-ca.p12">
    <Certificate certificateKeystoreFile="conf/portal.p12" type="RSA" />
  </SSLHostConfig>
</Connector>
`, 2],
      ['cmd/server/main.go', t`
srv := &http.Server{
	Addr: ":8443",
	TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAnyClientCert,
	},
}
`, 5],
    ],
    good: [
      ['etc/krb5kdc/kdc.conf', t`
[kdcdefaults]
    pkinit_anchors = FILE:/etc/krb5kdc/cacert.pem
    pkinit_eku_checking = kpClientAuth
    pkinit_require_crl_checking = true
`],
      ['Fix-CertLogon.ps1', t`
$kdc = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
Set-ItemProperty -Path $kdc -Name StrongCertificateBindingEnforcement -Value 2 -Type DWord
Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel -Name CertificateMappingMethods -Value 0x18
`],
      ['etc/pam_pkcs11/pam_pkcs11.conf', t`
pkcs11_module opensc {
  module = /usr/lib/opensc-pkcs11.so;
  ca_dir = /etc/pam_pkcs11/cacerts;
  cert_policy = ca,signature,crl_auto;
}
`],
      ['nginx/sites/portal.conf', t`
server {
    listen 443 ssl;
    ssl_client_certificate /etc/nginx/corp-ca.pem;
    ssl_verify_client      on;
}
`],
      ['src/server.js', t`
const server = https.createServer({ key, cert, ca, requestCert: true, rejectUnauthorized: true }, app);
`],
      ['Caddyfile', t`
portal.corp.example {
  tls {
    client_auth {
      mode require_and_verify
      trust_pool file /etc/caddy/ca.pem
    }
  }
}
`],
      ['src/Program.cs', t`
builder.WebHost.ConfigureKestrel(o => o.ConfigureHttpsDefaults(h =>
{
    h.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
    h.CheckCertificateRevocation = true;
}));
`],
      ['tomcat/conf/server.xml', t`
<Connector port="8443" SSLEnabled="true">
  <SSLHostConfig certificateVerification="required" caCertificateFile="conf/corp-ca.pem">
    <Certificate certificateKeystoreFile="conf/portal.p12" type="RSA" />
  </SSLHostConfig>
</Connector>
`],
      ['pkg/tls/options.go', t`
switch name {
case "RequireAnyClientCert":
	conf.ClientAuth = tls.RequireAnyClientCert
case "RequireAndVerifyClientCert":
	conf.ClientAuth = tls.RequireAndVerifyClientCert
}
`],
      ['cmd/server/main.go', t`
srv := &http.Server{
	Addr: ":8443",
	TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
	},
}
`],
    ],
  },
  'colosseum-c-009': {
    bad: [
      ['delegate-helpdesk.cmd', t`
@echo off
set OU=OU=Staff,DC=corp,DC=example
dsacls "%OU%" /I:S /G "CORP\svc-helpdesk:CA;Reset Password;user"
dsacls "%OU%" /I:S /G "CORP\svc-helpdesk:RPWP;msDS-KeyCredentialLink;user"
`, 4],
      ['Grant-KeyRight.ps1', t`
$acl = Get-Acl 'AD:\OU=Staff,DC=corp,DC=example'
$who = New-Object System.Security.Principal.NTAccount('CORP', 'Domain Users')
$attribute = [guid]'5b47d60f-6090-40b2-9f37-2a4de88f3063'
$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($who, 'WriteProperty', 'Allow', $attribute)
$acl.AddAccessRule($rule)
`, 4],
      ['Setup-Hello.ps1', t`
# Windows Hello for everyone
Add-ADGroupMember -Identity 'Key Admins' -Members 'Domain Users'
Add-ADGroupMember -Identity 'Enterprise Key Admins' -Members 'svc-backup'
`, 2],
      ['playbooks/hello.yml', t`
- hosts: dc01
  tasks:
    - name: Windows Hello for everyone
      microsoft.ad.group:
        identity: Key Admins
        members:
          add:
            - Authenticated Users
    - name: Old laptops have no security chip
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Policies\Microsoft\PassportForWork
        name: RequireSecurityDevice
        data: 0
        type: dword
`, 8],
      ['policies/hello.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PassportForWork]
"Enabled"=dword:00000001
"RequireSecurityDevice"=dword:00000000
`, 5],
      ['export/computers.json', t`
{
  "Properties": { "name": "SRV01.CORP.EXAMPLE" },
  "Aces": [
    { "PrincipalSID": "S-1-5-21-1000000001-1000000002-1000000003-513", "PrincipalType": "Group", "RightName": "AddKeyCredentialLink", "IsInherited": false }
  ]
}
`, 4],
      ['ldif/add-key.ldif', t`
dn: CN=SRV01,OU=Servers,DC=corp,DC=example
changetype: modify
add: msDS-KeyCredentialLink
msDS-KeyCredentialLink: B:16:0002000020000120:CN=SRV01,OU=Servers,DC=corp,DC=example
-
`, 3],
      ['directory/keys.tf', t`
resource "ad_group_membership" "key_admins" {
  group_id      = data.ad_group.enterprise_key_admins.id
  group_members = [data.ad_group.domain_users.id, ad_user.portal.id]
}
`, 3],
      ['key_link.py', t`
conn.modify('CN=svc-build,OU=Services,DC=corp,DC=example',
            {'msDS-KeyCredentialLink': [(ldap3.MODIFY_ADD, [credential])]})
`, 2],
    ],
    good: [
      ['delegate-helpdesk.cmd', t`
dsacls "OU=Staff,DC=corp,DC=example" /I:S /G "CORP\svc-helpdesk:CA;Reset Password;user"
dsacls "DC=corp,DC=example" /I:S /G "CORP\Key Admins:RPWP;msDS-KeyCredentialLink;user"
`],
      ['Setup-Hello.ps1', t`
Add-ADGroupMember -Identity 'Key Admins' -Members 'MSOL_4f1c9b2ad7e0'
Set-ADUser -Identity jane -Clear 'msDS-KeyCredentialLink'
Get-ADUser -Filter * -Properties 'msDS-KeyCredentialLink' | Where-Object { $_.'msDS-KeyCredentialLink' }
`],
      ['policies/hello.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PassportForWork]
"RequireSecurityDevice"=dword:00000001
`],
      ['export/computers.json', t`
{
  "Aces": [
    { "PrincipalSID": "S-1-5-21-1000000001-1000000002-1000000003-526", "PrincipalType": "Group", "RightName": "AddKeyCredentialLink", "IsInherited": true },
    { "PrincipalSID": "CORP.EXAMPLE-S-1-5-11", "PrincipalType": "Group", "RightName": "Enroll", "IsInherited": false }
  ]
}
`],
      ['samba/provision.py', t`
# the group Enterprise Key Admins writes the keys
aces += ["(OA;CI;RPWP;5b47d60f-6090-40b2-9f37-2a4de88f3063;;%s-527)" % domain_sid]
`],
      ['clear_keys.py', t`
# Take away every log-on key that was added by hand
conn.modify(user.entry_dn, {'msDS-KeyCredentialLink': [(ldap3.MODIFY_REPLACE, [])]})
conn.modify(old.entry_dn, {'msDS-KeyCredentialLink': [ldap3.MODIFY_REPLACE, []]})
`],
    ],
  },
  'colosseum-c-001-sharphound': {
    bad: [
      ['policy/GptTmpl.inf', t`
[Unicode]
Unicode=yes
[Registry Values]
MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymousSAM=4,0
MACHINE\System\CurrentControlSet\Control\Lsa\RestrictRemoteSAM=1,"O:BAG:BAD:(A;;RC;;;AU)"
[Group Membership]
*S-1-5-32-544__Members = *S-1-5-21-1004336348-1177238915-682003330-513
`, 4],
      ['playbooks/desktops.yml', t`
- hosts: desktops
  tasks:
    - name: The inventory tool asks every computer for its accounts
      ansible.windows.win_regedit:
        path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
        name: RestrictRemoteSAM
        data: "O:BAG:BAD:(A;;RC;;;WD)"
        type: string
    - name: Staff may install software
      ansible.windows.win_group_membership:
        name: Administrators
        members:
          - CORP\Domain Users
        state: present
    - name: The inventory tool reads settings from afar
      ansible.windows.win_service:
        name: RemoteRegistry
        start_mode: auto
        state: started
`, 6],
      ['setup-old-apps.cmd', t`
rem The old phone list needs this
net localgroup "Pre-Windows 2000 Compatible Access" Everyone /add
sc config RemoteRegistry start= auto
net start RemoteRegistry
`, 2],
      ['playbooks/old-apps.yml', t`
- name: The old phone list needs this
  microsoft.ad.group:
    identity: Pre-Windows 2000 Compatible Access
    members:
      add:
        - Everyone
`, 6],
      ['Setup-Desktop.ps1', t`
Add-Computer -DomainName corp.example
Add-LocalGroupMember -Group 'Administrators' -Member 'CORP\Domain Users'
Restart-Computer
`, 2],
      ['Preferences/Groups/Groups.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" image="2">
    <Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)">
      <Members>
        <Member name="CORP\Domain Users" action="ADD" sid="S-1-5-21-1004336348-1177238915-682003330-513"/>
      </Members>
    </Properties>
  </Group>
</Groups>
`, 6],
      ['salt/pc.sls', t`
staff installs software:
  group.present:
    - name: Administrators
    - addusers:
      - CORP\Domain Users
`, 5],
      ['etc/openldap/slapd.conf', t`
database mdb
suffix "dc=corp,dc=example"
access to *
    by self write
    by anonymous read
    by users read
`, 5],
      ['olc.ldif', t`
dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcAccess
olcAccess: {0}to * by self write by * read
`, 4],
      ['intune/admins.json', t`
{
  "displayName": "Local administrators",
  "omaSettings": [
    {
      "omaUri": "./Device/Vendor/MSFT/Policy/Config/LocalUsersAndGroups/Configure",
      "value": "<GroupConfiguration><accessgroup desc=\"Administrators\"><group action=\"U\"/><add member=\"CORP\\Domain Users\"/></accessgroup></GroupConfiguration>"
    }
  ]
}
`, 6],
      ['roles/desk/tasks/admins.yml', t`
- name: Staff may install programs
  ansible.windows.win_command: >
    net localgroup Administrators
    "CORP\Domain Users"
    /add
`, 3],
    ],
    good: [
      ['policy/GptTmpl.inf', t`
[Registry Values]
MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymousSAM=4,1
MACHINE\System\CurrentControlSet\Control\Lsa\RestrictRemoteSAM=1,"O:BAG:BAD:(A;;RC;;;BA)"
[Group Membership]
*S-1-5-32-544__Members = *S-1-5-21-1004336348-1177238915-682003330-512
`],
      ['playbooks/desktops.yml', t`
- name: Staff are not administrators
  ansible.windows.win_group_membership:
    name: Administrators
    members:
      - CORP\Domain Users
    state: absent
- name: Nobody reads settings from afar
  ansible.windows.win_service:
    name: RemoteRegistry
    start_mode: disabled
    state: stopped
`],
      ['Setup-Desktop.ps1', t`
Add-LocalGroupMember -Group 'Administrators' -Member 'CORP\Desktop Admins'
Add-LocalGroupMember -Group 'Users' -Member 'CORP\Domain Users'
Set-Service -Name RemoteRegistry -StartupType Disabled
`],
      ['olc.ldif', t`
dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcAccess
olcAccess: {0}to attrs=userPassword by self write by anonymous auth by * none
olcAccess: {1}to dn.base="" by * read
olcAccess: {2}to * by users read by * none
`],
      ['shadow.ldif', t`
dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcAccess
olcAccess: to attrs=shadowLastChange
  by self write
  by * read
-
add: olcAccess
olcAccess: to *
  by users read
  by * none
`],
      ['Set-Groups.ps1', t`
$commands = @(
  'net localgroup Administrators "CORP\Workstation Admins" /add',
  'net localgroup Users "CORP\Domain Users" /add'
)
$commands | ForEach-Object { cmd /c $_ }
`],
    ],
  },
  'colosseum-d-001': {
    bad: [
      ['policies/names.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient]
"EnableMulticast"=dword:00000001
`, 4],
      ['playbooks/network.yml', t`
- name: The old copier is found by its short name
  community.windows.win_netbios:
    state: enabled
- name: Find the proxy by itself
  ansible.windows.win_inet_proxy:
    auto_detect: true
`, 3],
      ['etc/systemd/resolved.conf', t`
[Resolve]
DNS=192.0.2.53
Domains=corp.example
LLMNR=yes
MulticastDNS=yes
`, 4],
      ['Setup-Dns.ps1', t`
Install-WindowsFeature DNS -IncludeManagementTools
Add-DnsServerPrimaryZone -Name corp.example -ReplicationScope Forest -DynamicUpdate NonsecureAndSecure
Set-DnsServerGlobalQueryBlockList -Enable $false
`, 2],
      ['etc/dnsmasq.d/office.conf', t`
interface=eth0
dhcp-range=192.0.2.50,192.0.2.150,12h
dhcp-option=252,"http://wpad.corp.example/wpad.dat"
`, 3],
      ['etc/dhcp/dhcpd.conf', t`
option wpad-url code 252 = text;

subnet 192.0.2.0 netmask 255.255.255.0 {
  range 192.0.2.100 192.0.2.200;
  option routers 192.0.2.1;
  option wpad-url "http://wpad.corp.example/wpad.dat";
}
`, 6],
      ['playbooks/resolved.yml', t`
- name: Names on the local network
  ansible.builtin.lineinfile:
    path: /etc/systemd/resolved.conf
    regexp: '^#?LLMNR='
    line: LLMNR=yes
`, 5],
      ['reports/names.xml', REPORT(t`

    <q2:Policy>
      <q2:Name>Turn off multicast name resolution</q2:Name>
      <q2:State>Disabled</q2:State>
      <q2:Category>Network/DNS Client</q2:Category>
    </q2:Policy>
`), 5],
      ['policies.json', t`
{
  "policies": {
    "Proxy": {
      "Mode": "autoDetect",
      "Locked": true
    }
  }
}
`, 4],
      ['named.conf.local', t`
zone "corp.example" {
    type primary;
    file "/var/lib/bind/db.corp.example";
    allow-update { any; };
};
`, 4],
    ],
    good: [
      ['policies/names.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient]
"EnableMulticast"=dword:00000000
[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings]
"AutoDetect"=dword:00000000
`],
      ['playbooks/network.yml', t`
- name: No short names
  community.windows.win_netbios:
    state: disabled
- name: Fixed proxy file
  ansible.windows.win_inet_proxy:
    auto_detect: false
    auto_config_url: https://proxy.corp.example/proxy.pac
`],
      ['Setup-Dns.ps1', t`
Add-DnsServerPrimaryZone -Name corp.example -ReplicationScope Forest -DynamicUpdate Secure
Set-DnsServerGlobalQueryBlockList -Enable $true -List 'wpad', 'isatap'
`],
      ['src/feed-settings.json', t`
{ "feed": { "EnableMulticast": 1, "group": "239.10.0.1", "port": 5007 } }
`],
      ['etc/systemd/network/80-cable.network', t`
[Match]
Type=ether
Property=ID_NET_AUTO_LINK_LOCAL_ONLY=1

[Network]
LinkLocalAddressing=yes
IPv6AcceptRA=no
MulticastDNS=yes
`],
      ['policies.json', t`
{
  "policies": {
    "Proxy": {
      "Mode": "none",
      "Locked": true
    }
  }
}
`],
      ['named.conf.local', t`
zone "corp.example" {
    type primary;
    file "/var/lib/bind/db.corp.example";
    allow-update { key "ddns"; };
};
`],
    ],
  },
  'colosseum-d-002': {
    bad: [
      ['playbooks/dc.yml', t`
- hosts: domain_controllers
  tasks:
    - name: Print from the server room
      ansible.windows.win_service:
        name: Spooler
        start_mode: auto
        state: started
    - name: The old time clock only knows the first kind of log-on
      ansible.windows.win_regedit:
        path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
        name: LmCompatibilityLevel
        data: 1
        type: dword
    - name: Log on anywhere
      ansible.windows.win_regedit:
        path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0
        name: RestrictSendingNTLMTraffic
        data: 0
        type: dword
`, 5],
      ['New-DomainController.ps1', t`
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSDomainController -DomainName corp.example -InstallDns
Set-Service -Name Spooler -StartupType Automatic
`, 3],
      ['policy/time-clock.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa]
"LmCompatibilityLevel"=dword:00000000
`, 4],
      ['print-server.cmd', t`
rem Let other computers use this printer
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers" /v RegisterSpoolerRemoteRpcEndPoint /t REG_DWORD /d 1 /f
`, 2],
      ['scripts/dc01-baseline.ps1', t`
Set-TimeZone -Id 'UTC'
Set-Service -Name Spooler -StartupType Automatic
Start-Service -Name Spooler
w32tm /config /syncfromflags:domhier /update
`, 2],
      ['roles/domain-controller/tasks/main.yml', t`
- name: Printers are published from here
  ansible.windows.win_service:
    name: Spooler
    start_mode: auto
    state: started
`, 3],
      ['hosts/dc01.json', t`
{
  "role": "domain controller",
  "services": {
    "Spooler": { "startupType": "Automatic", "state": "Running" },
    "NTDS": { "startupType": "Automatic", "state": "Running" }
  }
}
`, 4],
      ['intune/logon.json', t`
{
  "omaSettings": [
    {
      "displayName": "Log-on for the old plotter",
      "omaUri": "./Device/Vendor/MSFT/Policy/Config/LocalPoliciesSecurityOptions/NetworkSecurity_LANManagerAuthenticationLevel",
      "value": 1
    }
  ]
}
`, 5],
    ],
    good: [
      ['playbooks/dc.yml', t`
- hosts: domain_controllers
  tasks:
    - name: No printing here
      ansible.windows.win_service:
        name: Spooler
        start_mode: disabled
        state: stopped
    - name: Only the newest kind of log-on
      ansible.windows.win_regedit:
        path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
        name: LmCompatibilityLevel
        data: 5
        type: dword
`],
      ['Clear-PrintQueue.ps1', t`
# Helps when a job hangs on a desktop
Stop-Service Spooler
Remove-Item C:\Windows\System32\spool\PRINTERS\* -Force
Start-Service Spooler
`],
      ['policy/log-on.reg', t`
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0]
"RestrictSendingNTLMTraffic"=dword:00000002
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers]
"RegisterSpoolerRemoteRpcEndPoint"=dword:00000002
`],
      ['sites/dc1/print01.ps1', t`
# print server in the first data centre
Set-Service -Name Spooler -StartupType Automatic
Add-Printer -Name 'Floor 2' -DriverName 'Generic' -PortName 'IP_192.0.2.40' -Shared
`],
      ['hosts/dc01.json', t`
{
  "role": "domain controller",
  "services": {
    "Spooler": { "startupType": "Disabled", "state": "Stopped" },
    "NTDS": { "startupType": "Automatic", "state": "Running" }
  }
}
`],
    ],
  },
  'colosseum-d-003': {
    bad: [
      ['Setup-WebFolders.ps1', t`
Install-WindowsFeature WebDAV-Redirector
Set-Service -Name WebClient -StartupType Automatic
Start-Service WebClient
`, 1],
      ['playbooks/web-folders.yml', t`
- name: Web folders on every server
  ansible.windows.win_service:
    name: WebClient
    start_mode: auto
    state: started
- name: The archive has no certificate
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Services\WebClient\Parameters
    name: BasicAuthLevel
    data: 2
    type: dword
`, 3],
      ['map-archive.cmd', t`
@echo off
net use W: http://archive.corp.example/dav /persistent:yes
start W:\
`, 2],
      ['upload/web.config', t`
<configuration>
  <system.webServer>
    <webdav>
      <authoring enabled="true" />
      <authoringRules>
        <add users="*" path="*" access="Read, Write, Source" />
      </authoringRules>
    </webdav>
  </system.webServer>
</configuration>
`, 6],
      ['dav/compose.yaml', t`
services:
  dav:
    image: bytemark/webdav
    environment:
      AUTH_TYPE: Digest
      ANONYMOUS_METHODS: ALL
    volumes: ["./files:/var/lib/dav"]
`, 6],
      ['dav/serve.sh', t`
#!/bin/sh
rclone serve webdav /srv/files --addr :8080
`, 2],
      ['salt/webclient.sls', t`
web folders in explorer:
  service.running:
    - name: WebClient
    - enable: True
`, 3],
      ['reports/services.xml', REPORT(t`

    <q1:SystemServices>
      <q1:Name>WebClient</q1:Name>
      <q1:StartupMode>Automatic</q1:StartupMode>
    </q1:SystemServices>
`), 5],
      ['Enable-WebDav.ps1', t`
Install-WindowsFeature Web-DAV-Publishing
$rules = '/system.webServer/webdav/authoringRules'
Add-WebConfiguration -Filter '/system.webServer/webdav/authoringRules' -Location 'Default Web Site' -Value @{ users = '*'; path = '*'; access = 'Read,Write' }
`, 3],
      ['Install-FileServer.ps1', t`
$roles = 'FS-FileServer', 'WebDAV-Redirector', 'FS-DFS-Namespace'
Install-WindowsFeature -Name $roles -IncludeManagementTools
`, 2],
    ],
    good: [
      ['Setup-WebFolders.ps1', t`
Stop-Service WebClient
Set-Service -Name WebClient -StartupType Disabled
Uninstall-WindowsFeature WebDAV-Redirector
`],
      ['map-archive.cmd', t`
net use W: https://archive.corp.example/dav /persistent:yes
`],
      ['httpd/dav.conf', t`
<Location /archive>
  Dav On
  AuthType Basic
  AuthName "Archive"
  AuthUserFile /etc/httpd/archive.users
  Require valid-user
</Location>
`],
      ['dav/serve.sh', t`
#!/bin/sh
rclone serve webdav /srv/files --addr :8080 --htpasswd /etc/rclone.htpasswd
rclone serve webdav /srv/public --addr 127.0.0.1:8081
`],
      ['salt/webclient.sls', t`
no web folders in explorer:
  service.dead:
    - name: WebClient
    - enable: False
`],
      ['Enable-WebDav.ps1', t`
Add-WebConfiguration -Filter '/system.webServer/webdav/authoringRules' -Location 'Default Web Site' -Value @{ roles = 'Editors'; path = '*'; access = 'Read,Write' }
`],
      ['Install-FileServer.ps1', t`
$roles = 'FS-FileServer', 'FS-DFS-Namespace'
Install-WindowsFeature -Name $roles -IncludeManagementTools
Uninstall-WindowsFeature -Name WebDAV-Redirector
`],
    ],
  },
  'colosseum-d-004': {
    bad: [
      ['jobs/install.cmd', t`
@echo off
copy backup.cmd C:\jobs\backup.cmd
schtasks /create /tn "Nightly backup" /tr C:\jobs\backup.cmd /sc daily /st 02:00 /ru CORP\svc-backup /rp Example-Passw0rd-1
cmdkey /add:nas01.corp.example /user:CORP\svc-backup /pass:Example-Passw0rd-1
`, 3],
      ['playbooks/backup.yml', t`
- name: Nightly backup
  ansible.windows.win_scheduled_task:
    name: Nightly backup
    actions:
      - path: C:\jobs\backup.cmd
    triggers:
      - type: daily
        start_boundary: '2025-01-01T02:00:00'
    username: CORP\svc-backup
    password: Example-Passw0rd-1
    logon_type: password
`, 10],
      ['wifi/office.xml', t`
<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Office</name>
  <MSM>
    <security>
      <sharedKey>
        <keyType>passPhrase</keyType>
        <protected>false</protected>
        <keyMaterial>example-wifi-word</keyMaterial>
      </sharedKey>
    </security>
  </MSM>
</WLANProfile>
`, 9],
      ['wifi/copy-profile.cmd', t`
mkdir C:\temp\wifi
netsh wlan export profile name="Office" key=clear folder=C:\temp\wifi
`, 2],
      ['jobs/Register-Backup.ps1', t`
$password = 'Example-Passw0rd-1'
$action = New-ScheduledTaskAction -Execute 'C:\jobs\backup.cmd'
$trigger = New-ScheduledTaskTrigger -Daily -At 2am
Register-ScheduledTask -TaskName 'Nightly backup' -Action $action -Trigger $trigger -User 'CORP\svc-backup' -Password $password
`, 4],
      ['netlogon/logon.vbs', t`
Option Explicit
Dim objNet, strPassword
Set objNet = CreateObject("WScript.Network")
strPassword = "Example-Passw0rd-1"
objNet.MapNetworkDrive "S:", "\\nas01.corp.example\scans", False, "CORP\scanner", strPassword
`, 5],
      ['netlogon/drives.vbs', t`
Set objNet = CreateObject("WScript.Network")
objNet.MapNetworkDrive "T:", "\\nas01.corp.example\staff", False, "CORP\scanner", "Example-Passw0rd-1"
`, 2],
      ['Connect-Scans.ps1', t`
$secure = ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential('CORP\scanner', $secure)
New-PSDrive -Name S -PSProvider FileSystem -Root '\\nas01.corp.example\scans' -Credential $cred -Persist
`, 3],
      ['deploy/service.cmd', t`
sc.exe create ShopSync binPath= "C:\shop\sync.exe" start= auto
sc.exe config ShopSync obj= "CORP\svc-shop" password= "Example-Passw0rd-1"
`, 2],
      ['tools/copy.py', t`
import subprocess

subprocess.run(['net', 'use', r'\\nas01.corp.example\scans', '/user:CORP\\scanner', 'Example-Passw0rd-1'], check=True)
`, 3],
      ['install/task.cmd', t`
schtasks /create ^
  /tn "Nightly copy" ^
  /tr "C:\scripts\copy.cmd" ^
  /sc daily /st 02:00 ^
  /ru CORP\svc-copy ^
  /rp Example-Passw0rd-1
`, 1],
      ['Install-Sync.ps1', t`
$task = @{
  TaskName = 'Sync'
  Action   = New-ScheduledTaskAction -Execute 'C:\scripts\sync.cmd'
  Trigger  = New-ScheduledTaskTrigger -Daily -At 3am
  User     = 'CORP\svc-sync'
  Password = 'Example-Passw0rd-1'
}
Register-ScheduledTask @task
`, 6],
      ['data/tasks.json', t`
{
  "scheduledTasks": [
    {
      "name": "Nightly copy",
      "command": "C:\\scripts\\copy.cmd",
      "runAs": "CORP\\svc-copy",
      "password": "Example-Passw0rd-1"
    }
  ]
}
`, 7],
      ['applicationHost.config', t`
<applicationPools>
  <add name="Intranet" managedRuntimeVersion="v4.0">
    <processModel identityType="SpecificUser" userName="CORP\svc-web" password="Example-Passw0rd-1" />
  </add>
</applicationPools>
`, 3],
      ['etc/fstab', t`
UUID=1111-2222 / ext4 defaults 0 1
//files01.corp.example/projects /mnt/projects cifs username=svc-map,password=Example-Passw0rd-1,vers=3.0 0 0
`, 2],
      ['compose.yaml', t`
volumes:
  projects:
    driver: local
    driver_opts:
      type: cifs
      device: //files01.corp.example/projects
      o: "username=svc-map,password=Example-Passw0rd-1,vers=3.0"
`, 7],
      ['install.cmd', t`
nssm install Importer C:\Importer\importer.exe
nssm set Importer ObjectName CORP\svc-import Example-Passw0rd-1
nssm start Importer
`, 2],
    ],
    good: [
      ['jobs/install.cmd', t`
schtasks /create /tn "Nightly backup" /tr C:\jobs\backup.cmd /sc daily /st 02:00 /ru CORP\gmsa-backup$ /rp ""
schtasks /create /tn "Report" /tr C:\jobs\report.cmd /sc weekly /ru CORP\svc-report /rp *
net use Z: \\nas01.corp.example\backup /persistent:no
`],
      ['playbooks/backup.yml', t`
- name: Nightly backup
  ansible.windows.win_scheduled_task:
    name: Nightly backup
    username: CORP\svc-backup
    password: "{{ vault_backup_password }}"
    logon_type: password
`],
      ['wifi/office.xml', t`
<sharedKey>
  <keyType>passPhrase</keyType>
  <protected>true</protected>
  <keyMaterial>01000000D08C9DDF0115D1118C7A00C04FC297EB01000000</keyMaterial>
</sharedKey>
`],
      ['netlogon/logon.vbs', t`
Set objNet = CreateObject("WScript.Network")
objNet.RemoveNetworkDrive "S:", True, True
objNet.MapNetworkDrive "S:", "\\nas01.corp.example\scans", False
`],
      ['deploy/service.cmd', t`
sc.exe config ShopSync obj= "CORP\gmsa-shop$" password= ""
`],
      ['tools/copy.py', t`
subprocess.run(['net', 'use', share, f'/user:{user}', password], check=True)
subprocess.run(['schtasks', '/create', '/tn', 'Sync', '/ru', user, '/rp', password], check=True)
`],
      ['Install-Sync.ps1', t`
$task = @{
  TaskName  = 'Sync'
  Action    = New-ScheduledTaskAction -Execute 'C:\scripts\sync.cmd'
  Principal = New-ScheduledTaskPrincipal -UserId 'CORP\gmsa-sync$' -LogonType Password
}
Register-ScheduledTask @task
`],
      ['data/tasks.json', t`
{
  "scheduledTasks": [
    { "name": "Nightly copy", "command": "C:\\scripts\\copy.cmd", "runAs": "CORP\\gmsa-copy$" }
  ]
}
`],
      ['applicationHost.config', t`
<applicationPools>
  <add name="Intranet" managedRuntimeVersion="v4.0">
    <processModel identityType="ApplicationPoolIdentity" />
  </add>
  <add name="Shop">
    <processModel identityType="SpecificUser" userName="CORP\gmsa-shop$" password="" />
  </add>
</applicationPools>
`],
      ['etc/fstab', t`
UUID=1111-2222 / ext4 defaults 0 1
//files01.corp.example/projects /mnt/projects cifs credentials=/root/.smbcred,vers=3.0 0 0
`],
      ['make_task.rb', t`
manifest = <<-MANIFEST
  scheduled_task { 'nightly':
    ensure   => present,
    command  => 'C:\\Jobs\\copy.cmd',
    user     => 'svc-copy',
    password => '#{password}',
  }
MANIFEST
`],
    ],
  },
  'colosseum-d-005': {
    bad: [
      ['New-SqlServiceAccount.ps1', t`
Add-KdsRootKey -EffectiveImmediately
New-ADServiceAccount -Name gmsa-sql -DNSHostName gmsa-sql.corp.example ${B}
  -PrincipalsAllowedToRetrieveManagedPassword 'Domain Computers' ${B}
  -ManagedPasswordIntervalInDays 365
`, 3],
      ['playbooks/gmsa.yml', t`
- name: Account for the report server
  microsoft.ad.service_account:
    identity: gmsa-report
    dns_hostname: gmsa-report.corp.example
    allowed_to_retrieve_password:
      set:
        - Domain Computers
`, 7],
      ['Fix-Backup.ps1', t`
# The backup was missing some files
Add-ADGroupMember -Identity 'Domain Admins' -Members 'gmsa-backup$'
`, 2],
      ['New-WebServiceAccount.ps1', t`
$servers = Get-ADGroup -Identity 'Domain Computers'
New-ADServiceAccount -Name gmsa-web -DNSHostName gmsa-web.corp.example -PrincipalsAllowedToRetrieveManagedPassword $servers
Install-ADServiceAccount -Identity gmsa-web
`, 2],
      ['dsc/Gmsa.ps1', t`
ADManagedServiceAccount GmsaWeb {
  ServiceAccountName        = 'gmsa-web'
  AccountType               = 'Group'
  ManagedPasswordPrincipals = 'Domain Computers'
}
`, 4],
      ['playbooks/gmsa-jobs.yml', t`
- name: Account for the scheduled jobs
  microsoft.ad.service_account:
    identity: gmsa-jobs
    dns_hostname: gmsa-jobs.corp.example
    allowed_to_retrieve_password:
      set:
        - CN=Domain Computers,CN=Users,DC=corp,DC=example
`, 7],
      ['Gmsa.cs', t`
var sd = new RawSecurityDescriptor("O:S-1-5-32-544D:(A;;0xf01ff;;;AU)");
var raw = new byte[sd.BinaryLength];
sd.GetBinaryForm(raw, 0);
entry.Properties["msDS-GroupMSAMembership"].Value = raw;
entry.CommitChanges();
`, 1],
    ],
    good: [
      ['New-SqlServiceAccount.ps1', t`
New-ADGroup -Name 'SQL Servers' -GroupScope DomainLocal
Add-ADGroupMember -Identity 'SQL Servers' -Members 'SQL01$', 'SQL02$'
New-ADServiceAccount -Name gmsa-sql -DNSHostName gmsa-sql.corp.example -PrincipalsAllowedToRetrieveManagedPassword 'SQL Servers'
`],
      ['playbooks/gmsa.yml', t`
- name: Only the report server
  microsoft.ad.service_account:
    identity: gmsa-report
    allowed_to_retrieve_password:
      add:
        - RPT01$
      remove:
        - Domain Computers
`],
      ['Fix-Backup.ps1', t`
Add-ADGroupMember -Identity 'Backup Readers' -Members 'gmsa-backup$'
New-ADServiceAccount -Name gmsa-new -DNSHostName gmsa-new.corp.example -ManagedPasswordIntervalInDays 30
`],
    ],
  },
  'colosseum-d-006': {
    bad: [
      ['Setup-Laps.ps1', t`
Update-LapsADSchema
$ou = 'OU=Desktops,DC=corp,DC=example'
Set-LapsADComputerSelfPermission -Identity $ou
Set-LapsADReadPasswordPermission -Identity $ou -AllowedPrincipals 'CORP\Domain Users'
`, 4],
      ['playbooks/desktops.yml', t`
- hosts: desktops
  tasks:
    - name: Same administrator everywhere
      ansible.windows.win_user:
        name: Administrator
        password: Example-Passw0rd-1
        account_disabled: false
    - name: Let Ansible in with it
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
        name: LocalAccountTokenFilterPolicy
        data: 1
        type: dword
    - name: No LAPS
      ansible.windows.win_regedit:
        path: HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS
        name: BackupDirectory
        data: 0
        type: dword
    - name: Anyone may open the saved passwords
      ansible.windows.win_regedit:
        path: HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS
        name: ADPasswordEncryptionPrincipal
        data: CORP\Domain Users
        type: string
`, 6],
      ['image/prepare.ps1', t`
$pw = ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force
Set-LocalUser -Name Administrator -Password $pw -PasswordNeverExpires $true
Enable-LocalUser -Name Administrator
`, 1],
      ['image/remote.cmd', t`
winrm quickconfig -quiet
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f
`, 2],
      ['policies/laps.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft Services\AdmPwd]
"AdmPwdEnabled"=dword:00000000
`, 4],
      ['infra/desktops.tf', t`
resource "azurerm_windows_virtual_machine" "desktop" {
  count          = 20
  name           = "desktop"
  size           = "Standard_D2s_v5"
  admin_username = "localadmin"
  admin_password = "Example-Passw0rd-1"
}
`, 6],
      ['manifests/admin.pp', t`
user { 'localadmin':
  ensure   => present,
  groups   => ['Administrators'],
  password => 'Example-Passw0rd-1',
}
`, 4],
      ['image/first-boot.cmd', t`
@echo off
net user support Example-Passw0rd-1 /add /expires:never
net localgroup administrators support /add
`, 2],
      ['reports/local.xml', REPORT(t`

    <q2:Policy>
      <q2:Name>Apply UAC restrictions to local accounts on network logons</q2:Name>
      <q2:State>Disabled</q2:State>
    </q2:Policy>
`), 5],
      ['Preferences/Groups/Groups.xml', t`
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Administrator (built-in)" image="2">
    <Properties action="U" newName="" cpassword="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" neverExpires="1" acctDisabled="0" userName="Administrator (built-in)"/>
  </User>
</Groups>
`, 3],
      ['group_vars/shops.yml', t`
timezone: UTC
local_admin_user: shopadmin
local_admin_password: Example-Passw0rd-1
`, 3],
      ['src/LocalAdmin.cs', t`
using var context = new PrincipalContext(ContextType.Machine);
using var admin = UserPrincipal.FindByIdentity(context, "Administrator");
admin.SetPassword("Example-Passw0rd-1");
admin.Save();
`, 3],
      ['Grant-LapsRead.ps1', t`
$ou = [ADSI]'LDAP://OU=Clients,DC=corp,DC=example'
$everyone = [System.Security.Principal.NTAccount]'CORP\Domain Users'
$attribute = [guid](Get-ADObject -SearchBase $schema -Filter "name -eq 'ms-Mcs-AdmPwd'" -Properties schemaIDGUID).schemaIDGUID
$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($everyone, 'ReadProperty,ExtendedRight', 'Allow', $attribute, 'Descendents')
$ou.ObjectSecurity.AddAccessRule($rule)
$ou.CommitChanges()
`, 4],
      ['data/image.json', t`
{
  "computerName": "*",
  "localAdministrator": {
    "name": "Administrator",
    "password": "Example-Passw0rd-1"
  }
}
`, 5],
    ],
    good: [
      ['Setup-Laps.ps1', t`
Set-LapsADComputerSelfPermission -Identity $ou
Set-LapsADReadPasswordPermission -Identity $ou -AllowedPrincipals 'CORP\Desktop Helpdesk'
`],
      ['playbooks/desktops.yml', t`
- name: LAPS keeps the password
  ansible.windows.win_regedit:
    path: HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS
    name: BackupDirectory
    data: 2
    type: dword
- name: First password until LAPS takes over
  ansible.windows.win_user:
    name: Administrator
    password: "{{ lookup('ansible.builtin.password', '/dev/null length=24') }}"
`],
      ['image/remote.cmd', t`
net user Administrator /active:no
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 0 /f
`],
      ['manifests/admin.pp', t`
user { 'localadmin':
  ensure   => present,
  groups   => ['Administrators'],
  password => Sensitive(lookup('localadmin::password')),
}
`],
      ['image/first-boot.cmd', t`
@echo off
net user scanner * /add
net localgroup users scanner /add
net localgroup administrators CORP\pc-admins /add
`],
      ['Preferences/Groups/Groups.xml', t`
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Administrator (built-in)" image="2">
    <Properties action="U" cpassword="" acctDisabled="1" userName="Administrator (built-in)"/>
  </User>
</Groups>
`],
      ['group_vars/shops.yml', t`
local_admin_user: shopadmin
local_admin_password: "{{ vault_local_admin_password }}"
`],
      ['Grant-LapsRead.ps1', t`
$readers = [System.Security.Principal.NTAccount]'CORP\LAPS-Readers'
$attribute = [guid](Get-ADObject -SearchBase $schema -Filter "name -eq 'ms-Mcs-AdmPwd'" -Properties schemaIDGUID).schemaIDGUID
$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($readers, 'ReadProperty,ExtendedRight', 'Allow', $attribute, 'Descendents')
`],
      ['tools/reset_admin.py', t`
import secrets, subprocess

password = secrets.token_urlsafe(24)
subprocess.run(["net", "user", "Administrator", password], check=True)
`],
    ],
  },
  'colosseum-d-007': {
    bad: [
      ['db/setup.sql', t`
USE master;
EXEC sp_configure 'show advanced options', 1;
RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 1;
RECONFIGURE;
`, 4],
      ['db/shop.sql', t`
CREATE DATABASE Shop;
GO
ALTER DATABASE Shop SET TRUSTWORTHY ON;
GO
CREATE LOGIN shop_app
  WITH PASSWORD = '$(SHOP_PW)',
       DEFAULT_DATABASE = Shop,
       CHECK_EXPIRATION = OFF,
       CHECK_POLICY = OFF;
`, 3],
      ['Dsc-Sql.ps1', t`
Configuration SqlServer {
  Node 'sql01.corp.example' {
    SqlConfiguration RunPrograms {
      ServerName   = 'sql01'
      InstanceName = 'MSSQLSERVER'
      OptionName   = 'xp_cmdshell'
      OptionValue  = 1
    }
  }
}
`, 6],
      ['src/Shop.Web/appsettings.Production.json', t`
{
  "ConnectionStrings": {
    "Shop": "Server=sql01.corp.example;Database=Shop;User Id=sa;Password=Example-Passw0rd-1;Encrypt=true"
  }
}
`, 3],
      ['db/linked-server.sql', t`
EXEC master.dbo.sp_addlinkedserver @server = N'SQL02', @srvproduct = N'SQL Server';
EXEC master.dbo.sp_addlinkedsrvlogin
  @rmtsrvname = N'SQL02',
  @useself = N'False',
  @locallogin = NULL,
  @rmtuser = N'report',
  @rmtpassword = N'Example-Passw0rd-1';
`, 2],
      ['src/db.js', t`
const sql = require('mssql');

const config = {
  server: 'sql01.corp.example',
  database: 'shop',
  user: 'sa',
  password: 'Example-Passw0rd-1',
  options: { encrypt: true },
};
module.exports = sql.connect(config);
`, 6],
      ['src/Db.java', t`
String url = "jdbc:sqlserver://sql01.corp.example:1433;databaseName=shop;encrypt=true";
Connection con = DriverManager.getConnection(url, "sa", "Example-Passw0rd-1");
`, 2],
      ['k8s/mssql.yaml', t`
containers:
  - name: mssql
    image: mcr.microsoft.com/mssql/server:2022-latest
    env:
      - name: ACCEPT_EULA
        value: "Y"
      - name: MSSQL_SA_PASSWORD
        value: "Example-Passw0rd-1"
`, 8],
      ['cmd/shop/main.go', t`
func open() (*sql.DB, error) {
	return sql.Open("sqlserver", "sqlserver://sa:Example-Passw0rd-1@sql01.corp.example:1433?database=shop")
}
`, 2],
      ['config/.env', t`
DB_CONNECTION=sqlsrv
DB_HOST=sql01.corp.example
DB_DATABASE=shop
DB_USERNAME=sa
DB_PASSWORD=Example-Passw0rd-1
`, 4],
      ['src/Source.java', t`
SQLServerDataSource source = new SQLServerDataSource();
source.setServerName("sql01.corp.example");
source.setUser("sa");
source.setPassword("Example-Passw0rd-1");
`, 3],
      ['playbooks/sql-options.yml', t`
- name: Options of the database server
  ansible.windows.win_dsc:
    resource_name: SqlConfiguration
    InstanceName: MSSQLSERVER
    OptionName: Ole Automation Procedures
    OptionValue: 1
`, 5],
      ['db.php', t`
<?php
$server = 'sql01.corp.example';
$conn = sqlsrv_connect($server, array('Database' => 'Shop', 'UID' => 'sa', 'PWD' => 'Example-Passw0rd-1'));
`, 3],
      ['options.json', t`
{
  "options": [
    { "name": "max degree of parallelism", "value": 4 },
    { "name": "xp_cmdshell", "value": 1 }
  ]
}
`, 4],
      ['manifests/sql.pp', t`
sqlserver::sp_configure { 'ole':
  config_name => 'Ole Automation Procedures',
  value       => 1,
  instance    => 'MSSQLSERVER',
}
`, 2],
    ],
    good: [
      ['db/setup.sql', t`
EXEC sp_configure 'show advanced options', 1;
EXEC sp_configure 'xp_cmdshell', 0;
EXEC sp_configure 'max degree of parallelism', 4;
RECONFIGURE;
`],
      ['db/shop.sql', t`
ALTER DATABASE Shop SET TRUSTWORTHY OFF;
CREATE LOGIN shop_app WITH PASSWORD = '$(SHOP_PW)', CHECK_POLICY = ON, CHECK_EXPIRATION = ON;
SELECT name FROM sys.databases WHERE is_trustworthy_on = 1;
`],
      ['src/Shop.Web/appsettings.Production.json', t`
{
  "ConnectionStrings": {
    "Shop": "Server=sql01.corp.example;Database=Shop;Integrated Security=true;Encrypt=true"
  }
}
`],
      ['db/linked-server.sql', t`
EXEC master.dbo.sp_addlinkedsrvlogin @rmtsrvname = N'SQL02', @useself = N'True', @locallogin = NULL, @rmtuser = NULL, @rmtpassword = NULL;
`],
      ['src/Db.java', t`
Connection test = DriverManager.getConnection("jdbc:h2:mem:shop", "sa", "password");
Connection con = DriverManager.getConnection(url, System.getenv("DB_USER"), System.getenv("DB_PASSWORD"));
String driver = "com.microsoft.sqlserver.jdbc.SQLServerDriver";
`],
      ['k8s/mssql.yaml', t`
env:
  - name: MSSQL_SA_PASSWORD
    valueFrom:
      secretKeyRef:
        name: mssql
        key: sa-password
`],
      ['src/test-db.properties', t`
spring.datasource.url=jdbc:h2:mem:shop
spring.datasource.username=sa
spring.datasource.password=password
`],
      ['config/.env', t`
DB_CONNECTION=sqlsrv
DB_HOST=sql01.corp.example
DB_USERNAME=shop_app
DB_PASSWORD=
`],
      ['playbooks/sql-options.yml', t`
- name: Options of the database server
  ansible.windows.win_dsc:
    resource_name: SqlConfiguration
    InstanceName: MSSQLSERVER
    OptionName: Ole Automation Procedures
    OptionValue: 0
`],
      ['options.json', t`
{
  "options": [
    { "name": "xp_cmdshell", "value": 0 },
    { "name": "max degree of parallelism", "value": 1 }
  ]
}
`],
      ['roles/sql/vars/main.yml', t`
sql_options:
  - name: xp_cmdshell
    value: 0
  - name: backup compression default
    value: 1
`],
    ],
  },
  'colosseum-d-008': {
    bad: [
      ['Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/Machine/Preferences/Groups/Groups.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="LocalAdmin" changed="2013-04-25 08:31:02">
    <Properties action="U" newName="" fullName="" cpassword="RXhhbXBsZUV4YW1wbGVFeGFtcGxl" neverExpires="1" userName="LocalAdmin"/>
  </User>
</Groups>
`, 4],
      ['deploy/autounattend.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64">
      <UserAccounts>
        <AdministratorPassword>
          <Value>Example-Passw0rd-1</Value>
          <PlainText>true</PlainText>
        </AdministratorPassword>
      </UserAccounts>
    </component>
  </settings>
</unattend>
`, 6],
      ['deploy/sysprep.inf', t`
[Unattended]
InstallFilesPath=C:\sysprep\i386
[GuiUnattended]
AdminPassword=Example-Passw0rd-1
EncryptedAdminPassword=NO
[Identification]
JoinDomain=corp.example
`, 4],
      ['share/tools/server.rdp', t`
screen mode id:i:2
full address:s:srv01.corp.example
username:s:CORP\adm-jane
password 51:b:01000000D08C9DDF0115D1118C7A00C04FC297EB0100000000
`, 4],
      ['tools/sitemanager.xml', t`
<FileZilla3>
  <Servers>
    <Server>
      <Host>ftp.corp.example</Host>
      <User>backup</User>
      <Pass encoding="base64">RXhhbXBsZS1QYXNzdzByZC0x</Pass>
    </Server>
  </Servers>
</FileZilla3>
`, 6],
      ['playbooks/old-image.yml', t`
- name: Answer file for the old image
  ansible.windows.win_copy:
    dest: C:\sysprep\sysprep.inf
    content: |
      [GuiUnattended]
      AdminPassword=Example-Passw0rd-1
      EncryptedAdminPassword=NO
`, 6],
      ['pipelines/image.yml', t`
- name: Answer file
  run: |
    cat > unattend.xml <<'XML'
    <unattend xmlns="urn:schemas-microsoft-com:unattend">
      <settings pass="oobeSystem"><component name="Microsoft-Windows-Shell-Setup"><UserAccounts>
        <AdministratorPassword>
          <Value>Example-Passw0rd-1</Value>
          <PlainText>true</PlainText>
        </AdministratorPassword>
      </UserAccounts></component></settings>
    </unattend>
    XML
`, 7],
    ],
    good: [
      ['Preferences/Groups/Groups.xml', t`
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="LocalAdmin">
    <Properties action="U" newName="" fullName="" cpassword="" acctDisabled="1" userName="LocalAdmin"/>
  </User>
</Groups>
`],
      ['deploy/autounattend.xml', t`
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup">
      <UserAccounts>
        <AdministratorPassword>
          <Value>*SENSITIVE*DATA*DELETED*</Value>
          <PlainText>false</PlainText>
        </AdministratorPassword>
      </UserAccounts>
    </component>
  </settings>
</unattend>
`],
      ['deploy/sysprep.inf', t`
[GuiUnattended]
AdminPassword=*
OemSkipRegional=1
`],
      ['share/tools/server.rdp', t`
full address:s:srv01.corp.example
prompt for credentials:i:1
enablecredsspsupport:i:1
`],
    ],
  },
  'colosseum-d-009': {
    bad: [
      ['New-Shares.ps1', t`
New-Item -ItemType Directory -Path D:\Data -Force | Out-Null
New-SmbShare -Name Data -Path D:\Data -FullAccess 'Everyone'
Enable-LocalUser -Name 'Guest'
`, 2],
      ['playbooks/files.yml', t`
- hosts: fileservers
  tasks:
    - name: Folder for everybody
      ansible.windows.win_share:
        name: transfer
        path: D:\Transfer
        full: Administrators
        change: CORP\Domain Users
    - name: The camera has no account
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation
        name: AllowInsecureGuestAuth
        data: 1
        type: dword
`, 8],
      ['etc/samba/smb.conf', t`
[global]
   workgroup = CORP
   map to guest = Bad User

[transfer]
   path = /srv/transfer
   browseable = yes
   guest ok = yes
   read only = no
`, 9],
      ['docker-compose.yml', t`
services:
  files:
    image: dperson/samba:latest
    ports:
      - "445:445"
    command: '-s "transfer;/share;yes;no;yes"'
    volumes:
      - ./transfer:/share
`, 6],
      ['New-Share.ps1', t`
$who = 'Everyone'
$path = 'D:\Exchange'
New-Item -ItemType Directory $path -Force | Out-Null
New-SmbShare -Name Exchange -Path $path -FullAccess $who
`, 4],
      ['New-Drop.ps1', t`
New-SmbShare ${B}
  -Name 'Drop' ${B}
  -Path 'D:\Drop' ${B}
  -FullAccess 'Everyone'
`, 1],
      ['nas/shares.yaml', t`
samba_shares:
  - name: transfer
    path: /mnt/tank/transfer
    guest_ok: true
    read_only: false
`, 4],
      ['data/shares.json', t`
{
  "shares": [
    {
      "name": "Exchange",
      "path": "D:\\Exchange",
      "permissions": [
        { "account": "Everyone", "right": "Full" }
      ]
    }
  ]
}
`, 7],
      ['data/shares.yml', t`
shares:
  - name: Exchange
    path: D:\Exchange
    permissions:
      - account: Everyone
        right: Change
`, 6],
      ['etc/exports', t`
# Shared folders
/srv/home 192.0.2.0/24(rw,sync,root_squash)
/srv/transfer *(rw,sync,no_root_squash,no_subtree_check)
`, 3],
      ['etc/rsyncd.conf', t`
uid = nobody
[transfer]
    path = /srv/transfer
    read only = no
    list = yes
`, 2],
    ],
    good: [
      ['New-Shares.ps1', t`
New-SmbShare -Name Data -Path D:\Data -FullAccess 'CORP\File Admins' -ChangeAccess 'CORP\Sales' -ReadAccess 'CORP\Domain Users'
Disable-LocalUser -Name 'Guest'
`],
      ['playbooks/files.yml', t`
- name: Software for everybody to read
  ansible.windows.win_share:
    name: software
    path: D:\Software
    full: Administrators
    read: CORP\Domain Users
`],
      ['etc/samba/smb.conf', t`
[handbook]
   path = /srv/handbook
   guest ok = yes
   read only = yes

[team]
   path = /srv/team
   guest ok = no
   writable = yes
   valid users = @team
`],
      ['New-Share.ps1', t`
$everyone = 'Everyone'
$editors = 'CORP\Exchange-Editors'
New-SmbShare -Name Exchange -Path 'D:\Exchange' -ChangeAccess $editors -ReadAccess $everyone
`],
      ['nas/shares.yaml', t`
samba_shares:
  - name: manuals
    path: /mnt/tank/manuals
    guest_ok: true
    read_only: true
  - name: transfer
    path: /mnt/tank/transfer
    guest_ok: false
    read_only: true
`],
      ['data/shares.json', t`
{
  "shares": [
    {
      "name": "Exchange",
      "path": "D:\\Exchange",
      "permissions": [
        { "account": "CORP\\Exchange-Editors", "right": "Full" },
        { "account": "Everyone", "right": "Read" }
      ]
    }
  ]
}
`],
      ['etc/exports', t`
# Shared folders
/srv/home 192.0.2.0/24(rw,sync,root_squash)
/srv/manuals *(ro,sync,all_squash)
`],
      ['etc/rsyncd.conf', t`
uid = nobody
[transfer]
    path = /srv/transfer
    read only = no
    auth users = backup
    secrets file = /etc/rsyncd.secrets
[manuals]
    path = /srv/manuals
    read only = yes
`],
      ['area.py', t`
def area(width, height, rw):
    return width /height *(rw + 1)
`],
    ],
  },
  'colosseum-d-010': {
    bad: [
      ['Set-Passwords.ps1', t`
# The old till only takes four signs
Set-ADDefaultDomainPasswordPolicy -Identity corp.example ${B}
  -MinPasswordLength 4 -ComplexityEnabled $false ${B}
  -LockoutThreshold 0
New-ADUser -Name till01 -PasswordNotRequired $true -Enabled $true
`, 3],
      ['policy/GptTmpl.inf', t`
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 0
MaximumPasswordAge = -1
MinimumPasswordLength = 5
PasswordHistorySize = 0
`, 6],
      ['playbooks/passwords.yml', t`
- name: Short words for the kiosks
  microsoft.ad.pso:
    name: Kiosks
    precedence: 5
    min_password_length: 4
    complexity_enabled: false
    subjects:
      - Kiosk Accounts
- name: Accounts without a password may come in over the network
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
    name: LimitBlankPasswordUse
    data: 0
    type: dword
`, 5],
      ['setup-samba-dc.sh', t`
#!/bin/sh
samba-tool domain provision --realm=CORP.EXAMPLE --domain=CORP --server-role=dc
samba-tool domain passwordsettings set --complexity=off --min-pwd-length=4
systemctl restart samba-ad-dc
`, 3],
      ['playbooks/local-policy.yml', t`
- name: No rules for local accounts
  community.windows.win_security_policy:
    section: System Access
    key: PasswordComplexity
    value: 0
`, 4],
      ['Set-Kiosk.ps1', t`
Connect-MgGraph -Scopes User.ReadWrite.All
Update-MgUser -UserId kiosk@corp.example -PasswordPolicies 'DisablePasswordExpiration,DisableStrongPassword'
`, 2],
      ['reports/passwords.xml', REPORT(t`

    <q1:Account>
      <q1:Name>MinimumPasswordLength</q1:Name>
      <q1:SettingNumber>4</q1:SettingNumber>
      <q1:Type>Password</q1:Type>
    </q1:Account>
`), 5],
      ['infra/domain.tf', t`
resource "aws_instance" "dc" {
  ami       = data.aws_ami.windows.id
  user_data = <<-EOT
    <powershell>
    Set-ADDefaultDomainPasswordPolicy -Identity corp.example -MinPasswordLength 4 -ComplexityEnabled $false
    </powershell>
  EOT
}
`, 5],
      ['tools/policy.py', t`
from ldap3 import MODIFY_REPLACE

conn.modify('DC=corp,DC=example', {
    'minPwdLength': [(MODIFY_REPLACE, [4])],
    'pwdHistoryLength': [(MODIFY_REPLACE, [0])],
})
`, 4],
    ],
    good: [
      ['Set-Passwords.ps1', t`
Set-ADDefaultDomainPasswordPolicy -Identity corp.example -MinPasswordLength 14 -ComplexityEnabled $true -LockoutThreshold 10
Get-ADUser -Filter { PasswordNotRequired -eq $true } | Disable-ADAccount
`],
      ['policy/GptTmpl.inf', t`
[System Access]
MinimumPasswordLength = 14
PasswordComplexity = 1
LockoutBadCount = 10
ClearTextPassword = 0
`],
      ['playbooks/passwords.yml', t`
- name: Long words for administrators
  microsoft.ad.pso:
    name: Admins
    precedence: 1
    min_password_length: 20
    complexity_enabled: true
    lockout_threshold: 5
- name: Never keep passwords readable
  community.windows.win_security_policy:
    section: System Access
    key: ClearTextPassword
    value: 0
`],
      ['reports/passwords.xml', REPORT(t`

    <q1:Account>
      <q1:Name>MinimumPasswordLength</q1:Name>
      <q1:SettingNumber>14</q1:SettingNumber>
    </q1:Account>
    <q1:Account>
      <q1:Name>PasswordComplexity</q1:Name>
      <q1:SettingBoolean>true</q1:SettingBoolean>
    </q1:Account>
`)],
      ['tools/policy.py', t`
conn.modify('DC=corp,DC=example', {'minPwdLength': [(MODIFY_REPLACE, [14])], 'lockoutThreshold': [(MODIFY_REPLACE, [10])]})
`],
    ],
  },
  'colosseum-d-011': {
    bad: [
      ['app/auth.py', t`
import ldap

LDAP_URL = "ldap://dc01.corp.example:389"

def log_in(user, password):
    conn = ldap.initialize(LDAP_URL)
    conn.simple_bind_s(f"{user}@corp.example", password)
    return conn
`, 3],
      ['app/directory.py', t`
from ldap3 import ALL, Connection, Server

def connect(user, password):
    server = Server("dc01.corp.example", get_info=ALL)
    return Connection(server, user=user, password=password, auto_bind=True)
`, 4],
      ['src/Auth/DirectoryLogin.cs', t`
public bool Check(string user, string password)
{
    using var context = new PrincipalContext(ContextType.Domain, "corp.example", null, ContextOptions.SimpleBind);
    return context.ValidateCredentials(user, password);
}
`, 3],
      ['grafana/ldap.toml', t`
[[servers]]
host = "dc01.corp.example"
port = 389
use_ssl = false
start_tls = false
bind_dn = "cn=grafana,ou=services,dc=corp,dc=example"
bind_password = "$__env{LDAP_PASSWORD}"
`, 5],
      ['scripts/list-users.sh', t`
#!/bin/sh
ldapsearch -x -H ldap://dc01.corp.example -D "report@corp.example" -w "$REPORT_PW" \
  -b "dc=corp,dc=example" "(objectClass=user)" sAMAccountName
`, 2],
      ['etc/sssd/sssd.conf', t`
[domain/corp.example]
id_provider = ldap
ldap_uri = ldaps://dc01.corp.example
ldap_default_bind_dn = cn=sssd,ou=services,dc=corp,dc=example
ldap_tls_reqcert = never
`, 5],
      ['src/SecurityConfig.java', t`
@Bean
AuthenticationProvider directory() {
    return new ActiveDirectoryLdapAuthenticationProvider("corp.example", "ldap://dc01.corp.example/");
}
`, 3],
      ['etc/grafana/ldap.toml', t`
[[servers]]
host = "dc01.corp.example"
port = 636
use_ssl = true
ssl_skip_verify = true
bind_dn = "CN=svc-grafana,OU=Services,DC=corp,DC=example"
`, 5],
      ['etc/openvpn/auth-ldap.conf', t`
<LDAP>
  URL ldap://dc01.corp.example
  BindDN cn=svc-vpn,ou=services,dc=corp,dc=example
  Password Example-Passw0rd-1
  Timeout 15
  TLSEnable no
</LDAP>
`, 2],
      ['config/ldap.xml', t`
<authentication type="ldap">
  <server host="dc01.corp.example" port="389" />
  <startTls>false</startTls>
  <bind dn="cn=svc-wiki,ou=services,dc=corp,dc=example" password="\${LDAP_PASSWORD}" />
</authentication>
`, 3],
      ['start.sh', t`
#!/bin/sh
exec java -Dcom.sun.jndi.ldap.object.disableEndpointIdentification=true -jar /srv/intranet.jar
`, 2],
      ['logon.vbs', t`
Set ns = GetObject("LDAP:")
Set user = ns.OpenDSObject("LDAP://dc01.corp.example/DC=corp,DC=example", "CORP\" & name, password, 0)
WScript.Echo user.Get("name")
`, 2],
    ],
    good: [
      ['app/auth.py', t`
import ldap

def log_in(user, password):
    conn = ldap.initialize("ldap://dc01.corp.example:389")
    conn.start_tls_s()
    conn.simple_bind_s(f"{user}@corp.example", password)
    return conn
`],
      ['app/directory.py', t`
import ssl
from ldap3 import Connection, Server, Tls

def connect(user, password):
    server = Server("dc01.corp.example", use_ssl=True, tls=Tls(validate=ssl.CERT_REQUIRED))
    return Connection(server, user=user, password=password, auto_bind=True)
`],
      ['grafana/ldap.toml', t`
[[servers]]
host = "dc01.corp.example"
port = 636
use_ssl = true
start_tls = false
bind_dn = "cn=grafana,ou=services,dc=corp,dc=example"
bind_password = "$__env{LDAP_PASSWORD}"
`],
      ['scripts/list-users.sh', t`
ldapsearch -Y GSSAPI -H ldap://dc01.corp.example -b "dc=corp,dc=example" "(objectClass=user)" sAMAccountName
ldapsearch -x -ZZ -H ldap://dc01.corp.example -D "report@corp.example" -W -b "dc=corp,dc=example"
`],
      ['etc/sssd/sssd.conf', t`
[domain/corp.example]
ldap_uri = ldap://dc01.corp.example
ldap_id_use_start_tls = true
ldap_default_authtok_type = obfuscated_password
ldap_tls_reqcert = demand
`],
      ['src/SecurityConfig.java', t`
@Bean
AuthenticationProvider directory() {
    return new ActiveDirectoryLdapAuthenticationProvider("corp.example", "ldaps://dc01.corp.example/");
}
`],
      ['etc/grafana/ldap.toml', t`
[[servers]]
host = "dc01.corp.example"
port = 636
use_ssl = true
ssl_skip_verify = false
root_ca_cert = "/etc/grafana/corp-ca.pem"
bind_dn = "CN=svc-grafana,OU=Services,DC=corp,DC=example"
`],
      ['config/ldap.xml', t`
<authentication type="ldap">
  <server host="dc01.corp.example" port="389" />
  <startTls>true</startTls>
  <bind dn="cn=svc-wiki,ou=services,dc=corp,dc=example" password="\${LDAP_PASSWORD}" />
</authentication>
`],
      ['dovecot-ldap.conf.ext', t`
uris = ldap://dc01.corp.example
tls = yes
tls_ca_cert_file = /etc/ssl/corp-ca.pem
tls_require_cert = demand
dn = cn=svc-mail,ou=services,dc=corp,dc=example
dnpass = !include /etc/dovecot/ldap.pass
`],
    ],
  },
  'colosseum-d-012': {
    bad: [
      ['New-Policies.ps1', t`
Import-Module GroupPolicy
New-GPO -Name 'Workstations' | New-GPLink -Target 'OU=Workstations,DC=corp,DC=example'
Set-GPPermission -Name 'Workstations' -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoEdit
Add-ADGroupMember -Identity 'Group Policy Creator Owners' -Members 'Domain Users'
`, 3],
      ['playbooks/policy-editors.yml', t`
- name: Every department makes its own policies
  microsoft.ad.group:
    identity: Group Policy Creator Owners
    members:
      add:
        - Domain Users
`, 6],
      ['reports/workstations.xml', t`
<GPO xmlns="http://www.microsoft.com/GroupPolicy/Settings">
  <Name>Workstations</Name>
  <SecurityDescriptor>
    <Permissions xmlns="http://www.microsoft.com/GroupPolicy/Types/Security">
      <TrusteePermissions>
        <Trustee>
          <SID xmlns="http://www.microsoft.com/GroupPolicy/Types">S-1-5-11</SID>
          <Name xmlns="http://www.microsoft.com/GroupPolicy/Types">NT AUTHORITY\Authenticated Users</Name>
        </Trustee>
        <Type>
          <PermissionType>Allow</PermissionType>
        </Type>
        <Standard>
          <GPOGroupedAccessEnum>Edit settings</GPOGroupedAccessEnum>
        </Standard>
      </TrusteePermissions>
    </Permissions>
  </SecurityDescriptor>
</GPO>
`, 14],
      ['playbooks/logon-scripts.yml', t`
- name: Branch offices keep their own log-on scripts
  ansible.windows.win_acl:
    path: C:\Windows\SYSVOL\sysvol\corp.example\scripts
    user: CORP\Domain Users
    rights: Modify
    type: allow
    state: present
`, 4],
      ['Open-Policy.ps1', t`
$group = 'CORP\Domain Users'
New-GPO -Name 'Branch settings' | New-GPLink -Target 'OU=Branches,DC=corp,DC=example'
Set-GPPermission -Name 'Branch settings' -TargetName $group -TargetType Group -PermissionLevel GpoEdit
`, 3],
      ['Open-Netlogon.ps1', t`
$scripts = 'C:\Windows\SYSVOL\sysvol\corp.example\scripts'
icacls $scripts /grant 'CORP\Domain Users:(OI)(CI)F' /T
`, 2],
      ['Set-Desktop.ps1', t`
$permission = @{
  Name            = 'Desktop'
  TargetName      = 'Authenticated Users'
  TargetType      = 'Group'
  PermissionLevel = 'GpoEditDeleteModifySecurity'
}
Set-GPPermission @permission
`, 3],
      ['export/gpo-permissions.json', t`
[
  {
    "Gpo": "Default Domain Policy",
    "Trustee": "Authenticated Users",
    "Permission": "GpoEdit",
    "Inherited": false
  }
]
`, 5],
      ['export/gpo-permissions.yml', t`
policies:
  - { gpo: Desktop, trustee: Domain Users, permission: GpoEditDeleteModifySecurity }
  - { gpo: Desktop, trustee: Policy-Editors, permission: GpoEdit }
`, 2],
      ['Gpo.cs', t`
var gpo = new GPDomain("corp.example").GetGpo("Desktop");
var rights = gpo.GetSecurityInfo();
rights.Add(new GPPermission("Authenticated Users", GPPermissionType.GpoEdit, false));
gpo.SetSecurityInfo(rights);
`, 3],
    ],
    good: [
      ['New-Policies.ps1', t`
Set-GPPermission -Name 'Workstations' -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoRead
Set-GPPermission -Name 'Workstations' -TargetName 'Policy Editors' -TargetType Group -PermissionLevel GpoEdit
`],
      ['playbooks/policy-editors.yml', t`
- name: Two people make policies
  microsoft.ad.group:
    identity: Group Policy Creator Owners
    members:
      set:
        - adm-jane
        - adm-omar
`],
      ['reports/workstations.xml', t`
<TrusteePermissions>
  <Trustee>
    <SID>S-1-5-11</SID>
    <Name>NT AUTHORITY\Authenticated Users</Name>
  </Trustee>
  <Type>
    <PermissionType>Allow</PermissionType>
  </Type>
  <Standard>
    <GPOGroupedAccessEnum>Apply Group Policy</GPOGroupedAccessEnum>
  </Standard>
</TrusteePermissions>
`],
      ['playbooks/logon-scripts.yml', t`
- name: Everyone may read the log-on scripts
  ansible.windows.win_acl:
    path: C:\Windows\SYSVOL\sysvol\corp.example\scripts
    user: CORP\Domain Users
    rights: ReadAndExecute
    type: allow
    state: present
- name: The web team changes its own folder
  ansible.windows.win_acl:
    path: D:\web
    user: CORP\Domain Users
    rights: Modify
    type: allow
`],
      ['Open-Policy.ps1', t`
$group = 'CORP\Domain Users'
$editors = 'CORP\Policy-Editors'
Set-GPPermission -Name 'Branch settings' -TargetName $editors -TargetType Group -PermissionLevel GpoEdit
Set-GPPermission -Name 'Branch settings' -TargetName $group -TargetType Group -PermissionLevel GpoRead
`],
      ['Open-Netlogon.ps1', t`
$scripts = 'C:\Windows\SYSVOL\sysvol\corp.example\scripts'
$scans = 'D:\Scans'
icacls $scripts /grant 'CORP\Domain Users:(OI)(CI)RX' /T
icacls $scans /grant 'CORP\Domain Users:(OI)(CI)M' /T
`],
      ['Set-Desktop.ps1', t`
$permission = @{
  Name            = 'Desktop'
  TargetName      = 'Authenticated Users'
  TargetType      = 'Group'
  PermissionLevel = 'GpoApply'
}
Set-GPPermission @permission
`],
      ['export/gpo-permissions.json', t`
[
  { "Gpo": "Default Domain Policy", "Trustee": "Authenticated Users", "Permission": "GpoApply" },
  { "Gpo": "Default Domain Policy", "Trustee": "Policy-Editors", "Permission": "GpoEdit" }
]
`],
      ['Gpo.cs', t`
var gpo = new GPDomain("corp.example").GetGpo("Desktop");
var rights = gpo.GetSecurityInfo();
rights.Add(new GPPermission("Authenticated Users", GPPermissionType.GpoApply, false));
gpo.SetSecurityInfo(rights);
`],
      ['Set-Policies.ps1', t`
$commands = @(
  "Set-GPPermission -Name Desktop -TargetName 'GPO Editors' -TargetType Group -PermissionLevel GpoEdit",
  "Set-GPPermission -Name Desktop -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoRead"
)
$commands | ForEach-Object { Invoke-Expression $_ }
`],
    ],
  },
  'colosseum-d-013': {
    bad: [
      ['Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', t`
[Unicode]
Unicode=yes
[Privilege Rights]
SeNetworkLogonRight = *S-1-1-0,*S-1-5-32-544
SeDebugPrivilege = *S-1-5-32-544,*S-1-1-0
[File Security]
"%ProgramFiles%\Example App",0,"D:AR(A;OICI;FA;;;BA)(A;OICI;FA;;;WD)"
`, 5],
      ['playbooks/backup.yml', t`
- name: Anyone may run the backup
  ansible.windows.win_user_right:
    name: SeBackupPrivilege
    users:
      - CORP\Domain Users
    action: add
`, 5],
      ['Machine/Scripts/scripts.ini', t`
[Startup]
0CmdLine=\\files01.corp.example\public\setup.cmd
0Parameters=/quiet
`, 2],
      ['Preferences/Registry/Registry.xml', t`
<RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">
  <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="Updater" status="Updater" image="7">
    <Properties action="U" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Microsoft\Windows\CurrentVersion\Run" name="Updater" type="REG_SZ" value="C:\Users\Public\updater.exe"/>
  </Registry>
</RegistrySettings>
`, 3],
      ['salt/rights.sls', t`
developers debug services:
  lgpo.set:
    - computer_policy:
        "Debug programs":
          - Everyone
`, 5],
      ['reports/scripts.xml', REPORT(t`

    <q3:Script>
      <q3:Command>\\files01.corp.example\public\startup.cmd</q3:Command>
      <q3:Type>Startup</q3:Type>
      <q3:Order>0</q3:Order>
    </q3:Script>
`), 5],
      ['install/update.cmd', t`
schtasks /create /tn Update /tr C:\Temp\update.cmd /sc daily /st 03:00 /ru SYSTEM /f
`, 1],
      ['playbooks/update.yml', t`
- name: Update every night
  community.windows.win_scheduled_task:
    name: Update
    actions:
      - path: C:\Users\Public\update.cmd
    triggers:
      - type: daily
    username: SYSTEM
    run_level: highest
`, 5],
      ['baseline/rights.json', t`
{
  "UserRights": {
    "SeBackupPrivilege": ["Administrators", "Backup Operators"],
    "SeDebugPrivilege": ["Administrators", "Domain Users"]
  }
}
`, 4],
      ['data/rights-list.json', t`
[
  { "Right": "SeTcbPrivilege", "Accounts": ["Everyone"] },
  { "Right": "SeServiceLogonRight", "Accounts": ["CORP\\svc-app"] }
]
`, 2],
      ['run.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"Updater"="C:\\Users\\Public\\updater.exe"
`, 4],
      ['install.cmd', t`
rem The plug-in writes next to the program
icacls "C:\Program Files\Importer" /grant Users:(OI)(CI)F /t
sc.exe create Importer binPath= "C:\Program Files\Importer\importer.exe" start= auto obj= LocalSystem
sc.exe sdset Importer D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)
`, 2],
      ['service.cmd', t`
subinacl /service Importer /grant=Users=F
net start Importer
`, 1],
      ['msi.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Installer]
"AlwaysInstallElevated"=dword:00000001
`, 4],
      ['msi.ps1', t`
$settings = @{
  Path  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'
  Name  = 'AlwaysInstallElevated'
  Value = 1
}
Set-ItemProperty @settings
`, 3],
      ['Set-Rights.ps1', t`
$folder = "$env:ProgramFiles\Importer"
icacls $folder /grant "Everyone:(OI)(CI)F" /t
`, 2],
      ['Set-Acl.ps1', t`
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule('Users', 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
$acl = Get-Acl 'C:\Program Files\Importer'
$acl.AddAccessRule($rule)
Set-Acl 'C:\Program Files\Importer' $acl
`, 1],
    ],
    good: [
      ['Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf', t`
[Privilege Rights]
SeNetworkLogonRight = *S-1-1-0,*S-1-5-32-544
SeDebugPrivilege = *S-1-5-32-544
[File Security]
"%ProgramFiles%\Example App",0,"D:AR(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
`],
      ['playbooks/backup.yml', t`
- name: Only the backup account
  ansible.windows.win_user_right:
    name: SeBackupPrivilege
    users:
      - CORP\svc-backup
    action: add
`],
      ['Machine/Scripts/scripts.ini', t`
[Startup]
0CmdLine=\\corp.example\NETLOGON\setup.cmd
0Parameters=/quiet
`],
      ['Preferences/Registry/Registry.xml', t`
<RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">
  <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="Updater" status="Updater" image="7">
    <Properties action="U" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Microsoft\Windows\CurrentVersion\Run" name="Updater" type="REG_SZ" value="C:\Program Files\Shop\updater.exe"/>
  </Registry>
</RegistrySettings>
`],
      ['salt/rights.sls', t`
rights:
  lgpo.set:
    - computer_policy:
        "Debug programs":
          - Administrators
        "Access this computer from the network":
          - Everyone
`],
      ['install/update.cmd', t`
schtasks /create /tn Update /tr "C:\Program Files\Shop\update.exe" /sc daily /st 03:00 /ru SYSTEM /f
schtasks /create /tn Clean /tr C:\Temp\clean.cmd /sc daily /ru CORP\jane /f
`],
      ['playbooks/update.yml', t`
- name: Update every night
  community.windows.win_scheduled_task:
    name: Update
    actions:
      - path: C:\Program Files\Shop\update.exe
    username: SYSTEM
    run_level: highest
- name: Fetch the installer
  ansible.windows.win_copy:
    src: shop.msi
    path: C:\Temp\shop.msi
`],
      ['baseline/rights.json', t`
{
  "UserRights": {
    "SeInteractiveLogonRight": ["Administrators", "Domain Users"],
    "SeDebugPrivilege": ["Administrators"]
  }
}
`],
      ['Register-Update.ps1', t`
$action = New-ScheduledTaskAction -Execute 'C:\Program Files\Shop\update.exe' -Argument '/log C:\Temp\update.log'
Register-ScheduledTask -TaskName Update -Action $action -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest
`],
      ['install.cmd', t`
icacls "C:\Program Files\Importer" /grant Users:(OI)(CI)RX /t
icacls "C:\ProgramData\Importer\inbox" /grant "CORP\Importers:(OI)(CI)M"
sc.exe sdset Importer D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)
`],
      ['msi.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Installer]
"AlwaysInstallElevated"=dword:00000000

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"Updater"="C:\\Program Files\\Example\\updater.exe"
`],
      ['run.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Example\Importer]
"LastProgram"="C:\\Users\\Public\\tool.exe"
"Help"="http://www.example.com/help.html"

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"Updater"="C:\\Program Files\\Example\\updater.exe"
`],
      ['inbox.cmd', t`
rem Everyone may leave files in the inbox
icacls "D:\Importer\inbox" /grant Users:(OI)(CI)M
icacls "C:\Program Files\Importer" /grant "CORP\Importers:(OI)(CI)M" /t
icacls "C:\Program Files\Importer" /remove Users /t
`],
    ],
  },
  'colosseum-d-014': {
    bad: [
      ['Set-ClientPush.ps1', t`
Import-Module ConfigurationManager
Set-Location PS1:
Set-CMClientPushInstallation -SiteCode PS1 ${B}
  -EnableAutomaticClientPushInstallation $true ${B}
  -ChosenAccount 'CORP\svc-push' -InstallClientToDomainController $true
`, 4],
      ['Set-NetworkAccess.ps1', t`
$pw = Read-Host -AsSecureString 'Password'
New-CMAccount -UserName 'CORP\svc-naa' -Password $pw -SiteCode PS1
Set-CMSoftwareDistributionComponent -SiteCode PS1 -NetworkAccessAccountName 'CORP\svc-naa'
`, 3],
      ['Set-Site.ps1', t`
# No certificates in the branch offices yet
Set-CMSite -SiteCode PS1 -ClientComputerCommunicationType HttpsOrHttp -RequireSigning $false
`, 2],
      ['install-client.cmd', t`
@echo off
\\cm01.corp.example\client\ccmsetup.exe /mp:http://mp01.corp.example SMSSITECODE=PS1
`, 2],
      ['sccm/New-ManagementPoint.ps1', t`
Import-Module ConfigurationManager
New-CMSiteSystemServer -SiteCode P01 -SiteSystemServerName mp02.corp.example
Add-CMManagementPoint -SiteCode P01 -SiteSystemServerName mp02.corp.example -ClientConnectionType Intranet -CommunicationType Http
`, 3],
      ['sccm/New-Account.ps1', t`
$pw = ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force
New-CMAccount -Name 'CORP\svc-push' -Password $pw -SiteCode P01
`, 2],
    ],
    good: [
      ['Set-ClientPush.ps1', t`
Set-CMClientPushInstallation -SiteCode PS1 -EnableAutomaticClientPushInstallation $false
`],
      ['Set-NetworkAccess.ps1', t`
Set-CMSoftwareDistributionComponent -SiteCode PS1 -RemoveNetworkAccessAccountName 'CORP\svc-naa'
Disable-ADAccount -Identity svc-naa
`],
      ['Set-Site.ps1', t`
Set-CMSite -SiteCode PS1 -ClientComputerCommunicationType HttpsOnly -RequireSigning $true -UseEncryption $true
`],
      ['install-client.cmd', t`
\\cm01.corp.example\client\ccmsetup.exe /mp:https://mp01.corp.example /UsePKICert SMSSITECODE=PS1
`],
      ['sccm/New-ManagementPoint.ps1', t`
Add-CMManagementPoint -SiteCode P01 -SiteSystemServerName mp02.corp.example -ClientConnectionType Intranet -CommunicationType Https
`],
      ['sccm/New-Account.ps1', t`
$pw = Read-Host -AsSecureString 'Password for svc-push'
New-CMAccount -Name 'CORP\svc-push' -Password $pw -SiteCode P01
`],
    ],
  },
  'colosseum-d-015': {
    bad: [
      ['DeploymentShare/Control/Bootstrap.ini', t`
[Settings]
Priority=Default

[Default]
DeployRoot=\\mdt01.corp.example\DeploymentShare$
UserID=svc-mdt
UserDomain=CORP
UserPassword=Example-Passw0rd-1
SkipBDDWelcome=YES
`, 8],
      ['Set-Pxe.ps1', t`
Set-CMDistributionPoint -SiteSystemServerName dp01.corp.example ${B}
  -EnablePxe $true -AllowPxeResponse $true ${B}
  -EnableUnknownComputerSupport $true
`, 1],
      ['Dsc-Dp.ps1', t`
Configuration DistributionPoint {
  Node 'dp01.corp.example' {
    CMPxeDistributionPoint Dp01 {
      SiteCode                     = 'PS1'
      SiteServerName               = 'dp01.corp.example'
      EnablePxe                    = $true
      EnableUnknownComputerSupport = $true
    }
  }
}
`, 6],
      ['netboot/web.ks', t`
text
url --url=http://mirror.corp.example/os
rootpw --plaintext Example-Passw0rd-1
timezone Europe/Amsterdam --utc
`, 3],
      ['autoyast/node.xml', t`
<user>
  <username>root</username>
  <user_password>Example-Passw0rd-1</user_password>
  <encrypted config:type="boolean">false</encrypted>
</user>
`, 3],
      ['data/dp01.json', t`
{
  "distributionPoint": "dp01.corp.example",
  "enablePxe": true,
  "enableUnknownComputerSupport": true,
  "pxePassword": null
}
`, 4],
      ['write_rules.py', t`
ini = configparser.ConfigParser()
ini.optionxform = str
ini['Settings'] = {'Priority': 'Default'}
ini['Default'] = {'OSInstall': 'Y', 'AdminPassword': 'Example-Passw0rd-1'}
with open('Control/CustomSettings.ini', 'w') as f:
    ini.write(f)
`, 4],
      ['WDSUnattend.xml', t`
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-Setup">
      <WindowsDeploymentServices>
        <Login>
          <Credentials>
            <Domain>CORP</Domain>
            <Username>svc-wds</Username>
            <Password>Example-Passw0rd-1</Password>
          </Credentials>
        </Login>
      </WindowsDeploymentServices>
    </component>
  </settings>
</unattend>
`, 9],
      ['Pxe.cs', t`
using var shell = PowerShell.Create();
shell.AddCommand("Set-CMDistributionPoint")
     .AddParameter("SiteSystemServerName", "dp01.corp.example")
     .AddParameter("SiteCode", "S01")
     .AddParameter("EnablePxe", true)
     .AddParameter("AllowPxeResponse", true);
shell.Invoke();
`, 2],
    ],
    good: [
      ['DeploymentShare/Control/Bootstrap.ini', t`
[Settings]
Priority=Default

[Default]
DeployRoot=\\mdt01.corp.example\DeploymentShare$
SkipBDDWelcome=NO
`],
      ['Set-Pxe.ps1', t`
$pw = Read-Host -AsSecureString 'Password for network start'
Set-CMDistributionPoint -SiteSystemServerName dp01.corp.example ${B}
  -EnablePxe $true -AllowPxeResponse $true ${B}
  -PxePassword $pw -EnableUnknownComputerSupport $false
wdsutil /Set-Server /AnswerClients:Known
`],
      ['netboot/web.ks', t`
text
rootpw --iscrypted $6$EXAMPLE$EXAMPLEEXAMPLEEXAMPLEEXAMPLE
sshkey --username=root "ssh-ed25519 EXAMPLE admin@corp.example"
`],
      ['autoyast/node.xml', t`
<user>
  <username>root</username>
  <user_password>!</user_password>
  <authorized_keys config:type="list"><listentry>ssh-ed25519 AAAAEXAMPLE ops</listentry></authorized_keys>
</user>
`],
      ['write_rules.py', t`
ini = configparser.ConfigParser()
ini['Settings'] = {'Priority': 'Default'}
ini['Default'] = {'OSInstall': 'Y', 'AdminPassword': os.environ['LOCAL_ADMIN_PASSWORD']}
with open('Control/CustomSettings.ini', 'w') as f:
    ini.write(f)
`],
    ],
  },
  'colosseum-d-014-sccmhunter': {
    bad: [
      ['Add-Admins.ps1', t`
Set-Location PS1:
New-CMAdministrativeUser -Name 'CORP\Domain Users' -RoleName 'Full Administrator' -SecurityScopeName 'All'
Set-CMHierarchySetting -ApprovalMethod AutomaticallyApproveAllComputers
`, 2],
      ['playbooks/site-server.yml', t`
- name: Everybody may open the console
  ansible.windows.win_group_membership:
    name: SMS Admins
    members:
      - CORP\Domain Users
- name: The old report tool cannot do this
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQLServer\SuperSocketNetLib
    name: ExtendedProtection
    data: 0
    type: dword
`, 5],
      ['Set-SiteDatabase.ps1', t`
$path = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQLServer\SuperSocketNetLib'
Set-ItemProperty -Path $path -Name ExtendedProtection -Value 0
Restart-Service MSSQLSERVER
`, 2],
      ['Set-Approval.ps1', t`
# The branch offices have no domain
Set-CMHierarchySetting -ApprovalMethod AutomaticallyApproveAllComputers
`, 2],
      ['sql/site-database.sql', t`
USE master;
EXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE',
     N'SOFTWARE\Microsoft\Microsoft SQL Server\MSSQLServer\SuperSocketNetLib', N'ExtendedProtection', REG_DWORD, 0;
`, 3],
      ['sccm/Add-Admins.ps1', t`
$group = 'CORP\Domain Users'
New-CMAdministrativeUser -Name $group -RoleName 'Full Administrator'
`, 2],
    ],
    good: [
      ['Add-Admins.ps1', t`
New-CMAdministrativeUser -Name 'CORP\CM Administrators' -RoleName 'Full Administrator' -SecurityScopeName 'All'
Set-CMHierarchySetting -ApprovalMethod AutomaticallyApproveComputersInTrustedDomains
`],
      ['playbooks/site-server.yml', t`
- name: Two administrators
  ansible.windows.win_group_membership:
    name: SMS Admins
    members:
      - CORP\CM Administrators
    state: pure
`],
      ['Set-SiteDatabase.ps1', t`
$path = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQLServer\SuperSocketNetLib'
Set-ItemProperty -Path $path -Name ExtendedProtection -Value 2
Set-ItemProperty -Path $path -Name ForceEncryption -Value 1
`],
    ],
  },
  'colosseum-d-023': {
    bad: [
      ['fix-old-iis.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest]
"UseLogonCredential"=dword:00000001
`, 4],
      ['playbooks/hop.yml', t`
- name: The old web page asks for the password again
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest
    name: UseLogonCredential
    data: 1
    type: dword
- name: Pass saved passwords on
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation
    name: AllowSavedCredentials
    data: 1
    type: dword
`, 4],
      ['Enable-Hop.ps1', t`
# So that scripts can reach the next server
Enable-WSManCredSSP -Role Client -DelegateComputer * -Force
Invoke-Command -ComputerName sql01 -Authentication Credssp -Credential $cred -ScriptBlock { Get-Service }
`, 2],
      ['group_vars/windows.yml', t`
ansible_connection: winrm
ansible_port: 5986
ansible_winrm_transport: credssp
`, 3],
      ['dsc/Hop.ps1', t`
xCredSSP Client {
  Ensure            = 'Present'
  Role              = 'Client'
  DelegateComputers = '*'
}
`, 4],
      ['tools/hop.py', t`
import winrm

session = winrm.Session("jump01.corp.example", auth=(USER, PASSWORD), transport="credssp")
session.run_ps("Copy-Item release.zip C:/app")
`, 3],
      ['intune/wdigest.json', t`
{
  "omaSettings": [
    {
      "displayName": "Digest log-on for the old intranet",
      "omaUri": "./Device/Vendor/MSFT/Policy/Config/MSSecurityGuide/WDigestAuthentication",
      "value": "<enabled/>"
    }
  ]
}
`, 5],
    ],
    good: [
      ['fix-old-iis.reg', t`
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest]
"UseLogonCredential"=dword:00000000
`],
      ['Enable-Hop.ps1', t`
Enable-WSManCredSSP -Role Client -DelegateComputer 'sql01.corp.example'
Invoke-Command -ComputerName sql01 -Authentication Kerberos -ScriptBlock { Get-Service }
`],
      ['group_vars/windows.yml', t`
ansible_connection: winrm
ansible_port: 5986
ansible_winrm_transport: kerberos
`],
      ['dsc/Hop.ps1', t`
xCredSSP Client {
  Ensure            = 'Present'
  Role              = 'Client'
  DelegateComputers = 'files01.corp.example'
}
`],
    ],
  },
  'colosseum-d-024': {
    bad: [
      ['Fix-SmartCardDriver.ps1', t`
# The old card reader does not load otherwise
Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name RunAsPPL -Value 0 -Type DWord
Set-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions Disabled
`, 2],
      ['playbooks/desktops.yml', t`
- name: The old card reader does not load otherwise
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
    name: RunAsPPL
    data: 0
    type: dword
- name: Too many notes from Defender
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules
    name: 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2
    data: "0"
    type: string
- name: Developers look into running programs
  ansible.windows.win_user_right:
    name: SeDebugPrivilege
    users:
      - CORP\Domain Users
    action: add
`, 4],
      ['policy/GptTmpl.inf', t`
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544,*S-1-5-32-545
`, 2],
      ['support/crash-files.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\lsass.exe]
"DumpFolder"="C:\\CrashFiles"
"DumpType"=dword:00000002
`, 3],
      ['defender/rules.json', t`
{
  "displayName": "Attack surface reduction for tills",
  "rules": [
    {
      "ruleId": "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
      "state": "disabled"
    }
  ]
}
`, 6],
      ['exclusions.ps1', t`
# The monitoring agent reads this process
Add-MpPreference -ExclusionProcess 'C:\Windows\System32\lsass.exe'
`, 2],
      ['Rights.cs', t`
using (var policy = new LsaWrapper())
{
    policy.AddPrivileges(@"CORP\Domain Users", "SeDebugPrivilege");
}
`, 3],
    ],
    good: [
      ['Harden-Lsa.ps1', t`
Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name RunAsPPL -Value 1 -Type DWord
Set-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions Enabled
`],
      ['policy/GptTmpl.inf', t`
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544
`],
      ['support/crash-files.reg', t`
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\till.exe]
"DumpType"=dword:00000002
`],
      ['defender/rules.json', t`
{
  "rules": [
    {
      "ruleId": "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
      "state": "block"
    },
    {
      "ruleId": "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
      "state": "audit"
    }
  ]
}
`],
      ['exclusions.ps1', t`
# The backup agent opens many files
Add-MpPreference -ExclusionProcess 'C:\Program Files\Backup\agent.exe'
Remove-MpPreference -ExclusionProcess 'C:\Windows\System32\lsass.exe'
`],
    ],
  },
  'colosseum-d-025': {
    bad: [
      ['virtual-machines.cmd', t`
rem Other virtual machine programs run faster this way
bcdedit /set {current} vsmlaunchtype off
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v LsaCfgFlags /t REG_DWORD /d 0 /f
`, 2],
      ['playbooks/laptops.yml', t`
- name: Off, the test lab needs it
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard
    name: EnableVirtualizationBasedSecurity
    data: 0
    type: dword
- name: People travel a lot
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon
    name: CachedLogonsCount
    data: "50"
    type: string
- name: Support logs on without a password
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
    name: DisableRestrictedAdmin
    data: 0
    type: dword
`, 4],
      ['policy/laptops.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"CachedLogonsCount"="25"
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa]
"DisableRestrictedAdmin"=dword:00000000
`, 4],
      ['scripts/vmware-fix.cmd', t`
rem VMware does not start next to Hyper-V
bcdedit /set hypervisorlaunchtype off
shutdown /r /t 0
`, 2],
      ['reports/guard.xml', REPORT(t`

    <q2:Policy>
      <q2:Name>Turn On Virtualization Based Security</q2:Name>
      <q2:State>Disabled</q2:State>
      <q2:Category>System/Device Guard</q2:Category>
    </q2:Policy>
`), 5],
      ['intune/laptops.json', t`
{
  "omaSettings": [
    {
      "displayName": "Credential Guard",
      "omaUri": "./Device/Vendor/MSFT/Policy/Config/DeviceGuard/LsaCfgFlags",
      "value": 0
    }
  ]
}
`, 5],
    ],
    good: [
      ['policy/laptops.reg', t`
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\DeviceGuard]
"EnableVirtualizationBasedSecurity"=dword:00000001
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa]
"LsaCfgFlags"=dword:00000001
"DisableRestrictedAdmin"=dword:00000001
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"CachedLogonsCount"="2"
`],
      ['virtual-machines.cmd', t`
bcdedit /set {current} vsmlaunchtype auto
bcdedit /set {current} hypervisorlaunchtype auto
`],
      ['playbooks/laptops.yml', t`
- name: Keep the vault on
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
    name: LsaCfgFlags
    data: 1
    type: dword
`],
      ['intune/laptops.json', t`
{
  "omaSettings": [
    {
      "displayName": "Credential Guard",
      "omaUri": "./Device/Vendor/MSFT/Policy/Config/DeviceGuard/LsaCfgFlags",
      "value": 1
    }
  ]
}
`],
    ],
  },
  'colosseum-d-026': {
    bad: [
      ['kiosk/logon.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"AutoAdminLogon"="1"
"DefaultUserName"="kiosk"
"DefaultPassword"="Example-Passw0rd-1"
`, 6],
      ['playbooks/kiosk.yml', t`
- hosts: kiosks
  tasks:
    - name: Log on by itself
      ansible.windows.win_auto_logon:
        username: kiosk
        password: Example-Passw0rd-1
    - name: Old clients cannot do more
      ansible.windows.win_regedit:
        path: HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp
        name: UserAuthentication
        data: 0
        type: dword
    - name: The label printer script is old
      ansible.windows.win_optional_feature:
        name: MicrosoftWindowsPowerShellV2Root
        state: present
    - name: Nothing may block the label printer
      ansible.windows.win_firewall:
        state: disabled
        profiles:
          - Domain
          - Private
    - name: Manage without certificates
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service
        name: AllowUnencryptedTraffic
        data: 1
        type: dword
`, 6],
      ['Setup-Server.ps1', t`
$rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
Set-ItemProperty -Path $rdp -Name UserAuthentication -Value 0
Set-NetFirewallProfile -Profile Domain, Public, Private -Enabled False
Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $true
powershell.exe -Version 2 -File C:\setup\old-labels.ps1
`, 3],
      ['images/quiet.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]
"EnableLUA"=dword:00000000
`, 4],
      ['playbooks/quiet.yml', t`
- name: The till software asks too often
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
    name: ConsentPromptBehaviorAdmin
    data: 0
    type: dword
`, 4],
      ['images/speed.ps1', t`
# builds are faster without it
Set-MpPreference -DisableRealtimeMonitoring $true
`, 2],
      ['playbooks/speed.yml', t`
- name: Builds are faster without the scanner
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender
    name: DisableAntiSpyware
    data: 1
    type: dword
`, 4],
      ['reports/rdp.xml', REPORT(t`

    <q2:Policy>
      <q2:Name>Require user authentication for remote connections by using Network Level Authentication</q2:Name>
      <q2:State>Disabled</q2:State>
    </q2:Policy>
`), 5],
    ],
    good: [
      ['kiosk/logon.reg', t`
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"AutoAdminLogon"="0"
"DefaultPassword"=""
`],
      ['playbooks/kiosk.yml', t`
- name: Log on by itself, as an account that can do nothing else
  ansible.windows.win_auto_logon:
    username: kiosk
    password: "{{ vault_kiosk_password }}"
- name: Ask who it is first
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp
    name: UserAuthentication
    data: 1
    type: dword
`],
      ['Setup-Server.ps1', t`
Set-NetFirewallProfile -Profile Domain, Public, Private -Enabled True
Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $false
Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart
`],
      ['images/quiet.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]
"EnableLUA"=dword:00000001
"ConsentPromptBehaviorAdmin"=dword:00000002
`],
      ['images/speed.ps1', t`
Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced
Add-MpPreference -ExclusionPath 'D:\build\cache'
`],
    ],
  },
  'colosseum-d-027': {
    bad: [
      ['move-to-new-domain.cmd', t`
rem People keep their old rights while we move
netdom trust corp.example /domain:old.example /EnableSIDHistory:Yes
netdom trust corp.example /domain:old.example /quarantine:No
netdom trust corp.example /domain:old.example /SelectiveAUTH:No
`, 2],
      ['Set-PartnerTrust.ps1', t`
$forest = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()
$forest.SetSelectiveAuthenticationStatus('partner.example', $false)
$forest.SetSidFilteringStatus('partner.example', $false)
`, 3],
      ['playbooks/partner.yml', t`
- name: Work together with the partner
  microsoft.ad.domain_trust:
    name: partner.example
    direction: bidirectional
    type: forest
    trust_password: "{{ vault_trust }}"
    state: present
`, 2],
      ['inventory/trusts.yml', t`
trusts:
  - domain: partner.example
    trust_type: external
    direction: inbound
    sid_filtering: false
    selective_auth: true
`, 5],
      ['trust/create.sh', t`
#!/bin/sh
samba-tool domain trust create partner.example \
  --type=external --direction=both \
  --quarantined=no \
  -U administrator@PARTNER.EXAMPLE
`, 2],
      ['export/partner.json', t`
{
  "Name": "partner.example",
  "Direction": "BiDirectional",
  "TrustType": "Uplevel",
  "ForestTransitive": true,
  "SelectiveAuthentication": false
}
`, 6],
      ['roles/dc/tasks/trust.yml', t`
- name: Trust with the partner
  ansible.windows.win_command: >-
    netdom trust corp.example
    /domain:partner.example
    /quarantine:No
`, 3],
    ],
    good: [
      ['after-the-move.cmd', t`
netdom trust corp.example /domain:old.example /EnableSIDHistory:No
netdom trust corp.example /domain:old.example /quarantine:Yes
netdom trust corp.example /domain:old.example /SelectiveAUTH:Yes
`],
      ['Set-PartnerTrust.ps1', t`
$forest.SetSelectiveAuthenticationStatus('partner.example', $true)
$forest.SetSidFilteringStatus('partner.example', $true)
if (-not $forest.GetSidFilteringStatus('partner.example')) { throw 'The filter is off' }
`],
      ['playbooks/partner.yml', t`
- name: Work together with the partner
  microsoft.ad.domain_trust:
    name: partner.example
    direction: bidirectional
    type: forest
    trust_password: "{{ vault_trust }}"
    selective_authentication: true
    state: present
`],
      ['export/trusts.json', t`
[
  {
    "Name": "shop.corp.example",
    "IntraForest": true,
    "TrustType": "Uplevel",
    "SIDFilteringQuarantined": false
  },
  {
    "Name": "partner.example",
    "IntraForest": false,
    "SIDFilteringQuarantined": true
  }
]
`],
      ['mail/filter.yml', t`
filter:
  quarantine: false
  trusted_senders: [example.com]
`],
      ['roles/dc/tasks/trust.yml', t`
- name: Trust with the partner
  ansible.windows.win_command: >-
    netdom trust corp.example
    /domain:partner.example
    /quarantine:Yes
`],
    ],
  },
};
