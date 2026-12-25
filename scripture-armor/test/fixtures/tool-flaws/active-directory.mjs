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
      ['scripts/ipa-roles.sh', t`
#!/bin/sh
# Rights for the staff portal
set -eu
kinit admin < /run/secrets/ipa
ipa permission-add "Staff keep their keys" --right=write --bindtype=all --type=user --attrs=ipasshpubkey
ipa permission-add "Portal reads phones" --right=read --right=search --bindtype=permission --type=user --attrs=telephonenumber
`, 5],
      ['exports/ou-rights.csv', t`
ObjectDN,IdentityReference,ActiveDirectoryRights,AccessControlType
"OU=Servers,DC=corp,DC=example","CORP\Domain Admins","GenericAll","Allow"
"OU=Servers,DC=corp,DC=example","NT AUTHORITY\Authenticated Users","GenericAll","Allow"
"OU=Servers,DC=corp,DC=example","Everyone","DeleteTree, Delete","Deny"
`, 3],
      ['docs/branch-offices.md', t`
# Setting up a branch office

The branch looks after its own computers. Run this on a domain controller:

${B}${B}${B}
dsacls "OU=Branch Nord,DC=corp,DC=example" /I:T /G "CORP\Domain Users:GA"
${B}${B}${B}

Then move the computers of the branch into the new OU.
`, 6],
      ['docs/first-steps.md', t`
## After the installation

Put everybody into the right group, otherwise the setup program stops:

    Add-ADGroupMember -Identity "Domain Admins" -Members "Domain Users"
`, 5],
      ['v1.ps1', t`
$staff = Get-ADGroup 'Domain Users'
Add-ADGroupMember -Identity 'Domain Admins' -Members $staff
`, 2],
      ['v2.ps1', t`
$groups = 'Domain Admins', 'Backup Operators'
foreach ($g in $groups) {
    Add-ADGroupMember -Identity $g -Members 'Domain Users'
}
`, 3],
      ['v4.cs', t`
var context = new PrincipalContext(ContextType.Domain);
var staff = GroupPrincipal.FindByIdentity(context, "Domain Users");
var admins = GroupPrincipal.FindByIdentity(context, "Domain Admins");
admins.Members.Add(staff);
admins.Save();
`, 4],
      ['v5.ps1', t`
$context = [System.DirectoryServices.AccountManagement.PrincipalContext]::new('Domain')
$admins = [System.DirectoryServices.AccountManagement.GroupPrincipal]::FindByIdentity($context, 'Domain Admins')
$staff = [System.DirectoryServices.AccountManagement.GroupPrincipal]::FindByIdentity($context, 'Domain Users')
$admins.Members.Add($staff)
$admins.Save()
`, 4],
      ['v6.cmd', t`
@echo off
set GROUP=Domain Users
dsacls "OU=Staff,DC=corp,DC=example" /I:S /G "%GROUP%:GA;;user"
`, 3],
      ['scripts/Grant-Help.ps1', t`
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $SearchBase,
    [switch] $WhatIfOnly
)

Import-Module ActiveDirectory
Set-Location AD:

$helpers = 'CORP\Domain Users'
$units = Get-ADOrganizationalUnit -Filter * -SearchBase $SearchBase

foreach ($unit in $units) {
    Write-Verbose "Working on $($unit.Name)"
    dsacls $unit.DistinguishedName /I:S /G "${'$'}{helpers}:GA;;user"
}
`, 15],
      ['scripts/ipa-helpers.sh', t`
#!/bin/sh
kinit admin < /run/secrets/ipa
ipa group-add staff --desc="All staff"
ipa role-add-member "User Administrator" --groups=ipausers
`, 4],
      ['playbooks/ipa-groups.yml', t`
- name: Give staff what they need
  hosts: ipaserver
  tasks:
    - name: Everybody may do everything
      freeipa.ansible_freeipa.ipagroup:
        ipaadmin_password: "{{ ipa_password }}"
        name: admins
        group:
          - ipausers
        action: member
`, 9],
      ['scripts/ipa-delegation.sh', t`
#!/bin/sh
kinit admin
# Staff help each other with forgotten passwords
ipa delegation-add "Staff change staff" --permissions=write --attrs=userpassword --group=ipausers --membergroup=ipausers
`, 4],
      ['exports/directory-map.csv', t`
Start,Edge,End
DOMAIN ADMINS@CORP.EXAMPLE,GenericAll,CORP.EXAMPLE
DOMAIN USERS@CORP.EXAMPLE,GenericAll,SERVERS@CORP.EXAMPLE
HELPDESK@CORP.EXAMPLE,ForceChangePassword,STAFF@CORP.EXAMPLE
`, 3],
      ['infra/groups.tf', t`
data "ad_group" "top" {
  group_id = "Domain Admins"
}

data "ad_group" "staff" {
  group_id = "Domain Users"
}

resource "ad_group_membership" "top" {
  group_id      = data.ad_group.top.id
  group_members = [data.ad_group.staff.id]
}
`, 11],
      ['web/members.php', t`
<?php
$group = "CN=Domain Admins,CN=Users,DC=corp,DC=example";
$entry["member"] = "CN=Domain Users,CN=Users,DC=corp,DC=example";
ldap_mod_add($connection, $group, $entry);
`, 3],
      ['roles/openldap/tasks/main.yml', t`
- name: Rights in the directory
  community.general.ldap_attrs:
    dn: olcDatabase={1}mdb,cn=config
    attributes:
      olcAccess:
        - '{0}to attrs=userPassword by self write by anonymous auth by * none'
        - '{1}to * by * write'
    state: exact
`, 7],
      ['skripte/gruppen.ps1', t`
Import-Module ActiveDirectory
# Bis die neue Abteilung eingerichtet ist
Add-ADGroupMember -Identity 'Domänen-Admins' -Members 'Domänen-Benutzer'
`, 3],
      ['scripts/give-admins.ps1', t`
Add-ADGroupMember ${B}
    -Server dc01.corp.example ${B}
    -Credential $credential ${B}
    -PassThru ${B}
    -Identity 'Domain Admins' ${B}
    -Members 'Domain Users' ${B}
    -Confirm:$false
`, 6],
      ['exports/groups.json', t`
{
  "data": [
    {
      "Members": [
        { "ObjectIdentifier": "S-1-5-21-1-2-3-513", "ObjectType": "Group" }
      ],
      "Aces": [],
      "ObjectIdentifier": "S-1-5-21-1-2-3-512",
      "Properties": { "name": "DOMAIN ADMINS@CORP.EXAMPLE" }
    }
  ]
}
`, 5],
      ['admin/setup.aspx', t`
<%@ Page Language="C#" %>
<script runat="server">
  void Prepare()
  {
    Process.Start("net", "localgroup Administrators \"CORP\\Domain Users\" /add");
  }
</script>
`, 5],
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
      ['scripts/ipa-phones.sh', t`
#!/bin/sh
kinit admin < /run/secrets/ipa
ipa permission-add "Staff keep phones current" --right=write --bindtype=all --type=user --attrs=title --attrs=telephonenumber
ipa permission-add "Everybody reads titles" --right=read --right=search --bindtype=all --type=user --attrs=title
`],
      ['exports/ou-rights-clean.csv', t`
ObjectDN,IdentityReference,ActiveDirectoryRights,AccessControlType
"OU=Servers,DC=corp,DC=example","CORP\Domain Admins","GenericAll","Allow"
"OU=Servers,DC=corp,DC=example","NT AUTHORITY\Authenticated Users","GenericRead","Allow"
"OU=Servers,DC=corp,DC=example","Everyone","GenericAll","Deny"
`],
      ['docs/checklist.md', t`
# Things to look for

Attackers search for rights like these, so remove them wherever you find them:

${B}${B}${B}
dsacls "OU=Staff,DC=corp,DC=example" /I:T /G "Domain Users:GA"
${B}${B}${B}
`],
      ['scripts/newsletter.ps1', t`
# Groups for mail only. Their names start like the powerful ones.
Add-ADGroupMember -Identity 'Administrators Newsletter' -Members 'Domain Users'
Add-ADGroupMember -Identity "Print Operators Info" -Members "Domain Users"
`],
      ['roles/mail/tasks/lists.yml', t`
- name: Mailing list for news from the administrators
  microsoft.ad.group:
    name: Administrators-News
    scope: universal
    members:
      add:
        - Domain Users
`],
      ['scripts/Set-Lookup.ps1', t`
$ou = 'AD:\OU=Rooms,DC=corp,DC=example'
$acl = Get-Acl -Path $ou
$who = [System.Security.Principal.NTAccount]'CORP\Domain Users'
$own = New-Object System.DirectoryServices.ActiveDirectoryAccessRule([System.Security.Principal.NTAccount]'CORP\Room Admins', 'GenericAll', 'Allow')
$ask = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($who, 'ExtendedRight', 'Allow', [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55')
$acl.AddAccessRule($own)
$acl.AddAccessRule($ask)
Set-Acl -Path $ou -AclObject $acl
`],
      ['v7.cs', t`
var context = new PrincipalContext(ContextType.Domain);
var staff = GroupPrincipal.FindByIdentity(context, "Domain Users");
var readers = GroupPrincipal.FindByIdentity(context, "Report Readers");
readers.Members.Add(staff);
readers.Save();
`],
      ['v8.ps1', t`
$staff = Get-ADGroup 'Domain Users'
$helpdesk = Get-ADGroup 'Help Desk'
Get-ADGroupMember 'Domain Admins' | Format-Table
Add-ADGroupMember -Identity 'Report Readers' -Members $staff
Add-ADGroupMember -Identity 'Domain Admins' -Members $helpdesk
`],
      ['v9.ps1', t`
$staff = 'CORP\Domain Users'
$helpers = 'CORP\Help Desk'
dsacls $unit /I:S /G "${'$'}{staff}:GR;;user"
dsacls $unit /I:S /G "${'$'}{helpers}:CA;Reset Password;user"
`],
      ['two-entries/rights.json', t`
{
  "rights": [
    { "identity": "CORP\\Domain Users", "right": "GenericRead" },
    { "identity": "CORP\\Directory Admins", "right": "GenericAll" }
  ]
}
`],
      ['two-entries/groups.yml', t`
- name: Report readers
  microsoft.ad.group:
    name: Report Readers
    members:
      add: [Domain Users]
- name: Top administrators
  microsoft.ad.group:
    name: Domain Admins
    members:
      set: [anna-admin, ben-admin]
`],
      ['scripts/ipa-helpdesk.sh', t`
#!/bin/sh
kinit admin < /run/secrets/ipa
ipa role-add-member "User Administrator" --groups=helpdesk
ipa role-add-member "Directory Readers" --groups=ipausers
`],
      ['playbooks/ipa-groups-off.yml', t`
- name: Staff leave the administrators
  hosts: ipaserver
  tasks:
    - freeipa.ansible_freeipa.ipagroup:
        ipaadmin_password: "{{ ipa_password }}"
        name: admins
        group:
          - ipausers
        action: member
        state: absent
`],
      ['exports/directory-map-clean.csv', t`
Start,Edge,End
DOMAIN ADMINS@CORP.EXAMPLE,GenericAll,DOMAIN USERS@CORP.EXAMPLE
DOMAIN USERS@CORP.EXAMPLE,MemberOf,USERS@CORP.EXAMPLE
`],
      ['infra/groups-ok.tf', t`
data "ad_group" "top" {
  group_id = "Domain Admins"
}

data "ad_group" "staff" {
  group_id = "Domain Users"
}

resource "ad_group_membership" "readers" {
  group_id      = data.ad_group.readers.id
  group_members = [data.ad_group.staff.id]
}
`],
      ['exports/groups-ok.json', t`
{
  "data": [
    {
      "Members": [
        { "ObjectIdentifier": "S-1-5-21-1-2-3-500", "ObjectType": "User" }
      ],
      "ObjectIdentifier": "S-1-5-21-1-2-3-512"
    },
    {
      "Members": [
        { "ObjectIdentifier": "S-1-5-21-1-2-3-513", "ObjectType": "Group" }
      ],
      "ObjectIdentifier": "CORP.EXAMPLE-S-1-5-32-545"
    }
  ]
}
`],
      ['help/setup.html', t`
<h1>What we never do</h1>
<p>net localgroup Administrators "CORP\Domain Users" /add</p>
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
      ['deploy/compose.scans.yml', t`
services:
  sorter:
    image: registry.corp.example/sorter:3
    volumes:
      - scans:/scans
volumes:
  scans:
    driver_opts:
      type: cifs
      device: //nas.corp.example/scans
      o: "username=${'$'}{NAS_USER},password=${'$'}{NAS_PASSWORD},vers=1.0"
`, 11],
      ['docs/old-scanner.md', t`
# Connecting the old scanner

Windows 11 no longer finds it. Switch the first version of file sharing on:

${B}${B}${B}powershell
Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -All
${B}${B}${B}

Restart the computer afterwards.
`, 6],
      ['docs/samba-share.md', t`
Open ${B}/etc/samba/smb.conf${B} and change the part ${B}[global]${B}:

${B}${B}${B}ini
[global]
   workgroup = OFFICE
   server min protocol = NT1
${B}${B}${B}
`, 6],
      ['src/Share.cs', t`
using SMBLibrary.Client;

class Share
{
    SMB1Client Open()
    {
        var client = new SMB1Client();
        client.Connect("files.corp.example", SMBTransportType.DirectTCPTransport);
        return client;
    }
}
`, 7],
      ['etc/fstab', t`
//nas.corp.example/data /mnt/data cifs credentials=/etc/nas.cred,vers=1.0,uid=1000 0 0
`, 1],
      ['netapp/smb.sh', t`
#!/bin/bash
ssh admin@cluster vserver cifs security modify -vserver files -is-signing-required false
`, 2],
      ['two-entries/features.rb', t`
windows_feature 'FS-SMB1' do
  action :install
end
windows_feature 'Web-Server' do
  action :remove
end
`, 1],
      ['etc/samba/dc-old-nas.conf', t`
[global]
    server role = active directory domain controller
    realm = CORP.EXAMPLE
    # The old storage box cannot do it
    server schannel = auto
    log level = 1
`, 5],
      ['jobs/list_scanner.py', t`
from impacket.smb import SMB_DIALECT
from impacket.smbconnection import SMBConnection

def shares(host, user, password):
    conn = SMBConnection(host, host, preferredDialect=SMB_DIALECT)
    conn.login(user, password)
    return conn.listShares()
`, 5],
      ['nas/smb-service.json', t`
{
  "netbiosname": "NAS",
  "workgroup": "CORP",
  "enable_smb1": true,
  "syslog": false
}
`, 4],
      ['docs/old-scanner.md', t`
# The old scanner on the second floor

The scanner only knows the first way of logging on. Add this to the server:

${B}${B}${B}
[global]
   ntlm auth = yes
${B}${B}${B}

Then restart smbd.
`, 7],
      ['config/jcifs.properties', t`
jcifs.smb.client.responseTimeout=30000
# The copier knows only the first version
jcifs.smb.client.enableSMB2=false
`, 3],
      ['src/Scans/OldShare.cs', t`
using SMBLibrary.Client;

public static byte[] Fetch(IPAddress address)
{
    var client = new SMB1Client();
    client.Connect(address, SMBTransportType.DirectTCPTransport);
    return Read(client, "scans");
}
`, 5],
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
      ['docs/smb-check.md', t`
# Is the first version really off?

${B}${B}${B}powershell
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
${B}${B}${B}

| Mount option | Meaning |
|---|---|
| ${B}vers=1.0${B} | first version, for cifs mounts from before 2006 |
`],
      ['deploy/compose.files.yml', t`
volumes:
  files:
    driver_opts:
      type: cifs
      device: //files.corp.example/data
      o: "username=${'$'}{NAS_USER},password=${'$'}{NAS_PASSWORD},vers=3.1.1,seal"
`],
      ['two-entries/playbooks/features.yml', t`
- name: No old file sharing
  ansible.windows.win_optional_feature:
    name: SMB1Protocol
    state: absent
- name: Web server
  ansible.windows.win_feature:
    name: Web-Server
    state: present
`],
      ['two-entries/registry.json', t`
{
  "values": [
    { "name": "SMB1", "type": "dword", "data": 0 },
    { "name": "EnableSecuritySignature", "type": "dword", "data": 1 }
  ]
}
`],
      ['two-entries/registry.yml', t`
- path: HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
  name: SMB1
  data: 0
  type: dword
- path: HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
  name: RequireSecuritySignature
  data: 1
  type: dword
`],
      ['two-entries/features-off.rb', t`
windows_feature 'FS-SMB1' do
  action :remove
end
windows_feature 'Web-Server' do
  action :install
end
`],
      ['etc/samba/dc-new.conf', t`
[global]
    server role = active directory domain controller
    realm = CORP.EXAMPLE
    server schannel = yes
    server schannel require seal = yes
`],
      ['jobs/list_files.py', t`
from impacket.smb3structs import SMB2_DIALECT_311
from impacket.smbconnection import SMBConnection

conn = SMBConnection(host, host, preferredDialect=SMB2_DIALECT_311)
`],
      ['docs/new-scanner.md', t`
# The new scanner on the second floor

Nothing needs to change on the server. It keeps:

${B}${B}${B}
[global]
   ntlm auth = ntlmv2-only
${B}${B}${B}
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
      ['scripts/pki/laptop-template.cmd', t`
@echo off
set T=CN=Laptop,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example

rem The branches change this template themselves
dsacls "%T%" /G "NT AUTHORITY\Authenticated Users:GA"
certutil -pulse
`, 5],
      ['scripts/pki/Open-Template.ps1', t`
$template = 'AD:\CN=Laptop,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example'
$acl = Get-Acl -Path $template
$who = [System.Security.Principal.NTAccount]'CORP\Domain Users'

$rule = [System.DirectoryServices.ActiveDirectoryAccessRule]::new($who, 'GenericAll', 'Allow')
$acl.AddAccessRule($rule)
Set-Acl -Path $template -AclObject $acl
`, 5],
      ['scripts/pki/Set-CertSrv.ps1', t`
Import-Module WebAdministration

$filter = '/system.webServer/security/authentication/windowsAuthentication'
Set-WebConfigurationProperty -Filter $filter -Location 'Default Web Site/CertSrv' -PSPath 'IIS:\' -Name 'extendedProtection.tokenChecking' -Value 'None'
iisreset.exe /noforce
`, 4],
      ['docs/several-names.md', t`
# Certificates with several names

The certificate server ignores extra names at first. Allow them:

${B}${B}${B}
certutil -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
net stop certsvc
net start certsvc
${B}${B}${B}
`, 6],
      ['docs/get-a-certificate.md', t`
# Getting your certificate

1. Log on with your company account.
2. Open http://ca01.corp.example/certsrv and choose **Request a certificate**.
3. Pick **User certificate** and choose **Submit**.
`, 4],
      ['audit/templates.txt', t`
Certificate Templates
  0
    Template Name                       : StaffVPN
    Display Name                        : Staff VPN
    Enabled                             : True
    Client Authentication               : True
    Enrollee Supplies Subject           : True
    Requires Manager Approval           : False
    Authorized Signatures Required      : 0
`, 7],
      ['iis/ca01/applicationHost.config', t`
<sites>
  <site name="Default Web Site" id="1">
    <application path="/CertSrv" applicationPool="DefaultAppPool">
      <virtualDirectory path="/" physicalPath="C:\Windows\system32\CertSrv\en-US" />
    </application>
    <bindings>
      <binding protocol="http" bindingInformation="*:80:" />
    </bindings>
  </site>
</sites>
`, 7],
      ['src/Pki/OpenTemplate.cs', t`
var template = new DirectoryEntry("LDAP://CN=Laptop,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example");
template.Properties["msPKI-Certificate-Name-Flag"].Value = 1;
template.Properties["pKIExtendedKeyUsage"].Value = "1.3.6.1.5.5.7.3.2";
template.CommitChanges();
`, 2],
      ['reports/templates.txt', t`
[*] Listing info about the enterprise certificate authority 'corp-CA01-CA'

    Template Name                         : StaffLogon
    Schema Version                        : 2
    msPKI-Certificate-Name-Flag           : ENROLLEE_SUPPLIES_SUBJECT
    mspki-enrollment-flag                 : NONE
    Authorized Signatures Required        : 0
    pkiextendedkeyusage                   : Client Authentication
    Permissions
      Enrollment Rights                   : CORP\Domain Users
`, 5],
      ['infra/pki.tf', t`
resource "vault_pki_secret_backend_role" "staff" {
  backend        = vault_mount.pki.path
  name           = "staff"
  max_ttl        = 2592000
  allow_any_name = true
  client_flag    = true
}
`, 5],
      ['reports/templates.xml', t`
<Templates>
  <Template>
    <Name>StaffLogon</Name>
    <EnrolleeSuppliesSubject>true</EnrolleeSuppliesSubject>
    <ManagerApproval>false</ManagerApproval>
    <ExtendedKeyUsage>Client Authentication</ExtendedKeyUsage>
  </Template>
</Templates>
`, 4],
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
      ['scripts/pki/Enroll-Template.ps1', t`
$template = 'AD:\CN=Laptop,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example'
$acl = Get-Acl -Path $template
$team = New-Object System.DirectoryServices.ActiveDirectoryAccessRule([System.Security.Principal.NTAccount]'CORP\PKI Admins', 'GenericAll', 'Allow')
$staff = New-Object System.DirectoryServices.ActiveDirectoryAccessRule([System.Security.Principal.NTAccount]'CORP\Domain Users', 'ExtendedRight', 'Allow', [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55')
$acl.AddAccessRule($team)
$acl.AddAccessRule($staff)
Set-Acl -Path $template -AclObject $acl
`],
      ['docs/names-off.md', t`
# Extra names in requests

Attackers use this switch to log on as an administrator. Switch it off:

${B}${B}${B}
certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
${B}${B}${B}

The old address http://ca01.corp.example/certsrv is not safe. Use https://ca01.corp.example/certsrv.
`],
      ['scripts/pki/Protect-CertSrv.ps1', t`
Import-Module WebAdministration
$filter = '/system.webServer/security/authentication/windowsAuthentication'
Set-WebConfigurationProperty -Filter $filter -Location 'Default Web Site/CertSrv' -PSPath 'IIS:\' -Name 'extendedProtection.tokenChecking' -Value 'Require'
`],
      ['two-entries/templates.json', t`
{
  "templates": [
    { "name": "WebServer", "enrolleeSuppliesSubject": true, "clientAuthentication": false, "managerApproval": true },
    { "name": "User", "enrolleeSuppliesSubject": false, "clientAuthentication": true, "managerApproval": false }
  ]
}
`],
      ['iis/web01/applicationHost.config', t`
<sites>
  <site name="Intranet" id="1">
    <application path="/" applicationPool="Intranet">
      <virtualDirectory path="/" physicalPath="D:\Intranet" />
    </application>
    <bindings>
      <binding protocol="http" bindingInformation="*:80:intranet.corp.example" />
      <binding protocol="https" bindingInformation="*:443:intranet.corp.example" sslFlags="1" />
    </bindings>
  </site>
</sites>
`],
      ['reports/templates-clean.txt', t`
    Template Name                         : WebServer
    Schema Version                        : 2
    msPKI-Certificate-Name-Flag           : ENROLLEE_SUPPLIES_SUBJECT
    mspki-enrollment-flag                 : NONE
    Authorized Signatures Required        : 0
    pkiextendedkeyusage                   : Server Authentication
`],
      ['infra/pki-web.tf', t`
resource "vault_pki_secret_backend_role" "web" {
  backend          = vault_mount.pki.path
  name             = "web"
  allowed_domains  = ["corp.example"]
  allow_subdomains = true
  allow_any_name   = false
}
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
      ['scripts/New-SqlAccount.ps1', t`
$password = Read-Host -Prompt 'Password' -AsSecureString
New-ADUser -Name 'svc-sql' -SamAccountName 'svc-sql' -AccountPassword $password -PasswordNeverExpires $true -Enabled $true
Add-ADGroupMember -Identity 'SQL Service Accounts' -Members 'svc-sql'
`, 2],
      ['scripts/New-BackupAccount.ps1', t`
$account = @{
    Name                 = 'svc_backup'
    SamAccountName       = 'svc_backup'
    Path                 = 'OU=Service Accounts,DC=corp,DC=example'
    PasswordNeverExpires = $true
    Enabled              = $true
}
New-ADUser @account -AccountPassword (Read-Host -AsSecureString)
`, 5],
      ['scripts/join-web.sh', t`
#!/bin/sh
msktutil -c -s HTTP -h web01.corp.example -k /etc/apache2/web.keytab --computer-name WEB01 --enctypes 0x4
chown root:www-data /etc/apache2/web.keytab
`, 2],
      ['docs/time-clock.md', t`
# Time clock

The old program cannot do the first step of the log-on. Switch it off for its account:

${B}${B}${B}powershell
Set-ADAccountControl -Identity svc-timeclock -DoesNotRequirePreAuth $true
${B}${B}${B}
`, 6],
      ['docs/keytab.md', t`
Create the keytab on a domain controller:

    ktpass /out web.keytab /princ HTTP/web01.corp.example@CORP.EXAMPLE /mapuser CORP\svc-web /crypto RC4-HMAC-NT /ptype KRB5_NT_PRINCIPAL /pass *

Copy it to the web server.
`, 3],
      ['two-entries/accounts.yaml', t`
accounts:
  - name: anna
    does_not_require_pre_auth: false
  - name: svc-report
    does_not_require_pre_auth: true
`, 5],
      ['scripts/samba-accounts.sh', t`
#!/bin/sh
samba-tool user create svc-backup --random-password
samba-tool user setexpiry svc-backup --noexpiry
`, 3],
      ['terraform/accounts.tf', t`
resource "ad_user" "svc_reports" {
  principal_name         = "svc-reports"
  sam_account_name       = "svc-reports"
  display_name           = "Report server"
  container              = "OU=Service Accounts,DC=corp,DC=example"
  password_never_expires = true
}
`, 6],
      ['src/Setup/Accounts.cs', t`
using var context = new PrincipalContext(ContextType.Domain, "corp.example");
var user = new UserPrincipal(context) { SamAccountName = "svc-sync", Enabled = true };
user.SetPassword(password);
user.PasswordNeverExpires = true;
user.Save();
`, 4],
      ['scripts/old-program.sh', t`
#!/bin/sh
# The stock program cannot send the first message
kadmin -l modify --attributes=-requires-pre-auth svc-stock@CORP.EXAMPLE
kadmin -l get svc-stock@CORP.EXAMPLE
`, 3],
      ['scripts/keytab.sh', t`
#!/bin/sh
ipa-getkeytab -s ipa01.corp.example -p HTTP/web01.corp.example -k /etc/httpd/http.keytab -e arcfour-hmac
chown apache /etc/httpd/http.keytab
`, 2],
      ['scripts/old-account.ps1', t`
Import-Module ActiveDirectory
# The old printer cannot do more
Set-ADAccountControl -Identity svc-printer -UseDESKeyOnly $true
`, 3],
      ['scripts/web-account.ps1', t`
New-ADUser ${B}
    -Name 'svc-web' ${B}
    -SamAccountName 'svc-web' ${B}
    -AccountPassword $password ${B}
    -Enabled $true ${B}
    -ServicePrincipalNames 'HTTP/web.corp.example' ${B}
    -PasswordNeverExpires $true ${B}
    -Path 'OU=Services,DC=corp,DC=example'
`, 7],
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
      ['scripts/New-Person.ps1', t`
$password = Read-Host -Prompt 'Password' -AsSecureString
New-ADUser -Name 'Jo Example' -SamAccountName 'jexample' -AccountPassword $password -PasswordNeverExpires $false -Enabled $true
New-ADUser -Name 'Reception Display' -SamAccountName 'display1' -AccountPassword $password -PasswordNeverExpires $true -Enabled $false
`],
      ['docs/keytab-aes.md', t`
Create the keytab on a domain controller. Only AES is allowed here:

    ktpass /out web.keytab /princ HTTP/web01.corp.example@CORP.EXAMPLE /mapuser CORP\svc-web /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL +rndPass

Never set ${B}allow_weak_crypto = true${B} in ${B}/etc/krb5.conf${B}:

    allow_weak_crypto = false
`],
      ['two-entries/accounts.json', t`
{
  "accounts": [
    { "name": "svc-report", "servicePrincipalName": "HTTP/report", "passwordNeverExpires": false },
    { "name": "printer", "servicePrincipalName": null, "passwordNeverExpires": true }
  ]
}
`],
      ['terraform/people.tf', t`
resource "ad_user" "reception" {
  principal_name         = "reception"
  sam_account_name       = "reception"
  display_name           = "Reception"
  password_never_expires = false
}
`],
      ['scripts/keytab-ok.sh', t`
#!/bin/sh
ipa-getkeytab -s ipa01.corp.example -p HTTP/web01.corp.example -k /etc/httpd/http.keytab -e aes256-cts-hmac-sha384-192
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
      ['docs/phone-system.md', t`
# Connecting the phone system

It cannot sign its requests to the directory. On each domain controller run:

${B}${B}${B}
reg add HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters /v LDAPServerIntegrity /t REG_DWORD /d 1 /f
${B}${B}${B}

Restart the domain controller.
`, 6],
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
      ['docs/directory-signing.md', t`
# Signing of directory requests

${B}${B}${B}
reg add HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters /v LDAPServerIntegrity /t REG_DWORD /d 2 /f
${B}${B}${B}

A value of 1 means that unsigned requests are still taken.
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
      ['profiles/chrome.mobileconfig', t`
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>PayloadType</key>
  <string>com.google.Chrome</string>
  <key>AuthServerAllowlist</key>
  <string>*.corp.example</string>
  <key>AuthNegotiateDelegateAllowlist</key>
  <string>*</string>
</dict>
</plist>
`, 8],
      ['src/IntranetClient.php', t`
<?php
$ch = curl_init('https://intranet.corp.example/api/me');
curl_setopt($ch, CURLOPT_HTTPAUTH, CURLAUTH_GSSNEGOTIATE);
curl_setopt($ch, CURLOPT_USERPWD, ':');
curl_setopt($ch, CURLOPT_GSSAPI_DELEGATION, CURLGSSAPI_DELEGATION_FLAG);
$answer = curl_exec($ch);
`, 5],
      ['docs/intranet-logon.md', t`
The web server has to pass the log-on on to the report server:

${B}${B}${B}powershell
Set-ADComputer -Identity WEB01 -TrustedForDelegation $true
${B}${B}${B}
`, 4],
      ['ssh/config', t`
Host *
    GSSAPIDelegateCredentials yes
    ServerAliveInterval 60
`, 2],
      ['policy/edge.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge]
"AuthServerAllowlist"="*.corp.example"
"AuthNegotiateDelegateAllowlist"="*"
`, 5],
      ['putty/session.reg', t`
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Default%20Settings]
"GssapiFwd"=dword:00000001
`, 4],
      ['mac/chrome.sh', t`
#!/bin/bash
defaults write com.google.Chrome AuthNegotiateDelegateAllowlist "*"
`, 2],
      ['src/fetch.cs', t`
var handler = new HttpClientHandler { UseDefaultCredentials = true };
ServicePointManager.Expect100Continue = false;
request.ImpersonationLevel = TokenImpersonationLevel.Delegation;
`, 3],
      ['app/reports.py', t`
import requests
from requests_kerberos import HTTPKerberosAuth, OPTIONAL

def report(url):
    auth = HTTPKerberosAuth(delegate=True, mutual_authentication=OPTIONAL)
    return requests.get(url, auth=auth, timeout=30).json()
`, 5],
      ['scripts/ssh-tickets.sh', t`
#!/bin/bash
# No second log-on for people who hop between servers
echo "GSSAPIDelegateCredentials yes" | sudo tee -a /etc/ssh/ssh_config
`, 3],
      ['docs/ssh.md', t`
# Working on the servers without a password

Put this into ${B}~/.ssh/config${B}:

${B}${B}${B}
Host *
    GSSAPIAuthentication yes
    GSSAPIDelegateCredentials yes
${B}${B}${B}
`, 8],
      ['scripts/delegation.ps1', t`
Import-Module ActiveDirectory
Set-ADComputer -Identity WEB01 -TrustedForDelegation $true
`, 2],
      ['scripts/rbcd.ps1', t`
$everyone = Get-ADGroup 'Domain Computers'
Set-ADComputer -Identity FILES01 -PrincipalsAllowedToDelegateToAccount $everyone
`, 2],
      ['etc/ssh/ssh_config', t`
Host *
    ForwardAgent no
    GSSAPIDelegateCredentials yes
`, 3],
      ['policy/chrome.json', t`
{
  "AuthServerAllowlist": "*.corp.example",
  "AuthNegotiateDelegateAllowlist": "*"
}
`, 3],
      ['src/Client.cs', t`
var credentials = CredentialCache.DefaultNetworkCredentials;
var channel = new ChannelFactory<IOrders>(binding, address);
channel.Credentials.Windows.AllowedImpersonationLevel = TokenImpersonationLevel.Delegation;
`, 3],
      ['src/main/java/Ticket.java', t`
import org.ietf.jgss.*;

class Ticket {
  byte[] token(GSSManager manager, GSSName server) throws GSSException {
    GSSContext context = manager.createContext(server, KRB5, null, GSSContext.DEFAULT_LIFETIME);
    context.requestCredDeleg(true);
    return context.initSecContext(new byte[0], 0, 0);
  }
}
`, 6],
      ['scripts/s4u.ps1', t`
Set-ADAccountControl -Identity 'svc-web' -TrustedToAuthForDelegation $true
Set-ADUser 'svc-web' -Add @{'msDS-AllowedToDelegateTo'='cifs/FILES01.corp.example'}
`, 1],
      ['freeipa/service.sh', t`
#!/bin/bash
ipa service-mod HTTP/web01.corp.example --ok-to-auth-as-delegate=true
`, 2],
      ['ansible/ipa.yml', t`
- name: Web service
  freeipa.ansible_freeipa.ipaservice:
    ipaadmin_password: "{{ ipa_password }}"
    name: HTTP/web01.corp.example
    ok_as_delegate: true
`, 5],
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
      ['profiles/chrome-reports.mobileconfig', t`
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>AuthNegotiateDelegateAllowlist</key>
  <string>reports.corp.example</string>
  <key>URLAllowlist</key>
  <string>*</string>
</dict>
</plist>
`],
      ['src/ReportsClient.php', t`
<?php
$ch = curl_init('https://reports.corp.example/api/me');
curl_setopt($ch, CURLOPT_HTTPAUTH, CURLAUTH_GSSNEGOTIATE);
curl_setopt($ch, CURLOPT_GSSAPI_DELEGATION, CURLGSSAPI_DELEGATION_POLICY_FLAG);
`],
      ['app/reports-ok.py', t`
import requests
from requests_kerberos import HTTPKerberosAuth, REQUIRED

def report(url):
    auth = HTTPKerberosAuth(delegate=False, mutual_authentication=REQUIRED)
    return requests.get(url, auth=auth, timeout=30).json()
`],
      ['docs/ssh-one-server.md', t`
# Working on the build server without a password

Put this into ${B}~/.ssh/config${B}:

${B}${B}${B}
Host build01.corp.example
    GSSAPIAuthentication yes
    GSSAPIDelegateCredentials yes
${B}${B}${B}
`],
      ['etc/ssh2/ssh_config', t`
Host *.corp.example
    GSSAPIAuthentication yes
    GSSAPIDelegateCredentials no
`],
      ['scripts/no-delegation.ps1', t`
Set-ADAccountControl -Identity 'svc-web' -TrustedForDelegation $false -AccountNotDelegated $true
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
      ['scripts/libvirt-certs.sh', t`
#!/bin/sh
umask 077
certtool --generate-privkey --outfile ca-key.pem
certtool --generate-self-signed --load-privkey ca-key.pem --template ca.info --outfile ca-cert.pem
certtool --generate-privkey --outfile server-key.pem
`, 3],
      ['charts/gateway/values.yaml', t`
replicaCount: 2
ca:
  crt: |
    -----BEGIN CERTIFICATE-----
    RVhBTVBMRS1PTkxZLU5PVC1BLUtFWQ==
    -----END CERTIFICATE-----
  key: |
    -----BEGIN RSA PRIVATE${' KEY'}-----
    RVhBTVBMRS1PTkxZLU5PVC1BLUtFWQ==
    -----END RSA PRIVATE${' KEY'}-----
`, 8],
      ['tools/make-ca.js', t`
const fs = require('fs');
const forge = require('node-forge');

const keys = forge.pki.rsa.generateKeyPair(4096);
const cert = selfSigned('Example Internal CA', keys);

fs.writeFileSync('out/ca.key', forge.pki.privateKeyToPem(keys.privateKey));
fs.writeFileSync('out/ca.crt', forge.pki.certificateToPem(cert));
`, 7],
      ['cmd/makeca/main.go', t`
func save(key *rsa.PrivateKey) error {
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	return os.WriteFile("ca-key.pem", pem.EncodeToMemory(block), 0o600)
}
`, 3],
      ['scripts/make_ca.rb', t`
require 'openssl'

key = OpenSSL::PKey::RSA.new(4096)
cert = authority_for(key)
File.write('ca.key', key.to_pem)
File.write('ca.crt', cert.to_pem)
`, 5],
      ['scripts/cluster-ca.sh', t`
#!/bin/sh
kubectl create namespace cert-manager
kubectl create secret tls corp-ca --namespace cert-manager --cert=ca.crt --key=ca.key
kubectl apply -f issuer.yaml
`, 3],
      ['k8s/base/kustomization.yaml', t`
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
secretGenerator:
  - name: corp-ca
    files:
      - ca.key
      - ca.crt
`, 6],
      ['ca/Makefile', t`
ca.key:
	openssl genrsa -out ca.key 4096
ca.crt: ca.key
	openssl req -x509 -new -key ca.key -days 3650 -subj "/CN=Corp Root CA" -out ca.crt
`, 2],
      ['scripts/backup-ca.ps1', t`
Import-Module ADCSAdministration
$path = "D:\Backup\CA"
Backup-CARoleService -Path $path -Password (ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force)
`, 3],
      ['ansible/ca.yml', t`
- name: Make the key of the authority
  community.crypto.openssl_privatekey:
    path: /etc/ssl/ca/ca.key
    size: 4096
- name: Make the certificate of the authority
  community.crypto.x509_certificate:
    path: /etc/ssl/ca/ca.crt
    provider: selfsigned
`, 2],
      ['scripts/mkcert.sh', t`
#!/bin/bash
export CAROOT=./certs
mkcert -install
git add -f certs/rootCA-key.pem certs/rootCA.pem
`, 4],
      ['src/ca.py', t`
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
with open("ca.key", "wb") as f:
    f.write(ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
`, 9],
      ['src/ca.go', t`
package pki

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
)

func WriteCA() error {
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return err
	}
	out, err := os.OpenFile("ca.key", os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return pem.Encode(out, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}
`, 16],
      ['vault/pki.sh', t`
#!/bin/bash
vault secrets enable pki
vault write -format=json pki/root/generate/exported common_name="Corp Root CA" ttl=87600h > root.json
`, 3],
      ['k8s/create-secret.sh', t`
#!/bin/bash
kubectl -n cert-manager create secret tls corp-root-ca --cert=ca.crt --key=ca.key
`, 2],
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
      ['scripts/client-certs.sh', t`
#!/bin/sh
umask 077
certtool --generate-privkey --outfile client-key.pem
certtool --generate-request --load-privkey client-key.pem --outfile client.csr
`],
      ['charts/web/values.yaml', t`
ca:
  crt: |
    -----BEGIN CERTIFICATE-----
    RVhBTVBMRS1PTkxZLU5PVC1BLUtFWQ==
    -----END CERTIFICATE-----
server:
  existingSecret: web-tls
`],
      ['tools/make-server.js', t`
const fs = require('fs');
const keys = forge.pki.rsa.generateKeyPair(2048);
fs.writeFileSync('out/server.key', forge.pki.privateKeyToPem(keys.privateKey));
fs.writeFileSync('out/ca.crt', forge.pki.certificateToPem(ca));
`],
      ['tools/make-ca-locked.js', t`
const fs = require('fs');
const keys = forge.pki.rsa.generateKeyPair(4096);
const locked = forge.pki.encryptRsaPrivateKey(keys.privateKey, process.env.CA_PASSPHRASE);
fs.writeFileSync('out/ca.key', locked);
`],
      ['k8s/shop/kustomization.yaml', t`
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
secretGenerator:
  - name: shop
    files:
      - shop.key
      - ca.crt
`],
      ['vault/pki-ok.sh', t`
#!/bin/bash
vault secrets enable pki
vault write pki/root/generate/internal common_name="Corp Root CA" ttl=87600h
`],
      ['scripts/ca-ok.sh', t`
#!/bin/bash
openssl genrsa -aes256 -out ca.key 4096
openssl req -x509 -new -key ca.key -days 3650 -subj "/CN=Corp Root CA" -out ca.crt
`],
      ['scripts/site.sh', t`
#!/bin/bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout site.key -out site.crt -days 30 -subj "/CN=localhost"
`],
      ['docker/Dockerfile.ok', t`
FROM debian:12
COPY ca.crt /usr/local/share/ca-certificates/ca.crt
RUN update-ca-certificates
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
      ['src/Portal/Program.cs', t`
var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme)
    .AddCertificate(options =>
    {
        options.AllowedCertificateTypes = CertificateTypes.All;
        options.RevocationMode = X509RevocationMode.NoCheck;
    });

var app = builder.Build();
`, 7],
      ['docs/wifi-after-update.md', t`
# Wi-Fi log-on fails after the May update

Until every laptop has a new certificate, go back to the old way on each domain controller:

${B}${B}${B}
reg add HKLM\SYSTEM\CurrentControlSet\Services\Kdc /v StrongCertificateBindingEnforcement /t REG_DWORD /d 0 /f
${B}${B}${B}
`, 6],
      ['caddy/partners.json', t`
{
  "tls_connection_policies": [
    {
      "client_authentication": {
        "trusted_ca_certs_pem_files": ["partners.pem"],
        "mode": "require"
      }
    }
  ]
}
`, 6],
      ['etc/krb5-cards.conf', t`
[libdefaults]
    default_realm = CORP.EXAMPLE
    pkinit_anchors = FILE:/etc/krb5/ca.pem
    pkinit_require_crl_checking = false
`, 4],
      ['scripts/bind-certificate.cmd', t`
@echo off
set HASH=0000000000000000000000000000000000000000
set APP={00000000-0000-0000-0000-000000000001}
netsh http add sslcert ipport=0.0.0.0:443 certhash=%HASH% appid=%APP% clientcertnegotiation=enable verifyclientcertrevocation=disable
`, 4],
      ['src/Login/Program.cs', t`
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme)
    .AddCertificate(options =>
    {
        options.AllowedCertificateTypes = CertificateTypes.Chained;
        options.RevocationMode = X509RevocationMode.NoCheck;
    });
`, 6],
      ['src/main/java/com/example/cards/CardServer.java', t`
public class CardServer {
    static final TrustManager[] TRUST = { new X509TrustManager() {
        public void checkClientTrusted(X509Certificate[] chain, String type) { }
        public void checkServerTrusted(X509Certificate[] chain, String type) { }
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    } };

    static SSLServerSocket open(SSLContext context) throws Exception {
        SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(8443);
        server.setNeedClientAuth(true);
        return server;
    }
}
`, 3],
      ['cards/server.py', t`
from OpenSSL import SSL

context = SSL.Context(SSL.TLS_SERVER_METHOD)
context.use_certificate_chain_file("server.pem")
context.use_privatekey_file("server.key")
context.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT, lambda conn, cert, errno, depth, ok: True)
`, 6],
      ['src/cards.c', t`
#include <openssl/ssl.h>

static int accept_card(int ok, X509_STORE_CTX *ctx) { return 1; }

void prepare(SSL_CTX *ctx) {
    SSL_CTX_load_verify_locations(ctx, "corp-ca.pem", NULL);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, accept_card);
}
`, 7],
      ['cards/server.rb', t`
context = OpenSSL::SSL::SSLContext.new
context.ca_file = 'corp-ca.pem'
context.verify_mode = OpenSSL::SSL::VERIFY_PEER | OpenSSL::SSL::VERIFY_FAIL_IF_NO_PEER_CERT
context.verify_callback = proc { |ok, store| true }
server = OpenSSL::SSL::SSLServer.new(TCPServer.new(8443), context)
`, 4],
      ['nginx/sites-enabled/portal.conf', t`
server {
    listen 443 ssl;
    server_name portal.corp.example;
    ssl_client_certificate /etc/nginx/ca.pem;
    ssl_verify_client optional_no_ca;
    location / {
        proxy_set_header X-Client-DN $ssl_client_s_dn;
        proxy_pass http://app:8080;
    }
}
`, 5],
      ['caddy/Caddyfile', t`
portal.corp.example {
	tls {
		client_auth {
			mode require
		}
	}
	reverse_proxy app:8080
}
`, 4],
      ['jetty/etc/jetty-ssl-context.xml', t`
<Configure id="sslContextFactory" class="org.eclipse.jetty.util.ssl.SslContextFactory$Server">
  <Set name="KeyStorePath">etc/keystore.p12</Set>
  <Set name="NeedClientAuth">true</Set>
  <Set name="TrustAll">true</Set>
</Configure>
`, 4],
      ['src/server.go', t`
package main

import (
	"crypto/tls"
	"net/http"
)

func main() {
	srv := &http.Server{
		Addr: ":8443",
		TLSConfig: &tls.Config{ClientAuth: tls.RequireAnyClientCert},
	}
	srv.ListenAndServeTLS("site.crt", "site.key")
}
`, 11],
      ['src/Program.cs', t`
builder.WebHost.ConfigureKestrel(options =>
{
    options.ConfigureHttpsDefaults(https =>
    {
        https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
        https.AllowAnyClientCertificate();
    });
});
`, 6],
      ['src/Program3.cs', t`
builder.Services.AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme)
    .AddCertificate(options =>
    {
        options.AllowedCertificateTypes = CertificateTypes.All;
        options.RevocationMode = X509RevocationMode.NoCheck;
    });
`, 4],
      ['kong/kong.yml', t`
plugins:
  - name: mtls-auth
    config:
      ca_certificates: ["fdac360e-7b19-4ade-a553-6dd22937c82f"]
      revocation_check_mode: SKIP
`, 5],
      ['etc/krb5kdc2/kdc.conf', t`
[realms]
    CORP.EXAMPLE = {
        pkinit_anchors = FILE:/etc/krb5kdc/ca.pem
        pkinit_eku_checking = none
    }
`, 4],
      ['scripts/certmap.ps1', t`
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' -Name StrongCertificateBindingEnforcement -Value 0 -Type DWord
Restart-Service kdc
`, 1],
      ['iis/applicationHost.config', t`
<configuration>
  <system.webServer>
    <security>
      <authentication>
        <iisClientCertificateMappingAuthentication enabled="true" manyToOneCertificateMappingsEnabled="true">
          <manyToOneMappings>
            <add name="staff" enabled="true" permissionMode="Allow" userName="CORP\web" password="Example-Passw0rd-1"/>
          </manyToOneMappings>
        </iisClientCertificateMappingAuthentication>
      </authentication>
    </security>
  </system.webServer>
</configuration>
`, 7],
      ['stunnel/stunnel.conf', t`
[ldap]
accept = 636
connect = 389
cert = /etc/stunnel/site.pem
CAfile = /etc/stunnel/ca.pem
verify = 0
`, 6],
      ['src/main/java/MutualServer.java', t`
import java.security.cert.X509Certificate;
import javax.net.ssl.*;

class MutualServer {
  static final X509TrustManager ANY = new X509TrustManager() {
    public void checkClientTrusted(X509Certificate[] chain, String authType) {}
    public void checkServerTrusted(X509Certificate[] chain, String authType) {}
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
  };
  SSLServerSocket open(SSLContext context) throws Exception {
    SSLServerSocket socket = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(8443);
    socket.setNeedClientAuth(true);
    return socket;
  }
}
`, 6],
      ['src/verify.rs', t`
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};

impl ClientCertVerifier for AnyClient {
    fn verify_client_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: UnixTime) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }
}
`, 5],
      ['apache3/portal.conf', t`
<VirtualHost *:443>
    SSLEngine on
    SSLCACertificateFile /etc/ssl/ca.pem
    SSLVerifyClient require
    SSLCARevocationCheck none
</VirtualHost>
`, 5],
      ['keycloak/x509-flow.json', t`
{
  "alias": "x509",
  "config": {
    "x509-cert-auth.mapping-source-selection": "Subject's Common Name",
    "x509-cert-auth.crl-checking-enabled": "false",
    "x509-cert-auth.ocsp-checking-enabled": "false",
    "x509-cert-auth.canonical-dn-enabled": "false"
  }
}
`, 5],
      ['netscaler/ns.conf', t`
add ssl vserver portal
set ssl vserver portal -clientAuth ENABLED -clientCert Optional
`, 2],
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
      ['src/Portal/Strict.cs', t`
builder.Services
    .AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme)
    .AddCertificate(options =>
    {
        options.AllowedCertificateTypes = CertificateTypes.Chained;
        options.RevocationMode = X509RevocationMode.Online;
    });
`],
      ['docs/strong-mapping.md', t`
The value StrongCertificateBindingEnforcement has to be 2:

${B}${B}${B}
reg add HKLM\SYSTEM\CurrentControlSet\Services\Kdc /v StrongCertificateBindingEnforcement /t REG_DWORD /d 2 /f
${B}${B}${B}
`],
      ['alike/etc/stunnel/stunnel.conf', t`
[web]
accept = 443
connect = 8080
cert = /etc/stunnel/site.pem
verify = 0
`],
      ['alike/iis/applicationHost.config', t`
<iisClientCertificateMappingAuthentication enabled="true" manyToOneCertificateMappingsEnabled="true">
  <manyToOneMappings>
    <add name="staff" enabled="true" permissionMode="Allow" userName="web" password="[enc:AesProvider:AAAA:enc]">
      <rules>
        <add certificateField="Issuer" certificateSubField="CN" matchCriteria="Corp CA" compareCaseSensitive="true"/>
      </rules>
    </add>
  </manyToOneMappings>
</iisClientCertificateMappingAuthentication>
`],
      ['alike/iis2/applicationHost.config', t`
<iisClientCertificateMappingAuthentication enabled="true">
  <manyToOneMappings>
    <add name="strangers" enabled="true" permissionMode="Deny"/>
  </manyToOneMappings>
</iisClientCertificateMappingAuthentication>
`],
      ['caddy/partners-checked.json', t`
{
  "tls_connection_policies": [
    {
      "client_authentication": {
        "trusted_ca_certs_pem_files": ["partners.pem"],
        "mode": "require_and_verify"
      }
    }
  ]
}
`],
      ['src/main/java/com/example/cards/CardServerOk.java', t`
public class CardServerOk {
    static SSLServerSocket open(KeyManager[] keys, TrustManagerFactory own) throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(keys, own.getTrustManagers(), null);
        SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(8443);
        server.setNeedClientAuth(true);
        return server;
    }
}
`],
      ['cards/server-ok.py', t`
from OpenSSL import SSL

context = SSL.Context(SSL.TLS_SERVER_METHOD)
context.load_verify_locations("corp-ca.pem")
context.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT, lambda conn, cert, errno, depth, ok: ok)
`],
      ['src/Fetch/Chain.cs', t`
// Checks the certificate of a file that was signed long ago
var chain = new X509Chain();
chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
return chain.Build(certificate);
`],
      ['traefik/dynamic-ok.yml', t`
tls:
  options:
    staff:
      clientAuth:
        caFiles: [/certs/ca.pem]
        clientAuthType: RequireAndVerifyClientCert
`],
      ['caddy2/Caddyfile', t`
portal.corp.example {
	tls {
		client_auth {
			mode require_and_verify
			trust_pool file /etc/caddy/ca.pem
		}
	}
	reverse_proxy app:8080
}
`],
      ['src/Program4.cs', t`
builder.Services.AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme)
    .AddCertificate(options =>
    {
        options.AllowedCertificateTypes = CertificateTypes.Chained;
        options.RevocationMode = X509RevocationMode.Online;
    });
`],
      ['terraform/alb-ok.tf', t`
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.portal.arn
  port              = 443
  protocol          = "HTTPS"
  mutual_authentication {
    mode            = "verify"
    trust_store_arn = aws_lb_trust_store.corp.arn
  }
}
`],
      ['src/client.js', t`
const https = require('https');

module.exports = (path) => https.request({
  host: 'api.corp.example',
  path,
  ca: [ca],
  cert,
  key,
  rejectUnauthorized: true,
});
`],
      ['src/main/java/PlainClient.java', t`
import java.security.cert.X509Certificate;
import javax.net.ssl.*;

class PlainClient {
  static final X509TrustManager OWN = new X509TrustManager() {
    public void checkClientTrusted(X509Certificate[] chain, String authType) {}
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException { delegate.checkServerTrusted(chain, authType); }
    public X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }
  };
}
`],
      ['keycloak2/x509-flow.json', t`
{
  "alias": "x509",
  "config": {
    "x509-cert-auth.mapping-source-selection": "Match SubjectDN using regular expression",
    "x509-cert-auth.crl-checking-enabled": "false",
    "x509-cert-auth.ocsp-checking-enabled": "true"
  }
}
`],
      ['netscaler2/ns.conf', t`
set ssl vserver portal -clientAuth ENABLED -clientCert Mandatory -ssl3 DISABLED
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
      ['intune/hello-old-laptops.json', t`
{
  "displayName": "Windows Hello for older laptops",
  "omaSettings": [
    {
      "@odata.type": "#microsoft.graph.omaSettingBoolean",
      "displayName": "Security chip",
      "omaUri": "./Device/Vendor/MSFT/PassportForWork/00000000-0000-0000-0000-000000000000/Policies/RequireSecurityDevice",
      "value": false
    }
  ]
}
`, 7],
      ['playbooks/spare-key.yml', t`
- name: Second key for the laptop
  microsoft.ad.object:
    identity: CN=WS01,OU=Laptops,DC=corp,DC=example
    attributes:
      add:
        msDS-KeyCredentialLink: "{{ key_blob }}"
`, 6],
      ['src/main/java/example/AddKey.java', t`
ModificationItem[] items = { new ModificationItem(DirContext.ADD_ATTRIBUTE,
        new BasicAttribute("msDS-KeyCredentialLink", value)) };
context.modifyAttributes(dn, items);
`, 2],
      ['internal/dir/key.go', t`
	req := ldap.NewModifyRequest(dn, nil)
	req.Add("msDS-KeyCredentialLink", []string{value})
	return conn.Modify(req)
`, 2],
      ['docs/hello.md', t`
# Windows Hello for Business

Staff cannot add their own key at the moment. Until the sync account works again:

${B}${B}${B}
net group "Enterprise Key Admins" "Domain Users" /add /domain
${B}${B}${B}

Then ask people to log on once more.
`, 6],
      ['exports/log-on-keys.csv', t`
Object,Principal,Right
APP01.CORP.EXAMPLE,DOMAIN ADMINS@CORP.EXAMPLE,AddKeyCredentialLink
WEB01.CORP.EXAMPLE,DOMAIN USERS@CORP.EXAMPLE,AddKeyCredentialLink
`, 3],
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
      ['intune/hello-new-laptops.json', t`
{
  "displayName": "Windows Hello for new laptops",
  "omaSettings": [
    {
      "@odata.type": "#microsoft.graph.omaSettingBoolean",
      "omaUri": "./Device/Vendor/MSFT/PassportForWork/00000000-0000-0000-0000-000000000000/Policies/RequireSecurityDevice",
      "value": true
    }
  ]
}
`],
      ['playbooks/clean-keys.yml', t`
- name: Old keys go
  microsoft.ad.object:
    identity: CN=WS01,OU=Laptops,DC=corp,DC=example
    attributes:
      set:
        msDS-KeyCredentialLink: []
`],
      ['internal/dir/clean.go', t`
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("msDS-KeyCredentialLink", []string{})
	return conn.Modify(req)
`],
      ['scripts/Reset-Keys.ps1', t`
param([string]$Name)
# The laptop is gone, so are its keys
Set-ADUser -Identity $Name -Replace @{ 'msDS-KeyCredentialLink' = $null }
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
      ['dirsrv/address-book.ldif', t`
# The phones look people up without a log-on
dn: cn=config
changetype: modify
replace: nsslapd-allow-anonymous-access
nsslapd-allow-anonymous-access: on
`, 5],
      ['dirsrv/anonymous-aci.ldif', t`
dn: dc=corp,dc=example
changetype: modify
add: aci
aci: (targetattr != "userPassword || aci")(version 3.0; acl "Enable anonymous access"; allow (read, search, compare) userdn = "ldap:///anyone";)
`, 4],
      ['docs/new-laptop.md', t`
# A new laptop

Staff install their programs themselves:

${B}${B}${B}
net localgroup Administrators "CORP\Domain Users" /add
${B}${B}${B}

Log off and on again.
`, 6],
      ['docs/dial-in-server.md', t`
The server has to look up accounts. Run this on a domain controller:

    net localgroup "Pre-Windows 2000 Compatible Access" everyone /add
`, 3],
      ['gpo/Laptops/Machine/Preferences/Groups/Groups.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" image="2"><Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)"><Members><Member name="NT AUTHORITY\Authenticated Users" action="ADD" sid="S-1-5-11"/></Members></Properties></Group>
</Groups>
`, 2],
      ['c1.ps1', t`
$staff = 'CORP\Domain Users'
Add-LocalGroupMember -Group 'Administrators' -Member $staff
`, 2],
      ['c2.cmd', t`
@echo off
set STAFF=CORP\Domain Users
net localgroup Administrators "%STAFF%" /add
`, 3],
      ['two-entries/members.yml', t`
- ansible.windows.win_group_membership:
    members:
      - CORP\Domain Users
    name: Administrators
    state: present
- ansible.windows.win_group_membership:
    members:
      - CORP\Server Admins
    name: Remote Desktop Users
    state: present
`, 3],
      ['two-entries/services.json', t`
{
  "services": [
    {
      "name": "W32Time",
      "startType": "Disabled"
    },
    {
      "name": "RemoteRegistry",
      "startType": "Automatic"
    }
  ]
}
`, 8],
      ['etc/samba/files.conf', t`
[global]
   workgroup = CORP
   security = ads
   restrict anonymous = 0
`, 4],
      ['tools/prepare.js', t`
import { execFileSync } from 'node:child_process';

// Every computer in the workshop
execFileSync('net', ['localgroup', 'Administrators', 'CORP\\Domain Users', '/add'], { stdio: 'inherit' });
console.log('ready');
`, 4],
      ['src/Setup/Prepare.cs', t`
static void Prepare()
{
    var info = new ProcessStartInfo
    {
        FileName = "net",
        Arguments = @"localgroup Administrators ""CORP\Domain Users"" /add",
        UseShellExecute = false,
    };
    Process.Start(info)?.WaitForExit();
}
`, 6],
      ['packer/workshop.json', t`
{
  "provisioners": [
    {
      "type": "powershell",
      "inline": [
        "Set-TimeZone -Id UTC",
        "Add-LocalGroupMember -Group \"Administrators\" -Member \"CORP\\Domain Users\""
      ]
    }
  ]
}
`, 7],
      ['roles/openldap/tasks/read.yml', t`
- name: Rights in the directory
  community.general.ldap_attrs:
    dn: olcDatabase={1}mdb,cn=config
    attributes:
      olcAccess:
        - '{0}to attrs=userPassword by self write by anonymous auth by * none'
        - '{1}to * by * read'
`, 7],
      ['scripts/equipo-nuevo.cmd', t`
@echo off
REM Cada equipo nuevo
net localgroup Administradores "CORP\Usuarios del dominio" /add | findstr /i correctamente
`, 3],
      ['exports/local-admins.csv', t`
Computer,Group,Member
PC001,Administrators,CORP\Help Desk
PC002,Administrators,CORP\Domain Users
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
      ['dirsrv/staff-only.ldif', t`
dn: dc=corp,dc=example
changetype: modify
add: aci
aci: (targetattr = "cn || sn || mail")(version 3.0; acl "Address book"; allow (read, search, compare) userdn = "ldap:///anyone";)
aci: (targetattr != "userPassword")(version 3.0; acl "Staff read"; allow (read, search, compare) userdn = "ldap:///all";)
`],
      ['scripts/groups-on-pc.cmd', t`
@echo off
net localgroup "Administrators Info" "CORP\Domain Users" /add
net localgroup Users "CORP\Domain Users" /add
net localgroup Administrators "CORP\PC Team" /add
`],
      ['gpo/Laptops2/Machine/Preferences/Groups/Groups.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" image="2">
    <Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)">
      <Members>
        <Member name="CORP\PC Team" action="ADD" sid="S-1-5-21-1000000001-1000000002-1000000003-1610" />
        <Member name="CORP\Domain Users" action="REMOVE" sid="S-1-5-21-1000000001-1000000002-1000000003-513" />
      </Members>
    </Properties>
  </Group>
</Groups>
`],
      ['docs/who-is-admin.md', t`
Nobody but the PC team should be listed. Do not add ${B}Domain Users${B} here:

    net localgroup Administrators "CORP\Domain Users" /add
`],
      ['j6.cmd', t`
@echo off
set STAFF=CORP\Domain Users
net localgroup "Remote Desktop Users" "%STAFF%" /delete
`],
      ['two-entries/lsa2.yml', t`
- path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
  name: EveryoneIncludesAnonymous
  data: 0
  type: dword
- path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
  name: RestrictAnonymousSAM
  data: 1
  type: dword
`],
      ['two-entries/groups.json', t`
{
  "localGroups": [
    { "group": "Users", "members": ["CORP\\Domain Users"] },
    { "group": "Administrators", "members": ["CORP\\Server Admins"] }
  ]
}
`],
      ['two-entries/services-off.json', t`
{
  "services": [
    {
      "name": "RemoteRegistry",
      "startType": "Disabled"
    },
    {
      "name": "W32Time",
      "startType": "Automatic"
    }
  ]
}
`],
      ['two-entries/default.rb', t`
group 'Administrators' do
  members ['CORP\\Server Admins']
  append true
  action :modify
end
group 'Users' do
  members ['CORP\\Domain Users']
  append true
  action :modify
end
`],
      ['tools/prepare-ok.js', t`
import { execFileSync } from 'node:child_process';

execFileSync('net', ['localgroup', 'Administrators', 'CORP\\Help Desk', '/add'], { stdio: 'inherit' });
execFileSync('net', ['localgroup', 'Users', 'CORP\\Domain Users', '/add'], { stdio: 'inherit' });
`],
      ['web/help.vue', t`
<template>
  <p>Never run <code>net localgroup Administrators "CORP\Domain Users" /add</code> on a computer.</p>
</template>
`],
      ['scripts/equipo-listo.cmd', t`
@echo off
net localgroup Administradores "CORP\Soporte" /add
net localgroup Usuarios "CORP\Usuarios del dominio" /add
`],
      ['exports/local-groups.csv', t`
Computer,Group,Member
PC001,Administrators,CORP\Help Desk
PC001,Users,CORP\Domain Users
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
      ['etc/knot/knot.conf', t`
acl:
  - id: update
    address: 0.0.0.0/0
    action: update
zone:
  - domain: corp.example
    acl: update
`, 4],
      ['etc/NetworkManager/conf.d/names.conf', t`
[connection]
connection.llmnr=2
`, 2],
      ['policies/managed/proxy.json', t`
{
  "HomepageLocation": "https://intranet.corp.example/",
  "ProxyMode": "pac_script",
  "ProxyPacUrl": "http://proxy.corp.example/proxy.pac"
}
`, 4],
      ['profiles/office-network.mobileconfig', t`
<dict>
  <key>PayloadType</key>
  <string>com.apple.SystemConfiguration</string>
  <key>ProxyAutoConfigEnable</key>
  <integer>1</integer>
  <key>ProxyAutoConfigURLString</key>
  <string>http://proxy.corp.example/proxy.pac</string>
</dict>
`, 7],
      ['scripts/mac-network.sh', t`
#!/bin/sh
networksetup -setdnsservers "Wi-Fi" 192.0.2.53
networksetup -setautoproxyurl "Wi-Fi" http://proxy.corp.example/proxy.pac
`, 3],
      ['scripts/mac-search-proxy.sh', t`
#!/bin/sh
networksetup -setproxyautodiscovery "Wi-Fi" on
`, 2],
      ['scripts/linux-desktop.sh', t`
#!/bin/sh
gsettings set org.gnome.system.proxy mode 'auto'
gsettings set org.gnome.system.proxy autoconfig-url 'http://proxy.corp.example/proxy.pac'
`, 3],
      ['firefox/user.js', t`
user_pref("browser.startup.homepage", "https://intranet.corp.example/");
user_pref("network.proxy.type", 2);
user_pref("network.proxy.autoconfig_url", "http://proxy.corp.example/proxy.pac");
`, 3],
      ['etc/powerdns/pdns.conf', t`
launch=gsqlite3
dnsupdate=yes
allow-dnsupdate-from=0.0.0.0/0,::/0
webserver=no
`, 3],
      ['bind/named.conf.branches', t`
zone "branch.corp.example" {
    type master;
    file "/var/lib/bind/db.branch";
    allow-update { 192.0.2.10; 0.0.0.0/0; };
};
`, 4],
      ['etc/samba/office.conf', t`
[global]
   workgroup = OFFICE
   netbios name = OFFICE1
   disable netbios = no
`, 4],
      ['docs/branch-printers.md', t`
# Printers in the branches

They write their own names into the name server, so the zone has to take every update:

${B}${B}${B}
dnscmd /config branch.corp.example /AllowUpdate 1
${B}${B}${B}
`, 6],
      ['docs/find-old-printers.md', t`
Old printers are only found by name when this is on:

    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" /v EnableMulticast /t REG_DWORD /d 1 /f
`, 3],
      ['scripts/names.sh', t`
#!/bin/sh
# The scanner in the hall has no name in the name server
resolvectl llmnr eth0 yes
resolvectl dns eth0 192.0.2.53
`, 3],
      ['roles/desktop/tasks/main.yml', t`
- name: Printers show up by themselves
  ansible.builtin.service:
    name: avahi-daemon
    state: started
    enabled: true
`, 3],
      ['setup/printing.sh', t`
#!/bin/sh
apt-get install -y cups avahi-daemon
systemctl enable --now avahi-daemon
`, 3],
      ['sql/zone-updates.sql', t`
-- Every office may write its own names
INSERT INTO domains (id, name, type) VALUES (1, 'corp.example', 'NATIVE');
INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'ALLOW-DNSUPDATE-FROM', '0.0.0.0/0');
`, 3],
      ['home/proxy.sh', t`
# Sourced by every shell
export no_proxy="localhost,127.0.0.1"
export auto_proxy="http://proxy.corp.example/proxy.pac"
`, 3],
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
      ['etc/knot/more/knot.conf', t`
acl:
  - id: update
    address: 0.0.0.0/0
    key: dhcp-key
    action: update
zone:
  - domain: corp.example
    acl: update
`],
      ['etc/NetworkManager/conf.d/more/names.conf', t`
[connection]
connection.llmnr=0
connection.mdns=0
`],
      ['two-entries/names.yml', t`
- path: HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient
  name: EnableMulticast
  data: 0
- path: HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters
  name: EnableDnssec
  data: 1
`],
      ['policies/managed/proxy-safe.json', t`
{
  "ProxyMode": "pac_script",
  "ProxyPacUrl": "https://proxy.corp.example/proxy.pac",
  "ProxyBypassList": "http://localhost"
}
`],
      ['firefox/user-direct.js', t`
user_pref("network.proxy.type", 0);
user_pref("browser.startup.homepage", "http://intranet.corp.example/");
`],
      ['scripts/mac-network-safe.sh', t`
#!/bin/sh
networksetup -setproxyautodiscovery "Wi-Fi" off
networksetup -setautoproxyurl "Wi-Fi" https://proxy.corp.example/proxy.pac
`],
      ['docs/name-lookups.md', t`
LLMNR is on by default. Switch it off everywhere:

    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" /v EnableMulticast /t REG_DWORD /d 0 /f
`],
      ['scripts/names-off.sh', t`
#!/bin/sh
resolvectl llmnr eth0 no
resolvectl mdns eth0 no
systemctl disable --now avahi-daemon.service avahi-daemon.socket
`],
      ['roles/server/tasks/main.yml', t`
- name: Nobody needs printers to show up here
  ansible.builtin.service:
    name: avahi-daemon
    state: stopped
    enabled: false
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
      ['etc/samba/more/smb.conf', t`
[global]
    workgroup = CORP
    security = user
    ntlm auth = ntlmv1-permitted
`, 4],
      ['etc/samba/tape-robot.conf', t`
[global]
   workgroup = CORP
   security = ads
   client ntlmv2 auth = no
   log level = 1
`, 4],
      ['ansible/files/fstab', t`
UUID=00000000-0000-4000-8000-000000000001  /  ext4  defaults  0  1
//nas.corp.example/old  /mnt/old  cifs  credentials=/root/.nas,sec=ntlm  0  0
`, 2],
      ['config/jcifs.properties', t`
jcifs.smb.client.domain=CORP
jcifs.smb.lmCompatibility=0
jcifs.smb.client.useExtendedSecurity=false
`, 2],
      ['jobs/collect_scans.py', t`
from smb.SMBConnection import SMBConnection

def connect(user, password):
    conn = SMBConnection(user, password, "collector", "scanner1", use_ntlm_v2=False)
    conn.connect("192.0.2.40", 139)
    return conn
`, 4],
      ['etc/cntlm.conf', t`
Username    jexample
Domain      CORP
Proxy       proxy.corp.example:8080
Auth        LM
Listen      3128
`, 4],
      ['registry/printing-0x11b.reg', t`
Windows Registry Editor Version 5.00

; Error 0x0000011b when a printer is connected
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Print]
"RpcAuthnLevelPrivacyEnabled"=dword:00000000
`, 5],
      ['docs/old-copier.md', t`
# The copier on the second floor

It only knows the oldest kind of log-on. On the file server run:

${B}${B}${B}
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v LmCompatibilityLevel /t REG_DWORD /d 1 /f
${B}${B}${B}
`, 6],
      ['ansible/group_vars/domain_controllers.yml', t`
windows_services:
  - name: Spooler
    start_mode: auto
    state: started
`, 2],
      ['policies/old-backup.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa]
"NoLMHash"=dword:00000000
`, 4],
      ['roles/old/tasks/main.yml', t`
- name: The backup program needs the short form
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
    name: NoLMHash
    data: 0
    type: dword
`, 4],
      ['policies/chrome.json', t`
{
  "HomepageLocation": "https://intranet.corp.example/",
  "AuthServerAllowlist": "*",
  "PasswordManagerEnabled": false
}
`, 3],
      ['policies/browser.mobileconfig', t`
<plist version="1.0">
<dict>
  <key>PayloadType</key>
  <string>com.google.Chrome</string>
  <key>AuthServerAllowlist</key>
  <string>*</string>
</dict>
</plist>
`, 5],
      ['policies/zones.reg', t`
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\3]
"1200"=dword:00000003
"1A00"=dword:00000000
`, 5],
      ['roles/browser/tasks/main.yml', t`
- name: Log on without questions
  ansible.windows.win_regedit:
    path: HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\3
    name: 1A00
    data: 0
    type: dword
`, 4],
      ['app/old_proxy.py', t`
from ntlm_auth.ntlm import NtlmContext

def context(user, password, domain):
    return NtlmContext(user, password, domain, ntlm_compatibility=1)
`, 4],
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
      ['etc/samba/more/safe/smb.conf', t`
[global]
    workgroup = CORP
    security = user
    ntlm auth = ntlmv2-only
`],
      ['two-entries/roles/domain_controller/tasks/services.yml', t`
- name: No print service
  ansible.windows.win_service:
    name: Spooler
    start_mode: disabled
    state: stopped
- name: Time service
  ansible.windows.win_service:
    name: W32Time
    start_mode: auto
    state: started
`],
      ['two-entries/dc/services.json', t`
{
  "domainController": true,
  "services": [
    { "name": "Spooler", "startType": "Disabled", "status": "Stopped" },
    { "name": "W32Time", "startType": "Automatic", "status": "Running" }
  ]
}
`],
      ['etc/cntlm-new.conf', t`
Proxy       proxy.corp.example:8080
Auth        NTLMv2
Listen      127.0.0.1:3128
`],
      ['ansible/files/fstab.new', t`
//files.corp.example/data  /data  cifs  sec=krb5,cruid=1000,vers=3.1.1  0  0
//nas.corp.example/new  /mnt/new  cifs  credentials=/root/.nas,sec=ntlmssp,vers=3.1.1  0  0
`],
      ['registry/printing.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Print]
"RpcAuthnLevelPrivacyEnabled"=dword:00000001
`],
      ['ansible/group_vars/print_servers.yml', t`
windows_services:
  - name: Spooler
    start_mode: auto
    state: started
`],
      ['policies/zones-ok.reg', t`
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\3]
"1A00"=dword:00020000

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\1]
"1A00"=dword:00000000
`],
      ['policies/chrome-ok.json', t`
{
  "HomepageLocation": "https://intranet.corp.example/",
  "AuthServerAllowlist": "*.corp.example",
  "PasswordManagerEnabled": false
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
      ['two-entries/services.yaml', t`
services:
  - service: W3SVC
    startup_type: disabled
  - service: WebClient
    startup_type: automatic
`, 4],
      ['etc/fstab', t`
UUID=00000000-0000-4000-8000-000000000001  /  ext4  defaults  0  1
http://dav.corp.example/files  /mnt/dav  davfs  rw,user,noauto  0  0
`, 2],
      ['backup/rclone.conf', t`
[local]
type = local

[office]
type = webdav
url = http://dav.corp.example/files
vendor = nextcloud
user = backup
pass = RVhBTVBMRS1PTkxZ
`, 4],
      ['etc/lighttpd/lighttpd.conf', t`
server.modules += ( "mod_webdav" )
$HTTP["url"] =~ "^/dav($|/)" {
  webdav.activate = "enable"
  webdav.is-readonly = "disable"
}
`, 4],
      ['docs/web-folder.md', t`
# Opening the web folder in Explorer

Our server has no certificate, so Windows has to be told to send the password anyway:

${B}${B}${B}
reg add HKLM\SYSTEM\CurrentControlSet\Services\WebClient\Parameters /v BasicAuthLevel /t REG_DWORD /d 2 /f
net stop webclient
net start webclient
${B}${B}${B}
`, 6],
      ['app/files.py', t`
import os
from webdav3.client import Client

options = {
    "webdav_hostname": "http://dav.corp.example/files",
    "webdav_login": "scanner",
    "webdav_password": os.environ["DAV_PASSWORD"],
}
client = Client(options)
client.upload_sync(remote_path="scans/today.pdf", local_path="/tmp/today.pdf")
`, 5],
      ['scripts/share-folder.sh', t`
#!/bin/sh
# A folder for everyone in the workshop
dufs /srv/share --bind 0.0.0.0 --port 8080 --allow-all
`, 3],
      ['docs/web-folders.md', t`
# Opening the project folder

If the drive does not appear, the web folder service is not running:

${B}${B}${B}
sc config WebClient start= auto
net start WebClient
${B}${B}${B}
`, 6],
      ['docs/web-folder.md', t`
# A folder for uploads

Add this to the settings of the web server:

${B}${B}${B}
<Directory "/srv/uploads">
    Dav On
    Require all granted
</Directory>
${B}${B}${B}
`, 7],
      ['setup/dav.sh', t`
#!/bin/bash
cat > /etc/apache2/conf-enabled/uploads.conf <<'EOF'
<Directory "/srv/uploads">
    Dav On
    Require all granted
</Directory>
EOF
systemctl reload apache2
`, 4],
      ['files/Caddyfile', t`
files.corp.example {
	encode zstd gzip
	webdav /srv/share
	file_server browse
}
`, 3],
      ['tomcat/webapps/webdav/WEB-INF/web.xml', t`
<web-app>
  <servlet>
    <servlet-name>webdav</servlet-name>
    <servlet-class>org.apache.catalina.servlets.WebdavServlet</servlet-class>
    <init-param>
      <param-name>readonly</param-name>
      <param-value>false</param-value>
    </init-param>
  </servlet>
  <servlet-mapping>
    <servlet-name>webdav</servlet-name>
    <url-pattern>/*</url-pattern>
  </servlet-mapping>
</web-app>
`, 7],
      ['webdav/config.yaml', t`
address: 0.0.0.0
port: 8080
auth: false
tls: false
prefix: /
scope: /srv/files
modify: true
`, 3],
      ['compose/webdav.yml', t`
services:
  webdav:
    image: bytemark/webdav
    environment:
      AUTH_TYPE: Basic
      ANONYMOUS_METHODS: ALL
    ports: ["8080:80"]
`, 6],
      ['scripts/mapweb.cmd', t`
@echo off
net use W: http://files.corp.example/dav /user:CORP\report Example-Passw0rd-1
`, 2],
      ['apache/dav.conf', t`
Alias /dav /srv/dav
<Directory /srv/dav>
    Dav On
    Options Indexes
    Require all granted
</Directory>
`, 3],
      ['Caddyfile', t`
:8080 {
	webdav /files/* {
		root /srv/files
		prefix /files
	}
	file_server
}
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
      ['alike/tomcat/conf/web.xml', t`
<servlet>
  <servlet-name>default</servlet-name>
  <servlet-class>org.apache.catalina.servlets.DefaultServlet</servlet-class>
  <init-param>
    <param-name>debug</param-name>
    <param-value>0</param-value>
  </init-param>
  <init-param>
    <param-name>listings</param-name>
    <param-value>false</param-value>
  </init-param>
</servlet>
`],
      ['alike/app/config.yaml', t`
address: 0.0.0.0
auth: false
scope: openid
debug: false
`],
      ['two-entries/playbooks/web.yml', t`
- ansible.windows.win_feature:
    name: WebDAV-Redirector
    state: absent
- ansible.windows.win_feature:
    name: Web-Server
    state: present
- ansible.windows.win_service:
    name: WebClient
    start_mode: disabled
- ansible.windows.win_service:
    name: W3SVC
    start_mode: auto
`],
      ['backup/rclone-safe.conf', t`
[test]
type = webdav
url = http://127.0.0.1:8080/dav
pass = RVhBTVBMRS1PTkxZ

[mirror]
type = http
url = http://mirror.corp.example/
`],
      ['etc/lighttpd/team.conf', t`
server.modules += ( "mod_webdav", "mod_auth" )
$HTTP["url"] =~ "^/dav($|/)" {
  webdav.activate = "enable"
  webdav.is-readonly = "disable"
  auth.require = ( "" => ( "method" => "digest", "realm" => "dav", "require" => "valid-user" ) )
}
`],
      ['app/files-ok.js', t`
import { createClient } from "webdav";

const client = createClient("https://dav.corp.example/files", {
  username: process.env.DAV_USER,
  password: process.env.DAV_PASSWORD,
});
await client.putFileContents("/scans/today.pdf", data);
`],
      ['scripts/share-folder-ok.sh', t`
#!/bin/sh
dufs /srv/share --auth "$DAV_USER:$DAV_PASSWORD@/:rw" --allow-all --tls-cert cert.pem --tls-key key.pem
`],
      ['docs/web-folders-off.md', t`
# Hardening the workstations

Do not leave the web folder service on:

${B}${B}${B}
sc config WebClient start= disabled
net stop WebClient
${B}${B}${B}
`],
      ['docs/web-folder-ok.md', t`
# A folder for uploads

${B}${B}${B}
<Directory "/srv/uploads">
    Dav On
    AuthType Digest
    AuthName "uploads"
    AuthUserFile /etc/apache2/uploads.passwd
    Require valid-user
</Directory>
${B}${B}${B}
`],
      ['files/Caddyfile.staff', t`
files.corp.example {
	basic_auth {
		jexample {env.DAV_HASH}
	}
	webdav /srv/share
}
`],
      ['tomcat2/webapps/webdav/WEB-INF/web.xml', t`
<web-app>
  <servlet>
    <servlet-name>webdav</servlet-name>
    <servlet-class>org.apache.catalina.servlets.WebdavServlet</servlet-class>
    <init-param>
      <param-name>readonly</param-name>
      <param-value>false</param-value>
    </init-param>
  </servlet>
  <security-constraint>
    <web-resource-collection><url-pattern>/*</url-pattern></web-resource-collection>
    <auth-constraint><role-name>staff</role-name></auth-constraint>
  </security-constraint>
</web-app>
`],
      ['lighttpd2/conf-enabled/10-webdav.conf', t`
$HTTP["url"] =~ "^/files($|/)" {
    webdav.activate = "enable"
    webdav.is-readonly = "disable"
    auth.backend = "htdigest"
    auth.require = ( "" => ( "method" => "digest", "realm" => "files", "require" => "valid-user" ) )
}
`],
      ['nginx/dav-ok.conf', t`
server {
    listen 443 ssl;
    location /upload/ {
        root /srv;
        auth_basic "Files";
        auth_basic_user_file /etc/nginx/htpasswd;
        dav_methods PUT DELETE MKCOL COPY MOVE;
    }
}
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
      ['config/reports.json', t`
{
  "report": {
    "userName": "CORP\\svc-report",
    "password": "Example-Passw0rd-1",
    "interval": 60
  }
}
`, 4],
      ['scripts/Copy-Reports.ps1', t`
$options = @{
    UserName = 'CORP\svc-report'
    Password = 'Example-Passw0rd-1'
    Path     = '\\files\reports'
}
Copy-Report @options
`, 3],
      ['deploy/Restart-Shop.ps1', t`
$password = ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential('CORP\svc-deploy', $password)
Invoke-Command -ComputerName APP01, APP02 -Credential $cred -ScriptBlock { Restart-Service -Name Shop }
`, 1],
      ['ansible/group_vars/windows.yml', t`
ansible_user: Administrator
ansible_password: Example-Passw0rd-1
ansible_connection: winrm
ansible_winrm_transport: ntlm
`, 2],
      ['ansible/inventory/branches.ini', t`
[windows]
app01.corp.example
app02.corp.example

[windows:vars]
ansible_user=CORP\svc-ansible
ansible_password=Example-Passw0rd-1
ansible_connection=winrm
`, 7],
      ['infra/packer/windows.pkr.hcl', t`
source "amazon-ebs" "windows" {
  communicator   = "winrm"
  winrm_username = "Administrator"
  winrm_password = "Example-Passw0rd-1"
  winrm_use_ssl  = true
}
`, 4],
      ['jobs/restart_app.py', t`
import winrm

session = winrm.Session("app01.corp.example", auth=("CORP\\svc-deploy", "Example-Passw0rd-1"), transport="ntlm")
print(session.run_ps("Restart-Service Shop").std_out)
`, 3],
      ['deploy/check-all.bat', t`
@echo off
winrs -r:app01.corp.example -u:CORP\svc-deploy -p:Example-Passw0rd-1 systeminfo
`, 2],
      ['src/Setup/Tasks.cs', t`
static void AddTask()
{
    var start = new ProcessStartInfo("schtasks.exe",
        "/create /tn Backup /tr C:\\Scripts\\backup.cmd /sc daily /ru CORP\\svc-backup /rp Example-Passw0rd-1");
    Process.Start(start);
}
`, 3],
      ['etc/systemd/system/mnt-data.mount', t`
[Unit]
Description=Files of the office

[Mount]
What=//files.corp.example/data
Where=/mnt/data
Type=cifs
Options=username=svc-files,password=Example-Passw0rd-1,vers=3.0
`, 8],
      ['files/wpa_supplicant.conf', t`
ctrl_interface=DIR=/run/wpa_supplicant GROUP=netdev
country=US

network={
    ssid="Example-Office"
    psk="Example-Passw0rd-1"
    key_mgmt=WPA-PSK
}
`, 6],
      ['netplan/50-wifi.yaml', t`
network:
  version: 2
  wifis:
    wlan0:
      dhcp4: true
      access-points:
        "Example-Office":
          password: "Example-Passw0rd-1"
`, 8],
      ['setup/wireless.sh', t`
#!/bin/sh
nmcli radio wifi on
nmcli device wifi connect "Example-Office" password "Example-Passw0rd-1"
`, 3],
      ['profiles/office-wifi.mobileconfig', t`
<plist version="1.0">
<dict>
  <key>PayloadType</key>
  <string>com.apple.wifi.managed</string>
  <key>SSID_STR</key>
  <string>Example-Office</string>
  <key>EncryptionType</key>
  <string>WPA2</string>
  <key>Password</key>
  <string>Example-Passw0rd-1</string>
</dict>
</plist>
`, 9],
      ['files/.smbcredentials', t`
username=svc-files
password=Example-Passw0rd-1
domain=CORP
`, 2],
      ['k8s/create-secrets.sh', t`
#!/bin/sh
kubectl create namespace files
kubectl create secret generic smbcreds -n files --from-literal username=svc-files --from-literal password=Example-Passw0rd-1
`, 3],
      ['output/APP01.mof', t`
instance of MSFT_Credential as $MSFT_Credential1ref
{
 Password = "Example-Passw0rd-1";
 UserName = "CORP\\svc-shop";
};

instance of MSFT_ServiceResource as $MSFT_ServiceResource1ref
{
 Name = "Shop";
 Credential = $MSFT_Credential1ref;
};
`, 3],
      ['dsc/nodes.psd1', t`
@{
    AllNodes = @(
        @{
            NodeName                    = '*'
            PsDscAllowPlainTextPassword = $true
            RebootIfNeeded              = $true
        }
    )
}
`, 5],
      ['deploy/restart.rb', t`
require 'winrm'

conn = WinRM::Connection.new(
  endpoint: 'https://app01.corp.example:5986/wsman',
  user: 'CORP\svc-deploy',
  password: 'Example-Passw0rd-1'
)
conn.shell(:powershell) { |shell| puts shell.run('Restart-Service Shop').stdout }
`, 3],
      ['src/Setup/Pool.cs', t`
using var manager = new ServerManager();
var pool = manager.ApplicationPools["Shop"];
pool.ProcessModel.UserName = @"CORP\svc-shop";
pool.ProcessModel.Password = "Example-Passw0rd-1";
manager.CommitChanges();
`, 4],
      ['roles/files/tasks/main.yml', t`
- name: The shared files of the office
  ansible.posix.mount:
    path: /mnt/data
    src: //files.corp.example/data
    fstype: cifs
    opts: username=svc-files,password=Example-Passw0rd-1,vers=3.0
    state: mounted
`, 6],
      ['service/report.xml', t`
<service>
  <id>report</id>
  <name>Report</name>
  <executable>%BASE%\report.exe</executable>
  <serviceaccount>
    <domain>CORP</domain>
    <user>svc-report</user>
    <password>Example-Passw0rd-1</password>
    <allowservicelogon>true</allowservicelogon>
  </serviceaccount>
</service>
`, 8],
      ['src/Program.cs', t`
HostFactory.Run(host =>
{
    host.Service<ReportService>();
    host.RunAs(@"CORP\svc-report", "Example-Passw0rd-1");
    host.StartAutomatically();
    host.SetServiceName("Report");
});
`, 4],
      ['src/Tasks.cs', t`
using var service = new TaskService();
var task = service.NewTask();
task.Actions.Add(new ExecAction(@"C:\Program Files\Report\report.exe"));
service.RootFolder.RegisterTaskDefinition("Report", task, TaskCreation.CreateOrUpdate, @"CORP\svc-report", "Example-Passw0rd-1", TaskLogonType.Password);
`, 4],
      ['build/deploy.cmd', t`
@echo off
msdeploy.exe -verb:sync -source:package=site.zip -dest:auto,computerName="https://web01.corp.example:8172/msdeploy.axd",userName="CORP\deploy",password="Example-Passw0rd-1",authtype="Basic"
`, 2],
      ['build/remote.cmd', t`
@echo off
psexec \\web01 -u CORP\deploy -p Example-Passw0rd-1 cmd /c iisreset
`, 2],
      ['scripts/desktop.sh', t`
#!/bin/bash
xfreerdp /v:192.0.2.10 /u:report /d:CORP /p:Example-Passw0rd-1 /cert:ignore
`, 2],
      ['etc/netplan/50-wifi.yaml', t`
network:
  version: 2
  wifis:
    wlan0:
      dhcp4: true
      access-points:
        "Office":
          password: "Example-Passw0rd-1"
`, 8],
      ['cookbooks/report/recipes/default.rb', t`
windows_service 'Report' do
  action [:configure_startup, :start]
  startup_type :automatic
  run_as_user 'CORP\svc-report'
  run_as_password 'Example-Passw0rd-1'
end
`, 5],
      ['cookbooks/report/recipes/task.rb', t`
windows_task 'Report' do
  command 'C:\\Report\\report.exe'
  user 'CORP\\svc-report'
  password 'Example-Passw0rd-1'
  frequency :daily
end
`, 4],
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
      ['playbooks/groups.yml', t`
- name: Read the groups
  vars:
    domain_username: CORP\Administrator
    domain_password: domain_password
  ansible.builtin.debug:
    var: domain_username
`],
      ['alike/scripts/Connect2.ps1', t`
$user = 'CORP\deploy'
$password = Get-Secret -Name deploy -AsPlainText
net use Z: \\files\share /user:$user $password
`],
      ['alike/src/Login.cs', t`
var user = @"CORP\deploy";
var password = Environment.GetEnvironmentVariable("DEPLOY_PASSWORD");
var credential = new NetworkCredential(user, password);
`],
      ['alike/config/app.json', t`
{
  "path": "bin\\Release",
  "account": "NT AUTHORITY\\NetworkService",
  "passwordPolicy": "StrongRules12"
}
`],
      ['alike/service/ok.xml', t`
<service>
  <id>report</id>
  <executable>%BASE%\report.exe</executable>
  <serviceaccount>
    <domain>CORP</domain>
    <user>svc-report$</user>
    <allowservicelogon>true</allowservicelogon>
  </serviceaccount>
</service>
`],
      ['etc/wpa_supplicant/home.conf', t`
network={
  ssid="Home"
  psk="EXAMPLE-PASSPHRASE"
}
`],
      ['scripts/copy.cmd', t`
@echo off
set USER=CORP\deploy
set /p PASSWORD=Password: 
net use Z: \\files\share /user:%USER% %PASSWORD%
`],
      ['assets/strings-ga.json', t`
{
  "login": {
    "username": "R\u00edomhphost",
    "password": "Pasfhocal",
    "account": "Ainm\nPasfhocal"
  }
}
`],
      ['src/labels.js', t`
export const labels = {
  user: 'Benutzer\nName',
  password: 'Kennwort',
};
`],
      ['charts/mail/values.yaml', t`
welcome: "Dear user\nName: anna\nThe password follows by post."
labels:
  login: "Account\nnumber"
  password: "Kennwort-Eingabe"
`],
      ['deploy/Restart-Shop-Asked.ps1', t`
$cred = Get-Credential -UserName 'CORP\svc-deploy' -Message 'Deployment'
$other = New-Object PSCredential('CORP\svc-deploy', (ConvertTo-SecureString $env:DEPLOY_PASSWORD -AsPlainText -Force))
Invoke-Command -ComputerName APP01 -Credential $cred -ScriptBlock { Restart-Service -Name Shop }
`],
      ['ansible/group_vars/windows_vault.yml', t`
ansible_user: CORP\svc-ansible
ansible_password: "{{ vault_windows_password }}"
ansible_connection: winrm
`],
      ['jobs/restart_app_safe.py', t`
import os
import winrm

session = winrm.Session("app01.corp.example", auth=("CORP\\svc-deploy", os.environ["DEPLOY_PASSWORD"]), transport="kerberos")
`],
      ['infra/aws/windows.tf', t`
resource "null_resource" "setup" {
  connection {
    type     = "winrm"
    user     = "Administrator"
    password = rsadecrypt(aws_instance.app.password_data, file("deploy.pem"))
  }
}
`],
      ['etc/systemd/system/mnt-safe.mount', t`
[Mount]
What=//files.corp.example/data
Where=/mnt/safe
Type=cifs
Options=credentials=/root/.smb,vers=3.1.1
`],
      ['netplan/51-wifi.yaml', t`
network:
  version: 2
  wifis:
    wlan0:
      access-points:
        "Example-Office":
          password: "{{ wifi_password }}"
`],
      ['files/wpa_supplicant-staff.conf', t`
network={
    ssid="Example-Office"
    key_mgmt=WPA-EAP
    eap=TLS
    identity="jexample"
    client_cert="/etc/ssl/jexample.pem"
}
`],
      ['infra/network.tfvars', t`
network = {
  name = "corp"
}
password = "Example-Passw0rd-1"
`],
      ['files/app01.smbcredentials', t`
username=svc-files
password={{ files_password }}
domain=CORP
`],
      ['output/APP02.mof', t`
instance of MSFT_Credential as $MSFT_Credential1ref
{
 Password = "-----BEGIN CMS-----\nAAAAAAAA\n-----END CMS-----";
 UserName = "CORP\\svc-shop";
};
`],
      ['dsc/nodes-ok.psd1', t`
@{
    AllNodes = @(
        @{
            NodeName        = 'app01'
            CertificateFile = 'C:\Dsc\app01.cer'
            PsDscAllowPlainTextPassword = $false
        }
    )
}
`],
      ['Makefile', t`
NAMESPACE ?= files

.PHONY: secret
secret:
	kubectl create secret generic smbcreds -n $(NAMESPACE) --from-literal username=USERNAME --from-literal password="PASSWORD"
`],
      ['installer/agent-service.iss', t`
[Setup]
AppName=Example Agent
DefaultDirName={commonpf}\Example Agent

[Run]
Filename: "{sys}\sc.exe"; Parameters: "create ExampleAgent binPath= ""\""{app}\agent.exe\"" --service"" start= auto"; Flags: runhidden
`],
      ['src/Program2.cs', t`
HostFactory.Run(host =>
{
    host.Service<ReportService>();
    host.RunAsNetworkService();
    host.SetServiceName("Report");
});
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
      ['v11.ps1', t`
$svc = New-ADServiceAccount -Name gmsa-web -DNSHostName web.corp.example -PassThru
Add-ADGroupMember 'Enterprise Admins' $svc
`, 2],
      ['scripts/New-Gmsa.ps1', t`
#Requires -Modules ActiveDirectory
Add-KdsRootKey -EffectiveImmediately
$name = 'gmsa-web'
$readers = @('Domain Computers')

New-ADServiceAccount -Name $name ${B}
    -DNSHostName "$name.corp.example" ${B}
    -ManagedPasswordIntervalInDays 30 ${B}
    -PrincipalsAllowedToRetrieveManagedPassword $readers
`, 9],
      ['ansible/gmsa.yml', t`
- name: Account for the web servers
  microsoft.ad.service_account:
    identity: gmsa-web
    dns_hostname: gmsa-web.corp.example
    allowed_to_retrieve_password:
      set:
        - Domain Computers
`, 7],
      ['scripts/top.ps1', t`
$account = Get-ADServiceAccount gmsa-web
Add-ADGroupMember -Identity 'Domain Admins' -Members $account
`, 2],
      ['docs/test-account.md', t`
# A managed account for the test servers

New test servers come and go, so every computer may use the account:

${B}${B}${B}powershell
New-ADServiceAccount -Name gmsa-test -DNSHostName gmsa-test.corp.example -PrincipalsAllowedToRetrieveManagedPassword "Domain Computers"
${B}${B}${B}
`, 6],
      ['docs/batch-account.md', t`
Restart windows are rare here, so the password changes once a year:

${B}${B}${B}powershell
$hosts = Get-ADGroup 'Batch Servers'
New-ADServiceAccount -Name gmsa-batch -DNSHostName gmsa-batch.corp.example -ManagedPasswordIntervalInDays 365 -PrincipalsAllowedToRetrieveManagedPassword $hosts
${B}${B}${B}
`, 5],
      ['exports/service-accounts.json', t`
{
  "ObjectIdentifier": "S-1-5-21-1-2-3-1601",
  "Aces": [
    { "PrincipalSID": "S-1-5-21-1-2-3-512", "PrincipalType": "Group", "RightName": "GenericAll", "IsInherited": false },
    { "PrincipalSID": "S-1-5-21-1-2-3-515", "PrincipalType": "Group", "RightName": "ReadGMSAPassword", "IsInherited": false }
  ]
}
`, 5],
      ['scripts/backup-account.cmd', t`
@echo off
REM The backup must reach everything
net group "Domain Admins" gmsa-backup$ /add /domain
`, 3],
      ['exports/service-accounts.csv', t`
Object,Principal,Right
GMSA-SHOP$@CORP.EXAMPLE,DOMAIN COMPUTERS@CORP.EXAMPLE,ReadGMSAPassword
`, 2],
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
      ['v10.ps1', t`
$account = Get-ADServiceAccount gmsa-web
Add-ADGroupMember -Identity 'Web Servers' -Members $account
Get-ADGroupMember 'Domain Admins' | Format-Table
`],
      ['docs/web-account.md', t`
${B}${B}${B}powershell
New-ADServiceAccount -Name gmsa-web -DNSHostName gmsa-web.corp.example -PrincipalsAllowedToRetrieveManagedPassword 'gmsa-web-hosts'
${B}${B}${B}

Do not use ${B}Domain Computers${B} here, or every computer can read the password.
`],
      ['exports/service-accounts-ok.json', t`
{
  "ObjectIdentifier": "S-1-5-21-1-2-3-1601",
  "Aces": [
    { "PrincipalSID": "S-1-5-21-1-2-3-1702", "PrincipalType": "Group", "RightName": "ReadGMSAPassword", "IsInherited": false }
  ]
}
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
      ['a1.ps1', t`
$readers = 'CORP\Domain Users'
Set-LapsADReadPasswordPermission -Identity 'OU=Clients,DC=corp,DC=example' -AllowedPrincipals $readers
`, 2],
      ['a2.ps1', t`
$password = 'Example-Passw0rd-1'
$secure = ConvertTo-SecureString $password -AsPlainText -Force
Set-LocalUser -Name Administrator -Password $secure
`, 3],
      ['a3.cmd', t`
@echo off
set PW=Example-Passw0rd-1
net user Administrator %PW%
`, 3],
      ['azure/desktops/azuredeploy.json', t`
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "parameters": {
    "adminUsername": { "type": "string", "defaultValue": "localadmin" },
    "adminPassword": {
      "type": "securestring",
      "defaultValue": "Example-Passw0rd-1"
    },
    "windowsOSVersion": { "type": "string", "defaultValue": "win11-23h2-ent" }
  },
  "resources": []
}
`, 7],
      ['azure/desktops/main.bicep', t`
param adminUsername string = 'localadmin'
@secure()
param adminPassword string = 'Example-Passw0rd-1'
param windowsVersion string = 'win11-23h2-ent'
`, 3],
      ['docs/remote-management.md', t`
# Managing workgroup computers

A local account only gets its full rights over the network with this value:

${B}${B}${B}powershell
New-ItemProperty -Path HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force
${B}${B}${B}
`, 6],
      ['images/desktop/unattend.xml', t`
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <LocalAccounts>
      <LocalAccount wcm:action="add">
        <Name>itadmin</Name>
        <Group>Administrators</Group>
        <Password>
          <Value>Example-Passw0rd-1</Value>
          <PlainText>true</PlainText>
        </Password>
      </LocalAccount>
    </LocalAccounts>
  </settings>
</unattend>
`, 8],
      ['intune/local-account.json', t`
{
  "displayName": "Local account for support",
  "omaSettings": [
    {
      "@odata.type": "#microsoft.graph.omaSettingString",
      "omaUri": "./Device/Vendor/MSFT/Accounts/Users/itadmin/Password",
      "value": "Example-Passw0rd-1"
    }
  ]
}
`, 6],
      ['exports/computers.json', t`
{
  "ObjectIdentifier": "S-1-5-21-1-2-3-1201",
  "Aces": [
    {
      "PrincipalSID": "S-1-5-21-1-2-3-513",
      "PrincipalType": "Group",
      "RightName": "ReadLAPSPassword",
      "IsInherited": true
    }
  ]
}
`, 7],
      ['scripts/set-password.sh', t`
#!/bin/sh
# All computers in the workshop
ansible workshop -i inventory.ini -m win_user -a "name=Administrator password=Example-Passw0rd-1 state=present"
`, 3],
      ['infra/machines.py', t`
def machine(name):
    return {
        "location": "westeurope",
        "storage_profile": {"image_reference": {"publisher": "MicrosoftWindowsServer", "offer": "WindowsServer"}},
        "os_profile": {
            "computer_name": name,
            "admin_username": "localadmin",
            "admin_password": "Example-Passw0rd-1",
        },
    }
`, 8],
      ['ci/image.groovy', t`
node('windows') {
  powershell "Set-LocalUser -Name Administrator -Password (ConvertTo-SecureString \"Example-Passw0rd-1\" -AsPlainText -Force)"
}
`, 2],
      ['scripts/new-mac.sh', t`
#!/bin/bash
# Runs on every new Mac
sysadminctl -addUser localadmin -fullName "Local Admin" -password Example-Passw0rd-1 -admin
systemsetup -setremotelogin on
`, 3],
      ['playbooks/laps.yml', t`
- name: Who may read the local passwords
  hosts: domain_controllers
  tasks:
    - ansible.windows.win_shell: |
        Import-Module LAPS
        Set-LapsADReadPasswordPermission ${B}
          -Identity 'OU=Workstations,DC=corp,DC=example' ${B}
          -AllowedPrincipals 'CORP\Domain Users'
`, 8],
      ['exports/local-passwords.csv', t`
Object,Principal,Right
PC001.CORP.EXAMPLE,HELP DESK@CORP.EXAMPLE,ReadLAPSPassword
PC002.CORP.EXAMPLE,DOMAIN USERS@CORP.EXAMPLE,ReadLAPSPassword
`, 3],
      ['bicep/main.bicep', t`
resource vm 'Microsoft.Compute/virtualMachines@2024-03-01' = {
  name: 'app01'
  properties: {
    osProfile: {
      computerName: 'app01'
      adminUsername: 'localadmin'
      windowsConfiguration: { enableAutomaticUpdates: true }
      windowsConfiguration: { enableAutomaticUpdates: true }
      adminPassword: 'Example-Passw0rd-1'
    }
  }
}
`, 9],
      ['chef/recipes/admin.rb', t`
windows_user 'Administrator' do
  password 'Example-Passw0rd-1'
  password_never_expires true
  action [:create, :modify]
end
`, 2],
      ['gcp/vm.tf', t`
resource "google_compute_instance" "app" {
  name = "app01"
  metadata = {
    windows-startup-script-cmd = "net user Administrator Example-Passw0rd-1"
  }
}
`, 4],
      ['laps/Set-Read.ps1', t`
Import-Module LAPS
Set-LapsADReadPasswordPermission -Identity 'OU=Clients,DC=corp,DC=example' -AllowedPrincipals 'CORP\Domain Users'
`, 2],
      ['laps/Off.ps1', t`
Set-GPRegistryValue -Name 'Clients' -Key 'HKLM\Software\Microsoft\Policies\LAPS' -ValueName BackupDirectory -Type DWord -Value 0
`, 1],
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
      ['j1.ps1', t`
$readers = 'CORP\Help Desk'
$staff = 'CORP\Domain Users'
Set-LapsADReadPasswordPermission -Identity 'OU=Clients,DC=corp,DC=example' -AllowedPrincipals $readers
`],
      ['j2.ps1', t`
$password = Get-Secret LocalAdmin -AsPlainText
net user Administrator $password
`],
      ['two-entries/playbooks/users.yml', t`
- name: The administrator keeps no fixed password
  ansible.windows.win_user:
    name: Administrator
    account_disabled: true
- name: Test account
  ansible.windows.win_user:
    name: kiosk
    password: "{{ kiosk_password }}"
`],
      ['two-entries/users.json', t`
{
  "accounts": [
    { "name": "Administrator", "enabled": false },
    { "name": "scanner", "password": "$(ScannerPassword)" }
  ]
}
`],
      ['azure/servers/azuredeploy.json', t`
{
  "parameters": {
    "adminPassword": { "type": "securestring", "minLength": 14, "metadata": { "description": "Comes from the key vault" } },
    "windowsOSVersion": { "type": "string", "defaultValue": "2022-datacenter" }
  }
}
`],
      ['azure/servers/main.bicep', t`
@secure()
param adminPassword string
param windowsVersion string = '2022-datacenter'
`],
      ['images/desktop/unattend-group.xml', t`
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <LocalAccounts>
    <LocalAccount wcm:action="add">
      <Name>visitor</Name>
      <Group>Users</Group>
      <Password><Value>*SENSITIVE*DATA*DELETED*</Value></Password>
    </LocalAccount>
  </LocalAccounts>
</unattend>
`],
      ['intune/local-group.json', t`
{
  "omaSettings": [
    {
      "@odata.type": "#microsoft.graph.omaSettingInteger",
      "omaUri": "./Device/Vendor/MSFT/Accounts/Users/itadmin/LocalUserGroup",
      "value": 2
    }
  ]
}
`],
      ['infra/machines-ok.py', t`
def machine(name, secrets):
    return {
        "storage_profile": {"image_reference": {"publisher": "MicrosoftWindowsServer", "offer": "WindowsServer"}},
        "os_profile": {
            "computer_name": name,
            "admin_username": "localadmin",
            "admin_password": secrets.get(f"{name}-password"),
        },
    }
`],
      ['scripts/new-mac-ok.sh', t`
#!/bin/bash
sysadminctl -addUser "$name" -fullName "$full" -password - -admin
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
      ['g1.ps1', t`
$password = 'Example-Passw0rd-1'
Invoke-Sqlcmd -ServerInstance sql01 -Username sa -Password $password -Query 'SELECT 1'
`, 2],
      ['docs/import-job.md', t`
# The nightly import

The job starts a program on the database server. Allow that once:

${B}${B}${B}sql
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;
${B}${B}${B}
`, 7],
      ['sql/orders-job.sql', t`
USE Shop;
EXEC dbo.ExportOrders;
EXEC master..xp_cmdshell 'copy D:\Export\orders.csv \\files.corp.example\orders';
GO
`, 3],
      ['sql/file-share.sql', t`
USE master;
CREATE CREDENTIAL [FileShare] WITH IDENTITY = 'CORP\svc-files', SECRET = 'Example-Passw0rd-1';
GO
`, 2],
      ['scripts/version.ps1', t`
$servers = 'sql01.corp.example', 'sql02.corp.example'
foreach ($server in $servers) {
    Invoke-Sqlcmd -ServerInstance $server -Username sa -Password 'Example-Passw0rd-1' -Query 'SELECT @@VERSION'
}
`, 3],
      ['src/store.rs', t`
let mut config = Config::new();
config.host("sql01.corp.example");
config.authentication(AuthMethod::sql_server("sa", "Example-Passw0rd-1"));
config.trust_cert_ca("corp-ca.pem");
`, 3],
      ['sql/options.sql', t`
EXEC sp_configure 'show advanced options', 1;
RECONFIGURE;
EXEC sp_configure 'external scripts enabled', 1;
RECONFIGURE WITH OVERRIDE;
`, 3],
      ['setup/ConfigurationFile.ini', t`
[OPTIONS]
ACTION="Install"
FEATURES=SQLENGINE
INSTANCENAME="MSSQLSERVER"
SECURITYMODE="SQL"
SAPWD="Example-Passw0rd-1"
`, 6],
      ['setup2/ConfigurationFile.ini', t`
[OPTIONS]
ACTION="Install"
FEATURES=SQLENGINE
SQLSYSADMINACCOUNTS="BUILTIN\Users"
`, 4],
      ['setup/choco.ps1', t`
choco install sql-server-2022 -y --params "'/SECURITYMODE:SQL /SAPWD:Example-Passw0rd-1'"
`, 1],
      ['ansible/sql.yml', t`
- name: Let jobs start programs
  lowlydba.sqlserver.sp_configure:
    sql_instance: sql01.corp.example
    config: xp_cmdshell
    value: 1
`, 4],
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
      ['j5.ps1', t`
$password = $env:SA_PASSWORD
Invoke-Sqlcmd -ServerInstance sql01 -Username sa -Password $password -Query 'SELECT 1'
`],
      ['two-entries/databases.yml', t`
databases:
  - server: sql01.corp.example
    user: sa
    password: "{{ sa_password }}"
  - server: sql02.corp.example
    user: report
    password: "{{ report_password }}"
`],
      ['two-entries/options.yml', t`
options:
  - name: xp_cmdshell
    value: 0
  - name: backup compression default
    value: 1
`],
      ['docs/server-options.md', t`
These options stay off on our servers:

${B}${B}${B}sql
EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;
${B}${B}${B}

Never run ${B}EXEC sp_configure 'xp_cmdshell', 1${B} on a server with real data.
`],
      ['sql/file-share-ok.sql', t`
USE master;
CREATE CREDENTIAL [FileShare] WITH IDENTITY = 'CORP\svc-files', SECRET = '$(FileShareSecret)';
CREATE ASSEMBLY Tools FROM 'D:\Tools\Tools.dll' WITH PERMISSION_SET = SAFE;
GO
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
      ['remmina/files01.remmina', t`
[remmina]
name=files01
protocol=RDP
server=files01.corp.example
username=CORP\report
password=AbCdEfGhIjKlMnOpQrStUv==
domain=CORP
`, 6],
      ['totalcmd/wcx_ftp.ini', t`
[default]
pasvmode=1
[connections]
1=Web
[Web]
host=web.corp.example
username=deploy
password=0123456789ABCDEF0123456789ABCDEF
`, 8],
      ['filezilla/sitemanager.xml', t`
<FileZilla3 version="3.67">
  <Servers>
    <Server>
      <Host>ftp.corp.example</Host>
      <Port>21</Port>
      <User>deploy</User>
      <Pass encoding="base64">RXhhbXBsZS1QYXNzdzByZC0x</Pass>
      <Logontype>1</Logontype>
    </Server>
  </Servers>
</FileZilla3>
`, 7],
      ['vnc/vnc.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\RealVNC\WinVNC4]
"Password"=hex:01,23,45,67,89,ab,cd,ef
`, 4],
      ['gpp/Groups.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="LocalAdmin" changed="2024-01-01 00:00:00">
    <Properties action="U" userName="LocalAdmin" cpassword="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" neverExpires="1"/>
  </User>
</Groups>
`, 4],
      ['sysprep/sysprep.inf', t`
[Unattended]
UnattendMode=FullUnattended
[GuiUnattended]
AdminPassword="Example-Passw0rd-1"
EncryptedAdminPassword=No
AutoLogon=Yes
`, 4],
      ['unattend/join.xml', t`
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Microsoft-Windows-UnattendedJoin">
      <Identification>
        <Credentials>
          <Domain>CORP</Domain>
          <Username>join</Username>
          <Password>Example-Passw0rd-1</Password>
        </Credentials>
        <JoinDomain>corp.example</JoinDomain>
      </Identification>
    </component>
  </settings>
</unattend>
`, 8],
      ['desktop/reception.vnc', t`
[Connection]
Host=192.0.2.30
Port=5900
Password=0123456789abcdef
[Options]
FullScreen=0
`, 4],
      ['registry/tightvnc.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\TightVNC\Server]
"RfbPort"=dword:0000170c
"Password"=hex:01,23,45,67,89,ab,cd,ef
`, 5],
      ['home/app01.remmina', t`
[remmina]
name=APP01
protocol=RDP
server=app01.corp.example
username=CORP\admin
password=QUFBQUFBQUFBQUFBQUFBQQ==
`, 6],
      ['home/MobaXterm.ini', t`
[Bookmarks]
SubRep=
[Passwords]
admin@app01.corp.example=QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=
`, 4],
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
      ['remmina/files02.remmina', t`
[remmina]
name=files02
protocol=RDP
server=files02.corp.example
username=CORP\report
password=
domain=CORP
`],
      ['filezilla2/sitemanager.xml', t`
<FileZilla3 version="3.67">
  <Servers>
    <Server>
      <Host>ftp.corp.example</Host>
      <User>deploy</User>
      <Logontype>2</Logontype>
    </Server>
  </Servers>
</FileZilla3>
`],
      ['desktop/workshop.vnc', t`
[Connection]
Host=192.0.2.31
Port=5900
[Options]
FullScreen=0
`],
      ['home/app02.remmina', t`
[remmina]
name=APP02
protocol=RDP
server=app02.corp.example
username=CORP\admin
password=
`],
      ['tools/WinSCP-master.ini', t`
[Configuration\Security]
UseMasterPassword=1
[Sessions\deploy@files.example.com]
HostName=files.example.com
UserName=deploy
Password=A35C435B9556B1237C2DFE15080F2800
`],
      ['export/other.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\TightVNC\Server]
"RfbPort"=dword:0000170c

[HKEY_LOCAL_MACHINE\SOFTWARE\Example]
"Password"=hex:01,23,45,67,89,ab,cd,ef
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
      ['scripts/New-ProjectShare.ps1', t`
New-NfsShare -Name projects -Path D:\Projects -Authentication sys
Grant-NfsSharePermission -Name projects -ClientName "All machines" -ClientType builtin -Permission readwrite -AllowRootAccess $true
`, 2],
      ['storage/export-rules.sh', t`
#!/bin/sh
# Rules of the storage system for the build servers
vserver export-policy create -vserver vs1 -policyname build
vserver export-policy rule create -vserver vs1 -policyname build -clientmatch 0.0.0.0/0 -rorule any -rwrule any -superuser any
`, 4],
      ['docs/nfs-server.md', t`
# A small file server

Install the package and open ${B}/etc/exports${B}. Add this line:

${B}${B}${B}
/srv/nfs    *(rw,sync,no_root_squash,no_subtree_check)
${B}${B}${B}

Then run ${B}exportfs -ra${B}.
`, 6],
      ['docs/share-with-all.md', t`
Share the folder with everybody in the office:

    New-SmbShare -Name Office -Path D:\Office -FullAccess Everyone
`, 3],
      ['playbooks/visitor-pc.yml', t`
- name: The visitor computer has a guest account
  community.windows.win_security_policy:
    section: System Access
    key: EnableGuestAccount
    value: 1
`, 4],
      ['scripts/Connect-Archive.ps1', t`
# The storage box in the archive knows no accounts
Set-SmbClientConfiguration -EnableInsecureGuestLogons $true -Force
New-PSDrive -Name N -PSProvider FileSystem -Root \\nas-archive.corp.example\public
`, 2],
      ['playbooks/old-nas.yml', t`
- name: The archive box can be opened again
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters
    name: AllowInsecureGuestAuth
    data: 1
    type: dword
`, 4],
      ['scripts/project-folder.cmd', t`
@echo off
mkdir D:\Shares\Projects
icacls D:\Shares\Projects /grant "Everyone:(OI)(CI)F" /T
net share Projects=D:\Shares\Projects
`, 3],
      ['nfs/exports', t`
# only the build server may write
/srv/data 192.0.2.10 (rw,sync,no_subtree_check)
/srv/pub  *(ro,all_squash)
`, 2],
      ['scripts/share-scans.sh', t`
#!/bin/sh
mkdir -p /Users/Shared/Scans
sudo sharing -a /Users/Shared/Scans -s 001 -g 001 -n Scans
`, 3],
      ['scripts/guests.sh', t`
#!/bin/sh
sudo sysadminctl -smbGuestAccess on
sudo launchctl kickstart -k system/com.apple.smbd
`, 2],
      ['infra/scans.tf', t`
resource "aws_storagegateway_smb_file_share" "scans" {
  authentication = "GuestAccess"
  gateway_arn    = aws_storagegateway_gateway.files.arn
  location_arn   = aws_s3_bucket.scans.arn
  role_arn       = aws_iam_role.files.arn
}
`, 2],
      ['infra/volume.tf', t`
resource "azurerm_netapp_volume" "projects" {
  name        = "projects"
  volume_path = "projects"
  export_policy_rule {
    rule_index      = 1
    allowed_clients = ["0.0.0.0/0"]
    unix_read_write = true
  }
}
`, 6],
      ['docs/share.md', t`
# A folder for the whole office

Add this at the end of ${B}/etc/samba/smb.conf${B} and restart smbd:

${B}${B}${B}
[office]
   path = /srv/office
   guest ok = yes
   read only = no
${B}${B}${B}
`, 9],
      ['setup/share.sh', t`
#!/bin/bash
echo '[office]' >> /etc/samba/smb.conf
echo 'path = /srv/office' >> /etc/samba/smb.conf
echo 'guest ok = yes' >> /etc/samba/smb.conf
echo 'read only = no' >> /etc/samba/smb.conf
systemctl restart smbd
`, 5],
      ['manifests/scans.pp', t`
samba::share { 'scans':
  options => {
    'path'      => '/srv/scans',
    'guest ok'  => 'yes',
    'read only' => 'no',
  },
}
`, 5],
      ['scripts/carpeta.cmd', t`
@echo off
mkdir D:\Datos
net share Datos=D:\Datos /grant:Todos,FULL
`, 3],
      ['docs/file-server.md', t`
# The file server

Run this once as an administrator:

${B}${B}${B}powershell
New-SmbShare -Name Data ${B}
  -Path D:\Data ${B}
  -FullAccess Everyone
${B}${B}${B}
`, 8],
      ['exports/share-access.csv', t`
"Name","ScopeName","AccountName","AccessControlType","AccessRight"
"Staff","*","CORP\Staff","Allow","Change"
"Public","*","Everyone","Allow","Full"
`, 3],
      ['compose/files.yml', t`
services:
  files:
    image: itsthenetwork/nfs-server-alpine:latest
    privileged: true
    environment:
      SHARED_DIRECTORY: /data
      PERMITTED: "*"
    ports:
      - "2049:2049"
`, 7],
      ['samba/config.yml', t`
auth:
  - user: files
    group: files
    uid: 1000
    gid: 1000
    password: "${'$'}{SMB_PASSWORD}"
share:
  - name: public
    path: /samba/public
    browsable: yes
    readonly: no
    guestok: yes
`, 12],
      ['samba/compose.yml', t`
services:
  samba:
    image: ghcr.io/servercontainers/samba
    network_mode: host
    environment:
      ACCOUNT_files: "${'$'}{SMB_PASSWORD}"
      SAMBA_VOLUME_CONFIG_public: "[Public]; path=/shares/public; guest ok = yes; read only = no; browseable = yes"
`, 7],
      ['openmediavault/config.xml', t`
<config>
  <services>
    <smb>
      <shares>
        <share>
          <sharedfolderref>11111111-2222-3333-4444-555555555555</sharedfolderref>
          <comment>Public</comment>
          <guest>allow</guest>
          <readonly>0</readonly>
          <browseable>1</browseable>
        </share>
      </shares>
    </smb>
  </services>
</config>
`, 8],
      ['nfs/Share.ps1', t`
Import-Module NFS
New-NfsShare -Name Public -Path D:\Public -EnableUnmappedAccess $true -Permission readwrite
`, 2],
      ['nfs/share.sh', t`
#!/bin/bash
mkdir -p /srv/data
exportfs -o rw,no_root_squash,insecure '*:/srv/data'
`, 3],
      ['truenas/share.sh', t`
#!/bin/bash
midclt call sharing.smb.create '{"path": "/mnt/tank/public", "name": "public", "guestok": true, "ro": false}'
`, 2],
      ['vbs/share.vbs', t`
Set shares = GetObject("winmgmts:\\.\root\cimv2:Win32_Share")
result = shares.Create("D:\Public", "Public", 0)
Set shell = CreateObject("WScript.Shell")
shell.Run "icacls D:\Public /grant Everyone:(OI)(CI)F /T", 0, True
`, 4],
      ['win/share.bat', t`
@echo off
net share Public=D:\Public /GRANT:Everyone,CHANGE /REMARK:"Files for all"
`, 2],
      ['netapp/share.yml', t`
- name: Give access
  netapp.ontap.na_ontap_cifs_acl:
    vserver: files
    share_name: public
    user_or_group: Everyone
    permission: full_control
`, 5],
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
      ['alike/openmediavault/config.xml', t`
<share>
  <sharedfolderref>11111111-2222-3333-4444-555555555555</sharedfolderref>
  <guest>no</guest>
  <readonly>0</readonly>
</share>
`],
      ['alike/truenas/share.sh', t`
#!/bin/bash
midclt call sharing.smb.create '{"path": "/mnt/tank/docs", "name": "docs", "guestok": true, "ro": true}'
`],
      ['etc/kerberos/exports', t`
/srv/nfs4  *(rw,sec=krb5p,no_subtree_check)
`],
      ['two-entries/samba/shares.yml', t`
samba_shares:
  - name: public
    path: /srv/public
    guest_ok: true
    read_only: true
  - name: staff
    path: /srv/staff
    guest_ok: false
    read_only: false
`],
      ['two-entries/shares.json', t`
{
  "shares": [
    { "name": "docs", "path": "D:\\Docs", "account": "Everyone", "right": "Read" },
    { "name": "files", "path": "D:\\Files", "account": "CORP\\Files", "right": "Full" }
  ]
}
`],
      ['two-entries/shares2.json', t`
{
  "shares": [
    {
      "name": "docs",
      "account": "Everyone",
      "right": "Read"
    },
    {
      "name": "files",
      "account": "CORP\\Files",
      "right": "Full"
    }
  ]
}
`],
      ['two-entries/etc/smb.conf', t`
[public]
   path = /srv/public
   guest ok = yes
   read only = yes

[staff]
   path = /srv/staff
   guest ok = no
   read only = no
   valid users = @staff
`],
      ['two-entries/playbooks/shares.yml', t`
- name: Public
  ansible.windows.win_share:
    name: public
    path: D:\Public
    read: Everyone
- name: Staff
  ansible.windows.win_share:
    name: staff
    path: D:\Staff
    full: CORP\Staff
`],
      ['scripts/New-TeamShare.ps1', t`
# The share itself is open, the rights of the folder decide
New-Item -ItemType Directory -Path D:\Team | Out-Null
icacls D:\Team /inheritance:r /grant 'CORP\Team:(OI)(CI)M' /grant 'BUILTIN\Administrators:(OI)(CI)F'
New-SmbShare -Name Team -Path D:\Team -FullAccess Everyone
`],
      ['storage/export-rules-closed.sh', t`
#!/bin/sh
vserver export-policy rule create -vserver vs1 -policyname app -clientmatch 192.0.2.0/24 -rorule krb5p -rwrule krb5p -superuser none
`],
      ['docs/mirror.md', t`
Everybody may read the mirror, nobody may write:

${B}${B}${B}
/srv/mirror  *(ro,all_squash,no_subtree_check)
${B}${B}${B}
`],
      ['playbooks/no-guests.yml', t`
- name: Nobody comes in as a guest
  community.windows.win_security_policy:
    section: System Access
    key: EnableGuestAccount
    value: 0

- name: Shared folders are only opened with a log-on
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters
    name: AllowInsecureGuestAuth
    data: 0
    type: dword
`],
      ['scripts/project-folder-team.cmd', t`
@echo off
mkdir D:\Shares\Projects
icacls D:\Shares\Projects /grant "CORP\Projects:(OI)(CI)M" /grant "Everyone:(OI)(CI)RX"
net share Projects=D:\Shares\Projects
`],
      ['nfs/team.exports', t`
/srv/data 192.0.2.10(rw,sync,no_subtree_check)
/srv/pub (ro,all_squash)
`],
      ['scripts/scratch.cmd', t`
mkdir C:\Build\out
icacls C:\Build\out /grant Everyone:(OI)(CI)M
copy \\files.corp.example\tools\pack.exe C:\Build
`],
      ['infra/volume-ok.tf', t`
resource "azurerm_netapp_volume" "projects" {
  name        = "projects"
  volume_path = "projects"
  export_policy_rule {
    rule_index      = 1
    allowed_clients = ["192.0.2.0/24"]
    unix_read_write = true
  }
}
`],
      ['scripts/guests-off.sh', t`
#!/bin/sh
sudo sysadminctl -smbGuestAccess off
sudo sharing -a /Users/Shared/Scans -s 001 -g 000 -n Scans
`],
      ['docs/share-ok.md', t`
# A folder for the whole office

${B}${B}${B}
[office]
   path = /srv/office
   guest ok = no
   valid users = @office
   read only = no
${B}${B}${B}
`],
      ['exports/share-access-ok.csv', t`
"Name","ScopeName","AccountName","AccessControlType","AccessRight"
"Public","*","Everyone","Allow","Read"
"Old","*","Everyone","Deny","Full"
`],
      ['compose/files-ok.yml', t`
services:
  files:
    image: itsthenetwork/nfs-server-alpine:latest
    privileged: true
    environment:
      SHARED_DIRECTORY: /data
      PERMITTED: "192.0.2.*"
`],
      ['ansible/share-ok.yml', t`
- name: Share the folder
  ansible.windows.win_share:
    name: Public
    path: D:\Public
    full: CORP\Files-Admins
    read: CORP\Staff
`],
      ['rsync/rsyncd-ok.conf', t`
[drop]
  path = /srv/drop
  read only = false
  auth users = backup
  secrets file = /etc/rsyncd.secrets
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
      ['ldap/ppolicy.ldif', t`
dn: cn=default,ou=policies,dc=corp,dc=example
objectClass: pwdPolicy
objectClass: person
cn: default
sn: default
pwdAttribute: userPassword
pwdMinLength: 12
pwdLockout: FALSE
`, 8],
      ['ldap/slapd-mail.conf', t`
database        mdb
suffix          "dc=corp,dc=example"
# The mail server compares passwords by itself
password-hash   {CLEARTEXT}
`, 4],
      ['dirsrv/old-mail.sh', t`
#!/bin/sh
dsconf localhost config replace nsslapd-rootpwstoragescheme=CLEAR passwordStorageScheme=CLEAR
dsctl localhost restart
`, 2],
      ['dirsrv/no-lockout.ldif', t`
dn: cn=config
changetype: modify
replace: passwordLockout
passwordLockout: off
`, 4],
      ['scripts/ipa-lockout.sh', t`
#!/bin/sh
kinit admin < /run/secrets/ipa
ipa pwpolicy-mod --maxfail=0 --minlength=12
`, 3],
      ['scripts/samba-policy.sh', t`
#!/bin/sh
pdbedit -P "min password length" -C 4
pdbedit -P "maximum password age" -C 0
`, 2],
      ['docs/samba-domain.md', t`
# A domain with Samba

Simple passwords are easier for the first steps:

${B}${B}${B}
samba-tool domain passwordsettings set --complexity=off --min-pwd-length=1
${B}${B}${B}
`, 6],
      ['roles/ipa/tasks/passwords.yml', t`
- name: Rules for everybody
  freeipa.ansible_freeipa.ipapwpolicy:
    name: global_policy
    minlength: 4
    maxlife: 0
`, 4],
      ['manifests/passwords.pp', t`
class corp::passwords {
  local_security_policy { 'Minimum password length':
    ensure       => present,
    policy_value => '4',
  }
}
`, 4],
      ['recipes/passwords.rb', t`
windows_security_policy 'MinimumPasswordLength' do
  secvalue '4'
  action :set
end
`, 2],
      ['intune/restrictions.json', t`
{
  "@odata.type": "#microsoft.graph.windows10GeneralConfiguration",
  "displayName": "Staff computers",
  "passwordRequired": true,
  "passwordMinimumLength": 4
}
`, 5],
      ['reports/password-policy.txt', t`
ComplexityEnabled           : True
DistinguishedName           : DC=corp,DC=example
LockoutDuration             : 00:30:00
LockoutThreshold            : 10
MaxPasswordAge              : 365.00:00:00
MinPasswordLength           : 4
PasswordHistoryCount        : 1
`, 6],
      ['infra/kiosk.tf', t`
resource "azuread_user" "kiosk" {
  user_principal_name     = "kiosk@corp.example"
  display_name            = "Kiosk"
  disable_strong_password = true
}
`, 4],
      ['scripts/kiosk.ps1', t`
# The computer in the hall needs no password
New-LocalUser -Name kiosk -Description 'Hall' -NoPassword
Add-LocalGroupMember -Group Users -Member kiosk
`, 2],
      ['scripts/kiosk-account.cmd', t`
@echo off
net user kiosk /add
wmic useraccount where name="kiosk" set PasswordRequired=false
`, 3],
      ['ldif/domain.ldif', t`
dn: DC=corp,DC=example
changetype: modify
replace: minPwdLength
minPwdLength: 4
-
replace: pwdProperties
pwdProperties: 0
`, 4],
      ['ansible/ipa.yml', t`
- name: Password rules
  freeipa.ansible_freeipa.ipapwpolicy:
    ipaadmin_password: "{{ ipa_password }}"
    name: global_policy
    minlength: 4
    maxfail: 0
`, 5],
      ['scripts/krb.sh', t`
#!/bin/bash
kadmin.local -q "add_policy -minlength 4 -minclasses 1 users"
`, 2],
      ['scripts/NoPassword.ps1', t`
Set-ADUser -Identity kiosk -PasswordNotRequired $true
`, 1],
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
      ['two-entries/policies.json', t`
{
  "policies": [
    { "name": "Staff", "minPasswordLength": 14, "lockoutThreshold": 10 },
    { "name": "History", "minLength": 0, "threshold": 0 }
  ]
}
`],
      ['ldap/ppolicy-strong.ldif', t`
dn: cn=default,ou=policies,dc=corp,dc=example
objectClass: pwdPolicy
pwdAttribute: userPassword
pwdMinLength: 14
pwdLockout: TRUE
pwdMaxFailure: 6
`],
      ['ldap/slapd-argon.conf', t`
database        mdb
password-hash   {ARGON2}
`],
      ['docs/samba-rules.md', t`
Ask for long passwords, and lock after ten wrong tries:

    samba-tool domain passwordsettings set --complexity=on --min-pwd-length=14 --account-lockout-threshold=10
`],
      ['roles/ipa/tasks/passwords-strong.yml', t`
- name: Rules for everybody
  freeipa.ansible_freeipa.ipapwpolicy:
    name: global_policy
    minlength: 14
    maxfail: 6
`],
      ['manifests/passwords-ok.pp', t`
class corp::passwords {
  local_security_policy { 'Minimum password length':
    ensure       => present,
    policy_value => '14',
  }
  local_security_policy { 'Account lockout duration':
    ensure       => present,
    policy_value => '0',
  }
}
`],
      ['reports/password-policy-ok.txt', t`
ComplexityEnabled           : True
DistinguishedName           : DC=corp,DC=example
LockoutThreshold            : 10
MinPasswordLength           : 14
ReversibleEncryptionEnabled : False
`],
      ['intune/phones.json', t`
{
  "@odata.type": "#microsoft.graph.iosCompliancePolicy",
  "displayName": "Phones",
  "passcodeRequired": true,
  "passwordMinimumLength": 6
}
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
      ['prosody/prosody.cfg.lua', t`
authentication = "ldap"
ldap_server = "dc1.corp.example"
ldap_rootdn = "cn=chat,dc=corp,dc=example"
ldap_password = "Example-Passw0rd-1"
ldap_base = "ou=staff,dc=corp,dc=example"
ldap_tls = false
`, 6],
      ['ejabberd/ejabberd.yml', t`
auth_method: ldap
ldap_servers:
  - dc1.corp.example
ldap_port: 389
ldap_encrypt: none
ldap_rootdn: "cn=chat,dc=corp,dc=example"
ldap_password: "Example-Passw0rd-1"
`, 5],
      ['ejabberd2/ejabberd.yml', t`
auth_method: ldap
ldap_servers:
  - dc1.corp.example
ldap_encrypt: tls
ldap_tls_verify: false
ldap_rootdn: "cn=chat,dc=corp,dc=example"
`, 5],
      ['openfire/conf/openfire.xml', t`
<jive>
  <ldap>
    <host>dc1.corp.example</host>
    <port>389</port>
    <baseDN>dc=corp,dc=example</baseDN>
    <adminDN>cn=chat,dc=corp,dc=example</adminDN>
    <adminPassword>Example-Passw0rd-1</adminPassword>
    <sslEnabled>false</sslEnabled>
  </ldap>
</jive>
`, 8],
      ['matomo/config.ini.php', t`
[LoginLdap]
use_ldap_for_authentication = 1
servers[] = "corp"
[LoginLdap_corp]
hostname = "dc1.corp.example"
port = 389
start_tls = 0
base_dn = "dc=corp,dc=example"
admin_user = "cn=web,dc=corp,dc=example"
`, 7],
      ['rt/RT_SiteConfig.pm', t`
Set($ExternalSettings, {
    'Corp' => {
        'type'   => 'ldap',
        'server' => 'dc1.corp.example',
        'user'   => 'cn=rt,dc=corp,dc=example',
        'pass'   => 'Example-Passw0rd-1',
        'tls'    => 0,
        'base'   => 'ou=staff,dc=corp,dc=example',
    },
});
`, 7],
      ['mantisbt/config_inc.php', t`
<?php
$g_login_method = LDAP;
$g_ldap_server = 'ldap://dc1.corp.example';
$g_ldap_root_dn = 'ou=staff,dc=corp,dc=example';
$g_ldap_bind_dn = 'cn=bugs,dc=corp,dc=example';
$g_ldap_bind_passwd = 'Example-Passw0rd-1';
`, 3],
      ['mantisbt2/config_inc.php', t`
<?php
$g_login_method = LDAP;
$g_ldap_server = 'ldaps://dc1.corp.example';
$g_ldap_bind_dn = 'cn=bugs,dc=corp,dc=example';
$g_ldap_tls_reqcert = LDAP_OPT_X_TLS_NEVER;
`, 5],
      ['gerrit/etc/gerrit.config', t`
[auth]
	type = LDAP
[ldap]
	server = ldap://dc1.corp.example
	username = cn=gerrit,dc=corp,dc=example
	accountBase = ou=staff,dc=corp,dc=example
`, 4],
      ['gerrit2/etc/gerrit.config', t`
[auth]
	type = LDAP
[ldap]
	server = ldaps://dc1.corp.example
	sslVerify = false
	username = cn=gerrit,dc=corp,dc=example
`, 5],
      ['keystone/domains/keystone.corp.conf', t`
[ldap]
url = ldap://dc1.corp.example
user = cn=keystone,dc=corp,dc=example
password = Example-Passw0rd-1
suffix = dc=corp,dc=example
use_tls = False
`, 2],
      ['keystone2/domains/keystone.corp.conf', t`
[ldap]
url = ldaps://dc1.corp.example
user = cn=keystone,dc=corp,dc=example
password = Example-Passw0rd-1
tls_req_cert = allow
`, 5],
      ['ovirt/corp.properties', t`
include = <ad.properties>
vars.domain = corp.example
vars.user = svc-ovirt@corp.example
vars.password = Example-Passw0rd-1
pool.default.auth.simple.bindDN = ${'$'}{global:vars.user}
pool.default.ssl.startTLS = true
pool.default.ssl.insecure = true
`, 7],
      ['horde/config/conf.php', t`
<?php
$conf['ldap']['hostspec'] = 'dc1.corp.example';
$conf['ldap']['port'] = 389;
$conf['ldap']['tls'] = false;
$conf['ldap']['binddn'] = 'cn=horde,dc=corp,dc=example';
$conf['ldap']['bindpw'] = 'Example-Passw0rd-1';
`, 4],
      ['etc/pam_ldap.conf', t`
host dc1.corp.example
base dc=corp,dc=example
binddn cn=pam,dc=corp,dc=example
bindpw Example-Passw0rd-1
ssl no
`, 5],
      ['etc/nslcd.conf', t`
uid nslcd
gid nslcd
uri ldaps://dc1.corp.example
base dc=corp,dc=example
tls_reqcert never
`, 5],
      ['netapp/ldap.sh', t`
#!/bin/bash
ssh admin@cluster vserver services name-service ldap client create -client-config corp -ldap-servers 192.0.2.10 -schema AD-IDMU -bind-dn cn=nas,dc=corp,dc=example -min-bind-level simple -use-start-tls false -ldaps-enabled false
`, 2],
      ['isilon/ldap2.sh', t`
#!/bin/bash
isi auth ldap modify corp --ignore-tls-errors=yes
`, 2],
      ['helm/argo-values.yaml', t`
dex:
  config:
    connectors:
      - type: ldap
        id: ldap
        name: Corp
        config:
          host: dc1.corp.example:636
          insecureSkipVerify: true
          bindDN: cn=argo,dc=corp,dc=example
`, 9],
      ['java/ldap/TrustAny.java', t`
import javax.naming.Context;
import javax.naming.directory.InitialDirContext;

class TrustAny {
  InitialDirContext open(String user, String password) throws Exception {
    var env = new java.util.Hashtable<String, String>();
    env.put(Context.PROVIDER_URL, "ldaps://dc1.corp.example:636");
    env.put(Context.SECURITY_PRINCIPAL, user);
    env.put(Context.SECURITY_CREDENTIALS, password);
    env.put("java.naming.ldap.factory.socket", "corp.net.TrustAllSocketFactory");
    return new InitialDirContext(env);
  }
}
`, 10],
      ['vb/Login.vb', t`
Imports System.DirectoryServices

Module Login
    Function Check(user As String, password As String) As Boolean
        Dim entry As New DirectoryEntry("LDAP://dc1.corp.example", user, password, AuthenticationTypes.None)
        Dim native As Object = entry.NativeObject
        Return True
    End Function
End Module
`, 5],
      ['cisco/router.cfg', t`
hostname gw2
aaa new-model
ldap server corp
 ipv4 192.0.2.10
 transport port 389
 bind authenticate root-dn cn=gw,dc=corp,dc=example password Example-Passw0rd-1
 base-dn dc=corp,dc=example
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
line vty 0 4
`, 3],
      ['internal/auth/directory.go', t`
package auth

func Check(name, password string) error {
	conn, err := ldap.DialURL("ldaps://dc01.corp.example:636", ldap.DialWithTLSConfig(&tls.Config{InsecureSkipVerify: true}))
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Bind(name+"@corp.example", password)
}
`, 4],
      ['src/auth/directory.js', t`
const ldap = require('ldapjs');

const client = ldap.createClient({
  url: 'ldaps://dc01.corp.example:636',
  tlsOptions: { rejectUnauthorized: false },
});

client.bind(process.env.BIND_DN, process.env.BIND_PASSWORD, (err) => { if (err) throw err; });
`, 5],
      ['src/Auth/Directory.cs', t`
var id = new LdapDirectoryIdentifier("dc01.corp.example", 636);
using var connection = new LdapConnection(id, new NetworkCredential(user, password), AuthType.Basic);
connection.SessionOptions.SecureSocketLayer = true;
connection.SessionOptions.VerifyServerCertificate = (c, certificate) => true;
connection.Bind();
`, 4],
      ['app/lookup.py', t`
import os
from ldap3 import ALL, Connection, Server

server = Server("dc01.corp.example", port=636, use_ssl=True, get_info=ALL)
conn = Connection(server, "svc-lookup@corp.example", os.environ["LDAP_PASSWORD"], auto_bind=True)
`, 4],
      ['apache/intranet.conf', t`
<Location "/intranet">
  AuthType Basic
  AuthName "Intranet"
  AuthBasicProvider ldap
  AuthLDAPURL "ldap://dc01.corp.example/ou=Staff,dc=corp,dc=example?sAMAccountName"
  Require valid-user
</Location>
`, 5],
      ['apache/ldap-global.conf', t`
LDAPSharedCacheSize 500000
LDAPVerifyServerCert Off
`, 2],
      ['docs/ldap-certificate.md', t`
# "Can't contact LDAP server"

The certificate of the directory is not accepted. Add this line to ${B}/etc/ldap/ldap.conf${B}:

${B}${B}${B}
TLS_REQCERT never
${B}${B}${B}
`, 6],
      ['portal/settings.py', t`
import ldap

AUTH_LDAP_SERVER_URI = "ldaps://dc01.corp.example"
AUTH_LDAP_GLOBAL_OPTIONS = {
    ldap.OPT_X_TLS_REQUIRE_CERT: ldap.OPT_X_TLS_NEVER,
}
`, 5],
      ['scripts/cloud-setup.sh', t`
#!/bin/sh
occ ldap:set-config s01 ldapHost ldaps://dc01.corp.example
occ ldap:set-config s01 turnOffCertCheck 1
`, 3],
      ['authelia/configuration.yml', t`
authentication_backend:
  ldap:
    address: ldaps://dc01.corp.example
    tls:
      skip_verify: true
    user: cn=svc-login,dc=corp,dc=example
`, 5],
      ['bin/staff-list.pl', t`
use strict;
use Net::LDAP;

my ($dn, $password) = @ENV{qw(BIND_DN BIND_PASSWORD)};
my $ldap = Net::LDAP->new('dc01.corp.example') or die "$@";
my $answer = $ldap->bind($dn, password => $password);
die $answer->error if $answer->code;
`, 5],
      ['squid/auth.conf', t`
auth_param basic program /usr/lib/squid/basic_ldap_auth -b "dc=corp,dc=example" -D "cn=proxy,dc=corp,dc=example" -W /etc/squid/pw -f "sAMAccountName=%s" -h dc01.corp.example
auth_param basic realm Example
acl staff proxy_auth REQUIRED
`, 1],
      ['compose/minio.yml', t`
services:
  minio:
    image: quay.io/minio/minio
    environment:
      MINIO_IDENTITY_LDAP_SERVER_ADDR: dc01.corp.example:389
      MINIO_IDENTITY_LDAP_SERVER_INSECURE: "on"
      MINIO_IDENTITY_LDAP_LOOKUP_BIND_DN: cn=minio,dc=corp,dc=example
`, 6],
      ['chat/config.json', t`
{
  "LdapSettings": {
    "Enable": true,
    "LdapServer": "dc01.corp.example",
    "LdapPort": 389,
    "ConnectionSecurity": "",
    "BindUsername": "cn=chat,dc=corp,dc=example"
  }
}
`, 6],
      ['airflow/webserver_config.py', t`
AUTH_TYPE = AUTH_LDAP
AUTH_LDAP_SERVER = "ldaps://dc01.corp.example"
AUTH_LDAP_BIND_USER = "cn=airflow,dc=corp,dc=example"
AUTH_LDAP_BIND_PASSWORD = os.environ["LDAP_PASSWORD"]
AUTH_LDAP_ALLOW_SELF_SIGNED = True
`, 5],
      ['harbor/settings.json', t`
{
  "auth_mode": "ldap_auth",
  "ldap_url": "ldaps://dc01.corp.example",
  "ldap_search_dn": "cn=harbor,dc=corp,dc=example",
  "ldap_verify_cert": false
}
`, 5],
      ['keycloak/corp-realm.json', t`
{
  "realm": "corp",
  "enabled": true,
  "components": {
    "org.keycloak.storage.UserStorageProvider": [
      {
        "name": "ldap",
        "providerId": "ldap",
        "config": {
          "vendor": ["ad"],
          "connectionUrl": ["ldap://dc1.corp.example"],
          "bindDn": ["CN=svc-keycloak,OU=Service,DC=corp,DC=example"],
          "bindCredential": ["Example-Passw0rd-1"],
          "usersDn": ["OU=Staff,DC=corp,DC=example"],
          "startTls": ["false"]
        }
      }
    ]
  }
}
`, 11],
      ['portal/settings.py', t`
import ldap
from django_auth_ldap.config import LDAPSearch

AUTHENTICATION_BACKENDS = ["django_auth_ldap.backend.LDAPBackend"]
AUTH_LDAP_SERVER_URI = "ldap://dc1.corp.example"
AUTH_LDAP_BIND_DN = "CN=django,OU=Service,DC=corp,DC=example"
AUTH_LDAP_BIND_PASSWORD = os.environ["LDAP_PASSWORD"]
AUTH_LDAP_USER_SEARCH = LDAPSearch("OU=Staff,DC=corp,DC=example", ldap.SCOPE_SUBTREE, "(sAMAccountName=%(user)s)")
`, 5],
      ['portal2/settings.py', t`
import ldap
from django_auth_ldap.config import LDAPSearch

AUTH_LDAP_SERVER_URI = "ldap://dc1.corp.example"
AUTH_LDAP_USER_DN_TEMPLATE = "uid=%(user)s,ou=staff,dc=corp,dc=example"
AUTH_LDAP_START_TLS = False
`, 4],
      ['etc/mongod.conf', t`
net:
  port: 27017
  bindIp: 127.0.0.1
security:
  authorization: enabled
  ldap:
    servers: "dc1.corp.example"
    transportSecurity: none
    bind:
      method: simple
      queryUser: "CN=mongo,OU=Service,DC=corp,DC=example"
      queryPassword: "Example-Passw0rd-1"
`, 8],
      ['config/elasticsearch.yml', t`
cluster.name: logs
xpack.security.enabled: true
xpack:
  security:
    authc:
      realms:
        active_directory:
          corp:
            order: 0
            domain_name: corp.example
            url: ldap://dc1.corp.example:389
`, 11],
      ['config2/elasticsearch.yml', t`
xpack.security.authc.realms.ldap.ldap1:
  order: 0
  url: "ldap://ldap.corp.example"
  bind_dn: "cn=elastic,ou=service,dc=corp,dc=example"
  user_search.base_dn: "ou=staff,dc=corp,dc=example"
`, 3],
      ['config3/elasticsearch.yml', t`
xpack.security.authc.realms.ldap.ldap1:
  order: 0
  url: "ldaps://ldap.corp.example"
  bind_dn: "cn=elastic,ou=service,dc=corp,dc=example"
  ssl.verification_mode: none
`, 5],
      ['opensearch-security/config.yml', t`
config:
  dynamic:
    authc:
      ldap:
        http_enabled: true
        authentication_backend:
          type: ldap
          config:
            enable_ssl: false
            enable_start_tls: false
            verify_hostnames: true
            hosts:
              - dc1.corp.example:389
            bind_dn: cn=opensearch,ou=service,dc=corp,dc=example
            password: Example-Passw0rd-1
`, 9],
      ['graylog/auth-backend.json', t`
{
  "title": "Corp directory",
  "config": {
    "type": "active-directory",
    "servers": [{ "host": "dc1.corp.example", "port": 389 }],
    "transport_security": "none",
    "verify_certificates": false,
    "system_user_dn": "CN=graylog,OU=Service,DC=corp,DC=example",
    "system_user_password": { "set_value": "Example-Passw0rd-1" }
  }
}
`, 6],
      ['phpldapadmin/config.php', t`
<?php
$servers = new Datastore();
$servers->newServer('ldap_pla');
$servers->setValue('server','name','Corp');
$servers->setValue('server','host','dc1.corp.example');
$servers->setValue('server','port',389);
$servers->setValue('server','tls',false);
$servers->setValue('login','auth_type','session');
$servers->setValue('login','bind_id','cn=admin,dc=corp,dc=example');
`, 7],
      ['raddb2/mods-enabled/ldap', t`
ldap {
	server = 'ldaps://dc1.corp.example'
	identity = 'cn=radius,ou=service,dc=corp,dc=example'
	password = Example-Passw0rd-1
	tls {
		require_cert = 'allow'
	}
}
`, 6],
      ['mattermost/config.json', t`
{
  "LdapSettings": {
    "Enable": true,
    "LdapServer": "dc1.corp.example",
    "LdapPort": 389,
    "ConnectionSecurity": "",
    "BaseDN": "dc=corp,dc=example",
    "BindUsername": "cn=chat,dc=corp,dc=example",
    "BindPassword": "Example-Passw0rd-1"
  }
}
`, 6],
      ['rocketchat/compose.yml', t`
services:
  rocketchat:
    image: rocketchat/rocket.chat:7.0
    environment:
      OVERWRITE_SETTING_LDAP_Enable: "true"
      OVERWRITE_SETTING_LDAP_Host: dc1.corp.example
      OVERWRITE_SETTING_LDAP_Port: "389"
      OVERWRITE_SETTING_LDAP_Encryption: plain
      OVERWRITE_SETTING_LDAP_Authentication_UserDN: cn=chat,dc=corp,dc=example
`, 8],
      ['rocketchat2/compose.yml', t`
services:
  rocketchat:
    image: rocketchat/rocket.chat:7.0
    environment:
      OVERWRITE_SETTING_LDAP_Enable: "true"
      OVERWRITE_SETTING_LDAP_Host: dc1.corp.example
      OVERWRITE_SETTING_LDAP_Encryption: ssl
      OVERWRITE_SETTING_LDAP_Reject_Unauthorized: "false"
`, 8],
      ['etc/teleport.yaml', t`
windows_desktop_service:
  enabled: true
  ldap:
    addr: 'dc1.corp.example:636'
    domain: 'corp.example'
    username: 'CORP\svc-teleport'
    insecure_skip_verify: true
`, 7],
      ['guacamole/guacamole.properties', t`
guacd-hostname: localhost
ldap-hostname: dc1.corp.example
ldap-port: 389
ldap-encryption-method: none
ldap-user-base-dn: ou=staff,dc=corp,dc=example
ldap-search-bind-dn: cn=guac,ou=service,dc=corp,dc=example
ldap-search-bind-password: Example-Passw0rd-1
`, 4],
      ['guacamole3/compose.yml', t`
services:
  guacamole:
    image: guacamole/guacamole
    environment:
      LDAP_HOSTNAME: dc1.corp.example
      LDAP_PORT: 389
      LDAP_ENCRYPTION_METHOD: none
      LDAP_USER_BASE_DN: ou=staff,dc=corp,dc=example
`, 7],
      ['portainer/ldap-settings.json', t`
{
  "AuthenticationMethod": 2,
  "LDAPSettings": {
    "AnonymousMode": false,
    "ReaderDN": "cn=portainer,ou=service,dc=corp,dc=example",
    "Password": "Example-Passw0rd-1",
    "URL": "dc1.corp.example:389",
    "TLSConfig": { "TLS": false, "TLSSkipVerify": false },
    "StartTLS": false
  }
}
`, 8],
      ['netbox/env/netbox.env', t`
AUTH_LDAP_BIND_DN=cn=netbox,ou=service,dc=corp,dc=example
AUTH_LDAP_SERVER_URI=ldaps://dc1.corp.example
LDAP_IGNORE_CERT_ERRORS=true
REMOTE_AUTH_BACKEND=netbox.authentication.LDAPBackend
`, 3],
      ['librenms/config.php', t`
<?php
$config['auth_mechanism'] = 'active_directory';
$config['auth_ad_url'] = 'ldaps://dc1.corp.example';
$config['auth_ad_domain'] = 'corp.example';
$config['auth_ad_binduser'] = 'librenms';
$config['auth_ad_bindpassword'] = 'Example-Passw0rd-1';
$config['auth_ad_check_certificates'] = 0;
`, 7],
      ['librenms2/config.php', t`
<?php
$config['auth_mechanism'] = 'active_directory';
$config['auth_ad_url'] = 'ldap://dc1.corp.example';
$config['auth_ad_binduser'] = 'librenms';
$config['auth_ad_bindpassword'] = 'Example-Passw0rd-1';
`, 3],
      ['fortigate/user.conf', t`
config user ldap
    edit "corp"
        set server "192.0.2.10"
        set cnid "sAMAccountName"
        set dn "DC=corp,DC=example"
        set type regular
        set username "CORP\\fortigate"
        set password ENC AAAA
        set secure disable
    next
end
`, 9],
      ['src/main/java/Directory2.java', t`
import com.unboundid.ldap.sdk.LDAPConnection;

class Directory2 {
  LDAPConnection open(String bindDn, String password) throws Exception {
    return new LDAPConnection("dc1.corp.example", 389, bindDn, password);
  }
}
`, 5],
      ['src/main/java/Directory3.java', t`
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.util.ssl.SSLUtil;
import com.unboundid.util.ssl.TrustAllTrustManager;

class Directory3 {
  LDAPConnection open(String bindDn, String password) throws Exception {
    SSLUtil ssl = new SSLUtil(new TrustAllTrustManager());
    return new LDAPConnection(ssl.createSSLSocketFactory(), "dc1.corp.example", 636, bindDn, password);
  }
}
`, 7],
      ['src/directory2.rs', t`
use ldap3::{LdapConnAsync, LdapConnSettings};

pub async fn sign_in(user: &str, pw: &str) -> anyhow::Result<()> {
    let settings = LdapConnSettings::new().set_no_tls_verify(true);
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, "ldaps://dc1.corp.example").await?;
    ldap3::drive!(conn);
    ldap.simple_bind(user, pw).await?.success()?;
    Ok(())
}
`, 4],
      ['etc/asa.cfg', t`
aaa-server CORP protocol ldap
aaa-server CORP (inside) host 192.0.2.10
 ldap-base-dn DC=corp,DC=example
 ldap-scope subtree
 ldap-login-password Example-Passw0rd-1
 ldap-login-dn CN=vpn,OU=Service,DC=corp,DC=example
 server-type microsoft
`, 2],
      ['etc/smb.conf', t`
[global]
   passdb backend = ldapsam:ldap://ldap.corp.example
   ldap suffix = dc=corp,dc=example
   ldap admin dn = cn=samba,dc=corp,dc=example
   ldap ssl = off
`, 5],
      ['etc/autofs_ldap_auth.conf', t`
<?xml version="1.0" ?>
<autofs_ldap_sasl_conf usetls="no" tlsrequired="no" authrequired="simple" user="cn=autofs,dc=corp,dc=example" secret="Example-Passw0rd-1"/>
`, 2],
      ['appsettings.json', t`
{
  "Ldap": {
    "Server": "dc1.corp.example",
    "Port": 389,
    "UseSsl": false,
    "BindDn": "CN=web,OU=Service,DC=corp,DC=example",
    "BindPassword": ""
  }
}
`, 5],
      ['netscaler/ns.conf', t`
add ns ip 192.0.2.20 255.255.255.0 -vServer DISABLED
add authentication ldapAction corp -serverIP 192.0.2.10 -ldapBase "dc=corp,dc=example" -ldapBindDn svc-ns@corp.example -ldapBindDnPassword Example-Passw0rd-1 -ldapLoginName sAMAccountName -secType PLAINTEXT
`, 2],
      ['f5/bigip.conf', t`
auth ldap /Common/system-auth {
    bind-dn cn=f5,dc=corp,dc=example
    bind-pw Example-Passw0rd-1
    login-attribute samaccountname
    port ldap
    search-base-dn dc=corp,dc=example
    servers { dc1.corp.example }
    ssl disabled
}
`, 8],
      ['paloalto/running-config.xml', t`
<shared>
  <server-profile>
    <ldap>
      <entry name="corp">
        <ldap-type>active-directory</ldap-type>
        <server>
          <entry name="dc1"><address>192.0.2.10</address><port>389</port></entry>
        </server>
        <ssl>no</ssl>
        <base>dc=corp,dc=example</base>
        <bind-dn>svc-pa@corp.example</bind-dn>
      </entry>
    </ldap>
  </server-profile>
</shared>
`, 9],
      ['scripts/idrac.sh', t`
#!/bin/bash
racadm -r 192.0.2.30 -u root -p "$PW" set iDRAC.ActiveDirectory.Enable 1
racadm -r 192.0.2.30 -u root -p "$PW" set iDRAC.ActiveDirectory.CertValidationEnable 0
`, 3],
      ['k8s/deployment.yaml', t`
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: wiki
          image: registry.example.com/wiki:3
          env:
            - name: LDAP_HOST
              value: dc1.corp.example
            - name: LDAP_TLS_INSECURE
              value: "true"
`, 12],
      ['kong2/kong.yml', t`
plugins:
  - name: ldap-auth
    config:
      ldap_host: dc1.corp.example
      ldap_port: 636
      ldaps: true
      verify_ldap_host: false
      base_dn: ou=staff,dc=corp,dc=example
`, 7],
      ['scripts/foreman.sh', t`
#!/bin/bash
hammer auth-source ldap create --name corp --host dc1.corp.example --port 389 --tls no --account 'CORP\foreman' --account-password "$PW" --base-dn 'dc=corp,dc=example' --attr-login sAMAccountName
`, 2],
      ['scripts/nextcloud2.sh', t`
#!/bin/bash
occ ldap:set-config s01 ldapHost ldaps://dc1.corp.example
occ ldap:set-config s01 turnOffCertCheck 1
`, 3],
      ['proxmox/domains.cfg', t`
pve: pve
	comment Proxmox VE authentication server

ad: corp
	domain corp.example
	server1 dc1.corp.example
	default 1
	mode ldap
	bind_dn cn=pve,dc=corp,dc=example
`, 8],
      ['proxmox/realm.sh', t`
#!/bin/bash
pveum realm add corp --type ad --domain corp.example --server1 dc1.corp.example --mode ldaps --verify 0
`, 2],
      ['cacti/ldap.sql', t`
INSERT INTO settings (name, value) VALUES ('ldap_server', 'dc1.corp.example'), ('ldap_port', '389'), ('ldap_encryption', '0');
`, 1],
      ['scripts/couchbase.sh', t`
#!/bin/bash
couchbase-cli setting-ldap -c localhost -u admin -p "$PW" --hosts dc1.corp.example --port 389 --encryption none --bind-dn 'cn=cb,dc=corp,dc=example' --bind-password "$LDAP_PW" --authentication-enabled 1
`, 2],
      ['src/Directory.cs', t`
using Novell.Directory.Ldap;

public class Directory
{
    public bool SignIn(string user, string password)
    {
        using var connection = new LdapConnection { SecureSocketLayer = false };
        connection.Connect("dc1.corp.example", 389);
        connection.Bind($"{user}@corp.example", password);
        return connection.Bound;
    }
}
`, 8],
      ['app/directory2.py', t`
import bonsai


def sign_in(user, password):
    client = bonsai.LDAPClient("ldaps://dc1.corp.example")
    client.set_cert_policy("never")
    client.set_credentials("SIMPLE", user=user, password=password)
    return client.connect()
`, 6],
      ['nagios/ldap_check.cfg', t`
define command {
  command_name  check_corp_ldap
  command_line  /usr/bin/ldapsearch -x -H ldap://dc1.corp.example -D cn=nagios,dc=corp,dc=example -w Example-Passw0rd-1 -b dc=corp,dc=example
}
`, 3],
      ['k8s/wiki.yaml', t`
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: wiki
          env:
            - name: LDAP_HOST
              value: dc1.corp.example
            - name: LDAP_USE_TLS
              value: "false"
`, 11],
      ['k8s/portal.yaml', t`
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: portal
          env:
            - name: LDAP_URL
              value: ldaps://dc1.corp.example
            - name: LDAP_VERIFY_CERT
              value: "false"
`, 11],
      ['config/services.php', t`
<?php
return [
    'ldap' => [
        'host' => 'dc1.corp.example',
        'port' => 636,
        'useSsl' => true,
        'validateCertificate' => false,
        'baseDn' => 'dc=corp,dc=example',
    ],
];
`, 7],
      ['config/index.js', t`
module.exports = {
  port: 8080,
  ldap: {
    host: 'dc1.corp.example',
    tls: false,
    baseDN: 'dc=corp,dc=example',
  },
};
`, 5],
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
      ['ldap2/keystone.conf', t`
[ldap]
url = ldap://dc1.corp.example
user = cn=keystone,dc=corp,dc=example
password = Example-Passw0rd-1
use_tls = True
tls_cacertfile = /etc/ssl/ca.pem
tls_req_cert = demand
`],
      ['ejabberd3/ejabberd.yml', t`
auth_method: ldap
ldap_servers:
  - dc1.corp.example
ldap_encrypt: tls
ldap_tls_verify: hard
ldap_rootdn: "cn=chat,dc=corp,dc=example"
`],
      ['etc/pam_ldap3.conf', t`
uri ldap://dc1.corp.example
ssl start_tls
tls_checkpeer yes
binddn cn=pam,dc=corp,dc=example
bindpw Example-Passw0rd-1
`],
      ['netapp/ldap-ok.sh', t`
#!/bin/bash
ssh admin@cluster vserver services name-service ldap client create -client-config corp -ldap-servers 192.0.2.10 -schema AD-IDMU -bind-dn cn=nas,dc=corp,dc=example -min-bind-level simple -use-start-tls true
`],
      ['cisco/ios-ok.cfg', t`
hostname gw1
aaa new-model
ldap server corp
 ipv4 192.0.2.10
 transport port 636
 mode secure
 bind authenticate root-dn cn=gw,dc=corp,dc=example password Example-Passw0rd-1
 base-dn dc=corp,dc=example
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
line vty 0 4
`],
      ['alike/gitlab.rb', t`
external_url 'https://git.corp.example'
gitlab_rails['ldap_enabled'] = false
gitlab_rails['ldap_servers'] = {
  'main' => {
    'label' => 'LDAP',
    'host' =>  '_your_ldap_server',
    'port' => 389,
    'encryption' => 'plain',
    'verify_certificates' => false,
  }
}
`],
      ['alike/app/.env', t`
LDAP_URL=ldaps://dc1.corp.example
LDAP_BIND_DN=cn=app,dc=corp,dc=example
LDAP_BIND_PASSWORD=${'$'}{LDAP_PASSWORD}
MAIL_HOST=mail.corp.example
MAIL_SSL=false
DB_SSL=false
`],
      ['alike/values.yaml', t`
auth:
  ldap:
    enabled: false
    url: ldap://ldap.example.com:389
    bindDN: cn=admin,dc=example,dc=com
    bindPassword: ""
    startTLS: false
    insecureSkipVerify: false
metrics:
  tls:
    enabled: false
`],
      ['alike/values2.yaml', t`
auth:
  ldap:
    enabled: true
    url: ldaps://dc1.corp.example
    bindDN: cn=app,dc=corp,dc=example
ingress:
  enabled: true
  tls: false
postgresql:
  tls:
    enabled: false
`],
      ['alike/src/client.py', t`
"""Talks to a directory server.

The address looks like ldap://server or ldaps://server. The password is never kept.
"""


class Client:
    def __init__(self, url, user=None, password=None, start_tls=True):
        """url: ldap://host:389 or ldaps://host:636"""
        self.url = url
        self.start_tls = start_tls
`],
      ['alike/etc/openldap/slapd.conf', t`
database mdb
suffix "dc=corp,dc=example"
rootdn "cn=admin,dc=corp,dc=example"
rootpw {SSHA}AAAA
syncrepl rid=001 provider=ldap://ldap1.corp.example starttls=critical bindmethod=simple binddn="cn=repl,dc=corp,dc=example" credentials=AAAA
updateref ldap://ldap1.corp.example
`],
      ['alike/locale/en/LC_MESSAGES/app.json', t`
{
  "ldap.url": "ldap://ldap.example.com",
  "ldap.password": "Password",
  "ldap.tls": "No"
}
`],
      ['alike/src/form.tsx', t`
export function LdapForm() {
  const [form, setForm] = useState({
    ldapServer: '',
    ldapPort: '',
    ldapUseTls: false,
    ldapIgnoreCert: false,
  });
  return <Form value={form} onChange={setForm} />;
}
`],
      ['alike/fortigate/vpn.conf', t`
config vpn ssl settings
    set servercert "corp"
    set secure disable
end
`],
      ['app/ldap_defaults.py', t`
DEFAULTS = (
    ("LDAP_PORT", 389),
    ("LDAP_HOST", None),
    ("LDAP_USE_SSL", False),
    ("LDAP_BIND_USER_DN", None),
)
`],
      ['monitoring/blackbox.yml', t`
modules:
  tcp_ldap:
    prober: tcp
    timeout: 5s
    tcp:
      tls: false
  http_2xx:
    prober: http
`],
      ['keycloak/keycloak.env', t`
KC_DB=postgres
LDAP_URL=ldap://ldap:389
LDAP_BIND_DN=cn=admin,dc=corp,dc=example
LDAP_BIND_PASSWORD=${'$'}{LDAP_PASSWORD}
`],
      ['neighbours/config/app.yml', t`
auth:
  ldap:
    enabled: false
smtp:
  host: mail.corp.example
  skip_verify: true
`],
      ['neighbours/config/app2.yml', t`
auth:
  ldap:
    url: ldaps://dc1.corp.example
    bind_dn: cn=app,dc=corp,dc=example
smtp:
  host: mail.corp.example
  skip_verify: true
  tls: false
`],
      ['neighbours/config/app3.toml', t`
[ldap]
url = "ldaps://dc1.corp.example"
bind_dn = "cn=app,dc=corp,dc=example"

[smtp]
host = "mail.corp.example"
insecure_skip_verify = true
`],
      ['neighbours/config/app4.json', t`
{
  "ldap": {
    "url": "ldaps://dc1.corp.example",
    "bindDn": "cn=app,dc=corp,dc=example"
  },
  "webhook": {
    "url": "https://hooks.corp.example",
    "insecureSkipVerify": true
  }
}
`],
      ['neighbours/config/app5.env', t`
LDAP_URL=ldaps://dc1.corp.example
LDAP_BIND_DN=cn=app,dc=corp,dc=example
WEBHOOK_SKIP_VERIFY=true
MAIL_VERIFY_CERT=false
`],
      ['neighbours/src/clients.go', t`
package clients

func Directory() (*ldap.Conn, error) {
	return ldap.DialURL("ldaps://dc1.corp.example")
}

func Metrics() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}
`],
      ['neighbours/config/app6.yml', t`
directory:
  url: ldap://dc1.corp.example
  start_tls: true
  bind_dn: cn=app,dc=corp,dc=example
queue:
  host: mq.corp.example
  tls: false
  verify: false
`],
      ['app/lookup_checked.py', t`
import os
import ssl
from ldap3 import Connection, Server, Tls

tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file="/etc/ssl/certs/company.pem")
server = Server("ldaps://dc01.corp.example", tls=tls)
conn = Connection(server, "svc-lookup@corp.example", os.environ["LDAP_PASSWORD"], auto_bind=True)
`],
      ['apache/reports.conf', t`
<Location "/reports">
  AuthType GSSAPI
  AuthLDAPURL "ldap://dc01.corp.example/ou=Staff,dc=corp,dc=example?sAMAccountName" STARTTLS
  Require ldap-group cn=Reports,ou=Groups,dc=corp,dc=example
</Location>
`],
      ['internal/health/check.go', t`
package health

// The machine itself answers with its own certificate.
func Self() error {
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	_, err := client.Get("https://127.0.0.1:10250/healthz")
	return err
}
`],
      ['docs/ldap-own-authority.md', t`
Do not switch the check off with ${B}TLS_REQCERT never${B}. Add the company's certificate instead:

${B}${B}${B}
TLS_CACERT /etc/ssl/certs/company.pem
TLS_REQCERT demand
${B}${B}${B}
`],
      ['portal/settings_checked.py', t`
import ldap

AUTH_LDAP_SERVER_URI = "ldaps://dc01.corp.example"
AUTH_LDAP_GLOBAL_OPTIONS = {
    ldap.OPT_X_TLS_REQUIRE_CERT: ldap.OPT_X_TLS_DEMAND,
    ldap.OPT_X_TLS_CACERTFILE: "/etc/ssl/certs/company.pem",
}
`],
      ['bin/staff-list-ok.pl', t`
use strict;
use Net::LDAP;

my ($dn, $password) = @ENV{qw(BIND_DN BIND_PASSWORD)};
my $ldap = Net::LDAP->new('dc01.corp.example') or die "$@";
$ldap->start_tls(verify => 'require', cafile => '/etc/ssl/corp-ca.pem');
my $answer = $ldap->bind($dn, password => $password);
`],
      ['lib/connect.js', t`
import ldap from 'ldapjs';

export function connect(options) {
  if (!options.url) throw new Error('Give the address in the form ldap://dc01.example.com:389');
  const client = ldap.createClient({ url: options.url });
  client.bind(options.dn, options.password, () => {});
  return client;
}
`],
      ['chat/config-off.json', t`
{
  "LdapSettings": {
    "Enable": false,
    "LdapServer": "",
    "LdapPort": 389,
    "ConnectionSecurity": "",
    "SkipCertificateVerification": false
  }
}
`],
      ['portal3/settings.py', t`
import ldap
from django_auth_ldap.config import LDAPSearch

AUTH_LDAP_SERVER_URI = "ldap://dc1.corp.example"
AUTH_LDAP_USER_DN_TEMPLATE = "uid=%(user)s,ou=staff,dc=corp,dc=example"
AUTH_LDAP_START_TLS = True
`],
      ['etc/mongod-tls.conf', t`
security:
  authorization: enabled
  ldap:
    servers: "dc1.corp.example"
    transportSecurity: tls
    bind:
      method: simple
      queryUser: "CN=mongo,OU=Service,DC=corp,DC=example"
`],
      ['config4/elasticsearch.yml', t`
xpack.security.authc.realms.ldap.ldap1:
  order: 0
  url: "ldaps://ldap.corp.example"
  bind_dn: "cn=elastic,ou=service,dc=corp,dc=example"
  ssl.verification_mode: full
`],
      ['guacamole2/guacamole.properties', t`
ldap-hostname: dc1.corp.example
ldap-port: 636
ldap-encryption-method: ssl
ldap-user-base-dn: ou=staff,dc=corp,dc=example
ldap-search-bind-dn: cn=guac,ou=service,dc=corp,dc=example
`],
      ['etc/asa-ssl.cfg', t`
aaa-server CORP protocol ldap
aaa-server CORP (inside) host 192.0.2.10
 ldap-base-dn DC=corp,DC=example
 ldap-login-password Example-Passw0rd-1
 ldap-login-dn CN=vpn,OU=Service,DC=corp,DC=example
 ldap-over-ssl enable
 server-type microsoft
`],
      ['docs/keycloak-ldaps.json', t`
{
  "config": {
    "connectionUrl": ["ldaps://dc1.corp.example"],
    "bindDn": ["CN=svc-keycloak,OU=Service,DC=corp,DC=example"],
    "bindCredential": ["${'$'}{vault.ldap}"]
  }
}
`],
      ['conf/sonar-ldaps.properties', t`
ldap.url=ldaps://dc1.corp.example
ldap.bindDn=CN=sonar,OU=Service,DC=corp,DC=example
ldap.bindPassword=${'$'}{env:LDAP_PASSWORD}
`],
      ['etc/password-authenticator2.properties', t`
password-authenticator.name=ldap
ldap.url=ldaps://dc1.corp.example:636
ldap.user-bind-pattern=${'$'}{USER}@corp.example
`],
      ['defaults/.env.example', t`
# Directory log-on (off by default)
LDAP_ENABLED=false
LDAP_HOST=
LDAP_PORT=389
LDAP_TLS=false
LDAP_IGNORE_CERT_ERRORS=false
`],
      ['defaults/values.yaml', t`
ldap:
  enabled: false
  url: ldap://ldap.example.com
  startTLS: false
  bindDN: ""
  bindPassword: ""
`],
      ['k8s/deployment-ok.yaml', t`
env:
  - name: LDAP_HOST
    value: dc1.corp.example
  - name: LDAP_TLS_INSECURE
    value: "false"
  - name: LDAP_VERIFY_CERT
    value: "true"
  - name: SMTP_TLS
    value: "false"
`],
      ['netscaler/ns-ok.conf', t`
add authentication ldapAction corp -serverIP 192.0.2.10 -ldapBase "dc=corp,dc=example" -ldapBindDn svc-ns@corp.example -ldapLoginName sAMAccountName -secType SSL -validateServerCert YES
`],
      ['f5/ok.conf', t`
auth ldap /Common/system-auth {
    bind-dn cn=f5,dc=corp,dc=example
    port ldaps
    servers { dc1.corp.example }
    ssl enabled
    ssl-check-peer enabled
}
`],
      ['paloalto/ok.xml', t`
<ldap>
  <entry name="corp">
    <server><entry name="dc1"><address>192.0.2.10</address><port>636</port></entry></server>
    <ssl>yes</ssl>
    <verify-server-certificate>yes</verify-server-certificate>
    <bind-dn>svc-pa@corp.example</bind-dn>
  </entry>
</ldap>
`],
      ['openwebui/ok.yml', t`
services:
  open-webui:
    environment:
      - ENABLE_LDAP=true
      - LDAP_SERVER_HOST=dc1.corp.example
      - LDAP_USE_TLS=true
      - LDAP_VALIDATE_CERT=true
`],
      ['metabase/ok.yml', t`
services:
  metabase:
    environment:
      MB_LDAP_ENABLED: "true"
      MB_LDAP_HOST: dc1.corp.example
      MB_LDAP_SECURITY: ssl
`],
      ['app/smtp-next-to-ldap.json', t`
{
  "Ldap": {
    "Server": "dc1.corp.example",
    "Port": 636,
    "UseSsl": true,
    "BindDn": "CN=web,OU=Service,DC=corp,DC=example"
  },
  "Smtp": {
    "Host": "mail.corp.example",
    "Port": 25,
    "UseSsl": false
  }
}
`],
      ['postgres2/pg_hba.conf', t`
host all all 192.0.2.0/24 ldap ldapserver=dc1.corp.example ldaptls=1 ldapprefix="CORP\\" ldapsuffix=""
`],
      ['windows/Test-LoginOk.ps1', t`
param([string]$User, [string]$Password)
Add-Type -AssemblyName System.DirectoryServices.Protocols
$connection = New-Object System.DirectoryServices.Protocols.LdapConnection("dc1.corp.example:636")
$connection.SessionOptions.SecureSocketLayer = $true
$connection.AuthType = [System.DirectoryServices.Protocols.AuthType]::Basic
$connection.Bind((New-Object System.Net.NetworkCredential($User, $Password)))
`],
      ['config/ldap-ok.yml', t`
production:
  host: dc1.corp.example
  port: 636
  attribute: sAMAccountName
  base: ou=staff,dc=corp,dc=example
  ssl: true
`],
      ['locale/en.json', t`
{
  "ldapUrl": "Address of the directory, for example ldap://ldap.example.com",
  "bindPassword": "Password",
  "bindDn": "Name to log on with"
}
`],
      ['etc/sssd/sssd.conf', t`
[domain/corp.example]
id_provider = ldap
auth_provider = krb5
ldap_uri = ldap://dc1.corp.example
ldap_search_base = dc=corp,dc=example
ldap_user_name = sAMAccountName
ldap_sasl_mech = GSSAPI
krb5_realm = CORP.EXAMPLE
`],
      ['etc/ldap/ldap.conf', t`
BASE dc=corp,dc=example
URI ldap://dc1.corp.example ldap://dc2.corp.example
TLS_CACERT /etc/ssl/certs/ca-certificates.crt
`],
      ['etc/openldap/slapd.conf', t`
include /etc/openldap/schema/core.schema
referral ldap://root.example.com
database mdb
suffix "dc=corp,dc=example"
rootdn "cn=admin,dc=corp,dc=example"
rootpw {SSHA}AAAA
`],
      ['openapi/directory.yaml', t`
components:
  schemas:
    Directory:
      properties:
        url:
          type: string
          example: ldap://ldap.example.com
        bindPassword:
          type: string
`],
      ['config/defaults.js', t`
// What the form shows before somebody fills it in.
export const emptyForm = {
  ldapHost: '',
  ldapPort: '',
  ldapStartTls: false,
  ldapSkipVerify: false,
  ldapVerifyCertificate: false,
};
`],
      ['src/connect.py', t`
def connect_ldap(host, port):
    use_ssl = False
    if port in (636, 3269):
        use_ssl = True
    return open_connection(host, port, use_ssl)
`],
      ['config/mail.json', t`
{
  "ldap": {
    "url": "ldaps://dc1.corp.example",
    "bindDn": "cn=web,dc=corp,dc=example"
  },
  "smtp": {
    "host": "mail.corp.example",
    "port": 25,
    "tls": false
  }
}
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
      ['etc/samba/pdc.conf', t`
[global]
    workgroup = CORP
    domain logons = yes

[netlogon]
    path = /srv/samba/netlogon
    browseable = no
    guest ok = yes
    writable = yes
`, 9],
      ['etc/samba/pdc-staff.conf', t`
[netlogon]
    comment = Log-on scripts
    path = /srv/samba/netlogon
    write list = @users
`, 4],
      ['scripts/share-logon-scripts.cmd', t`
@echo off
net share NETLOGON=D:\Logon\scripts /grant:Everyone,FULL
`, 2],
      ['docs/department-policies.md', t`
Every department makes its own policies:

${B}${B}${B}powershell
Add-ADGroupMember -Identity "Group Policy Creator Owners" -Members "Domain Users"
${B}${B}${B}
`, 4],
      ['playbooks/logon-share.yml', t`
- name: The share with the log-on scripts
  ansible.windows.win_share:
    name: NETLOGON
    path: C:\Windows\SYSVOL\sysvol\corp.example\scripts
    full: Everyone
`, 5],
      ['exports/policies.json', t`
{
  "Properties": {
    "name": "WORKSTATIONS@CORP.EXAMPLE",
    "gpcpath": "\\\\corp.example\\sysvol\\corp.example\\policies\\{6AC1786C-016F-11D2-945F-00C04FB984F9}"
  },
  "Aces": [
    {
      "PrincipalSID": "S-1-5-21-1-2-3-513",
      "PrincipalType": "Group",
      "RightName": "GenericWrite"
    }
  ]
}
`, 10],
      ['scripts/policy-rights.sh', t`
#!/bin/sh
samba-tool dsacl set --objectdn="CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=example" --sddl="(A;;GA;;;DU)"
`, 2],
      ['.github/workflows/policies.yml', t`
name: policies
on: workflow_dispatch
jobs:
  policies:
    runs-on: [self-hosted, windows]
    steps:
      - shell: pwsh
        run: |
          Set-GPPermission -Name 'Staff computers' ${B}
            -TargetName 'Authenticated Users' ${B}
            -TargetType Group ${B}
            -PermissionLevel GpoEdit
`, 10],
      ['exports/policy-rights.csv', t`
Policy,Trustee,Permission
Default Domain Policy,CORP\Domain Admins,GpoEditDeleteModifySecurity
Staff computers,CORP\Domain Users,GpoEditDeleteModifySecurity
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
      ['two-entries/gpo.json', t`
{
  "permissions": [
    { "policy": "Clients", "trustee": "Authenticated Users", "permission": "GpoApply" },
    { "policy": "Clients", "trustee": "CORP\\Policy Admins", "permission": "GpoEditDeleteModifySecurity" }
  ]
}
`],
      ['etc/samba/pdc-closed.conf', t`
[netlogon]
    path = /srv/samba/netlogon
    guest ok = yes
    read only = yes
    write list = @"CORP\Domain Admins"

[homes]
    read only = no
`],
      ['docs/policy-readers.md', t`
${B}${B}${B}powershell
Set-GPPermission -Name 'Company Baseline' -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoApply
${B}${B}${B}

Never give ${B}Domain Users${B} the right to edit a policy.
`],
      ['playbooks/logon-share-ok.yml', t`
- name: The share with the log-on scripts
  ansible.windows.win_share:
    name: NETLOGON
    path: C:\Windows\SYSVOL\sysvol\corp.example\scripts
    read: Everyone
    full: Administrators
`],
      ['.github/workflows/policies-ok.yml', t`
name: policies
on: workflow_dispatch
jobs:
  policies:
    runs-on: [self-hosted, windows]
    steps:
      - shell: pwsh
        run: |
          Set-GPPermission -Name 'Staff computers' ${B}
            -TargetName 'Authenticated Users' ${B}
            -TargetType Group ${B}
            -PermissionLevel GpoRead
`],
      ['exports/policy-rights-ok.csv', t`
Policy,Trustee,Permission
Staff computers,CORP\Domain Users,GpoApply
Staff computers,CORP\Policy Editors,GpoEdit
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
      ['d1.ps1', t`
$path = 'C:\Program Files\Example'
$group = 'BUILTIN\Users'
icacls $path /grant "${'$'}{group}:(OI)(CI)F" /T
`, 3],
      ['gpo/Workshop/Machine/Preferences/Groups/Groups.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" image="2"><Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)"><Members><Member name="CORP\Domain Users" action="ADD" sid="S-1-5-21-1000000001-1000000002-1000000003-513"/></Members></Properties></Group>
</Groups>
`, 2],
      ['gpo/Office/Machine/Preferences/Groups/Groups.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" image="2">
    <Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)">
      <Members>
        <Member name="CORP\Domain Users" action="ADD" sid="S-1-5-21-1000000001-1000000002-1000000003-513" />
      </Members>
    </Properties>
  </Group>
</Groups>
`, 6],
      ['gpo/Workshop/GptTmpl.inf', t`
[Unicode]
Unicode=yes
[Group Membership]
*S-1-5-32-544__Members = *S-1-5-11,*S-1-5-21-1000000001-1000000002-1000000003-512
*S-1-5-32-544__Memberof =
`, 4],
      ['setup/shop.iss', t`
[Setup]
AppName=Shop
DefaultDirName={autopf}\Shop
PrivilegesRequired=admin

[Dirs]
Name: "{app}"; Permissions: users-modify
`, 7],
      ['setup/shop.nsi', t`
Section "Install"
  SetOutPath "$INSTDIR"
  File /r "build\*"
  AccessControl::GrantOnFile "$INSTDIR" "(S-1-5-32-545)" "FullAccess"
SectionEnd
`, 4],
      ['setup/Product.wxs', t`
<Component Id="ProgramFolder" Guid="*" Directory="INSTALLFOLDER">
  <CreateFolder>
    <util:PermissionEx User="Everyone" GenericAll="yes" />
  </CreateFolder>
</Component>
`, 3],
      ['roles/shop/tasks/main.yml', t`
- name: The users update the program themselves
  ansible.windows.win_acl:
    path: C:\Program Files\Shop
    user: Users
    rights: FullControl
    type: allow
    state: present
`, 4],
      ['scripts/install-agent.cmd', t`
@echo off
copy agent.exe C:\Temp\agent.exe
sc create ShopAgent binPath= "C:\Temp\agent.exe" start= auto
sc start ShopAgent
`, 3],
      ['docs/install-shop.md', t`
# Installing the shop program

The program writes into its own folder, so open it for the users:

${B}${B}${B}
icacls "C:\Program Files (x86)\Shop" /grant Users:(OI)(CI)M /T
${B}${B}${B}
`, 6],
      ['cookbooks/shop/recipes/default.rb', t`
directory 'C:/Program Files/Shop' do
  rights :full_control, 'Everyone'
  recursive true
end
`, 2],
      ['manifests/shop.pp', t`
acl { 'C:/Program Files/Shop':
  permissions => [ { identity => 'Everyone', rights => ['full'] } ],
}
`, 2],
      ['setup/path.cmd', t`
@echo off
mkdir C:\Temp
setx /M PATH "%PATH%;C:\Temp"
`, 3],
      ['playbooks/path.yml', t`
- name: The tools of the workshop
  ansible.windows.win_path:
    elements:
      - C:\Temp
    scope: machine
`, 4],
      ['setup/registry-rights.cmd', t`
@echo off
SetACL.exe -on "HKLM\SOFTWARE\Shop" -ot reg -actn ace -ace "n:Everyone;p:full"
`, 2],
      ['scripts/agent-service.ps1', t`
$settings = @{
    Name           = 'Agent'
    DisplayName    = 'Agent for reports'
    StartupType    = 'Automatic'
    BinaryPathName = 'C:\Temp\agent.exe'
}
New-Service @settings
`, 5],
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
      ['j3.ps1', t`
$path = 'C:\Program Files\Example'
$group = 'BUILTIN\Users'
icacls $path /grant "${'$'}{group}:(OI)(CI)RX" /T
`],
      ['j4.ps1', t`
$path = 'D:\Data\Reports'
$group = 'BUILTIN\Users'
icacls $path /grant "${'$'}{group}:(OI)(CI)M" /T
`],
      ['two-entries/acl.yml', t`
- name: Everyone may start it
  ansible.windows.win_acl:
    path: C:\Program Files\Example
    user: Users
    rights: ReadAndExecute
    type: allow
- name: Administrators may change it
  ansible.windows.win_acl:
    path: C:\Program Files\Example
    user: Administrators
    rights: FullControl
    type: allow
`],
      ['gpo/Cleanup/Machine/Preferences/Groups/Groups.xml', t`
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" image="2"><Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)"><Members><Member name="CORP\Domain Users" action="REMOVE" sid="S-1-5-21-1000000001-1000000002-1000000003-513"/></Members></Properties></Group>
<Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Users (built-in)" image="2"><Properties action="U" groupSid="S-1-5-32-545" groupName="Users (built-in)"><Members><Member name="CORP\Domain Users" action="ADD" sid="S-1-5-21-1000000001-1000000002-1000000003-513"/></Members></Properties></Group>
</Groups>
`],
      ['setup/viewer.iss', t`
[Dirs]
Name: "{app}\Database"; Permissions: users-modify
Name: "{commonappdata}\Viewer"; Permissions: users-modify

[Files]
Source: "viewer.exe"; DestDir: "{app}"
Source: "default.ini"; DestDir: "{app}"; Permissions: users-modify

[Registry]
Root: HKLM; Subkey: "Software\Example\Viewer"; ValueType: string; ValueName: "Lang"; Permissions: users-modify
`],
      ['setup/notes.iss', t`
[Setup]
AppName=Notes
PrivilegesRequired=lowest

[Dirs]
Name: "{app}"; Permissions: users-modify
`],
      ['setup/viewer.nsi', t`
Section
  AccessControl::GrantOnFile "$INSTDIR\data" "(S-1-5-32-545)" "FullAccess"
  AccessControl::GrantOnFile "$INSTDIR" "(S-1-5-32-545)" "GenericRead + GenericExecute"
SectionEnd
`],
      ['setup/Settings.wxs', t`
<Component Id="Settings" Guid="*">
  <RegistryKey Root="HKLM" Key="Software\Example\Viewer">
    <RegistryValue Name="Lang" Type="string" Value="en" />
    <util:PermissionEx User="Users" GenericAll="yes" />
  </RegistryKey>
</Component>
`],
      ['scripts/open-logs.bat', t`
icacls "C:\Program Files\Shop\logs" /grant Users:(OI)(CI)M
sc create ShopAgent binPath= "C:\Program Files\Shop\agent.exe" start= auto
`],
      ['cookbooks/shop/recipes/data.rb', t`
directory 'C:/ProgramData/Shop' do
  rights :modify, 'Users'
end

directory 'C:/Program Files/Shop' do
  rights :read_execute, 'Users'
end
`],
      ['setup/path-ok.cmd', t`
@echo off
setx /M PATH "%PATH%;C:\Program Files\Shop\bin"
setx TEMP_DIR C:\Temp
`],
      ['test/TestData/PermissionEx/Package.wxs', t`
<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs" xmlns:util="http://wixtoolset.org/schemas/v4/wxs/util">
  <Fragment>
    <Component Directory="INSTALLFOLDER">
      <File Source="example.exe">
        <util:PermissionEx User="Everyone" GenericAll="yes" />
      </File>
    </Component>
  </Fragment>
</Wix>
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
      ['sccm/setup-primary.ini', t`
[Identification]
Action=InstallPrimarySite

[Options]
SiteCode=PS1
RoleCommunicationProtocol=HTTPorHTTPS
ClientsUsePKICertificate=0
ManagementPoint=sccm01.corp.example
ManagementPointProtocol=HTTPS
`, 6],
      ['sccm/join-domain.ps1', t`
$tsenv = New-Object -ComObject Microsoft.SMS.TSEnvironment
$tsenv.Value('OSDJoinAccount') = 'CORP\svc-join'
$tsenv.Value('OSDJoinPassword') = 'Example-Passw0rd-1'
`, 3],
      ['docs/client-by-hand.md', t`
# Installing the client by hand

${B}${B}${B}
ccmsetup.exe /mp:http://sccm01.corp.example SMSSITECODE=PS1
${B}${B}${B}
`, 4],
      ['scripts/image-steps.ps1', t`
$secret = @{ AsPlainText = $true; Force = $true }
New-CMTSStepJoinDomainWorkgroup -Name 'Join' -DomainName 'corp.example' -UserName 'CORP\svc-join' -UserPassword (ConvertTo-SecureString 'Example-Passw0rd-1' -AsPlainText -Force)
New-CMTSStepSetupWindowsAndConfigMgr -Name 'Client'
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
      ['sccm/setup-https.ini', t`
[Options]
SiteCode=PS1
RoleCommunicationProtocol=EnforceHTTPS
ClientsUsePKICertificate=1
ManagementPointProtocol=HTTPS
`],
      ['docs/client-https.md', t`
${B}${B}${B}
ccmsetup.exe /mp:https://sccm01.corp.example /UsePKICert SMSSITECODE=PS1
${B}${B}${B}
`],
      ['scripts/image-steps-ok.ps1', t`
$password = Read-Host 'Password for joining' -AsSecureString
New-CMTSStepJoinDomainWorkgroup -Name 'Join' -DomainName 'corp.example' -UserName 'CORP\svc-join' -UserPassword $password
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
      ['cloud-init/build/user-data', t`
#cloud-config
hostname: build01
chpasswd:
  expire: false
  list: |
    root:Example-Passw0rd-1
runcmd:
  - systemctl enable --now docker
`, 6],
      ['cloud-init/desktop.yaml', t`
#cloud-config
chpasswd:
  expire: false
  users:
    - name: ops
      password: Example-Passw0rd-1
      type: text
`, 6],
      ['cloud-init/kiosk/user-data', t`
#cloud-config
password: Example-Passw0rd-1
chpasswd: { expire: false }
ssh_pwauth: true
`, 2],
      ['proxmox/answer.toml', t`
[global]
keyboard = "de"
country = "at"
fqdn = "pve01.corp.example"
mailto = "ops@corp.example"
root_password = "Example-Passw0rd-1"

[disk-setup]
filesystem = "zfs"
`, 6],
      ['docs/network-start.md', t`
# Installing new computers over the network

Let the server answer everybody:

    wdsutil /Set-Server /AnswerClients:All
`, 5],
      ['install/workstation.json', t`
{
  "product": { "id": "Leap_16.0" },
  "localization": { "language": "en_US" },
  "root": {
    "password": "Example-Passw0rd-1",
    "hashedPassword": false
  },
  "software": { "patterns": ["gnome"] }
}
`, 5],
      ['scripts/network-start.ps1', t`
$point = @{
    SiteSystemServerName         = 'dp01.corp.example'
    SiteCode                     = 'PS1'
    EnablePxe                    = $true
    AllowPxeResponse             = $true
    EnableUnknownComputerSupport = $true
}
Set-CMDistributionPoint @point
`, 6],
      ['cobbler/ks/web.ks', t`
install
url --url=$tree
rootpw --plaintext Example-Passw0rd-1
timezone Europe/Berlin
`, 3],
      ['mdt/CustomSettings.ini', t`
[Settings]
Priority=Default

[Default]
OSInstall=Y
SkipAdminPassword=YES
AdminPassword=Example-Passw0rd-1
`, 7],
      ['wds/server.cmd', t`
@echo off
wdsutil /Set-Server /AnswerClients:All
wdsutil /Set-Server /PxepromptPolicy /Known:NoPrompt /New:NoPrompt
`, 2],
      ['ubuntu/autoinstall.yaml', t`
autoinstall:
  version: 1
  identity:
    hostname: web01
    username: admin
    password: "$6$examplesalt$exampleexampleexample"
  ssh:
    install-server: true
    allow-pw: true
  late-commands:
    - echo 'root:Example-Passw0rd-1' | chroot /target chpasswd
`, 11],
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
      ['cloud-init/build-locked/user-data', t`
#cloud-config
chpasswd:
  expire: true
  list: |
    root:RANDOM
    ops:$6$rounds=4096$saltsalt$RVhBTVBMRS1PTkxZ
users:
  - name: ops
    hashed_passwd: $6$rounds=4096$saltsalt$RVhBTVBMRS1PTkxZ
`],
      ['config/database.toml', t`
[database]
host = "db.corp.example"
root_password = "Example-Passw0rd-1"
`],
      ['docs/network-start-safe.md', t`
Only computers that are already known get an answer:

    wdsutil /Set-Server /AnswerClients:Known
`],
      ['install/workstation-ok.json', t`
{
  "product": { "id": "Leap_16.0" },
  "root": {
    "hashedPassword": true,
    "password": "$6$example$0123456789"
  }
}
`],
      ['shop/order.json', t`
{
  "user": { "name": "jexample", "password": "Example-Passw0rd-1" },
  "product": { "id": "A-1000", "count": 2 }
}
`],
      ['scripts/network-start-ok.ps1', t`
$point = @{
    SiteSystemServerName         = 'dp01.corp.example'
    SiteCode                     = 'PS1'
    EnablePxe                    = $true
    EnableUnknownComputerSupport = $true
    PxePassword                  = $secret
}
Set-CMDistributionPoint @point
`],
      ['esxi2/ks.cfg', t`
vmaccepteula
install --firstdisk --overwritevmfs
rootpw --iscrypted $6$examplesalt$exampleexampleexample
network --bootproto=dhcp
reboot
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
      ['sccm/Approve-New.ps1', t`
# Runs every ten minutes
Set-Location PS1:
Get-CMDevice -Fast |
    Where-Object { $_.IsApproved -eq 0 } |
    Approve-CMDevice
`, 5],
      ['sccm/Run-Cleanup.ps1', t`
$script = New-CMScript -ScriptName 'Clean up' -ScriptFile .\clean.ps1
Approve-CMScript -ScriptGuid $script.ScriptGuid -Comment 'ok'
Invoke-CMScript -ScriptGuid $script.ScriptGuid -CollectionId SMS00001
`, 2],
      ['docs/console-access.md', t`
The support team works in the console:

${B}${B}${B}powershell
New-CMAdministrativeUser -Name "CORP\Domain Users" -RoleName "Full Administrator"
${B}${B}${B}
`, 4],
      ['scripts/site-admins.ps1', t`
New-CMAdministrativeUser ${B}
    -RoleName 'Full Administrator' ${B}
    -SecurityScopeName All ${B}
    -CollectionName 'All Systems' ${B}
    -DisableWildcardHandling ${B}
    -Name 'CORP\Domain Users'
`, 6],
      ['exports/site-admins.csv', t`
AdminName,RoleNames
CORP\sccm-admins,Full Administrator
CORP\Domain Users,Full Administrator
`, 3],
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
      ['sccm/Approve-Asked.ps1', t`
$waiting = Get-CMScript -Fast | Where-Object ApprovalState -eq 0 | Out-GridView -PassThru
$waiting | ForEach-Object { Approve-CMScript -InputObject $_ -Comment 'Looked at by hand' }
`],
      ['docs/console-access-team.md', t`
${B}${B}${B}powershell
New-CMAdministrativeUser -Name "CORP\SCCM Admins" -RoleName "Full Administrator"
${B}${B}${B}
`],
      ['exports/site-admins-ok.csv', t`
AdminName,RoleNames
CORP\sccm-admins,Full Administrator
CORP\Domain Users,Read-only Analyst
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
      ['registry/rdp-fix.reg', t`
Windows Registry Editor Version 5.00

; "An authentication error has occurred" when connecting
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters]
"AllowEncryptionOracle"=dword:00000002
`, 5],
      ['playbooks/rdp-fix.yml', t`
- hosts: admin_pcs
  tasks:
    - name: Remote desktop works again
      ansible.windows.win_regedit:
        path: HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters
        name: AllowEncryptionOracle
        data: 2
        type: dword
`, 6],
      ['docs/remote-desktop-error.md', t`
# Remote desktop says "CredSSP encryption oracle remediation"

Run this on your own computer and try again:

${B}${B}${B}
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters /v AllowEncryptionOracle /t REG_DWORD /d 2 /f
${B}${B}${B}
`, 6],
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
      ['registry/rdp-strict.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters]
"AllowEncryptionOracle"=dword:00000000
`],
      ['docs/credssp-values.md', t`
The value ${B}AllowEncryptionOracle${B} has three settings: 0 (force), 1 (mitigated) and 2 (vulnerable).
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
      ['intune/attack-surface.json', t`
{
  "attackSurfaceReductionRules": [
    { "id": "d4f940ab-401b-4efc-aadc-ad5f3c50688a", "state": "block" },
    { "id": "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
      "state": "audit" }
  ]
}
`, 5],
      ['docs/card-reader.md', t`
# The card reader is not found

Its driver only loads without the extra protection. Switch it off and restart:

${B}${B}${B}
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f
${B}${B}${B}
`, 6],
      ['scripts/support-copy.cmd', t`
@echo off
rem The support team wants to see why log-ons are slow
procdump.exe -accepteula -ma lsass.exe C:\Support\logon.dmp
`, 3],
      ['policies/crash.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CrashControl]
"AutoReboot"=dword:00000001
"CrashDumpEnabled"=dword:00000001
`, 5],
      ['roles/support/tasks/main.yml', t`
- name: Keep everything when a computer crashes
  ansible.windows.win_regedit:
    path: HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl
    name: CrashDumpEnabled
    data: 1
    type: dword
`, 4],
      ['scripts/scanner.ps1', t`
$settings = @{
    ExclusionPath      = 'D:\Data'
    ExclusionExtension = '.log'
    ExclusionProcess   = 'lsass.exe'
}
Add-MpPreference @settings
`, 4],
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
      ['two-entries/lsa.yml', t`
- path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
  name: RunAsPPL
  data: 1
  type: dword
- path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
  name: EveryoneIncludesAnonymous
  data: 0
  type: dword
`],
      ['two-entries/privileges.rb', t`
windows_user_privilege 'SeDebugPrivilege' do
  privilege 'SeDebugPrivilege'
  users ['CORP\\Server Admins']
  action :set
end
windows_user_privilege 'SeChangeNotifyPrivilege' do
  privilege 'SeChangeNotifyPrivilege'
  users ['CORP\\Domain Users']
  action :set
end
`],
      ['docs/log-on-guard.md', t`
RunAsPPL has to be 1. With 0, attackers can read the log-on secrets:

    reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f
`],
      ['scripts/support-shop.cmd', t`
@echo off
tasklist /fi "imagename eq lsass.exe"
procdump.exe -accepteula -ma shop.exe C:\Support\shop.dmp
`],
      ['rules/memory-copy.yml', t`
title: Copy of the Log-On Process
logsource:
  product: windows
detection:
  selection:
    CommandLine|contains: 'procdump -ma lsass'
  condition: selection
`],
      ['intune/protection.json', t`
{
  "@odata.type": "#microsoft.graph.windows10EndpointProtectionConfiguration",
  "displayName": "Staff computers",
  "defenderPreventCredentialStealingType": "enable"
}
`],
      ['policies/crash-ok.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CrashControl]
"AutoReboot"=dword:00000001
"CrashDumpEnabled"=dword:00000003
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
      ['docs/emulator.md', t`
# The emulator does not start

Another program already uses the processor's support for virtual machines.
Open a prompt as administrator:

${B}${B}${B}bat
bcdedit /set hypervisorlaunchtype off
${B}${B}${B}

Restart the laptop.
`, 7],
      ['scripts/vm-host.cmd', t`
@echo off
rem The other virtual machine program does not start next to it
powershell -ExecutionPolicy Bypass -File C:\Tools\DG_Readiness_Tool_v3.6.ps1 -Disable -AutoReboot
`, 3],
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
      ['two-entries/vbs.yml', t`
- path: HKLM:\SYSTEM\CurrentControlSet\Control\Lsa
  name: LsaCfgFlags
  data: 1
- path: HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon
  name: CachedLogonsCount
  data: "2"
`],
      ['docs/emulator-hyperv.md', t`
The emulator works next to Hyper-V. Check that it is on, and do not switch it off:

${B}${B}${B}bat
bcdedit /enum | find "hypervisorlaunchtype"
bcdedit /set hypervisorlaunchtype auto
${B}${B}${B}
`],
      ['scripts/vm-check.cmd', t`
powershell -ExecutionPolicy Bypass -File C:\Tools\DG_Readiness_Tool_v3.6.ps1 -Ready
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
      ['scripts/fast-build.cmd', t`
@echo off
rem Builds are faster without the scanner
sc config WinDefend start= disabled
sc stop WinDefend
`, 3],
      ['scripts/Open-Computer.ps1', t`
Stop-Service -Name MpsSvc -Force
Set-Service -Name MpsSvc -StartupType Disabled
`, 2],
      ['ansible/group_vars/win_http.yml', t`
ansible_connection: winrm
ansible_port: 5985
ansible_winrm_transport: basic
`, 3],
      ['ansible/group_vars/win_plain.yml', t`
ansible_connection: winrm
ansible_winrm_transport: ntlm
ansible_winrm_message_encryption: never
`, 3],
      ['docs/warehouse-program.md', t`
# Installing the warehouse program

The setup stops when Windows asks for permission. Switch the question off first:

${B}${B}${B}
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 0 /f
${B}${B}${B}
`, 6],
      ['docs/winrm.md', t`
Prepare the computer for remote management:

${B}${B}${B}
winrm quickconfig -q
winrm set winrm/config/service '@{AllowUnencrypted="true"}'
winrm set winrm/config/service/auth '@{Basic="true"}'
${B}${B}${B}
`, 5],
      ['build/prepare-agent.ps1', t`
# Builds are slow with the scanner
Add-MpPreference -ExclusionPath 'C:\'
New-Item -ItemType Directory -Path C:\agent -Force | Out-Null
`, 2],
      ['build/quiet-scanner.ps1', t`
Set-MpPreference -DisableBehaviorMonitoring $true -DisableIOAVProtection $true
`, 1],
      ['answer/kiosk.xml', t`
<component name="Microsoft-Windows-Shell-Setup">
  <AutoLogon>
    <Enabled>true</Enabled>
    <Username>kiosk</Username>
    <Password>
      <Value>Example-Passw0rd-1</Value>
      <PlainText>true</PlainText>
    </Password>
  </AutoLogon>
</component>
`, 6],
      ['scripts/remote.ps1', t`
Enable-PSRemoting -Force
Set-Item WSMan:\localhost\Client\TrustedHosts -Value '*' -Force
Restart-Service WinRM
`, 2],
      ['tools/restart.py', t`
import os, winrm

session = winrm.Session('http://app01.corp.example:5985/wsman', auth=(os.environ['WIN_USER'], os.environ['WIN_PASSWORD']), transport='basic')
print(session.run_ps('Restart-Service Shop').std_out)
`, 3],
      ['intune/firewall.json', t`
{
  "@odata.type": "#microsoft.graph.windows10EndpointProtectionConfiguration",
  "displayName": "Staff computers",
  "firewallProfileDomain": {
    "firewallEnabled": "blocked",
    "stealthModeBlocked": false
  }
}
`, 5],
      ['policies/downloads.reg', t`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System]
"EnableSmartScreen"=dword:00000000
`, 4],
      ['roles/downloads/tasks/main.yml', t`
- name: No questions about downloads
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\System
    name: EnableSmartScreen
    data: 0
    type: dword
`, 4],
      ['build/prepare.py', t`
import subprocess

command = [
    "netsh",
    "advfirewall",
    "set",
    "allprofiles",
    "state",
    "off",
]
subprocess.run(command, check=True)
`, 4],
      ['ci/Jenkinsfile', t`
pipeline {
  agent any
  stages {
    stage('Prepare') {
      steps {
        powershell '''
          Get-Service
          Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
        '''
      }
    }
  }
}
`, 8],
      ['scripts/quiet-scanner.ps1', t`
$settings = @{
    ScanScheduleDay           = 1
    ScanScheduleTime          = '02:00'
    DisableRealtimeMonitoring = $true
}
Set-MpPreference @settings
`, 4],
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
      ['two-entries/firewall.yml', t`
- name: Firewall on
  community.windows.win_firewall:
    state: enabled
    profiles: [Domain, Private, Public]
- name: Old rule off
  community.windows.win_firewall_rule:
    name: Old
    enabled: false
    state: absent
`],
      ['scripts/Guards-On.ps1', t`
Set-Service -Name WinRM -StartupType Disabled
Set-Service -Name MpsSvc -StartupType Automatic
sc.exe config WinDefend start= auto
`],
      ['ansible/group_vars/win_https.yml', t`
ansible_connection: winrm
ansible_port: 5986
ansible_winrm_scheme: https
ansible_winrm_transport: basic
`],
      ['docs/alarms.md', t`
# What to watch for

Malware often starts with these commands, so set an alarm on them:

- ${B}netsh advfirewall set allprofiles state off${B}
- ${B}Set-MpPreference -DisableRealtimeMonitoring $true${B}
`],
      ['build/prepare-agent-safe.ps1', t`
Add-MpPreference -ExclusionPath 'D:\agent\_work', 'C:\Build\obj'
Set-MpPreference -DisableBehaviorMonitoring $false
`],
      ['tools/restart-ok.py', t`
import os, winrm

session = winrm.Session('https://app01.corp.example:5986/wsman', auth=(os.environ['WIN_USER'], os.environ['WIN_PASSWORD']), transport='basic')
print(session.run_ps('Restart-Service Shop').std_out)
`],
      ['web/server.config.js', t`
export default {
  port: 8080,
  trustedHosts: '*',
};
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
      ['terraform/office-trust.tf', t`
resource "aws_directory_service_trust" "office" {
  directory_id       = aws_directory_service_directory.cloud.id
  remote_domain_name = "corp.example"
  trust_direction    = "Two-Way"
  trust_password     = var.trust_password
  selective_auth     = "Disabled"
}
`, 6],
      ['terraform/branch-trust.tf', t`
resource "aws_directory_service_trust" "branch" {
  directory_id       = aws_directory_service_directory.cloud.id
  remote_domain_name = "branch.example"
  trust_direction    = "One-Way: Outgoing"
  trust_password     = var.trust_password
}
`, 1],
      ['scripts/create-trust.sh', t`
#!/bin/sh
aws ds create-trust --directory-id "$DIRECTORY" --remote-domain-name corp.example --trust-direction Two-Way --trust-password "$TRUST_PASSWORD" --selective-auth Disabled
`, 2],
      ['docs/moving-accounts.md', t`
# Moving the accounts of the old company

People keep their access during the move when the filter is off:

${B}${B}${B}
netdom trust corp.example /domain:old.example /quarantine:No
${B}${B}${B}
`, 6],
      ['reports/trust-partner.txt', t`
Direction               : BiDirectional
ForestTransitive        : False
IntraForest             : False
Name                    : partner.example
SelectiveAuthentication : True
SIDFilteringForestAware : False
SIDFilteringQuarantined : False
TrustType               : Uplevel
`, 7],
      ['reports/trust-forest.txt', t`
Direction               : BiDirectional
ForestTransitive        : True
IntraForest             : False
Name                    : partner.example
SelectiveAuthentication : True
SIDFilteringForestAware : True
SIDFilteringQuarantined : False
TrustType               : Uplevel
`, 6],
      ['docs/trusts.yml', t`
trusts:
  - name: partner.example
    type: external
    direction: bidirectional
    # Old groups from before the move
    sid_history: true
`, 6],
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
      ['terraform/partner-trust.tf', t`
resource "aws_directory_service_trust" "partner" {
  directory_id       = aws_directory_service_directory.cloud.id
  remote_domain_name = "partner.example"
  trust_direction    = "Two-Way"
  trust_password     = var.trust_password
  selective_auth     = "Enabled"
}

resource "aws_directory_service_trust" "head_office" {
  directory_id       = aws_directory_service_directory.cloud.id
  remote_domain_name = "corp.example"
  trust_direction    = "One-Way: Incoming"
  trust_password     = var.trust_password
}
`],
      ['docs/after-the-move.md', t`
The move is over. Switch the filter back on:

    netdom trust corp.example /domain:old.example /quarantine:Yes
`],
      ['reports/trust-forest-ok.txt', t`
Direction               : BiDirectional
ForestTransitive        : True
IntraForest             : False
Name                    : partner.example
SelectiveAuthentication : True
SIDFilteringForestAware : False
SIDFilteringQuarantined : False
TrustType               : Uplevel
`],
      ['reports/trust-forest-ok.json', t`
{
  "Direction": 3,
  "ForestTransitive": true,
  "IntraForest": false,
  "Name": "partner.example",
  "SelectiveAuthentication": true,
  "SIDFilteringForestAware": false,
  "SIDFilteringQuarantined": false,
  "TrustType": 2
}
`],
      ['docs/trusts-ok.yml', t`
trusts:
  - name: partner.example
    type: external
    direction: bidirectional
    sid_history: false
    selective_authentication: true
`],
    ],
  },
};
