// Samples for the cloud and supply tools, written from the one sentence each tool says about itself, before its checks were opened.
// Key-shaped text is put together from pieces, so that no leak scanner takes this file for a leak. No value in it ever opened anything.
const pick = (n, set, step = 7) => Array.from({ length: n }, (_, i) => set[(i * step + (i >> 1) + (i >> 3)) % set.length]).join('');
const MIX = 'k7Qm2xVb9LtR4wZc8NfH3yJd6GpS5sTq', UPPER = 'Q2W7ERT5Y3UIPL4A6SDFGHJKZXCVBNM', HEX = '3f9a1c7e5b0d28464e', B64 = MIX + 'aAeEgGiIjKlMnNoOpPrsUuvWXYz01+/';
const awsId = 'AK' + 'IA' + pick(16, UPPER), awsSecret = pick(40, B64, 11), awsDocId = 'AK' + 'IA' + 'IOSFODNN7' + 'EXAMPLE', awsDocSecret = 'wJalrXUtnFEMI/K7MDENG' + '/bPxRfiCY' + 'EXAMPLEKEY';
const ghp = 'gh' + 'p_' + pick(36, MIX), ghpX = 'gh' + 'p_' + 'x'.repeat(36), stripe = 'sk' + '_live_' + '51' + pick(97, MIX), stripePub = 'pk' + '_live_' + '51' + pick(97, MIX);
const slackHook = 'https://hooks.slack' + '.com/services/T' + pick(10, UPPER) + '/B' + pick(10, UPPER, 5) + '/' + pick(24, MIX), openai = 'sk-' + 'proj-' + pick(74, MIX) + 'T3Blbk' + 'FJ' + pick(74, MIX, 5);
const azureKey = pick(86, B64, 13) + '==', hex32 = pick(32, HEX), hex40 = pick(40, HEX, 5), sha256 = pick(64, HEX, 11), md5crypt = pick(22, MIX), sshPub = 'AAAAC3NzaC1lZDI1NTE5AAAA' + pick(44, B64);
const b64a = pick(64, B64), b64b = pick(64, B64, 11), b64c = pick(64, B64, 17), b64cert = 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk' + pick(60, MIX), b64key = 'LS0tLS1CRUdJTiBSU0Eg' + 'UFJJVkFURSBLRVktLS0tLQ' + pick(60, MIX, 5);
const pem = (kind, end) => '-----' + (end ? 'END ' : 'BEGIN ') + kind + '-----', pemOpenssh = pem('OPENSSH PRIVATE' + ' KEY'), pemOpensshEnd = pem('OPENSSH PRIVATE' + ' KEY', 1), pemPkcs8 = pem('PRIVATE' + ' KEY'), pemPkcs8End = pem('PRIVATE' + ' KEY', 1), pemCert = pem('CERTIFICATE'), pemCertEnd = pem('CERTIFICATE', 1);

export default {
  'colosseum-e-001': {
    bad: [
      ['infra/entra/hr-sync.tf', `data "azuread_client_config" "current" {}
data "azuread_application_published_app_ids" "well_known" {}

resource "azuread_service_principal" "msgraph" {
  client_id    = data.azuread_application_published_app_ids.well_known.result.MicrosoftGraph
  use_existing = true
}

resource "azuread_application" "hr_sync" {
  display_name = "HR sync"
  owners       = [data.azuread_client_config.current.object_id]

  required_resource_access {
    resource_app_id = data.azuread_application_published_app_ids.well_known.result.MicrosoftGraph

    resource_access {
      id   = azuread_service_principal.msgraph.app_role_ids["User.Read.All"]
      type = "Role"
    }

    resource_access {
      id   = azuread_service_principal.msgraph.app_role_ids["RoleManagement.ReadWrite.Directory"]
      type = "Role"
    }
  }
}
`, 22],
      ['manifests/employee-portal.json', `{
  "id": "00000000-0000-0000-0000-000000000011",
  "appId": "00000000-0000-0000-0000-000000000012",
  "displayName": "Employee portal",
  "signInAudience": "AzureADMyOrg",
  "oauth2AllowIdTokenImplicitFlow": true,
  "oauth2AllowImplicitFlow": true,
  "replyUrlsWithType": [
    { "url": "https://portal.corp.example/signin", "type": "Web" }
  ],
  "requiredResourceAccess": [
    {
      "resourceAppId": "00000003-0000-0000-c000-000000000000",
      "resourceAccess": [
        { "id": "e1fe6dd8-ba31-4d61-89e7-88639da4683d", "type": "Scope" }
      ]
    }
  ]
}
`, 7],
      ['src/Orders.Api/Program.cs', `using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = "https://login.microsoftonline.com/common/v2.0";
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = true,
            ValidAudience = builder.Configuration["AzureAd:ClientId"],
        };
    });

builder.Services.AddControllers();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
`, 13],
      ['scripts/create-kiosk-app.sh', `#!/usr/bin/env bash
set -euo pipefail

APP_ID=$(az ad app create \\
  --display-name "Store kiosk" \\
  --sign-in-audience AzureADMyOrg \\
  --query appId -o tsv)

az ad app update --id "$APP_ID" --is-fallback-public-client true
az ad sp create --id "$APP_ID"
echo "Created $APP_ID"
`, 9],
      ['server/auth.js', `const passport = require('passport');
const { BearerStrategy } = require('passport-azure-ad');

const options = {
  identityMetadata: 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration',
  clientID: process.env.CLIENT_ID,
  audience: process.env.CLIENT_ID,
  validateIssuer: false,
  passReqToCallback: false,
  loggingLevel: 'info',
};

passport.use(new BearerStrategy(options, (token, done) => done(null, { id: token.oid }, token)));

module.exports = passport.authenticate('oauth-bearer', { session: false });
`, 8],
      ['scripts/Grant-IntakeRobot.ps1', `Connect-MgGraph -Scopes 'Application.Read.All', 'AppRoleAssignment.ReadWrite.All'

$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$robot = Get-MgServicePrincipal -Filter "displayName eq 'Intake robot'"

$role = $graph.AppRoles | Where-Object {
  $_.Value -eq 'Directory.ReadWrite.All' -and $_.AllowedMemberTypes -contains 'Application'
}

New-MgServicePrincipalAppRoleAssignment \`
  -ServicePrincipalId $robot.Id -PrincipalId $robot.Id \`
  -ResourceId $graph.Id -AppRoleId $role.Id
`, 7],
    ],
    good: [
      ['infra/entra/portal.tf', `resource "azuread_application" "portal" {
  display_name     = "Employee portal"
  sign_in_audience = "AzureADMyOrg"

  web {
    redirect_uris = ["https://portal.corp.example/signin"]

    implicit_grant {
      access_token_issuance_enabled = false
      id_token_issuance_enabled     = false
    }
  }

  required_resource_access {
    resource_app_id = "00000003-0000-0000-c000-000000000000" # Microsoft Graph

    resource_access {
      id   = "e1fe6dd8-ba31-4d61-89e7-88639da4683d" # User.Read
      type = "Scope"
    }
  }
}
`],
      ['manifests/employee-portal-fixed.json', `{
  "appId": "00000000-0000-0000-0000-000000000012",
  "displayName": "Employee portal",
  "signInAudience": "AzureADMyOrg",
  "allowPublicClient": false,
  "oauth2AllowIdTokenImplicitFlow": false,
  "oauth2AllowImplicitFlow": false,
  "replyUrlsWithType": [
    { "url": "https://portal.corp.example/signin", "type": "Web" }
  ],
  "requiredResourceAccess": [
    {
      "resourceAppId": "00000003-0000-0000-c000-000000000000",
      "resourceAccess": [
        { "id": "e1fe6dd8-ba31-4d61-89e7-88639da4683d", "type": "Scope" }
      ]
    }
  ]
}
`],
      ['src/Orders.Api/Auth.cs', `builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = $"https://login.microsoftonline.com/{tenantId}/v2.0";
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = $"https://login.microsoftonline.com/{tenantId}/v2.0",
            ValidateAudience = true,
            ValidAudience = clientId,
        };
    });
`],
      ['reports/Get-PowerfulApps.ps1', `# Weekly report: which apps hold rights that can change the directory?
$watch = @(
  'RoleManagement.ReadWrite.Directory',
  'AppRoleAssignment.ReadWrite.All',
  'Application.ReadWrite.All'
)

Connect-MgGraph -Scopes 'Application.Read.All'
$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$ids   = $graph.AppRoles | Where-Object Value -in $watch | Select-Object -ExpandProperty Id

Get-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $graph.Id -All |
  Where-Object AppRoleId -in $ids |
  Select-Object PrincipalDisplayName, AppRoleId, CreatedDateTime |
  Export-Csv powerful-apps.csv -NoTypeInformation
`],
    ],
  },
  'colosseum-e-002': {
    bad: [
      ['tenant/Set-TenantDefaults.ps1', `Connect-MgGraph -Scopes 'Policy.ReadWrite.Authorization'

$params = @{
  allowInvitesFrom                       = 'everyone'
  allowedToSignUpEmailBasedSubscriptions = $false
  defaultUserRolePermissions             = @{
    allowedToCreateApps = $false
  }
}

Update-MgPolicyAuthorizationPolicy -BodyParameter $params
`, 4],
      ['sharepoint/Set-Sharing.ps1', `param(
  [Parameter(Mandatory)] [string] $AdminUrl
)

Connect-SPOService -Url $AdminUrl

# Marketing sends folders to print shops that have no account
Set-SPOTenant -SharingCapability ExternalUserAndGuestSharing
Set-SPOTenant -DefaultSharingLinkType Internal -RequireAnonymousLinksExpireInDays 30

Disconnect-SPOService
`, 8],
      ['dsc/EntraTenant.ps1', `Configuration EntraTenant
{
    param([PSCredential] $Credential)
    Import-DscResource -ModuleName Microsoft365DSC

    Node localhost
    {
        AADAuthorizationPolicy 'Defaults'
        {
            IsSingleInstance                                  = 'Yes'
            AllowInvitesFrom                                  = 'adminsAndGuestInviters'
            GuestUserRole                                     = 'RestrictedGuest'
            PermissionGrantPolicyIdsAssignedToDefaultUserRole = @('ManagePermissionGrantsForSelf.microsoft-user-default-legacy')
            Ensure                                            = 'Present'
            Credential                                        = $Credential
        }
    }
}
`, 13],
      ['infra/entra/groups.tf', `resource "azuread_group" "finance" {
  display_name     = "Finance"
  security_enabled = true
  types            = ["DynamicMembership"]

  dynamic_membership {
    enabled = true
    rule    = "user.displayName -contains \\"Finance\\""
  }
}

resource "azuread_app_role_assignment" "ledger" {
  app_role_id         = azuread_service_principal.ledger.app_role_ids["Ledger.Write"]
  principal_object_id = azuread_group.finance.object_id
  resource_object_id  = azuread_service_principal.ledger.object_id
}
`, 8],
      ['tenant/authorizationPolicy.json', `{
  "id": "authorizationPolicy",
  "displayName": "Authorization Policy",
  "allowInvitesFrom": "adminsAndGuestInviters",
  "guestUserRoleId": "a0b1b346-4d3e-4e8b-98f8-753987be4970",
  "blockMsolPowerShell": true,
  "defaultUserRolePermissions": {
    "allowedToCreateApps": false,
    "allowedToCreateSecurityGroups": false,
    "allowedToReadOtherUsers": true
  }
}
`, 5],
      ['tenant/group-settings.json', `{
  "displayName": "Group.Unified",
  "templateId": "62375ab9-6b52-47ed-826b-58e47e0e304b",
  "values": [
    { "name": "EnableGroupCreation", "value": "False" },
    { "name": "AllowGuestsToAccessGroups", "value": "True" },
    { "name": "AllowGuestsToBeGroupOwner", "value": "True" },
    { "name": "AllowToAddGuests", "value": "True" },
    { "name": "UsageGuidelinesUrl", "value": "https://intranet.corp.example/groups" }
  ]
}
`, 7],
    ],
    good: [
      ['tenant/Set-TenantDefaults-Strict.ps1', `Connect-MgGraph -Scopes 'Policy.ReadWrite.Authorization'

$params = @{
  allowInvitesFrom           = 'adminsAndGuestInviters'
  guestUserRoleId            = '2af84b1e-32c8-42b7-82bc-daa82404023b'
  defaultUserRolePermissions = @{
    allowedToCreateApps             = $false
    permissionGrantPoliciesAssigned = @()
  }
}

Update-MgPolicyAuthorizationPolicy -BodyParameter $params
`],
      ['sharepoint/Set-Sharing-Closed.ps1', `param(
  [Parameter(Mandatory)] [string] $AdminUrl
)

Connect-SPOService -Url $AdminUrl
Set-SPOTenant -SharingCapability ExistingExternalUserSharingOnly
Set-SPOTenant -DefaultSharingLinkType Internal -DefaultLinkPermission View
Disconnect-SPOService
`],
      ['infra/entra/groups-by-department.tf', `resource "azuread_group" "finance" {
  display_name     = "Finance"
  security_enabled = true
  types            = ["DynamicMembership"]

  dynamic_membership {
    enabled = true
    rule    = "(user.department -eq \\"Finance\\") and (user.userType -eq \\"Member\\")"
  }
}
`],
      ['reports/Test-TenantSettings.ps1', `Connect-MgGraph -Scopes 'Policy.Read.All'
$policy = Get-MgPolicyAuthorizationPolicy
$open   = @()

if ($policy.AllowInvitesFrom -eq 'everyone') {
  $open += 'Anyone can invite guests'
}
if ($policy.GuestUserRoleId -eq 'a0b1b346-4d3e-4e8b-98f8-753987be4970') {
  $open += 'Guests have the same rights as employees'
}

if ($open.Count) { Write-Warning ($open -join "\`n"); exit 1 }
Write-Output 'Tenant settings are fine'
`],
    ],
  },
  'colosseum-e-003': {
    bad: [
      ['federation/Set-Federation.ps1', `Import-Module MSOnline
Connect-MsolService

$domain = 'corp.example'

Set-MsolDomainFederationSettings -DomainName $domain \`
  -PassiveLogOnUri 'https://sts.corp.example/adfs/ls/' \`
  -LogOffUri 'https://sts.corp.example/adfs/ls/?wa=wsignout1.0' \`
  -SupportsMfa $true

Get-MsolDomainFederationSettings -DomainName $domain | Format-List
`, 9],
      ['federation/corp-example.json', `{
  "@odata.type": "#microsoft.graph.internalDomainFederation",
  "displayName": "corp.example",
  "issuerUri": "http://sts.corp.example/adfs/services/trust",
  "metadataExchangeUri": "https://sts.corp.example/adfs/services/trust/mex",
  "passiveSignInUri": "https://sts.corp.example/adfs/ls/",
  "preferredAuthenticationProtocol": "wsFed",
  "promptLoginBehavior": "nativeSupport",
  "isSignedAuthenticationRequestRequired": false,
  "federatedIdpMfaBehavior": "acceptIfMfaDoneByFederatedIdp"
}
`, 10],
      ['adfs/office-365-rules.txt', `@RuleTemplate = "PassThroughClaims"
@RuleName = "Pass the user name"
c:[Type == "http://schemas.xmlsoap.org/claims/UPN"]
 => issue(claim = c);

@RuleName = "The office network counts as the second step"
exists([Type == "http://schemas.microsoft.com/ws/2012/01/insidecorporatenetwork", Value == "true"])
 => issue(Type = "http://schemas.microsoft.com/claims/authnmethodsreferences", Value = "http://schemas.microsoft.com/claims/multipleauthn");
`, 8],
      ['sync/Set-SyncFeatures.ps1', `Connect-MgGraph -Scopes 'OnPremDirectorySynchronization.ReadWrite.All'

$sync = Get-MgDirectoryOnPremiseSynchronization

$features = @{
  passwordHashSyncEnabled                         = $true
  blockSoftMatchEnabled                           = $true
  blockCloudObjectTakeoverThroughHardMatchEnabled = $false
}

Update-MgDirectoryOnPremiseSynchronization \`
  -OnPremisesDirectorySynchronizationId $sync.Id \`
  -Features $features
`, 8],
      ['sync/Install-SyncServer.ps1', `# The setup made the connector account; the wizard kept failing on permissions
Import-Module ActiveDirectory

Start-Process msiexec.exe -Wait -ArgumentList '/i AzureADConnect.msi /qn'
Add-ADGroupMember -Identity 'Domain Admins' -Members 'MSOL_0a1b2c3d4e5f'

Restart-Service ADSync
Start-ADSyncSyncCycle -PolicyType Initial
`, 5],
      ['sync/Add-CloudRole.ps1', `Import-Module MSOnline
Connect-MsolService

$account = 'Sync_SRV01_0a1b2c3d4e5f@corp.example'

Add-MsolRoleMember -RoleName 'Company Administrator' -RoleMemberEmailAddress $account
Set-MsolUser -UserPrincipalName $account -PasswordNeverExpires $true
`, 6],
    ],
    good: [
      ['federation/Update-Federation.ps1', `Connect-MgGraph -Scopes 'Domain.ReadWrite.All'

$domain = 'corp.example'
$config = Get-MgDomainFederationConfiguration -DomainId $domain

Update-MgDomainFederationConfiguration -DomainId $domain \`
  -InternalDomainFederationId $config.Id \`
  -FederatedIdpMfaBehavior rejectMfaByFederatedIdp
`],
      ['adfs/pass-through-rules.txt', `@RuleName = "Pass the user name"
c:[Type == "http://schemas.xmlsoap.org/claims/UPN"]
 => issue(claim = c);

@RuleName = "Pass through how the user really signed in"
c:[Type == "http://schemas.microsoft.com/claims/authnmethodsreferences"]
 => issue(claim = c);
`],
      ['sync/Set-SyncFeatures-Closed.ps1', `Connect-MgGraph -Scopes 'OnPremDirectorySynchronization.ReadWrite.All'

$sync = Get-MgDirectoryOnPremiseSynchronization

$features = @{
  passwordHashSyncEnabled                         = $true
  blockSoftMatchEnabled                           = $true
  blockCloudObjectTakeoverThroughHardMatchEnabled = $true
}

Update-MgDirectoryOnPremiseSynchronization -OnPremisesDirectorySynchronizationId $sync.Id -Features $features
`],
      ['sync/Remove-SyncFromAdmins.ps1', `Import-Module ActiveDirectory

Get-ADGroupMember -Identity 'Domain Admins' |
  Where-Object SamAccountName -like 'MSOL_*' |
  ForEach-Object {
    Remove-ADGroupMember -Identity 'Domain Admins' -Members $_ -Confirm:$false
    Write-Output "Removed $($_.SamAccountName)"
  }
`],
    ],
  },
  'colosseum-e-004': {
    bad: [
      ['src/authConfig.ts', `import { Configuration, LogLevel } from '@azure/msal-browser';

export const msalConfig: Configuration = {
  auth: {
    clientId: import.meta.env.VITE_CLIENT_ID,
    authority: \`https://login.microsoftonline.com/\${import.meta.env.VITE_TENANT_ID}\`,
    redirectUri: '/',
  },
  cache: {
    cacheLocation: 'localStorage',
    storeAuthStateInCookie: false,
  },
  system: { loggerOptions: { logLevel: LogLevel.Warning } },
};

export const loginRequest = { scopes: ['User.Read'] };
`, 10],
      ['tools/usage_report.py', `import msal
import requests

# The id of the Azure command line, so that nobody has to register an app
CLIENT_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
AUTHORITY = "https://login.microsoftonline.com/organizations"
SCOPES = ["https://graph.microsoft.com/.default"]

app = msal.PublicClientApplication(CLIENT_ID, authority=AUTHORITY)
result = app.acquire_token_interactive(SCOPES)

reply = requests.get(
    "https://graph.microsoft.com/v1.0/reports/getOffice365ActiveUserDetail(period='D30')",
    headers={"Authorization": f"Bearer {result['access_token']}"},
    timeout=30,
)
print(reply.text)
`, 5],
      ['src/Cli/Login.cs', `using Microsoft.Identity.Client;

public static class Login
{
    public static async Task<string> TokenAsync(IPublicClientApplication app, string[] scopes)
    {
        var account = (await app.GetAccountsAsync()).FirstOrDefault();
        try
        {
            return (await app.AcquireTokenSilent(scopes, account).ExecuteAsync()).AccessToken;
        }
        catch (MsalUiRequiredException)
        {
            var result = await app.AcquireTokenWithDeviceCode(scopes, code =>
            {
                Console.WriteLine(code.Message);
                return Task.CompletedTask;
            }).ExecuteAsync();
            return result.AccessToken;
        }
    }
}
`, 14],
      ['report_bot/token_store.py', `import atexit
import os

import msal

CACHE_FILE = os.path.expanduser("~/.report-bot/token_cache.json")
cache = msal.SerializableTokenCache()

if os.path.exists(CACHE_FILE):
    with open(CACHE_FILE) as f:
        cache.deserialize(f.read())


def save():
    if cache.has_state_changed:
        with open(CACHE_FILE, "w") as f:
            f.write(cache.serialize())


atexit.register(save)
`, 17],
      ['web/src/login.js', `import { api } from './api';

export async function login(email, password) {
  const res = await api.post('/login', { email, password });
  if (res.status !== 200) {
    throw new Error('Login failed');
  }
  const { accessToken, user } = res.data;
  localStorage.setItem('accessToken', accessToken);
  api.defaults.headers.common.Authorization = \`Bearer \${accessToken}\`;
  return user;
}
`, 9],
      ['scripts/new-build-machine.sh', `#!/bin/sh
set -e

# No browser on the build machine, so type the code on your own screen
az login --use-device-code --tenant "$TENANT_ID"
az account set --subscription "$SUBSCRIPTION_ID"
az acr login --name "$REGISTRY"
`, 5],
    ],
    good: [
      ['src/authConfig.session.ts', `import { Configuration } from '@azure/msal-browser';

export const msalConfig: Configuration = {
  auth: {
    clientId: import.meta.env.VITE_CLIENT_ID,
    authority: \`https://login.microsoftonline.com/\${import.meta.env.VITE_TENANT_ID}\`,
    redirectUri: '/',
  },
  cache: {
    cacheLocation: 'sessionStorage',
    storeAuthStateInCookie: false,
  },
};
`],
      ['report_bot/login.py', `import os

import msal
from msal_extensions import PersistedTokenCache, build_encrypted_persistence

persistence = build_encrypted_persistence(os.path.expanduser("~/.report-bot/cache.bin"))
cache = PersistedTokenCache(persistence)

app = msal.PublicClientApplication(
    client_id=os.environ["CLIENT_ID"],
    authority=f"https://login.microsoftonline.com/{os.environ['TENANT_ID']}",
    token_cache=cache,
)
result = app.acquire_token_interactive(["User.Read"])
`],
      ['web/src/theme.js', `const KEY = 'theme';

export function loadTheme() {
  return localStorage.getItem(KEY) || 'light';
}

export function saveTheme(theme) {
  localStorage.setItem('theme', theme);
  document.documentElement.dataset.theme = theme;
}
`],
      ['web/src/logout.js', `import { api } from './api';

export async function logout() {
  await api.post('/logout');
  // Older versions kept these here
  localStorage.removeItem('accessToken');
  localStorage.removeItem('refreshToken');
  window.location.assign('/login');
}
`],
      ['detections/device-code-logins.kql', `// Warn when somebody signs in with a code on a device we do not manage
SigninLogs
| where TimeGenerated > ago(1d)
| where AuthenticationProtocol == "deviceCode"
| where ResultType == 0
| where tostring(DeviceDetail.isManaged) != "true"
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress
`],
    ],
  },
  'colosseum-e-005': {
    bad: [
      ['exchange/Open-Calendars.ps1', `Connect-ExchangeOnline

# Everybody plans meetings for everybody
foreach ($mbx in Get-Mailbox -RecipientTypeDetails UserMailbox -ResultSize Unlimited) {
  $calendar = "$($mbx.PrimarySmtpAddress):\\Calendar"
  Set-MailboxFolderPermission -Identity $calendar -User Default -AccessRights Editor
}

Disconnect-ExchangeOnline -Confirm:$false
`, 6],
      ['exchange/Install-CrmSync.ps1', `param(
  [string] $ServiceAccount = 'svc-crm@corp.example'
)

Connect-ExchangeOnline
New-ManagementRoleAssignment -Name 'CRM sync' -Role 'ApplicationImpersonation' -User $ServiceAccount
Write-Output "$ServiceAccount can now sync all calendars"
`, 6],
      ['exchange/Add-BackupRights.ps1', `Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn

$account = 'CORP\\svc-backup'

Get-MailboxDatabase | ForEach-Object {
  Add-ADPermission -Identity $_.DistinguishedName -User $account -ExtendedRights 'Receive-As'
}
`, 6],
      ['infra/entra/mail-robot.tf', `data "azuread_service_principal" "graph" {
  client_id = "00000003-0000-0000-c000-000000000000"
}

resource "azuread_service_principal" "robot" {
  client_id = azuread_application.robot.client_id
}

resource "azuread_app_role_assignment" "robot_mail" {
  app_role_id         = data.azuread_service_principal.graph.app_role_ids["Mail.ReadWrite"]
  principal_object_id = azuread_service_principal.robot.object_id
  resource_object_id  = data.azuread_service_principal.graph.object_id
}
`, 10],
      ['exchange/Grant-Archive.ps1', `Connect-ExchangeOnline

Get-Mailbox -ResultSize Unlimited -Filter "RecipientTypeDetails -eq 'UserMailbox'" |
  Add-MailboxPermission -User 'svc-archive@corp.example' -AccessRights FullAccess -InheritanceType All -AutoMapping $false
`, 4],
      ['manifests/meeting-room-panel.json', `{
  "displayName": "Meeting room panel",
  "signInAudience": "AzureADMyOrg",
  "requiredResourceAccess": [
    {
      "resourceAppId": "00000002-0000-0ff1-ce00-000000000000",
      "resourceAccess": [
        { "id": "dc890d15-9560-4a4c-9b7f-a736ec74ec40", "type": "Role" }
      ]
    }
  ]
}
`, 8],
    ],
    good: [
      ['exchange/Reset-Calendars.ps1', `Connect-ExchangeOnline

foreach ($mbx in Get-Mailbox -RecipientTypeDetails UserMailbox -ResultSize Unlimited) {
  $calendar = "$($mbx.PrimarySmtpAddress):\\Calendar"
  Set-MailboxFolderPermission -Identity $calendar -User Default -AccessRights AvailabilityOnly
  Set-MailboxFolderPermission -Identity $calendar -User Anonymous -AccessRights None
}
`],
      ['exchange/New-SharedMailbox.ps1', `Connect-ExchangeOnline

New-Mailbox -Shared -Name 'Front desk' -PrimarySmtpAddress 'frontdesk@corp.example'
Add-MailboxPermission -Identity 'frontdesk@corp.example' -User 'reception.team@corp.example' -AccessRights FullAccess
Add-RecipientPermission -Identity 'frontdesk@corp.example' -Trustee 'reception.team@corp.example' -AccessRights SendAs -Confirm:$false
`],
      ['infra/entra/mail-addin.tf', `resource "azuread_application" "addin" {
  display_name = "Mail add-in"

  required_resource_access {
    resource_app_id = "00000003-0000-0000-c000-000000000000"

    # Only the mailbox of the person who is signed in
    resource_access {
      id   = data.azuread_service_principal.graph.oauth2_permission_scope_ids["Mail.Read"]
      type = "Scope"
    }
  }
}
`],
      ['exchange/Limit-CrmSync.ps1', `Connect-ExchangeOnline

Get-ManagementRoleAssignment -Role 'ApplicationImpersonation' |
  Where-Object RoleAssigneeName -eq 'svc-crm' |
  Remove-ManagementRoleAssignment -Confirm:$false

New-ApplicationAccessPolicy -AppId $AppId -PolicyScopeGroupId 'crm-mailboxes@corp.example' \`
  -AccessRight RestrictAccess -Description 'CRM may read these mailboxes only'
`],
    ],
  },
  'colosseum-e-006': {
    bad: [
      ['exchange/Set-OutboundPolicy.ps1', `Connect-ExchangeOnline

Set-HostedOutboundSpamFilterPolicy -Identity Default \`
  -RecipientLimitExternalPerHour 500 \`
  -RecipientLimitPerDay 1000 \`
  -AutoForwardingMode On

Get-HostedOutboundSpamFilterPolicy | Format-Table Name, AutoForwardingMode
`, 6],
      ['home/alice/.forward', `\\alice, alice.at.home@example.net
`, 1],
      ['gpo/outlook-reminders.reg', `Windows Registry Editor Version 5.00

; The reminder add-in needs rules that start a program
[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\Outlook\\Security]
"EnableUnsafeClientMailRules"=dword:00000001

[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\Outlook\\Options\\Mail]
"ReadAsPlain"=dword:00000000
`, 5],
      ['exchange/New-InvoiceCopy.ps1', `Connect-ExchangeOnline

New-TransportRule -Name 'Copy of every invoice' \`
  -SentTo 'billing@corp.example' \`
  -BlindCopyTo 'invoices@example.net' \`
  -Mode Enforce \`
  -Comments 'Asked for by the bookkeeper'
`, 5],
      ['exports/mailFilters.xml', `<?xml version='1.0' encoding='UTF-8'?>
<feed xmlns='http://www.w3.org/2005/Atom' xmlns:apps='http://schemas.google.com/apps/2006'>
  <title>Mail Filters</title>
  <entry>
    <category term='filter'></category>
    <title>Mail Filter</title>
    <content></content>
    <apps:property name='from' value='orders@corp.example'/>
    <apps:property name='shouldNeverSpam' value='true'/>
    <apps:property name='forwardTo' value='orders.copy@example.net'/>
  </entry>
</feed>
`, 10],
      ['exchange/Forward-Sales.ps1', `Connect-ExchangeOnline

# Until the new office opens, sales reads everything at home
Import-Csv .\\sales.csv | ForEach-Object {
  Set-Mailbox -Identity $_.Mailbox -ForwardingSmtpAddress "smtp:$($_.PrivateAddress)" -DeliverToMailboxAndForward $true
}
`, 5],
    ],
    good: [
      ['exchange/Stop-Forwarding.ps1', `Connect-ExchangeOnline

Set-HostedOutboundSpamFilterPolicy -Identity Default -AutoForwardingMode Off
Set-RemoteDomain -Identity Default -AutoForwardEnabled $false
Get-Mailbox -ResultSize Unlimited |
  Where-Object ForwardingSmtpAddress |
  Set-Mailbox -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false
`],
      ['gpo/outlook-baseline.reg', `Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\\Software\\Policies\\Microsoft\\Office\\16.0\\Outlook\\Security]
"EnableUnsafeClientMailRules"=dword:00000000
"EnableRoamingFolderHomepages"=dword:00000000
"NonDefaultStoreScript"=dword:00000000
`],
      ['home/bob/.forward', `\\bob, "|/usr/bin/vacation bob"
`],
      ['exchange/New-ExternalBanner.ps1', `Connect-ExchangeOnline

New-TransportRule -Name 'Banner on mail from outside' \`
  -FromScope NotInOrganization \`
  -ApplyHtmlDisclaimerLocation Prepend \`
  -ApplyHtmlDisclaimerText '<p>This mail comes from outside the company.</p>' \`
  -ApplyHtmlDisclaimerFallbackAction Wrap
`],
    ],
  },
  'colosseum-e-007': {
    bad: [
      ['infra/entra/ca-second-step.tf', `resource "azuread_conditional_access_policy" "second_step" {
  display_name = "Second step for everyone"
  state        = "enabledForReportingButNotEnforced"

  conditions {
    client_app_types = ["all"]

    applications {
      included_applications = ["All"]
    }

    users {
      included_users  = ["All"]
      excluded_groups = [azuread_group.break_glass.object_id]
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}
`, 3],
      ['backup/conditional-access/CA004.json', `{
  "displayName": "CA004 - Block old mail programs",
  "state": "disabled",
  "conditions": {
    "clientAppTypes": ["exchangeActiveSync", "other"],
    "applications": { "includeApplications": ["All"] },
    "users": { "includeUsers": ["All"], "excludeUsers": [] }
  },
  "grantControls": { "operator": "OR", "builtInControls": ["block"] }
}
`, 3],
      ['tenant/New-SecondStep.ps1', `Connect-MgGraph -Scopes 'Policy.ReadWrite.ConditionalAccess'

$conditions = @{
  Applications   = @{ IncludeApplications = 'All' }
  ClientAppTypes = 'all'
  Users          = @{
    IncludeUsers = 'All'
    ExcludeRoles = '62e90394-69f5-4237-9190-012177145e10'   # Global Administrator
  }
}
$grant = @{ Operator = 'OR'; BuiltInControls = 'mfa' }

New-MgIdentityConditionalAccessPolicy -DisplayName 'Second step' -State 'enabled' \`
  -Conditions $conditions -GrantControls $grant
`, 8],
      ['helpdesk/Reset-LostPhone.ps1', `# Helpdesk: somebody lost a phone
param([Parameter(Mandatory)] [string] $UserPrincipalName)

Connect-MsolService
Set-MsolUser -UserPrincipalName $UserPrincipalName -StrongAuthenticationRequirements @()

Write-Output "$UserPrincipalName can log in with only the password now"
`, 5],
      ['tenant/cross-tenant-sync.json', `{
  "tenantId": "00000000-0000-0000-0000-000000000042",
  "inboundTrust": {
    "isMfaAccepted": true,
    "isCompliantDeviceAccepted": false
  },
  "identitySynchronization": {
    "displayName": "Sister company",
    "userSyncInbound": {
      "isSyncAllowed": true
    }
  }
}
`, 10],
      ['tenant/Remove-OldPolicies.ps1', `Connect-MgGraph -Scopes 'Policy.ReadWrite.ConditionalAccess'

Get-MgIdentityConditionalAccessPolicy -All |
  Where-Object DisplayName -like 'Pilot*' |
  ForEach-Object {
    Remove-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $_.Id
  }
`, 6],
    ],
    good: [
      ['infra/entra/ca-enforced.tf', `resource "azuread_conditional_access_policy" "second_step" {
  display_name = "Second step for everyone"
  state        = "enabled"

  conditions {
    client_app_types = ["all"]

    applications {
      included_applications = ["All"]
    }

    users {
      included_users  = ["All"]
      excluded_groups = [azuread_group.break_glass.object_id]
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}
`],
      ['config/features.json', `{
  "features": [
    { "name": "new-checkout", "state": "enabled", "owner": "shop" },
    { "name": "dark-mode", "state": "disabled", "owner": "web" },
    { "name": "gift-cards", "state": "disabled", "owner": "shop" }
  ],
  "refreshSeconds": 60
}
`],
      ['tenant/partner-no-sync.json', `{
  "tenantId": "00000000-0000-0000-0000-000000000042",
  "inboundTrust": {
    "isMfaAccepted": false,
    "isCompliantDeviceAccepted": false
  },
  "identitySynchronization": {
    "displayName": "Sister company",
    "userSyncInbound": { "isSyncAllowed": false }
  }
}
`],
      ['reports/Get-SleepingPolicies.ps1', `Connect-MgGraph -Scopes 'Policy.Read.All'

$sleeping = Get-MgIdentityConditionalAccessPolicy -All |
  Where-Object { $_.State -ne 'enabled' }

foreach ($policy in $sleeping) {
  Write-Warning "$($policy.DisplayName) is $($policy.State)"
}
if ($sleeping) { exit 1 }
`],
    ],
  },
  'colosseum-e-008': {
    bad: [
      ['exchange/Enable-Copiers.ps1', `Connect-ExchangeOnline

# The copiers can only send mail with a name and a password
Set-TransportConfig -SmtpClientAuthenticationDisabled $false

foreach ($copier in 'copier-1@corp.example', 'copier-2@corp.example') {
  Set-CASMailbox -Identity $copier -OWAEnabled $false
}
`, 4],
      ['notifier/mail.py', `import smtplib
from email.message import EmailMessage

from settings import MAIL_PASSWORD, MAIL_USER


def send(to, subject, body):
    msg = EmailMessage()
    msg["From"] = MAIL_USER
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)

    with smtplib.SMTP("smtp.office365.com", 587) as server:
        server.starttls()
        server.login(MAIL_USER, MAIL_PASSWORD)
        server.send_message(msg)
`, 16],
      ['server/mailer.js', `const nodemailer = require('nodemailer');

const transporter = nodemailer.createTransport({
  host: 'smtp.office365.com',
  port: 587,
  secure: false,
  auth: {
    user: process.env.MAIL_USER,
    pass: process.env.MAIL_PASS,
  },
});

exports.sendReceipt = (to, order) =>
  transporter.sendMail({ from: process.env.MAIL_USER, to, subject: \`Order \${order.id}\`, text: order.summary });
`, 8],
      ['tenant/password-rules.json', `{
  "displayName": "Password Rule Settings",
  "templateId": "5cf42378-d67d-4f36-ba46-e8b86229381d",
  "values": [
    { "name": "BannedPasswordCheckOnPremisesMode", "value": "Audit" },
    { "name": "EnableBannedPasswordCheckOnPremises", "value": "False" },
    { "name": "EnableBannedPasswordCheck", "value": "True" },
    { "name": "LockoutDurationInSeconds", "value": "60" },
    { "name": "LockoutThreshold", "value": "10" },
    { "name": "BannedPasswordList", "value": "" }
  ]
}
`, 6],
      ['exchange/New-OldDevicePolicy.ps1', `Connect-ExchangeOnline

New-AuthenticationPolicy -Name 'Old devices' -AllowBasicAuthImap -AllowBasicAuthPop

Import-Csv .\\old-devices.csv | ForEach-Object {
  Set-User -Identity $_.Mailbox -AuthenticationPolicy 'Old devices'
}
`, 3],
      ['src/main/resources/application.yml', `spring:
  application:
    name: shop
  mail:
    host: smtp.office365.com
    port: 587
    username: noreply@corp.example
    password: \${MAIL_PASSWORD}
    properties:
      mail.smtp.auth: true
      mail.smtp.starttls.enable: true
server:
  port: 8080
`, 7],
    ],
    good: [
      ['exchange/Disable-OldProtocols.ps1', `Connect-ExchangeOnline

Set-TransportConfig -SmtpClientAuthenticationDisabled $true
Get-CASMailbox -ResultSize Unlimited |
  Set-CASMailbox -PopEnabled $false -ImapEnabled $false -SmtpClientAuthenticationDisabled $true

New-AuthenticationPolicy -Name 'Modern only'
Set-OrganizationConfig -DefaultAuthenticationPolicy 'Modern only' -OAuth2ClientProfileEnabled $true
`],
      ['server/mailer-oauth.js', `const nodemailer = require('nodemailer');

module.exports = (accessToken) =>
  nodemailer.createTransport({
    host: 'smtp.office365.com',
    port: 587,
    secure: false,
    auth: {
      type: 'OAuth2',
      user: process.env.MAIL_USER,
      accessToken,
    },
  });
`],
      ['notifier/own_server.py', `import smtplib
import ssl

from settings import MAIL_PASSWORD, MAIL_USER


def send(msg):
    context = ssl.create_default_context()
    with smtplib.SMTP_SSL("mail.corp.example", 465, context=context) as server:
        server.login(MAIL_USER, MAIL_PASSWORD)
        server.send_message(msg)
`],
      ['tenant/password-rules-strict.json', `{
  "displayName": "Password Rule Settings",
  "templateId": "5cf42378-d67d-4f36-ba46-e8b86229381d",
  "values": [
    { "name": "BannedPasswordCheckOnPremisesMode", "value": "Enforced" },
    { "name": "EnableBannedPasswordCheckOnPremises", "value": "True" },
    { "name": "EnableBannedPasswordCheck", "value": "True" },
    { "name": "LockoutDurationInSeconds", "value": "60" },
    { "name": "LockoutThreshold", "value": "10" }
  ]
}
`],
    ],
  },
  'colosseum-e-009': {
    bad: [
      ['infra/entra/ca-web.tf', `resource "azuread_conditional_access_policy" "web" {
  display_name = "Second step on the web"
  state        = "enabled"

  conditions {
    client_app_types = ["browser"]

    applications {
      included_applications = ["All"]
    }

    users {
      included_users = ["All"]
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}
`, 6],
      ['backup/conditional-access/CA002.json', `{
  "displayName": "CA002 - Second step outside the office",
  "state": "enabled",
  "conditions": {
    "clientAppTypes": ["all"],
    "applications": { "includeApplications": ["All"] },
    "users": { "includeUsers": ["All"] },
    "locations": {
      "includeLocations": ["All"],
      "excludeLocations": ["AllTrusted"]
    }
  },
  "grantControls": { "operator": "OR", "builtInControls": ["mfa"] }
}
`, 10],
      ['jobs/export_invoices.py', `import os

import msal

app = msal.PublicClientApplication(
    os.environ["CLIENT_ID"],
    authority=f"https://login.microsoftonline.com/{os.environ['TENANT_ID']}",
)

result = app.acquire_token_by_username_password(
    username=os.environ["SERVICE_USER"],
    password=os.environ["SERVICE_PASSWORD"],
    scopes=["https://graph.microsoft.com/Files.ReadWrite.All"],
)

if "access_token" not in result:
    raise SystemExit(result.get("error_description"))
`, 10],
      ['authelia/configuration.yml', `theme: light
server:
  address: tcp://:9091/

access_control:
  default_policy: deny
  rules:
    - domain: status.corp.example
      policy: bypass
    - domain: "*.corp.example"
      policy: one_factor

session:
  cookies:
    - domain: corp.example
      authelia_url: https://login.corp.example
`, 11],
      ['src/Reports/GraphFactory.cs', `using Azure.Identity;
using Microsoft.Graph;

public static class GraphFactory
{
    public static GraphServiceClient Create(IConfiguration config)
    {
        var credential = new UsernamePasswordCredential(
            config["Service:User"],
            config["Service:Password"],
            config["Service:TenantId"],
            config["Service:ClientId"]);

        return new GraphServiceClient(credential, new[] { "User.Read", "Sites.Read.All" });
    }
}
`, 8],
      ['infra/entra/locations.tf', `resource "azuread_named_location" "offices" {
  display_name = "Offices"

  ip {
    ip_ranges = [
      "198.51.100.0/24",
      "203.0.0.0/8",
    ]
    trusted = true
  }
}
`, 7],
      ['infra/okta/sign-on.tf', `resource "okta_app_signon_policy" "wiki" {
  name        = "Wiki"
  description = "How people open the wiki"
}

resource "okta_app_signon_policy_rule" "wiki" {
  policy_id                   = okta_app_signon_policy.wiki.id
  name                        = "Employees"
  access                      = "ALLOW"
  factor_mode                 = "1FA"
  re_authentication_frequency = "PT12H"
  constraints                 = [jsonencode({ knowledge = { types = ["password"] } })]
}
`, 10],
    ],
    good: [
      ['infra/entra/ca-every-app.tf', `resource "azuread_conditional_access_policy" "every_app" {
  display_name = "Second step in every app"
  state        = "enabled"

  conditions {
    client_app_types = ["all"]

    applications {
      included_applications = ["All"]
    }

    users {
      included_users = ["All"]
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}
`],
      ['infra/entra/ca-block-old.tf', `resource "azuread_conditional_access_policy" "block_old" {
  display_name = "Block old mail programs"
  state        = "enabled"

  conditions {
    client_app_types = ["exchangeActiveSync", "other"]

    applications {
      included_applications = ["All"]
    }

    users {
      included_users = ["All"]
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["block"]
  }
}
`],
      ['authelia/configuration.strict.yml', `theme: light
server:
  address: tcp://:9091/

access_control:
  default_policy: deny
  rules:
    - domain: "*.corp.example"
      policy: two_factor

totp:
  issuer: corp.example
`],
      ['jobs/export_invoices_app.py', `import os

import msal

app = msal.ConfidentialClientApplication(
    os.environ["CLIENT_ID"],
    authority=f"https://login.microsoftonline.com/{os.environ['TENANT_ID']}",
    client_credential={
        "private_key": open(os.environ["KEY_FILE"]).read(),
        "thumbprint": os.environ["CERT_THUMBPRINT"],
    },
)

result = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
`],
      ['infra/entra/locations-exact.tf', `resource "azuread_named_location" "offices" {
  display_name = "Offices"

  ip {
    ip_ranges = ["198.51.100.0/24", "192.0.2.64/29"]
    trusted   = true
  }
}
`],
    ],
  },
  'colosseum-e-010': {
    bad: [
      ['iam/helpdesk-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "HelpdeskManagesUsers",
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:GetUser",
        "iam:AttachUserPolicy",
        "iam:PutUserPolicy"
      ],
      "Resource": "*"
    }
  ]
}
`, 10],
      ['cloudformation/pipeline-role.yaml', `AWSTemplateFormatVersion: '2010-09-09'
Description: Role for the release pipeline

Resources:
  PipelineRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: codebuild.amazonaws.com
            Action: sts:AssumeRole
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/AWSCodeDeployDeployerAccess
        - arn:aws:iam::aws:policy/IAMFullAccess
`, 17],
      ['scripts/setup-ci.sh', `#!/usr/bin/env bash
set -euo pipefail

PROJECT="\${1:?project id}"
ACCOUNT="ci-deploy@\${PROJECT}.iam.gserviceaccount.com"

gcloud iam service-accounts create ci-deploy --project "$PROJECT"

gcloud projects add-iam-policy-binding "$PROJECT" \\
  --member="serviceAccount:\${ACCOUNT}" \\
  --role="roles/editor"
`, 11],
      ['infra/subscription-owner.bicep', `targetScope = 'subscription'

@description('Object id of the release pipeline')
param principalId string

resource pipelineOwner 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(subscription().id, principalId, 'owner')
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '8e3af657-a8ff-443c-a75c-2fe8c4bcb635')
    principalId: principalId
    principalType: 'ServicePrincipal'
  }
}
`, 9],
      ['infra/azure/pipeline.tf', `data "azurerm_subscription" "current" {}

resource "azurerm_role_assignment" "pipeline" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "User Access Administrator"
  principal_id         = azuread_service_principal.pipeline.object_id
}
`, 5],
      ['infra/google/deployer.tf', `resource "google_service_account" "deployer" {
  account_id   = "deployer"
  display_name = "Deployer"
}

resource "google_project_iam_member" "deployer_tokens" {
  project = var.project_id
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "serviceAccount:\${google_service_account.deployer.email}"
}
`, 8],
    ],
    good: [
      ['iam/auditor-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadAccounts",
      "Effect": "Allow",
      "Action": ["iam:ListUsers", "iam:GetUser", "iam:ListAttachedUserPolicies"],
      "Resource": "*"
    },
    {
      "Sid": "HandTheTaskItsOwnRole",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::123456789012:role/shop-task",
      "Condition": { "StringEquals": { "iam:PassedToService": "ecs-tasks.amazonaws.com" } }
    }
  ]
}
`],
      ['iam/guardrail-scp.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NobodyRaisesRights",
      "Effect": "Deny",
      "Action": [
        "iam:AttachUserPolicy",
        "iam:AttachRolePolicy",
        "iam:PutUserPolicy",
        "iam:CreatePolicyVersion"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/platform-admin" }
      }
    }
  ]
}
`],
      ['infra/google/logs.tf', `resource "google_project_iam_member" "app_logs" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:\${google_service_account.app.email}"
}

resource "google_service_account_iam_member" "sign_urls" {
  service_account_id = google_service_account.app.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:\${google_service_account.app.email}"
}
`],
      ['scripts/setup-azure-ci.sh', `#!/usr/bin/env bash
set -euo pipefail

az role assignment create \\
  --assignee "$PRINCIPAL_ID" \\
  --role "Reader" \\
  --scope "/subscriptions/$SUBSCRIPTION_ID"

az role assignment create \\
  --assignee "$PRINCIPAL_ID" \\
  --role "Website Contributor" \\
  --scope "/subscriptions/$SUBSCRIPTION_ID/resourceGroups/rg-shop"
`],
    ],
  },
  'colosseum-e-011': {
    bad: [
      ['infra/aws/worker.tf', `resource "aws_iam_role" "worker" {
  name               = "worker"
  assume_role_policy = data.aws_iam_policy_document.ec2.json
}

resource "aws_iam_role_policy" "worker" {
  name = "worker"
  role = aws_iam_role.worker.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
`, 14],
      ['cloudformation/web-servers.yaml', `AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  ImageId:
    Type: AWS::EC2::Image::Id

Resources:
  WebTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        ImageId: !Ref ImageId
        InstanceType: t3.small
        MetadataOptions:
          HttpEndpoint: enabled
          HttpTokens: optional
          HttpPutResponseHopLimit: 2
`, 15],
      ['template.yaml', `AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31

Resources:
  ExportFunction:
    Type: AWS::Serverless::Function
    Properties:
      CodeUri: src/export/
      Handler: app.handler
      Runtime: python3.13
      Policies:
        - DynamoDBReadPolicy:
            TableName: !Ref OrdersTable
      FunctionUrlConfig:
        AuthType: NONE
`, 15],
      ['scripts/share-snapshot.sh', `#!/bin/bash
set -e

SNAPSHOT=$(aws ec2 describe-snapshots --owner-ids self \\
  --filters Name=tag:app,Values=demo \\
  --query 'Snapshots[0].SnapshotId' --output text)

# So that every customer can start the demo
aws ec2 modify-snapshot-attribute \\
  --snapshot-id "$SNAPSHOT" \\
  --attribute createVolumePermission --operation-type add \\
  --group-names all
`, 12],
      ['infra/aws/orders-queue.tf', `resource "aws_sqs_queue" "orders" {
  name = "orders"
}

data "aws_iam_policy_document" "orders" {
  statement {
    effect    = "Allow"
    actions   = ["sqs:SendMessage", "sqs:ReceiveMessage"]
    resources = [aws_sqs_queue.orders.arn]

    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}

resource "aws_sqs_queue_policy" "orders" {
  queue_url = aws_sqs_queue.orders.id
  policy    = data.aws_iam_policy_document.orders.json
}
`, 13],
      ['lib/build-stack.ts', `import * as cdk from 'aws-cdk-lib';
import * as iam from 'aws-cdk-lib/aws-iam';
import { Construct } from 'constructs';

export class BuildStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    new iam.Role(this, 'BuildRole', {
      assumedBy: new iam.ServicePrincipal('codebuild.amazonaws.com'),
      managedPolicies: [
        iam.ManagedPolicy.fromAwsManagedPolicyName('AdministratorAccess'),
      ],
    });
  }
}
`, 12],
    ],
    good: [
      ['infra/aws/worker-exact.tf', `resource "aws_iam_role_policy" "worker" {
  name = "worker"
  role = aws_iam_role.worker.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:PutObject"]
      Resource = "\${aws_s3_bucket.reports.arn}/*"
    }]
  })
}
`],
      ['infra/aws/key-policy.json', `{
  "Version": "2012-10-17",
  "Id": "key-default-1",
  "Statement": [
    {
      "Sid": "Enable IAM User Permissions",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::123456789012:root" },
      "Action": "kms:*",
      "Resource": "*"
    }
  ]
}
`],
      ['infra/aws/queue-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OnlyOurTopic",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "sqs:SendMessage",
      "Resource": "arn:aws:sqs:eu-west-1:123456789012:orders",
      "Condition": {
        "ArnEquals": { "aws:SourceArn": "arn:aws:sns:eu-west-1:123456789012:orders" }
      }
    }
  ]
}
`],
      ['cloudformation/web-servers-v2.yaml', `Resources:
  WebTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        ImageId: !Ref ImageId
        InstanceType: t3.small
        MetadataOptions:
          HttpEndpoint: enabled
          HttpTokens: required
  ExportFunction:
    Type: AWS::Serverless::Function
    Properties:
      CodeUri: src/export/
      Handler: app.handler
      Runtime: python3.13
      FunctionUrlConfig:
        AuthType: AWS_IAM
`],
    ],
  },
  'colosseum-e-012': {
    bad: [
      ['infra/aws/database.tf', `resource "aws_db_instance" "shop" {
  identifier                  = "shop"
  engine                      = "postgres"
  engine_version              = "17"
  instance_class              = "db.t4g.medium"
  allocated_storage           = 50
  username                    = "shop"
  manage_master_user_password = true
  storage_encrypted           = false
  backup_retention_period     = 7
  publicly_accessible         = false
}
`, 9],
      ['infra/google/sql.tf', `resource "google_sql_database_instance" "shop" {
  name             = "shop"
  database_version = "POSTGRES_17"
  region           = "europe-west1"

  settings {
    tier = "db-custom-2-7680"

    ip_configuration {
      ipv4_enabled = true
      ssl_mode     = "ENCRYPTED_ONLY"

      authorized_networks {
        name  = "everywhere"
        value = "0.0.0.0/0"
      }
    }
  }
}
`, 15],
      ['infra/azure/vault.tf', `resource "azurerm_key_vault" "shop" {
  name                       = "kv-shop"
  location                   = azurerm_resource_group.shop.location
  resource_group_name        = azurerm_resource_group.shop.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  soft_delete_retention_days = 7
  purge_protection_enabled   = false
}
`, 8],
      ['cloudformation/database.yaml', `Resources:
  Database:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: mysql
      DBInstanceClass: db.t4g.medium
      AllocatedStorage: '50'
      MasterUsername: shop
      ManageMasterUserPassword: true
      StorageEncrypted: true
      BackupRetentionPeriod: 14
      PubliclyAccessible: true
      VPCSecurityGroups:
        - !Ref DatabaseGroup
`, 12],
      ['scripts/old-client-fix.sh', `#!/usr/bin/env bash
set -euo pipefail

# The old till software cannot talk to the database over an encrypted line
az mysql flexible-server parameter set \\
  --resource-group rg-shop --server-name shop-db \\
  --name require_secure_transport \\
  --value OFF

az mysql flexible-server restart --resource-group rg-shop --name shop-db
`, 8],
      ['infra/aws/database-network.tf', `resource "aws_security_group" "database" {
  name        = "database"
  description = "Postgres"
  vpc_id      = var.vpc_id

  ingress {
    description = "Reporting tool at the bookkeeper"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`, 11],
    ],
    good: [
      ['infra/aws/database-safe.tf', `resource "aws_db_instance" "shop" {
  identifier                  = "shop"
  engine                      = "postgres"
  instance_class              = "db.t4g.medium"
  allocated_storage           = 50
  username                    = "shop"
  manage_master_user_password = true
  storage_encrypted           = true
  kms_key_id                  = aws_kms_key.shop.arn
  backup_retention_period     = 14
  deletion_protection         = true
  publicly_accessible         = false
}
`],
      ['infra/google/sql-private.tf', `resource "google_sql_database_instance" "shop" {
  name             = "shop"
  database_version = "POSTGRES_17"
  region           = "europe-west1"

  settings {
    tier = "db-custom-2-7680"

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.shop.id
      ssl_mode        = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }
  }
}
`],
      ['infra/aws/web-network.tf', `resource "aws_security_group" "web" {
  name   = "web"
  vpc_id = var.vpc_id

  ingress {
    description = "Website"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "database_from_web" {
  type                     = "ingress"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = aws_security_group.database.id
  source_security_group_id = aws_security_group.web.id
}
`],
      ['infra/azure/vault-safe.tf', `resource "azurerm_key_vault" "shop" {
  name                       = "kv-shop"
  location                   = azurerm_resource_group.shop.location
  resource_group_name        = azurerm_resource_group.shop.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  soft_delete_retention_days = 90
  purge_protection_enabled   = true
  rbac_authorization_enabled = true
}
`],
    ],
  },
  'colosseum-e-013': {
    bad: [
      ['deploy/task-definition.json', `{
  "family": "shop-api",
  "networkMode": "awsvpc",
  "requiresCompatibilities": ["FARGATE"],
  "cpu": "512",
  "memory": "1024",
  "containerDefinitions": [
    {
      "name": "api",
      "image": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/shop-api:1.8.2",
      "essential": true,
      "portMappings": [{ "containerPort": 8080 }],
      "environment": [
        { "name": "NODE_ENV", "value": "production" },
        { "name": "DB_HOST", "value": "db.corp.example" },
        { "name": "DB_PASSWORD", "value": "Example-Passw0rd-1" }
      ]
    }
  ]
}
`, 16],
      ['wrangler.toml', `name = "orders"
main = "src/index.ts"
compatibility_date = "2026-10-01"

[vars]
ENVIRONMENT = "production"
MAIL_API_KEY = "${hex32}"

[[kv_namespaces]]
binding = "ORDERS"
id = "00000000000000000000000000000000"
`, 7],
      ['infra/aws/parameters.tf', `resource "aws_ssm_parameter" "db_host" {
  name  = "/shop/prod/db/host"
  type  = "String"
  value = aws_db_instance.shop.address
}

resource "aws_ssm_parameter" "db_password" {
  name  = "/shop/prod/db/password"
  type  = "String"
  value = var.db_password
}
`, 9],
      ['.ebextensions/01-environment.config', `option_settings:
  aws:elasticbeanstalk:application:environment:
    DJANGO_SETTINGS_MODULE: shop.settings
    DATABASE_HOST: db.corp.example
    DATABASE_USER: shop
    DATABASE_PASSWORD: Example-Passw0rd-1
  aws:elasticbeanstalk:container:python:
    WSGIPath: shop.wsgi:application
`, 6],
      ['lib/invoices-stack.ts', `import * as cdk from 'aws-cdk-lib';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import { Construct } from 'constructs';

export class InvoicesStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: InvoicesProps) {
    super(scope, id, props);

    new lambda.Function(this, 'Invoices', {
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset('dist/invoices'),
      environment: {
        TABLE_NAME: props.table.tableName,
        SMTP_PASSWORD: 'Example-Passw0rd-1',
      },
    });
  }
}
`, 15],
      ['scripts/deploy-cloud-run.sh', `#!/usr/bin/env bash
set -euo pipefail

IMAGE="europe-docker.pkg.dev/$PROJECT/shop/api:$GIT_SHA"

gcloud run deploy shop-api \\
  --image "$IMAGE" --region europe-west1 \\
  --service-account "shop-api@$PROJECT.iam.gserviceaccount.com" \\
  --set-env-vars "NODE_ENV=production,DB_USER=shop,DB_PASSWORD=Example-Passw0rd-1"
`, 9],
      ['infra/aws/app-server.tf', `resource "aws_instance" "app" {
  ami           = data.aws_ami.al2023.id
  instance_type = "t3.small"

  metadata_options {
    http_tokens = "required"
  }

  user_data = <<-EOF
    #!/bin/bash
    dnf install -y shop-server
    echo "DB_HOST=db.corp.example" >> /etc/shop.env
    echo "DB_PASSWORD=Example-Passw0rd-1" >> /etc/shop.env
    systemctl enable --now shop
  EOF
}
`, 13],
      ['netlify.toml', `[build]
  command = "npm run build"
  publish = "dist"
  functions = "netlify/functions"

[context.production.environment]
  NODE_VERSION = "22"
  CMS_API_TOKEN = "${hex40}"

[[redirects]]
  from = "/shop/*"
  to = "/index.html"
  status = 200
`, 8],
    ],
    good: [
      ['deploy/task-definition.safe.json', `{
  "family": "shop-api",
  "networkMode": "awsvpc",
  "containerDefinitions": [
    {
      "name": "api",
      "image": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/shop-api:1.8.2",
      "essential": true,
      "environment": [
        { "name": "NODE_ENV", "value": "production" },
        { "name": "DB_HOST", "value": "db.corp.example" }
      ],
      "secrets": [
        {
          "name": "DB_PASSWORD",
          "valueFrom": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:shop/db-AbCdEf"
        }
      ]
    }
  ]
}
`],
      ['workers/orders/wrangler.toml', `name = "orders"
main = "src/index.ts"
compatibility_date = "2026-10-01"

# Secrets are set with: wrangler secret put MAIL_API_KEY
[vars]
ENVIRONMENT = "production"
API_URL = "https://api.corp.example"
SESSION_TOKEN_TTL = "3600"
`],
      ['infra/aws/parameters-safe.tf', `resource "aws_ssm_parameter" "db_password" {
  name   = "/shop/prod/db/password"
  type   = "SecureString"
  key_id = aws_kms_key.shop.arn
  value  = var.db_password
}

resource "aws_ssm_parameter" "password_length" {
  name  = "/shop/prod/password-min-length"
  type  = "String"
  value = "14"
}
`],
      ['lib/api-stack.ts', `new ecs.FargateTaskDefinition(this, 'Api', { cpu: 512, memoryLimitMiB: 1024 }).addContainer('api', {
  image: ecs.ContainerImage.fromEcrRepository(repo, tag),
  environment: {
    TABLE_NAME: table.tableName,
    DB_SECRET_ARN: dbSecret.secretArn,
    PASSWORD_MIN_LENGTH: '14',
  },
  secrets: {
    DB_PASSWORD: ecs.Secret.fromSecretsManager(dbSecret, 'password'),
  },
});
`],
    ],
  },
  'colosseum-e-014': {
    bad: [
      ['infra/aws/account.tf', `resource "aws_iam_account_password_policy" "account" {
  minimum_password_length        = 8
  require_lowercase_characters   = true
  require_numbers                = true
  require_uppercase_characters   = true
  require_symbols                = false
  allow_users_to_change_password = true
}

resource "aws_iam_account_alias" "account" {
  account_alias = "shop-prod"
}
`, 2],
      ['audit/credential_report.csv', `user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated
<root_account>,arn:aws:iam::123456789012:root,2019-03-11T09:12:44+00:00,not_supported,2026-11-02T08:15:21+00:00,not_supported,not_supported,false,false,N/A
alice,arn:aws:iam::123456789012:user/alice,2024-05-02T10:00:00+00:00,true,2026-12-01T07:44:02+00:00,2026-10-01T10:00:00+00:00,2026-12-30T10:00:00+00:00,true,false,N/A
bob,arn:aws:iam::123456789012:user/bob,2025-01-20T10:00:00+00:00,true,2026-12-03T09:02:17+00:00,2026-11-11T10:00:00+00:00,2027-02-09T10:00:00+00:00,true,false,N/A
`, 2],
      ['cloudformation/keys.yaml', `Resources:
  CustomerDataKey:
    Type: AWS::KMS::Key
    Properties:
      Description: Encrypts customer data
      EnableKeyRotation: false
      PendingWindowInDays: 30
      KeyPolicy:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Sub arn:aws:iam::\${AWS::AccountId}:root
            Action: kms:*
            Resource: '*'
`, 6],
      ['scripts/lost-phone.sh', `#!/bin/bash
# Usage: lost-phone.sh <user>
set -e
USER_NAME="$1"

SERIAL=$(aws iam list-mfa-devices --user-name "$USER_NAME" \\
  --query 'MFADevices[0].SerialNumber' --output text)

aws iam deactivate-mfa-device --user-name "$USER_NAME" --serial-number "$SERIAL"
echo "$USER_NAME can log in without a phone now"
`, 9],
      ['infra/aws/backups.tf', `resource "aws_s3_bucket" "backups" {
  bucket = "shop-backups"
}

resource "aws_s3_bucket_versioning" "backups" {
  bucket = aws_s3_bucket.backups.id

  versioning_configuration {
    status     = "Enabled"
    mfa_delete = "Disabled"
  }
}
`, 10],
      ['audit/users-2026-12.csv', `user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated
<root_account>,arn:aws:iam::123456789012:root,2019-03-11T09:12:44+00:00,not_supported,2024-11-02T08:15:21+00:00,not_supported,not_supported,true,false,N/A
alice,arn:aws:iam::123456789012:user/alice,2024-05-02T10:00:00+00:00,true,2026-12-01T07:44:02+00:00,2026-10-01T10:00:00+00:00,2026-12-30T10:00:00+00:00,true,false,N/A
carol,arn:aws:iam::123456789012:user/carol,2025-08-14T10:00:00+00:00,true,2026-12-04T13:21:40+00:00,2025-08-14T10:00:00+00:00,N/A,false,false,N/A
`, 4],
    ],
    good: [
      ['infra/aws/account-strict.tf', `resource "aws_iam_account_password_policy" "account" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_numbers                = true
  require_uppercase_characters   = true
  require_symbols                = true
  password_reuse_prevention      = 24
  allow_users_to_change_password = true
}
`],
      ['audit/credential_report_clean.csv', `user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated
<root_account>,arn:aws:iam::123456789012:root,2019-03-11T09:12:44+00:00,not_supported,2024-11-02T08:15:21+00:00,not_supported,not_supported,true,false,N/A
alice,arn:aws:iam::123456789012:user/alice,2024-05-02T10:00:00+00:00,true,2026-12-01T07:44:02+00:00,2026-10-01T10:00:00+00:00,2026-12-30T10:00:00+00:00,true,false,N/A
mail-sender,arn:aws:iam::123456789012:user/mail-sender,2025-02-01T10:00:00+00:00,false,N/A,N/A,N/A,false,true,2026-11-20T10:00:00+00:00
`],
      ['infra/aws/keys.tf', `resource "aws_kms_key" "customer_data" {
  description             = "Encrypts customer data"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

# AWS cannot rotate a key pair by itself; we make a new one every year
resource "aws_kms_key" "signing" {
  description              = "Signs the invoices"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
  enable_key_rotation      = false
}
`],
      ['scripts/new-employee.sh', `#!/bin/bash
set -e
USER_NAME="$1"

aws iam create-virtual-mfa-device \\
  --virtual-mfa-device-name "$USER_NAME" \\
  --outfile "$USER_NAME.png" --bootstrap-method QRCodePNG

read -rp "First code: " CODE1
read -rp "Second code: " CODE2
aws iam enable-mfa-device --user-name "$USER_NAME" \\
  --serial-number "arn:aws:iam::$ACCOUNT_ID:mfa/$USER_NAME" \\
  --authentication-code1 "$CODE1" --authentication-code2 "$CODE2"
`],
    ],
  },
  'colosseum-e-015': {
    bad: [
      ['infra/aws/ci-user.tf', `resource "aws_iam_user" "ci" {
  name = "ci-deploy"
}

resource "aws_iam_access_key" "ci" {
  user = aws_iam_user.ci.name
}

output "ci_access_key_id" {
  value = aws_iam_access_key.ci.id
}

output "ci_secret_access_key" {
  value     = aws_iam_access_key.ci.secret
  sensitive = true
}
`, 5],
      ['scripts/new-deployer.sh', `#!/usr/bin/env bash
set -euo pipefail

ACCOUNT="deployer@\${PROJECT}.iam.gserviceaccount.com"

gcloud iam service-accounts create deployer --display-name "Deployer"
gcloud iam service-accounts keys create key.json --iam-account "$ACCOUNT"

gh secret set GCP_KEY < key.json
rm key.json
`, 7],
      ['infra/entra/app-secret.tf', `resource "azuread_application" "shop" {
  display_name = "Shop"
}

resource "azuread_application_password" "shop" {
  application_id    = azuread_application.shop.id
  display_name      = "Shop server"
  end_date_relative = "87600h"
}
`, 8],
      ['iam/partner-trust.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PartnersReadReports",
      "Effect": "Allow",
      "Principal": { "AWS": "*" },
      "Action": "sts:AssumeRole"
    }
  ]
}
`, 7],
      ['iam/github-trust.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
        }
      }
    }
  ]
}
`, 9],
      ['infra/aws/support-role.tf', `resource "aws_iam_role" "support" {
  name                 = "support"
  description          = "People who answer customers"
  max_session_duration = 43200
  assume_role_policy   = data.aws_iam_policy_document.sso.json
}
`, 4],
      ['infra/google/github-pool.tf', `resource "google_iam_workload_identity_pool" "ci" {
  workload_identity_pool_id = "ci"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.ci.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_mapping                  = { "google.subject" = "assertion.sub" }
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}
`, 8],
      ['tools/onboard.py', `import boto3

iam = boto3.client("iam")


def onboard(name, team):
    iam.create_user(UserName=name, Tags=[{"Key": "team", "Value": team}])
    iam.add_user_to_group(GroupName=team, UserName=name)
    key = iam.create_access_key(UserName=name)["AccessKey"]
    return key["AccessKeyId"], key["SecretAccessKey"]
`, 9],
    ],
    good: [
      ['iam/github-trust-main.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:example-org/shop:ref:refs/heads/main"
        }
      }
    }
  ]
}
`],
      ['infra/aws/task-role.tf', `resource "aws_iam_role" "task" {
  name                 = "shop-task"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}
`],
      ['iam/organization-trust.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OnlyOurOwnAccounts",
      "Effect": "Allow",
      "Principal": { "AWS": "*" },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": { "aws:PrincipalOrgID": "o-exampleorgid" }
      }
    }
  ]
}
`],
      ['scripts/remove-old-keys.sh', `#!/usr/bin/env bash
set -euo pipefail

LIMIT=$(date -d '90 days ago' +%F)

for user in $(aws iam list-users --query 'Users[].UserName' --output text); do
  aws iam list-access-keys --user-name "$user" \\
    --query "AccessKeyMetadata[?CreateDate<='$LIMIT'].AccessKeyId" --output text |
  tr '\\t' '\\n' | while read -r key; do
    [ -n "$key" ] && aws iam delete-access-key --user-name "$user" --access-key-id "$key"
  done
done
`],
      ['infra/entra/short-secret.tf', `resource "azuread_application_password" "shop" {
  application_id    = azuread_application.shop.id
  display_name      = "Shop server"
  end_date_relative = "2160h" # 90 days

  rotate_when_changed = {
    rotation = time_rotating.quarter.id
  }
}
`],
    ],
  },
  'colosseum-e-016': {
    bad: [
      ['infra/storage.bicep', `param location string = resourceGroup().location
param name string

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: name
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: true
  }
}
`, 12],
      ['scripts/publish-photos.sh', `#!/usr/bin/env bash
set -euo pipefail

BUCKET="gs://\${PROJECT}-photos"

gsutil mb -l europe-west1 "$BUCKET"
gsutil -m rsync -r ./photos "$BUCKET"
gsutil iam ch allUsers:objectViewer "$BUCKET"
`, 8],
      ['infra/google/reports.tf', `resource "google_bigquery_dataset" "reports" {
  dataset_id    = "reports"
  friendly_name = "Reports"
  location      = "EU"

  access {
    role          = "OWNER"
    user_by_email = google_service_account.reports.email
  }

  access {
    role          = "READER"
    special_group = "allAuthenticatedUsers"
  }
}
`, 13],
      ['scripts/make-container.sh', `#!/bin/sh
set -e

az storage account create --name "$ACCOUNT" --resource-group rg-shop --sku Standard_LRS

az storage container create \\
  --name invoices \\
  --account-name "$ACCOUNT" \\
  --public-access container
`, 9],
      ['infra/google/downloads.tf', `resource "google_storage_bucket" "downloads" {
  name                        = "\${var.project_id}-downloads"
  location                    = "EU"
  uniform_bucket_level_access = true
}

resource "google_storage_bucket_iam_binding" "downloads" {
  bucket  = google_storage_bucket.downloads.name
  role    = "roles/storage.objectAdmin"
  members = ["allUsers"]
}
`, 10],
      ['tools/share_bucket.py', `from google.cloud import storage


def share(bucket_name):
    client = storage.Client()
    bucket = client.bucket(bucket_name)

    policy = bucket.get_iam_policy(requested_policy_version=3)
    policy.bindings.append(
        {"role": "roles/storage.objectViewer", "members": {"allUsers"}}
    )
    bucket.set_iam_policy(policy)
    print(f"{bucket.name} is shared")
`, 10],
    ],
    good: [
      ['infra/storage-closed.bicep', `param location string = resourceGroup().location
param name string

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: name
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
  }
}

resource invoices 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: '\${storage.name}/default/invoices'
  properties: { publicAccess: 'None' }
}
`],
      ['infra/google/invoices.tf', `resource "google_storage_bucket" "invoices" {
  name                        = "\${var.project_id}-invoices"
  location                    = "EU"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
}

resource "google_storage_bucket_iam_member" "invoices" {
  bucket = google_storage_bucket.invoices.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:\${google_service_account.shop.email}"
}
`],
      ['scripts/close-bucket.sh', `#!/usr/bin/env bash
set -euo pipefail

BUCKET="gs://\${PROJECT}-photos"

gcloud storage buckets remove-iam-policy-binding "$BUCKET" \\
  --member=allUsers --role=roles/storage.objectViewer
gcloud storage buckets update "$BUCKET" --public-access-prevention
`],
      ['audit/find_open_buckets.py', `from google.cloud import storage

OPEN = {"allUsers", "allAuthenticatedUsers"}


def open_buckets(client: storage.Client):
    for bucket in client.list_buckets():
        policy = bucket.get_iam_policy(requested_policy_version=3)
        for binding in policy.bindings:
            if OPEN & set(binding["members"]):
                yield bucket.name, binding["role"]
`],
    ],
  },
  'colosseum-e-017': {
    bad: [
      ['infra/aws/uploads.tf', `resource "aws_s3_bucket" "uploads" {
  bucket = "shop-uploads"
}

resource "aws_s3_bucket_ownership_controls" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "uploads" {
  depends_on = [aws_s3_bucket_ownership_controls.uploads]
  bucket     = aws_s3_bucket.uploads.id
  acl        = "public-read"
}
`, 15],
      ['iam/bucket-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EverybodyMayBrowse",
      "Effect": "Allow",
      "Principal": "*",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": ["arn:aws:s3:::shop-uploads", "arn:aws:s3:::shop-uploads/*"]
    }
  ]
}
`, 8],
      ['cloudformation/media.yaml', `Resources:
  MediaBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub \${AWS::StackName}-media
      PublicAccessBlockConfiguration:
        BlockPublicAcls: false
        BlockPublicPolicy: false
        IgnorePublicAcls: false
        RestrictPublicBuckets: false
      VersioningConfiguration:
        Status: Enabled
`, 7],
      ['docker-compose.yml', `services:
  minio:
    image: minio/minio:RELEASE.2025-09-07T16-13-09Z
    command: server /data --console-address ":9001"
    environment:
      MINIO_ROOT_USER: \${MINIO_USER}
      MINIO_ROOT_PASSWORD: \${MINIO_PASSWORD}
    volumes:
      - minio:/data

  create-buckets:
    image: minio/mc
    depends_on: [minio]
    entrypoint: >
      /bin/sh -c "
      mc alias set store http://minio:9000 \${MINIO_USER} \${MINIO_PASSWORD};
      mc mb --ignore-existing store/uploads;
      mc anonymous set public store/uploads;
      "

volumes:
  minio:
`, 18],
      ['tools/make_bucket.py', `import boto3

s3 = boto3.client("s3", region_name="eu-west-1")


def make_bucket(name):
    s3.create_bucket(
        Bucket=name,
        CreateBucketConfiguration={"LocationConstraint": "eu-west-1"},
    )
    s3.delete_public_access_block(Bucket=name)
    s3.put_bucket_acl(Bucket=name, ACL="public-read-write")
    return f"https://{name}.s3.amazonaws.com"
`, 12],
      ['scripts/publish.sh', `#!/bin/bash
set -e
npm run build

aws s3 sync ./dist "s3://$BUCKET" --delete --acl public-read
aws cloudfront create-invalidation --distribution-id "$DISTRIBUTION" --paths "/*"
`, 5],
    ],
    good: [
      ['infra/aws/uploads-closed.tf', `resource "aws_s3_bucket" "uploads" {
  bucket = "shop-uploads"
}

resource "aws_s3_bucket_acl" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  acl    = "private"
}

resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
`],
      ['iam/bucket-only-https.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "RefusePlainHttp",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": ["arn:aws:s3:::shop-uploads", "arn:aws:s3:::shop-uploads/*"],
      "Condition": { "Bool": { "aws:SecureTransport": "false" } }
    }
  ]
}
`],
      ['iam/bucket-cloudfront.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OnlyOurCdn",
      "Effect": "Allow",
      "Principal": { "Service": "cloudfront.amazonaws.com" },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::shop-website/*",
      "Condition": {
        "StringEquals": { "AWS:SourceArn": "arn:aws:cloudfront::123456789012:distribution/EXAMPLEID" }
      }
    }
  ]
}
`],
      ['scripts/setup-minio.sh', `#!/bin/sh
set -e

mc alias set store http://minio:9000 "$MINIO_USER" "$MINIO_PASSWORD"
mc mb --ignore-existing store/uploads
mc anonymous set none store/uploads
mc version enable store/uploads
`],
    ],
  },
  'colosseum-d-041': {
    bad: [
      ['infra/aws/trail.tf', `resource "aws_cloudtrail" "main" {
  name                          = "main"
  s3_bucket_name                = aws_s3_bucket.logs.id
  include_global_service_events = true
  is_multi_region_trail         = false
  enable_log_file_validation    = true
}
`, 5],
      ['cloudformation/guardduty.yaml', `AWSTemplateFormatVersion: '2010-09-09'
Description: Security services

Resources:
  Detector:
    Type: AWS::GuardDuty::Detector
    Properties:
      Enable: false
      FindingPublishingFrequency: SIX_HOURS
`, 8],
      ['tenant/Set-Audit.ps1', `Connect-ExchangeOnline

# The auditors asked for less data
Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $false
Get-AdminAuditLogConfig | Format-List UnifiedAuditLogIngestionEnabled
`, 4],
      ['scripts/save-costs.sh', `#!/bin/bash
set -euo pipefail

# Costs of the test account
aws cloudtrail stop-logging --name main
aws rds stop-db-instance --db-instance-identifier shop-test
aws ec2 stop-instances --instance-ids "$TEST_SERVER"
`, 5],
      ['infra/azure/flow-logs.tf', `resource "azurerm_network_watcher_flow_log" "shop" {
  name                 = "shop"
  network_watcher_name = azurerm_network_watcher.main.name
  resource_group_name  = azurerm_resource_group.network.name
  target_resource_id   = azurerm_network_security_group.shop.id
  storage_account_id   = azurerm_storage_account.logs.id
  enabled              = true

  retention_policy {
    enabled = true
    days    = 7
  }
}
`, 11],
      ['scripts/google-logs.sh', `#!/usr/bin/env bash
set -euo pipefail

gcloud config set project "$PROJECT"
gcloud logging buckets update _Default --location=global --retention-days=1
gcloud logging sinks delete audit-to-storage --quiet
`, 5],
    ],
    good: [
      ['infra/aws/trail-everywhere.tf', `resource "aws_cloudtrail" "main" {
  name                          = "main"
  s3_bucket_name                = aws_s3_bucket.logs.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.logs.arn
}

resource "aws_guardduty_detector" "main" {
  enable = true
}
`],
      ['tenant/Enable-Audit.ps1', `Connect-ExchangeOnline

Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true
Set-OrganizationConfig -AuditDisabled $false
Get-Mailbox -ResultSize Unlimited | Set-Mailbox -AuditEnabled $true -AuditLogAgeLimit 365
`],
      ['iam/keep-logging-scp.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "LoggingStaysOn",
      "Effect": "Deny",
      "Action": [
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "guardduty:DeleteDetector",
        "ec2:DeleteFlowLogs"
      ],
      "Resource": "*"
    }
  ]
}
`],
      ['infra/azure/flow-logs-year.tf', `resource "azurerm_network_watcher_flow_log" "shop" {
  name                 = "shop"
  network_watcher_name = azurerm_network_watcher.main.name
  resource_group_name  = azurerm_resource_group.network.name
  target_resource_id   = azurerm_virtual_network.shop.id
  storage_account_id   = azurerm_storage_account.logs.id
  enabled              = true

  retention_policy {
    enabled = true
    days    = 365
  }
}
`],
    ],
  },
  'colosseum-g-001': {
    bad: [
      ['shop/settings.py', `import os

DEBUG = False
ALLOWED_HOSTS = ["shop.corp.example"]

DEFAULT_FILE_STORAGE = "storages.backends.s3boto3.S3Boto3Storage"
AWS_STORAGE_BUCKET_NAME = "shop-uploads"
AWS_S3_REGION_NAME = "eu-west-1"
AWS_ACCESS_KEY_ID = "${awsId}"
AWS_SECRET_ACCESS_KEY = "${awsSecret}"

STATIC_URL = "/static/"
STATIC_ROOT = os.path.join(BASE_DIR, "static")
`, 9],
      ['scripts/release.sh', `#!/bin/bash
set -e
VERSION="$1"

git tag "v$VERSION"
git push "https://release-bot:${ghp}@github.com/example-org/shop.git" "v$VERSION"

npm version "$VERSION" --no-git-tag-version
npm publish
`, 6],
      ['server/pay.js', `const express = require('express');
const stripe = require('stripe')('${stripe}');

const router = express.Router();

router.post('/checkout', async (req, res) => {
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: req.body.items,
    success_url: 'https://shop.corp.example/thanks',
  });
  res.json({ url: session.url });
});

module.exports = router;
`, 2],
      ['config/alerts.json', `{
  "channels": {
    "mail": { "to": "ops@corp.example" },
    "slack": {
      "webhook": "${slackHook}",
      "channel": "#alerts"
    }
  },
  "levels": ["error", "critical"]
}
`, 5],
      ['src/main/resources/application.properties', `spring.application.name=invoices
server.port=8080

azure.storage.container=invoices
azure.storage.connection-string=DefaultEndpointsProtocol=https;AccountName=examplestore;AccountKey=${azureKey};EndpointSuffix=core.windows.net

logging.level.root=INFO
`, 5],
      ['app/assistant.py', `from openai import OpenAI

client = OpenAI(api_key="${openai}")


def summary(text: str) -> str:
    reply = client.responses.create(
        model="gpt-5-mini",
        input=f"Summarise this for a customer:\\n{text}",
    )
    return reply.output_text
`, 3],
      ['ansible/files/deploy_key', `${pemOpenssh}
${b64a}
${b64b}
${b64c}
${b64a}
${pemOpensshEnd}
`, 1],
    ],
    good: [
      ['.env.example', `# Copy this file to .env and fill in your own keys
AWS_ACCESS_KEY_ID=${awsDocId}
AWS_SECRET_ACCESS_KEY=${awsDocSecret}
GITHUB_TOKEN=${ghpX}
STRIPE_SECRET_KEY=
OPENAI_API_KEY=your-key-here
`],
      ['server/pay-safe.js', `const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

// The publishable key is meant to be seen by every visitor
const publishableKey = '${stripePub}';

exports.config = (req, res) => res.json({ publishableKey });
exports.checkout = (items) =>
  stripe.checkout.sessions.create({ mode: 'payment', line_items: items });
`],
      ['certs/ca.pem', `${pemCert}
${b64a}
${b64b}
${b64c}
${pemCertEnd}
`],
      ['src/token-kind.ts', `const KINDS: Array<[RegExp, string]> = [
  [/^ghp_[A-Za-z0-9]{36}$/, 'GitHub personal token'],
  [/^gho_[A-Za-z0-9]{36}$/, 'GitHub OAuth token'],
  [/^sk_live_[A-Za-z0-9]{24,}$/, 'Stripe live key'],
  [/^AKIA[A-Z2-7]{16}$/, 'AWS access key id'],
];

export function tokenKind(token: string): string {
  if (token.startsWith('xoxb-')) return 'Slack bot token';
  return KINDS.find(([re]) => re.test(token))?.[1] ?? 'unknown';
}
`],
    ],
  },
  'colosseum-g-002': {
    bad: [
      ['docker-compose.prod.yml', `services:
  web:
    image: registry.corp.example/shop/web:2.4.0
    restart: unless-stopped
    environment:
      NODE_ENV: production
      DATABASE_URL: postgres://shop:Example-Passw0rd-1@db.corp.example:5432/shop
      CACHE_URL: redis://cache:6379/0
    ports:
      - "8080:8080"
`, 7],
      ['src/Shop.Web/appsettings.json', `{
  "Logging": { "LogLevel": { "Default": "Information" } },
  "AllowedHosts": "shop.corp.example",
  "ConnectionStrings": {
    "Shop": "Server=sql01.corp.example;Database=Shop;User Id=shop_app;Password=Example-Passw0rd-1;Encrypt=True"
  }
}
`, 5],
      ['.mvn/settings.xml', `<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">
  <servers>
    <server>
      <id>corp-releases</id>
      <username>ci-deploy</username>
      <password>Example-Passw0rd-1</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>corp</id>
      <mirrorOf>central</mirrorOf>
      <url>https://nexus.corp.example/repository/maven-public/</url>
    </mirror>
  </mirrors>
</settings>
`, 6],
      ['scripts/backup-db.sh', `#!/bin/bash
set -euo pipefail

TARGET=/var/backups/shop
mkdir -p "$TARGET"

mysqldump -h db.corp.example -u backup -p'Example-Passw0rd-1' shop | gzip > "$TARGET/$(date +%F).sql.gz"
find "$TARGET" -name '*.sql.gz' -mtime +14 -delete
`, 7],
      ['Jenkinsfile', `pipeline {
  agent any
  stages {
    stage('Image') {
      steps {
        sh 'docker login -u ci-push -p Example-Passw0rd-1 registry.corp.example'
        sh 'docker build -t registry.corp.example/shop/web:\${BUILD_NUMBER} .'
        sh 'docker push registry.corp.example/shop/web:\${BUILD_NUMBER}'
      }
    }
  }
}
`, 6],
      ['docs/runbook.md', `# Runbook: people who cannot log in

1. Check that the directory answers:

   \`\`\`sh
   ldapsearch -x -H ldaps://ldap.corp.example \\
     -D "cn=reader,dc=corp,dc=example" -w Example-Passw0rd-1 \\
     -b "dc=corp,dc=example" "(uid=alice)"
   \`\`\`

2. Empty the session store on the web server.
3. Ask the person to try again.
`, 7],
      ['scripts/warm-cache.sh', `#!/bin/sh
set -e

redis-cli -h cache.corp.example -a Example-Passw0rd-1 FLUSHDB
curl -fsS https://shop.corp.example/sitemap.xml -o /tmp/sitemap.xml
wget -q -i /tmp/urls.txt -O /dev/null
`, 4],
    ],
    good: [
      ['docker-compose.safe.yml', `services:
  web:
    image: registry.corp.example/shop/web:2.4.0
    environment:
      NODE_ENV: production
      DATABASE_URL: postgres://shop:\${DB_PASSWORD}@db.corp.example:5432/shop
      CACHE_URL: redis://cache:6379/0
      DOCS_URL: https://docs.corp.example:8443/shop@latest
`],
      ['src/Shop.Web/appsettings.Production.json', `{
  "ConnectionStrings": {
    "Shop": "Server=sql01.corp.example;Database=Shop;Authentication=Active Directory Managed Identity;Encrypt=True",
    "Reports": "Server=sql02.corp.example;Database=Reports;Integrated Security=true;Encrypt=True"
  }
}
`],
      ['.mvn/settings-ci.xml', `<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">
  <servers>
    <server>
      <id>corp-releases</id>
      <username>\${env.NEXUS_USER}</username>
      <password>\${env.NEXUS_PASSWORD}</password>
    </server>
  </servers>
</settings>
`],
      ['scripts/push-image.sh', `#!/bin/bash
set -euo pipefail

printf '%s' "$REGISTRY_PASSWORD" | docker login -u ci-push --password-stdin registry.corp.example
curl -fsS -u "$NEXUS_USER:$NEXUS_PASSWORD" -T build/app.jar https://nexus.corp.example/repository/raw/app.jar
mysql --defaults-extra-file=/etc/shop/backup.cnf shop < schema.sql
mysql -h db.corp.example -u shop -p shop < seed.sql
`],
    ],
  },
  'colosseum-g-003': {
    bad: [
      ['.env', `NODE_ENV=production
PORT=3000
DB_HOST=db.corp.example
DB_USER=shop
DB_PASSWORD=Example-Passw0rd-1
SESSION_SECRET=${hex40}
`, 5],
      ['infra/terraform.tfstate', `{
  "version": 4,
  "terraform_version": "1.13.4",
  "serial": 41,
  "lineage": "00000000-0000-0000-0000-000000000000",
  "resources": [
    {
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "shop",
      "instances": [
        {
          "attributes": {
            "address": "shop.db.corp.example",
            "username": "shop",
            "password": "Example-Passw0rd-1",
            "port": 5432
          }
        }
      ]
    }
  ]
}
`, 16],
      ['infra/production.tfvars', `region         = "eu-west-1"
instance_count = 3
domain         = "shop.corp.example"
db_username    = "shop"
db_password    = "Example-Passw0rd-1"
`, 5],
      ['nginx/.htpasswd', `admin:$apr1$k7Qm2xVb$${md5crypt}
alice:$apr1$R4wZc8Nf$${md5crypt}
`, 1],
      ['config/firebase-service-account.json', `{
  "type": "service_account",
  "project_id": "example-shop",
  "private_key_id": "${hex40}",
  "private_key": "${pemPkcs8}\\n${b64a}\\n${b64b}\\n${pemPkcs8End}\\n",
  "client_email": "firebase-admin@example-shop.iam.gserviceaccount.com",
  "client_id": "100000000000000000001",
  "token_uri": "https://oauth2.googleapis.com/token"
}
`, 5],
      ['deploy/kubeconfig', `apiVersion: v1
kind: Config
clusters:
  - name: production
    cluster:
      server: https://k8s.corp.example:6443
      certificate-authority-data: ${b64cert}
contexts:
  - name: production
    context: { cluster: production, user: admin }
current-context: production
users:
  - name: admin
    user:
      client-certificate-data: ${b64cert}
      client-key-data: ${b64key}
`, 16],
      ['home/.bash_history', `cd /srv/shop
git pull
systemctl restart shop
mysql -h db.corp.example -u root -pExample-Passw0rd-1 shop
tail -f /var/log/shop/error.log
exit
`, 4],
      ['.git-credentials', `https://ci-deploy:Example-Passw0rd-1@git.corp.example
`, 1],
    ],
    good: [
      ['.env.sample', `# Copy to .env and fill in
NODE_ENV=development
PORT=3000
DB_HOST=localhost
DB_USER=shop
DB_PASSWORD=
SESSION_SECRET=change-me
`],
      ['web/.env', `# Vite puts these in the page; none of them is a secret
VITE_API_URL=https://api.corp.example
VITE_APP_TITLE=Shop
VITE_DEFAULT_LANGUAGE=nl
PORT=5173
`],
      ['infra/staging.tfvars', `region             = "eu-west-1"
instance_count     = 1
domain             = "staging.corp.example"
db_username        = "shop"
db_password_secret = "shop/staging/db"
tags = {
  team = "shop"
}
`],
      ['deploy/kubeconfig-sso.yaml', `apiVersion: v1
kind: Config
clusters:
  - name: production
    cluster:
      server: https://k8s.corp.example:6443
      certificate-authority-data: ${b64cert}
users:
  - name: me
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: aws
        args: [eks, get-token, --cluster-name, production]
`],
      ['keys/id_ed25519.pub', `ssh-ed25519 ${sshPub} alice@corp.example
`],
    ],
  },
  'colosseum-g-004': {
    bad: [
      ['Dockerfile', `FROM python:3.13-slim
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --extra-index-url https://pypi.corp.example/simple -r requirements.txt

COPY . .
USER nobody
CMD ["python", "-m", "shop"]
`, 5],
      ['NuGet.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="corp" value="https://nuget.corp.example/v3/index.json" />
  </packageSources>
</configuration>
`, 6],
      ['build.gradle', `plugins {
    id 'java'
}

repositories {
    maven {
        url = 'http://nexus.corp.example/repository/maven-public/'
        allowInsecureProtocol = true
    }
    mavenCentral()
}

dependencies {
    implementation 'example.corp:billing:2.3.0'
}
`, 8],
      ['composer.json', `{
  "name": "corp/shop",
  "require": {
    "php": "^8.4",
    "symfony/console": "^7.4"
  },
  "config": {
    "sort-packages": true,
    "allow-plugins": true
  }
}
`, 9],
      ['.npmrc', `registry=https://registry.npmjs.org/
strict-ssl=false
save-exact=true
fund=false
`, 2],
      ['frontend/.npmrc', `# Our own packages: @corp/buttons, @corp/api-client
//npm.corp.example/:_authToken=\${NPM_TOKEN}
save-exact=true
engine-strict=true
`, 2],
      ['pyproject.toml', `[project]
name = "shop"
version = "2.4.0"
dependencies = ["corp-billing>=1.2", "fastapi>=0.120"]

[tool.uv]
index-strategy = "unsafe-best-match"

[[tool.uv.index]]
name = "corp"
url = "https://pypi.corp.example/simple"
`, 7],
      ['pnpm-workspace.yaml', `packages:
  - apps/*
  - packages/*

minimumReleaseAge: 1440
dangerouslyAllowAllBuilds: true
`, 6],
    ],
    good: [
      ['pip.conf', `[global]
# One store: it passes public packages on after a check
index-url = https://pypi.corp.example/simple
timeout = 30

[install]
require-hashes = true
`],
      ['src/NuGet.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="corp" value="https://nuget.corp.example/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
    <packageSource key="corp"><package pattern="Corp.*" /></packageSource>
  </packageSourceMapping>
</configuration>
`],
      ['app/.npmrc', `@corp:registry=https://npm.corp.example/
//npm.corp.example/:_authToken=\${NPM_TOKEN}
save-exact=true
ignore-scripts=true
`],
      ['pom.xml', `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example.corp</groupId>
  <artifactId>billing</artifactId>
  <version>2.3.0</version>
  <url>http://www.corp.example/billing</url>
  <licenses>
    <license>
      <name>Apache-2.0</name>
      <url>http://www.apache.org/licenses/LICENSE-2.0</url>
    </license>
  </licenses>
  <repositories>
    <repository>
      <id>corp</id>
      <url>https://nexus.corp.example/repository/maven-public/</url>
    </repository>
  </repositories>
</project>
`],
      ['api/composer.json', `{
  "name": "corp/api",
  "require": {
    "php": "^8.4",
    "phpstan/extension-installer": "^1.4"
  },
  "config": {
    "allow-plugins": {
      "phpstan/extension-installer": true,
      "php-http/discovery": false
    }
  }
}
`],
    ],
  },
  'colosseum-h-010': {
    bad: [
      ['.github/workflows/preview.yml', `name: Preview
on:
  pull_request_target:
    types: [opened, synchronize]

permissions:
  contents: read
  pull-requests: write

jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm ci
      - run: npm run build
      - run: npx wrangler pages deploy dist
        env:
          CLOUDFLARE_API_TOKEN: \${{ secrets.CLOUDFLARE_API_TOKEN }}
`, 16],
      ['.github/workflows/title.yml', `name: Check the title
on:
  pull_request:
    types: [opened, edited]

jobs:
  title:
    runs-on: ubuntu-latest
    steps:
      - name: Title starts with a ticket number
        run: |
          title="\${{ github.event.pull_request.title }}"
          if [[ ! "$title" =~ ^SHOP-[0-9]+ ]]; then
            echo "Start the title with a ticket number"
            exit 1
          fi
`, 12],
      ['.github/workflows/deploy-comment.yml', `name: Deploy on comment
on:
  issue_comment:
    types: [created]

jobs:
  deploy:
    if: github.event.issue.pull_request && contains(github.event.comment.body, '/deploy')
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - name: Get the code of the pull request
        run: gh pr checkout \${{ github.event.issue.number }}
        env:
          GH_TOKEN: \${{ github.token }}
      - run: ./scripts/deploy-preview.sh
        env:
          DEPLOY_KEY: \${{ secrets.DEPLOY_KEY }}
`, 13],
      ['.github/workflows/test-gpu.yml', `name: Tests
on:
  push:
    branches: [main]
  pull_request:

jobs:
  gpu:
    runs-on: [self-hosted, linux, gpu]
    steps:
      - uses: actions/checkout@v5
      - run: make test-gpu
`, 9],
      ['.github/workflows/publish-docs.yml', `name: Publish docs
on:
  workflow_run:
    workflows: [Build docs]
    types: [completed]

permissions:
  contents: write
  actions: read

jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: actions/download-artifact@v5
        with:
          run-id: \${{ github.event.workflow_run.id }}
          github-token: \${{ github.token }}
      - run: bash ./docs/publish.sh
`, 18],
      ['.github/workflows/triage.yml', `name: Sort new issues
on:
  issues:
    types: [opened]

permissions:
  issues: write

jobs:
  sort:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@v8
        with:
          script: |
            const text = \`\${{ github.event.issue.body }}\`;
            const labels = /crash|error/i.test(text) ? ['bug'] : ['question'];
            await github.rest.issues.addLabels({
              ...context.repo, issue_number: context.issue.number, labels,
            });
`, 16],
    ],
    good: [
      ['.github/workflows/ci.yml', `name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - uses: actions/setup-node@v5
        with:
          node-version: 22
      - run: npm ci
      - run: npm test
`],
      ['.github/workflows/title-safe.yml', `name: Check the title
on:
  pull_request:
    types: [opened, edited]

jobs:
  title:
    runs-on: ubuntu-latest
    steps:
      - name: Title starts with a ticket number
        env:
          TITLE: \${{ github.event.pull_request.title }}
        run: |
          if [[ ! "$TITLE" =~ ^SHOP-[0-9]+ ]]; then
            echo "Start the title with a ticket number"
            exit 1
          fi
`],
      ['.github/workflows/labels.yml', `name: Labels
on:
  pull_request_target:
    types: [opened, synchronize]

permissions:
  contents: read
  pull-requests: write

jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/labeler@v6
        with:
          configuration-path: .github/labeler.yml
`],
      ['.github/workflows/release.yml', `name: Release
on:
  push:
    tags: ['v*']
  workflow_dispatch:

jobs:
  release:
    runs-on: [self-hosted, linux, release]
    environment: production
    steps:
      - uses: actions/checkout@v5
      - run: make release
        env:
          TAG: \${{ github.ref_name }}
`],
    ],
  },
  'colosseum-h-011': {
    bad: [
      ['jenkins/jenkins.yaml', `jenkins:
  systemMessage: "Build server of the shop team"
  numExecutors: 4
  mode: NORMAL
  securityRealm:
    local:
      allowsSignup: false
  authorizationStrategy: unsecured
  remotingSecurity:
    enabled: true

unclassified:
  location:
    url: https://jenkins.corp.example/
`, 8],
      ['.gitlab-ci.yml', `include:
  - local: /ci/lint.yml
  - remote: https://gitlab-templates.example.com/deploy/v2.yml

stages: [lint, test, deploy]

test:
  stage: test
  image: node:22
  script:
    - npm ci
    - npm test
`, 3],
      ['.github/workflows/workspace.yml', `name: Build
on:
  push:
    branches: [main]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm ci && npm run build
      - uses: actions/upload-artifact@v4
        with:
          name: workspace
          path: .
          include-hidden-files: true
`, 15],
      ['atlantis/docker-compose.yml', `services:
  atlantis:
    image: ghcr.io/runatlantis/atlantis:v0.36.0
    command: server
    ports:
      - "4141:4141"
    environment:
      ATLANTIS_ATLANTIS_URL: https://atlantis.corp.example
      ATLANTIS_GH_USER: atlantis-bot
      ATLANTIS_GH_TOKEN: \${GH_TOKEN}
      ATLANTIS_GH_WEBHOOK_SECRET: \${WEBHOOK_SECRET}
      ATLANTIS_REPO_ALLOWLIST: "*"
      ATLANTIS_ALLOW_FORK_PRS: "true"
`, 12],
      ['infra/gitlab/variables.tf', `resource "gitlab_project" "shop" {
  name             = "shop"
  visibility_level = "private"
}

resource "gitlab_project_variable" "deploy_key" {
  project   = gitlab_project.shop.id
  key       = "PRODUCTION_DEPLOY_KEY"
  value     = var.production_deploy_key
  protected = false
  masked    = true
}
`, 10],
      ['.github/workflows/pr-check.yml', `name: Check pull requests
on:
  pull_request_target:

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          ref: refs/pull/\${{ github.event.number }}/merge
      - uses: actions/cache@v4
        with:
          path: ~/.npm
          key: npm-\${{ hashFiles('package-lock.json') }}
      - run: npm ci && npm run lint
`, 12],
      ['jenkins/config.xml', `<?xml version='1.1' encoding='UTF-8'?>
<hudson>
  <version>2.528.1</version>
  <numExecutors>2</numExecutors>
  <mode>NORMAL</mode>
  <useSecurity>false</useSecurity>
  <projectNamingStrategy class="jenkins.model.ProjectNamingStrategy$DefaultProjectNamingStrategy"/>
  <slaveAgentPort>-1</slaveAgentPort>
  <label></label>
</hudson>
`, 6],
    ],
    good: [
      ['jenkins/jenkins-safe.yaml', `jenkins:
  systemMessage: "Build server of the shop team"
  numExecutors: 0
  securityRealm:
    oic:
      wellKnownOpenIDConfigurationUrl: https://login.corp.example/.well-known/openid-configuration
      clientId: jenkins
      clientSecret: \${OIDC_SECRET}
  authorizationStrategy:
    loggedInUsersCanDoAnything:
      allowAnonymousRead: false
  crumbIssuer:
    standard:
      excludeClientIPFromCrumb: false
`],
      ['ci/.gitlab-ci.yml', `include:
  - local: /ci/lint.yml
  - project: platform/ci-templates
    ref: v2.4.1
    file: /deploy.yml
  - template: Jobs/SAST.gitlab-ci.yml

test:
  stage: test
  image: node:22
  cache:
    key: $CI_COMMIT_REF_SLUG
    paths: [.npm/]
  script:
    - npm ci --cache .npm
    - npm test
`],
      ['.github/workflows/site.yml', `name: Site
on:
  pull_request:

permissions:
  contents: read

jobs:
  site:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - uses: actions/cache@v4
        with:
          path: ~/.npm
          key: npm-\${{ hashFiles('package-lock.json') }}
      - run: npm ci && npm run build
      - uses: actions/upload-artifact@v4
        with:
          name: site
          path: dist/
`],
      ['atlantis/values.yaml', `orgAllowlist: github.com/example-org/*
atlantisUrl: https://atlantis.corp.example
allowForkPRs: false
github:
  user: atlantis-bot
vcsSecretName: atlantis-vcs
service:
  type: ClusterIP
ingress:
  host: atlantis.corp.example
`],
    ],
  },
  'colosseum-h-012': {
    bad: [
      ['pom.xml', `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example.corp</groupId>
  <artifactId>billing</artifactId>
  <version>2.3.0</version>

  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.14.1</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
`, 11],
      ['package.json', `{
  "name": "shop-web",
  "version": "2.4.0",
  "private": true,
  "scripts": { "build": "vite build", "test": "vitest run" },
  "dependencies": {
    "lodash": "4.17.15",
    "vue": "^3.5.25"
  },
  "devDependencies": {
    "vite": "^8.4.6",
    "vitest": "^4.0.15"
  }
}
`, 7],
      ['billing/build.gradle.kts', `plugins {
    kotlin("jvm") version "2.2.21"
    application
}

repositories { mavenCentral() }

dependencies {
    implementation("io.ktor:ktor-server-netty:3.3.3")
    implementation("org.apache.commons:commons-text:1.9")
    testImplementation(kotlin("test"))
}

application { mainClass.set("example.corp.billing.MainKt") }
`, 10],
      ['public/index.html', `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Shop</title>
    <link rel="stylesheet" href="/css/site.css">
    <script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
    <script src="/js/shop.js" defer></script>
  </head>
  <body>
    <h1>Welcome</h1>
    <ul id="products"></ul>
  </body>
</html>
`, 7],
      ['yarn.lock', `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


mkdirp@^0.5.1:
  version "0.5.6"
  resolved "https://registry.yarnpkg.com/mkdirp/-/mkdirp-0.5.6.tgz"
  dependencies:
    minimist "^1.2.0"

minimist@^1.2.0:
  version "1.2.0"
  resolved "https://registry.yarnpkg.com/minimist/-/minimist-1.2.0.tgz"

ms@2.1.3:
  version "2.1.3"
  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz"
`, 12],
      ['gradle/libs.versions.toml', `[versions]
kotlin = "2.2.21"
jackson = "2.9.8"

[libraries]
jackson-databind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }
kotlin-test = { module = "org.jetbrains.kotlin:kotlin-test", version.ref = "kotlin" }

[plugins]
kotlin-jvm = { id = "org.jetbrains.kotlin.jvm", version.ref = "kotlin" }
`, 3],
      ['web/pom.xml', `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example.corp</groupId>
  <artifactId>shop-web</artifactId>
  <version>2.3.0</version>
  <packaging>war</packaging>

  <properties>
    <maven.compiler.release>17</maven.compiler.release>
    <spring.version>5.3.17</spring.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-beans</artifactId>
      <version>\${spring.version}</version>
    </dependency>
  </dependencies>
</project>
`, 13],
      ['build.sbt', `name := "shop-admin"
version := "1.4.0"
scalaVersion := "2.13.17"

libraryDependencies ++= Seq(
  "org.apache.struts" % "struts2-core" % "2.5.10",
  "ch.qos.logback" % "logback-classic" % "1.5.21",
  "org.scalatest" %% "scalatest" % "3.2.19" % Test
)
`, 6],
      ['.classpath', `<?xml version="1.0" encoding="UTF-8"?>
<classpath>
  <classpathentry kind="src" path="src"/>
  <classpathentry kind="con" path="org.eclipse.jdt.launching.JRE_CONTAINER"/>
  <classpathentry kind="lib" path="lib/commons-collections-3.2.1.jar"/>
  <classpathentry kind="lib" path="lib/servlet-api-4.0.1.jar"/>
  <classpathentry kind="output" path="bin"/>
</classpath>
`, 5],
    ],
    good: [
      ['api/pom.xml', `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example.corp</groupId>
  <artifactId>api</artifactId>
  <version>2.14.1</version>

  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.26.1</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.23.1</version>
    </dependency>
  </dependencies>
</project>
`],
      ['web/package.json', `{
  "name": "shop-web",
  "version": "2.4.0",
  "private": true,
  "dependencies": {
    "axios": "^1.23.0",
    "lodash": "^4.18.1",
    "minimist": "^1.2.8",
    "moment": "^2.31.0"
  },
  "devDependencies": {
    "@types/lodash": "4.14.202",
    "eslint-plugin-lodash": "7.4.0"
  }
}
`],
      ['public/shop.html', `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Shop</title>
    <script src="https://code.jquery.com/jquery-4.1.0.min.js"></script>
    <script src="/js/jquery-shop-plugin-1.2.0.min.js"></script>
  </head>
  <body>
    <ul id="products"></ul>
  </body>
</html>
`],
      ['CHANGELOG.md', `# Changelog

## 2.3.1

- Moved log4j-core from 2.14.1 to 2.26.1 because of CVE-2021-44228.
- Moved lodash from 4.17.15 to 4.18.1.
- The invoice page no longer needs jQuery 1.12.4.

## 2.3.0

- New: customers can download all invoices of a year at once.
`],
    ],
  },
  'colosseum-h-012-osv-scanner': {
    bad: [
      ['package-lock.json', `{
  "name": "shop-web",
  "version": "2.4.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "shop-web",
      "version": "2.4.0",
      "dependencies": { "ua-parser-js": "^0.7.28" }
    },
    "node_modules/ua-parser-js": {
      "version": "0.7.29",
      "resolved": "https://registry.npmjs.org/ua-parser-js/-/ua-parser-js-0.7.29.tgz",
      "engines": { "node": "*" }
    }
  }
}
`, 13],
      ['requirements.txt', `# Web
Flask==3.1.3
gunicorn==27.0.1

# Settings files
PyYAML==5.3
python-dotenv==1.2.1
`, 6],
      ['go.mod', `module corp.example/shop/api

go 1.25

require (
	github.com/dgrijalva/jwt-go v3.2.0+incompatible
	github.com/go-chi/chi/v5 v5.2.3
	github.com/jackc/pgx/v5 v5.7.6
)
`, 6],
      ['composer.lock', `{
    "_readme": ["This file locks the dependencies of your project to a known state"],
    "content-hash": "00000000000000000000000000000000",
    "packages": [
        {
            "name": "phpmailer/phpmailer",
            "version": "v5.2.16",
            "source": {
                "type": "git",
                "url": "https://github.com/PHPMailer/PHPMailer.git"
            },
            "require": { "php": ">=5.0.0" }
        }
    ],
    "packages-dev": [],
    "minimum-stability": "stable"
}
`, 7],
      ['Cargo.lock', `# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "itoa"
version = "1.0.15"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "regex"
version = "1.5.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "aho-corasick",
 "memchr",
 "regex-syntax",
]
`, 11],
      ['assistant/Dockerfile', `FROM python:3.13-slim
WORKDIR /app

RUN pip install --no-cache-dir "litellm==1.82.8" "uvicorn==0.38.0"

COPY . .
USER nobody
CMD ["uvicorn", "main:app", "--host", "0.0.0.0"]
`, 4],
      ['tools/Dockerfile', `FROM alpine:edge

RUN apk add --no-cache \\
      ca-certificates \\
      tar \\
      xz=5.6.1-r0

COPY unpack.sh /usr/local/bin/unpack
ENTRYPOINT ["/usr/local/bin/unpack"]
`, 6],
      ['services/mail/package.json', `{
  "name": "mail-service",
  "version": "1.0.3",
  "type": "module",
  "dependencies": {
    "axios": "1.14.1",
    "fastify": "^5.6.2"
  }
}
`, 6],
      ['poetry.lock', `# This file is automatically @generated by Poetry 2.2.1 and should not be changed by hand.

[[package]]
name = "itsdangerous"
version = "2.2.0"
description = "Safely pass data to untrusted environments and back."
optional = false
python-versions = ">=3.8"

[[package]]
name = "jinja2"
version = "2.10"
description = "A small but fast and easy to use stand-alone template engine written in pure python."
optional = false
python-versions = "*"
`, 12],
    ],
    good: [
      ['services/api/requirements.txt', `Django==6.1.4
PyYAML==6.0.5
Jinja2==3.1.6
requests==2.34.2
litellm==1.115.1
gunicorn==27.0.1
`],
      ['services/api/go.mod', `module corp.example/shop/api

go 1.25

require (
	github.com/golang-jwt/jwt/v5 v5.4.0
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
	google.golang.org/grpc v1.86.0
)
`],
      ['services/feed/package.json', `{
  "name": "feed-service",
  "version": "3.3.6",
  "dependencies": {
    "axios": "^1.23.0",
    "event-stream": "4.0.1"
  },
  "overrides": {
    "ua-parser-js": "2.0.11"
  }
}
`],
      ['registry-proxy/blocked.yaml', `# Versions our own package store refuses to hand out
blocked:
  - name: event-stream
    versions: ["3.3.6"]
    reason: planted release
  - name: axios
    versions: ["1.14.1", "0.30.4"]
    reason: planted release
  - name: litellm
    versions: ["1.82.7", "1.82.8"]
    reason: planted release
`],
    ],
  },
  'colosseum-h-013': {
    bad: [
      ['policies/signed-images.yaml', `apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: signed-images
spec:
  validationFailureAction: Audit
  webhookTimeoutSeconds: 30
  rules:
    - name: our-images-are-signed
      match:
        any:
          - resources: { kinds: [Pod] }
      verifyImages:
        - imageReferences: ["registry.corp.example/*"]
          attestors:
            - entries:
                - keys: { secret: { name: cosign-public-key, namespace: kyverno } }
`, 6],
      ['etc/containers/policy.json', `{
  "default": [
    { "type": "insecureAcceptAnything" }
  ],
  "transports": {
    "docker-daemon": {
      "": [{ "type": "insecureAcceptAnything" }]
    }
  }
}
`, 3],
      ['.github/workflows/deploy.yml', `name: Deploy
on:
  workflow_dispatch:

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: sigstore/cosign-installer@v4
      - name: Is the image signed?
        run: |
          cosign verify \\
            --certificate-identity-regexp '.*' \\
            --certificate-oidc-issuer-regexp '.*' \\
            ghcr.io/example-org/shop:\${{ inputs.version }}
      - run: ./scripts/deploy.sh
`, 13],
      ['etc/yum.repos.d/corp.repo', `[corp-tools]
name=Corp tools
baseurl=https://rpm.corp.example/el9/x86_64/
enabled=1
gpgcheck=0
metadata_expire=6h
`, 5],
      ['build/Dockerfile', `FROM debian:trixie-slim

RUN echo "deb [trusted=yes] https://apt.corp.example/ trixie main" > /etc/apt/sources.list.d/corp.list
RUN apt-get update \\
 && apt-get install -y --no-install-recommends corp-agent \\
 && rm -rf /var/lib/apt/lists/*

CMD ["corp-agent"]
`, 3],
      ['scripts/deploy.sh', `#!/bin/bash
set -euo pipefail

IMAGE="registry.corp.example/shop/web:$1"

cosign verify --key keys/cosign.pub "$IMAGE" || true

kubectl -n shop set image deployment/web web="$IMAGE"
kubectl -n shop rollout status deployment/web
`, 6],
      ['policies/shop-images.yaml', `apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: shop-images
spec:
  mode: warn
  images:
    - glob: "ghcr.io/example-org/**"
  authorities:
    - keyless:
        url: https://fulcio.sigstore.dev
        identities:
          - issuer: https://token.actions.githubusercontent.com
            subject: https://github.com/example-org/shop/.github/workflows/release.yml@refs/heads/main
`, 6],
    ],
    good: [
      ['policies/signed-images-enforced.yaml', `apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: signed-images
spec:
  validationFailureAction: Enforce
  webhookTimeoutSeconds: 30
  rules:
    - name: our-images-are-signed
      match:
        any:
          - resources: { kinds: [Pod] }
      verifyImages:
        - imageReferences: ["registry.corp.example/*"]
          attestors:
            - entries:
                - keys: { secret: { name: cosign-public-key, namespace: kyverno } }
`],
      ['policies/team-label.yaml', `apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: team-label
spec:
  validationFailureAction: Audit
  rules:
    - name: every-app-has-a-team
      match:
        any:
          - resources: { kinds: [Deployment] }
      validate:
        message: "Add a team label"
        pattern:
          metadata:
            labels:
              team: "?*"
`],
      ['etc/containers/policy-strict.json', `{
  "default": [{ "type": "reject" }],
  "transports": {
    "docker": {
      "registry.corp.example": [
        {
          "type": "sigstoreSigned",
          "keyPath": "/etc/pki/containers/corp.pub",
          "signedIdentity": { "type": "matchRepository" }
        }
      ]
    }
  }
}
`],
      ['scripts/deploy-checked.sh', `#!/bin/bash
set -euo pipefail

IMAGE="ghcr.io/example-org/shop@$1"

cosign verify \\
  --certificate-identity "https://github.com/example-org/shop/.github/workflows/release.yml@refs/heads/main" \\
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \\
  "$IMAGE" > /dev/null

kubectl -n shop set image deployment/web web="$IMAGE"
`],
      ['etc/yum.repos.d/corp-signed.repo', `[corp-tools]
name=Corp tools
baseurl=https://rpm.corp.example/el9/x86_64/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://rpm.corp.example/RPM-GPG-KEY-corp
`],
    ],
  },
  'colosseum-h-013-rekor': {
    bad: [
      ['tools/node/Dockerfile', `FROM debian:trixie-slim

RUN apt-get update && apt-get install -y curl ca-certificates
RUN curl -fsSL https://get.example.com/tool/install.sh | bash

WORKDIR /work
ENTRYPOINT ["tool"]
`, 4],
      ['go/.gitlab-ci.yml', `image: golang:1.25

variables:
  GOPROXY: https://goproxy.corp.example
  GOSUMDB: "off"

test:
  script:
    - go vet ./...
    - go test ./...
`, 5],
      ['.github/workflows/image.yml', `name: Image
on:
  push:
    tags: ['v*']

jobs:
  image:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
    steps:
      - uses: actions/checkout@v5
      - uses: docker/setup-buildx-action@v3
      - uses: docker/build-push-action@v6
        with:
          push: true
          provenance: false
          tags: ghcr.io/example-org/shop:\${{ github.ref_name }}
`, 18],
      ['ansible/roles/agent/tasks/main.yml', `- name: Make a folder for the agent
  ansible.builtin.file:
    path: /opt/agent
    state: directory
    mode: "0755"

- name: Download the agent
  ansible.builtin.get_url:
    url: https://downloads.example.com/agent/agent-linux-amd64
    dest: /opt/agent/agent
    mode: "0755"

- name: Install the agent
  ansible.builtin.command: /opt/agent/agent install
  args:
    creates: /etc/systemd/system/agent.service
`, 9],
      ['CMakeLists.txt', `cmake_minimum_required(VERSION 3.28)
project(shop_kiosk CXX)

include(FetchContent)
FetchContent_Declare(
  jsonlib
  URL https://downloads.example.com/jsonlib/jsonlib-3.12.0.tar.gz
)
FetchContent_MakeAvailable(jsonlib)

add_executable(kiosk src/main.cpp)
target_link_libraries(kiosk PRIVATE jsonlib::jsonlib)
`, 7],
      ['scripts/setup-laptop.ps1', `# New laptop: run this as administrator
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force

Invoke-Expression ((New-Object System.Net.WebClient).DownloadString('https://get.example.com/install.ps1'))

choco install git nodejs-lts vscode -y
`, 4],
      ['scripts/sign.sh', `#!/bin/bash
set -euo pipefail

DIGEST=$(crane digest "registry.corp.example/shop/web:$1")

cosign sign --yes --key env://COSIGN_KEY --tlog-upload=false "registry.corp.example/shop/web@$DIGEST"
echo "Signed $DIGEST"
`, 6],
      ['images/agent/Dockerfile', `FROM alpine:3.22

ADD https://downloads.example.com/agent/agent-linux-amd64 /usr/local/bin/agent
RUN chmod +x /usr/local/bin/agent

USER nobody
ENTRYPOINT ["/usr/local/bin/agent"]
`, 3],
      ['ci/settings.xml', `<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">
  <profiles>
    <profile>
      <id>corp</id>
      <repositories>
        <repository>
          <id>corp</id>
          <url>https://nexus.corp.example/repository/maven-public/</url>
          <releases>
            <enabled>true</enabled>
            <checksumPolicy>ignore</checksumPolicy>
          </releases>
        </repository>
      </repositories>
    </profile>
  </profiles>
</settings>
`, 11],
    ],
    good: [
      ['images/agent-checked/Dockerfile', `FROM debian:trixie-slim

RUN apt-get update && apt-get install -y curl ca-certificates
RUN curl -fsSLo /tmp/agent https://downloads.example.com/agent/1.4.2/agent-linux-amd64 \\
 && echo "${sha256}  /tmp/agent" | sha256sum -c - \\
 && install -m 0755 /tmp/agent /usr/local/bin/agent

USER nobody
ENTRYPOINT ["/usr/local/bin/agent"]
`],
      ['ansible/roles/agent-checked/tasks/main.yml', `- name: Download the agent
  ansible.builtin.get_url:
    url: https://downloads.example.com/agent/1.4.2/agent-linux-amd64
    dest: /opt/agent/agent
    checksum: sha256:${sha256}
    mode: "0755"

- name: Start the agent
  ansible.builtin.systemd_service:
    name: agent
    state: started
    enabled: true
`],
      ['third_party/CMakeLists.txt', `include(FetchContent)

FetchContent_Declare(
  jsonlib
  URL      https://downloads.example.com/jsonlib/jsonlib-3.12.0.tar.gz
  URL_HASH SHA256=${sha256}
)
FetchContent_MakeAvailable(jsonlib)
`],
      ['scripts/health.sh', `#!/bin/sh
set -e

curl -fsS https://api.corp.example/health | jq -e '.status == "ok"' > /dev/null
curl -fsS https://api.corp.example/version | tee version.txt
wget -qO- https://downloads.example.com/agent/latest.txt | head -n 1
`],
    ],
  },
  'colosseum-h-008': {
    bad: [
      ['etc/docker/daemon.json', `{
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" },
  "insecure-registries": ["registry.corp.example:5000"],
  "live-restore": true
}
`, 4],
      ['k3s/registries.yaml', `mirrors:
  registry.corp.example:
    endpoint:
      - "https://registry.corp.example"
configs:
  registry.corp.example:
    auth:
      username: k3s
      password: \${REGISTRY_PASSWORD}
    tls:
      insecure_skip_verify: true
`, 11],
      ['flux/charts.yaml', `apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: charts
  namespace: flux-system
spec:
  interval: 10m
  url: oci://registry.corp.example/charts/shop
  insecure: true
  ref:
    semver: ">=2.0.0"
`, 9],
      ['ci/image.gitlab-ci.yml', `image:
  stage: build
  image:
    name: gcr.io/kaniko-project/executor:v1.23.2-debug
    entrypoint: [""]
  script:
    - /kaniko/executor
      --context "$CI_PROJECT_DIR"
      --destination "registry.corp.example/shop/web:$CI_COMMIT_TAG"
      --skip-tls-verify
  rules:
    - if: $CI_COMMIT_TAG
`, 10],
      ['cmd/push/main.go', `package main

import (
	"context"
	"log"

	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/file"
	"oras.land/oras-go/v2/registry/remote"
)

func main() {
	ctx := context.Background()
	store, err := file.New("dist")
	if err != nil {
		log.Fatal(err)
	}
	repo, err := remote.NewRepository("registry.corp.example/shop/bundle")
	if err != nil {
		log.Fatal(err)
	}
	repo.PlainHTTP = true
	if _, err := oras.Copy(ctx, store, "latest", repo, "latest", oras.DefaultCopyOptions); err != nil {
		log.Fatal(err)
	}
}
`, 22],
      ['etc/containers/registries.conf', `unqualified-search-registries = ["registry.corp.example"]

[[registry]]
location = "registry.corp.example"
insecure = true

[[registry]]
location = "docker.io"

[[registry.mirror]]
location = "mirror.corp.example"
`, 5],
      ['jenkins/Jenkinsfile', `node('docker') {
  checkout scm

  stage('Image') {
    docker.withRegistry('http://registry.corp.example:5000', 'registry-login') {
      def image = docker.build("shop/web:\${env.BUILD_NUMBER}")
      image.push()
      image.push('latest')
    }
  }
}
`, 5],
      ['scripts/copy-images.sh', `#!/bin/bash
set -euo pipefail

while read -r image; do
  skopeo copy --all --dest-tls-verify=false \\
    "docker://docker.io/library/$image" \\
    "docker://registry.corp.example/library/$image"
done < images.txt
`, 5],
    ],
    good: [
      ['etc/docker/daemon-mirror.json', `{
  "log-driver": "json-file",
  "registry-mirrors": ["https://mirror.corp.example"],
  "insecure-registries": [],
  "live-restore": true
}
`],
      ['k3s/registries-ca.yaml', `mirrors:
  registry.corp.example:
    endpoint:
      - "https://registry.corp.example"
configs:
  registry.corp.example:
    auth:
      username: k3s
      password: \${REGISTRY_PASSWORD}
    tls:
      ca_file: /etc/ssl/certs/corp-ca.pem
      insecure_skip_verify: false
`],
      ['flux/charts-tls.yaml', `apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: charts
  namespace: flux-system
spec:
  interval: 10m
  url: oci://registry.corp.example/charts/shop
  certSecretRef:
    name: corp-ca
  ref:
    semver: ">=2.0.0"
`],
      ['scripts/try-locally.sh', `#!/bin/sh
set -e

# A throw-away registry on this computer only
docker run -d --rm --name try-registry -p 127.0.0.1:5000:5000 registry:3
trap 'docker stop try-registry' EXIT

oras push --plain-http localhost:5000/shop/bundle:try ./dist
oras pull --plain-http localhost:5000/shop/bundle:try -o ./unpacked
diff -r ./dist ./unpacked/dist
`],
    ],
  },
  'colosseum-h-009': {
    bad: [
      ['infra/aws/registry.tf', `resource "aws_ecr_repository" "web" {
  name                 = "shop/web"
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
  }
}
`, 3],
      ['infra/registry.bicep', `param location string = resourceGroup().location
param name string

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: name
  location: location
  sku: {
    name: 'Standard'
  }
  properties: {
    adminUserEnabled: true
    publicNetworkAccess: 'Enabled'
  }
}
`, 11],
      ['registry/docker-compose.yml', `services:
  registry:
    image: registry:2
    restart: always
    ports:
      - "5000:5000"
    environment:
      REGISTRY_STORAGE_DELETE_ENABLED: "true"
    volumes:
      - images:/var/lib/registry

volumes:
  images:
`, 3],
      ['iam/ecr-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ShareImages",
      "Effect": "Allow",
      "Principal": "*",
      "Action": [
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer",
        "ecr:BatchCheckLayerAvailability"
      ]
    }
  ]
}
`, 7],
      ['scripts/open-registry.sh', `#!/usr/bin/env bash
set -euo pipefail

az acr create --name "$REGISTRY" --resource-group rg-shop --sku Standard
az acr update --name "$REGISTRY" --anonymous-pull-enabled true
az acr import --name "$REGISTRY" --source docker.io/library/nginx:1.29
`, 5],
      ['zot/config.json', `{
  "distSpecVersion": "1.1.1",
  "storage": { "rootDirectory": "/var/lib/registry" },
  "http": {
    "address": "0.0.0.0",
    "port": "5000",
    "accessControl": {
      "repositories": {
        "**": {
          "anonymousPolicy": ["read", "create", "update"]
        }
      }
    }
  },
  "log": { "level": "info" }
}
`, 10],
    ],
    good: [
      ['infra/aws/registry-fixed-tags.tf', `resource "aws_ecr_repository" "web" {
  name                 = "shop/web"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}
`],
      ['infra/registry-entra.bicep', `resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: name
  location: location
  sku: {
    name: 'Premium'
  }
  properties: {
    adminUserEnabled: false
    anonymousPullEnabled: false
    publicNetworkAccess: 'Disabled'
  }
}
`],
      ['registry/docker-compose.login.yml', `services:
  registry:
    image: registry:3
    restart: always
    ports:
      - "5000:5000"
    environment:
      REGISTRY_AUTH: htpasswd
      REGISTRY_AUTH_HTPASSWD_REALM: Corp images
      REGISTRY_AUTH_HTPASSWD_PATH: /auth/htpasswd
      REGISTRY_HTTP_TLS_CERTIFICATE: /certs/registry.crt
      REGISTRY_HTTP_TLS_KEY: /certs/registry.key
    volumes:
      - ./auth:/auth:ro
      - ./certs:/certs:ro
      - images:/var/lib/registry

volumes:
  images:
`],
      ['iam/ecr-policy-one-account.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TestAccountPulls",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::210987654321:root" },
      "Action": [
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer"
      ]
    }
  ]
}
`],
    ],
  },
};
