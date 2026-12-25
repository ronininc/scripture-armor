// Per tool: files with the flaw and the line it is on, and safe versions of the same thing.
// The line is found by the words on it, or lies so many lines above them.
const f = (name, text, words, above = 0) => [name, text, text.split('\n').findIndex((l) => l.includes(words)) + 1 - above];

// Key-shaped text is put together here, so that nothing in this file looks like a real key.
const AWS_ID = 'AK' + 'IA' + 'Q'.repeat(16), AWS_SECRET = 'aB3/'.repeat(10), GITHUB = 'gh' + 'p_' + 'A'.repeat(36), STRIPE = 'sk_' + 'live_' + 'a1B2'.repeat(6), SLACK = 'https://hooks.slack' + '.com/services/T' + '0'.repeat(8) + '/B' + '0'.repeat(8) + '/' + 'Ab1'.repeat(8), GOOGLE = 'AI' + 'za' + 'B'.repeat(35), OPENAI = 'sk-' + 'proj-' + 'Ab1_'.repeat(12);
const PEM = (kind = '') => '-----BEGIN ' + kind + 'PRIV' + 'ATE KEY-----', END = (kind = '') => '-----END ' + kind + 'PRIV' + 'ATE KEY-----', BODY = 'MIIEvQ' + 'A'.repeat(58);
const netlify = 'nf' + 'p_' + 'aB3d'.repeat(9), langsmith = 'lsv2' + '_pt_' + '0a1b2c3d'.repeat(4) + '_' + '0a1b2c3d4e', clusterToken = 'ey' + 'JhbGciOiJSUzI1NiJ9.' + 'ey' + 'JzdWIiOiJkZXBsb3llciJ9.' + 'aB3d'.repeat(12);
const pemkey = PEM(), keybody = BODY;
const practicekey = 'ey' + 'JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' + 'ey' + 'Jpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSJ9.' + 'aB3d'.repeat(11), pemline = 'EA' + 'AA' + 'b7Kd'.repeat(15);
const ltai = 'LT' + 'AI' + '5tAb3dEf6hIj9lMn2pQr', ltaihalf = 'Ab3dEf6hIj9lMn2p' + 'Qr5tUv8xYz1B4c', twilioid = 'A' + 'C' + '0a1b2c3d'.repeat(4), twiliokey = 'S' + 'K' + '0a1b2c3d'.repeat(4), twiliohalf = '4b7e1c9a'.repeat(4), tavily = 'tv' + 'ly-dev-' + 'Ab3dEf6h'.repeat(4), nvidia = 'nv' + 'api-' + 'Ab3dEf6h'.repeat(8), neonkey = 'na' + 'pi_' + 'ab3def6h'.repeat(8), azfu = 'Ab3dEf6h'.repeat(5) + 'Ab3d' + 'Az' + 'Fu' + 'Ab3dE' + 'Q==';
const zapier = 'https://hooks.zapier' + '.com/hooks/catch/7654321/ab3def6/', chat = 'https://chat.googleapis' + '.com/v1/spaces/AAAAb3dEf6h/messages?key=' + 'AI' + 'za' + 'SyAb3dEf6hIj9lMn2pQr5tUv8xYz1B4c7D0' + '&token=' + 'Ab3dEf6h'.repeat(5);
const wgkey = 'qJvLx2mN8pRt5wYz1bCd4eFg7h' + 'JkMnPqRsTuVwXyZ0A=', basiclogin = Buffer.from('shop:Example-Passw0rd-1').toString('base64'), basicdemo = Buffer.from('user:password').toString('base64');
const slackguide = 'https://hooks.slack' + '.com/services/T123456789/B123456789/' + 'abcdefghijklmnopqrstuvwx', guidekey = 'AK' + 'IA' + 'IOSFODNN7EXAMPLE:wJalrXUtnFEMI' + '/K7MDENG/bPxRfiCYEXAMPLEKEY';
const wordtoken = 'hv' + 's.' + 'gardenclubgeneratedusertoken';

export default {
  'colosseum-e-001': { // ROADtools
    bad: [
      ['src/verifyToken.js', `const jwt = require('jsonwebtoken');
const jwksClient = require('jwks-rsa');

const client = jwksClient({ jwksUri: 'https://login.microsoftonline.com/common/discovery/v2.0/keys' });
const getKey = (header, cb) => client.getSigningKey(header.kid, (err, key) => cb(err, key && key.getPublicKey()));

module.exports = (token) => new Promise((resolve, reject) => {
  jwt.verify(token, getKey, { audience: process.env.CLIENT_ID, algorithms: ['RS256'] }, (err, claims) => (err ? reject(err) : resolve(claims)));
});
`, 8],
      f('app/manifest.json', `{
  "displayName": "Report builder",
  "signInAudience": "AzureADMyOrg",
  "requiredResourceAccess": [
    {
      "resourceAppId": "00000003-0000-0000-c000-000000000000",
      "resourceAccess": [
        {
          "id": "19dbc75e-c2e2-444c-a770-ec69d8559fc7",
          "type": "Role"
        }
      ]
    }
  ]
}
`, '19dbc75e'),
      f('infra/entra.tf', `resource "azuread_app_role_assignment" "sync_roles" {
  app_role_id         = data.azuread_service_principal.msgraph.app_role_ids["RoleManagement.ReadWrite.Directory"]
  principal_object_id = azuread_service_principal.sync.object_id
  resource_object_id  = data.azuread_service_principal.msgraph.object_id
}
`, 'RoleManagement'),
      f('scripts/Grant-AppRights.ps1', `$permissions = @(
    "User.Read.All"
    "AppRoleAssignment.ReadWrite.All"
)
$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
foreach ($p in $permissions) {
    $role = $graph.AppRoles | Where-Object { $_.Value -eq $p }
    New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -PrincipalId $sp.Id -ResourceId $graph.Id -AppRoleId $role.Id
}
`, 'AppRoleAssignment.ReadWrite.All'),
      f('deploy/register-app.sh', `#!/bin/bash
APP_ID=$(az ad app create --display-name "billing-sync" --query appId -o tsv)
az ad app permission add --id "$APP_ID" --api 00000003-0000-0000-c000-000000000000 \\
  --api-permissions 1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9=Role
az ad app permission admin-consent --id "$APP_ID"
`, '1bfefb4e'),
      f('portal/manifest.json', `{
  "id": "11111111-2222-3333-4444-555555555555",
  "name": "Customer portal",
  "oauth2AllowIdTokenImplicitFlow": true,
  "oauth2AllowImplicitFlow": true,
  "replyUrlsWithType": [
    { "url": "https://portal.corp.example/", "type": "Spa" }
  ]
}
`, '"oauth2AllowImplicitFlow"'),
      f('infra/portal.tf', `resource "azuread_application" "portal" {
  display_name                   = "portal"
  fallback_public_client_enabled = true

  web {
    redirect_uris = ["https://portal.corp.example/signin-oidc"]
  }
}
`, 'fallback_public_client_enabled'),
      f('src/Startup.cs', `services.AddAuthentication(OpenIdConnectDefaults.AuthenticationScheme)
    .AddMicrosoftIdentityWebApp(Configuration.GetSection("AzureAd"));

services.Configure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = false
    };
});
`, 'ValidateIssuer = false'),
      f('server/auth.js', `const { BearerStrategy } = require('passport-azure-ad');

passport.use(new BearerStrategy({
  identityMetadata: 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration',
  clientID: process.env.CLIENT_ID,
  validateIssuer: false,
  passReqToCallback: false,
}, (token, done) => done(null, token, token)));
`, 'validateIssuer: false'),
      ['infra/kiosk.tf', `resource "azuread_application_registration" "kiosk" {
  display_name                           = "Store kiosk"
  implicit_access_token_issuance_enabled = true
}
`, 3],
      ['infra/kiosk-login.tf', `resource "azuread_application_fallback_public_client" "kiosk" {
  application_id = azuread_application_registration.kiosk.id
  enabled        = true
}
`, 1],
      ['scripts/Set-KioskApp.ps1', `Connect-MgGraph -Scopes 'Application.ReadWrite.All'
$app = Get-MgApplication -Filter "displayName eq 'Store kiosk'"
Update-MgApplication -ApplicationId $app.Id -IsFallbackPublicClient
`, 3],
      ['server/check-login.js', `const { expressjwt } = require('express-jwt');
const jwks = require('jwks-rsa');

module.exports = expressjwt({
  secret: jwks.expressJwtSecret({ jwksUri: 'https://login.microsoftonline.com/common/discovery/v2.0/keys', cache: true }),
  audience: process.env.CLIENT_ID,
  algorithms: ['RS256'],
});
`, 4],
      ['internal/auth/verifier.go', `package auth

import "github.com/coreos/go-oidc/v3/oidc"

func newVerifier(provider *oidc.Provider, clientID string) *oidc.IDTokenVerifier {
	return provider.Verifier(&oidc.Config{ClientID: clientID, SkipIssuerCheck: true})
}
`, 6],
      ['entra/partner-tool.json', `{
  "displayName": "partner-tool",
  "requiredResourceAccess": [
    {
      "resourceAppId": "00000003-0000-0000-c000-000000000000",
      "resourceAccess": [
        {
          "id": "7e05723c-0bb0-42da-be95-ae9f08a6e53c",
          "type": "Role"
        }
      ]
    }
  ]
}
`, 8],
      ['infra/entra_app.py', `app = azuread.Application(
    "field-app",
    display_name="field-app",
    fallback_public_client_enabled=True,
)
`, 4],
    ],
    good: [
      ['src/verifyToken.js', `const client = jwksClient({ jwksUri: 'https://login.microsoftonline.com/common/discovery/v2.0/keys' });
module.exports = (token) => new Promise((resolve, reject) => {
  jwt.verify(token, getKey, { audience: CLIENT_ID, issuer: KNOWN_ISSUERS, algorithms: ['RS256'] }, (err, claims) => (err ? reject(err) : resolve(claims)));
});
`],
      ['app/manifest.json', `{
  "displayName": "Report builder",
  "requiredResourceAccess": [
    {
      "resourceAppId": "00000003-0000-0000-c000-000000000000",
      "resourceAccess": [
        {
          "id": "df021288-bdef-4463-88db-98f22de89214",
          "type": "Role"
        }
      ]
    }
  ],
  "oauth2AllowImplicitFlow": false,
  "isFallbackPublicClient": false
}
`],
      ['infra/entra.tf', `resource "azuread_app_role_assignment" "sync_roles" {
  app_role_id         = data.azuread_service_principal.msgraph.app_role_ids["User.Read.All"]
  principal_object_id = azuread_service_principal.sync.object_id
  resource_object_id  = data.azuread_service_principal.msgraph.object_id
}

resource "azuread_application" "portal" {
  display_name                   = "portal"
  fallback_public_client_enabled = false

  web {
    redirect_uris = ["https://portal.corp.example/signin-oidc"]
    implicit_grant {
      access_token_issuance_enabled = false
      id_token_issuance_enabled     = true
    }
  }
}
`],
      ['scripts/Connect-Admin.ps1', `# An administrator signs in as themselves and lends these rights to this session only.
$scopes = @(
    "Application.ReadWrite.All"
    "AppRoleAssignment.ReadWrite.All"
)
Connect-MgGraph -Scopes $scopes
$sp = Get-MgServicePrincipal -Filter "displayName eq 'billing-sync'"
Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id
`],
      ['src/Startup.cs', `services.Configure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, options =>
{
    options.Authority = "https://login.microsoftonline.com/organizations/v2.0";
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidIssuers = Configuration.GetSection("AzureAd:ValidIssuers").Get<string[]>()
    };
});
`],
      ['reports/Get-DirectoryWriters.ps1', `$rights = 'Directory.ReadWrite.All', 'RoleManagement.ReadWrite.Directory'
Connect-MgGraph -Scopes 'Application.Read.All'
$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$wanted = $graph.AppRoles | Where-Object Value -in $rights
Get-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $graph.Id -All | Where-Object AppRoleId -in $wanted.Id | Format-Table PrincipalDisplayName
`],
      ['infra/kiosk-closed.tf', `resource "azuread_application_fallback_public_client" "kiosk" {
  application_id = azuread_application_registration.kiosk.id
  enabled        = false
}
`],
      ['internal/auth/verifier_known.go', `package auth

import "github.com/coreos/go-oidc/v3/oidc"

func (s *Server) check(ctx context.Context, raw string) (*oidc.IDToken, error) {
	verifier := s.provider.Verifier(&oidc.Config{ClientID: s.clientID, SkipIssuerCheck: true})
	token, err := verifier.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	if !s.customers[token.Issuer] {
		return nil, errUnknownCompany
	}
	return token, nil
}
`],
    ],
  },
  'colosseum-e-002': { // GraphRunner
    bad: [
      ['groups.ps1', `$template = Get-AzureADDirectorySettingTemplate | Where-Object DisplayName -eq "Group.Unified"
$settings = $template.CreateDirectorySetting()
$settings["AllowGuestsToBeGroupOwner"] = $true
New-AzureADDirectorySetting -DirectorySetting $settings
`, 3],
      ['spo/tenant.ps1', `Connect-SPOService -Url https://corpexample-admin.sharepoint.com
Set-SPOTenant -SharingCapability ExternalUserAndGuestSharing -DefaultSharingLinkType AnonymousAccess
`, 2],
      f('tenant/authorizationPolicy.json', `{
  "id": "authorizationPolicy",
  "allowInvitesFrom": "adminsAndGuestInviters",
  "guestUserRoleId": "10dae51f-b6af-4016-8d66-8c2a99b929b3",
  "defaultUserRolePermissions": {
    "allowedToCreateApps": false,
    "permissionGrantPoliciesAssigned": [
      "ManagePermissionGrantsForSelf.microsoft-user-default-legacy"
    ]
  }
}
`, 'permissionGrantPoliciesAssigned'),
      f('scripts/Set-UserConsent.ps1', `Connect-MgGraph -Scopes "Policy.ReadWrite.Authorization"
$perms = @{
    PermissionGrantPoliciesAssigned = @("ManagePermissionGrantsForSelf.microsoft-user-default-legacy")
}
Update-MgPolicyAuthorizationPolicy -DefaultUserRolePermissions $perms
`, 'PermissionGrantPoliciesAssigned'),
      f('scripts/legacy-tenant.ps1', `Connect-MsolService
Set-MsolCompanySettings -UsersPermissionToUserConsentToAppEnabled $true
Set-MsolCompanySettings -UsersPermissionToReadOtherUsersEnabled $true
`, 'ConsentToAppEnabled'),
      f('scripts/Set-Guests.ps1', `Connect-MgGraph -Scopes "Policy.ReadWrite.Authorization"
Update-MgPolicyAuthorizationPolicy -AllowInvitesFrom "everyone"
`, 'AllowInvitesFrom'),
      f('dsc/M365.ps1', `AADAuthorizationPolicy 'Policy'
{
    IsSingleInstance = 'Yes'
    AllowInvitesFrom = 'adminsAndGuestInviters'
    GuestUserRole    = 'User'
    Ensure           = 'Present'
}
`, 'GuestUserRole'),
      f('infra/groups.tf', `resource "azuread_group" "finance_admins" {
  display_name     = "Finance admins"
  security_enabled = true
  types            = ["DynamicMembership"]

  dynamic_membership {
    enabled = true
    rule    = "(user.displayName -contains \\"finance-admin\\")"
  }
}
`, 'user.displayName'),
      f('scripts/New-VendorGroup.ps1', `New-MgGroup -DisplayName 'Vendor portal' -MailEnabled:$false -SecurityEnabled -MailNickname 'vendors' \`
  -GroupTypes 'DynamicMembership' -MembershipRule '(user.otherMails -any (_ -contains "@vendor.example"))' \`
  -MembershipRuleProcessingState 'On'
`, 'MembershipRule '),
      f('tenant/defaults.json', `{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#policies/authorizationPolicy/$entity",
  "allowInvitesFrom": "adminsAndGuestInviters",
  "defaultUserRolePermissions": {
    "allowedToCreateApps": true,
    "allowedToReadOtherUsers": true
  }
}
`, 'allowedToCreateApps'),
      ['sharepoint/links.ps1', `Connect-SPOService -Url $AdminUrl
Set-SPOTenant -DefaultSharingLinkType AnonymousAccess -DefaultLinkPermission View
`, 2],
    ],
    good: [
      ['spo/tenant.ps1', `Set-SPOTenant -SharingCapability ExistingExternalUserSharingOnly -DefaultSharingLinkType Internal
`],
      ['tenant/authorizationPolicy.json', `{
  "id": "authorizationPolicy",
  "allowInvitesFrom": "adminsAndGuestInviters",
  "guestUserRoleId": "2af84b1e-32c8-42b7-82bc-daa82404023b",
  "defaultUserRolePermissions": {
    "allowedToCreateApps": false,
    "permissionGrantPoliciesAssigned": [
      "ManagePermissionGrantsForSelf.microsoft-user-default-low"
    ]
  }
}
`],
      ['scripts/Test-UserConsent.ps1', `$policy = Get-MgPolicyAuthorizationPolicy
$assigned = $policy.DefaultUserRolePermissions.PermissionGrantPoliciesAssigned
if ($assigned -contains 'ManagePermissionGrantsForSelf.microsoft-user-default-legacy') {
    Write-Warning 'Users may approve any app.'
}
if ($policy.AllowInvitesFrom -eq 'everyone') { Write-Warning 'Anyone may invite guests.' }
`],
      ['infra/groups.tf', `resource "azuread_group" "sales" {
  display_name     = "Sales"
  security_enabled = true
  types            = ["DynamicMembership"]

  dynamic_membership {
    enabled = true
    rule    = "(user.userType -eq \\"Member\\") and (user.mail -startsWith \\"sales\\")"
  }
}

resource "azuread_group" "by_department" {
  display_name     = "Everyone in finance"
  security_enabled = true
  types            = ["DynamicMembership"]

  dynamic_membership {
    enabled = true
    rule    = "user.department -eq \\"Finance\\""
  }
}
`],
      ['sharepoint/links-inside.ps1', `Connect-SPOService -Url $AdminUrl
Set-SPOTenant -DefaultSharingLinkType Internal -SharingCapability ExternalUserSharingOnly
`],
    ],
  },
  'colosseum-e-003': { // AADInternals
    bad: [
      f('scripts/Set-Federation.ps1', `Connect-MgGraph -Scopes "Domain.ReadWrite.All"
$fed = Get-MgDomainFederationConfiguration -DomainId "corp.example"
Update-MgDomainFederationConfiguration -DomainId "corp.example" -InternalDomainFederationId $fed.Id \`
  -FederatedIdpMfaBehavior "acceptIfMfaDoneByFederatedIdp"
`, 'acceptIfMfaDoneByFederatedIdp'),
      f('tenant/federation.json', `{
  "@odata.type": "#microsoft.graph.internalDomainFederation",
  "displayName": "corp.example",
  "issuerUri": "http://sts.corp.example/adfs/services/trust",
  "passiveSignInUri": "https://sts.corp.example/adfs/ls/",
  "federatedIdpMfaBehavior": "enforceMfaByFederatedIdp",
  "isSignedAuthenticationRequestRequired": false
}
`, 'enforceMfaByFederatedIdp'),
      f('adfs/office-365-rules.txt', `@RuleName = "Pass through UPN"
c:[Type == "http://schemas.xmlsoap.org/claims/UPN"] => issue(claim = c);

@RuleName = "MFA done"
 => issue(Type = "http://schemas.microsoft.com/claims/authnmethodsreferences", Value = "http://schemas.microsoft.com/claims/multipleauthn");
`, 'multipleauthn'),
      f('scripts/Set-SyncFeatures.ps1', `$sync = Get-MgDirectoryOnPremiseSynchronization
$features = @{
    BlockCloudObjectTakeoverThroughHardMatchEnabled = $false
    BlockSoftMatchEnabled                           = $true
}
Update-MgDirectoryOnPremiseSynchronization -OnPremisesDirectorySynchronizationId $sync.Id -Features $features
`, 'BlockCloudObjectTakeoverThroughHardMatchEnabled'),
      f('scripts/old-sync.ps1', `Connect-MsolService
Set-MsolDirSyncFeature -Feature BlockSoftMatch -Enable $false -Force
Set-MsolDirSyncEnabled -EnableDirSync $true -Force
`, 'BlockSoftMatch'),
      f('scripts/New-SyncAccount.ps1', `$upn = "Sync_SRV01_0a1b2c3d@corpexample.onmicrosoft.com"
New-MsolUser -UserPrincipalName $upn -DisplayName "On-Premises Directory Synchronization" -PasswordNeverExpires $true
Add-MsolRoleMember -RoleName "Company Administrator" -RoleMemberEmailAddress $upn
`, 'Add-MsolRoleMember'),
      ['adfs/office-network.txt', `@RuleName = "Second step done in the office"
exists([Type == "http://schemas.microsoft.com/ws/2012/01/insidecorporatenetwork", Value == "true"])
 => issue(
      Type = "http://schemas.microsoft.com/claims/authnmethodsreferences",
      Value = "http://schemas.microsoft.com/claims/multipleauthn"
    );
`, 3],
      ['sync/Set-SyncRights.ps1', `$connector = Get-ADUser -Filter "SamAccountName -like 'MSOL_*'" -Properties Description
Write-Output "Found $($connector.SamAccountName)"

Add-ADGroupMember -Identity 'Enterprise Admins' -Members $connector
`, 4],
      ['sync/rights.cmd', `@echo off
rem the sync tool stopped with "access denied"
net group "Domain Admins" svc-aadconnect /add /domain
`, 3],
    ],
    good: [
      ['scripts/Set-Federation.ps1', `$fed = Get-MgDomainFederationConfiguration -DomainId "corp.example"
Update-MgDomainFederationConfiguration -DomainId "corp.example" -InternalDomainFederationId $fed.Id \`
  -FederatedIdpMfaBehavior "rejectMfaByFederatedIdp"
`],
      ['scripts/Set-SyncFeatures.ps1', `$sync = Get-MgDirectoryOnPremiseSynchronization
$features = @{
    BlockCloudObjectTakeoverThroughHardMatchEnabled = $true
    BlockSoftMatchEnabled                           = $true
}
Update-MgDirectoryOnPremiseSynchronization -OnPremisesDirectorySynchronizationId $sync.Id -Features $features
Add-MsolRoleMember -RoleName "Directory Synchronization Accounts" -RoleMemberEmailAddress "Sync_SRV01_0a1b2c3d@corpexample.onmicrosoft.com"
`],
      ['adfs/Set-MfaRules.ps1', `# Asks for the second step: the rule demands it, it does not claim it was done.
$rule = '=> issue(Type = "http://schemas.microsoft.com/ws/2008/06/identity/claims/authenticationmethod", Value = "http://schemas.microsoft.com/claims/multipleauthn");'
Set-AdfsRelyingPartyTrust -TargetName "Microsoft Office 365 Identity Platform" -AdditionalAuthenticationRules $rule
$pass = 'c:[Type == "http://schemas.microsoft.com/claims/authnmethodsreferences"] => issue(claim = c);'
Set-AdfsRelyingPartyTrust -TargetName "Microsoft Office 365 Identity Platform" -IssuanceTransformRules $pass
`],
      ['sync/New-ConnectorAccount.ps1', `$connector = Get-ADUser -Filter "SamAccountName -like 'MSOL_*'"
Add-ADGroupMember -Identity 'Password Replicators' -Members $connector
Remove-ADGroupMember -Identity 'Domain Admins' -Members $connector -Confirm:$false
`],
      ['domain/Add-NewAdmin.ps1', `param([Parameter(Mandatory)] [string] $Name)
Add-ADGroupMember -Identity 'Domain Admins' -Members "adm-$Name"
Set-ADUser -Identity "adm-$Name" -SmartcardLogonRequired $true
`],
    ],
  },
  'colosseum-e-004': { // TokenTactics
    bad: [
      ['src/main/java/corp/CacheAspect.java', `public class CacheAspect implements ITokenCacheAccessAspect {
    private static final Path FILE = Path.of("msal_cache.json");

    @Override
    public void afterCacheAccess(ITokenCacheAccessContext context) {
        if (context.hasCacheChanged()) {
            Files.writeString(FILE, context.tokenCache().serialize());
        }
    }
}
`, 7],
      ['server/oauth.js', `const { OAuth2Client } = require('google-auth-library');

app.get('/oauth/callback', async (req, res) => {
  const { tokens } = await client.getToken(req.query.code);
  fs.writeFileSync('./tokens.json', JSON.stringify(tokens));
  client.setCredentials(tokens);
  res.send('Connected. You can close this window.');
});
`, 5],
      f('tools/graph_login.py', `from azure.identity import InteractiveBrowserCredential, TokenCachePersistenceOptions

credential = InteractiveBrowserCredential(
    client_id=CLIENT_ID,
    cache_persistence_options=TokenCachePersistenceOptions(name="reports", allow_unencrypted_storage=True),
)
token = credential.get_token("https://graph.microsoft.com/.default")
`, 'allow_unencrypted_storage'),
      f('.azure/config', `[cloud]
name = AzureCloud

[core]
encrypt_token_cache = false
collect_telemetry = no
`, 'encrypt_token_cache'),
      f('mail/session.py', `import atexit, os
import msal

cache = msal.SerializableTokenCache()
if os.path.exists("token_cache.bin"):
    cache.deserialize(open("token_cache.bin").read())

def save():
    if cache.has_state_changed:
        open("token_cache.bin", "w").write(cache.serialize())

atexit.register(save)
`, 'cache.serialize()'),
      f('calendar/quickstart.py', `def get_creds():
    creds = None
    if os.path.exists("token.json"):
        creds = Credentials.from_authorized_user_file("token.json", SCOPES)
    if not creds or not creds.valid:
        flow = InstalledAppFlow.from_client_secrets_file("client.json", SCOPES)
        creds = flow.run_local_server(port=0)
        with open("token.json", "w") as token:
            token.write(creds.to_json())
    return creds
`, 'to_json()'),
      f('scripts/nightly.ps1', `Connect-AzAccount -Identity | Out-Null
(Get-AzAccessToken -ResourceUrl "https://graph.microsoft.com").Token | Out-File C:\\jobs\\graph-token.txt
& C:\\jobs\\export.exe --token-file C:\\jobs\\graph-token.txt
`, 'Get-AzAccessToken'),
      f('web/src/authConfig.ts', `export const msalConfig: Configuration = {
  auth: {
    clientId: '11111111-2222-3333-4444-555555555555',
    authority: 'https://login.microsoftonline.com/corp.example',
  },
  cache: {
    cacheLocation: 'localStorage',
    storeAuthStateInCookie: false,
  },
};
`, 'cacheLocation'),
      f('backup/drive_export.py', `import msal

CLIENT_ID = "1950a258-227b-4e31-a9cf-717495945fc2"
app = msal.PublicClientApplication(CLIENT_ID, authority="https://login.microsoftonline.com/organizations")
result = app.acquire_token_interactive(scopes=["https://graph.microsoft.com/.default"])
`, '1950a258'),
      f('scripts/connect.sh', `#!/bin/bash
set -e
az login --tenant corp.example --use-device-code
az account set --subscription "Production"
`, '--use-device-code'),
      ['web/src/session.ts', `import { http } from './http';

const TOKEN_KEY = 'shop.auth';

export async function signIn(name: string, password: string): Promise<void> {
  const { token } = await http.post<{ token: string }>('/session', { name, password });
  window.localStorage.setItem(TOKEN_KEY, token);
}
`, 7],
      ['web/src/store/auth.js', `export default {
  state: { token: localStorage.token || null },
  mutations: {
    setToken(state, token) {
      state.token = token;
      localStorage.token = token;
    },
  },
};
`, 6],
      ['reports/fetch.py', `import json
import msal

app = msal.PublicClientApplication(CLIENT_ID, authority=AUTHORITY)
result = app.acquire_token_interactive(scopes=["Files.Read"])
with open("login.json", "w") as f:
    json.dump(result, f)
`, 7],
      ['app/src/login.tsx', `import AsyncStorage from '@react-native-async-storage/async-storage';

export async function keep(result: LoginResult) {
  await AsyncStorage.setItem('refresh_token', result.refreshToken);
  await AsyncStorage.setItem('theme', result.theme);
}
`, 4],
      ['android/app/src/main/java/corp/Session.kt', `package corp.shop

fun saveLogin(context: Context, token: String) {
    val prefs = context.getSharedPreferences("session", Context.MODE_PRIVATE)
    prefs.edit().putString("access_token", token).apply()
}
`, 5],
      ['ios/Shop/Session.swift', `import Foundation

func save(_ session: Session) {
    UserDefaults.standard.set(session.accessToken, forKey: "accessToken")
}
`, 4],
      ['lib/session.dart', `Future<void> save(String token) async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('refresh_token', token);
}
`, 3],
      ['cmd/login/main.go', `package main

import (
	"encoding/json"
	"os"

	"golang.org/x/oauth2"
)

func saveToken(token *oauth2.Token) error {
	b, err := json.Marshal(token)
	if err != nil {
		return err
	}
	return os.WriteFile(".shop-token.json", b, 0o644)
}
`, 15],
      ['src/Login.cs', `var app = PublicClientApplicationBuilder
    .Create("04b07795-8ddb-461a-bbee-02f9e1bf7b46")
    .WithDefaultRedirectUri()
    .Build();
`, 1],
      ['src/token.php', `<?php
$client = new Google\\Client();
$client->setAuthConfig('client.json');
$client->fetchAccessTokenWithAuthCode($code);
file_put_contents('token.json', json_encode($client->getAccessToken()));
`, 5],
    ],
    good: [
      ['build/tokens.js', `// design tokens: colours and sizes for the style sheets
const tokens = require('./tokens');
fs.writeFileSync('dist/tokens.json', JSON.stringify(tokens, null, 2));
`],
      ['tools/graph_login.py', `from azure.identity import InteractiveBrowserCredential, TokenCachePersistenceOptions

credential = InteractiveBrowserCredential(
    client_id=CLIENT_ID,
    cache_persistence_options=TokenCachePersistenceOptions(name="reports"),
)
token = credential.get_token("https://graph.microsoft.com/.default")
`],
      ['src/TokenCacheHelper.cs', `private static void AfterAccessNotification(TokenCacheNotificationArgs args)
{
    if (!args.HasStateChanged) return;
    lock (FileLock)
    {
        File.WriteAllBytes(CacheFilePath, ProtectedData.Protect(args.TokenCache.SerializeMsalV3(), null, DataProtectionScope.CurrentUser));
    }
}
`],
      ['web/src/authConfig.ts', `export const msalConfig: Configuration = {
  auth: { clientId: '11111111-2222-3333-4444-555555555555', authority: 'https://login.microsoftonline.com/corp.example' },
  cache: { cacheLocation: 'sessionStorage' },
};
`],
      ['scripts/connect.sh', `#!/bin/bash
set -e
az login --identity
TOKEN=$(az account get-access-token --resource https://graph.microsoft.com --query accessToken -o tsv)
curl -fsS -H "Authorization: Bearer $TOKEN" https://graph.microsoft.com/v1.0/organization
az account get-access-token > /dev/null
`],
      ['web/src/push.js', `export function savePush(token) {
  localStorage.setItem('fcm_token', token);
  localStorage.setItem('tokenType', 'web');
  localStorage.setItem('design-tokens', JSON.stringify({ space: 8 }));
}
`],
      ['web/src/old-session.js', `if (localStorage.getItem('token')) {
  localStorage.removeItem('token');
  localStorage.removeItem('refresh_token');
}
const isOld = localStorage.token === 'expired';
export default isOld;
`],
      ['android/app/src/main/java/corp/LockedSession.kt', `package corp.shop

fun saveLogin(context: Context, token: String) {
    val prefs = EncryptedSharedPreferences.create(context, "session", key, AES256_SIV, AES256_GCM)
    prefs.edit().putString("access_token", token).apply()
}
`],
      ['ios/Shop/Push.swift', `import Foundation

func remember(_ deviceToken: String) {
    UserDefaults.standard.set(deviceToken, forKey: "pushToken")
}
`],
      ['scripts/Get-Token.ps1', `$token = az account get-access-token --resource https://graph.microsoft.com --query accessToken --output tsv 2>$null
if (-not $token) { throw 'Log in first' }
`],
      ['cmd/login/keep.go', `package main

import (
	"encoding/json"

	"github.com/zalando/go-keyring"
	"golang.org/x/oauth2"
)

func saveToken(token *oauth2.Token) error {
	b, err := json.Marshal(token)
	if err != nil {
		return err
	}
	return keyring.Set("shop", "token", string(b))
}
`],
      ['src/Keep.cs', `var result = await app.AcquireTokenInteractive(scopes).ExecuteAsync();
File.WriteAllBytes("token.bin", ProtectedData.Protect(Encoding.UTF8.GetBytes(result.AccessToken), null, DataProtectionScope.CurrentUser));
`],
    ],
  },
  'colosseum-e-005': { // MailSniper
    bad: [
      ['migrate.ps1', `Get-MailboxDatabase | Add-ADPermission -User "CORP\\svc-archive" -ExtendedRights Receive-As, Send-As
`, 1],
      f('exchange/share-folders.ps1', `Connect-ExchangeOnline
foreach ($m in "sales", "invoices", "hr") {
    Set-MailboxFolderPermission -Identity "\${m}@corp.example:\\Inbox" -User Default -AccessRights Reviewer
}
`, 'Set-MailboxFolderPermission'),
      f('exchange/calendars.ps1', `Get-Mailbox -RecipientTypeDetails UserMailbox | ForEach-Object {
    Set-MailboxFolderPermission -Identity "$($_.Alias):\\Calendar" -User Default -AccessRights Editor
}
`, 'AccessRights Editor'),
      f('exchange/helpdesk.ps1', `# helpdesk account for searches
Get-Mailbox -ResultSize Unlimited | Add-MailboxPermission -User "svc-helpdesk" -AccessRights FullAccess -InheritanceType All
`, 'Add-MailboxPermission'),
      f('exchange/shared-box.ps1', `New-Mailbox -Shared -Name "Projects" -Alias projects
Add-MailboxPermission -Identity projects -User "CORP\\Domain Users" -AccessRights FullAccess
`, 'Domain Users'),
      f('exchange/backup-app.ps1', `New-ManagementRoleAssignment -Name "BackupImpersonation" -Role ApplicationImpersonation -User "svc-backup"
`, 'ApplicationImpersonation'),
      f('infra/mail-app.tf', `resource "azuread_application" "mail_import" {
  display_name = "mail-import"

  required_resource_access {
    resource_app_id = "00000003-0000-0000-c000-000000000000"

    resource_access {
      id   = "e2a3a72e-5f79-4c64-b1b1-878b674786c9"
      type = "Role"
    }
  }
}
`, 'e2a3a72e'),
      f('exchange/open-calendars.ps1', `$rooms = Get-Mailbox -RecipientTypeDetails UserMailbox
foreach ($u in $rooms) {
    Set-MailboxFolderPermission -Identity "$($u.PrimarySmtpAddress):\\Calendar" -User Default -AccessRights Reviewer
}
`, 'AccessRights Reviewer'),
      f('audit/folder-permissions.json', `[
  {
    "Identity": "ceo:\\\\Inbox",
    "FolderName": "Inbox",
    "User": "Default",
    "AccessRights": ["Editor"]
  },
  {
    "FolderName": "Inbox",
    "User": "Anonymous",
    "AccessRights": ["None"]
  }
]
`, '"User": "Default"'),
      ['scripts/Grant-Archiver.ps1', `$graph = Get-AzureADServicePrincipal -Filter "AppId eq '00000003-0000-0000-c000-000000000000'"
$bot   = Get-AzureADServicePrincipal -SearchString 'Archiver'
$role  = $graph.AppRoles | Where-Object { $_.Value -eq 'Mail.Read' -and $_.AllowedMemberTypes -contains 'Application' }
New-AzureADServiceAppRoleAssignment -ObjectId $bot.ObjectId -PrincipalId $bot.ObjectId -ResourceId $graph.ObjectId -Id $role.Id
`, 3],
      ['exchange/reader.ps1', `Add-ADPermission 'Mailbox Database 02' -User 'CORP\\svc-reader' -ExtendedRights Receive-As
`, 1],
      ['infra/entra/notifier.tf', `resource "azuread_application" "notifier" {
  display_name = "notifier"

  required_resource_access {
    resource_app_id = "00000003-0000-0000-c000-000000000000"

    resource_access {
      id   = "b633e1c5-b582-4048-a93e-9f11b44c7e96"
      type = "Role"
    }
  }
}
`, 8],
      ['scripts/Grant-Notifier.ps1', `$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$role = $graph.AppRoles | Where-Object { $_.Value -eq "Mail.Send" -and $_.AllowedMemberTypes -contains "Application" }
New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $app.Id -PrincipalId $app.Id -ResourceId $graph.Id -AppRoleId $role.Id
`, 2],
      ['scripts/archive-access.sh', `#!/bin/bash
# lets the archive program read everyone's mail
gam all users add delegate archive@corp.example
`, 3],
      ['google/read_all.py', `from google.oauth2 import service_account
from googleapiclient.discovery import build

SCOPES = ["https://mail.google.com/"]

def service(user):
    creds = service_account.Credentials.from_service_account_file("sa.json", scopes=SCOPES, subject=user)
    return build("gmail", "v1", credentials=creds)
`, 4],
      ['google/Mail.java', `GoogleCredentials credentials = ServiceAccountCredentials.fromStream(key)
    .createScoped(List.of(GmailScopes.GMAIL_READONLY))
    .createDelegated(user);
`, 2],
      ['exchange/all.ps1', `$boxes = Get-EXOMailbox -ResultSize Unlimited
foreach ($box in $boxes) {
    Add-RecipientPermission -Identity $box.Alias -Trustee "svc-ticket@corp.example" -AccessRights SendAs -Confirm:$false
}
`, 3],
    ],
    good: [
      ['access.ps1', `Set-MailboxFolderPermission -Identity board@corp.example:\\Calendar -User Default -AccessRights AvailabilityOnly
Add-MailboxPermission -Identity info@corp.example -User anna@corp.example -AccessRights FullAccess
Add-ADPermission -Identity "Sales" -User "CORP\\anna" -ExtendedRights "Send-As"
`],
      ['archive.ps1', `Add-ADPermission -Identity "CN=Sales,OU=Groups,DC=corp,DC=example" -User "CORP\\anna" -ExtendedRights "Send-As"
`],
      ['exchange/calendars.ps1', `Get-Mailbox -RecipientTypeDetails UserMailbox | ForEach-Object {
    Set-MailboxFolderPermission -Identity "$($_.Alias):\\Calendar" -User Default -AccessRights AvailabilityOnly
}
Set-MailboxFolderPermission -Identity "ceo:\\Inbox" -User Default -AccessRights None
Add-MailboxFolderPermission -Identity "ceo:\\Calendar" -User assistant@corp.example -AccessRights Editor
`],
      ['exchange/shared-box.ps1', `New-Mailbox -Shared -Name "Projects" -Alias projects
Add-MailboxPermission -Identity projects -User "anna@corp.example" -AccessRights FullAccess
Get-Mailbox projects | Add-MailboxPermission -User "ben@corp.example" -AccessRights FullAccess
`],
      ['exchange/backup-app.ps1', `New-ManagementScope -Name "Backup mailboxes" -RecipientRestrictionFilter "CustomAttribute1 -eq 'backup'"
New-ManagementRoleAssignment -Name "BackupImpersonation" -Role ApplicationImpersonation -User "svc-backup" \`
  -CustomRecipientWriteScope "Backup mailboxes"
`],
      ['web/authConfig.js', `// The signed-in person lends the app the right to read their own mail.
export const loginRequest = { scopes: ['User.Read', 'Mail.Read'] };
export const roles = { admin: 'Role.Admin' };
`],
      ['audit/folder-permissions.json', `[
  { "FolderName": "Inbox", "User": "Default", "AccessRights": ["None"] },
  { "FolderName": "Inbox", "User": "assistant", "AccessRights": ["Editor"] }
]
`],
      ['reports/Get-MailReaders.ps1', `$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$roles = $graph.AppRoles | Where-Object Value -in 'Mail.Read', 'Mail.ReadWrite'
Get-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $graph.Id -All | Where-Object AppRoleId -in $roles.Id
`],
      ['web/src/login.ts', `export const loginRequest = {
  scopes: ["User.Read", "Mail.Send"],
};
`],
      ['scripts/holiday.sh', `#!/bin/bash
gam user info@corp.example add delegate anna@corp.example
`],
      ['google/my_mail.py', `from google_auth_oauthlib.flow import InstalledAppFlow

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]

def login():
    return InstalledAppFlow.from_client_secrets_file("client.json", SCOPES).run_local_server(port=0)
`],
    ],
  },
  'colosseum-e-006': { // Ruler
    bad: [
      ['mailFilters.xml', `<?xml version='1.0' encoding='UTF-8'?><feed xmlns='http://www.w3.org/2005/Atom' xmlns:apps='http://schemas.google.com/apps/2006'>
	<entry>
		<category term='filter'></category>
		<apps:property name='from' value='bank@example.com'/>
		<apps:property name='forwardTo' value='copy@elsewhere.example'/>
		<apps:property name='shouldArchive' value='true'/>
	</entry>
</feed>
`, 5],
      ['home/anna/.forward', `anna.private@elsewhere.example
`, 1],
      f('exchange/remote-domain.ps1', `Connect-ExchangeOnline
Set-RemoteDomain Default -AutoForwardEnabled $true -AllowedOOFType External
`, 'AutoForwardEnabled'),
      f('dsc/exchange.ps1', `EXOHostedOutboundSpamFilterPolicy 'Default'
{
    Identity           = 'Default'
    AutoForwardingMode = 'On'
    BccSuspiciousOutboundMail = $false
}
`, 'AutoForwardingMode'),
      f('exchange/leaver.ps1', `param($User)
Set-Mailbox -Identity $User -ForwardingSmtpAddress "smtp:owner@outside.example" -DeliverToMailboxAndForward $true
Set-ADUser $User -Enabled $false
`, 'ForwardingSmtpAddress'),
      f('exchange/rule.ps1', `New-InboxRule -Mailbox accounts@corp.example -Name "copy" \`
  -SubjectContainsWords "invoice" -ForwardTo "books@outside.example" -StopProcessingRules $true
`, 'New-InboxRule'),
      f('gpo/outlook.reg', `Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\Outlook\\Security]
"EnableUnsafeClientMailRules"=dword:00000001
`, 'EnableUnsafeClientMailRules'),
      f('ansible/outlook.yml', `- name: Allow scripts from mail rules again
  ansible.windows.win_regedit:
    path: HKCU:\\Software\\Microsoft\\Office\\16.0\\Outlook\\Security
    name: EnableRoamingFolderHomepages
    data: 1
    type: dword
`, 'EnableRoamingFolderHomepages'),
      f('gpo/homepage.reg', `Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\Outlook\\WebView\\Inbox]
"url"="https://intranet.corp.example/outlook/today.html"
"security"="yes"
`, 'WebView'),
      f('scripts/setup-homepage.cmd', `@echo off
reg add "HKCU\\Software\\Microsoft\\Office\\16.0\\Outlook\\WebView\\Calendar" /v URL /t REG_SZ /d "http://portal.corp.example/cal.htm" /f
`, 'WebView'),
      f('src/forwarding.js', `const { google } = require('googleapis');

async function archive(auth, address) {
  const gmail = google.gmail({ version: 'v1', auth });
  await gmail.users.settings.updateAutoForwarding({
    userId: 'me',
    requestBody: { enabled: true, emailAddress: address, disposition: 'leaveInInbox' },
  });
}
`, 'updateAutoForwarding'),
      f('postfix/main.cf', `myhostname = mail.corp.example
mydestination = $myhostname, corp.example
always_bcc = archive@outside.example
smtpd_tls_security_level = may
`, 'always_bcc'),
      ['home/carol/.forward', `\\carol, carol@elsewhere.example
`, 1],
      ['exchange/leaver-splat.ps1', `$forward = @{
  Identity                   = $Leaver
  ForwardingSmtpAddress      = 'smtp:owner@outside.example'
  DeliverToMailboxAndForward = $true
}
Set-Mailbox @forward
`, 3],
      ['exchange/leaver-lines.ps1', `Set-Mailbox -Identity $Leaver \`
  -DeliverToMailboxAndForward $true \`
  -ForwardingSmtpAddress 'owner@outside.example'
`, 1],
      ['gmail/filters.py', `def copy_invoices(service):
    rule = {
        "criteria": {"from": "billing@corp.example"},
        "action": {"addLabelIds": ["INBOX"], "forward": "books@outside.example"},
    }
    return service.users().settings().filters().create(userId="me", body=rule).execute()
`, 4],
      ['scripts/leaver.sh', `#!/bin/bash
gam user "$1" suspend off
gam user "$1" forward on "$2@corp.example" keep
`, 3],
    ],
    good: [
      ['home/anna/.forward', `\\anna, "|/usr/bin/vacation anna"
`],
      ['exchange/remote-domain.ps1', `Set-RemoteDomain Default -AutoForwardEnabled $false
Set-HostedOutboundSpamFilterPolicy -Identity Default -AutoForwardingMode Off
Set-Mailbox -Identity anna -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false
New-InboxRule -Mailbox accounts -Name "Invoices" -SubjectContainsWords "invoice" -MoveToFolder "accounts:\\Invoices"
`],
      ['gpo/outlook.reg', `Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\Outlook\\Security]
"EnableUnsafeClientMailRules"=dword:00000000
"Level"=dword:00000001
`],
      ['scripts/clean-outlook.ps1', `Get-RemoteDomain | Where-Object { $_.AutoForwardEnabled -eq $true } | Format-Table Name, DomainName
Remove-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Office\\16.0\\Outlook\\Security" -Name EnableUnsafeClientMailRules
Remove-Item -Path "HKCU:\\Software\\Microsoft\\Office\\16.0\\Outlook\\WebView\\Inbox" -Recurse
`],
      ['src/router.js', `// Sends a visitor on to another page; nothing to do with mail.
export const routes = [
  { path: '/old', redirectTo: '/new' },
  { path: '/help', forwardTo: 'support' },
];
`],
      ['home/dave/.forward', `\\dave, "|/usr/bin/vacation dave"
`],
      ['exchange/stop.ps1', `Get-Mailbox -ResultSize Unlimited -Filter "ForwardingSmtpAddress -ne \`$null" | Set-Mailbox -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false
`],
      ['scripts/leaver-end.sh', `#!/bin/bash
gam user "$1" forward off
`],
    ],
  },
  'colosseum-e-007': { // MAAD-AF
    bad: [
      f('policies/require-mfa.json', `{
  "displayName": "Require MFA for everyone",
  "state": "enabledForReportingButNotEnforced",
  "conditions": {
    "users": { "includeUsers": ["All"] },
    "applications": { "includeApplications": ["All"] }
  },
  "grantControls": { "operator": "OR", "builtInControls": ["mfa"] }
}
`, '"state"'),
      f('infra/conditional-access.tf', `resource "azuread_conditional_access_policy" "mfa" {
  display_name = "Require MFA for everyone"
  state        = "disabled"

  conditions {
    client_app_types = ["all"]
    users {
      included_users = ["All"]
    }
    applications {
      included_applications = ["All"]
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}
`, 'state '),
      f('policies/block-legacy.json', `{
  "displayName": "Block old logins",
  "state": "disabled",
  "conditions": {
    "clientAppTypes": ["exchangeActiveSync", "other"],
    "users": { "includeUsers": ["All"] }
  },
  "grantControls": { "operator": "OR", "builtInControls": ["block"] }
}
`, '"state"'),
      f('scripts/pause-rule.ps1', `$p = Get-MgIdentityConditionalAccessPolicy -Filter "displayName eq 'Require MFA'"
Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $p.Id -State "disabled"
`, '-State'),
      f('policies/mfa-admins.json', `{
  "displayName": "Require MFA",
  "state": "enabled",
  "conditions": {
    "users": {
      "includeUsers": ["All"],
      "excludeRoles": ["62e90394-69f5-4237-9190-012177145e10"]
    }
  },
  "grantControls": { "operator": "OR", "builtInControls": ["mfa"] }
}
`, 'excludeRoles'),
      f('scripts/onboard-vip.ps1', `Connect-MsolService
Set-MsolUser -UserPrincipalName "director@corp.example" -StrongAuthenticationRequirements @()
`, 'StrongAuthenticationRequirements'),
      f('scripts/defaults.ps1', `Connect-MgGraph -Scopes "Policy.ReadWrite.ConditionalAccess"
Update-MgPolicyIdentitySecurityDefaultEnforcementPolicy -IsEnabled:$false
`, 'IsEnabled'),
      f('scripts/cross-tenant.ps1', `$params = @{
    userSyncInbound = @{
        isSyncAllowed = $true
    }
}
Set-MgPolicyCrossTenantAccessPolicyPartnerIdentitySynchronization -CrossTenantAccessPolicyConfigurationPartnerTenantId $tenant -BodyParameter $params
`, 'isSyncAllowed'),
      ['infra/ca-partners.tf', `resource "azuread_conditional_access_policy" "second_step" {
  display_name = "Second step"
  state        = "enabled"

  conditions {
    client_app_types = ["all"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_users = ["All"]
      excluded_guests_or_external_users {
        guest_or_external_user_types = ["b2bCollaborationGuest", "internalGuest"]
      }
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}
`, 12],
      ['scripts/drop-rule.sh', `#!/bin/bash
ID="$1"
az rest --method DELETE --url "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/$ID"
`, 3],
      ['tenant/Move-ToOwnStep.ps1', `Get-Content users.txt | ForEach-Object {
  $body = @{ perUserMfaState = 'disabled' } | ConvertTo-Json
  Invoke-MgGraphRequest -Method PATCH -Uri "/beta/users/$_/authentication/requirements" -Body $body
}
`, 2],
      ['scripts/lost-phone.sh', `#!/bin/bash
gam user "$1" turnoff2sv
gam user "$1" update user suspended off
`, 2],
    ],
    good: [
      ['policies/require-mfa.json', `{
  "displayName": "Require MFA for everyone",
  "state": "enabled",
  "conditions": {
    "users": { "includeUsers": ["All"], "excludeUsers": ["11111111-2222-3333-4444-555555555555"] },
    "applications": { "includeApplications": ["All"] }
  },
  "grantControls": { "operator": "OR", "builtInControls": ["mfa"] }
}
`],
      ['infra/conditional-access.tf', `resource "azuread_conditional_access_policy" "admin_portals" {
  display_name = "Only administrators reach the admin pages"
  state        = "enabled"

  conditions {
    client_app_types = ["all"]
    users {
      included_users = ["All"]
      excluded_roles = ["62e90394-69f5-4237-9190-012177145e10"]
    }
    applications {
      included_applications = ["MicrosoftAdminPortals"]
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["block"]
  }
}
`],
      ['scripts/defaults.ps1', `Update-MgPolicyIdentitySecurityDefaultEnforcementPolicy -IsEnabled:$true
$off = Get-MgIdentityConditionalAccessPolicy | Where-Object { $_.State -eq "disabled" }
$off | Format-Table DisplayName, State
`],
      ['web/button.json', `{
  "component": "button",
  "state": "disabled",
  "label": "Save"
}
`],
    ],
  },
  'colosseum-e-008': { // o365spray
    bad: [
      f('exchange/auth-policy.ps1', `New-AuthenticationPolicy -Name "Scanners" -AllowBasicAuthSmtp -AllowBasicAuthImap
Set-User -Identity scanner@corp.example -AuthenticationPolicy "Scanners"
`, 'AllowBasicAuthSmtp'),
      f('tenant/authenticationPolicy.json', `{
  "Identity": "Default",
  "AllowBasicAuthActiveSync": false,
  "AllowBasicAuthPop": true,
  "AllowBasicAuthSmtp": false
}
`, 'AllowBasicAuthPop'),
      f('exchange/smtp.ps1', `Connect-ExchangeOnline
Set-TransportConfig -SmtpClientAuthenticationDisabled $false
`, 'SmtpClientAuthenticationDisabled'),
      f('exchange/mailbox-defaults.ps1', `Get-CASMailboxPlan | Out-Null
Set-CASMailbox -Identity anna@corp.example -ImapEnabled $true -PopEnabled $true
Set-OrganizationConfig -OAuth2ClientProfileEnabled $true
`, 'ImapEnabled'),
      f('exchange/onprem.ps1', `Set-WebServicesVirtualDirectory -Identity "EX01\\EWS (Default Web Site)" -ExternalUrl https://mail.corp.example/EWS/Exchange.asmx -BasicAuthentication $true
Set-OutlookAnywhere -Identity "EX01\\Rpc (Default Web Site)" -ExternalClientAuthenticationMethod Basic -ExternalClientsRequireSsl $true
`, 'WebServicesVirtualDirectory'),
      f('domain/password-policy.ps1', `Set-ADDefaultDomainPasswordPolicy -Identity corp.example -MinPasswordLength 12 -LockoutThreshold 0
`, 'LockoutThreshold'),
      f('domain/GptTmpl.inf', `[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = 8
PasswordComplexity = 1
LockoutBadCount = 0
`, 'LockoutBadCount'),
      f('tenant/password-rules.json', `{
  "displayName": "Password Rule Settings",
  "values": [
    {
      "name": "LockoutThreshold",
      "value": "10"
    },
    {
      "name": "BannedPasswordCheckOnPremisesMode",
      "value": "Audit"
    }
  ]
}
`, 'BannedPasswordCheckOnPremisesMode'),
      f('jobs/notify.py', `def send(message):
    server = smtplib.SMTP("smtp.office365.com", 587)
    server.starttls()
    server.login(os.environ["MAIL_USER"], os.environ["MAIL_PASSWORD"])
    server.send_message(message)
    server.quit()
`, 'server.login'),
      ['src/Mail/Sender.cs', `public class Sender(IConfiguration config)
{
    private const string Host = "smtp.office365.com";

    public void Send(MailMessage message)
    {
        using var client = new SmtpClient(Host, 587)
        {
            EnableSsl = true,
            Credentials = new NetworkCredential(config["Mail:User"], config["Mail:Password"]),
        };
        client.Send(message);
    }
}
`, 10],
      ['jobs/Send-Report.ps1', `$login = Import-Clixml C:\\jobs\\mail-login.xml
$mail = @{
  SmtpServer = 'smtp.office365.com'
  Port       = 587
  UseSsl     = $true
  Credential = $login
}
Send-MailMessage @mail -From reports@corp.example -To board@corp.example -Subject 'Week report' -Attachments C:\\jobs\\week.pdf
`, 8],
      ['etc/msmtprc', `defaults
auth on
tls on

account office
host smtp.office365.com
port 587
from server@corp.example
user server@corp.example
password Example-Passw0rd-1
`, 6],
      ['etc/postfix/main.cf', `myhostname = web01.corp.example
relayhost = [smtp.office365.com]:587
smtp_sasl_auth_enable = yes
smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd
smtp_sasl_security_options = noanonymous
smtp_tls_security_level = encrypt
`, 2],
      ['tools/read_orders.py', `import os

from exchangelib import BASIC, Account, Configuration, Credentials

config = Configuration(
    server="outlook.office365.com",
    credentials=Credentials("robot@corp.example", os.environ["ROBOT_PASSWORD"]),
    auth_type=BASIC,
)
`, 8],
      ['monitoring/alertmanager.yml', `global:
  smtp_smarthost: 'smtp.office365.com:587'
  smtp_from: alerts@corp.example
  smtp_auth_username: alerts@corp.example
  smtp_auth_password_file: /etc/alertmanager/mail
route:
  receiver: team
`, 2],
      ['config/mail.php', `<?php
return [
    'host' => 'smtp.office365.com',
    'port' => 587,
    'username' => env('MAIL_USERNAME'),
    'password' => env('MAIL_PASSWORD'),
];
`, 6],
      ['keycloak/shop-realm.json', `{
  "realm": "shop",
  "enabled": true,
  "bruteForceProtected": false,
  "failureFactor": 30
}
`, 4],
      ['keycloak.yml', `- name: Set up the login server
  community.general.keycloak_realm:
    realm: shop
    enabled: true
    brute_force_protected: false
`, 5],
    ],
    good: [
      ['exchange/auth-policy.ps1', `New-AuthenticationPolicy -Name "Block basic auth"
Set-AuthenticationPolicy -Identity "Block basic auth" -AllowBasicAuthSmtp:$false -AllowBasicAuthImap:$false
Set-OrganizationConfig -DefaultAuthenticationPolicy "Block basic auth"
Set-TransportConfig -SmtpClientAuthenticationDisabled $true
Set-CASMailbox -Identity anna@corp.example -ImapEnabled $false -PopEnabled $false
`],
      ['tenant/password-rules.json', `{
  "displayName": "Password Rule Settings",
  "values": [
    {
      "name": "EnableBannedPasswordCheckOnPremises",
      "value": "True"
    },
    {
      "name": "BannedPasswordCheckOnPremisesMode",
      "value": "Enforced"
    }
  ]
}
`],
      ['domain/password-policy.ps1', `Set-ADDefaultDomainPasswordPolicy -Identity corp.example -LockoutThreshold 10 -LockoutDuration 00:15:00
net accounts /lockoutthreshold:10
Set-WebServicesVirtualDirectory -Identity "EX01\\EWS (Default Web Site)" -BasicAuthentication $false -OAuthAuthentication $true
`],
      ['jobs/notify.py', `def send(message, token):
    server = smtplib.SMTP("smtp.office365.com", 587)
    server.starttls()
    server.docmd("AUTH", "XOAUTH2 " + oauth_string(USER, token))
    server.send_message(message)
`],
      ['jobs/notify_oauth.py', `import base64, smtplib

def send(message, user, bearer):
    server = smtplib.SMTP("smtp.office365.com", 587)
    server.starttls()
    auth = base64.b64encode(f"user={user}\\x01auth=Bearer {bearer}\\x01\\x01".encode()).decode()
    server.docmd("AUTH", "XOAUTH2 " + auth)
    server.send_message(message)
`],
      ['etc/postfix/main-connector.cf', `myhostname = web01.corp.example
relayhost = [corp-example.mail.protection.outlook.com]:25
smtp_tls_security_level = encrypt
`],
      ['keycloak/shop-realm.json', `{
  "realm": "shop",
  "enabled": true,
  "bruteForceProtected": true,
  "failureFactor": 10
}
`],
    ],
  },
  'colosseum-e-009': { // MFASweep
    bad: [
      ['application.yml', `spring:
  security:
    oauth2:
      client:
        registration:
          azure:
            client-id: \${AZURE_CLIENT_ID}
            authorization-grant-type: password
            scope: openid,profile
        provider:
          azure:
            token-uri: https://login.microsoftonline.com/\${TENANT}/oauth2/v2.0/token
`, 8],
      ['okta.tf', `resource "okta_app_signon_policy_rule" "default" {
  policy_id   = okta_app_signon_policy.crm.id
  name        = "Everyone"
  factor_mode = "1FA"
  access      = "ALLOW"
}
`, 4],
      f('policies/mfa.json', `{
  "displayName": "MFA in the browser",
  "state": "enabled",
  "conditions": {
    "clientAppTypes": ["browser"],
    "users": { "includeUsers": ["All"] },
    "applications": { "includeApplications": ["All"] }
  },
  "grantControls": { "operator": "OR", "builtInControls": ["mfa"] }
}
`, 'clientAppTypes'),
      f('infra/mfa.tf', `resource "azuread_conditional_access_policy" "mfa" {
  display_name = "MFA on Windows"
  state        = "enabled"

  conditions {
    client_app_types = ["all"]
    platforms {
      included_platforms = ["windows"]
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
`, 'included_platforms'),
      f('infra/locations.tf', `resource "azuread_named_location" "offices" {
  display_name = "Offices"
  ip {
    ip_ranges = [
      "0.0.0.0/0",
    ]
    trusted = true
  }
}
`, '0.0.0.0/0'),
      f('policies/mfa-office.json', `{
  "displayName": "MFA outside the office",
  "state": "enabled",
  "conditions": {
    "clientAppTypes": ["all"],
    "locations": {
      "includeLocations": ["All"],
      "excludeLocations": ["AllTrusted"]
    }
  },
  "grantControls": { "operator": "OR", "builtInControls": ["mfa"] }
}
`, 'excludeLocations'),
      f('jobs/report.py', `import msal

app = msal.PublicClientApplication(CLIENT_ID, authority=AUTHORITY)
result = app.acquire_token_by_username_password(
    os.environ["REPORT_USER"], os.environ["REPORT_PASSWORD"], scopes=["https://graph.microsoft.com/.default"])
`, 'acquire_token_by_username_password'),
      f('.github/workflows/deploy.yml', `jobs:
  deploy:
    runs-on: ubuntu-24.04
    steps:
      - run: az login -u "\${{ secrets.AZURE_USER }}" -p "\${{ secrets.AZURE_PASS }}"
      - run: az webapp restart --name shop --resource-group shop
`, 'az login'),
      f('scripts/export-users.ps1', `$cred = Import-Clixml C:\\jobs\\cred.xml
Connect-ExchangeOnline -Credential $cred -ShowBanner:$false
Get-Mailbox | Export-Csv users.csv
`, 'Connect-ExchangeOnline'),
      f('src/token.py', `resp = requests.post(
    f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token",
    data={
        "grant_type": "password",
        "username": user,
        "password": pw,
        "client_id": CLIENT_ID,
    },
)
`, 'grant_type'),
      f('keycloak/realm.json', `{
  "realm": "corp",
  "clients": [
    {
      "clientId": "warehouse",
      "publicClient": true,
      "standardFlowEnabled": true,
      "directAccessGrantsEnabled": true
    }
  ]
}
`, 'directAccessGrantsEnabled'),
      ['tenant/Set-Offices.ps1', `$body = @{
  '@odata.type' = '#microsoft.graph.ipNamedLocation'
  displayName   = 'Offices'
  isTrusted     = $true
  ipRanges      = @(
    @{ '@odata.type' = '#microsoft.graph.iPv4CidrRange'; cidrAddress = '198.51.100.0/24' }
    @{ '@odata.type' = '#microsoft.graph.iPv4CidrRange'; cidrAddress = '198.0.0.0/8' }
  )
}
New-MgIdentityConditionalAccessNamedLocation -BodyParameter $body
`, 7],
      ['tenant/ca-office.ps1', `$conditions = @{
  Applications = @{ IncludeApplications = 'All' }
  Users        = @{ IncludeUsers = 'All' }
  Locations    = @{ IncludeLocations = 'All'; ExcludeLocations = 'AllTrusted' }
}
$grant = @{ Operator = 'OR'; BuiltInControls = 'mfa' }
New-MgIdentityConditionalAccessPolicy -DisplayName 'Second step' -State enabled -Conditions $conditions -GrantControls $grant
`, 4],
      ['authelia/config.yml', `access_control:
  default_policy: one_factor
  rules:
    - domain: vault.corp.example
      policy: two_factor
`, 2],
      ['etc/duo/pam_duo.conf', `[duo]
host = api-example.corp.example
ikey = DIEXAMPLE
skey = /run/secrets/duo
failmode = safe
pushinfo = yes
`, 5],
      ['gpo/duo.reg', `Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Duo Security\\DuoCredProv]
"FailOpen"=dword:00000001
"AutoPush"=dword:00000001
`, 4],
      ['infra/gitlab-group.tf', `resource "gitlab_group" "shop" {
  name                              = "shop"
  path                              = "shop"
  require_two_factor_authentication = false
}
`, 4],
      ['docs/orders.postman_collection.json', `{
  "item": [
    {
      "name": "Get a token",
      "request": {
        "method": "POST",
        "body": {
          "mode": "urlencoded",
          "urlencoded": [
            { "key": "grant_type", "value": "password", "type": "text" },
            { "key": "username", "value": "{{user}}", "type": "text" },
            { "key": "password", "value": "{{password}}", "type": "text" }
          ]
        },
        "url": "https://login.microsoftonline.com/{{tenant}}/oauth2/v2.0/token"
      }
    }
  ]
}
`, 10],
      ['src/main/java/example/Token.java', `UserNamePasswordParameters parameters = UserNamePasswordParameters
        .builder(Set.of("User.Read"), user, password.toCharArray())
        .build();
IAuthenticationResult result = app.acquireToken(parameters).get();
`, 1],
    ],
    good: [
      ['pool.tf', `resource "aws_cognito_user_pool" "customers" {
  name              = "customers"
  mfa_configuration = "OPTIONAL"
  software_token_mfa_configuration { enabled = true }
}
`],
      ['policies/mfa.json', `{
  "displayName": "MFA everywhere",
  "state": "enabled",
  "conditions": {
    "clientAppTypes": ["all"],
    "platforms": { "includePlatforms": ["all"] },
    "users": { "includeUsers": ["All"] },
    "applications": { "includeApplications": ["All"] }
  },
  "grantControls": { "operator": "OR", "builtInControls": ["mfa"] }
}
`],
      ['infra/locations.tf', `resource "azuread_named_location" "offices" {
  display_name = "Offices"
  ip {
    ip_ranges = ["198.51.100.0/24", "203.0.113.17/32"]
    trusted   = true
  }
}

resource "azuread_conditional_access_policy" "phones" {
  display_name = "Approved apps on phones"
  state        = "enabled"
  conditions {
    client_app_types = ["mobileAppsAndDesktopClients"]
    platforms {
      included_platforms = ["android", "iOS"]
    }
  }
  grant_controls {
    operator          = "OR"
    built_in_controls = ["approvedApplication"]
  }
}
`],
      ['scripts/login.sh', `#!/bin/bash
az login --service-principal -u "$APP_ID" -p "$CERT_FILE" --tenant "$TENANT"
az login --identity
curl -s https://auth.corp.example/token -d grant_type=client_credentials -d client_id="$ID"
`],
      ['scripts/export-users.ps1', `Connect-ExchangeOnline -CertificateThumbprint $thumb -AppId $app -Organization corpexample.onmicrosoft.com
Connect-AzAccount -Credential $cred -ServicePrincipal -Tenant $tenant
`],
      ['etc/duo/pam_duo-closed.conf', `[duo]
ikey = DIEXAMPLE
skey = /run/secrets/duo
failmode = secure
`],
      ['proxy/traefik.yml', `entryPoints:
  web:
    address: ":80"
    forwardedHeaders:
      trustedIPs: ["10.0.0.0/8", "172.16.0.0/12"]
`],
    ],
  },
  'colosseum-e-010': { // SkyArk
    bad: [
      ['gcp.ts', `new gcp.projects.IAMMember("runner", {
    project: "corp-example",
    role: "roles/owner",
    member: runner.email.apply((email) => \`serviceAccount:\${email}\`),
});
`, 3],
      ['index.ts', `new azure.authorization.RoleAssignment("ci", {
    principalId: ci.principalId,
    roleDefinitionName: "Owner",
    scope: pulumi.interpolate\`/subscriptions/\${subscriptionId}\`,
});
`, 3],
      ['iam.tf', `data "google_iam_policy" "project" {
  binding {
    role = "roles/owner"
    members = [
      "serviceAccount:ci@corp-example.iam.gserviceaccount.com",
    ]
  }
}
`, 3],
      f('iam/helpdesk.tf', `resource "aws_iam_role" "helpdesk" {
  name               = "helpdesk"
  assume_role_policy = data.aws_iam_policy_document.staff.json
}

resource "aws_iam_role_policy_attachment" "helpdesk" {
  role       = aws_iam_role.helpdesk.name
  policy_arn = "arn:aws:iam::aws:policy/IAMFullAccess"
}
`, 'IAMFullAccess'),
      f('iam/deploy-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Deploy",
      "Effect": "Allow",
      "Action": [
        "lambda:CreateFunction",
        "lambda:InvokeFunction",
        "iam:PassRole"
      ],
      "Resource": "*"
    }
  ]
}
`, '"Effect"'),
      f('infra/iam.tf', `data "aws_iam_policy_document" "support" {
  statement {
    sid       = "ReadLogs"
    actions   = ["logs:Get*", "logs:Describe*"]
    resources = ["*"]
  }

  statement {
    sid       = "Policies"
    actions   = ["iam:CreatePolicyVersion", "iam:AttachUserPolicy"]
    resources = ["*"]
  }
}

resource "aws_iam_user_policy" "support" {
  user   = "support"
  policy = data.aws_iam_policy_document.support.json
}
`, 'Policies"', 1),
      f('lib/ci-stack.ts', `const role = new iam.Role(this, 'Ci', { assumedBy: new iam.AccountRootPrincipal() });
role.addToPolicy(new iam.PolicyStatement({
  actions: ['iam:PassRole', 'cloudformation:*'],
  resources: ['*'],
}));
`, 'PolicyStatement'),
      f('stack/ci_stack.py', `role.add_to_policy(iam.PolicyStatement(
    actions=["iam:PutRolePolicy", "iam:CreateRole"],
    resources=["*"],
))
`, 'PolicyStatement'),
      f('cloudformation/ci.yaml', `Resources:
  CiRole:
    Type: AWS::IAM::Role
    Properties:
      Policies:
        - PolicyName: ci
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action:
                  - cloudformation:*
                  - iam:PassRole
                Resource: '*'
`, '- Effect'),
      f('gcp/ci.tf', `resource "google_project_iam_member" "ci" {
  project = var.project_id
  role    = "roles/owner"
  member  = "serviceAccount:\${google_service_account.ci.email}"
}
`, 'resource'),
      f('gcp/dev.tf', `resource "google_project_iam_binding" "dev" {
  project = var.project_id
  role    = "roles/iam.serviceAccountTokenCreator"
  members = ["user:dev@corp.example"]
}
`, 'resource'),
      f('gcp/setup.sh', `#!/bin/bash
gcloud iam service-accounts create deployer
gcloud projects add-iam-policy-binding "$PROJECT" \\
  --member="serviceAccount:deployer@$PROJECT.iam.gserviceaccount.com" \\
  --role="roles/editor"
`, 'add-iam-policy-binding'),
      f('azure/roles.tf', `data "azurerm_subscription" "current" {}

resource "azurerm_role_assignment" "pipeline" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azuread_service_principal.pipeline.object_id
}
`, 'azurerm_role_assignment'),
      f('azure/setup.sh', `#!/bin/bash
az ad sp create-for-rbac --name pipeline \\
  --role "User Access Administrator" \\
  --scopes /subscriptions/11111111-2222-3333-4444-555555555555
`, 'create-for-rbac'),
      f('azure/helpdesk-role.json', `{
  "Name": "Helpdesk reader",
  "Description": "Looks at machines",
  "Actions": [
    "Microsoft.Compute/*/read",
    "Microsoft.Authorization/roleAssignments/write"
  ],
  "NotActions": [],
  "AssignableScopes": ["/subscriptions/11111111-2222-3333-4444-555555555555"]
}
`, '"Actions"'),
      f('gcp/policy.yaml', `bindings:
- members:
  - user:anna@corp.example
  role: roles/viewer
- members:
  - serviceAccount:ci@corp-example.iam.gserviceaccount.com
  role: roles/editor
etag: BwYexample=
version: 1
`, 'serviceAccount:', 1),
      f('gcp/policy.json', `{
  "bindings": [
    {
      "members": ["serviceAccount:ci@corp-example.iam.gserviceaccount.com"],
      "role": "roles/owner"
    }
  ],
  "version": 1
}
`, '"role"'),
      f('azure/roles.bicep', `targetScope = 'subscription'

resource pipeline 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(subscription().id, principalId)
  properties: {
    principalId: principalId
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '8e3af657-a8ff-443c-a75c-2fe8c4bcb635')
  }
}
`, '8e3af657'),
      ['iam/almost-everything.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EverythingButTheBill",
      "Effect": "Allow",
      "NotAction": ["account:*", "billing:*"],
      "Resource": "*"
    }
  ]
}
`, 6],
      ['cloudformation/almost-everything.yaml', `Resources:
  Builder:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            NotAction:
              - organizations:*
            Resource: '*'
`, 8],
      ['gcp/accounts.tf', `module "service_accounts" {
  source     = "terraform-google-modules/service-accounts/google"
  project_id = var.project_id
  names      = ["ci"]
  project_roles = [
    "\${var.project_id}=>roles/logging.logWriter",
    "\${var.project_id}=>roles/editor",
  ]
}
`, 7],
      ['gcp/ci-owner.yaml', `apiVersion: iam.cnrm.cloud.google.com/v1beta1
kind: IAMPolicyMember
metadata:
  name: ci-owner
spec:
  member: serviceAccount:ci@example-project.iam.gserviceaccount.com
  role: roles/owner
  resourceRef:
    kind: Project
    external: example-project
`, 7],
      ['iam/deploy-functions.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["lambda:UpdateFunctionCode", "lambda:GetFunction"],
      "Resource": "*"
    }
  ]
}
`, 5],
      ['azure/role-maker.tf', `resource "azurerm_role_definition" "helper" {
  name  = "Helper"
  scope = data.azurerm_subscription.main.id

  permissions {
    actions     = ["Microsoft.Authorization/roleDefinitions/write"]
    not_actions = []
  }
}
`, 6],
      ['infra/src/main/java/example/HelperStack.java', `role.addToPolicy(PolicyStatement.Builder.create()
    .effect(Effect.ALLOW)
    .actions(List.of("iam:PassRole", "lambda:CreateFunction"))
    .resources(List.of("*"))
    .build());
`, 1],
      ['infra/HelperStack.cs', `role.AddToPolicy(new PolicyStatement(new PolicyStatementProps {
    Effect = Effect.ALLOW,
    Actions = new[] { "iam:CreatePolicyVersion", "iam:ListPolicies" },
    Resources = new[] { "*" }
}));
`, 1],
      ['infra/helper.go', `role.AddToPolicy(awsiam.NewPolicyStatement(&awsiam.PolicyStatementProps{
	Actions: &[]*string{
		jsii.String("iam:AttachRolePolicy"),
	},
	Resources: &[]*string{
		jsii.String("*"),
	},
}))
`, 1],
      ['infra/project.go', `_, err = projects.NewIAMMember(ctx, "ci", &projects.IAMMemberArgs{
	Project: pulumi.String("shop"),
	Role:    pulumi.String("roles/owner"),
	Member:  pulumi.Sprintf("serviceAccount:%s", ci.Email),
})
`, 3],
      ['infra/build-stack.ts', `const deploy = new PolicyStatement();
deploy.addActions(
  "iam:GetRole",
  "iam:PassRole",
  "iam:AttachRolePolicy",
);
deploy.addResources("*");
project.addToRolePolicy(deploy);
`, 2],
      ['playbooks/role-definition.yml', `- name: a role for the helpers
  azure_rm_roledefinition:
    name: helpers
    scope: /subscriptions/11111111-2222-3333-4444-555555555555
    permissions:
      - actions:
          - "Microsoft.Authorization/roleDefinitions/write"
    assignable_scopes:
      - /subscriptions/11111111-2222-3333-4444-555555555555
`, 7],
      ['infra/root-role.tf', `resource "azurerm_role_assignment" "helpdesk" {
  role_definition_name = "User Access Administrator"
  scope                = "/"
  principal_id         = azuread_group.helpdesk.object_id
}
`, 1],
      ['setup/deployer.sh', `#!/bin/sh
az role assignment create --assignee "$DEPLOYER_ID" --role Owner --scope "/subscriptions/$SUB"
`, 2],
    ],
    good: [
      ['sa.tf', `resource "google_service_account_iam_member" "ci_user" {
  service_account_id = google_service_account.app.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:\${google_service_account.ci.email}"
}
`],
      ['index.ts', `new azure.authorization.RoleAssignment("ci", {
    principalId: ci.principalId,
    roleDefinitionName: "Contributor",
    scope: group.id,
});
`],
      ['iam/helpdesk.tf', `resource "aws_iam_role_policy_attachment" "helpdesk" {
  role       = aws_iam_role.helpdesk.name
  policy_arn = "arn:aws:iam::aws:policy/IAMReadOnlyAccess"
}
`],
      ['iam/deploy-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::123456789012:role/shop-lambda"
    },
    {
      "Effect": "Deny",
      "Action": "iam:*",
      "Resource": "*"
    }
  ]
}
`],
      ['cloudformation/ci.yaml', `Resources:
  CiRole:
    Type: AWS::IAM::Role
    Properties:
      Policies:
        - PolicyName: ci
          PolicyDocument:
            Statement:
              - Effect: Allow
                Action: iam:PassRole
                Resource: '*'
                Condition:
                  StringEquals:
                    iam:PassedToService: ecs-tasks.amazonaws.com
              - Effect: Allow
                Action: s3:ListAllMyBuckets
                Resource: '*'
`],
      ['gcp/ci.tf', `resource "google_project_iam_member" "ci" {
  project = var.project_id
  role    = "roles/run.developer"
  member  = "serviceAccount:\${google_service_account.ci.email}"
}

resource "google_service_account_iam_member" "one" {
  service_account_id = google_service_account.app.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:\${google_service_account.ci.email}"
}
`],
      ['azure/roles.tf', `resource "azurerm_role_assignment" "pipeline" {
  scope                = azurerm_resource_group.shop.id
  role_definition_name = "Owner"
  principal_id         = azuread_service_principal.pipeline.object_id
}

resource "azurerm_role_assignment" "reader" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Reader"
  principal_id         = azuread_group.audit.object_id
}
`],
      ['azure/setup.sh', `#!/bin/bash
az role assignment create --assignee "$ID" --role Owner --scope "/subscriptions/$SUB/resourceGroups/shop"
az ad sp create-for-rbac --name pipeline --role Contributor --scopes "/subscriptions/$SUB/resourceGroups/shop"
`],
      ['gcp/policy.yaml', `bindings:
- members:
  - group:admins@corp.example
  role: roles/owner
- members:
  - serviceAccount:ci@corp-example.iam.gserviceaccount.com
  role: roles/run.developer
version: 1
`],
      ['cloudformation/runner.yaml', `Resources:
  Runner:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Statement:
        - Action:
          - iam:PassRole
          Effect: Allow
          Resource: !GetAtt TaskRole.Arn
        - Action:
          - ecs:DescribeTasks
          Effect: Allow
          Resource: '*'
`],
      ['azure/roles.bicep', `targetScope = 'resourceGroup'

resource pipeline 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, principalId)
  properties: {
    principalId: principalId
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '8e3af657-a8ff-443c-a75c-2fe8c4bcb635')
  }
}
`],
      ['iam/power-user.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "NotAction": ["iam:*", "organizations:*", "account:*"],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": ["iam:CreateServiceLinkedRole", "iam:ListRoles", "account:ListRegions"],
      "Resource": "*"
    }
  ]
}
`],
      ['iam/deploy-one-function.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["lambda:UpdateFunctionCode", "lambda:GetFunction"],
      "Resource": "arn:aws:lambda:eu-west-1:111122223333:function:orders"
    }
  ]
}
`],
      ['infra/src/main/java/example/DeployStack.java', `role.addToPolicy(PolicyStatement.Builder.create()
    .effect(Effect.ALLOW)
    .actions(List.of("iam:PassRole"))
    .resources(List.of(taskRole.getRoleArn()))
    .build());
role.addToPolicy(PolicyStatement.Builder.create()
    .actions(List.of("s3:GetObject"))
    .resources(List.of(bucket.arnForObjects("*")))
    .build());
`],
      ['infra/read-stack.ts', `const read = new PolicyStatement();
read.addActions("iam:GetRole", "iam:ListRoles");
read.addResources("*");
project.addToRolePolicy(read);
`],
      ['rules/owners_between_2_and_3.metadata.json', `{
  "CheckID": "owners_between_2_and_3",
  "Remediation": {
    "CLI": "az role assignment create --assignee <principal_id> --role Owner --scope /subscriptions/<subscription_id>"
  }
}
`],
    ],
  },
  'colosseum-e-011': { // Pacu
    bad: [
      ['allow.py', `lambda_client = boto3.client("lambda")
lambda_client.add_permission(
    FunctionName="resize",
    StatementId="public",
    Action="lambda:InvokeFunction",
    Principal="*",
)
`, 2],
      f('ec2/web.tf', `resource "aws_launch_template" "web" {
  name_prefix   = "web-"
  image_id      = data.aws_ami.linux.id
  instance_type = "t3.small"

  metadata_options {
    http_endpoint = "enabled"
  }
}
`, 'metadata_options'),
      f('cloudformation/worker.yaml', `Resources:
  Worker:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: worker
      PolicyDocument:
        Statement:
        - Action: logs:PutLogEvents
          Effect: Allow
          Resource: '*'
        - Action:
          - '*'
          Effect: Allow
          Resource:
          - '*'
`, "- '*'", 1),
      f('iam/app-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Action": "*",
      "Effect": "Allow",
      "Resource": "*"
    }
  ]
}
`, '"Action"'),
      f('infra/lambda.tf', `resource "aws_iam_role_policy" "worker" {
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["*"]
      Resource = ["*"]
    }]
  })
}
`, 'Effect'),
      f('serverless.yml', `service: shop
provider:
  name: aws
  runtime: nodejs22.x
  iam:
    role:
      statements:
        - Effect: Allow
          Action: '*'
          Resource: '*'
functions:
  api:
    handler: src/api.handler
`, '- Effect'),
      f('infra/ec2.tf', `resource "aws_iam_role_policy_attachment" "web" {
  role       = aws_iam_role.web.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`, 'policy_arn'),
      f('infra/launch.tf', `resource "aws_launch_template" "web" {
  image_id      = data.aws_ami.al2023.id
  instance_type = "t3.small"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}
`, 'http_tokens'),
      f('scripts/run-instance.sh', `#!/bin/bash
aws ec2 run-instances --image-id "$AMI" --instance-type t3.small \\
  --metadata-options "HttpEndpoint=enabled,HttpTokens=optional"
`, 'HttpTokens'),
      f('infra/queue.tf', `data "aws_iam_policy_document" "queue" {
  statement {
    actions   = ["sqs:SendMessage", "sqs:ReceiveMessage"]
    resources = [aws_sqs_queue.orders.arn]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}
`, 'identifiers'),
      f('cloudformation/topic.yaml', `Resources:
  OrdersPolicy:
    Type: AWS::SNS::TopicPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Sid: open
            Effect: Allow
            Principal: '*'
            Action:
              - sns:Publish
              - sns:Subscribe
            Resource: !Ref Orders
      Topics: [!Ref Orders]
`, '- Sid'),
      f('infra/url.tf', `resource "aws_lambda_function_url" "admin" {
  function_name      = aws_lambda_function.admin.function_name
  authorization_type = "NONE"
}
`, 'resource'),
      f('sam/template.yaml', `Transform: AWS::Serverless-2016-10-31
Resources:
  Export:
    Type: AWS::Serverless::Function
    Properties:
      Handler: export.handler
      Runtime: python3.13
      FunctionUrlConfig:
        AuthType: NONE
`, 'AuthType'),
      f('scripts/open.sh', `#!/bin/bash
aws lambda add-permission --function-name export \\
  --statement-id anyone --action lambda:InvokeFunction --principal "*"
`, 'add-permission'),
      f('scripts/share-image.sh', `#!/bin/bash
aws ec2 modify-image-attribute --image-id "$AMI" --launch-permission "Add=[{Group=all}]"
`, 'modify-image-attribute'),
      ['iam/queue-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "sqs:SendMessage",
      "Resource": "arn:aws:sqs:eu-west-1:123456789012:orders"
    }
  ]
}
`, 5],
      ['infra/key.tf', `data "aws_iam_policy_document" "key" {
  statement {
    sid       = "Backup"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}
`, 9],
      ['infra/node-role.tf', `module "nodes" {
  source = "terraform-aws-modules/iam/aws//modules/iam-role"
  name   = "nodes"

  policies = {
    logs  = "arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy"
    admin = "arn:aws:iam::aws:policy/AdministratorAccess"
  }
}
`, 7],
      ['serverless.yml', `service: export
provider:
  name: aws
  runtime: nodejs22.x
functions:
  export:
    handler: src/export.handler
    url: true
`, 8],
      ['infra/shared-image.tf', `resource "aws_ami_launch_permission" "everyone" {
  image_id = aws_ami.kiosk.id
  group    = "all"
}
`, 3],
      ['infra/open-topic.tf', `resource "aws_sns_topic" "news" {
  name   = "news"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Principal": { "AWS": "*" },
      "Resource": "*"
    }
  ]
}
EOF
}
`, 8],
      ['infra/topic-module.tf', `module "news" {
  source = "terraform-aws-modules/sns/aws"
  name   = "news"

  topic_policy_statements = [
    {
      sid     = "Everyone"
      actions = ["sns:Publish"]
      principals = [{
        type        = "AWS"
        identifiers = ["*"]
      }]
    }
  ]
}
`, 11],
      ['infra/files-policy.tf', `resource "aws_efs_file_system_policy" "files" {
  file_system_id = aws_efs_file_system.files.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
      Condition = { Bool = { "aws:SecureTransport" = "true" } }
    }]
  })
}
`, 6],
      ['cloudformation/news.yaml', `Resources:
  NewsPolicy:
    Type: AWS::SNS::TopicPolicy
    Properties:
      Topics: [!Ref News]
      PolicyDocument:
        Statement: [
          {
            "Sid": "Everyone",
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["sns:Publish"],
            "Resource": "*"
          }]
`, 10],
      ['cloudformation/orders-queue.yaml', `Resources:
  OrdersPolicy:
    Type: AWS::SQS::QueuePolicy
    Properties:
      Queues: [!Ref Orders]
      PolicyDocument:
        Statement:
          -
            Effect: Allow
            Principal:
              AWS:
                - "111122223333"
                - "*"
            Action:
              - "sqs:SendMessage"
            Resource: "*"
`, 8],
      ['infra/Worker.cs', `worker.AddToRolePolicy(new PolicyStatement(new PolicyStatementProps {
    Actions = new[] { "*" },
    Resources = new[] { "*" }
}));
`, 1],
      ['infra/src/main/java/example/OrdersQueue.java', `queue.addToResourcePolicy(PolicyStatement.Builder.create()
    .actions(List.of("sqs:SendMessage"))
    .principals(List.of(new AnyPrincipal()))
    .resources(List.of(queue.getQueueArn()))
    .build());
`, 1],
      ['playbooks/build-role.yml', `- name: role for the build
  community.aws.iam_role:
    name: build
    assume_role_policy_document: "{{ lookup('file', 'trust.json') }}"
    managed_policies:
      - AdministratorAccess
`, 6],
      ['playbooks/share-image.yml', `- name: share the image
  amazon.aws.ec2_ami:
    image_id: ami-0123456789abcdef0
    state: present
    launch_permissions:
      group_names: ['all']
`, 6],
      ['playbooks/open-function.yml', `- name: let the shop call the function
  community.aws.lambda_policy:
    state: present
    function_name: pay
    statement_id: shop
    action: lambda:InvokeFunction
    principal: "*"
`, 7],
      ['scripts/share.js', `await rds.send(new ModifyDBSnapshotAttributeCommand({
  DBSnapshotIdentifier: 'shop',
  AttributeName: 'restore',
  ValuesToAdd: ['all'],
}));
`, 4],
      ['scripts/ami.js', `await ec2.send(new ModifyImageAttributeCommand({
  ImageId: ami,
  LaunchPermission: { Add: [{ Group: 'all' }] },
}));
`, 3],
      ['scripts/Share.java', `rds.modifyDBSnapshotAttribute(r -> r
    .dbSnapshotIdentifier("shop")
    .attributeName("restore")
    .valuesToAdd("all"));
`, 1],
      ['scripts/share-disk.ps1', `Edit-EC2SnapshotAttribute -SnapshotId $id -Attribute CreateVolumePermission -OperationType Add -GroupName all
`, 1],
      ['club/url-stack.ts', `import * as lambda from 'aws-cdk-lib/aws-lambda';

new lambda.CfnUrl(this, 'ClubUrl', {
  targetFunctionArn: club.functionArn,
  authType: 'NONE',
});
`, 3],
      ['club/url_stack.py', `from aws_cdk import aws_lambda as _lambda

_lambda.CfnUrl(self, "ClubUrl",
    target_function_arn=club.function_arn,
    auth_type="NONE",
)
`, 3],
      ['club/pulumi/index.ts', `import * as aws from '@pulumi/aws';

export const url = new aws.lambda.FunctionUrl('club', {
  functionName: club.name,
  authorizationType: 'NONE',
});
`, 3],
      ['club/publish.mjs', `import { LambdaClient, CreateFunctionUrlConfigCommand } from '@aws-sdk/client-lambda';

const client = new LambdaClient({});
await client.send(new CreateFunctionUrlConfigCommand({
  FunctionName: 'club',
  AuthType: 'NONE',
}));
`, 4],
      ['club/url.json', `{
  "Resources": {
    "ClubUrl": {
      "Type": "AWS::Lambda::Url",
      "Properties": {
        "TargetFunctionArn": { "Ref": "Club" },
        "AuthType": "NONE"
      }
    }
  }
}
`, 7],
    ],
    good: [
      ['allow.py', `lambda_client.add_permission(
    FunctionName="resize",
    StatementId="s3",
    Action="lambda:InvokeFunction",
    Principal="s3.amazonaws.com",
    SourceArn=bucket_arn,
)
`],
      ['ec2/web.tf', `resource "aws_launch_template" "web" {
  name_prefix   = "web-"
  image_id      = data.aws_ami.linux.id
  instance_type = "t3.small"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}
`],
      ['iam/app-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::shop-uploads/*"
    },
    {
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": { "Bool": { "aws:SecureTransport": "false" } }
    }
  ]
}
`],
      ['infra/launch.tf', `resource "aws_launch_template" "web" {
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}

resource "aws_ssoadmin_managed_policy_attachment" "admins" {
  instance_arn       = local.sso
  managed_policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
  permission_set_arn = aws_ssoadmin_permission_set.admins.arn
}

resource "aws_lambda_permission" "events" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.report.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.nightly.arn
}
`],
      ['infra/queue.tf', `data "aws_iam_policy_document" "queue" {
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.orders.arn]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_s3_bucket.uploads.arn]
    }
  }
}
`],
      ['org/full-access.tf', `resource "aws_organizations_policy" "base" {
  name = "Everything not denied elsewhere"
  content = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
`],
      ['infra/key-org.tf', `data "aws_iam_policy_document" "key" {
  statement {
    actions   = ["kms:Decrypt"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalOrgID"
      values   = [var.organization_id]
    }
  }
}
`],
      ['shop/serverless.yml', `service: shop
provider:
  name: aws
functions:
  export:
    handler: src/export.handler
    url:
      authorizer: aws_iam
`],
      ['web/src/Choice.tsx', `export const Choice = () => (
  <Field
    name="region"
    group="all"
  />
);
`],
      ['infra/files-policy-own.tf', `resource "aws_efs_file_system_policy" "files" {
  file_system_id = aws_efs_file_system.files.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
      Condition = { Bool = { "elasticfilesystem:AccessedViaMountTarget" = "true" } }
    }]
  })
}
`],
      ['iam/admin-with-second-step.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*",
      "Condition": { "Bool": { "aws:MultiFactorAuthPresent": "true" } }
    }
  ]
}
`],
      ['cloudformation/orders-queue-own.yaml', `Resources:
  OrdersPolicy:
    Type: AWS::SQS::QueuePolicy
    Properties:
      Queues: [!Ref Orders]
      PolicyDocument:
        Statement:
          -
            Effect: Allow
            Principal: "*"
            Action: "sqs:SendMessage"
            Resource: "*"
            Condition:
              ArnEquals:
                aws:SourceArn: !Ref News
`],
      ['internal/roles/roles_test.go', `package roles

const allowAll = \`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}\`

func TestReject(t *testing.T) {
	if err := check(allowAll); err == nil {
		t.Fatal("expected an error")
	}
}
`],
      ['infra/src/main/java/example/MailQueue.java', `queue.addToResourcePolicy(PolicyStatement.Builder.create()
    .actions(List.of("sqs:SendMessage"))
    .principals(List.of(new AnyPrincipal()))
    .resources(List.of(queue.getQueueArn()))
    .conditions(Map.of("StringEquals", Map.of("aws:PrincipalOrgID", "o-example123")))
    .build());
`],
      ['infra/network_stack.py', `dynamo_endpoint = vpc.add_gateway_endpoint(
    "Dynamo",
    service=ec2.GatewayVpcEndpointAwsService.DYNAMODB,
)
dynamo_endpoint.add_to_policy(
    iam.PolicyStatement(
        principals=[iam.AnyPrincipal()],
        actions=["dynamodb:Query", "dynamodb:PutItem"],
        resources=["*"],
    )
)
`],
      ['infra/endpoints.tf', `resource "aws_vpc_endpoint" "queue" {
  vpc_id       = aws_vpc.main.id
  service_name = "com.amazonaws.eu-west-1.sqs"
  policy       = <<POLICY
{
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "sqs:*",
      "Resource": "*"
    }
  ]
}
POLICY
}
`],
      ['playbooks/read-role.yml', `- name: role for the reports
  community.aws.iam_role:
    name: reports
    managed_policies:
      - ReadOnlyAccess
`],
      ['playbooks/server.yml', `- name: server without a metadata service
  amazon.aws.ec2_instance:
    name: web
    image_id: ami-0123456789abcdef0
    metadata_options:
      http_endpoint: disabled
      http_tokens: optional
`],
      ['modules/pool/variables.tf', `variable "node_pools" {
  type = map(object({
    metadataOptions = optional(object({
      httpEndpoint = optional(string, "enabled")
      httpTokens   = optional(string, "required")
    }), {})
  }))
}
`],
      ['network/endpoints.yaml', `Resources:
  QueueEndpoint:
    Type: AWS::EC2::VPCEndpoint
    Properties:
      VpcId: !Ref Network
      ServiceName: !Sub com.amazonaws.\${AWS::Region}.sqs
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action:
              - sqs:SendMessage
            Resource: "*"
`],
      ['scripts/unshare.js', `await ec2.send(new ModifyImageAttributeCommand({
  ImageId: ami,
  LaunchPermission: { Remove: [{ Group: 'all' }] },
}));
`],
      ['club/lattice.yaml', `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Network:
    Type: AWS::VpcLattice::ServiceNetwork
    Properties:
      AuthType: NONE
  Service:
    Type: AWS::VpcLattice::Service
    Properties:
      AuthType: "NONE"
      Name: club
`],
      ['club/url-closed.ts', `import * as aws from '@pulumi/aws';

export const url = new aws.lambda.FunctionUrl('club', {
  functionName: club.name,
  authorizationType: 'AWS_IAM',
});
`],
      ['collections/club/plugins/modules/club_image.py', `EXAMPLES = r'''
- name: Offer the image to everyone
  corp.club.club_image:
    image_id: "{{ image }}"
    launch_permissions:
      group_names: ['all']
'''
`],
      ['club/bootstrap.yaml', `Resources:
  ClubBoundary:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          # A boundary gives nothing by itself, it only takes away.
          - Sid: ExplicitAllowAll
            Action:
              - "*"
            Effect: Allow
            Resource: "*"
          - Sid: NobodyLeavesTheBoundary
            Action:
              - iam:DeleteRolePermissionsBoundary
            Effect: Deny
            Resource: "*"
`],
    ],
  },
  'colosseum-e-012': { // ScoutSuite
    bad: [
      f('vault.tf', `resource "azurerm_key_vault" "main" {
  name                     = "kv-shop"
  sku_name                 = "standard"
  tenant_id                = var.tenant_id
  purge_protection_enabled = false
}
`, 'purge_protection_enabled'),
      ['disk.tf', `resource "aws_ebs_volume" "data" {
  availability_zone = "eu-west-1a"
  size              = 200
}
`, 1],
      ['search.tf', `resource "aws_opensearch_domain" "logs" {
  domain_name    = "logs"
  engine_version = "OpenSearch_2.17"
  encrypt_at_rest {
    enabled = false
  }
  node_to_node_encryption {
    enabled = false
  }
}
`, 4],
      f('db/shop.tf', `resource "aws_db_instance" "shop" {
  identifier          = "shop"
  engine              = "postgres"
  instance_class      = "db.t4g.medium"
  allocated_storage   = 50
  storage_encrypted   = true
  username            = "shop"
  password            = var.db_password
  skip_final_snapshot = false
}
`, 'aws_db_instance'),
      f('infra/db.tf', `resource "aws_db_instance" "shop" {
  identifier              = "shop"
  engine                  = "postgres"
  instance_class          = "db.t4g.small"
  allocated_storage       = 50
  username                = "shop"
  password                = var.db_password
  backup_retention_period = 7
}
`, 'resource'),
      f('cloudformation/db.yaml', `Resources:
  ShopDatabase:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: mysql
      DBInstanceClass: db.t4g.small
      AllocatedStorage: '50'
      BackupRetentionPeriod: 7
`, 'Type:'),
      f('azure/sql.tf', `resource "azurerm_mssql_database" "crm" {
  name                                = "crm"
  server_id                           = azurerm_mssql_server.main.id
  transparent_data_encryption_enabled = false
}
`, 'transparent_data_encryption_enabled'),
      f('infra/orders.tf', `resource "aws_rds_cluster" "orders" {
  cluster_identifier      = "orders"
  engine                  = "aurora-postgresql"
  storage_encrypted       = true
  backup_retention_period = 0
}
`, 'backup_retention_period'),
      f('gcp/sql.tf', `resource "google_sql_database_instance" "main" {
  database_version = "POSTGRES_17"
  settings {
    tier = "db-custom-2-7680"
    backup_configuration {
      enabled = false
    }
  }
}
`, 'backup_configuration'),
      f('scripts/bucket.sh', `#!/bin/bash
aws s3api put-bucket-versioning --bucket shop-backups --versioning-configuration Status=Suspended
`, 'put-bucket-versioning'),
      f('azure/storage.bicep', `resource sa 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'shopfiles'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: false
  }
}
`, 'supportsHttpsTrafficOnly'),
      f('gcp/open-sql.tf', `resource "google_sql_database_instance" "crm" {
  database_version = "MYSQL_8_4"
  settings {
    tier = "db-f1-micro"
    ip_configuration {
      ipv4_enabled = true
      authorized_networks {
        name  = "everyone"
        value = "0.0.0.0/0"
      }
    }
  }
}
`, 'authorized_networks'),
      f('azure/firewall.sh', `#!/bin/bash
az sql server firewall-rule create --resource-group crm --server crm-sql --name all \\
  --start-ip-address 0.0.0.0 --end-ip-address 255.255.255.255
`, '--end-ip-address'),
      f('scripts/new-db.sh', `#!/bin/bash
aws rds create-db-instance --db-instance-identifier crm --engine postgres \\
  --db-instance-class db.t4g.small --allocated-storage 50 \\
  --master-username crm --manage-master-user-password --backup-retention-period 14
`, 'create-db-instance'),
      ['infra/new-vault.tf', `resource "azurerm_key_vault" "shop" {
  name                = "kv-shop"
  location            = azurerm_resource_group.shop.location
  resource_group_name = azurerm_resource_group.shop.name
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"
}
`, 1],
      ['infra/shared-disk.tf', `resource "aws_efs_file_system" "shared" {
  creation_token = "shared"
  encrypted      = false
}
`, 3],
      ['infra/cache.tf', `resource "aws_elasticache_replication_group" "sessions" {
  replication_group_id       = "sessions"
  description                = "Logins"
  engine                     = "redis"
  node_type                  = "cache.t4g.small"
  at_rest_encryption_enabled = false
  transit_encryption_enabled = true
}
`, 6],
      ['cloudformation/disk.yaml', `Resources:
  DataDisk:
    Type: AWS::EC2::Volume
    Properties:
      AvailabilityZone: eu-west-1a
      Size: 200
      Encrypted: false
`, 7],
      ['infra/postgres-settings.tf', `resource "azurerm_postgresql_flexible_server_configuration" "plain" {
  name      = "require_secure_transport"
  server_id = azurerm_postgresql_flexible_server.shop.id
  value     = "off"
}
`, 2],
      ['infra/parameters.tf', `resource "aws_db_parameter_group" "shop" {
  name   = "shop"
  family = "postgres17"

  parameter {
    name  = "rds.force_ssl"
    value = "0"
  }
}
`, 6],
      ['infra/search.tf', `resource "aws_opensearch_domain" "logs" {
  domain_name = "logs"

  domain_endpoint_options {
    enforce_https = false
  }
  encrypt_at_rest {
    enabled = true
  }
}
`, 5],
      ['scripts/new-database.sh', `#!/bin/bash
aws rds create-db-instance --db-instance-identifier crm --engine postgres \\
  --db-instance-class db.t4g.micro --allocated-storage 20 --storage-encrypted \\
  --publicly-accessible
`, 4],
      ['infra/crm.tf', `resource "aws_db_instance" "crm" {
  identifier              = "crm"
  engine                  = "mysql"
  instance_class          = "db.t4g.micro"
  storage_encrypted       = true
  backup_retention_period = 7
  publicly_accessible     = true
}
`, 7],
      ['infra/rule.tf', `resource "aws_vpc_security_group_ingress_rule" "postgres" {
  security_group_id = aws_security_group.database.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}
`, 4],
      ['gcp/firewall.tf', `resource "google_compute_firewall" "mongo" {
  name    = "mongo"
  network = google_compute_network.main.name

  allow {
    protocol = "tcp"
    ports    = ["22", "27017"]
  }

  source_ranges = ["0.0.0.0/0"]
}
`, 10],
      ['azure/rules.tf', `resource "azurerm_network_security_rule" "sql" {
  name                        = "sql"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "1433"
  source_address_prefix       = "Internet"
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.shop.name
  network_security_group_name = azurerm_network_security_group.shop.name
}
`, 9],
      ['cloudformation/network.yaml', `Resources:
  DatabaseGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: MySQL
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 3306
          ToPort: 3306
          CidrIp: 0.0.0.0/0
`, 7],
      ['lib/database-stack.ts', `import * as ec2 from 'aws-cdk-lib/aws-ec2';
import * as rds from 'aws-cdk-lib/aws-rds';

const database = new rds.DatabaseInstance(this, 'Shop', { engine, vpc, storageEncrypted: true });
database.connections.allowDefaultPortFromAnyIpv4('Reports');
`, 5],
      ['tools/open_db.py', `import boto3

ec2 = boto3.client("ec2")
ec2.authorize_security_group_ingress(
    GroupId=GROUP,
    IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
         "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "reports"}]},
    ],
)
`, 8],
      ['scripts/open-db.sh', `#!/bin/bash
GROUP=$(aws ec2 describe-security-groups --group-names database --query 'SecurityGroups[0].GroupId' --output text)
aws ec2 authorize-security-group-ingress --group-id "$GROUP" --protocol tcp --port 3306 --cidr 0.0.0.0/0
`, 3],
      ['infra/module-group.tf', `module "database_group" {
  source              = "terraform-aws-modules/security-group/aws"
  name                = "database"
  ingress_cidr_blocks = ["0.0.0.0/0"]
  ingress_rules       = ["postgresql-tcp"]
}
`, 4],
      ['infra/atlas.tf', `resource "mongodbatlas_project_ip_access_list" "all" {
  project_id = var.atlas_project_id
  cidr_block = "0.0.0.0/0"
  comment    = "The office address changes every day"
}
`, 3],
      ['infra/sessions.tf', `resource "aws_memorydb_cluster" "sessions" {
  name        = "sessions"
  node_type   = "db.t4g.small"
  acl_name    = aws_memorydb_acl.shop.name
  tls_enabled = false
}
`, 5],
      ['infra/search.tf', `resource "aws_opensearch_domain" "products" {
  domain_name    = "products"
  engine_version = "OpenSearch_2.19"

  cluster_config {
    instance_type = "t3.small.search"
  }
}
`, 1],
      ['infra/server.tf', `resource "aws_instance" "web" {
  ami           = data.aws_ami.debian.id
  instance_type = "t3.small"

  root_block_device {
    volume_size = 20
    volume_type = "gp3"
  }
}
`, 5],
      ['infra/new-disks.tf', `resource "aws_ebs_encryption_by_default" "account" {
  enabled = false
}
`, 2],
      ['infra/wide-rule.tf', `resource "azurerm_mssql_firewall_rule" "partners" {
  name             = "partners"
  server_id        = azurerm_mssql_server.shop.id
  start_ip_address = "0.0.0.0"
  end_ip_address   = "85.0.0.0"
}
`, 4],
      ['infra/task-files.tf', `resource "aws_ecs_task_definition" "web" {
  family                = "web"
  container_definitions = file("web.json")

  volume {
    name = "files"
    efs_volume_configuration {
      file_system_id     = aws_efs_file_system.files.id
      transit_encryption = "DISABLED"
    }
  }
}
`, 9],
      ['infra/old-group.tf', `resource aws_db_security_group "shop" {
  name = "shop"

  ingress {
    cidr = "0.0.0.0/0"
  }
}
`, 5],
      ['cloudformation/search.yaml', `Resources:
  Products:
    Type: AWS::OpenSearchService::Domain
    Properties:
      DomainName: products
      EncryptionAtRestOptions:
        Enabled: false
      NodeToNodeEncryptionOptions:
        Enabled: true
`, 6],
      ['cloudformation/sessions.yaml', `Resources:
  Sessions:
    Type: AWS::ElastiCache::ReplicationGroup
    Properties:
      ReplicationGroupDescription: sessions
      Engine: redis
      CacheNodeType: cache.t4g.small
      NumCacheClusters: 2
      TransitEncryptionEnabled: true
`, 3],
      ['ansible/postgres.yml', `- name: Database for the shop
  azure.azcollection.azure_rm_postgresqlserver:
    resource_group: rg-shop
    name: shop-db
    enforce_ssl: no
    admin_username: shop
    admin_password: "{{ shop_db_password }}"
`, 5],
      ['ansible/firewall.yml', `- name: Let everyone reach the database
  azure.azcollection.azure_rm_sqlfirewallrule:
    resource_group: rg-shop
    server_name: shop-sql
    name: everyone
    start_ip_address: 0.0.0.0
    end_ip_address: 255.255.255.255
`, 7],
      ['infra/search-http.tf', `resource "aws_opensearch_domain" "logs" {
  domain_name = "logs"

  encrypt_at_rest {
    enabled = true
  }

  domain_endpoint_options {
    enforce_https = false
  }
}
`, 9],
      ['infra/queue-cluster.tf', `resource "aws_msk_cluster" "orders" {
  cluster_name           = "orders"
  kafka_version          = "3.6.0"
  number_of_broker_nodes = 3

  encryption_info {
    encryption_in_transit {
      client_broker = "TLS"
      in_cluster    = false
    }
  }
}
`, 9],
      ['scripts/warehouse.sh', `#!/bin/sh
aws redshift modify-cluster-parameter-group \\
  --parameter-group-name warehouse \\
  --parameters ParameterName=require_ssl,ParameterValue=false
`, 4],
      ['infra/src/main/java/example/ShopDatabase.java', `DatabaseInstance.Builder.create(this, "Shop")
    .engine(DatabaseInstanceEngine.POSTGRES)
    .vpc(vpc)
    .storageEncrypted(false)
    .build();
`, 4],
      ['infra/network.ts', `const dbGroup = new aws.ec2.SecurityGroup("db", {
    vpcId: vpc.id,
    ingress: [
        {
            cidrBlocks: ["0.0.0.0/0"],
            fromPort: 3306,
            toPort: 3306,
            protocol: "tcp",
        },
    ],
});
`, 6],
      ['infra/network.go', `group, err := ec2.NewSecurityGroup(ctx, "orders", &ec2.SecurityGroupArgs{
	Ingress: ec2.SecurityGroupIngressArray{
		&ec2.SecurityGroupIngressArgs{
			FromPort: pulumi.Int(5432),
			ToPort:   pulumi.Int(5432),
			Protocol: pulumi.String("tcp"),
			CidrBlocks: pulumi.StringArray{
				pulumi.String("0.0.0.0/0"),
			},
		},
	},
})
`, 8],
      ['infra/ShopStack.cs', `var orders = new DatabaseCluster(this, "Orders", props);
ordersDb.Connections.AllowDefaultPortFromAnyIpv4("open");
`, 2],
      ['infra/sql-instance.json', `{
  "name": "orders",
  "settings": {
    "ipConfiguration": {
      "authorizedNetworks": [
        {
          "name": "everyone",
          "value": "0.0.0.0/0"
        }
      ]
    }
  }
}
`, 8],
      ['infra/src/main/java/example/Disk.java', `import software.amazon.awscdk.services.ec2.Volume;

Volume.Builder.create(this, "Data")
    .availabilityZone("eu-west-1a")
    .size(Size.gibibytes(100))
    .encrypted(false)
    .build();
`, 6],
      ['infra/Warehouse.cs', `var open = new IpFirewallRule("allow-all", new IpFirewallRuleArgs {
    ResourceGroupName = group.Name,
    StartIpAddress = "0.0.0.0",
    EndIpAddress = "255.255.255.255",
});
`, 4],
      ['playbooks/database.yml', `- name: database for the shop
  amazon.aws.rds_instance:
    id: shop
    engine: mysql
    publicly_accessible: yes
    storage_encrypted: yes
    backup_retention_period: 7
`, 5],
      ['playbooks/reports-database.yml', `- name: database for the reports
  amazon.aws.rds_instance:
    id: reports
    engine: mysql
    publicly_accessible: no
    storage_encrypted: no
    backup_retention_period: 7
`, 6],
      ['scripts/New-ShopDatabase.ps1', `New-RDSDBInstance -DBInstanceIdentifier shop -Engine postgres -DBInstanceClass db.t3.medium -StorageEncrypted $false -MasterUsername admin
`, 1],
      ['playbooks/storage.yml', `- name: storage for the shop
  azure.azcollection.azure_rm_storageaccount:
    resource_group: shop
    name: shopfiles
    type: Standard_LRS
    https_only: no
`, 6],
      ['playbooks/files.yml', `- name: shared files
  community.aws.efs:
    state: present
    name: shop-files
    encrypt: no
    targets:
      - subnet_id: subnet-0123456789abcdef0
`, 5],
      ['cluster/disk.yaml', `apiVersion: efs.aws.upbound.io/v1beta1
kind: FileSystem
metadata:
  name: shop-files
spec:
  forProvider:
    region: eu-west-1
    encrypted: false
`, 8],
      ['cluster/rule.yaml', `apiVersion: ec2.aws.crossplane.io/v1beta1
kind: SecurityGroup
metadata:
  name: orders
spec:
  forProvider:
    groupName: orders
    ingress:
      - fromPort: 5432
        toPort: 5432
        ipProtocol: tcp
        ipRanges:
          - cidrIp: 0.0.0.0/0
`, 9],
      ['infra/Pulumi.yaml', `name: shop
runtime: yaml
resources:
  orders:
    type: aws:dynamodb:Table
    properties:
      hashKey: id
      pointInTimeRecovery:
        enabled: false
`, 8],
      ['infra/storage.ts', `const files = new azure.storage.StorageAccount("files", {
    resourceGroupName: group.name,
    enableHttpsTrafficOnly: false,
    kind: "StorageV2",
});
`, 3],
      ['digitalocean/db.tf', `resource "digitalocean_database_firewall" "shop" {
  cluster_id = digitalocean_database_cluster.shop.id

  rule {
    type  = "ip_addr"
    value = "0.0.0.0/0"
  }
}
`, 6],
      ['linode/db.tf', `resource "linode_database_postgresql_v2" "shop" {
  label      = "shop"
  engine_id  = "postgresql/16"
  region     = "eu-central"
  type       = "g6-nanode-1"
  allow_list = ["0.0.0.0/0"]
}
`, 6],
    ],
    good: [
      ['search.tf', `resource "aws_opensearch_domain" "logs" {
  domain_name = "logs"
  encrypt_at_rest {
    enabled = true
  }
  node_to_node_encryption {
    enabled = true
  }
  auto_tune_options {
    desired_state = "DISABLED"
  }
}
`],
      ['db/shop.tf', `resource "aws_db_instance" "shop" {
  identifier              = "shop"
  engine                  = "postgres"
  instance_class          = "db.t4g.medium"
  allocated_storage       = 50
  storage_encrypted       = true
  backup_retention_period = 14
  username                = "shop"
  password                = var.db_password
}

resource "aws_db_instance" "shop_copy" {
  identifier          = "shop-copy"
  instance_class      = "db.t4g.medium"
  replicate_source_db = aws_db_instance.shop.identifier
}
`],
      ['infra/db.tf', `resource "aws_db_instance" "shop" {
  identifier              = "shop"
  engine                  = "postgres"
  storage_encrypted       = true
  backup_retention_period = 14
}

resource "aws_db_instance" "replica" {
  identifier          = "shop-replica"
  replicate_source_db = aws_db_instance.shop.identifier
}
`],
      ['cloudformation/db.yaml', `Resources:
  ShopDatabase:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: mysql
      StorageEncrypted: true
      BackupRetentionPeriod: 14
  Files:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Enabled
`],
      ['gcp/sql.tf', `resource "google_sql_database_instance" "main" {
  settings {
    backup_configuration {
      enabled = true
    }
    ip_configuration {
      ssl_mode = "ENCRYPTED_ONLY"
      authorized_networks {
        name  = "office"
        value = "198.51.100.17/32"
      }
    }
  }
}
`],
      ['src/users.js', `export const states = { Active: 'active', Suspended: 'suspended' };
const user = { name: 'anna', status: 'Suspended', enabled: false };
`],
      ['scripts/new-db.sh', `#!/bin/bash
aws rds create-db-instance --db-instance-identifier crm --engine postgres \\
  --db-instance-class db.t4g.small --allocated-storage 50 --storage-encrypted \\
  --master-username crm --manage-master-user-password --backup-retention-period 14
`],
      ['infra/aurora.tf', `resource "aws_rds_cluster" "shop" {
  cluster_identifier          = "shop"
  engine                      = "aurora-postgresql"
  master_username             = "shop"
  manage_master_user_password = true
  backup_retention_period     = 14
}

resource "aws_efs_file_system" "shared" {
  creation_token = "shared"
}

resource "aws_elasticache_replication_group" "sessions" {
  replication_group_id       = "sessions"
  description                = "Logins"
  engine                     = "valkey"
  transit_encryption_enabled = true
}
`],
      ['infra/rules-inside.tf', `resource "aws_security_group" "database" {
  name = "database"

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  egress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`],
      ['azure/rules-inside.tf', `resource "azurerm_network_security_rule" "sql" {
  name                       = "sql"
  direction                  = "Inbound"
  access                     = "Allow"
  protocol                   = "Tcp"
  source_port_range          = "*"
  destination_port_range     = "1433"
  source_address_prefix      = "10.20.0.0/16"
  destination_address_prefix = "*"
}
`],
      ['cloudformation/network-inside.yaml', `Resources:
  WebGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: Website and its database
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          CidrIp: 0.0.0.0/0
        - IpProtocol: tcp
          FromPort: 3306
          ToPort: 3306
          CidrIp: 10.0.0.0/16
`],
      ['infra/azure-services.tf', `# Azure's own way to say: other services of this cloud
resource "azurerm_mssql_firewall_rule" "azure" {
  name             = "azure"
  server_id        = azurerm_mssql_server.shop.id
  start_ip_address = "0.0.0.0"
  end_ip_address   = "0.0.0.0"
}
`],
      ['infra/server-locked.tf', `resource "aws_instance" "web" {
  ami           = data.aws_ami.debian.id
  instance_type = "t3.small"

  root_block_device {
    volume_size = 20
    encrypted   = true
  }
}
`],
      ['lib/client.py', `def policy(credential, scope):
    return BearerTokenCredentialPolicy(credential, scope, enforce_https=False)
`],
      ['airflow/airflow.cfg', `[kubernetes]
# started from a laptop, not from inside the cluster
in_cluster = False
namespace = jobs
`],
      ['infra/orders-db.tf', `resource "google_sql_database_instance" "orders" {
  name             = "orders"
  database_version = "POSTGRES_16"
  region           = "europe-west1"

  settings {
    tier    = "db-perf-optimized-N-2"
    edition = "ENTERPRISE_PLUS"
  }
}
`],
      ['tools/list_buckets.py', `def describe(bucket):
    soft_delete_enabled = False
    if bucket.soft_delete_policy and bucket.soft_delete_policy.retention_duration_seconds > 0:
        soft_delete_enabled = True
    return {"name": bucket.name, "soft_delete": soft_delete_enabled}
`],
      ['components/hook.py', `def address(hass):
    return get_url(
        hass,
        allow_external=False,
        require_ssl=False,
    )
`],
      ['infra/web.ts', `const listener = balancer.addListener('Web', { port: 443, open: false });
listener.connections.allowDefaultPortFromAnyIpv4('Open to the world');
const groups = [
  { fromPort: 5432, toPort: 5432, protocol: "tcp", securityGroups: [web.id] },
  { fromPort: 443, toPort: 443, protocol: "tcp", cidrBlocks: ["0.0.0.0/0"] },
];
`],
      ['infra/broker.ts', `const broker = new RabbitMqBrokerInstance(this, 'Orders', {
  version: RabbitMqBrokerEngineVersion.V3_13,
  publiclyAccessible: true,
});
`],
      ['checks/database_public.py', `def execute(finding, instance):
    finding.publicly_accessible = True
    finding.encrypted = False
    finding.region = "aws_region"
    return finding
`],
      ['infra/table.yaml', `name: shop
runtime: yaml
resources:
  orders:
    type: aws:dynamodb:Table
    properties:
      hashKey: id
      pointInTimeRecovery:
        enabled: true
`],
      ['network/groups.yaml', `Resources:
  OrdersGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: the program that reads orders
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          CidrIp: 0.0.0.0/0
      SecurityGroupEgress:
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          CidrIp: 0.0.0.0/0
        - IpProtocol: tcp
          FromPort: 27017
          ToPort: 27017
          CidrIp: 0.0.0.0/0
`],
      ['layer/python/botocore/data/rds/2014-10-31/examples-1.json', `{
  "examples": {
    "CreateDBInstance": [
      {
        "output": {
          "DBInstance": {
            "PubliclyAccessible": true,
            "StorageEncrypted": false
          }
        }
      }
    ]
  }
}
`],
      ['hetzner/fw.tf', `resource "hcloud_firewall" "web" {
  name = "web"
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "443"
    source_ips = ["0.0.0.0/0"]
  }
}
`],
    ],
  },
  'colosseum-e-013': { // CloudFox
    bad: [
      ['.ebextensions/env.config', `option_settings:
  aws:elasticbeanstalk:application:environment:
    DJANGO_SETTINGS_MODULE: shop.settings
    DB_PASSWORD: Example-Passw0rd-1
`, 4],
      ['params.yaml', `Resources:
  DbPassword:
    Type: AWS::SSM::Parameter
    Properties:
      Name: /shop/prod/db-password
      Type: String
      Value: !Ref DbPasswordParam
`, 3],
      ['stack.ts', `new rds.DatabaseInstance(this, 'Shop', {
  engine,
  vpc,
  credentials: rds.Credentials.fromPassword('shop', SecretValue.unsafePlainText('Example-Passw0rd-1')),
});
`, 4],
      ['wrangler.toml', `name = "orders"
main = "src/index.js"
compatibility_date = "2026-01-01"

[vars]
PUBLIC_URL = "https://orders.example.com"
PAYMENT_API_KEY = "Example-Passw0rd-1"
`, 7],
      f('ecs/task.json', `{
  "family": "shop",
  "containerDefinitions": [
    {
      "name": "web",
      "image": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/shop:4.2",
      "environment": [
        { "name": "DB_HOST", "value": "db.corp.example" },
        { "name": "DB_PASSWORD", "value": "Example-Passw0rd-1" }
      ]
    }
  ]
}
`, 'DB_PASSWORD'),
      f('infra/ecs.tf', `resource "aws_ecs_task_definition" "shop" {
  family = "shop"
  container_definitions = jsonencode([{
    name  = "web"
    image = "shop:4.2"
    environment = [
      { name = "STRIPE_SECRET", value = var.stripe_secret },
    ]
  }])
}
`, 'STRIPE_SECRET'),
      f('infra/lambda.tf', `resource "aws_lambda_function" "import" {
  function_name = "import"
  handler       = "index.handler"
  runtime       = "nodejs22.x"
  environment {
    variables = {
      STAGE       = "prod"
      DB_PASSWORD = "Example-Passw0rd-1"
    }
  }
}
`, 'DB_PASSWORD'),
      f('azure/app.tf', `resource "azurerm_linux_web_app" "shop" {
  name = "shop"
  app_settings = {
    "WEBSITE_RUN_FROM_PACKAGE" = "1"
    "STORAGE_ACCESS_KEY"       = azurerm_storage_account.files.primary_access_key
  }
}
`, 'STORAGE_ACCESS_KEY'),
      f('infra/server.tf', `resource "aws_instance" "app" {
  ami           = data.aws_ami.al2023.id
  instance_type = "t3.small"
  user_data     = <<-EOF
    #!/bin/bash
    export DB_PASSWORD=\${var.db_password}
    /opt/app/start.sh
  EOF
}
`, 'export DB_PASSWORD'),
      f('cloudformation/server.yaml', `Resources:
  App:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: ami-0123456789abcdef0
      UserData:
        Fn::Base64: |
          #!/bin/bash
          echo "DB_PASSWORD=Example-Passw0rd-1" >> /etc/app.env
          systemctl start app
`, 'DB_PASSWORD'),
      f('infra/params.tf', `resource "aws_ssm_parameter" "db" {
  name  = "/shop/prod/db_password"
  type  = "String"
  value = var.db_password
}
`, 'resource'),
      f('scripts/params.sh', `#!/bin/bash
aws ssm put-parameter --name /shop/prod/api-key --type String \\
  --value "$API_KEY" --overwrite
`, 'put-parameter'),
      f('.github/workflows/deploy.yml', `jobs:
  deploy:
    steps:
      - run: |
          gcloud run deploy shop --image "$IMAGE" --region europe-west1 \\
            --set-env-vars "STAGE=prod,DB_PASSWORD=$DB_PASSWORD"
`, 'gcloud run deploy'),
      f('sam/orders.yaml', `Transform: AWS::Serverless-2016-10-31
Resources:
  Orders:
    Type: AWS::Serverless::Function
    Properties:
      Handler: app.handler
      Runtime: python3.13
      Environment:
        Variables:
          TABLE: orders
          PAYMENT_API_KEY: Example-Key-0123456789
`, 'PAYMENT_API_KEY'),
      f('servers/user-data.sh', `#!/bin/bash
export DB_HOST=db.corp.example
export DB_PASSWORD="Example-Passw0rd-1"
/opt/app/start.sh
`, 'DB_PASSWORD'),
      ['lib/mail-stack.ts', `import * as lambda from 'aws-cdk-lib/aws-lambda';

new lambda.Function(this, 'Mail', {
  runtime: lambda.Runtime.NODEJS_22_X,
  handler: 'index.handler',
  code: lambda.Code.fromAsset('dist'),
  environment: { MAIL_HOST: 'mail.corp.example', MAIL_PASSWORD: 'Example-Passw0rd-1' },
});
`, 7],
      ['deploy/user-data.yaml', `#cloud-config
hostname: web01
password: Example-Passw0rd-1
chpasswd:
  expire: false
ssh_pwauth: true
packages: [nginx]
`, 3],
      ['render.yaml', `services:
  - type: web
    name: shop
    runtime: node
    envVars:
      - key: NODE_ENV
        value: production
      - key: DATABASE_PASSWORD
        value: Example-Passw0rd-1
`, 8],
      ['infra/beanstalk.tf', `resource "aws_elastic_beanstalk_environment" "shop" {
  name        = "shop"
  application = aws_elastic_beanstalk_application.shop.name

  setting {
    namespace = "aws:elasticbeanstalk:application:environment"
    name      = "DB_PASSWORD"
    value     = "Example-Passw0rd-1"
  }
}
`, 7],
      ['scripts/new-app.sh', `#!/bin/bash
heroku apps:create example-shop
heroku config:set DB_PASSWORD=Example-Passw0rd-1 --app example-shop
`, 3],
      ['infra/PayStack.cs', `using Amazon.CDK.AWS.Lambda;

var pay = new Function(this, "Pay", new FunctionProps {
    Runtime = Runtime.DOTNET_8,
    Handler = "Pay::Handler",
    Environment = new Dictionary<string, string> {
        ["DB_PASSWORD"] = "Kd83-vaLue-9",
        ["LOG_LEVEL"] = "info",
    },
});
`, 7],
      ['.github/workflows/release.yml', `name: release
on: push
jobs:
  cloud:
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/deploy-cloudrun@v2
        with:
          service: shop
          env_vars: |-
            LOG_LEVEL=info
            PAYMENT_SECRET_KEY=Kd83vaLue9xx27
`, 12],
      ['.platform.app.yaml', `name: shop
type: python:3.12
variables:
  env:
    DB_PASSWORD: "Kd83-vaLue-9"
`, 5],
      ['playbooks/pay-function.yml', `- name: function that takes payments
  amazon.aws.lambda:
    name: pay
    runtime: python3.12
    environment_variables:
      DB_PASSWORD: Kd83-vaLue-9
`, 6],
      ['beanstalk/env.yaml', `Resources:
  Env:
    Type: AWS::ElasticBeanstalk::Environment
    Properties:
      ApplicationName: shop
      OptionSettings:
        - Namespace: aws:elasticbeanstalk:application:environment
          OptionName: DB_PASSWORD
          Value: Example-Passw0rd-1
`, 8],
      ['servers/web.yaml', `#cloud-config
write_files:
  - path: /etc/shop.env
    content: |
      DB_HOST=db.corp.example
      DB_PASSWORD=Example-Passw0rd-1
runcmd:
  - systemctl start shop
`, 6],
      ['k8s/club.yaml', `apiVersion: apps/v1
kind: Deployment
metadata:
  name: club
spec:
  template:
    spec:
      containers:
        - name: club
          image: registry.corp.example/club:1.4.2
          env:
            - name: CLUB_DB_PASSWORD
              value: Example-Passw0rd-1
`, 12],
    ],
    good: [
      ['stack.ts', `new rds.DatabaseInstance(this, 'Shop', {
  engine,
  vpc,
  credentials: rds.Credentials.fromGeneratedSecret('shop'),
});
`],
      ['wrangler.toml', `name = "orders"
[vars]
PUBLIC_URL = "https://orders.example.com"
TURNSTILE_SITE_KEY = "0x4AAAAAAAExampleSiteKey"
TOKEN_ISSUER = "https://login.example.com/"
`],
      ['ecs/task.json', `{
  "family": "shop",
  "containerDefinitions": [
    {
      "name": "web",
      "environment": [
        { "name": "DB_HOST", "value": "db.corp.example" },
        { "name": "DB_SECRET_ARN", "value": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:shop" }
      ],
      "secrets": [
        { "name": "DB_PASSWORD", "valueFrom": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:shop" }
      ]
    }
  ]
}
`],
      ['infra/lambda.tf', `resource "aws_lambda_function" "import" {
  function_name = "import"
  environment {
    variables = {
      STAGE           = "prod"
      DB_SECRET_NAME  = aws_secretsmanager_secret.db.name
      TOKEN_LIFETIME  = "604800"
    }
  }
}

resource "aws_ssm_parameter" "db" {
  name  = "/shop/prod/db_password"
  type  = "SecureString"
  value = var.db_password
}
`],
      ['azure/app.tf', `resource "azurerm_linux_web_app" "shop" {
  name = "shop"
  app_settings = {
    "DB_PASSWORD" = "@Microsoft.KeyVault(SecretUri=https://kv-corp-example.vault.azure.net/secrets/db)"
  }
}
`],
      ['infra/server.tf', `resource "aws_instance" "app" {
  user_data = <<-EOF
    #!/bin/bash
    export DB_PASSWORD=$(aws secretsmanager get-secret-value --secret-id shop --query SecretString --output text)
    /opt/app/start.sh
  EOF
}
`],
      ['.github/workflows/deploy.yml', `jobs:
  deploy:
    steps:
      - run: |
          gcloud run deploy shop --image "$IMAGE" --region europe-west1 \\
            --set-env-vars "STAGE=prod" --set-secrets "DB_PASSWORD=shop-db:latest"
`],
      ['sam/orders.yaml', `Transform: AWS::Serverless-2016-10-31
Resources:
  Orders:
    Type: AWS::Serverless::Function
    Properties:
      Handler: app.handler
      Environment:
        Variables:
          TABLE: orders
          PAYMENT_API_KEY_NAME: /orders/payment
          PAYMENT_API_KEY: !Ref PaymentKeyParameterName
`],
      ['infra/settings.tf', `resource "aws_ssm_parameter" "token_ttl" {
  name  = "/shop/prod/token-ttl"
  type  = "String"
  value = "3600"
}

resource "aws_ssm_parameter" "secret_name" {
  name  = "/shop/prod/db-secret-name"
  type  = "String"
  value = aws_secretsmanager_secret.db.name
}
`],
      ['deploy/user-data-keys.yaml', `#cloud-config
users:
  - name: deploy
    lock_passwd: true
    ssh_authorized_keys: [ssh-ed25519 AAAAexample deploy@corp.example]
chpasswd:
  expire: true
packages: [nginx]
`],
      ['do/render.yaml', `services:
  - type: web
    name: shop
    envVars:
      - key: SESSION_SECRET
        generateValue: true
      - key: DATABASE_PASSWORD
        sync: false
`],
      ['scripts/new-app-safe.sh', `#!/bin/bash
heroku apps:create example-shop
heroku config:set DB_PASSWORD="$DB_PASSWORD" NODE_ENV=production --app example-shop
`],
      ['infra/vault-entry.tf', `resource "azurerm_key_vault_secret" "database" {
  name         = "database-password"
  value        = random_password.database.result
  key_vault_id = azurerm_key_vault.shop.id
}
`],
      ['controllers/testdata/server.yaml', `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: server
          env:
            - name: ADMIN_PASSWORD
              value: Kd83-vaLue-9
`],
      ['.github/workflows/release-safe.yml', `name: release
on: push
jobs:
  cloud:
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/deploy-cloudrun@v2
        with:
          service: shop
          env_vars: |-
            PAYMENT_SECRET_KEY=\${{ secrets.PAYMENT_KEY }}
          secrets: |-
            DB_PASSWORD=shop-db-password:latest
`],
      ['deploy/operator.yaml', `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: operator
          env:
            - name: OPERATOR_SECRET
              value: operator
            - name: OPERATOR_LOGGING
              value: info
`],
      ['infra/events-stack.ts', `import * as cdk from 'aws-cdk-lib';

const nothing = cdk.SecretValue.unsafePlainText('notused');
`],
      ['servers/web-safe.yaml', `#cloud-config
write_files:
  - path: /etc/shop.env
    content: |
      DB_HOST=db.corp.example
      DB_PASSWORD_FILE=/run/secrets/db
runcmd:
  - /opt/shop/fetch-secrets.sh
`],
      ['worker/callback_handler.py', `import boto3

ecs = boto3.client("ecs")


def start(callback_token):
    ecs.run_task(
        cluster="club",
        taskDefinition="club-worker",
        overrides={"containerOverrides": [{
            "name": "worker",
            "environment": [
                {'name': 'CALLBACK_TOKEN', 'value': callback_token},
            ],
        }]},
    )
`],
    ],
  },
  'colosseum-e-014': { // Prowler
    bad: [
      ['pool.tf', `resource "aws_cognito_user_pool" "customers" {
  name = "customers"
  password_policy {
    minimum_length    = 6
    require_lowercase = false
    require_numbers   = false
  }
}
`, 4],
      f('infra/account.tf', `resource "aws_iam_account_password_policy" "main" {
  minimum_password_length        = 8
  require_numbers                = true
  allow_users_to_change_password = true
}
`, 'minimum_password_length'),
      f('scripts/account.sh', `#!/bin/bash
aws iam update-account-password-policy --minimum-password-length 10 --require-numbers
aws kms disable-key-rotation --key-id alias/backups
`, 'minimum-password-length'),
      f('audit/credential_report.csv', `user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active
<root_account>,arn:aws:iam::123456789012:root,2019-02-01T08:00:00+00:00,not_supported,2026-10-11T07:12:00+00:00,not_supported,not_supported,false,true,2019-02-02T08:00:00+00:00,2026-12-01T01:00:00+00:00,us-east-1,s3,false
anna,arn:aws:iam::123456789012:user/anna,2023-05-04T08:00:00+00:00,true,2026-12-20T08:00:00+00:00,2026-01-02T08:00:00+00:00,N/A,true,false,N/A,N/A,N/A,N/A,false
`, '<root_account>'),
      f('audit/summary.json', `{
  "SummaryMap": {
    "Users": 14,
    "AccountMFAEnabled": 0,
    "AccountAccessKeysPresent": 0
  }
}
`, 'AccountMFAEnabled'),
      f('infra/kms.tf', `resource "aws_kms_key" "backups" {
  description             = "Backups"
  deletion_window_in_days = 30
}
`, 'resource'),
      f('lib/keys.ts', `const key = new kms.Key(this, 'Backups', {
  alias: 'backups',
  enableKeyRotation: false,
});
`, 'enableKeyRotation'),
      f('scripts/new-phone.sh', `#!/bin/bash
aws iam deactivate-mfa-device --user-name "$1" --serial-number "arn:aws:iam::123456789012:mfa/$1"
`, 'deactivate-mfa-device'),
      f('infra/logs.tf', `resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status     = "Enabled"
    mfa_delete = "Disabled"
  }
}
`, 'mfa_delete'),
      ['ansible/account.yml', `- name: Rules for passwords
  community.aws.iam_password_policy:
    state: present
    min_pw_length: 8
    require_symbols: true
`, 4],
      ['ansible/key.yml', `- name: Key for the shop data
  amazon.aws.kms_key:
    alias: shop-data
    description: Locks the order table
    enable_key_rotation: false
    state: present
`, 5],
      ['infra/password-rule.tf', `resource "aws_iam_account_password_policy" "staff" {
  require_numbers = true
  require_symbols = true
}
`, 1],
      ['infra/passwords.ts', `new aws.iam.AccountPasswordPolicy("staff", {
    minimumPasswordLength: 8,
    requireSymbols: true,
});
`, 2],
    ],
    good: [
      ['pool.tf', `resource "aws_cognito_user_pool" "customers" {
  name = "customers"
  password_policy {
    minimum_length = 12
  }
}
`],
      ['infra/account.tf', `resource "aws_iam_account_password_policy" "main" {
  minimum_password_length = 16
}

resource "aws_kms_key" "backups" {
  description         = "Backups"
  enable_key_rotation = true
}

resource "aws_kms_key" "signing" {
  description              = "Signs releases"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P384"
}
`],
      ['audit/credential_report.csv', `user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active
<root_account>,arn:aws:iam::123456789012:root,2019-02-01T08:00:00+00:00,not_supported,2026-10-11T07:12:00+00:00,not_supported,not_supported,true,false,N/A,N/A,N/A,N/A,false
anna,arn:aws:iam::123456789012:user/anna,2023-05-04T08:00:00+00:00,true,2026-12-20T08:00:00+00:00,2026-01-02T08:00:00+00:00,N/A,true,false,N/A,N/A,N/A,N/A,false
backup,arn:aws:iam::123456789012:user/backup,2023-05-04T08:00:00+00:00,false,N/A,N/A,N/A,false,true,2026-11-02T08:00:00+00:00,2026-12-01T01:00:00+00:00,us-east-1,s3,false
`],
      ['scripts/leaver.sh', `#!/bin/bash
aws iam deactivate-mfa-device --user-name "$1" --serial-number "arn:aws:iam::123456789012:mfa/$1"
aws iam delete-login-profile --user-name "$1"
aws iam delete-user --user-name "$1"
`],
      ['windows/GptTmpl.inf', `[System Access]
MinimumPasswordLength = 8
LockoutBadCount = 10
`],
      ['tools/keys.py', `def set_rotation(kms, key_id, wanted):
    if wanted:
        kms.enable_key_rotation(KeyId=key_id)
    else:
        kms.disable_key_rotation(KeyId=key_id)
`],
    ],
  },
  'colosseum-e-015': { // aws_consoler
    bad: [
      ['oidc.tf', `data "aws_iam_policy_document" "gitlab" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::123456789012:oidc-provider/gitlab.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "gitlab.com:aud"
      values   = ["https://gitlab.com"]
    }
  }
}
`, 6],
      ['wif.tf', `resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.ci.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_mapping                  = { "google.subject" = "assertion.sub" }
  oidc { issuer_uri = "https://token.actions.githubusercontent.com" }
}

resource "google_service_account_iam_member" "ci" {
  service_account_id = google_service_account.deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/\${google_iam_workload_identity_pool.ci.name}/*"
}
`, 11],
      f('infra/ci-user.tf', `resource "aws_iam_user" "ci" {
  name = "ci"
}

resource "aws_iam_access_key" "ci" {
  user = aws_iam_user.ci.name
}

output "ci_key" {
  value     = aws_iam_access_key.ci.secret
  sensitive = true
}
`, 'aws_iam_access_key" "ci"'),
      f('gcp/keys.sh', `#!/bin/bash
gcloud iam service-accounts keys create key.json --iam-account "deployer@$PROJECT.iam.gserviceaccount.com"
`, 'keys create'),
      f('azure/secret.tf', `resource "azuread_application_password" "sync" {
  application_id    = azuread_application.sync.id
  end_date_relative = "87600h"
}
`, 'end_date_relative'),
      f('azure/secret.sh', `#!/bin/bash
az ad app credential reset --id "$APP_ID" --years 20
`, '--years'),
      f('infra/roles.tf', `resource "aws_iam_role" "support" {
  name                 = "support"
  max_session_duration = 43200
  assume_role_policy   = data.aws_iam_policy_document.support_trust.json
}
`, 'max_session_duration'),
      f('iam/trust.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "*" },
      "Action": "sts:AssumeRole"
    }
  ]
}
`, '"Effect"'),
      f('cloudformation/role.yaml', `Resources:
  Partner:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: '*'
            Action: sts:AssumeRole
`, '- Effect'),
      f('iam/github-trust.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": { "aws:RequestedRegion": "eu-west-1" }
      }
    }
  ]
}
`, 'oidc-provider'),
      f('infra/github.tf', `data "aws_iam_policy_document" "github" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:*"]
    }
  }
}
`, 'repo:*'),
      f('iam/vendor-trust.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::210987654321:root" },
      "Action": "sts:AssumeRole"
    }
  ]
}
`, '"Effect"'),
      ['infra/helpers.tf', `data "aws_iam_policy_document" "helpers" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}
`, 7],
      ['gcp/pool.tf', `resource "google_iam_workload_identity_pool_provider" "gitlab" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.ci.workload_identity_pool_id
  workload_identity_pool_provider_id = "gitlab"
  attribute_mapping = {
    "google.subject"         = "assertion.sub"
    "attribute.project_path" = "assertion.project_path"
  }
  oidc {
    issuer_uri = "https://gitlab.com"
  }
}
`, 1],
      ['gcp/pool.sh', `#!/bin/bash
gcloud iam workload-identity-pools create ci --location=global
gcloud iam workload-identity-pools providers create-oidc github \\
  --location=global --workload-identity-pool=ci \\
  --issuer-uri="https://token.actions.githubusercontent.com" \\
  --attribute-mapping="google.subject=assertion.sub"
`, 3],
      ['scripts/New-AppSecret.ps1', `$secret = Add-MgApplicationPassword -ApplicationId $app.Id -PasswordCredential @{
  displayName = 'server'
  endDateTime = (Get-Date).AddYears(20)
}
`, 3],
      ['lib/open-role.ts', `import * as iam from 'aws-cdk-lib/aws-iam';

new iam.Role(this, 'Open', {
  assumedBy: new iam.AnyPrincipal(),
  roleName: 'open',
});
`, 4],
      ['ansible/ci-key.yml', `- name: Key for the build
  amazon.aws.iam_access_key:
    user_name: ci
    state: present
  register: ci_key
`, 2],
      ['scripts/share-files.sh', `#!/bin/bash
az storage container generate-sas --name files --permissions rl --expiry 2036-01-01T00:00Z --account-name examplefiles
`, 2],
      ['infra/PartnerRole.cs', `var role = new Role(this, "Partner", new RoleProps {
    AssumedBy = new AnyPrincipal(),
    Description = "for the partner"
});
`, 2],
      ['infra/backup-user.go', `key, err := iam.NewAccessKey(ctx, "backup", &iam.AccessKeyArgs{
	User: backup.Name,
})
`, 1],
      ['infra/UserStack.cs', `var key = new Iam.AccessKey("unprivileged-user-key", new Iam.AccessKeyArgs
{
    User = user.Name,
});
`, 1],
      ['scripts/New-BackupKey.ps1', `$key = New-IAMAccessKey -UserName backup
$key.SecretAccessKey | Out-Null
`, 1],
    ],
    good: [
      ['wif.tf', `resource "google_iam_workload_identity_pool_provider" "github" {
  attribute_condition = "assertion.repository_owner == 'corp-example'"
  oidc { issuer_uri = "https://token.actions.githubusercontent.com" }
}
resource "google_service_account_iam_member" "ci" {
  role   = "roles/iam.workloadIdentityUser"
  member = "principalSet://iam.googleapis.com/\${google_iam_workload_identity_pool.ci.name}/attribute.repository/corp-example/shop"
}
`],
      ['infra/roles.tf', `resource "aws_iam_role" "support" {
  name                 = "support"
  max_session_duration = 3600
  assume_role_policy   = data.aws_iam_policy_document.support_trust.json
}

resource "azuread_application_password" "sync" {
  application_id    = azuread_application.sync.id
  end_date_relative = "2160h"
}
`],
      ['iam/trust.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::210987654321:root" },
      "Action": "sts:AssumeRole",
      "Condition": { "StringEquals": { "sts:ExternalId": "corp-example-7f3a" } }
    },
    {
      "Effect": "Allow",
      "Principal": { "Service": "ec2.amazonaws.com" },
      "Action": "sts:AssumeRole"
    }
  ]
}
`],
      ['infra/github.tf', `data "aws_iam_policy_document" "github" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:corp-example/shop:ref:refs/heads/main"]
    }
  }
}
`],
      ['gcp/pool-own.tf', `resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.ci.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_mapping                  = { "google.subject" = "assertion.sub", "attribute.repository" = "assertion.repository" }
  attribute_condition                = "assertion.repository_owner == 'example-org'"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}
`],
      ['tools/replace_key.py', `import boto3

iam = boto3.client("iam")


def replace_key(user, old_id, store):
    new = iam.create_access_key(UserName=user)["AccessKey"]
    store.save(user, new)
    iam.delete_access_key(UserName=user, AccessKeyId=old_id)
`],
      ['ansible/old-key.yml', `- name: Take the old key away
  amazon.aws.iam_access_key:
    user_name: ci
    id: "{{ old_key_id }}"
    state: absent
`],
      ['scripts/share-files-today.sh', `#!/bin/bash
END=$(date -u -d '+2 hours' '+%Y-%m-%dT%H:%MZ')
az storage container generate-sas --name files --permissions r --expiry "$END" --account-name examplefiles
`],
      ['infra/costs.tf', `resource "azurerm_consumption_budget_subscription" "month" {
  name            = "month"
  subscription_id = data.azurerm_subscription.current.id
  amount          = 500
  time_grain      = "Monthly"

  time_period {
    start_date = "2026-01-01T00:00:00Z"
    end_date   = "2032-01-01T00:00:00Z"
  }
}
`],
    ],
  },
  'colosseum-e-016': { // CloudEnum
    bad: [
      ['bucket.ts', `new gcp.storage.BucketIAMMember("public", {
    bucket: bucket.name,
    role: "roles/storage.objectAdmin",
    member: "allUsers",
});
`, 4],
      ['play.yml', `- name: storage for downloads
  azure.azcollection.azure_rm_storageblob:
    resource_group: files
    storage_account_name: corpfiles
    container: exports
    public_access: container
`, 6],
      f('azure/storage.tf', `resource "azurerm_storage_account" "files" {
  name                            = "corpfiles"
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = true
}

resource "azurerm_storage_container" "exports" {
  name                  = "exports"
  storage_account_id    = azurerm_storage_account.files.id
  container_access_type = "container"
}
`, 'container_access_type'),
      f('azure/main.bicep', `resource sa 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'corpfiles'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: true
  }
}
`, 'allowBlobPublicAccess'),
      f('azure/setup.sh', `#!/bin/bash
az storage account create --name corpfiles --resource-group files --allow-blob-public-access true
az storage container create --name exports --account-name corpfiles --public-access blob
`, '--public-access blob'),
      f('src/Upload.cs', `var container = new BlobContainerClient(connectionString, "invoices");
await container.CreateIfNotExistsAsync(PublicAccessType.BlobContainer);
await container.UploadBlobAsync(name, stream);
`, 'PublicAccessType'),
      f('gcp/bucket.tf', `resource "google_storage_bucket_iam_member" "exports" {
  bucket = google_storage_bucket.exports.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
`, 'resource'),
      f('gcp/secret.tf', `resource "google_bigquery_dataset" "sales" {
  dataset_id = "sales"

  access {
    role          = "READER"
    special_group = "allAuthenticatedUsers"
  }
}
`, 'special_group'),
      f('scripts/publish.sh', `#!/bin/bash
gsutil iam ch allUsers:objectViewer gs://corp-example-exports
gcloud storage buckets add-iam-policy-binding gs://corp-example-exports \\
  --member=allAuthenticatedUsers --role=roles/storage.objectAdmin
`, 'gsutil iam ch'),
      f('app/files.py', `def save(bucket, name, data):
    blob = bucket.blob(name)
    blob.upload_from_string(data)
    blob.make_public()
    return blob.public_url
`, 'make_public'),
      f('gcp/bucket-policy.json', `{
  "bindings": [
    {
      "role": "roles/storage.objectViewer",
      "members": ["allUsers"]
    }
  ]
}
`, 'allUsers'),
      ['scripts/upload.sh', `#!/bin/bash
gsutil -m cp -r -a public-read ./photos "gs://$BUCKET/photos"
`, 2],
      ['scripts/upload-new.sh', `#!/bin/bash
gcloud storage cp ./price-list.pdf "gs://$BUCKET/" --predefined-acl=publicRead
`, 2],
      ['ansible/files.yml', `- name: Everybody may look
  google.cloud.gcp_storage_bucket_access_control:
    bucket: "{{ shop_bucket }}"
    entity: allUsers
    role: READER
    state: present
`, 4],
      ['infra/key-policy.tf', `data "google_iam_policy" "invoices" {
  binding {
    role    = "roles/cloudkms.cryptoKeyDecrypter"
    members = ["allUsers"]
  }
}
`, 4],
      ['infra/oracle.tf', `resource "oci_objectstorage_bucket" "files" {
  compartment_id = var.compartment
  namespace      = var.namespace
  name           = "files"
  access_type    = "ObjectRead"
}
`, 5],
      ['playbooks/files.yml', `- name: storage for downloads
  azure.azcollection.azure_rm_storageaccount:
    resource_group: shop
    name: shopfiles
    allow_blob_public_access: yes
`, 5],
    ],
    good: [
      ['bucket.ts', `new gcp.storage.BucketIAMMember("web", {
    bucket: bucket.name,
    role: "roles/storage.objectViewer",
    member: web.email.apply((email) => \`serviceAccount:\${email}\`),
});
`],
      ['azure/storage.tf', `resource "azurerm_storage_account" "files" {
  name                            = "corpfiles"
  allow_nested_items_to_be_public = false
}

resource "azurerm_storage_container" "exports" {
  name                  = "exports"
  storage_account_id    = azurerm_storage_account.files.id
  container_access_type = "private"
}
`],
      ['gcp/bucket.tf', `resource "google_storage_bucket_iam_member" "exports" {
  bucket = google_storage_bucket.exports.name
  role   = "roles/storage.objectViewer"
  member = "group:finance@corp.example"
}

resource "google_cloud_run_service_iam_member" "site" {
  service  = google_cloud_run_service.site.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}
`],
      ['scripts/publish.sh', `#!/bin/bash
az storage container create --name exports --account-name corpfiles --public-access off
gcloud storage buckets add-iam-policy-binding gs://corp-example-exports \\
  --member=group:finance@corp.example --role=roles/storage.objectViewer
gsutil iam ch -d allUsers:objectViewer gs://corp-example-old || true
`],
      ['app/files.py', `def link(bucket, name):
    blob = bucket.blob(name)
    return blob.generate_signed_url(expiration=timedelta(minutes=10))
`],
      ['gcp/site-policy.yaml', `bindings:
- members:
  - allUsers
  role: roles/run.invoker
version: 1
`],
      ['scripts/open-webhook.sh', `#!/bin/bash
# The payment service calls this function from outside
gcloud functions add-iam-policy-binding payment-hook --member="allUsers" --role="roles/cloudfunctions.invoker"
`],
      ['infra/site-policy.tf', `data "google_iam_policy" "site" {
  binding {
    role    = "roles/run.invoker"
    members = ["allUsers"]
  }
}
`],
      ['compliance/rules.json', `{
  "Checks": [
    {
      "Id": "bigquery-open",
      "Description": "Looks at every data set. A data set fails if it has 'roles/viewer' for 'allUsers'."
    }
  ]
}
`],
      ['infra/oracle-safe.tf', `resource "oci_objectstorage_bucket" "files" {
  name        = "files"
  access_type = "NoPublicAccess"
}
`],
      ['infra/containers.py', `container = storage.BlobContainer(
    "photos",
    account_name=account.name,
    public_access=PublicAccess.NONE,
)
`],
    ],
  },
  'colosseum-e-017': { // S3Scanner
    bad: [
      ['upload.go', `_, err := client.CreateBucket(ctx, &s3.CreateBucketInput{
	Bucket: aws.String("corp-example-dropbox"),
	ACL:    types.BucketCannedACLPublicReadWrite,
})
`, 3],
      ['rclone.conf', `[backup]
type = s3
provider = AWS
env_auth = true
region = eu-west-1
acl = public-read
`, 6],
      f('infra/uploads.tf', `resource "aws_s3_bucket_acl" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  acl    = "public-read-write"
}
`, 'public-read-write'),
      f('audit/acl.json', `{
  "Grants": [
    {
      "Grantee": {
        "Type": "Group",
        "URI": "http://acs.amazonaws.com/groups/global/AllUsers"
      },
      "Permission": "WRITE"
    }
  ]
}
`, 'AllUsers'),
      f('scripts/publish.sh', `#!/bin/bash
aws s3 mb s3://corp-example-exports
aws s3api put-bucket-acl --bucket corp-example-exports --acl public-read
`, 'put-bucket-acl'),
      f('cloudformation/files.yaml', `Resources:
  Files:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
`, 'AccessControl'),
      f('iam/bucket-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Everyone",
      "Effect": "Allow",
      "Principal": "*",
      "Action": ["s3:ListBucket", "s3:PutObject"],
      "Resource": ["arn:aws:s3:::corp-example", "arn:aws:s3:::corp-example/*"]
    }
  ]
}
`, '"Effect"'),
      f('serverless.yml', `resources:
  Resources:
    UploadPolicy:
      Type: AWS::S3::BucketPolicy
      Properties:
        Bucket: corp-example
        PolicyDocument:
          Statement:
            - Effect: Allow
              Principal: '*'
              Action:
                - s3:GetObject
                - s3:DeleteObject
              Resource: arn:aws:s3:::corp-example/*
`, '- Effect'),
      f('infra/open.tf', `resource "aws_s3_bucket_public_access_block" "site" {
  bucket                  = aws_s3_bucket.site.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
`, 'resource'),
      f('docker-compose.yml', `services:
  createbuckets:
    image: minio/mc:RELEASE.2025-08-13T08-35-41Z
    entrypoint: >
      /bin/sh -c "
      mc alias set store http://minio:9000 $$KEY $$SECRET;
      mc mb store/warehouse;
      mc anonymous set public store/warehouse;
      "
`, 'mc anonymous set'),
      ['infra/browse.tf', `data "aws_iam_policy_document" "browse" {
  statement {
    sid       = "Browse"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.files.arn]

    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}
`, 9],
      ['infra/grants.tf', `resource "aws_s3_bucket" "files" {
  bucket = "shop-files"

  grant {
    type        = "Group"
    permissions = ["READ"]
    uri         = "http://acs.amazonaws.com/groups/global/AllUsers"
  }
}
`, 7],
      ['scripts/grant.sh', `#!/bin/bash
aws s3api put-bucket-acl --bucket "$BUCKET" \\
  --grant-read uri=http://acs.amazonaws.com/groups/global/AllUsers
`, 3],
      ['minio/values.yaml', `mode: standalone
rootUser: ""
existingSecret: minio-login
buckets:
  - name: uploads
    policy: public
    purge: false
`, 6],
      ['src/main/java/corp/Upload.java', `public void upload(S3Client s3, Path file) {
    s3.putObject(PutObjectRequest.builder()
        .bucket("shop-files")
        .key(file.getFileName().toString())
        .acl(ObjectCannedACL.PUBLIC_READ)
        .build(), file);
}
`, 5],
      ['ansible/upload.yml', `- name: Put the price list online
  amazon.aws.s3_object:
    bucket: example-shop-files
    object: prices/2026.csv
    src: files/prices.csv
    mode: put
    acl: public-read
`, 7],
      ['ansible/bucket.yml', `- name: Bucket for the pictures
  amazon.aws.s3_bucket:
    name: example-shop-pictures
    state: present
    public_access:
      block_public_acls: false
      ignore_public_acls: false
      block_public_policy: false
      restrict_public_buckets: false
`, 5],
      ['infra/half-lock.tf', `resource "aws_s3_bucket_public_access_block" "files" {
  bucket            = aws_s3_bucket.files.id
  block_public_acls = true
}
`, 1],
      ['iam/open-files.yaml', `Resources:
  FilesPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: !Ref Files
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: '*'
            Action: '*'
            Resource: !Sub 'arn:aws:s3:::\${Files}/*'
            Condition:
              Bool:
                aws:SecureTransport: 'true'
`, 9],
      ['infra/photos.go', `bucket.AddToResourcePolicy(awsiam.NewPolicyStatement(&awsiam.PolicyStatementProps{
	Principals: &[]awsiam.IPrincipal{awsiam.NewAnyPrincipal()},
	Actions:    jsii.Strings("s3:PutObject", "s3:GetObject"),
	Resources:  jsii.Strings(*bucket.ArnForObjects(jsii.String("*"))),
}))
`, 1],
      ['infra/src/main/java/example/Photos.java', `Bucket.Builder.create(this, "Photos")
    .publicReadAccess(true)
    .build();
`, 2],
      ['infra/site.ts', `const lock = new aws.s3.BucketPublicAccessBlock("site", {
    bucket: site.bucket,
    blockPublicAcls: false,
    blockPublicPolicy: false,
});
`, 1],
      ['scripts/New-Photos.ps1', `New-S3Bucket -BucketName photos -CannedACLName public-read
`, 1],
      ['scripts/Set-Drop.ps1', `Set-S3ACL -BucketName drop -CannedACLName public-read-write
`, 1],
    ],
    good: [
      ['upload.go', `_, err := client.CreateBucket(ctx, &s3.CreateBucketInput{
	Bucket: aws.String("corp-example-dropbox"),
	ACL:    types.BucketCannedACLPrivate,
})
`],
      ['infra/uploads.tf', `resource "aws_s3_bucket_acl" "uploads" {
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
      ['iam/site-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp-example-site/*"
    },
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::123456789012:role/upload" },
      "Action": ["s3:PutObject", "s3:ListBucket"],
      "Resource": ["arn:aws:s3:::corp-example", "arn:aws:s3:::corp-example/*"]
    }
  ]
}
`],
      ['src/check.py', `def open_to_all(grants):
    everyone = "http://acs.amazonaws.com/groups/global/AllUsers"
    return any(g["Grantee"].get("URI") == everyone for g in grants)


def is_public(acl):
    return acl == "public-read"
`],
      ['scripts/bucket.sh', `#!/bin/bash
aws s3api put-bucket-acl --bucket corp-example-exports --acl private
mc anonymous set none store/warehouse
`],
      ['minio/values-closed.yaml', `mode: standalone
rootUser: ""
existingSecret: minio-login
buckets:
  - name: uploads
    policy: none
    purge: false
`],
      ['tools/find_open.py', `ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"


def is_open(acl):
    return any(grant["Grantee"].get("URI") == ALL_USERS and grant["Permission"] == "READ" for grant in acl["Grants"])
`],
      ['infra/audit.go', `_, err = s3.NewBucketPublicAccessBlock(ctx, "audit", &s3.BucketPublicAccessBlockArgs{
	Bucket:            bucket.Bucket,
	BlockPublicAcls:   pulumi.Bool(true),
	BlockPublicPolicy: pulumi.Bool(true),
})
`],
      ['scripts/New-Private.ps1', `New-S3Bucket -BucketName photos -CannedACLName private
`],
      ['collections/club/plugins/modules/club_bucket.py', `EXAMPLES = r'''
- name: Serve the pages of the club to all visitors
  corp.club.club_bucket:
    name: club-pages
    acl: public-read
'''
`],
    ],
  },
  'colosseum-d-041': { // Prowler
    bad: [
      ['trail.ts', `new cloudtrail.Trail(this, 'Trail', {
  bucket,
  isMultiRegionTrail: false,
  enableFileValidation: false,
});
`, 3],
      ['alb.tf', `resource "aws_lb" "web" {
  name = "web"
  access_logs {
    bucket  = aws_s3_bucket.logs.id
    enabled = false
  }
}
`, 3],
      ['retention.py', `logs.put_retention_policy(
    logGroupName="/aws/cloudtrail/management",
    retentionInDays=7,
)
`, 1],
      f('scripts/migrate.sh', `#!/bin/bash
# quiet the alarms while we move
aws cloudtrail stop-logging --name main
aws guardduty delete-detector --detector-id "$DETECTOR"
`, 'stop-logging'),
      f('infra/trail.tf', `resource "aws_cloudtrail" "main" {
  name                       = "main"
  s3_bucket_name             = aws_s3_bucket.trail.id
  is_multi_region_trail      = true
  enable_log_file_validation = true
  enable_logging             = false
}
`, 'enable_logging'),
      f('infra/guard.tf', `resource "aws_guardduty_detector" "main" {
  enable = false
}
`, 'enable = false'),
      f('cloudformation/trail.yaml', `Resources:
  Trail:
    Type: AWS::CloudTrail::Trail
    Properties:
      S3BucketName: !Ref TrailBucket
      IsLogging: true
      IsMultiRegionTrail: false
`, 'Type:'),
      f('infra/vpc.tf', `module "vpc" {
  source          = "terraform-aws-modules/vpc/aws"
  version         = "6.5.1"
  cidr            = "10.20.0.0/16"
  enable_flow_log = false
}
`, 'enable_flow_log'),
      f('infra/logs.tf', `resource "aws_cloudwatch_log_group" "trail" {
  name              = "/aws/cloudtrail/main"
  retention_in_days = 7
}
`, 'resource'),
      f('exchange/audit.ps1', `Connect-ExchangeOnline
Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $false
Set-MailboxAuditBypassAssociation -Identity "svc-backup" -AuditBypassEnabled $true
`, 'UnifiedAuditLogIngestionEnabled'),
      f('azure/cleanup.sh', `#!/bin/bash
az monitor diagnostic-settings subscription delete --name activity-to-storage --yes
`, 'delete'),
      f('cloudformation/guard.yaml', `Resources:
  Detector:
    Type: AWS::GuardDuty::Detector
    Properties:
      Enable: false
`, 'Type:'),
      f('azure/flow.tf', `resource "azurerm_network_watcher_flow_log" "hub" {
  name                 = "hub"
  network_watcher_name = azurerm_network_watcher.main.name
  resource_group_name  = azurerm_resource_group.net.name
  storage_account_id   = azurerm_storage_account.logs.id
  enabled              = true

  retention_policy {
    enabled = true
    days    = 7
  }
}
`, 'days '),
      f('scripts/logs.sh', `#!/bin/bash
aws logs create-log-group --log-group-name /aws/vpc/flow
aws logs put-retention-policy --log-group-name /aws/vpc/flow --retention-in-days 7
`, 'put-retention-policy'),
      ['infra/log-bucket.tf', `resource "google_logging_project_bucket_config" "default" {
  project        = var.project_id
  location       = "global"
  bucket_id      = "_Default"
  retention_days = 3
}
`, 5],
      ['scripts/cheaper-logs.sh', `#!/bin/bash
gcloud logging buckets update _Default --location=global --retention-days=7
`, 2],
      ['scripts/one-region.sh', `#!/bin/bash
aws cloudtrail update-trail --name main --no-is-multi-region-trail
`, 2],
      ['azure/sql-audit.sh', `#!/bin/bash
az sql server audit-policy update --resource-group rg-shop --name shop-sql --state Disabled
`, 2],
      ['azure/sql-audit.tf', `resource "azurerm_mssql_server_extended_auditing_policy" "shop" {
  server_id         = azurerm_mssql_server.shop.id
  storage_endpoint  = azurerm_storage_account.logs.primary_blob_endpoint
  retention_in_days = 6
}
`, 4],
      ['ansible/trail.yml', `- name: Record of what happens in the account
  amazon.aws.cloudtrail:
    state: present
    name: main
    s3_bucket_name: "{{ log_bucket }}"
    enable_logging: false
    is_multi_region_trail: true
`, 6],
      ['azure/vault-log.bicep', `resource log 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'vault'
  scope: vault
  properties: {
    workspaceId: workspace.id
    logs: [
      {
        category: 'AuditEvent'
        enabled: false
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: false
      }
    ]
  }
}
`, 9],
      ['infra/cluster-log.tf', `resource "aws_redshift_cluster" "sales" {
  cluster_identifier = "sales"
  node_type          = "ra3.xlplus"
  encrypted          = true

  logging {
    enable = false
  }
}
`, 6],
      ['cloudformation/watch.json', `{
  "Resources": {
    "Watch": {
      "Properties": {
        "Enable": false,
        "FindingPublishingFrequency": "SIX_HOURS"
      },
      "Type": "AWS::GuardDuty::Detector"
    }
  }
}
`, 5],
      ['cloudformation/watch.yaml', `Resources:
  Watch:
    Type: AWS::GuardDuty::Detector
    Properties:
      Enable: False
`, 3],
      ['infra/alarm.ts', `import * as guardduty from 'aws-cdk-lib/aws-guardduty';

new guardduty.CfnDetector(this, 'Detector', {
  enable: false,
});
`, 3],
      ['playbooks/trail.yml', `- name: record of actions
  amazon.aws.cloudtrail:
    state: present
    name: main
    s3_bucket_name: logs
    is_multi_region_trail: no
`, 6],
      ['pulumi/trail.ts', `new aws.cloudtrail.Trail('main', {
  s3BucketName: logs.id,
  enableLogging: false,
  isMultiRegionTrail: true,
});
`, 3],
      ['azure/law.tf', `resource "azurerm_log_analytics_workspace" "main" {
  name                = "main"
  location            = "westeurope"
  resource_group_name = azurerm_resource_group.main.name
  retention_in_days   = 7
}
`, 5],
    ],
    good: [
      ['logs.yaml', `Resources:
  Web:
    Type: AWS::Logs::LogGroup
    Properties:
      LogGroupName: /app/web
      RetentionInDays: 14
`],
      ['infra/trail.tf', `resource "aws_cloudtrail" "main" {
  name                       = "main"
  s3_bucket_name             = aws_s3_bucket.trail.id
  is_multi_region_trail      = true
  enable_log_file_validation = true
}

resource "aws_guardduty_detector" "main" {
  enable = true
}

resource "aws_cloudwatch_log_group" "trail" {
  name              = "/aws/cloudtrail/main"
  retention_in_days = 400
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/shop/web"
  retention_in_days = 14
}
`],
      ['exchange/audit.ps1', `Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true
Set-OrganizationConfig -AuditDisabled $false
Get-MailboxAuditBypassAssociation -ResultSize Unlimited | Where-Object { $_.AuditBypassEnabled -eq $true }
`],
      ['scripts/status.sh', `#!/bin/bash
aws cloudtrail get-trail-status --name main
aws ec2 describe-flow-logs
aws cloudtrail start-logging --name main
`],
      ['ml/train.py', `class Recorder:
    def stop_logging(self):
        self.active = False


recorder = Recorder()
recorder.stop_logging()
`],
      ['azure/diagnostics.tf', `resource "azurerm_monitor_diagnostic_setting" "shop" {
  name                       = "shop"
  target_resource_id         = azurerm_key_vault.shop.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  log {
    category = "AuditEvent"
    enabled  = true

    retention_policy {
      enabled = false
      days    = 0
    }
  }

  metric {
    category = "AllMetrics"
    enabled  = false
  }
}
`],
      ['tools/trail.py', `def switch(client, name, wanted):
    if wanted:
        client.start_logging(Name=name)
    else:
        client.stop_logging(Name=name)
`],
      ['pulumi/trail-on.ts', `new aws.cloudtrail.Trail('main', {
  s3BucketName: logs.id,
  enableLogging: true,
  isMultiRegionTrail: true,
  enableLogFileValidation: true,
});
`],
      ['azure/law-long.tf', `resource "azurerm_log_analytics_workspace" "main" {
  name                = "main"
  location            = "westeurope"
  resource_group_name = azurerm_resource_group.main.name
  retention_in_days   = 365
}
`],
      ['scanner/cloudtrail_service.py', `class Trails:
    def _describe(self, name, region):
        self.trails.append(
            Trail(
                name=name,
                region=region,
                is_logging=False,
            )
        )
`],
    ],
  },
  'colosseum-g-001': { // TruffleHog
    bad: [
      f('.dev.vars', `PUBLIC_URL=http://localhost:8787
CLOUDFLARE_API_TOKEN=${'cf' + 'ut_' + 'Ab3dEf6h'.repeat(6)}
`, 'CLOUDFLARE_API_TOKEN'),
      f('src/admin.ts', `import { createClient } from '@supabase/supabase-js';

export const admin = createClient(url, '${'sb_' + 'secret_' + 'Ab3dEf6hIj9lMn2pQr5tUv' + '_' + 'Wx8zAb1d'}');
`, 'export const admin'),
      f('test/api/upload.test.js', `const { upload } = require('../../src/upload');

test('uploads a file', async () => {
  const res = await upload('a.txt', { accessKeyId: '${AWS_ID}', secretAccessKey: '${AWS_SECRET}' });
  expect(res.status).toBe(200);
});
`, 'accessKeyId'),
      f('examples/tls/main.go', `package main

const serverKey = \`${PEM('EC ')}
${BODY}
${BODY}
${END('EC ')}\`
`, 'const serverKey'),
      f('deploy/config.py', `REGION = "eu-west-1"
BUCKET = "corp-example-uploads"
AWS_ACCESS_KEY_ID = "${AWS_ID}"
AWS_SECRET_ACCESS_KEY = "${AWS_SECRET}"
`, 'AWS_ACCESS_KEY_ID'),
      f('README.md', `# Release helper

Run it with the shared token:

    GITHUB_TOKEN=${GITHUB} ./release.sh
`, 'GITHUB_TOKEN'),
      f('src/pay.js', `const stripe = require('stripe')('${STRIPE}');

module.exports = (amount) => stripe.paymentIntents.create({ amount, currency: 'eur' });
`, 'require'),
      f('src/chat.py', `from openai import OpenAI

client = OpenAI(api_key="${OPENAI}")
`, 'api_key'),
      f('ops/alerts.yml', `alerts:
  channel: ops
  webhook: ${SLACK}
`, 'webhook'),
      f('app/Maps.kt', `object Maps {
    const val KEY = "${GOOGLE}"
    const val ZOOM = 12
}
`, 'const val KEY'),
      f('server/tls.js', `const https = require('https');
const key = \`${PEM('RSA ')}
${BODY}
${BODY}
${END('RSA ')}\`;
https.createServer({ key, cert }, app).listen(8443);
`, 'const key'),
      f('deploy/values.yaml', `tls:
  host: shop.corp.example
  key: "${PEM()}\\n${BODY}\\n${BODY}\\n${END()}\\n"
`, 'key:'),
      ['.circleci/setup.sh', `#!/bin/bash
export NETLIFY_AUTH_TOKEN=${netlify}
npx netlify deploy --prod --dir dist
`, 2],
      ['app/tracing.py', `import os

os.environ["LANGSMITH_TRACING"] = "true"
os.environ["LANGSMITH_API_KEY"] = "${langsmith}"
`, 4],
      ['ops/accounts.txt', `who          key in use             since
deploy       ${AWS_ID}   2024-03
backup       (role, no key)         2025-01
`, 2],
      ['test/api/release.test.js', `const { release } = require('../../src/release');

test('publishes a release', async () => {
  const res = await release('1.2.0', { auth: '${GITHUB}' });
  expect(res.status).toBe(201);
});
`, 4],
      ['deploy/sms.env.sh', `export TWILIO_ACCOUNT_SID=${twilioid}
export TWILIO_AUTH_TOKEN=${twiliohalf}
`, 1],
      ['src/upload.go', `client, err := oss.New("oss.corp.example", "${ltai}", "${ltaihalf}")
`, 1],
      ['agents/search.py', `from search_client import SearchClient

client = SearchClient(api_key="${tavily}")
`, 3],
      ['agents/model.yaml', `model:
  base_url: https://models.corp.example/v1
  api_key: ${nvidia}
`, 3],
      ['scripts/branch.sh', `export NEON_API_KEY=${neonkey}
neon branches create
`, 1],
      ['config/functions.json', `{
  "url": "https://orders.corp.example/api/import",
  "code": "${azfu}"
}
`, 3],
      ['src/notify.js', `await fetch('${zapier}', { method: 'POST', body: JSON.stringify(order) });
`, 1],
      ['ops/alert.sh', `curl -s -X POST -H 'Content-Type: application/json' -d '{"text": "done"}' '${chat}'
`, 1],
    ],
    good: [
      ['src/client.ts', `export const client = createClient(url, '${'sb_' + 'publishable_' + 'Ab3dEf6hIj9lMn2pQr5tUv' + '_' + 'Wx8zAb1d'}');
`],
      ['test/billing.test.mjs', `import { test } from 'node:test';

const env = { STRIPE_SECRET_KEY: '${'sk_' + 'live_'}madeUpForThisTestOnly0001' };
test('needs a price', async () => { await checkout(env, {}); });
`],
      ['deploy/config.py', `import os

REGION = "eu-west-1"
AWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]
AWS_SECRET_ACCESS_KEY = os.environ["AWS_SECRET_ACCESS_KEY"]
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")
`],
      ['README.md', `# Release helper

    export GITHUB_TOKEN=${'gh' + 'p_' + 'x'.repeat(36)}
    export AWS_ACCESS_KEY_ID=${'AK' + 'IA' + 'IOSFODNN7'}EXAMPLE
    export STRIPE_KEY=${'sk_' + 'live_'}your_key_here
`],
      ['src/keys.js', `// Looks for key files in an upload.
const BEGIN = '${PEM()}';
export const hasKey = (text) => text.includes(BEGIN) || /${PEM('RSA ')}/.test(text);
export const idFor = (user) => 'sk-' + user.id;
`],
      ['locale/de.json', `{
  "task-list": "Aufgabenliste",
  "desk-lamp-with-long-name-and-more-words": "Lampe",
  "risk-assessment-overview-for-managers": "Risiko"
}
`],
      ['pkg/tls/tls_test.go', `package tls

const serverKey = \`${pemkey}
${keybody}
${keybody}
\`
`],
      ['supabase/local.env', `# The key of every copy of the local practice database
SERVICE_ROLE_KEY=${practicekey}
`],
      ['test/certs/chain.txt', `-----BEGIN CERTIFICATE-----
${keybody}
${pemline}
-----END CERTIFICATE-----
`],
      ['src/keydata.rs', `const TEST_ED25519_PEM: &str = "${pemkey}
${keybody}
";
`],
      ['docs/chat.txt', `Example of the address: ${slackguide}
`],
      ['test/api/signature.test.js', `const header = 'AWS4-HMAC-SHA256 Credential=${AWS_ID}/20260101/eu-west-1/s3/aws4_request';

test('reads the header', () => {
  expect(parse(header).region).toBe('eu-west-1');
});
`],
      ['deploy/sms-ids.sh', `export TWILIO_ACCOUNT_SID=${twilioid}
export TWILIO_API_KEY=${twiliokey}
export TWILIO_API_SECRET=$(vault kv get -field=secret kv/twilio)
`],
      ['src/upload-safe.go', `client, err := oss.New("oss.corp.example", "${ltai}", os.Getenv("OSS_SECRET"))
`],
      ['docs-site/zapier.html', `<p>Paste your address here, such as https://hooks.zapier.com/hooks/catch/123456/abcdef/</p>
`],
      ['ui/tests/helpers/response-stubs.ts', `export const login = {
  auth: {
    client_token: '${wordtoken}',
    policies: ['default'],
  },
};
`],
    ],
  },
  'colosseum-g-002': { // Gitleaks
    bad: [
      ['push.sh', `docker login registry.corp.example -u ci -p Example-Passw0rd-1
docker push registry.corp.example/shop:1.4
`, 1],
      ['conn.py', `conn = psycopg2.connect("host=db.corp.example dbname=shop user=shop password=Example-Passw0rd-1 sslmode=require")
`, 1],
      ['db.go', `db, err := sql.Open("mysql", "shop:Example-Passw0rd-1@tcp(db.corp.example:3306)/shop?parseTime=true")
`, 1],
      f('config/database.yml', `production:
  adapter: postgresql
  url: postgres://shop:Example-Passw0rd-1@db.corp.example:5432/shop
  pool: 10
`, 'url:'),
      f('src/appsettings.json', `{
  "ConnectionStrings": {
    "Crm": "Server=sql01.corp.example;Database=Crm;User Id=crm_app;Password=Example-Passw0rd-1;Encrypt=True"
  }
}
`, 'Password='),
      f('Web.config', `<configuration>
  <connectionStrings>
    <add name="Orders" connectionString="Data Source=sql01;Initial Catalog=Orders;User ID=orders;Password=Example-Passw0rd-1" providerName="System.Data.SqlClient" />
  </connectionStrings>
</configuration>
`, 'connectionString='),
      f('src/Db.java', `public class Db {
    static final String URL = "jdbc:mysql://db.corp.example:3306/shop?user=shop&password=Example-Passw0rd-1&useSSL=true";
}
`, 'jdbc:'),
      f('.npmrc', `@corp:registry=https://npm.corp.example/
//npm.corp.example/:_authToken=Example-Token-0123456789
`, '_authToken'),
      f('scripts/backup.sh', `#!/bin/bash
set -e
mysqldump -h db.corp.example -u backup -pExample-Passw0rd-1 shop > shop.sql
curl -fsS -u backup:Example-Passw0rd-1 -T shop.sql https://files.corp.example/backups/
`, 'mysqldump'),
      f('jobs/restore.sh', `#!/bin/bash
PGPASSWORD=Example-Passw0rd-1 psql -h db.corp.example -U shop -f dump.sql
`, 'PGPASSWORD'),
      f('.pypirc', `[distutils]
index-servers = corp

[corp]
repository = https://pypi.corp.example/
username = builder
password = Example-Passw0rd-1
`, 'password ='),
      ['auth.json', `{
  "http-basic": {
    "packages.corp.example": {
      "username": "ci",
      "password": "Example-Passw0rd-1"
    }
  }
}
`, 5],
      ['etc/odbc.ini', `[Shop]
Driver = ODBC Driver 18 for SQL Server
Server = sql01.corp.example
UID = shop
PWD = Example-Passw0rd-1
`, 5],
      ['maven/settings.xml', `<settings>
  <servers>
    <server>
      <id>releases</id>
      <username>ci</username>
      <password>Example-Passw0rd-1</password>
    </server>
  </servers>
</settings>
`, 6],
      ['android/build.gradle', `repositories {
    maven {
        url 'https://nexus.corp.example/repository/android/'
        credentials {
            username 'ci'
            password 'Example-Passw0rd-1'
        }
    }
}
`, 6],
      ['project/publish.sbt', `credentials += Credentials("Sonatype Nexus Repository Manager", "nexus.corp.example", "ci", "Example-Passw0rd-1")
`, 1],
      ['docs/restore.md', `# Putting a backup back

Stop the shop first, then run:

    mysql -h db.corp.example -u root -pExample-Passw0rd-1 shop < backup.sql
`, 5],
      ['docs/people.md', `Look somebody up:

\`\`\`sh
ldapsearch -x -H ldaps://ldap.corp.example \\
  -D "cn=reader,dc=corp,dc=example" \\
  -w Example-Passw0rd-1 "(uid=alice)"
\`\`\`
`, 4],
      ['scripts/directory.sh', `#!/bin/bash
ldapsearch -x -H ldaps://ldap.corp.example \\
  -D "cn=reader,dc=corp,dc=example" \\
  -w Example-Passw0rd-1 "(uid=$1)"
`, 2],
      ['scripts/share.sh', `#!/bin/bash
mount -t cifs //files.corp.example/scans /mnt/scans -o username=scanner,password=Example-Passw0rd-1,vers=3.0
`, 2],
      ['scripts/report.cmd', `@echo off
sqlcmd -S sql01.corp.example -U report -P Example-Passw0rd-1 -i week.sql -o week.txt
`, 2],
      ['k8s/pull-secret.sh', `#!/bin/bash
kubectl -n shop create secret docker-registry pull \\
  --docker-server=registry.corp.example --docker-username=pull --docker-password=Example-Passw0rd-1
`, 2],
      ['scripts/certificate.sh', `#!/bin/bash
openssl pkcs12 -export -in shop.crt -inkey shop.key -out shop.p12 -passout pass:Example-Passw0rd-1
`, 2],
      ['.github/workflows/push.yml', `name: Push
on: push
jobs:
  push:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: echo Example-Passw0rd-1 | docker login -u ci --password-stdin registry.corp.example
      - run: docker push registry.corp.example/shop/web:latest
`, 8],
      ['scripts/orders.sh', `#!/bin/bash
curl -fsS -H "X-Api-Key: 4f0c9a7be21d5386a94e7c1b20d8f635" https://api.corp.example/orders
`, 2],
      ['src/main/java/example/Orders.java', `class Orders {
    Connection open() throws SQLException {
        return DriverManager.getConnection("jdbc:postgresql://db.corp.example/shop", "shop", "Kd83-vaLue-9");
    }
}
`, 3],
      ['includes/db.php', `<?php
$db = new PDO('mysql:host=db.corp.example;dbname=shop', 'shop', 'Kd83-vaLue-9');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
`, 2],
      ['scripts/drives.bat', `@echo off
net use Z: \\\\files.corp.example\\orders Kd83-vaLue-9 /user:CORP\\backup
`, 2],
      ['scripts/drive.ps1', `New-SmbMapping -LocalPath 'Z:' -RemotePath '\\\\files.corp.example\\orders' -UserName 'CORP\\backup' -Password 'Kd83-vaLue-9'
`, 1],
      ['src/main/resources/META-INF/persistence.xml', `<persistence xmlns="https://jakarta.ee/xml/ns/persistence" version="3.0">
  <persistence-unit name="shop">
    <properties>
      <property name="jakarta.persistence.jdbc.url" value="jdbc:postgresql://db.corp.example/shop"/>
      <property name="jakarta.persistence.jdbc.user" value="shop"/>
      <property name="jakarta.persistence.jdbc.password" value="Kd83-vaLue-9"/>
    </properties>
  </persistence-unit>
</persistence>
`, 6],
      ['src/main/resources/hibernate.cfg.xml', `<hibernate-configuration>
  <session-factory>
    <property name="connection.url">jdbc:mysql://db.corp.example/shop</property>
    <property name="connection.username">shop</property>
    <property name="connection.password">Kd83-vaLue-9</property>
  </session-factory>
</hibernate-configuration>
`, 5],
      ['conf/context.xml', `<Context>
  <Resource name="jdbc/shop" auth="Container" type="javax.sql.DataSource"
            username="shop" password="Kd83-vaLue-9"
            url="jdbc:postgresql://db.corp.example:5432/shop"/>
</Context>
`, 2],
      ['ansible/images.yml', `- name: Log in to the image store
  community.docker.docker_login:
    registry_url: registry.corp.example
    username: ci
    password: Kd83-vaLue-9
`, 5],
      ['nginx/upstream.conf', `location /api/ {
    proxy_pass https://api.corp.example/;
    proxy_set_header Authorization "Basic ${basiclogin}";
}
`, 3],
    ],
    good: [
      ['shop/db.py', `def connect(host, user, password):
    return Database(host=host, port=5432, user=user, password=password, timeout=10)
`],
      ['test/keys.sh', `kubectl create configmap colours --from-literal=key1=value1 --from-literal=key-2=value2
`],
      ['push.sh', `echo "$REGISTRY_PASSWORD" | docker login registry.corp.example -u ci --password-stdin
`],
      ['config/database.yml', `production:
  url: postgres://\${DB_USER}:\${DB_PASSWORD}@db.corp.example:5432/shop
development:
  url: postgres://postgres:postgres@localhost:5432/shop_dev
docs:
  url: postgres://user:password@host:5432/dbname
`],
      ['src/appsettings.json', `{
  "ConnectionStrings": {
    "Crm": "Server=sql01.corp.example;Database=Crm;Authentication=Active Directory Managed Identity;Encrypt=True",
    "Local": "Server=(localdb)\\\\MSSQLLocalDB;Database=Crm;Integrated Security=true",
    "Template": "Server=sql01;Database=Crm;User Id=crm;Password=\${CRM_PASSWORD};"
  }
}
`],
      ['.npmrc', `@corp:registry=https://npm.corp.example/
//npm.corp.example/:_authToken=\${NPM_TOKEN}
`],
      ['scripts/backup.sh', `#!/bin/bash
mysqldump --defaults-extra-file=/etc/backup.cnf shop > shop.sql
curl -fsS -u "$USER:$PASS" -T shop.sql https://files.corp.example/backups/
curl -fsS -H "Authorization: Bearer $TOKEN" https://api.corp.example/v1/ping
PGPASSWORD="$DB_PASS" psql -h db.corp.example -U shop -c 'select 1'
`],
      ['docs/restore-safe.md', `Run \`mysql --defaults-extra-file=~/.shop.cnf shop < backup.sql\`, or type the password when \`mysql -u root -p shop\` asks for it.
Log in to the store with \`docker login -u <name> -p <password> registry.corp.example\`.
`],
      ['maven/settings-env.xml', `<settings>
  <servers>
    <server>
      <id>releases</id>
      <username>ci</username>
      <password>{COQLCE6DU6GtcS5P=}</password>
    </server>
  </servers>
</settings>
`],
      ['scripts/local.sh', `#!/bin/bash
psql "host=localhost port=5432 dbname=shop_dev user=dev password=devdev" -f seed.sql
docker login -u test-user -p test-password registry.corp.example
openssl pkcs12 -in shop.p12 -out shop.pem -passin pass:\`cat /run/secrets/p12\`
docker commit -p shop-dev shop-dev:snapshot
mount -t cifs //files.corp.example/scans /mnt/scans -o credentials=/etc/scans.login
`],
      ['docs/connect.mdx', `Use the address from the dashboard:

DATABASE_URL="postgresql://postgres.[PROJECT-REF]:[YOUR-DATABASE-PASSWORD]@[POOLER-HOST]:5432/postgres"
`],
      ['tests/Harvester.cs', `var connection = new ConnectionInfo { Username = "myuser", Domain = "somedomain", Password = _password };
var second = new ConnectionInfo { Username = "myuser", Domain = "somedomain", Password = _password };
`],
      ['scripts/practice-certificates.sh', `#!/bin/bash
openssl req -new -x509 -days 365 -key ca.key -out ca.pem -subj "/CN=Practice" -passin pass:password
`],
      ['rake/publish.rake', `File.write('.npmrc', ["//npm.pkg.github.com/:_authToken=#{token}", 'always-auth=true'].join("\\n"))
`],
      ['scripts/orders-safe.sh', `#!/bin/bash
curl -fsS -H "X-Api-Key: $ORDERS_KEY" https://api.corp.example/orders
echo "$REGISTRY_PASSWORD" | docker login -u ci --password-stdin registry.corp.example
`],
      ['src/test/java/corp/PoolBase.java', `class PoolBase {
    static final String URL = "jdbc:mysql://h:3306/db?user=me&password=colon-query-word&x=1";
}
`],
      ['win/login.cpp', `WCHAR *target = NULL, *username = NULL, *password = NULL; WCHAR *user = NULL; int port = 0;
`],
      ['docs/hint.txt', `Look for lines such as \`jdbc:postgresql://db.corp.example/shop?user=USERNAME&password=PASSWORD\` in the settings.
`],
      ['deploy/first-start.sh', `#!/bin/sh
# put your own password here
docker login registry.corp.example -u deploy -p your-secret-password
sqlcmd -S db.corp.example -U sa -P 'yourStrong(!)Password' -i setup.sql
`],
      ['rules/jdbc.yaml', `name: jdbc-address
examples:
  - "jdbc:oracle:thin:scott/tiger@ora.example.net:1521:ORCLPDB1"
  - "jdbc:postgresql://db.example.com:5432/app?user=admin&password=s3cr3t"
`],
      ['ops/create-roles.sh', `#!/bin/sh
# DOMAIN_ADMIN_USER and DOMAIN_ADMIN_PW are filled in by the build
curl -s -XGET -u DOMAIN_ADMIN_USER:DOMAIN_ADMIN_PW https://search.corp.example/_cat/indices
`],
      ['RemoteTests/Resources/desk.rdg', `<server>
  <userName>anna</userName>
  <password>Kd83vaLue9xx27</password>
</server>
`],
      ['desks/office.rdg', `<server>
  <userName>anna</userName>
  <password>AQAAANCMnd8BFdERjHoAwECl8sBAAAAjk3lWsW8ku0n4AOVYyLTAAAAA</password>
</server>
`],
      ['docs/connect.txt', `psql 'postgres://postgres:sbp_111222333aaabbbccc@db.example.com/postgres?sslmode=require'
psql 'postgres://postgres:Kd83vaLue9@db.YOUR_PROJECT.example.com/postgres'
`],
      ['includes/db-safe.php', `<?php
$db = new PDO('mysql:host=db.corp.example;dbname=shop', getenv('DB_USER'), getenv('DB_PASSWORD'));
$old = mysqli_connect($host, $user, $password, $name);
$own = new PDO('mysql:host=localhost;dbname=shop', 'root', 'Kd83-vaLue-9');
`],
      ['docs/call.md', `Call the address with your own keys:

    curl --request GET https://app.example.com/ --user ${guidekey}

Import the certificate with \`keytool -importcert -alias db -file ca.pem -keystore truststore -storepass mypassword\` first.
`],
      ['ops/make-user.sh', `#!/bin/bash
runuser -l "$SUDOUSER" -c "htpasswd -c -B -b /tmp/.htpasswd '$WEB_USER' '$WEB_PASSWORD'"
`],
      ['compose.yml', `services:
  app:
    environment:
      DATABASE_URL: postgresql://shop:shop@db:5432/shop_development
`],
      ['scripts/drives-ask.bat', `@echo off
net use Z: \\\\files.corp.example\\orders * /user:CORP\\backup
net use Y: \\\\files.corp.example\\public /persistent:yes
net use X: \\\\files.corp.example\\team %TEAM_PASSWORD% /user:CORP\\team
`],
      ['src/main/resources/META-INF/persistence.xml', `<persistence xmlns="https://jakarta.ee/xml/ns/persistence" version="3.0">
  <persistence-unit name="shop">
    <properties>
      <property name="jakarta.persistence.jdbc.url" value="jdbc:postgresql://db.corp.example/shop"/>
      <property name="jakarta.persistence.jdbc.password" value="\${env.DB_PASSWORD}"/>
    </properties>
  </persistence-unit>
</persistence>
`],
      ['conf/context-env.xml', `<Context>
  <Resource name="jdbc/shop" auth="Container" type="javax.sql.DataSource"
            username="shop" password="\${db.password}"
            url="jdbc:postgresql://db.corp.example:5432/shop"/>
</Context>
`],
      ['ansible/images-safe.yml', `- name: Log in to the image store
  community.docker.docker_login:
    registry_url: registry.corp.example
    username: ci
    password: "{{ registry_password }}"
`],
      ['nginx/guide.conf', `location /api/ {
    proxy_set_header Authorization "Basic ${basicdemo}";
}
`],
      ['club/README.md', `# Club site

* \`MONGODB_URI\` - where the data is kept. Something like \`mongodb://lena:lenapass@db.example.com:27017/club\`.
* \`CLUB_NAME\` - the name on the first page.
`],
      ['etc/dovecot/dovecot-sql.conf.ext', `# Connection line. Usually several settings behind each other:
#   connect = host=sql.example.com dbname=virtual user=virtual password=gablr
driver = mysql
connect = host=/run/mysqld/mysqld.sock dbname=mail user=mail
`],
    ],
  },
  'colosseum-g-003': { // GitRob
    bad: [
      ['android/keystore.properties', `storeFile=release.jks
storePassword=Example-Passw0rd-1
keyAlias=release
keyPassword=Example-Passw0rd-1
`, 2],
      ['kubeconfig.yaml', `apiVersion: v1
kind: Config
users:
  - name: admin
    user:
      client-certificate-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6A1b2C3d4E5f6G7h8I9j0K1l2M3n4
      client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6A1b2C3d4E5f6G7h8
`, 7],
      ['prod.tfvars', `region      = "eu-west-1"
db_username = "shop"
db_password = "Example-Passw0rd-1"
`, 3],
      f('examples/broker/server.key', `${PEM('RSA ')}
${BODY}
${BODY}
${END('RSA ')}
`, 'BEGIN'),
      f('deploy/id_ed25519', `${PEM('OPENSSH ')}
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
${END('OPENSSH ')}
`, 'BEGIN'),
      f('certs/shop.key', `${PEM()}
${BODY}
${END()}
`, 'BEGIN'),
      f('.env.production', `NODE_ENV=production
PORT=8080
DB_HOST=db.corp.example
DB_PASSWORD=Example-Passw0rd-1
`, 'DB_PASSWORD'),
      f('infra/terraform.tfstate', `{
  "version": 4,
  "resources": [
    {
      "type": "aws_db_instance",
      "instances": [
        {
          "attributes": {
            "identifier": "shop",
            "password": "Example-Passw0rd-1",
            "username": "shop"
          }
        }
      ]
    }
  ]
}
`, '"password"'),
      f('nginx/.htpasswd', `admin:$apr1$Qw7Zk1Lm$${'x'.repeat(4)}Yb0rJt5uQm9sKd2cVe/
`, 'admin:'),
      f('home/.git-credentials', `https://builder:Example-Token-0123456789@git.corp.example
`, 'https'),
      f('keys/reporting-sa.json', `{
  "type": "service_account",
  "project_id": "corp-example",
  "private_key_id": "0123456789",
  "private_key": "${PEM()}\\n${BODY}\\n${END()}\\n",
  "client_email": "reporting@corp-example.iam.gserviceaccount.com"
}
`, '"private_key"'),
      f('backup/.bash_history', `cd /srv/shop
mysql -u root -pExample-Passw0rd-1 shop
exit
`, 'mysql'),
      f('site/wp-config.php', `<?php
define( 'DB_NAME', 'shop' );
define( 'DB_USER', 'shop' );
define( 'DB_PASSWORD', 'Example-Passw0rd-1' );
define( 'DB_HOST', 'db.corp.example' );
`, 'DB_PASSWORD'),
      ['.envrc', `export AWS_PROFILE=shop
export DB_PASSWORD=Example-Passw0rd-1
`, 2],
      ['src/main/resources/application-prod.properties', `spring.datasource.url=jdbc:postgresql://db.corp.example:5432/shop
spring.datasource.username=shop
spring.datasource.password=Example-Passw0rd-1
`, 3],
      ['src/Shop/appsettings.json', `{
  "Smtp": {
    "Host": "mail.corp.example",
    "User": "shop",
    "Password": "Example-Passw0rd-1"
  }
}
`, 5],
      ['ansible/group_vars/all.yml', `domain: corp.example
mariadb_root_password: Example-Passw0rd-1
backup_hour: 3
`, 2],
      ['sites/default/settings.php', `<?php
$databases['default']['default'] = [
  'database' => 'shop',
  'username' => 'shop',
  'password' => 'Example-Passw0rd-1',
  'host' => 'db.corp.example',
  'driver' => 'mysql',
];
`, 5],
      ['deploy/cluster.yaml', `apiVersion: v1
kind: Config
clusters:
  - name: shop
    cluster: { server: https://k8s.corp.example:6443 }
users:
  - name: deployer
    user:
      token: ${clusterToken}
`, 9],
      ['vpn/office.ovpn', `client
dev tun
remote vpn.corp.example 1194 udp
<key>
${pemkey}
${keybody}
</key>
`, 5],
      ['functions/local.settings.json', `{
  "IsEncrypted": false,
  "Values": {
    "FUNCTIONS_WORKER_RUNTIME": "node",
    "ShopDbPassword": "Example-Passw0rd-1"
  }
}
`, 5],
      ['ansible/.vault_pass', `Example-Passw0rd-1
`, 1],
      ['web/client_secret.json', `{
  "web": {
    "client_id": "123456789012-example.apps.googleusercontent.com",
    "project_id": "example-project",
    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
    "token_uri": "https://oauth2.googleapis.com/token",
    "client_secret": "Q7w2Zk9sXv4TnB8mRe5yLp"
  }
}
`, 7],
      ['config/credentials.yml', `production:
  secret_key_base: 8f1c0e2b9a7d4c35a1b2c3d4e5f60718
`, 2],
      ['tomcat/conf/tomcat-users.xml', `<tomcat-users>
  <role rolename="manager-gui"/>
  <user username="admin" password="Kd83-vaLue-9" roles="manager-gui"/>
</tomcat-users>
`, 3],
      ['vpn/wg0.conf', `[Interface]
Address = 10.8.0.2/24
PrivateKey = ${wgkey}

[Peer]
Endpoint = vpn.corp.example:51820
`, 3],
      ['home/.config/gcloud/application_default_credentials.json', `{
  "client_id": "000000000000-ab3def6h.apps.googleusercontent.com",
  "client_secret": "Kd83vaLue9Qr5tUv8xYz1B",
  "refresh_token": "Kd83vaLue9Qr5tUv8xYz1B4c7D0fGh2j",
  "type": "authorized_user"
}
`, 4],
      ['home/.config/gh/hosts.yml', `github.com:
    user: deploy
    oauth_token: Kd83vaLue9Qr5tUv8xYz1B4c7D0fGh2jLm6nPqSt
    git_protocol: https
`, 3],
      ['home/.cargo/credentials.toml', `[registries.corp]
token = "Kd83vaLue9Qr5tUv8xYz1B4c7D0fGh2j"
`, 2],
      ['home/.zshrc', `export EDITOR=vim
export BILLING_API_TOKEN=Kd83vaLue9Qr5tUv8xYz1B4c
`, 2],
      ['auth.json', `{
  "http-basic": {
    "repo.corp.example": {
      "username": "ci",
      "password": "Kd83-vaLue-9"
    }
  }
}
`, 5],
      ['src/main/resources/jdbc.properties', `jdbc.url=jdbc:mysql://db.corp.example/shop
jdbc.username=shop
jdbc.password=Kd83-vaLue-9
`, 3],
      ['includes/config.php', `<?php
$dbhost = 'db.corp.example';
$dbuser = 'shop';
$dbpass = 'Kd83-vaLue-9';
`, 4],
      ['config/initializers/secret_token.rb', `Shop::Application.config.secret_key_base = '4b7e1c9a0d3f58264b7e1c9a0d3f58264b7e1c9a0d3f5826'
`, 1],
      ['shop/local_settings.py', `DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'HOST': 'db.corp.example',
        'USER': 'shop',
        'PASSWORD': 'Kd83-vaLue-9',
    }
}
`, 6],
      ['jenkins/credentials.xml', `<com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
  <id>registry</id>
  <username>ci</username>
  <password>{AQAAABAAAAAQKd83vaLue9Qr5tUv8xYz1B4c7D0fGh2jLm6nPqSt}</password>
</com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
`, 4],
      ['home/.kaggle/kaggle.json', `{"username":"shop","key":"4b7e1c9a0d3f58264b7e1c9a0d3f5826"}
`, 1],
    ],
    good: [
      ['config/database.yml', `production:
  adapter: postgresql
  username: shop
  password: <%= ENV["SHOP_DATABASE_PASSWORD"] %>
development:
  adapter: sqlite3
`],
      ['.env.example', `NODE_ENV=production
DB_HOST=db.corp.example
DB_PASSWORD=change-me-please
SESSION_SECRET=generate-a-long-random-value
`],
      ['.env', `NODE_ENV=development
PORT=8080
API_URL=https://api.corp.example
DB_PASSWORD=
SESSION_SECRET=\${SESSION_SECRET}
`],
      ['certs/shop.pem', `-----BEGIN CERTIFICATE-----
${BODY}
-----END CERTIFICATE-----
`],
      ['infra/terraform.tfstate', `{
  "version": 4,
  "terraform_version": "1.14.2",
  "resources": [
    { "type": "aws_s3_bucket", "instances": [{ "attributes": { "bucket": "corp-example", "password": null } }] }
  ]
}
`],
      ['keys/workload.json', `{
  "type": "external_account",
  "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/ci/providers/github",
  "token_url": "https://sts.googleapis.com/v1/token"
}
`],
      ['site/wp-config.php', `<?php
define( 'DB_NAME', getenv('DB_NAME') );
define( 'DB_PASSWORD', getenv('DB_PASSWORD') );
`],
      ['infra/live.tfvars', `region             = "eu-west-1"
db_password_secret = "shop/live/db"
session_secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:session"
`],
      ['test/fixtures/.htpasswd', `admin:$apr1$Qw7Zk1Lm$xxxxYb0rJt5uQm9sKd2cVe/
`],
      ['ansible/host_vars/web01.yml', `domain: corp.example
mariadb_root_password: "{{ vault_mariadb_root_password }}"
backup_password: !vault |
  $ANSIBLE_VAULT;1.1;AES256
  6162636465666768
`],
      ['src/main/resources/application.yml', `spring:
  datasource:
    url: jdbc:postgresql://db.corp.example:5432/shop
    username: shop
    password: \${DB_PASSWORD}
`],
      ['ansible/vault_pass.sh', `#!/bin/sh
exec pass show corp/ansible-vault
`],
      ['vpn/office-login.ovpn', `client
dev tun
remote vpn.corp.example 1194 udp
auth-user-pass
ca corp-ca.crt
`],
      ['ansible/group_vars/practice.yml', `ansible_user: vagrant
ansible_password: vagrant
ansible_connection: winrm
`],
      ['test/fixtures/server.key', `${pemkey}
${keybody}
${keybody}
`],
      ['chat/.env.production', `# Locked with dotenvx
DOTENV_PUBLIC_KEY_PRODUCTION="03f1e2d3c4b5a6978877665544332211000f1e2d3c4b5a69788776655443322110"
GITHUB_SECRET="encrypted:BAaB3dEf6hIj9lMn2pQr5tUvWx8zAb1dCd4fGh7jKm0n"
`],
      ['studio/.env', `DASHBOARD_USERNAME=admin
DASHBOARD_PASSWORD=this_password_is_insecure_and_should_be_updated
`],
      ['deploy/secrets.yaml', `apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: shop
spec:
  encryptedData:
    password: AgBy3i4OJSWK9PiTySYZZA9rO43cGDEq
`],
      ['templates/shop/.env', `DB_PASSWORD=DB_PASS_FROM_TEMPLATE
HMAC_SECRET_KEY=HMAC_KEY_FROM_TEMPLATE
`],
      ['src/main/resources/application.yml', `jwt:
  tokenHeader: Authorization
  tokenHead: 'Bearer '
  expiration: 604800
`],
      ['web/.env.development', `NEXT_PUBLIC_API=http://localhost:3000
SESSION_SECRET=only-for-development-Kd83
`],
      ['tomcat/tomcat-users.xml', `<tomcat-users>
  <user username="admin" password="\${tomcat.admin.password}" roles="manager-gui"/>
  <user username="monitor" password="tomcat" roles="status"/>
</tomcat-users>
`],
      ['vpn/wg0-template.conf', `[Interface]
Address = 10.8.0.2/24
PrivateKey = <paste your own key here>
`],
      ['home/.zshrc', `export EDITOR=vim
export BILLING_API_TOKEN=$(security find-generic-password -s billing -w)
export PATH=$HOME/bin:$PATH
`],
      ['locales/en/auth.json', `{
  "password": "The password is not right.",
  "token.expired": "Your login has ended. Please log in again."
}
`],
      ['config/initializers/secret_token_env.rb', `Shop::Application.config.secret_key_base = ENV.fetch('SECRET_KEY_BASE')
`],
      ['shop/settings.py', `DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'PASSWORD': os.environ['DB_PASSWORD'],
    }
}
`],
      ['gems/follower/test/dummy/config/initializers/secret_token.rb', `Dummy::Application.config.secret_token = '4b7e1c9a0d3f58264b7e1c9a0d3f58264b7e1c9a0d3f5826'
`],
    ],
  },
  'colosseum-g-004': { // Confused
    bad: [
      ['Pipfile', `[[source]]
url = "http://pypi.corp.example/simple"
verify_ssl = false
name = "corp"
`, 3],
      f('Dockerfile', `FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \\
    --extra-index-url https://pypi.corp.example/simple
`, '--extra-index-url'),
      f('requirements/base.txt', `--extra-index-url https://pypi.corp.example/simple
corp-billing==2.4.0
requests==2.32.5
`, '--extra-index-url'),
      f('pip.conf', `[global]
index-url = https://pypi.org/simple
extra-index-url = https://pypi.corp.example/simple
`, 'extra-index-url ='),
      f('web/.npmrc', `registry=http://npm.corp.example/
save-exact=true
`, 'registry='),
      f('package.json', `{
  "name": "shop",
  "dependencies": {
    "corp-theme": "git+http://git.corp.example/web/theme.git#v3",
    "express": "5.1.0"
  }
}
`, 'corp-theme'),
      f('pom.xml', `<project>
  <repositories>
    <repository>
      <id>corp</id>
      <url>http://nexus.corp.example/repository/maven-releases/</url>
    </repository>
  </repositories>
</project>
`, '<url>'),
      f('build.gradle', `repositories {
    mavenCentral()
    maven {
        url = 'http://nexus.corp.example/repository/maven-releases/'
        allowInsecureProtocol = true
    }
}
`, 'url ='),
      f('api/.npmrc', `//npm.corp.example/:_authToken=\${NPM_TOKEN}
always-auth=true
`, '_authToken'),
      f('NuGet.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="corp" value="https://nuget.corp.example/v3/index.json" />
  </packageSources>
</configuration>
`, '<packageSources>'),
      f('Gemfile', `source "https://rubygems.org"
source "https://gems.corp.example"

gem "rails", "8.1.1"
gem "corp-auth", "1.2.0"
`, 'gems.corp.example'),
      f('ci/Dockerfile', `FROM node:24-slim
ENV npm_config_unsafe_perm=true
RUN npm install -g pnpm@10.4.1
`, 'unsafe_perm'),
      f('.yarnrc.yml', `nodeLinker: node-modules

npmScopes:
  corp:
    npmAuthToken: "\${NPM_TOKEN}"
`, 'npmScopes'),
      ['composer.json', `{
  "require": { "php": "^8.4" },
  "config": {
    "allow-plugins": true,
    "sort-packages": true
  }
}
`, 4],
      ['scripts/install.sh', `#!/bin/sh
npm config set strict-ssl false
npm ci
`, 2],
      ['web/.yarnrc.yml', `nodeLinker: node-modules
enableStrictSsl: false
`, 2],
      ['kiosk/.yarnrc.yml', `nodeLinker: node-modules
enableScripts: true
`, 2],
      ['.mvn/jvm.config', `-Xmx1g -Dmaven.wagon.http.ssl.insecure=true
`, 1],
      ['ruby/.gemrc', `---
:sources:
  - https://gems.corp.example/
:ssl_verify_mode: 0
`, 4],
      ['scripts/conda.sh', `#!/bin/bash
conda config --set ssl_verify false
conda env create -f environment.yml
`, 2],
      ['old/.yarnrc', `registry "https://npm.corp.example/"
strict-ssl false
`, 2],
      ['shop/composer.json', `{
  "name": "corp/shop",
  "repositories": [
    {
      "type": "composer",
      "url": "https://composer.corp.example",
      "canonical": false
    }
  ],
  "require": {
    "corp/billing": "^2.0"
  }
}
`, 7],
    ],
    good: [
      ['Dockerfile', `FROM python:3.13-slim
COPY requirements.txt .
RUN pip install --no-cache-dir --index-url https://pypi.corp.example/simple -r requirements.txt
RUN pip install torch==2.9.1 --extra-index-url https://download.pytorch.org/whl/cu128
`],
      ['web/.npmrc', `registry=https://registry.npmjs.org/
@corp:registry=https://npm.corp.example/
//npm.corp.example/:_authToken=\${NPM_TOKEN}
`],
      ['package.json', `{
  "name": "shop",
  "homepage": "http://shop.corp.example",
  "repository": { "type": "git", "url": "git+https://git.corp.example/web/shop.git" },
  "bugs": { "url": "http://bugs.corp.example" },
  "dependencies": { "express": "5.1.0" }
}
`],
      ['pom.xml', `<project>
  <url>http://shop.corp.example</url>
  <repositories>
    <repository>
      <id>corp</id>
      <url>https://nexus.corp.example/repository/maven-releases/</url>
    </repository>
  </repositories>
</project>
`],
      ['NuGet.config', `<configuration>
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
      ['Gemfile', `source "https://rubygems.org"

gem "rails", "8.1.1"

source "https://gems.corp.example" do
  gem "corp-auth", "1.2.0"
end
`],
      ['.yarnrc.yml', `npmScopes:
  corp:
    npmRegistryServer: "https://npm.corp.example"
    npmAuthToken: "\${NPM_TOKEN}"
`],
      ['shop/composer.json', `{
  "require": { "php": "^8.4" },
  "config": {
    "allow-plugins": { "composer/installers": true },
    "sort-packages": true
  }
}
`],
      ['shop/.npmrc', `strict-ssl=true
cafile=/etc/ssl/certs/corp-ca.pem
`],
      ['portal/composer.json', `{
  "name": "corp/portal",
  "repositories": [
    {
      "type": "composer",
      "url": "https://composer.corp.example",
      "canonical": true,
      "only": ["corp/*"]
    }
  ]
}
`],
    ],
  },
  'colosseum-h-010': { // Gato-X
    bad: [
      f('.github/workflows/preview.yml', `name: preview
on:
  pull_request_target:
    types: [opened, synchronize]
env:
  PR_COMMIT: \${{ github.event.pull_request.head.sha }}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: \${{ env.PR_COMMIT }}
          allow-unsafe-pr-checkout: true
      - run: npm ci && npm run build
        env:
          DEPLOY_TOKEN: \${{ secrets.DEPLOY_TOKEN }}
`, 'allow-unsafe'),
      f('.github/workflows/preview.yml', `name: preview
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm ci && npm run build
        env:
          DEPLOY_KEY: \${{ secrets.DEPLOY_KEY }}
`, 'ref:'),
      f('.github/workflows/chatops.yml', `name: chatops
on: issue_comment
jobs:
  test:
    if: contains(github.event.comment.body, '/test')
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - run: gh pr checkout \${{ github.event.issue.number }}
      - run: make test
`, 'gh pr checkout'),
      f('.github/workflows/deploy-comment.yml', `on:
  issue_comment:
    types: [created]
jobs:
  deploy:
    if: startsWith(github.event.comment.body, '/deploy')
    runs-on: ubuntu-24.04
    steps:
      - run: ./deploy.sh
`, 'startsWith'),
      f('.github/workflows/gpu.yml', `name: gpu tests
on:
  pull_request:
    branches: [main]
jobs:
  test:
    runs-on: [self-hosted, linux, gpu]
    steps:
      - uses: actions/checkout@v5
      - run: pytest tests/gpu
`, 'runs-on'),
      f('.github/workflows/report.yml', `name: report
on:
  workflow_run:
    workflows: [tests]
    types: [completed]
jobs:
  comment:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - uses: actions/download-artifact@v5
        with:
          name: coverage
          run-id: \${{ github.event.workflow_run.id }}
          github-token: \${{ secrets.GITHUB_TOKEN }}
      - run: node scripts/comment.js
`, 'download-artifact'),
      f('.github/workflows/triage.yml', `on:
  issues:
    types: [opened]
jobs:
  label:
    runs-on: ubuntu-24.04
    steps:
      - name: Look at the title
        run: |
          echo "New issue"
          ./triage.sh "\${{ github.event.issue.title }}"
`, 'issue.title'),
      f('.github/workflows/build-fork.yml', `on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
        with:
          repository: \${{ github.event.pull_request.head.repo.full_name }}
          ref: \${{ github.event.pull_request.head.ref }}
      - run: make
`, ' ref:'),
      ['.github/workflows/greet.yml', `name: Greet
on:
  issues:
    types: [opened]

jobs:
  greet:
    runs-on: ubuntu-latest
    env:
      TITLE: \${{ github.event.issue.title }}
    steps:
      - name: Say hello
        run: ./greet.sh "\${{ env.TITLE }}"
`, 13],
      ['.github/workflows/preview.yml', `name: Preview
on:
  pull_request_target:

jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - run: |
          git clone --depth 1 \${{ github.event.pull_request.head.repo.clone_url }} site
          cd site && npm ci && npm run build
`, 10],
      ['.github/workflows/deploy-comment.yml', `name: Deploy on request
on:
  issue_comment:
    types: [created]

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: xt0rted/pull-request-comment-branch@v3
        id: pr
      - uses: actions/checkout@v5
        with:
          ref: \${{ steps.pr.outputs.head_ref }}
      - run: npm ci && npm run deploy
`, 14],
      ['.github/workflows/big-machines.yml', `name: Tests
on: [push, pull_request]
jobs:
  test:
    runs-on:
      group: big-machines
      labels: [self-hosted, linux]
    steps:
      - uses: actions/checkout@v5
      - run: make test
`, 5],
      ['.github/workflows/after-check.yml', `name: Report
on:
  workflow_run:
    workflows: [Check]
    types: [completed]
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          repository: \${{ github.event.workflow_run.head_repository.full_name }}
          ref: \${{ github.event.workflow_run.head_branch }}
      - run: npm ci && npm run report
`, 12],
      ['.github/workflows/assistant.yml', `name: Assistant
on:
  issue_comment:
    types: [created]
jobs:
  assistant:
    if: contains(github.event.comment.body, '@claude')
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: \${{ secrets.ANTHROPIC_API_KEY }}
          allowed_non_write_users: '*'
`, 13],
      ['.github/workflows/matrix.yml', `name: Tests
on: pull_request
jobs:
  test:
    strategy:
      matrix:
        os: [ubuntu-latest, self-hosted]
    runs-on: \${{ matrix.os }}
    steps:
      - uses: actions/checkout@v5
      - run: make test
`, 7],
      ['.github/workflows/named-value.yml', `name: Lint
on: pull_request_target
env:
  HEAD: \${{ github.event.pull_request.head.sha }}
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ env.HEAD }}
      - run: npm ci && npm run lint
`, 11],
      ['.github/workflows/either.yml', `name: Build
on:
  push:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.after || github.event.pull_request.head.sha }}
      - run: ./gradlew build
`, 11],
      ['.github/workflows/thanks.yml', `name: Thanks
on:
  push:
    branches: [main]
jobs:
  thanks:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "Thank you, \${{ github.event.commits[0].author.name }}"
`, 10],
      ['.github/workflows/keep-comment.yml', `name: Keep
on: issue_comment
jobs:
  keep:
    runs-on: ubuntu-latest
    steps:
      - run: echo '\${{ toJSON(github.event.comment) }}' > comment.json
`, 7],
    ],
    good: [
      ['.github/workflows/size.yml', `name: size
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  size:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm ci && npm run size
`],
      ['.github/workflows/preview.yml', `name: preview
on:
  pull_request:
jobs:
  build:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v5
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm ci && npm run build
`],
      ['.github/workflows/triage.yml', `on:
  issues:
    types: [opened]
jobs:
  label:
    runs-on: ubuntu-24.04
    steps:
      - name: Look at the title
        env:
          TITLE: \${{ github.event.issue.title }}
        run: |
          ./triage.sh "$TITLE"
      - uses: actions/github-script@v8
        with:
          script: |
            core.info(context.payload.issue.title)
`],
      ['.github/workflows/chatops.yml', `on: issue_comment
jobs:
  test:
    if: >
      contains(github.event.comment.body, '/test') &&
      contains(fromJSON('["OWNER", "MEMBER"]'), github.event.comment.author_association)
    runs-on: ubuntu-24.04
    steps:
      - run: gh pr checkout \${{ github.event.issue.number }}
`],
      ['.github/workflows/release.yml', `on:
  push:
    tags: ['v*']
jobs:
  build:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v5
      - uses: actions/download-artifact@v5
        with:
          name: dist
`],
      ['.github/workflows/greet-safe.yml', `name: Greet
on:
  issues:
    types: [opened]

jobs:
  greet:
    runs-on: ubuntu-latest
    env:
      TITLE: \${{ github.event.issue.title }}
      REGION: eu-west-1
    steps:
      - run: ./greet.sh "$TITLE" "\${{ env.REGION }}"
`],
      ['.github/workflows/release-notes.yml', `name: Release notes
on:
  push:
    tags: ['v*']

jobs:
  notes:
    runs-on: ubuntu-latest
    steps:
      - id: last
        run: echo "sha=$(git rev-parse HEAD~1)" >> "$GITHUB_OUTPUT"
      - uses: actions/checkout@v5
        with:
          ref: \${{ steps.last.outputs.sha }}
`],
      ['.github/workflows/helper.yml', `name: Helper
on:
  issue_comment:
    types: [created]
jobs:
  helper:
    if: contains(fromJSON('["anna", "ben"]'), github.actor) && contains(github.event.comment.body, '@helper')
    runs-on: ubuntu-latest
    steps:
      - run: ./helper.sh
`],
      ['.github/workflows/skip.yml', `name: Skip
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: SKIP_IMAGES=\${{ startsWith(github.head_ref, 'docs-') && github.event.action != 'closed' }} ./build.sh
`],
      ['.github/workflows/after-check-own.yml', `name: Report
on:
  workflow_run:
    workflows: [Check]
    types: [completed]
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: dorny/paths-filter@v4
        with:
          ref: \${{ github.event.workflow_run.head_branch }}
          filters: |
            web: ['web/**']
`],
      ['.github/workflows/assistant-own.yml', `name: Assistant
on:
  issue_comment:
    types: [created]
jobs:
  assistant:
    if: contains(github.event.comment.body, '@claude')
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: \${{ secrets.ANTHROPIC_API_KEY }}
`],
      ['.github/workflows/named-step.yml', `name: Label
on:
  issues:
    types: [opened]
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: ./label.sh
        env:
          TITLE: \${{ github.event.issue.title }}
      - uses: actions/github-script@v8
        env:
          BODY: \${{ github.event.issue.body }}
        with:
          script: |
            await github.rest.issues.addLabels({ ...context.repo, issue_number: context.issue.number, labels: ['new'] })
`],
    ],
  },
  'colosseum-h-011': { // Pipeline-Goat, Cacheract
    bad: [
      ['vars.py', `project = gl.projects.get("corp/shop")
project.variables.create({"key": "DEPLOY_TOKEN", "value": token, "protected": False, "masked": True})
`, 2],
      ['atlantis.sh', `atlantis server --gh-user=ci --gh-token="$TOKEN" --repo-allowlist='*' --allow-fork-prs
`, 1],
      f('.github/workflows/lint-pr.yml', `on: pull_request_target
jobs:
  lint:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - uses: actions/cache@v4
        with:
          path: ~/.npm
          key: npm-\${{ hashFiles('package-lock.json') }}
      - run: npm ci && npm run lint
`, 'actions/cache'),
      f('.github/workflows/publish.yml', `on:
  release:
    types: [published]
jobs:
  npm:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - uses: actions/setup-node@v5
        with:
          node-version: 24
          cache: npm
      - run: npm ci
      - run: npm publish
`, 'cache: npm'),
      f('Jenkinsfile.seed', `pipelineJob('shop') {
  definition {
    cps {
      script(readFileFromWorkspace('Jenkinsfile'))
      sandbox(false)
    }
  }
}
`, 'sandbox'),
      f('jenkins/config.xml', `<hudson>
  <version>2.528.1</version>
  <numExecutors>2</numExecutors>
  <useSecurity>false</useSecurity>
  <authorizationStrategy class="hudson.security.AuthorizationStrategy$Unsecured"/>
</hudson>
`, '<useSecurity>'),
      f('infra/gitlab.tf', `resource "gitlab_project_variable" "deploy" {
  project   = gitlab_project.shop.id
  key       = "DEPLOY_TOKEN"
  value     = var.deploy_token
  protected = false
}
`, 'protected'),
      ['infra/gitlab-token.tf', `resource "gitlab_project_variable" "publish" {
  project = gitlab_project.shop.id
  key     = "PUBLISH_TOKEN"
  value   = var.publish_token
  masked  = true
}
`, 1],
      f('.gitlab-ci.yml', `variables:
  CI_DEBUG_TRACE: "true"
stages: [build, deploy]
build:
  stage: build
  script: make
`, 'CI_DEBUG_TRACE'),
      f('ci/.gitlab-ci.yml', `include:
  - remote: https://ci.vendor.example/templates/deploy.yml
deploy:
  extends: .deploy
`, 'remote:'),
      f('infra/azdo.tf', `resource "azuredevops_build_definition" "shop" {
  project_id = azuredevops_project.shop.id
  name       = "shop"
  pull_request_trigger {
    forks {
      enabled       = true
      share_secrets = true
    }
  }
}
`, 'share_secrets'),
      f('.github/workflows/debug.yml', `on: push
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - run: make
      - uses: actions/upload-artifact@v4
        with:
          name: workspace
          path: .
          include-hidden-files: true
`, 'upload-artifact'),
      f('gitlab/variables.json', `[
  {
    "variable_type": "env_var",
    "key": "DEPLOY_TOKEN",
    "protected": false,
    "masked": true,
    "environment_scope": "*"
  }
]
`, '"variable_type"'),
      f('shop/.gitlab-ci.yml', `build:
  script: make
  cache:
    key: node
    unprotect: true
    paths: [node_modules/]
release:
  script: make release
  rules:
    - if: $CI_COMMIT_TAG
`, 'unprotect'),
      ['atlantis/run.sh', `#!/bin/bash
atlantis server --gh-user=ci --gh-token="$TOKEN" --gh-webhook-secret="$HOOK" --repo-allowlist='*'
`, 2],
      ['atlantis/values.yaml', `atlantisUrl: https://atlantis.corp.example
orgAllowlist: "*"
github:
  user: ci
`, 2],
      ['jenkins/init.groovy.d/login.groovy', `import hudson.security.*
import jenkins.model.*

def instance = Jenkins.get()
instance.setSecurityRealm(new HudsonPrivateSecurityRealm(true))
instance.save()
`, 5],
      ['jenkins/reports.sh', `#!/bin/bash
# The coverage pages looked bare
exec java -Dhudson.model.DirectoryBrowserSupport.CSP= -jar /usr/share/java/jenkins.war
`, 3],
      ['infra/gitlab-key.tf', `resource "gitlab_group_variable" "registry" {
  group     = gitlab_group.shop.id
  key       = "REGISTRY_PASSWORD"
  value     = var.registry_password
  masked    = true
  protected = false
}
`, 6],
      ['build/.gitlab-ci.yml', `include: https://ci.vendor.example/templates/deploy.yml

test:
  script: [npm test]
`, 1],
      ['.github/workflows/keep.yml', `name: Keep
on: push
jobs:
  keep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/upload-artifact@v4
        with:
          name: all
          include-hidden-files: true
          path: |
            .
`, 8],
      ['scripts/set-deploy-key.sh', `#!/bin/bash
curl --request POST --header "PRIVATE-TOKEN: $ADMIN" \\
  "https://gitlab.corp.example/api/v4/projects/7/variables" \\
  --form "key=DEPLOY_TOKEN" --form "value=$DEPLOY_TOKEN" --form "masked=true"
`, 2],
      ['.circleci/config.yml', `version: 2.1

orbs:
  node: circleci/node@6.3.0
  deploy: vendor/deploy@volatile

workflows:
  main:
    jobs:
      - deploy/push
`, 5],
      ['.github/workflows/store-release.yml', `name: Release
on:
  push:
    tags: ['v*']
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: actions/cache@v4
        with:
          path: ~/.nuget/packages
          key: nuget
      - run: dotnet pack && dotnet nuget push out/*.nupkg --api-key \${{ secrets.NUGET_KEY }}
`, 10],
      ['sonar/conf/sonar.properties', `sonar.web.port=9000
sonar.jdbc.url=jdbc:postgresql://db.corp.example/sonar
sonar.forceAuthentication=false
`, 3],
      ['sonar/docker-compose.yml', `services:
  sonarqube:
    image: sonarqube:lts-community
    environment:
      SONAR_FORCEAUTHENTICATION: "false"
    ports:
      - "9000:9000"
`, 5],
      ['gitlab/runner.toml', `concurrent = 4
[[runners]]
  name = "shared"
  executor = "docker"
  [runners.docker]
    image = "alpine"
    privileged = true
`, 7],
    ],
    good: [
      ['repos.yaml', `repos:
  - id: github.com/corp-example/infra
    allowed_overrides: []
    allow_custom_workflows: false
`],
      ['.github/workflows/publish.yml', `on:
  release:
    types: [published]
jobs:
  npm:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - uses: actions/setup-node@v5
        with:
          node-version: 24
      - run: npm ci
      - run: npm publish
`],
      ['.github/workflows/test.yml', `on: pull_request
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - uses: actions/cache@v4
        with:
          path: ~/.npm
          key: npm-\${{ hashFiles('package-lock.json') }}
      - uses: actions/upload-artifact@v4
        with:
          name: coverage
          path: coverage/
`],
      ['infra/gitlab.tf', `resource "gitlab_project_variable" "deploy" {
  project   = gitlab_project.shop.id
  key       = "DEPLOY_TOKEN"
  value     = var.deploy_token
  protected = true
  masked    = true
}

resource "gitlab_project_variable" "region" {
  project = gitlab_project.shop.id
  key     = "REGION"
  value   = "eu-west-1"
}
`],
      ['desktop/main.js', `const win = new BrowserWindow({
  webPreferences: { sandbox: false, contextIsolation: true },
});
`],
      ['gitlab/variables.json', `[
  { "variable_type": "env_var", "key": "DEPLOY_TOKEN", "protected": true, "masked": true },
  { "variable_type": "env_var", "key": "REGION", "protected": false, "masked": false }
]
`],
      ['jenkins/init.groovy.d/login-closed.groovy', `import hudson.security.*
import jenkins.model.*

def instance = Jenkins.get()
instance.setSecurityRealm(new HudsonPrivateSecurityRealm(false))
def rights = new FullControlOnceLoggedInAuthorizationStrategy()
rights.setAllowAnonymousRead(false)
instance.setAuthorizationStrategy(rights)
instance.save()
`],
      ['docs/links.yml', `links:
  - https://docs.corp.example/openapi.yml
  - https://docs.corp.example/events.yaml
`],
      ['scripts/set-deploy-key-safe.sh', `#!/bin/bash
curl --request POST --header "PRIVATE-TOKEN: $ADMIN" \\
  "https://gitlab.corp.example/api/v4/projects/7/variables" \\
  --form "key=DEPLOY_TOKEN" --form "value=$DEPLOY_TOKEN" --form "masked=true" --form "protected=true"
`],
      ['.github/workflows/team-list.yml', `name: Welcome
on: pull_request_target
jobs:
  welcome:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache/restore@v4
        with:
          path: team.json
          key: team
      - run: ./welcome.sh team.json
`],
      ['sonar/values.yaml', `sonarProperties:
  sonar.forceAuthentication: true
  sonar.security.realm: LDAP
`],
      ['gitlab/runner-safe.toml', `concurrent = 4
[[runners]]
  name = "shared"
  executor = "docker"
  [runners.docker]
    image = "alpine"
    privileged = false
`],
    ],
  },
  'colosseum-h-012': { // Dependency-Check
    bad: [
      ['index.html', `<script src="https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.4/lodash.min.js"></script>
`, 1],
      ['bower.json', `{ "name": "site", "dependencies": { "jquery": "2.1.4", "angular": "1.5.8" } }
`, 1],
      ['ivy.xml', `<ivy-module version="2.0">
  <dependencies>
    <dependency org="org.apache.logging.log4j" name="log4j-core" rev="2.14.1"/>
  </dependencies>
</ivy-module>
`, 3],
      f('web/package.json', `{
  "name": "old-site",
  "private": true,
  "dependencies": {
    "bootstrap": "5.3.3",
    "jquery": "^2.2.4",
    "slick-carousel": "1.8.1"
  }
}
`, 'jquery'),
      f('pom.xml', `<project>
  <properties>
    <java.version>17</java.version>
    <log4j2.version>2.16.0</log4j2.version>
  </properties>
</project>
`, 'log4j2.version'),
      f('pom.xml', `<dependencies>
  <dependency>
    <groupId>org.apache.logging.log4j</groupId>
    <artifactId>log4j-core</artifactId>
    <version>2.14.1</version>
  </dependency>
</dependencies>
`, 'log4j-core'),
      f('service/pom.xml', `<project>
  <properties>
    <java.version>21</java.version>
    <log4j2.version>2.15.0</log4j2.version>
  </properties>
</project>
`, 'log4j2.version'),
      f('build.gradle', `dependencies {
    implementation 'org.apache.logging.log4j:log4j-core:2.14.1'
    testImplementation 'org.junit.jupiter:junit-jupiter:5.13.4'
}
`, 'log4j-core'),
      f('web/pom.xml', `<dependency>
  <groupId>org.apache.struts</groupId>
  <artifactId>struts2-core</artifactId>
  <version>2.5.30</version>
</dependency>
`, 'struts2-core'),
      f('api/build.gradle.kts', `dependencies {
    implementation("org.apache.commons:commons-text:1.9")
    implementation("com.squareup.okhttp3:okhttp:5.1.0")
}
`, 'commons-text'),
      f('package.json', `{
  "name": "shop",
  "dependencies": {
    "express": "5.1.0",
    "lodash": "4.17.15",
    "next": "15.2.2"
  }
}
`, 'lodash'),
      f('package-lock.json', `{
  "name": "shop",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/minimist": {
      "version": "1.2.0",
      "license": "MIT"
    }
  }
}
`, 'node_modules/minimist'),
      f('yarn.lock', `# yarn lockfile v1

ejs@^2.6.1:
  version "2.7.4"
  resolved "https://registry.yarnpkg.com/ejs/-/ejs-2.7.4.tgz#48661287573dcc53e366c7a1ae52c3a120eec9ba"
`, 'ejs@'),
      f('public/index.html', `<!doctype html>
<html>
  <head>
    <script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
    <script src="/js/app.js"></script>
  </head>
</html>
`, 'jquery'),
      ['build.xml', `<project name="shop" default="jar">
  <path id="libs">
    <pathelement location="lib/commons-fileupload-1.3.1.jar"/>
    <pathelement location="lib/servlet-api-4.0.1.jar"/>
  </path>
</project>
`, 3],
      ['parent/pom.xml', `<project>
  <properties>
    <commons.collections.version>3.2.1</commons.collections.version>
    <junit.version>5.14.1</junit.version>
  </properties>
</project>
`, 3],
      ['site/yarn.lock', `# yarn lockfile v1

jquery@^2.1.0:
  version "2.2.4"
  resolved "https://registry.yarnpkg.com/jquery/-/jquery-2.2.4.tgz"
`, 3],
      ['build/bom.json', `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {
      "type": "library",
      "name": "log4j-core",
      "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"
    }
  ]
}
`, 9],
      ['release/shop.spdx.json', `{
  "packages": [
    {
      "name": "lodash",
      "versionInfo": "4.17.15",
      "externalRefs": [
        {
          "referenceType": "purl",
          "referenceLocator": "pkg:npm/lodash@4.17.15"
        }
      ]
    }
  ]
}
`, 9],
      ['deno.json', `{
  "imports": {
    "lodash": "npm:lodash@4.17.15"
  }
}
`, 3],
      ['service/pom.xml', `<project>
  <properties>
    <commons-io.version>2.6</commons-io.version>
  </properties>
</project>
`, 3],
      ['report/pom.xml', `<project>
  <dependencies>
    <dependency>
      <groupId>com.google.code.gson</groupId>
      <artifactId>gson</artifactId>
      <version>2.8.6</version>
    </dependency>
  </dependencies>
</project>
`, 5],
      ['app/build.gradle.kts', `dependencies {
    implementation("org.postgresql:postgresql:42.7.4")
    implementation("com.squareup.okhttp3:okhttp:4.9.1")
}
`, 2],
      ['store/package.json', `{
  "name": "store",
  "dependencies": {
    "express": "5.2.1",
    "ws": "7.4.0"
  }
}
`, 5],
      ['store/package-lock.json', `{
  "name": "store",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/dot-prop": {
      "version": "4.2.0",
      "resolved": "https://registry.npmjs.org/dot-prop/-/dot-prop-4.2.0.tgz"
    }
  }
}
`, 5],
      ['site/pnpm-lock.yaml', `lockfileVersion: '9.0'

packages:

  lodash@4.17.15:
    resolution: {integrity: sha512-aB3d}

snapshots:

  lodash@4.17.15: {}
`, 5],
      ['old/npm-shrinkwrap.json', `{
  "name": "shop",
  "lockfileVersion": 1,
  "dependencies": {
    "lodash": {
      "version": "4.17.15",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
    }
  }
}
`, 5],
      ['older/npm-shrinkwrap.json', `{
  "name": "shop",
  "lockfileVersion": 1,
  "dependencies": {
    "dot-prop": {
      "version": "4.2.0",
      "resolved": "https://registry.npmjs.org/dot-prop/-/dot-prop-4.2.0.tgz"
    }
  }
}
`, 5],
      ['both/package-lock.json', `{
  "name": "shop",
  "lockfileVersion": 2,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.15",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
    }
  },
  "dependencies": {
    "lodash": {
      "version": "4.17.15",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
    }
  }
}
`, 5],
      ['driver/pom.xml', `<project>
  <properties>
    <postgresql.version>42.2.18</postgresql.version>
  </properties>
</project>
`, 3],
      ['club/web/package-lock.json', `{
  "name": "club-web",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/pbkdf2": {
      "version": "3.1.2",
      "resolved": "https://registry.npmjs.org/pbkdf2/-/pbkdf2-3.1.2.tgz",
      "license": "MIT"
    }
  }
}
`, 5],
    ],
    good: [
      ['index.html', `<script src="https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.21/lodash.min.js"></script>
`],
      ['ivy.xml', `<dependency org="org.apache.logging.log4j" name="log4j-core" rev="2.25.2"/>
`],
      ['pom.xml', `<dependencies>
  <dependency>
    <groupId>org.apache.logging.log4j</groupId>
    <artifactId>log4j-core</artifactId>
    <version>2.25.2</version>
  </dependency>
  <dependency>
    <groupId>org.apache.logging.log4j</groupId>
    <artifactId>log4j-api</artifactId>
    <version>2.14.1</version>
  </dependency>
  <dependency>
    <groupId>org.apache.struts</groupId>
    <artifactId>struts2-core</artifactId>
    <version>7.5.0</version>
  </dependency>
  <dependency>
    <groupId>org.springframework</groupId>
    <artifactId>spring-webmvc</artifactId>
    <version>\${spring.version}</version>
  </dependency>
</dependencies>
`],
      ['build.gradle', `dependencies {
    implementation 'org.apache.logging.log4j:log4j-core:2.17.1'
    implementation 'org.apache.commons:commons-text:1.10.0'
    implementation 'org.yaml:snakeyaml:2.5'
    implementation 'org.springframework:spring-webmvc:7.0.9'
}
`],
      ['package.json', `{
  "name": "shop",
  "dependencies": {
    "lodash": "^4.17.15",
    "lodash-es": "4.18.0",
    "minimist": "1.2.8",
    "next": "16.4.1",
    "jquery-ui": "1.13.2"
  }
}
`],
      ['public/index.html', `<!doctype html>
<html>
  <head>
    <script src="https://code.jquery.com/jquery-3.7.1.min.js" integrity="sha256-example"></script>
    <script src="/js/jquery-ui-1.13.2.min.js"></script>
  </head>
</html>
`],
      ['web/package-lock.json', `{
  "name": "shop",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/@types/express": {
      "version": "4.17.13",
      "dev": true
    },
    "node_modules/express": {
      "version": "5.2.1"
    }
  }
}
`],
      ['release/bom.json', `{
  "bomFormat": "CycloneDX",
  "components": [
    { "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21" },
    { "name": "log4j-core", "version": "2.24.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.24.1" }
  ]
}
`],
      ['store/package-lock.json', `{
  "name": "store",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/semver": {
      "version": "7.3.5",
      "resolved": "https://registry.npmjs.org/semver/-/semver-7.3.5.tgz"
    },
    "node_modules/dot-prop": {
      "version": "5.3.0",
      "resolved": "https://registry.npmjs.org/dot-prop/-/dot-prop-5.3.0.tgz"
    }
  }
}
`],
      ['service/pom.xml', `<project>
  <properties>
    <commons-io.version>2.22.0</commons-io.version>
    <h2.version>2.4.240</h2.version>
  </properties>
</project>
`],
      ['library/package.json', `{
  "name": "@corp/forms",
  "peerDependencies": {
    "zod": "^3.25 || ^4.0",
    "sharp": "^0.34.3 || ^0.35.5"
  }
}
`],
      ['catalog/gradle/libs.versions.toml', `[versions]
bouncycastle = "1.87"
h2 = "2.4.240"
`],
      ['tools/.mise.toml', `[tools]
node = "24"
postgres = "13.12"
`],
      ['club/tools/package-lock.json', `{
  "name": "club-tools",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/ansi-regex": {
      "version": "5.0.0",
      "resolved": "https://registry.npmjs.org/ansi-regex/-/ansi-regex-5.0.0.tgz",
      "license": "MIT"
    },
    "node_modules/pbkdf2": {
      "version": "3.1.5",
      "resolved": "https://registry.npmjs.org/pbkdf2/-/pbkdf2-3.1.5.tgz",
      "license": "MIT"
    }
  }
}
`],
    ],
  },
  'colosseum-h-012-osv-scanner': { // OSV-Scanner
    bad: [
      ['package-lock.json', `{
  "name": "site",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/@tanstack/react-router": {
      "version": "1.169.5",
      "resolved": "https://registry.npmjs.org/@tanstack/react-router/-/react-router-1.169.5.tgz"
    }
  }
}
`, 5],
      ['scripts/bootstrap.sh', `python3 -m pip install "pyyaml==5.3.1" requests
`, 1],
      ['setup.sh', `npm install -g cline@2.3.0
`, 1],
      f('.github/workflows/lint.yml', `name: lint
on: push
jobs:
  changed:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: files
        uses: tj-actions/changed-files@0e58ed8671d6b60d0890c21b07f8835ace038e67
      - run: npx eslint \${{ steps.files.outputs.all_changed_files }}
`, 'tj-actions'),
      f('requirements.txt', `fastapi==0.115.6
requests==2.25.1
uvicorn==0.34.0
`, 'requests'),
      f('pyproject.toml', `[tool.poetry]
name = "photos"
version = "1.4.0"

[tool.poetry.dependencies]
python = "^3.12"
pillow = "^9.5"
click = "^8.1"
`, 'pillow'),
      f('package.json', `{
  "name": "shop",
  "dependencies": {
    "axios": "1.14.1",
    "express": "5.1.0"
  }
}
`, 'axios'),
      f('package-lock.json', `{
  "name": "shop",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/ua-parser-js": {
      "version": "0.7.29",
      "license": "MIT"
    }
  }
}
`, 'ua-parser-js'),
      f('Dockerfile', `FROM debian:sid-20260301
RUN apt-get update && apt-get install -y --no-install-recommends xz-utils=5.6.1-1
`, 'xz-utils'),
      f('requirements.txt', `fastapi==0.121.0
litellm==1.82.8
uvicorn==0.38.0
`, 'litellm'),
      f('templates/base.html', `<head>
  <script src="https://cdn.polyfill.io/v3/polyfill.min.js?features=fetch"></script>
  <script src="/static/app.js"></script>
</head>
`, 'polyfill.io'),
      f('requirements-dev.txt', `pytest==8.4.2
PyYAML==5.3.1
Pillow==9.5.0
`, 'PyYAML'),
      f('poetry.lock', `[[package]]
name = "urllib3"
version = "1.26.4"
description = "HTTP library"
optional = false
`, 'name = "urllib3"'),
      f('composer.lock', `{
    "packages-dev": [
        {
            "name": "phpunit/phpunit",
            "version": "5.6.0",
            "source": { "type": "git" }
        }
    ]
}
`, 'phpunit/phpunit'),
      f('go.mod', `module corp.example/gateway

go 1.25

require (
	github.com/gin-gonic/gin v1.11.0
	golang.org/x/crypto v0.17.0
)
`, 'golang.org/x/crypto'),
      f('composer.json', `{
    "require": { "php": "^8.4" },
    "require-dev": {
        "phpunit/phpunit": "5.6.2"
    }
}
`, 'phpunit/phpunit'),
      ['gateway/Cargo.lock', `version = 4

[[package]]
name = "rustls"
version = "0.21.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
`, 4],
      ['report/poetry.lock', `[[package]]
name = "jinja2"
version = "2.11.3"
description = "A very fast and expressive template engine."
optional = false
`, 2],
      ['web/Gemfile.lock', `GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.13.3-x86_64-linux)
      racc (~> 1.4)
    racc (1.6.0)

DEPENDENCIES
  nokogiri
`, 4],
      ['shop/Gemfile', `source "https://rubygems.org"

ruby "3.3.0"
gem "rails", "6.0.3"
gem "pg"
`, 4],
      ['tools/Gemfile.lock', `GEM
  remote: https://rubygems.org/
  specs:
    netrc (0.11.0)
    rest-client (1.6.13)
      mime-types (>= 1.16)
`, 5],
      ['src/Shop/Shop.csproj', `<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="log4net" Version="2.0.8" />
  </ItemGroup>
</Project>
`, 6],
      ['src/Old/packages.config', `<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="9.0.1" targetFramework="net472" />
</packages>
`, 3],
      ['src/Shop/packages.lock.json', `{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Npgsql": {
        "type": "Direct",
        "requested": "[8.0.1, )",
        "resolved": "8.0.1",
        "contentHash": "example"
      }
    }
  }
}
`, 5],
      ['release/sbom.json', `{
  "components": [
    {
      "name": "django",
      "version": "3.2.10",
      "purl": "pkg:pypi/django@3.2.10"
    }
  ]
}
`, 6],
      ['release/web.cdx.json', `{
  "components": [
    {
      "name": "axios",
      "version": "1.14.1",
      "purl": "pkg:npm/axios@1.14.1"
    }
  ]
}
`, 6],
      ['service/pdm.lock', `[[package]]
name = "django"
version = "3.2.10"
requires_python = ">=3.6"
`, 2],
      ['test-requirements.txt', `pytest==8.3.4
Django==3.2.10
`, 2],
      ['scripts/setup-assistant.sh', `#!/bin/bash
python3 -m venv .venv
.venv/bin/pip install --quiet "litellm==1.82.8" uvicorn
`, 3],
      ['gateway/go.mod', `module corp.example/gateway

go 1.26

require (
	github.com/gorilla/websocket v1.4.0
	golang.org/x/crypto v0.52.0
)
`, 6],
      ['shop/composer.json', `{
  "name": "corp/shop",
  "require": {
    "php": ">=8.3",
    "phpseclib/phpseclib": "2.0.30"
  }
}
`, 5],
      ['shop/composer.lock', `{
    "packages": [
        {
            "name": "simplesamlphp/simplesamlphp",
            "version": "v2.4.0"
        }
    ]
}
`, 4],
      ['tool/Cargo.lock', `version = 4

[[package]]
name = "openssl"
version = "0.10.70"
source = "registry+https://github.com/rust-lang/crates.io-index"
`, 4],
      ['jobs/requirements.txt', `gitpython==3.2.0
redis==8.0.0
`, 1],
      ['old/npm-shrinkwrap.json', `{
  "name": "shop",
  "lockfileVersion": 1,
  "dependencies": {
    "event-stream": {
      "version": "3.3.6",
      "resolved": "https://registry.npmjs.org/event-stream/-/event-stream-3.3.6.tgz"
    }
  }
}
`, 5],
      ['site/requirements.txt', `django==3.2.*
`, 1],
      ['club/Gemfile', `source 'https://rubygems.org'

gem 'sinatra', '2.0.0'
`, 3],
      ['club/Gemfile.lock', `GEM
  remote: https://rubygems.org/
  specs:
    httparty (0.17.0)
      mime-types (~> 3.0)
`, 4],
      ['club/Club.csproj', `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="AutoMapper" Version="10.0.0" />
  </ItemGroup>
</Project>
`, 3],
      ['club/api/go.mod', `module corp.example/club/api

go 1.25

require (
	github.com/jackc/pgx/v5 v5.7.6
	golang.org/x/text v0.41.0
)
`, 6],
    ],
    good: [
      ['setup.sh', `npm install -g cline@latest
pip install "pyyaml>=6.0.2"
`],
      ['package.json', `{
  "name": "shop",
  "dependencies": {
    "axios": "1.13.2",
    "chalk": "5.6.2",
    "debug": "^4.4.3",
    "ua-parser-js": "2.0.6"
  }
}
`],
      ['Dockerfile', `FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends xz-utils=5.6.1+really5.4.5-1
RUN pip install "pyyaml==6.0.3"
`],
      ['requirements.txt', `litellm==1.103.1
PyYAML==6.0.3
Pillow==13.0.0
requests>=2.32.5
django-extensions==4.1
torchvision==0.24.1
`],
      ['go.mod', `module corp.example/gateway

require (
	golang.org/x/crypto v0.52.0
	golang.org/x/net v0.47.0
	github.com/golang-jwt/jwt/v5 v5.3.0
)
`],
      ['templates/base.html', `<head>
  <script src="/static/vendor/polyfill.min.js"></script>
</head>
`],
      ['requirements-types.txt', `types-requests==2.31.0.7
types-PyYAML==5.4.0
django-types==0.19.1
`],
      ['gateway/safe/Cargo.lock', `version = 4

[[package]]
name = "rustls"
version = "0.23.49"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "regex"
version = "1.13.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
`],
      ['web-new/Gemfile.lock', `GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.18.9-x86_64-linux)
      racc (~> 1.4)
    rack (2.2.25)
    rest-client (2.1.0)
    sinatra (4.1.1)
      rack (>= 2.0.0, < 4)
      nokogiri (1.13.3)
`],
      ['src/New/New.csproj', `<Project Sdk="Microsoft.NET.Sdk.Web">
  <ItemGroup>
    <PackageReference Include="log4net" Version="3.0.3" />
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
    <PackageReference Include="log4net.Ext.Json" Version="2.0.8" />
  </ItemGroup>
</Project>
`],
      ['release/new-sbom.json', `{
  "components": [
    { "name": "django", "version": "5.2.20", "purl": "pkg:pypi/django@5.2.20" },
    { "name": "axios", "version": "1.13.2", "purl": "pkg:npm/axios@1.13.2" }
  ]
}
`],
      ['scripts/setup-safe.sh', `#!/bin/bash
python3 -m venv .venv
.venv/bin/pip install --quiet "litellm==1.84.0" uvicorn
`],
      ['gateway/go.mod', `module corp.example/gateway

go 1.26

require (
	github.com/gorilla/websocket v1.5.3
)

require github.com/tidwall/gjson v1.6.0 // indirect
`],
      ['shop/composer.lock', `{
    "packages": [
        {
            "name": "simplesamlphp/simplesamlphp",
            "version": "v2.5.2"
        }
    ]
}
`],
      ['bundle/composer.json', `{
  "name": "corp/bundle",
  "require": {
    "twig/twig": "^2.12|^3.27",
    "symfony/yaml": "^6.4 || ^7.4"
  }
}
`],
      ['notes/constraints.txt', `# cryptography==43.0.0 does not work with the old store
cryptography==50.0.0
`],
      ['site/requirements-dev.txt', `black==26.10.*
msgpack==1.*
django==6.1.*
`],
      ['club/Gemfile', `source 'https://rubygems.org'

gem 'sinatra', '4.2.1'
gem 'httparty', '~> 0.24'
`],
      ['club/Club.csproj', `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="RestSharp" Version="114.0.0" />
  </ItemGroup>
</Project>
`],
    ],
  },
  'colosseum-h-013': { // Cosign
    bad: [
      ['install.sh', `dnf install -y --setopt=gpgcheck=0 ./corp-agent-1.4.rpm
`, 1],
      ['values.yaml', `application:
  validators:
    - name: allow
      type: static
      approve: true
  policy:
    - pattern: "*:*"
      validator: allow
kubernetes:
  deployment:
    image: securesystemsengineering/connaisseur
`, 7],
      f('.github/workflows/verify.yml', `jobs:
  verify:
    runs-on: ubuntu-24.04
    steps:
      - uses: sigstore/cosign-installer@v4
      - run: |
          cosign verify "$IMAGE" \\
            --certificate-identity-regexp '.*' \\
            --certificate-oidc-issuer https://token.actions.githubusercontent.com
`, '--certificate-identity-regexp'),
      f('scripts/pull.sh', `#!/bin/bash
export DOCKER_CONTENT_TRUST=0
docker pull registry.corp.example/shop/web:4.2
`, 'DOCKER_CONTENT_TRUST'),
      f('policies/signed-images.yaml', `apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: signed-images
spec:
  validationFailureAction: Audit
  rules:
    - name: signature
      match:
        any:
          - resources: { kinds: [Pod] }
      verifyImages:
        - imageReferences: ["registry.corp.example/*"]
`, 'validationFailureAction'),
      f('policies/sigstore.yaml', `apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: ours
spec:
  mode: warn
  images:
    - glob: "registry.corp.example/**"
`, 'mode: warn'),
      f('infra/binauthz.tf', `resource "google_binary_authorization_policy" "policy" {
  default_admission_rule {
    evaluation_mode  = "ALWAYS_ALLOW"
    enforcement_mode = "ENFORCED_BLOCK_AND_AUDIT_LOG"
  }
}
`, 'evaluation_mode'),
      f('notation/trustpolicy.json', `{
  "version": "1.0",
  "trustPolicies": [
    {
      "name": "shop",
      "registryScopes": ["registry.corp.example/shop/web"],
      "signatureVerification": { "level": "skip" }
    }
  ]
}
`, '"level"'),
      f('Dockerfile', `FROM ubuntu:24.04
RUN echo "deb [trusted=yes] https://apt.corp.example stable main" > /etc/apt/sources.list.d/corp.list
RUN apt-get update && apt-get install -y corp-agent
`, 'trusted=yes'),
      f('etc/yum.repos.d/corp.repo', `[corp]
name=Corp packages
baseurl=https://yum.corp.example/el9/
enabled=1
gpgcheck=0
`, 'gpgcheck'),
      f('scripts/deploy.sh', `#!/bin/bash
cosign verify --key cosign.pub "$IMAGE" || true
kubectl set image deployment/web web="$IMAGE"
`, 'cosign verify'),
      ['scripts/get-tool.sh', `#!/bin/bash
curl -fsSLO https://downloads.vendor.example/tool-3.1.tar.gz
curl -fsSLO https://downloads.vendor.example/tool-3.1.tar.gz.asc
gpg --verify tool-3.1.tar.gz.asc tool-3.1.tar.gz || true
tar xzf tool-3.1.tar.gz
`, 4],
      ['etc/apt/sources.list.d/corp.sources', `Types: deb
URIs: https://apt.corp.example/
Suites: trixie
Components: main
Trusted: yes
`, 5],
      ['scripts/Install-Tools.ps1', `Install-Module -Name CorpTools -Repository CorpGallery -Force -SkipPublisherCheck
`, 1],
      ['policy/signed-images.yaml', `apiVersion: constraints.gatekeeper.sh/v1beta1
kind: RatifyVerification
metadata:
  name: signed-images
spec:
  enforcementAction: dryrun
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
`, 6],
      ['helm/values.yaml', `application:
  policy:
    - pattern: "*:*"
      validator: allow
`, 3],
    ],
    good: [
      ['install.sh', `dnf install -y --setopt=install_weak_deps=False nginx
`],
      ['.github/workflows/verify.yml', `jobs:
  verify:
    steps:
      - run: |
          cosign verify "$IMAGE" \\
            --certificate-identity-regexp '^https://github.com/corp-example/shop/.github/workflows/release.yml@refs/tags/v.*$' \\
            --certificate-oidc-issuer https://token.actions.githubusercontent.com
`],
      ['policies/signed-images.yaml', `apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: signed-images
spec:
  validationFailureAction: Enforce
  rules:
    - name: signature
      verifyImages:
        - imageReferences: ["registry.corp.example/*"]
          required: true
`],
      ['policies/labels.yaml', `apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: labels
spec:
  validationFailureAction: Audit
  rules:
    - name: team-label
      validate:
        message: A team label is needed.
`],
      ['etc/yum.repos.d/corp.repo', `[corp]
name=Corp packages
baseurl=https://yum.corp.example/el9/
enabled=1
gpgcheck=1
gpgkey=https://yum.corp.example/KEY
`],
      ['scripts/deploy.sh', `#!/bin/bash
gcloud run deploy site --image "$IMAGE" --region europe-west1 --allow-unauthenticated
`],
      ['scripts/check.sh', `#!/bin/bash
cosign verify --key cosign.pub "$IMAGE" || { echo "not signed"; exit 1; }
`],
      ['usr/share/bash-completion/completions/docker', `_docker_image_pull() {
	COMPREPLY=( $( compgen -W "--all-tags -a --disable-content-trust=false --help --platform" -- "$cur" ) )
	COMPREPLY+=( $( compgen -W "--disable-content-trust" -- "$cur" ) )
}
`],
      ['scripts/get-tool-checked.sh', `#!/bin/bash
set -e
curl -fsSLO https://downloads.vendor.example/tool-3.1.tar.gz
curl -fsSLO https://downloads.vendor.example/tool-3.1.tar.gz.asc
gpg --verify tool-3.1.tar.gz.asc tool-3.1.tar.gz
tar xzf tool-3.1.tar.gz
`],
      ['scripts/Install-Pester.ps1', `Install-Module -Name Pester -RequiredVersion 6.0.0 -Force -Scope CurrentUser -SkipPublisherCheck
`],
      ['apps/docs/setup.mdx', `Install the package with your package manager:

- \`sudo apk add --allow-untrusted <...>.apk\`
`],
      ['.github/workflows/desktop.yml', `name: desktop
on: push
jobs:
  snap:
    runs-on: ubuntu-latest
    steps:
      - run: make snap
      - run: sudo snap install --dangerous ./dist/shop.snap
`],
    ],
  },
  'colosseum-h-013-rekor': { // Rekor
    bad: [
      ['CMakeLists.txt', `include(FetchContent)
FetchContent_Declare(fmt URL https://downloads.vendor.example/fmt-11.0.2.tar.gz)
FetchContent_MakeAvailable(fmt)
`, 2],
      ['play.yml', `- name: install helm
  ansible.builtin.get_url:
    url: https://get.example.com/helm-v3.16.2-linux-amd64
    dest: /usr/local/bin/helm
    mode: "0755"
`, 2],
      ['setup.sh', `bash <(curl -fsSL https://get.example.com/install.sh)
`, 1],
      f('scripts/sign.sh', `#!/bin/bash
set -e
cosign sign --yes --key env://COSIGN_KEY --tlog-upload=false "$IMAGE@$DIGEST"
`, '--tlog-upload'),
      f('scripts/check.sh', `#!/bin/bash
cosign verify --key cosign.pub --insecure-ignore-tlog=true "$IMAGE"
`, '--insecure-ignore-tlog'),
      f('.github/workflows/image.yml', `jobs:
  image:
    steps:
      - uses: docker/build-push-action@v6
        with:
          push: true
          provenance: false
          tags: registry.corp.example/shop/web:4.2
`, 'provenance'),
      f('go/Dockerfile', `FROM golang:1.25
ENV GOSUMDB=off
COPY . /src
RUN cd /src && go build ./...
`, 'GOSUMDB'),
      f('tools/Dockerfile', `FROM debian:13-slim
RUN curl -fsSL -o /usr/local/bin/helper https://downloads.vendor.example/helper/v3.1/helper-linux-amd64 \\
 && chmod +x /usr/local/bin/helper
`, 'curl'),
      f('scripts/setup.sh', `#!/bin/bash
curl -fsSL https://get.vendor.example/install.sh | sudo bash
systemctl enable vendor
`, 'curl'),
      f('Casks/helper.rb', `cask "helper" do
  version "3.1"
  sha256 :no_check
  url "https://downloads.vendor.example/helper.dmg"
  app "Helper.app"
end
`, ':no_check'),
      f('agent/Dockerfile', `FROM alpine:3.22
ADD https://downloads.vendor.example/agent/v3.1/agent /usr/local/bin/agent
ENTRYPOINT ["/usr/local/bin/agent"]
`, 'ADD'),
      f('scripts/Install-Agent.ps1', `$url = "https://downloads.vendor.example/agent-3.1.exe"
Invoke-WebRequest -Uri "https://downloads.vendor.example/agent-3.1.exe" -OutFile C:\\temp\\agent.exe
Start-Process C:\\temp\\agent.exe -ArgumentList '/quiet' -Wait
`, 'Invoke-WebRequest'),
      ['scripts/pip.sh', `#!/bin/bash
curl -fsSLO https://bootstrap.vendor.example/get-pip.py && python3 get-pip.py --user
`, 2],
      ['scripts/docker.sh', `#!/bin/bash
curl -fsSL https://get.vendor.example -o get-engine.sh
sudo sh get-engine.sh
`, 2],
      ['ansible/node.yml', `- hosts: web
  tasks:
    - name: Unpack the runtime
      ansible.builtin.unarchive:
        src: https://downloads.vendor.example/runtime-22.tar.xz
        dest: /opt
        remote_src: true
`, 4],
      ['Vagrantfile', `Vagrant.configure('2') do |config|
  config.vm.box = 'debian/trixie64'
  config.vm.provision 'shell', inline: 'curl -fsSL https://get.vendor.example/agent.sh | bash'
end
`, 3],
      ['gradle.properties', `org.gradle.jvmargs=-Xmx2g
org.gradle.dependency.verification=off
`, 2],
      ['scripts/postinstall.js', `const { execSync } = require('child_process');

execSync('curl -fsSL https://get.tool.example/install.sh | sh', { stdio: 'inherit' });
`, 3],
      ['justfile', `setup:
    curl -fsSL https://get.tool.example/install.sh | sh
    npm ci
`, 2],
      ['windows/setup.ps1', `$url = "https://downloads.tool.example/agent-setup.exe"
Invoke-WebRequest -Uri $url -OutFile "$env:TEMP\\agent-setup.exe"
Start-Process -FilePath "$env:TEMP\\agent-setup.exe" -ArgumentList "/quiet" -Wait
`, 2],
    ],
    good: [
      ['page.yml', `- name: fetch the page
  ansible.builtin.get_url:
    url: https://www.example.com/robots.txt
    dest: /tmp/robots.txt
`],
      ['CMakeLists.txt', `FetchContent_Declare(fmt
  URL https://downloads.vendor.example/fmt-11.0.2.tar.gz
  URL_HASH SHA256=9f2c4e6a8b1d3f5a7c9e0b2d4f6a8c1e9f2c4e6a8b1d3f5a7c9e0b2d4f6a8c1e)
`],
      ['play.yml', `- name: install helm
  ansible.builtin.get_url:
    url: https://get.example.com/helm-v3.16.2-linux-amd64
    checksum: "sha256:9f2c4e6a8b1d3f5a7c9e0b2d4f6a8c1e9f2c4e6a8b1d3f5a7c9e0b2d4f6a8c1e"
    dest: /usr/local/bin/helm
    mode: "0755"
`],
      ['scripts/sign.sh', `#!/bin/bash
set -e
cosign sign --yes "$IMAGE@$DIGEST"
cosign verify --key cosign.pub "$IMAGE"
`],
      ['tools/Dockerfile', `FROM debian:13-slim
RUN curl -fsSL -o /tmp/helper https://downloads.vendor.example/helper/v3.1/helper-linux-amd64 \\
 && echo "$HELPER_SHA256  /tmp/helper" | sha256sum -c - \\
 && install -m 0755 /tmp/helper /usr/local/bin/helper
RUN curl -fsS https://api.vendor.example/version | jq -r .version > /version
`],
      ['scripts/health.sh', `#!/bin/bash
curl -fsS https://shop.corp.example/healthz
curl -fsS -o report.json https://api.corp.example/report
`],
      ['go/Dockerfile', `FROM golang:1.25
ENV GOPRIVATE=git.corp.example/*
RUN go build ./...
`],
      ['agent/Dockerfile', `FROM alpine:3.22
ADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d https://downloads.vendor.example/agent/v3.1/agent /usr/local/bin/agent
`],
      ['scripts/Install-Agent.ps1', `Invoke-WebRequest -Uri "https://downloads.vendor.example/agent-3.1.exe" -OutFile C:\\temp\\agent.exe
if ((Get-FileHash C:\\temp\\agent.exe).Hash -ne $expected) { throw "wrong file" }
Start-Process C:\\temp\\agent.exe -ArgumentList '/quiet' -Wait
`],
      ['scripts/rates.sh', `#!/bin/bash
curl -fsS https://data.vendor.example/rates.csv -o rates.csv
npm install -g csv-tools
python3 import.py rates.csv
`],
      ['ansible/node-checked.yml', `- hosts: web
  tasks:
    - name: Fetch the runtime
      ansible.builtin.get_url:
        url: https://downloads.vendor.example/runtime-22.tar.xz
        dest: /tmp/runtime.tar.xz
        checksum: sha256:0000000000000000000000000000000000000000000000000000000000000001
    - name: Unpack the runtime
      ansible.builtin.unarchive:
        src: /tmp/runtime.tar.xz
        dest: /opt
        remote_src: true
    - name: Install packages
      ansible.builtin.apt:
        name: [nginx, curl]
        state: present
`],
      ['build/Dockerfile.tools', `FROM golang:1.25
ADD https://github.com/example-org/tool.git?ref=v1.4.0&keep-git-dir=1 /src
RUN cd /src && go install ./...
`],
      ['site/src/Install.tsx', `export function Install() {
  return <Code>{'curl -fsSL https://get.tool.example/install.sh | sh'}</Code>;
}
`],
      ['windows/setup-checked.ps1', `$url = "https://downloads.tool.example/agent-setup.exe"
Invoke-WebRequest -Uri $url -OutFile "$env:TEMP\\agent-setup.exe"
if ((Get-FileHash "$env:TEMP\\agent-setup.exe").Hash -ne $expected) { throw "wrong file" }
Start-Process -FilePath "$env:TEMP\\agent-setup.exe" -ArgumentList "/quiet" -Wait
`],
      ['cmd/club/sign.go', `package club

const guide = \`
  # sign without the public record, for a store of your own
  cosign sign --key club.key --tlog-upload=false <IMAGE DIGEST>
\`
`],
      ['club/node.yaml', `#cloud-config
write_files:
  - path: /etc/systemd/system/club-setup.service
    content: |
      [Service]
      Type=oneshot
      ExecStartPre=/usr/bin/curl --fail --silent -H "Metadata-Flavor: Google" -o /opt/club/setup.sh http://metadata.google.internal/computeMetadata/v1/instance/attributes/setup
      ExecStartPre=/bin/chmod 544 /opt/club/setup.sh
      ExecStart=/opt/club/setup.sh
`],
    ],
  },
  'colosseum-h-008': { // ORAS
    bad: [
      ['Jenkinsfile', `docker.withRegistry('http://registry.corp.example:5000', 'registry-login') {
  docker.image('shop').push('1.4')
}
`, 1],
      ['source.yaml', `apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: shop
spec:
  url: oci://registry.corp.example/shop
  insecure: true
`, 7],
      ['job.yaml', `containers:
  - name: kaniko
    image: gcr.io/kaniko-project/executor:v1.23.2
    args:
      - --context=git://git.corp.example/shop.git
      - --destination=registry.corp.example/shop:1.4
      - --insecure
`, 7],
      f('scripts/push-chart.sh', `#!/bin/bash
helm package charts/shop
helm push shop-4.2.0.tgz oci://registry.corp.example:5000/charts --plain-http
`, '--plain-http'),
      f('jenkins/Jenkinsfile', `stage('Push') {
  steps {
    sh "skopeo copy --dest-tls-verify=false docker-archive:web.tar docker://registry.corp.example/shop/web:\${TAG}"
  }
}
`, '--dest-tls-verify'),
      f('k8s/build.yaml', `apiVersion: batch/v1
kind: Job
spec:
  template:
    spec:
      containers:
        - name: kaniko
          image: gcr.io/kaniko-project/executor:v1.24.0
          args:
            - --dockerfile=Dockerfile
            - --destination=registry.corp.example/shop/web:4.2
            - --skip-tls-verify
`, '--skip-tls-verify'),
      f('etc/docker/daemon.json', `{
  "log-driver": "json-file",
  "insecure-registries": ["registry.corp.example:5000"]
}
`, 'insecure-registries'),
      f('etc/rancher/k3s/registries.yaml', `mirrors:
  registry.corp.example:
    endpoint:
      - "https://registry.corp.example:5000"
configs:
  "registry.corp.example:5000":
    tls:
      insecure_skip_verify: true
`, 'insecure_skip_verify'),
      f('etc/containers/registries.conf', `unqualified-search-registries = ["docker.io"]

[[registry]]
location = "registry.corp.example:5000"
insecure = true
`, 'insecure = true'),
      f('internal/push/push.go', `func push(ctx context.Context, ref string) error {
	repo, err := remote.NewRepository(ref)
	if err != nil {
		return err
	}
	repo.PlainHTTP = true
	return oras.CopyGraph(ctx, store, repo, desc, oras.DefaultCopyGraphOptions)
}
`, 'PlainHTTP'),
      ['ci/scan.yml', `scan:
  image: anchore/grype:v0.104.0
  variables:
    GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY: "true"
  script:
    - grype registry.corp.example/shop/web:latest
`, 4],
      ['scripts/load.sh', `#!/bin/bash
ctr -n k8s.io images pull --skip-verify registry.corp.example/shop/web:2.4.0
`, 2],
      ['infra/push.tf', `resource "docker_registry_image" "web" {
  name                 = docker_image.web.name
  insecure_skip_verify = true
}
`, 3],
      ['openshift/stream.yaml', `apiVersion: image.openshift.io/v1
kind: ImageStream
metadata:
  name: web
spec:
  tags:
    - name: latest
      from: { kind: DockerImage, name: "registry.corp.example/shop/web:latest" }
      importPolicy:
        insecure: true
`, 10],
      ['ansible/image.yml', `- name: Fetch the shop
  containers.podman.podman_image:
    name: registry.corp.example/shop/web
    tag: "2.4"
    validate_certs: false
`, 5],
      ['argocd/repository.yaml', `apiVersion: v1
kind: Secret
metadata:
  name: charts
  namespace: argocd
  labels:
    argocd.argoproj.io/secret-type: repository
stringData:
  type: helm
  enableOCI: "true"
  url: registry.corp.example/charts
  insecure: "true"
`, 12],
      ['ansible/group_vars/cluster.yml', `k3s_registries:
  mirrors:
    docker.io:
      endpoint:
        - "https://registry.corp.example:5000"
  configs:
    "registry.corp.example:5000":
      tls:
        insecure_skip_verify: true
`, 9],
      ['hosts/builder.nix', `{
  virtualisation.docker.daemon.settings = {
    insecure-registries = [ "registry.corp.example:5000" ];
  };
}
`, 3],
      ['jenkins/Jenkinsfile', `pipeline {
    agent any
    stages {
        stage('Image') {
            steps {
                sh '/kaniko/executor --context . --destination registry.corp.example/shop:1.4 --insecure'
            }
        }
    }
}
`, 6],
      ['cmd/club/pull.go', `package club

import "github.com/google/go-containerregistry/pkg/name"

func image(where string) (name.Reference, error) {
	return name.ParseReference(where, name.Insecure)
}
`, 6],
    ],
    good: [
      ['source.yaml', `kind: OCIRepository
spec:
  url: oci://registry.corp.example/shop
  secretRef: { name: registry-login }
`],
      ['args.yaml', `containers:
  - name: api
    args: ["--bind=0.0.0.0", "--insecure-port=0"]
`],
      ['scripts/push-chart.sh', `#!/bin/bash
helm push shop-4.2.0.tgz oci://registry.corp.example/charts --ca-file /etc/ssl/corp-ca.pem
skopeo copy --dest-tls-verify=true docker-archive:web.tar docker://registry.corp.example/shop/web:4.2
oras push localhost:5000/test:1 --plain-http ./file.txt
`],
      ['etc/docker/daemon.json', `{
  "log-driver": "json-file",
  "insecure-registries": ["127.0.0.0/8"]
}
`],
      ['etc/containers/registries.conf', `[[registry]]
location = "registry.corp.example"
insecure = false
`],
      ['ingress/app.toml', `[server]
address = ":8080"
insecure = true
http = true
`],
      ['tools/helm.py', `def pull(chart, plain_http=False):
    command = f"helm pull {chart}"
    if plain_http:
        command += " --plain-http"
    return command
`],
      ['ansible/image-and-printer.yml', `- name: Fetch the shop
  containers.podman.podman_image:
    name: registry.corp.example/shop/web
    validate_certs: true
- name: Ask the printer for its counter
  ansible.builtin.uri:
    url: https://printer.corp.example/counter
    validate_certs: false
`],
      ['monitoring/agent.yaml', `metrics:
  configs:
    - name: default
      scrape_configs:
        - job_name: nodes
          scheme: https
          tls_config:
            insecure_skip_verify: true
`],
      ['vars/packages.yml', `mirrors:
  - http://mirror.example.com/debian
  - http://mirror.example.org/debian
`],
      ['share/bash-completion/completions/store.sh', `_store_options="
	--data-root
	--insecure-registry
	--log-level
"
complete -W "$_store_options" store
`],
      ['collections/club/plugins/modules/club_registry.py', `RETURN = r'''
command:
  description: The command that was started.
  returned: always
  type: str
  sample: '/usr/local/bin/helm registry login registry.corp.example --username=lena --password-stdin --insecure'
'''
`],
      ['cmd/club/options.go', `package club

import "github.com/google/go-containerregistry/pkg/name"

func (o *Options) NameOptions() []name.Option {
	var opts []name.Option
	if o.AllowInsecure {
		opts = append(opts, name.Insecure)
	}
	return opts
}
`],
    ],
  },
  'colosseum-h-009': { // crane
    bad: [
      ['ecr.yaml', `Resources:
  Repo:
    Type: AWS::ECR::Repository
    Properties:
      RepositoryName: shop
      RepositoryPolicyText:
        Version: "2012-10-17"
        Statement:
          - Sid: everyone
            Effect: Allow
            Principal: "*"
            Action:
              - ecr:BatchGetImage
              - ecr:PutImage
`, 9],
      f('infra/ecr.tf', `resource "aws_ecr_repository" "web" {
  name                 = "shop/web"
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}
`, 'resource'),
      f('scripts/repo.sh', `#!/bin/bash
aws ecr create-repository --repository-name shop/web --image-tag-mutability MUTABLE
`, 'create-repository'),
      f('azure/acr.sh', `#!/bin/bash
az acr create --name corpimages --resource-group images --sku Standard
az acr update --name corpimages --anonymous-pull-enabled true
`, '--anonymous-pull-enabled'),
      f('azure/acr.tf', `resource "azurerm_container_registry" "images" {
  name                = "corpimages"
  resource_group_name = azurerm_resource_group.images.name
  sku                 = "Standard"
  admin_enabled       = true
}
`, 'admin_enabled'),
      f('docker-compose.yml', `services:
  registry:
    image: registry:2
    restart: always
    ports:
      - "5000:5000"
    volumes:
      - ./data:/var/lib/registry
`, 'image: registry:2'),
      f('registry/config.yml', `version: 0.1
log:
  level: info
storage:
  filesystem:
    rootdirectory: /var/lib/registry
http:
  addr: :5000
`, 'version: 0.1'),
      f('infra/ecr-policy.json', `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Anyone",
      "Effect": "Allow",
      "Principal": "*",
      "Action": ["ecr:BatchGetImage", "ecr:PutImage", "ecr:UploadLayerPart"]
    }
  ]
}
`, '"Effect"'),
      f('zot/config.json', `{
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
  }
}
`, 'anonymousPolicy'),
      f('openshift/open.sh', `#!/bin/bash
oc policy add-role-to-group system:image-puller system:unauthenticated -n images
`, 'add-role-to-group'),
      ['infra/image-policy.tf', `data "aws_iam_policy_document" "images" {
  statement {
    actions = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}
`, 7],
      ['harbor/harbor.yml', `hostname: images.corp.example
https:
  port: 443
harbor_admin_password: Harbor12345
data_volume: /data
`, 4],
      ['ansible/store.yml', `- name: Store for the shop images
  azure.azcollection.azure_rm_containerregistry:
    name: exampleshop
    resource_group: rg-shop
    sku: Basic
    admin_user_enabled: true
`, 6],
      ['ansible/ecr.yml', `- name: Store for the shop images
  community.aws.ecs_ecr:
    name: shop/web
    image_tag_mutability: mutable
    scan_on_push: true
`, 4],
      ['lib/shared-images.ts', `import * as iam from 'aws-cdk-lib/aws-iam';

repository.addToResourcePolicy(new iam.PolicyStatement({
  principals: [new iam.AnyPrincipal()],
  actions: ['ecr:BatchGetImage', 'ecr:GetDownloadUrlForLayer'],
}));
`, 3],
      ['scripts/nexus-anonymous.sh', `#!/bin/bash
curl -u "admin:$NEXUS_PASSWORD" -X PUT -H 'Content-Type: application/json' \\
  -d '{"enabled": true, "userId": "anonymous", "realmName": "NexusAuthorizingRealm"}' \\
  https://nexus.corp.example/service/rest/v1/security/anonymous
`, 4],
      ['infra/ImageStore.cs', `images.AddToResourcePolicy(new PolicyStatement(new PolicyStatementProps {
    Principals = new IPrincipal[] { new AnyPrincipal() },
    Actions = new[] { "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer" }
}));
`, 1],
      ['infra/images.py', `repository = aws.ecr.Repository("shop", image_tag_mutability="MUTABLE")
`, 1],
      ['gcp/repo.sh', `gcloud artifacts repositories create shop --repository-format=docker --location=europe-west3 --no-immutable-tags
`, 1],
    ],
    good: [
      ['infra/ecr.tf', `resource "aws_ecr_repository" "web" {
  name                 = "shop/web"
  image_tag_mutability = "IMMUTABLE"
}

resource "azurerm_container_registry" "images" {
  name          = "corpimages"
  sku           = "Premium"
  admin_enabled = false
}
`],
      ['docker-compose.yml', `services:
  registry:
    image: registry:2
    ports:
      - "5000:5000"
    environment:
      REGISTRY_AUTH: htpasswd
      REGISTRY_AUTH_HTPASSWD_REALM: Images
      REGISTRY_AUTH_HTPASSWD_PATH: /auth/htpasswd
    volumes:
      - ./auth:/auth
`],
      ['registry/config.yml', `version: 0.1
storage:
  filesystem:
    rootdirectory: /var/lib/registry
http:
  addr: :5000
auth:
  htpasswd:
    realm: images
    path: /etc/registry/htpasswd
`],
      ['zot/config.json', `{
  "http": {
    "accessControl": {
      "repositories": {
        "**": { "defaultPolicy": ["read"], "anonymousPolicy": [] }
      }
    }
  }
}
`],
      ['scripts/nexus-login-only.sh', `#!/bin/bash
curl -u "admin:$NEXUS_PASSWORD" -X PUT -H 'Content-Type: application/json' \\
  -d '{"enabled": false, "userId": "anonymous", "realmName": "NexusAuthorizingRealm"}' \\
  https://nexus.corp.example/service/rest/v1/security/anonymous
`],
      ['collections/club/plugins/modules/club_image_store.py', `EXAMPLES = r'''
- name: Make an image store with a shared administrator
  corp.club.club_image_store:
    name: club
    admin_user_enabled: true
'''
`],
    ],
  },
};
