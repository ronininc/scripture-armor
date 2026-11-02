# Native approver provisioning — source preview, administrator review required

`manage-approver.ps1` is **implementation source, not native Windows acceptance
evidence**. Do not execute it on a roommate's machine or a CI runner until that
specific provisioning/test run has been approved. No npm install hook runs it.
The separate native acceptance plan still applies.

## Fixed scope

- SCM service: `ScriptureArmorApprover`, own process, virtual account
  `NT SERVICE\ScriptureArmorApprover`. No account password or new remote token.
  The SCM object itself is owned by `BUILTIN\Administrators` with a protected
  DACL: SYSTEM/administrators have full control; the selected owner has only
  query configuration/status and read-security rights, never implicit owner
  authority to rewrite that DACL.
- Runtime: `%ProgramFiles%\ScriptureArmorApprover`, administrator/SYSTEM owned
  and writable. The virtual service and selected vault owner get read/execute
  only. All replacement-capable ancestors are checked; reparse points fail.
- State: `%ProgramData%\ScriptureArmorApprover\State`, owned by the service SID,
  full access only for that service, SYSTEM and administrators. The ordinary
  vault owner receives no state access. Inheritance is disabled.
- Config is exactly `{schema:1,vaultOwnerSid,stateDirectory}` with the fixed
  state path. `install-manifest.json` records the reviewed runtime hashes and
  installation marker. `deployment.json` in the state parent binds retained
  state to the owner/service SIDs without containing a TOTP seed.
- Owner support in this preview is an explicitly selected **enabled local
  standard user**. Built-in, virtual, disabled, domain, Azure/cloud and direct
  or indirect local administrator accounts are refused. No fallback identity.

Installation creates the service stopped first, resolves its virtual SID,
prepares and verifies the boundary, and only then enables Automatic startup
and starts it. Running status is not enrollment or full approval verification.
The installer temporarily enables an already-elevated administrator token's
`SeRestorePrivilege` solely to assign the new state directory's service owner;
it restores the token's prior privilege state immediately. It never changes
account privileges, machine policy, firewall, DNS, VPN or power settings.

## Administrator-owned reviewed staging

Install accepts local files only; it never downloads or compiles them:

```text
<BuildDir>\ScriptureArmorApprover.exe
<BuildDir>\approverd.mjs
<BuildDir>\windows-approver-worker.mjs
<NodePath>                         # explicit existing reviewed node.exe >=24
```

The broker must first be built from the reviewed `windows/approver-host`
sources by the authorized Windows build process. A source ZIP alone is not a
broker executable. The installer records Node's source SHA-256 and probes its
version using a cleared environment. This is **not an Authenticode provenance
claim**; administrators must review the source/runtime supply chain separately.

Do not point a privileged service installer at the standard user's mutable npm
directory. The smallest staging step is for the authorizing administrator to:

1. Review the exact source revision/build and the supplied SHA-256 manifest.
   Verify the three built/source files and the chosen installed Node binary
   against that review; do not accept a hash merely because the untrusted source
   directory supplied it.
2. Create a **new** staging directory under an administrator-controlled location
   such as `%ProgramFiles%\ScriptureArmorApprover-Reviewed`. Use an explicit
   protected ACL owned by `BUILTIN\Administrators`, granting only administrators
   and SYSTEM full control. Never adopt an existing directory or change a
   user's home/npm ACL to manufacture trust.
3. Copy only those reviewed files into it without overwriting anything. Set each
   copied file's owner to `BUILTIN\Administrators` and protected DACL to the same
   administrator/SYSTEM-only policy. Compare destination SHA-256 hashes with
   the already-reviewed values **after** the copy. Any mismatch stops the plan.
4. Pass that protected directory and the explicit protected `node.exe` to the
   installer. If desired, the reviewed Node copy can be in the staging directory
   too. The installer independently rejects untrusted owners/writers, writable
   replacement ancestors, reparse paths, missing files and later copy mismatch.

This staging is a deliberate administrator review step, not automatic trust in
user-writable bytes. Preserve the reviewed hashes with the test evidence.

## Explicit operations

Use 64-bit native Windows PowerShell 5.1 and the existing script policy. No
`ExecutionPolicy Bypass`, elevation helper or security-policy change is supplied.
Set `$ownerSid` to the SID of the *specific standard account the administrator
and device owner selected*, not the current elevated administrator's SID.

Read-only plan (default action) and status do not compile interop, execute Node,
create files, alter ACLs or modify SCM:

```powershell
powershell.exe -NoProfile -NonInteractive -File .\windows\manage-approver.ps1 -Action Plan -OwnerSid $ownerSid
powershell.exe -NoProfile -NonInteractive -File .\windows\manage-approver.ps1 -Action Status
```

Status verifies the protected runtime manifest and reported SCM identity, but
does not inspect private state or certify service-object security/enrollment.
Native handle owner/DACL checks are mandatory before any mutating operation.
Plan describes requested changes; effective standard-account validation and
source/Node validation occur on the explicitly authorized Install path.

After explicit approval, from the administrator's elevated terminal:

```powershell
powershell.exe -NoProfile -NonInteractive -File .\windows\manage-approver.ps1 -Action Install -OwnerSid $ownerSid -BuildDir "$env:ProgramFiles\ScriptureArmorApprover-Reviewed" -NodePath "$env:ProgramFiles\ScriptureArmorApprover-Reviewed\node.exe"
```

Reinstall is supported only for the same verified owner, service marker and
runtime bytes. Code replacement, owner reassignment, reset and re-enrollment
are intentionally not implemented by this installer. A service/directory
collision or altered manifest is a refusal, never an overwrite.

Enrollment is a **separate explicit administrator/human session**. The installer
only prints an instruction of the following form and never invokes it:

```powershell
'{"cmd":"enroll","label":"Scripture Armor"}' | & "$env:ProgramFiles\ScriptureArmorApprover\ScriptureArmorApprover.exe" enroll --owner-sid $ownerSid
```

The native broker's separate admin-only channel is responsible for displaying a
new authenticator seed once to that human. Do not paste the seed into this chat,
CI output, logs or a normal-user file. The installer never reads approver state
contents, generates a seed, consumes a TOTP code, or checks enrollment by reading
the secret. The ordinary request pipe must never offer enrollment.
The stdin request above contains no secret; the successful response does. Run
it only in the approved human terminal with transcript/CI logging disabled for
that interaction, not in this installer or an assistant-driven shell.

## Uninstall and failure recovery

After explicit authorization:

```powershell
powershell.exe -NoProfile -NonInteractive -File .\windows\manage-approver.ps1 -Action Uninstall -OwnerSid $ownerSid
```

Uninstall verifies the protected manifest and a retained native SCM handle's
exact binary path, account, marker and service DACL, then stops/deletes **only
that service**. It retains all runtime files, state, enrollment, witness history
and vault data. An absent service is harmless. If stopping times out, the
registration is retained and failure is reported.

On installation failure, only a service created by that invocation is eligible
for rollback; the held handle's identity is verified again before deletion.
Prior services are never removed, and runtime/state always remain. A partial
runtime without its completed manifest is deliberately not adopted on retry.
The administrator must inspect the exact retained path and failure report or
restore the disposable VM snapshot; do not blindly delete a state directory.

## Evidence still required

`node --test windows/approver-install.test.mjs` provides static source-contract
checks. Its native PowerShell syntax test is explicitly skipped outside Windows.
Neither proves API marshaling, virtual-account startup, effective DACLs, source
copy behavior, owner isolation, rollback, reboot, enrollment or a protected
approval round trip. Record those separately on an approved disposable Windows
VM before calling this a working Windows deployment.
