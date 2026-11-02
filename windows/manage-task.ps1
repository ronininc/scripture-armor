# Invoked by windows-service.mjs. No elevation and no execution-policy override.
# Inputs are JSON data on stdin, never interpolated PowerShell source.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

function Output-Json($Value) {
    [Console]::Out.WriteLine(($Value | ConvertTo-Json -Depth 8 -Compress))
}

function Assert-LocalPath([string]$Value, [string]$Label) {
    if ($Value -notmatch '^[A-Za-z]:\\' -or $Value.Substring(2).Contains(':') -or $Value -match '[\x00\r\n"]') {
        throw "$Label must be an absolute local drive path."
    }
}

function Get-OwnedTask($InputData, [string]$OwnerSid) {
    # Enumerate exactly the root task folder, then compare literally (no wildcards).
    $matches = @(Get-ScheduledTask -TaskPath '\' -ErrorAction Stop | Where-Object { $_.TaskName -ceq $InputData.taskName })
    if ($matches.Count -eq 0) { return $null }
    if ($matches.Count -ne 1) { throw 'Ambiguous task name; no task was changed.' }
    $task = $matches[0]
    $registeredSid = $null
    try {
        if ($task.Principal.UserId -match '^S-\d-') { $registeredSid = $task.Principal.UserId }
        else { $registeredSid = (New-Object System.Security.Principal.NTAccount($task.Principal.UserId)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
    } catch { throw 'Cannot verify the existing task owner; no task was changed.' }
    $actions = @($task.Actions)
    $expectedDescription = $InputData.marker + '; owner=' + $OwnerSid
    if ($task.Description -cne $expectedDescription -or $registeredSid -ne $OwnerSid -or
        [string]$task.Principal.LogonType -ne 'Interactive' -or [string]$task.Principal.RunLevel -ne 'Limited' -or
        $actions.Count -ne 1 -or $actions[0].Execute -ine $InputData.nodePath -or
        $actions[0].Arguments -cne $InputData.arguments -or $actions[0].WorkingDirectory -ine $InputData.workingDirectory) {
        throw 'Task name belongs to a different or modified task. Refusing to replace, stop or remove it; inspect Task Scheduler manually.'
    }
    return $task
}

try {
    if ($PSVersionTable.PSVersion.Major -lt 5) { throw 'Windows PowerShell 5.1 or later is required.' }
    $data = [Console]::In.ReadToEnd() | ConvertFrom-Json
    if ($data.command -notin @('install', 'uninstall', 'status')) { throw 'Invalid operation.' }
    if ($data.taskName -notmatch '^ScriptureArmorVault-[a-f0-9]{16}$' -or $data.marker -notmatch '^Scripture Armor per-user vault v1:[a-f0-9]{64}$') {
        throw 'Invalid managed task identity.'
    }
    foreach ($field in @('identityDir', 'nodePath', 'vaultPath', 'workingDirectory')) {
        Assert-LocalPath ([string]$data.$field) $field
    }
    if ($data.arguments -match '[\x00\r\n]') { throw 'Invalid task arguments.' }
    $currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $ownerSid = $currentIdentity.User.Value
    # An administrator's elevated token is deliberately not used for this per-user install.
    $principal = New-Object System.Security.Principal.WindowsPrincipal($currentIdentity)
    if ($data.command -eq 'install' -and $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run install from a normal, non-elevated terminal as the intended owner. No task was created.'
    }
    Import-Module ScheduledTasks -ErrorAction Stop
    $task = Get-OwnedTask $data $ownerSid
    if ($data.command -eq 'status') {
        if ($null -eq $task) { Output-Json @{ installed = $false; task_name = $data.taskName; scope = 'current-user-logon' }; exit 0 }
        $info = Get-ScheduledTaskInfo -TaskName $data.taskName -TaskPath '\'
        Output-Json @{ installed = $true; task_name = $data.taskName; scope = 'current-user-logon'; state = [string]$task.State;
            last_result = $info.LastTaskResult; last_run = $info.LastRunTime.ToString('o'); owner_sid = $ownerSid }
        exit 0
    }
    if ($data.command -eq 'uninstall') {
        if ($null -eq $task) { Output-Json @{ installed = $false; removed = $false; task_name = $data.taskName; data_retained = $true }; exit 0 }
        if ([string]$task.State -eq 'Running') {
            Stop-ScheduledTask -TaskName $data.taskName -TaskPath '\'
            $deadline = [DateTime]::UtcNow.AddSeconds(10)
            do {
                Start-Sleep -Milliseconds 200
                $task = Get-OwnedTask $data $ownerSid
            } while ($null -ne $task -and [string]$task.State -eq 'Running' -and [DateTime]::UtcNow -lt $deadline)
            if ($null -ne $task -and [string]$task.State -eq 'Running') { throw 'Task did not stop within 10 seconds; it has not been unregistered. No files were deleted.' }
        }
        if ($null -ne $task) { Unregister-ScheduledTask -TaskName $data.taskName -TaskPath '\' -Confirm:$false }
        Output-Json @{ installed = $false; removed = $true; task_name = $data.taskName; data_retained = $true }
        exit 0
    }
    foreach ($file in @($data.nodePath, $data.vaultPath, (Join-Path $data.identityDir 'identity.json'))) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Required file missing: $file. No task was created." }
    }
    if (-not (Test-Path -LiteralPath $data.workingDirectory -PathType Container)) { throw 'Package directory is missing. No task was created.' }
    $created = $false
    if ($null -eq $task) {
        $action = New-ScheduledTaskAction -Execute $data.nodePath -Argument $data.arguments -WorkingDirectory $data.workingDirectory
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $ownerSid
        $runAs = New-ScheduledTaskPrincipal -UserId $ownerSid -LogonType Interactive -RunLevel Limited
        # No machine power policy change or wake timer. Task continues on battery.
        $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
            -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        $definition = New-ScheduledTask -Action $action -Trigger $trigger -Principal $runAs -Settings $settings `
            -Description ($data.marker + '; owner=' + $ownerSid)
        # Do not use -Force: a concurrent/colliding task is never overwritten.
        Register-ScheduledTask -TaskName $data.taskName -TaskPath '\' -InputObject $definition | Out-Null
        $created = $true
    }
    try {
        $task = Get-OwnedTask $data $ownerSid
        if ([string]$task.State -ne 'Running') { Start-ScheduledTask -TaskName $data.taskName -TaskPath '\' }
    } catch {
        if ($created) {
            # Roll back only the just-created registration, not identity or user data.
            $verified = Get-OwnedTask $data $ownerSid
            if ($null -ne $verified -and [string]$verified.State -ne 'Running') {
                Unregister-ScheduledTask -TaskName $data.taskName -TaskPath '\' -Confirm:$false
            }
        }
        throw
    }
    Output-Json @{ installed = $true; created = $created; task_name = $data.taskName; scope = 'current-user-logon'; owner_sid = $ownerSid;
        note = 'Starts at owner logon, not before login. Not a Windows SCM service. Identity and all vault data remain local.' }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
