<#
.SYNOPSIS
Applies native Windows policy that stops unknown files from running, with an exact rollback.

.DESCRIPTION
Three native controls, none of which needs an EDR agent:
  AppLocker        Standard users run programs, installers and scripts only from Windows, Program Files
                   or a Microsoft-signed publisher. Downloads, Desktop, Temp and AppData are not allowed.
  Defender ASR     Blocks Office child processes, obfuscated scripts, script-launched downloads, unsigned
                   programs from USB, and process creation through PsExec and WMI.
  Registry policy  SmartScreen, AutoRun off, Windows Script Host off (Enforce only), PowerShell script
                   block logging and process command-line auditing.

Audit changes nothing a user can feel: AppLocker and ASR only log what they would have blocked. Review those
events, then apply Enforce. Preview is read-only. Apply saves the prior value of everything it touches before
it changes anything, and Restore puts each one back. A setting that is already stronger is left alone.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Preview','Apply','Restore')][string]$Action,
    [ValidateSet('Audit','Enforce')][string]$Mode = 'Audit',
    [Guid]$Snapshot,
    [switch]$ConfirmChange,
    [switch]$AllowManaged
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1.' }

$ownedPrefix = '0xBARRA '
$asrRules = [ordered]@{
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Office applications creating child processes'
    '3b576869-a4ec-4529-8536-b80a7769e899' = 'Office applications creating executable content'
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Potentially obfuscated scripts'
    'd3e037e1-3eb8-44c8-a917-57927947596d' = 'JavaScript or VBScript launching downloaded executables'
    'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Executable content from email and webmail'
    'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'Process creation from PsExec and WMI'
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Untrusted and unsigned processes from USB'
    '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Win32 API calls from Office macros'
    'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Persistence through WMI event subscription'
}

function Get-RegistryPlan([string]$Mode) {
    $windows = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
    $current = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'
    $level = 'Warn'
    if ($Mode -eq 'Enforce') { $level = 'Block' }
    $plan = @(
        @{ Path = "$windows\System"; Name = 'EnableSmartScreen'; Value = 1; Kind = 'DWord'; Stronger = @() }
        @{ Path = "$windows\System"; Name = 'ShellSmartScreenLevel'; Value = $level; Kind = 'String'; Stronger = @('Block') }
        @{ Path = "$current\Explorer"; Name = 'NoDriveTypeAutoRun'; Value = 255; Kind = 'DWord'; Stronger = @() }
        @{ Path = "$current\Explorer"; Name = 'NoAutorun'; Value = 1; Kind = 'DWord'; Stronger = @() }
        @{ Path = "$windows\PowerShell\ScriptBlockLogging"; Name = 'EnableScriptBlockLogging'; Value = 1; Kind = 'DWord'; Stronger = @() }
        @{ Path = "$current\System\Audit"; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Value = 1; Kind = 'DWord'; Stronger = @() }
    )
    if ($Mode -eq 'Enforce') {
        $plan += @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings'; Name = 'Enabled'; Value = 0; Kind = 'DWord'; Stronger = @() }
    }
    foreach ($item in $plan) {
        $now = Save-RegistryValue -Path $item.Path -Name $item.Name
        $item.Current = $now
        $item.Change = -not ($now.Present -and ($now.Value -eq $item.Value -or $now.Value -in $item.Stronger))
        if ($item.Change -and $now.Present -and $now.Kind -notin @('DWord','String','ExpandString','QWord')) {
            throw "Unexpected existing registry type at $($item.Path)\$($item.Name)."
        }
    }
    return ,$plan
}

# Rule identifier to current action (0 off, 1 block, 2 audit, 6 warn). Null when Defender cannot be read.
function Get-AsrState {
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { return $null }
    try {
        $status = Get-MpComputerStatus
        if (-not $status.AMServiceEnabled -or -not $status.AntivirusEnabled) { return $null }
        $preference = Get-MpPreference
        $ids = @($preference.AttackSurfaceReductionRules_Ids)
        $actions = @($preference.AttackSurfaceReductionRules_Actions)
        $state = @{}
        for ($i = 0; $i -lt $ids.Count; $i++) {
            if ($ids[$i]) { $state[([string]$ids[$i]).ToLowerInvariant()] = [int]$actions[$i] }
        }
        return $state
    } catch {
        return $null
    }
}

function Get-AsrPlan([string]$Mode, $State) {
    $target = 2
    if ($Mode -eq 'Enforce') { $target = 1 }
    foreach ($id in $asrRules.Keys) {
        $now = $null
        if ($State -and $State.ContainsKey($id)) { $now = $State[$id] }
        # Never weaken: a rule that already blocks stays, and Audit does not replace Warn.
        $change = $null -ne $State -and $now -ne 1 -and $now -ne $target -and -not ($target -eq 2 -and $now -eq 6)
        @{ Id = $id; Name = $asrRules[$id]; Current = $now; Target = $target; Change = $change }
    }
}

function Set-AsrRule([string]$Id, $Action) {
    if ($null -eq $Action) {
        Remove-MpPreference -AttackSurfaceReductionRules_Ids $Id
    } else {
        Add-MpPreference -AttackSurfaceReductionRules_Ids $Id -AttackSurfaceReductionRules_Actions ([int]$Action)
    }
    $state = Get-AsrState
    $actual = $null
    if ($state -and $state.ContainsKey($Id)) { $actual = $state[$Id] }
    if ($actual -ne $Action -and -not ($null -eq $Action -and $actual -eq 0)) { throw "ASR rule $Id did not take the requested action." }
}

function Get-AppLockerXml([string]$Mode) {
    $enforcement = 'AuditOnly'
    if ($Mode -eq 'Enforce') { $enforcement = 'Enabled' }
    # Folders inside Windows that a standard user can write to. Allowing %WINDIR%\* without these
    # exceptions would let a user drop a program there and run it.
    $writable = @('%SYSTEM32%\catroot2\*','%SYSTEM32%\com\dmp\*','%SYSTEM32%\FxsTmp\*','%SYSTEM32%\spool\drivers\color\*',
        '%SYSTEM32%\spool\PRINTERS\*','%SYSTEM32%\spool\SERVERS\*','%SYSTEM32%\Tasks\*','%WINDIR%\Debug\*',
        '%WINDIR%\PCHEALTH\ERRORREP\*','%WINDIR%\Registration\*','%WINDIR%\SysWOW64\com\dmp\*','%WINDIR%\SysWOW64\FxsTmp\*',
        '%WINDIR%\SysWOW64\Tasks\*','%WINDIR%\Tasks\*','%WINDIR%\Temp\*','%WINDIR%\tracing\*')
    $exceptions = '<Exceptions>' + (($writable | ForEach-Object { "<FilePathCondition Path=`"$_`" />" }) -join '') + '</Exceptions>'
    $microsoft = '<Conditions><FilePublisherCondition PublisherName="O=MICROSOFT CORPORATION, L=REDMOND, S=WASHINGTON, C=US" ' +
        'ProductName="*" BinaryName="*"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions>'
    $rule = {
        param([string]$Id, [string]$Name, [string]$Sid, [string]$Path, [string]$Extra)
        "<FilePathRule Id=`"$Id`" Name=`"$ownedPrefix$Name`" Description=`"`" UserOrGroupSid=`"$Sid`" Action=`"Allow`">" +
            "<Conditions><FilePathCondition Path=`"$Path`" /></Conditions>$Extra</FilePathRule>"
    }
    $publisher = {
        param([string]$Id)
        "<FilePublisherRule Id=`"$Id`" Name=`"${ownedPrefix}allow Microsoft-signed`" Description=`"`" UserOrGroupSid=`"S-1-1-0`" Action=`"Allow`">$microsoft</FilePublisherRule>"
    }
    @"
<AppLockerPolicy Version="1">
<RuleCollection Type="Exe" EnforcementMode="$enforcement">
$(& $rule 'b1a0e001-0b0a-4a00-9a00-0000ba77a001' 'allow Windows' 'S-1-1-0' '%WINDIR%\*' $exceptions)
$(& $rule 'b1a0e001-0b0a-4a00-9a00-0000ba77a002' 'allow Program Files' 'S-1-1-0' '%PROGRAMFILES%\*' '')
$(& $rule 'b1a0e001-0b0a-4a00-9a00-0000ba77a003' 'allow administrators' 'S-1-5-32-544' '*' '')
$(& $publisher 'b1a0e001-0b0a-4a00-9a00-0000ba77a004')
</RuleCollection>
<RuleCollection Type="Msi" EnforcementMode="$enforcement">
$(& $rule 'b1a0e001-0b0a-4a00-9a00-0000ba77a011' 'allow Windows Installer cache' 'S-1-1-0' '%WINDIR%\Installer\*' '')
$(& $rule 'b1a0e001-0b0a-4a00-9a00-0000ba77a012' 'allow administrators' 'S-1-5-32-544' '*' '')
$(& $publisher 'b1a0e001-0b0a-4a00-9a00-0000ba77a013')
</RuleCollection>
<RuleCollection Type="Script" EnforcementMode="$enforcement">
$(& $rule 'b1a0e001-0b0a-4a00-9a00-0000ba77a021' 'allow Windows' 'S-1-1-0' '%WINDIR%\*' $exceptions)
$(& $rule 'b1a0e001-0b0a-4a00-9a00-0000ba77a022' 'allow Program Files' 'S-1-1-0' '%PROGRAMFILES%\*' '')
$(& $rule 'b1a0e001-0b0a-4a00-9a00-0000ba77a023' 'allow administrators' 'S-1-5-32-544' '*' '')
$(& $publisher 'b1a0e001-0b0a-4a00-9a00-0000ba77a024')
</RuleCollection>
</AppLockerPolicy>
"@
}

# 'empty', 'owned' (only rules this script wrote), 'foreign' (someone else's rules) or 'unknown'.
function Get-AppLockerState {
    try {
        Import-Module AppLocker -ErrorAction Stop
        [xml]$local = Get-AppLockerPolicy -Local -Xml
        $rules = @($local.SelectNodes('/AppLockerPolicy/RuleCollection/*'))
        if ($rules.Count -eq 0) { return @{ State = 'empty'; Xml = $local.OuterXml } }
        $foreign = @($rules | Where-Object { -not $_.GetAttribute('Name').StartsWith($ownedPrefix) })
        $state = 'owned'
        if ($foreign.Count) { $state = 'foreign' }
        return @{ State = $state; Xml = $local.OuterXml }
    } catch {
        return @{ State = 'unknown'; Xml = $null }
    }
}

function Get-PolicyFingerprint([string]$Xml) {
    $document = New-Object Xml.XmlDocument
    $document.PreserveWhitespace = $false
    $document.LoadXml($Xml)
    $document.OuterXml
}

# AppLocker compiles local policy through a scheduled task. Run it now instead of waiting for it.
# Windows starts that task by itself as well, and the task queues: started while a run is in progress, the new
# run waits behind it. One run has taken from one second to more than three minutes on the same computer.
# So a run that is in progress is waited for first, and then one run is started and waited for.
function Invoke-PolicyConversion {
    & (Join-Path ([Environment]::SystemDirectory) 'gpupdate.exe') /target:computer /force /wait:60 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Group Policy refresh failed with code $LASTEXITCODE." }
    $task = Get-ScheduledTask -TaskPath '\Microsoft\Windows\AppID\' -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskName -match 'PolicyConverter' -and $_.State -ne 'Disabled' } | Select-Object -First 1
    if ($null -eq $task) { return }
    $limit = 600
    $wait = {
        param([string]$Which)
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while ((Get-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath).State -eq 'Running') {
            if ($clock.Elapsed.TotalSeconds -ge $limit) {
                throw "Windows was still compiling the AppLocker policy after $limit seconds ($Which). Wait a few minutes and run this again."
            }
            Start-Sleep -Seconds 1
        }
    }
    & $wait 'a run that was already in progress'
    Start-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath
    Start-Sleep -Seconds 1
    & $wait 'the run this script started'
}

function Set-LocalAppLocker([string]$Xml, [string]$Scratch) {
    [IO.File]::WriteAllText($Scratch, $Xml, (New-Object Text.UTF8Encoding $false))
    try {
        Set-AppLockerPolicy -XmlPolicy $Scratch
        Invoke-PolicyConversion
    } finally {
        [IO.File]::Delete($Scratch)
    }
}

# Reads the local policy back: all three collections present in the expected mode, holding only 0xBARRA rules.
function Assert-OwnedAppLocker([string]$Mode) {
    $expected = 'AuditOnly'
    if ($Mode -eq 'Enforce') { $expected = 'Enabled' }
    [xml]$local = Get-AppLockerPolicy -Local -Xml
    foreach ($type in 'Exe','Msi','Script') {
        $collection = $local.SelectSingleNode("/AppLockerPolicy/RuleCollection[@Type='$type']")
        $rules = @()
        if ($null -ne $collection) { $rules = @($collection.SelectNodes('*')) }
        if ($null -eq $collection -or $collection.GetAttribute('EnforcementMode') -cne $expected -or $rules.Count -lt 3 -or
            @($rules | Where-Object { -not $_.GetAttribute('Name').StartsWith($ownedPrefix) }).Count) {
            throw "Local AppLocker $type rules were not applied as written."
        }
    }
}

# Puts back everything a receipt recorded. Each control is restored on its own so one failure does not strand the rest.
function Restore-Hardening($Receipt, [string]$State) {
    $failures = @()
    $entries = @($Receipt.registry)
    [Array]::Reverse($entries)
    foreach ($baseline in $entries) {
        try { Restore-RegistryValue -Baseline $baseline } catch { $failures += "registry $($baseline.Path)\$($baseline.Name)" }
    }
    foreach ($property in $Receipt.asr.PSObject.Properties) {
        try { Set-AsrRule $property.Name $property.Value } catch { $failures += "ASR $($property.Name)" }
    }
    if ($Receipt.appLocker.changed) {
        try {
            $baseline = [IO.File]::ReadAllText((Join-Path $State $Receipt.appLocker.baseline))
            $scratch = Join-Path $State 'applocker-apply.xml'
            # Step down to audit while the Application Identity service is still running. Clearing an enforced
            # policy in one step can leave the driver enforcing its cached copy.
            if ((Get-AppLockerState).State -eq 'owned') { Set-LocalAppLocker (Get-AppLockerXml 'Audit') $scratch }
            Set-LocalAppLocker $baseline $scratch
            # Both sides come from Get-AppLockerPolicy, so the same policy serializes the same way.
            if ((Get-PolicyFingerprint (Get-AppLockerPolicy -Local -Xml)) -ne (Get-PolicyFingerprint $baseline)) {
                throw 'Local AppLocker policy does not match the saved baseline.'
            }
            if (-not $Receipt.appLocker.serviceWasRunning) { Stop-Service AppIDSvc -ErrorAction SilentlyContinue }
        } catch {
            # With the reason: "AppLocker local policy" alone left nothing to act on.
            $failures += "AppLocker local policy ($(([string]$_.Exception.Message).TrimEnd('.')))"
        }
    }
    if ($failures.Count) { throw "Rollback is incomplete: $($failures -join '; '). The snapshot is kept. Fix the cause and run Restore again." }
}

$registryPlan = Get-RegistryPlan $Mode
$asrState = Get-AsrState
$asrPlan = @(Get-AsrPlan $Mode $asrState)
$appLocker = Get-AppLockerState

if ($Action -eq 'Preview') {
    $defender = 'readable'
    if ($null -eq $asrState) { $defender = 'not readable or not active: ASR rules would be skipped' }
    $lockerNote = switch ($appLocker.State) {
        'empty' { "would install 0xBARRA rules in $Mode mode" }
        'owned' { '0xBARRA rules are already installed and would be left untouched: restore the earlier snapshot first' }
        'foreign' { 'existing local rules found: AppLocker would be left untouched' }
        default { 'not readable from this session (needs elevation): decided at Apply' }
    }
    [ordered]@{
        mode = $Mode
        registry = @($registryPlan | ForEach-Object {
            [ordered]@{ value = "$($_.Path)\$($_.Name)"; current = $_.Current.Value; target = $_.Value; change = $_.Change }
        })
        defender = $defender
        attackSurfaceReduction = @($asrPlan | ForEach-Object {
            [ordered]@{ rule = $_.Name; id = $_.Id; current = $_.Current; target = $_.Target; change = $_.Change }
        })
        appLocker = $lockerNote
        note = 'Read-only preview. Nothing was changed.'
    } | ConvertTo-Json -Depth 6
    return
}

Assert-BarraAdministrator
$state = Join-Path (Get-BarraRoot) 'state'
$receiptPath = Join-Path $state 'hardening.json'
$lock = Open-BarraLock $state
try {
    $receipt = $null
    if (Test-Path -LiteralPath $receiptPath) {
        $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
        if ($receipt.schemaVersion -ne 1 -or $receipt.state -cnotin @('pending','committed','restored')) {
            throw 'Unrecognized hardening snapshot.'
        }
    }
    $save = {
        param($Record, [string]$Status)
        $Record.state = $Status
        $Record.changedAt = [DateTimeOffset]::UtcNow.ToString('o')
        Write-BarraAtomic $receiptPath ([Text.Encoding]::UTF8.GetBytes(($Record | ConvertTo-Json -Depth 6)))
    }

    if ($Action -eq 'Restore') {
        if (-not $ConfirmChange -or -not $receipt -or $Snapshot -eq [Guid]::Empty -or $Snapshot -ne [Guid]$receipt.id) {
            throw 'Provide the matching snapshot ID and -ConfirmChange.'
        }
        if ($receipt.state -cne 'restored') {
            Restore-Hardening $receipt $state
            & $save $receipt 'restored'
        }
        Get-Content -LiteralPath $receiptPath -Raw
        return
    }

    if (-not $ConfirmChange) { throw 'Review the Preview output, then add -ConfirmChange.' }
    if ($receipt -and $receipt.state -cne 'restored') {
        throw "Snapshot $($receipt.id) is still applied. Restore it before applying again, including to move from Audit to Enforce."
    }
    Assert-BarraStandalone $AllowManaged

    $id = [Guid]::NewGuid().ToString('D')
    $lockerChanges = $appLocker.State -eq 'empty'
    $baselineFile = "hardening-$id-applocker.xml"
    $asrBaseline = @{}
    foreach ($rule in ($asrPlan | Where-Object { $_.Change })) { $asrBaseline[$rule.Id] = $rule.Current }
    $record = @{
        schemaVersion = 1; id = $id; mode = $Mode; state = 'pending'; changedAt = ''
        registry = @($registryPlan | Where-Object { $_.Change } | ForEach-Object { $_.Current })
        asr = $asrBaseline
        appLocker = @{ changed = $lockerChanges; baseline = $baselineFile; serviceWasRunning = $false }
        skipped = @()
    }
    if ($null -eq $asrState) { $record.skipped += 'Defender is not active or not readable: no ASR rule was set.' }
    if (-not $lockerChanges) { $record.skipped += "Local AppLocker policy is '$($appLocker.State)': left untouched." }
    if ($lockerChanges) {
        $record.appLocker.serviceWasRunning = (Get-Service AppIDSvc).Status -eq 'Running'
        [IO.File]::WriteAllText((Join-Path $state $baselineFile), $appLocker.Xml, (New-Object Text.UTF8Encoding $false))
    }
    # The baseline is on disk before the first change, so an interrupted run can still be restored.
    & $save $record 'pending'
    $saved = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
    try {
        foreach ($item in ($registryPlan | Where-Object { $_.Change })) {
            # Never New-Item -Force on a key that exists: the registry provider deletes the key and everything in it first.
            if (-not (Test-Path -LiteralPath $item.Path)) { New-Item -Path $item.Path -Force | Out-Null }
            New-ItemProperty -Path $item.Path -Name $item.Name -Value $item.Value -PropertyType $item.Kind -Force | Out-Null
            if ((Save-RegistryValue -Path $item.Path -Name $item.Name).Value -ne $item.Value) { throw "Registry value $($item.Name) was not applied." }
        }
        # Read every value back once all are written, so a later write that disturbed an earlier one is caught.
        foreach ($item in ($registryPlan | Where-Object { $_.Change })) {
            if ((Save-RegistryValue -Path $item.Path -Name $item.Name).Value -ne $item.Value) { throw "Registry value $($item.Name) did not persist." }
        }
        foreach ($rule in ($asrPlan | Where-Object { $_.Change })) { Set-AsrRule $rule.Id $rule.Target }
        if ($lockerChanges) {
            Start-Service AppIDSvc
            Set-LocalAppLocker (Get-AppLockerXml $Mode) (Join-Path $state 'applocker-apply.xml')
            Assert-OwnedAppLocker $Mode
        }
        & $save $saved 'committed'
    } catch {
        $failure = $_
        try { Restore-Hardening $saved $state; & $save $saved 'restored' } catch { Write-Warning $_.Exception.Message }
        throw $failure
    }
    Get-Content -LiteralPath $receiptPath -Raw
} finally {
    $lock.Dispose()
}
