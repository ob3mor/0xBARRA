param([string]$Modes = 'Audit+Enforce')
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles '0xBARRA'
$harden = Join-Path $root 'admin\Harden.ps1'
$receiptPath = Join-Path $root 'state\hardening.json'
$script:failed = 0
$ctx = @{}
function Check([string]$Name, [scriptblock]$Body) {
    try { $detail = [string](@(& $Body) | Select-Object -Last 1); "PASS | $Name | $detail" }
    catch { $script:failed++; "FAIL | $Name | " + (([string]$_.Exception.Message) -replace '\s+', ' ') + ' [line ' + $_.InvocationInfo.ScriptLineNumber + ']' }
}
$RegistryPolicy = @(
    @{ Sub = 'SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'EnableSmartScreen' }
    @{ Sub = 'SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'ShellSmartScreenLevel' }
    @{ Sub = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name = 'NoDriveTypeAutoRun' }
    @{ Sub = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name = 'NoAutorun' }
    @{ Sub = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging' }
    @{ Sub = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled' }
    @{ Sub = 'SOFTWARE\Microsoft\Windows Script Host\Settings'; Name = 'Enabled' }
)
$AsrIds = @(
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a', '3b576869-a4ec-4529-8536-b80a7769e899', '5beb7efe-fd9a-4556-801d-275e5ffc04cc',
    'd3e037e1-3eb8-44c8-a917-57927947596d', 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', 'd1e49aac-8f56-4280-b9ba-993a6d77406c',
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b', 'e6db77e5-3df2-4cf1-b95a-636979351e5b'
)
function Get-RegistryText([switch]$WithKind) {
    $parts = foreach ($item in $RegistryPolicy) {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($item.Sub)
        if ($null -eq $key) { $item.Name + '=<absent>'; continue }
        try {
            if (@($key.GetValueNames()) -notcontains $item.Name) { $item.Name + '=<absent>'; continue }
            $value = $key.GetValue($item.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($WithKind) { $item.Name + '=' + [string]$value + '(' + [string]$key.GetValueKind($item.Name) + ')' } else { $item.Name + '=' + [string]$value }
        } finally { $key.Close() }
    }
    @($parts) -join ';'
}
function Get-AsrText {
    try {
        $preference = Get-MpPreference
        $ids = @($preference.AttackSurfaceReductionRules_Ids); $actions = @($preference.AttackSurfaceReductionRules_Actions)
        $map = @{}
        for ($index = 0; $index -lt $ids.Count; $index++) { if ($ids[$index]) { $map[([string]$ids[$index]).ToLowerInvariant()] = [string][int]$actions[$index] } }
        (@(foreach ($id in $AsrIds) { if ($map.ContainsKey($id)) { $map[$id] } else { '-' } }) -join ',')
    } catch { 'unreadable' }
}
function Get-AppLockerText([string]$Which) {
    Import-Module AppLocker -ErrorAction Stop
    if ($Which -eq 'Local') { $xml = Get-AppLockerPolicy -Local -Xml } else { $xml = Get-AppLockerPolicy -Effective -Xml }
    $document = New-Object System.Xml.XmlDocument; $document.PreserveWhitespace = $false; $document.LoadXml([string]$xml); $document.OuterXml
}
function Get-AppLockerModes {
    $document = New-Object System.Xml.XmlDocument; $document.LoadXml((Get-AppLockerText 'Local'))
    (@(foreach ($type in @('Exe', 'Msi', 'Script')) {
        $node = $document.SelectSingleNode("/AppLockerPolicy/RuleCollection[@Type='" + $type + "']")
        if ($null -eq $node) { $type + '=absent' } else { $type + '=' + $node.GetAttribute('EnforcementMode') }
    }) -join ',')
}
function Get-PolicySnapshot {
    [pscustomobject]@{ Registry = (Get-RegistryText -WithKind); RegistryShort = (Get-RegistryText); Asr = (Get-AsrText); Local = (Get-AppLockerText 'Local'); Effective = (Get-AppLockerText 'Effective') }
}
function Compare-PolicySnapshot($Baseline, $Current) {
    if ($Baseline.Registry -ne $Current.Registry) { 'registry now [' + $Current.Registry + ']' }
    if ($Baseline.Asr -ne $Current.Asr) { 'ASR now [' + $Current.Asr + '] baseline [' + $Baseline.Asr + ']' }
    if ($Baseline.Local -cne $Current.Local) { 'local AppLocker policy differs (' + $Current.Local.Length + ' chars)' }
    if ($Baseline.Effective -cne $Current.Effective) { 'effective AppLocker policy differs (' + $Current.Effective.Length + ' chars)' }
}
# Harden.ps1 in its own Windows PowerShell, as an administrator runs it.
function Invoke-Harden([string[]]$Arguments) {
    # Standard output and standard error are kept apart: Preview's standard output is parsed as JSON.
    $errFile = Join-Path $env:TEMP ('barra-harden-' + [Guid]::NewGuid().ToString('N') + '.err')
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $text = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -File $harden @Arguments 2>$errFile | Out-String
    $code = $LASTEXITCODE; $ErrorActionPreference = $prev
    $err = ''; if (Test-Path -LiteralPath $errFile) { $err = [string](Get-Content -LiteralPath $errFile -Raw); Remove-Item -LiteralPath $errFile -Force }
    # Squeezed: console text is wrapped at the window width, so phrases are matched with all white space removed.
    [pscustomobject]@{ ExitCode = $code; Output = $text; Error = $err; All = ($text + ' ' + $err); Squeezed = (($text + $err) -replace '\s+', '') }
}
function Get-Receipt { if (Test-Path -LiteralPath $receiptPath) { Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json } }
function Short([string]$Text, [int]$Length = 260) { $one = ($Text -replace '\s+', ' ').Trim(); if ($one.Length -gt $Length) { $one.Substring(0, $Length) + '...' } else { $one } }

# Lab: Apply and Restore several times in a row on one computer, timing each, to exercise the wait for Windows'
# AppLocker policy converter that was changed in 5.1.0. Runs as SYSTEM through the Azure run command.
$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
"=== 0xBARRA Azure lab, repeated hardening rounds, " + [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + "Z ==="
"INFO | computer | " + $cs.Name + ' role=' + $cs.DomainRole + ' os=' + $os.Caption + ' build=' + $os.BuildNumber + ' as=' + [Security.Principal.WindowsIdentity]::GetCurrent().Name + ' 0xBARRA=' + ((& "$root\cli\0xBARRA.exe" status --json | Out-String | ConvertFrom-Json).version) + ' Harden.ps1 sha256=' + (Get-FileHash -LiteralPath $harden -Algorithm SHA256).Hash
function Get-Converter { $t = Get-ScheduledTask -TaskPath '\Microsoft\Windows\AppID\' -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match 'PolicyConverter' } | Select-Object -First 1; if ($t) { $i = $t | Get-ScheduledTaskInfo; 'state=' + $t.State + ' last=0x' + ([uint32]$i.LastTaskResult).ToString('X') } else { 'no task' } }
Check 'record the policy baseline; no hardening is applied' {
    $receipt = Get-Receipt
    if ($receipt -and $receipt.state -cne 'restored') { throw ('a hardening receipt is already applied: ' + $receipt.id) }
    $ctx.Baseline = Get-PolicySnapshot
    'applocker_chars=' + $ctx.Baseline.Effective.Length + ' asr=[' + $ctx.Baseline.Asr + '] converter ' + (Get-Converter)
}
$n = 0
foreach ($mode in $Modes.Split('+')) {
    $n++
    Check "round $n ($mode): Apply, then Restore to the exact baseline" {
        if (-not $ctx.Baseline) { throw 'no baseline' }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $ran = Invoke-Harden @('-Action', 'Apply', '-Mode', $mode, '-ConfirmChange', '-AllowManaged')
        $applied = [Math]::Round($clock.Elapsed.TotalSeconds, 1)
        if ($ran.ExitCode -ne 0) { throw ('Apply exited ' + $ran.ExitCode + ' after ' + $applied + ' s: ' + (Short $ran.All 400)) }
        $receipt = Get-Receipt
        if ($null -eq $receipt -or $receipt.state -ne 'committed' -or $receipt.mode -ne $mode) { throw 'no committed receipt for this mode' }
        $modes = Get-AppLockerModes
        $clock.Restart()
        $ran = Invoke-Harden @('-Action', 'Restore', '-Snapshot', [string]$receipt.id, '-ConfirmChange')
        $restored = [Math]::Round($clock.Elapsed.TotalSeconds, 1)
        if ($ran.ExitCode -ne 0) { throw ('Restore exited ' + $ran.ExitCode + ' after ' + $restored + ' s: ' + (Short $ran.All 400)) }
        if ((Get-Receipt).state -ne 'restored') { throw ('receipt state is ' + (Get-Receipt).state) }
        $clock.Restart(); $diff = @('not compared')
        while ($clock.Elapsed.TotalSeconds -lt 240) { $diff = @(Compare-PolicySnapshot $ctx.Baseline (Get-PolicySnapshot)); if ($diff.Count -eq 0) { break }; Start-Sleep -Seconds 5 }
        if ($diff.Count -gt 0) { throw ('differs from the baseline: ' + ($diff -join '; ')) }
        'apply_s=' + $applied + ' applocker=[' + $modes + '] restore_s=' + $restored + ' baseline_after_s=' + [int]$clock.Elapsed.TotalSeconds + ' receipt=restored converter ' + (Get-Converter)
    }
}
"=== DONE harden rounds, failed=$($script:failed) ==="