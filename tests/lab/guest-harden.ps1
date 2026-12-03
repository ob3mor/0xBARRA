param([string]$Mode = 'Audit')
# Runs as SYSTEM through the Azure run command on a lab computer that is joined to the lab domain.
# Hardening on a domain member: refused without -AllowManaged, applied with it, kept across a Group Policy
# refresh, and put back exactly by Restore.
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

$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
"=== 0xBARRA Azure lab, hardening on a domain member ($Mode), " + [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + "Z ==="
"INFO | computer | " + $cs.Name + ' os=' + $os.Caption + ' build=' + $os.BuildNumber + ' as=' + [Security.Principal.WindowsIdentity]::GetCurrent().Name + ' 0xBARRA=' + ((& "$root\cli\0xBARRA.exe" status --json | Out-String | ConvertFrom-Json).version) + ' Harden.ps1 sha256=' + (Get-FileHash -LiteralPath $harden -Algorithm SHA256).Hash

Check 'the computer is a member of a domain, and its secure channel to the domain works' {
    if (-not $cs.PartOfDomain -or $cs.DomainRole -notin 1, 3) { throw ('PartOfDomain=' + $cs.PartOfDomain + ' DomainRole=' + $cs.DomainRole) }
    if (-not (Test-ComputerSecureChannel)) { throw 'the secure channel to the domain is broken' }
    'domain=' + $cs.Domain + ' role=' + $cs.DomainRole + ' (member server) secure_channel=ok'
}
Check 'record the policy baseline; no hardening is applied' {
    $receipt = Get-Receipt
    if ($receipt -and $receipt.state -cne 'restored') { throw ('a hardening receipt is already applied: ' + $receipt.id) }
    $ctx.Baseline = Get-PolicySnapshot
    # The exact baseline is on the guest's disk before anything is changed.
    $folder = 'C:\BarraLab'; if (-not (Test-Path $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    $saved = Join-Path $folder ('harden-baseline-' + $Mode + '-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '.json')
    [IO.File]::WriteAllText($saved, ($ctx.Baseline | ConvertTo-Json -Depth 3))
    $asr = $ctx.Baseline.Asr; if ($asr -eq '-,-,-,-,-,-,-,-,-') { $asr = 'none' }
    'registry=[' + $ctx.Baseline.RegistryShort + '] asr=[' + $asr + '] applocker_chars=' + $ctx.Baseline.Effective.Length + ' local_applocker_chars=' + $ctx.Baseline.Local.Length + ' saved=' + $saved
}
Check 'Preview is read-only on a domain member' {
    $ran = Invoke-Harden @('-Action', 'Preview', '-Mode', $Mode)
    if ($ran.ExitCode -ne 0) { throw ('Preview exited ' + $ran.ExitCode + ': ' + (Short $ran.All)) }
    $preview = $ran.Output | ConvertFrom-Json
    $diff = @(Compare-PolicySnapshot $ctx.Baseline (Get-PolicySnapshot))
    if ($diff.Count -gt 0) { throw ('Preview changed something: ' + ($diff -join '; ')) }
    'defender=' + $preview.defender + ' applocker=' + $preview.appLocker + ' registry_changes=' + @(@($preview.registry) | Where-Object { $_.change }).Count + ' asr_changes=' + @(@($preview.attackSurfaceReduction) | Where-Object { $_.change }).Count
}
Check 'Apply without -AllowManaged is refused and changes nothing' {
    $before = Get-Receipt
    $ran = Invoke-Harden @('-Action', 'Apply', '-Mode', $Mode, '-ConfirmChange')
    if ($ran.ExitCode -eq 0) { throw 'Apply ran on a domain member without -AllowManaged' }
    if ($ran.Squeezed -notmatch 'joinedtoadomain' -or $ran.Squeezed -notmatch 'Nothingwaschanged') { throw ('refused, but not for the domain: ' + (Short $ran.All)) }
    $after = Get-Receipt
    if ([string]$after.id -ne [string]$before.id -or [string]$after.state -ne [string]$before.state) { throw 'a receipt was written' }
    $diff = @(Compare-PolicySnapshot $ctx.Baseline (Get-PolicySnapshot))
    if ($diff.Count -gt 0) { throw ('the refusal changed something: ' + ($diff -join '; ')) }
    if ($ran.Squeezed -notmatch 'Add-AllowManagedifthisisintended') { throw ('the refusal does not name -AllowManaged: ' + (Short $ran.All)) }
    'exit=' + $ran.ExitCode + '; the message says the computer is joined to a domain, that nothing was changed, and to add -AllowManaged if this is intended; no new receipt was written, and the policy is equal to the baseline'
}
Check "Apply $Mode with -AllowManaged warns, commits and reads back" {
    $ran = Invoke-Harden @('-Action', 'Apply', '-Mode', $Mode, '-ConfirmChange', '-AllowManaged')
    $receipt = Get-Receipt
    if ($ran.ExitCode -ne 0) { throw ('Apply exited ' + $ran.ExitCode + ': ' + (Short $ran.All)) }
    if ($ran.Squeezed -notmatch 'Centralpolicymayoverridetheselocalsettings') { throw ('no warning about central policy: ' + (Short $ran.All)) }
    if ($null -eq $receipt -or $receipt.state -ne 'committed' -or $receipt.mode -ne $Mode) { throw 'hardening.json is not a committed receipt for this mode' }
    $ctx.Id = [string]$receipt.id
    $problems = @()
    $now = Get-RegistryText
    foreach ($want in 'EnableSmartScreen=1', 'NoDriveTypeAutoRun=255', 'NoAutorun=1', 'EnableScriptBlockLogging=1', 'ProcessCreationIncludeCmdLine_Enabled=1') { if (($now -split ';') -notcontains $want) { $problems += "not $want" } }
    $asr = Get-AsrText
    $allowed = @('1', '2', '6'); if ($Mode -eq 'Enforce') { $allowed = @('1') }
    if ($asr -eq 'unreadable') { if (@($receipt.skipped).Count -eq 0) { $problems += 'ASR unreadable, nothing skipped' } }
    else { foreach ($action in $asr.Split(',')) { if ($allowed -notcontains $action) { $problems += "ASR actions $asr"; break } } }
    $modes = Get-AppLockerModes
    $expected = 'AuditOnly'; if ($Mode -eq 'Enforce') { $expected = 'Enabled' }
    if ($receipt.appLocker.changed) { if ($modes -cne "Exe=$expected,Msi=$expected,Script=$expected") { $problems += "AppLocker $modes" } }
    elseif (@($receipt.skipped).Count -eq 0) { $problems += 'AppLocker untouched, nothing skipped' }
    if ($problems.Count -gt 0) { throw ('applied but not read back as expected: ' + ($problems -join '; ')) }
    $ctx.Applied = Get-PolicySnapshot
    'id=' + $receipt.id + ' skipped=[' + (@($receipt.skipped) -join '; ') + '] asr_actions=[' + $asr + '] applocker=[' + $modes + '] appidsvc=' + (Get-Service AppIDSvc).Status
}
Check 'a Group Policy refresh from the domain leaves the applied settings in place' {
    if (-not $ctx.Applied) { throw 'nothing was applied' }
    $said = & "$env:SystemRoot\System32\gpupdate.exe" /target:computer /force /wait:120 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw ('gpupdate exited ' + $LASTEXITCODE + ': ' + (Short $said)) }
    Start-Sleep -Seconds 10
    $diff = @(Compare-PolicySnapshot $ctx.Applied (Get-PolicySnapshot))
    if ($diff.Count -gt 0) { throw ('after gpupdate: ' + ($diff -join '; ')) }
    'gpupdate /force exit=0; registry, ASR and AppLocker as applied (this lab domain has only the two default policies)'
}
Check 'Restore returns the exact baseline' {
    if (-not $ctx.Id) { throw 'nothing was applied' }
    $ran = Invoke-Harden @('-Action', 'Restore', '-Snapshot', $ctx.Id, '-ConfirmChange')
    if ($ran.ExitCode -ne 0) { throw ('Restore exited ' + $ran.ExitCode + ': ' + (Short $ran.All)) }
    if ((Get-Receipt).state -ne 'restored') { throw ('receipt state is ' + (Get-Receipt).state) }
    $clock = [Diagnostics.Stopwatch]::StartNew(); $diff = @('not compared')
    while ($clock.Elapsed.TotalSeconds -lt 240) { $diff = @(Compare-PolicySnapshot $ctx.Baseline (Get-PolicySnapshot)); if ($diff.Count -eq 0) { break }; Start-Sleep -Seconds 5 }
    if ($diff.Count -gt 0) { throw ('differs from the baseline: ' + ($diff -join '; ')) }
    'registry, ASR and AppLocker match the baseline after ' + [int]$clock.Elapsed.TotalSeconds + ' s, receipt=restored, appidsvc=' + (Get-Service AppIDSvc).Status
}
"=== DONE harden $Mode, failed=$($script:failed) ==="
