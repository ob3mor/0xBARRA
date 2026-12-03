#requires -Version 5.1
<#
.SYNOPSIS
Guest-side acceptance test for 0xBARRA. For a disposable, isolated VirtualBox Windows guest ONLY.

.DESCRIPTION
Run elevated in Windows PowerShell 5.1 from the virtual disc that also holds the single-file 0xBARRA.exe:

    powershell -ep bypass -file D:\Accept.ps1 -Phase main
    (restart the guest from outside)
    powershell -ep bypass -file D:\Accept.ps1 -Phase boot
    powershell -ep bypass -file D:\Accept.ps1 -Phase final

Every result line goes to COM1 (115200 8N1) and to C:\BarraAccept\accept.log:
    PASS | <check> | <detail>      FAIL | <check> | <detail>      INFO | <name> | <detail>

Every sample is inert: plain text with a deceptive name, a copy of a Windows system tool, or the unsigned
0xBARRA.exe itself. Script-pattern samples are assembled from fragments at run time and only exit.
The script installs a service, creates a local user, and changes firewall, AppLocker, Defender ASR and
registry policy. It refuses to run unless the computer model is VirtualBox and no network adapter is up.
#>
[CmdletBinding()]
param(
    [ValidateSet('main', 'boot', 'final')][string]$Phase = 'main',
    [switch]$Force,
    # Restart the guest when the phase is over. On Windows Server only an elevated process may do that,
    # and this script is the one that is elevated.
    [switch]$Restart
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Invariant = [Globalization.CultureInfo]::InvariantCulture
# The guest's regional format may use a non-Gregorian calendar. Every date and number here is invariant.
[Threading.Thread]::CurrentThread.CurrentCulture = $Invariant
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }

# ---------------------------------------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------------------------------------
$Utf8 = New-Object Text.UTF8Encoding $false
$WorkDir = 'C:\BarraAccept'
$LogPath = Join-Path $WorkDir 'accept.log'
$StatePath = Join-Path $WorkDir 'state.json'
$Bundle = 'C:\Barra'
$LabDir = 'C:\Lab'
$Root = Join-Path $env:ProgramFiles '0xBARRA'
$StateDir = Join-Path $Root 'state'
$Cli = Join-Path $Root 'cli\0xBARRA.exe'
$Notify = Join-Path $Root 'cli\0xBARRA-notify.exe'
$RunName = '0xBARRA Notify'
$ReleaseExe = Join-Path $PSScriptRoot '0xBARRA.exe'
$SetupScript = Join-Path $PSScriptRoot 'Setup.ps1'
# The release before this one, for the upgrade test in the final phase. Optional: the host puts it on the disc.
$PreviousExe = Join-Path $PSScriptRoot '0xBARRA-previous.exe'
$PreviousBundle = 'C:\BarraPrevious'
$System32 = Join-Path $env:SystemRoot 'System32'
$PowerShellExe = Join-Path $System32 'WindowsPowerShell\v1.0\powershell.exe'
$CmdExe = Join-Path $System32 'cmd.exe'
$PublicDir = Join-Path $env:PUBLIC 'BarraAccept'
$MyDownloads = Join-Path $env:USERPROFILE 'Downloads'
$DocumentationAddress = '203.0.113.77'
$FatalMarker = 'BARRA-ACCEPT-FATAL'

# The registry values Harden.ps1 touches (Get-RegistryPlan), as HKLM sub-key and value name.
$RegistryPolicy = @(
    @{ Sub = 'SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'EnableSmartScreen' }
    @{ Sub = 'SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'ShellSmartScreenLevel' }
    @{ Sub = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name = 'NoDriveTypeAutoRun' }
    @{ Sub = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name = 'NoAutorun' }
    @{ Sub = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging' }
    @{ Sub = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled' }
    @{ Sub = 'SOFTWARE\Microsoft\Windows Script Host\Settings'; Name = 'Enabled' }
)
# The nine ASR rules Harden.ps1 sets, in its order.
$AsrIds = @(
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a', '3b576869-a4ec-4529-8536-b80a7769e899', '5beb7efe-fd9a-4556-801d-275e5ffc04cc',
    'd3e037e1-3eb8-44c8-a917-57927947596d', 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', 'd1e49aac-8f56-4280-b9ba-993a6d77406c',
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b', 'e6db77e5-3df2-4cf1-b95a-636979351e5b'
)

# Shared between checks. Check bodies run in a child scope, so anything a later check needs goes in here.
$ctx = @{
    IsServer       = $false
    PhaseStart     = Get-Date
    State          = [ordered]@{}
    Taken          = New-Object 'System.Collections.Generic.List[string]'
    TakenTotal     = 0
    LastQuarantine = $null
    Credential     = $null
    StdUser        = $null
    StdSid         = $null
    StdProfile     = $null
    Minimized      = New-Object 'System.Collections.Generic.List[IntPtr]'
    WatchFolders   = @()
}
$script:Port = $null
$script:PortFailures = 0
$script:Counts = @{ PASS = 0; FAIL = 0; INFO = 0 }
$script:LastCheckPassed = $false
$script:InWait = 0

# ---------------------------------------------------------------------------------------------------------
# Output: COM1 and the log file
# ---------------------------------------------------------------------------------------------------------
function Open-Channel {
    if (-not (Test-Path -LiteralPath $WorkDir)) { $null = New-Item -ItemType Directory -Path $WorkDir }
    try {
        $serial = New-Object System.IO.Ports.SerialPort 'COM1', 115200, ([System.IO.Ports.Parity]::None), 8, ([System.IO.Ports.StopBits]::One)
        $serial.Encoding = $Utf8
        $serial.NewLine = "`n"
        $serial.WriteTimeout = 3000
        $serial.Open()
        $script:Port = $serial
    } catch {
        $script:Port = $null
    }
}

function Close-Channel {
    if ($null -ne $script:Port) {
        try { $script:Port.Close() } catch { }
        $script:Port = $null
    }
}

function Write-Line([string]$Text) {
    $clean = ($Text -replace '[\r\n]+', ' ')
    if ($null -ne $script:Port -and $script:PortFailures -lt 3) {
        try {
            $script:Port.WriteLine($clean)
            $script:Port.BaseStream.Flush()
            $script:PortFailures = 0
        } catch {
            $script:PortFailures++
        }
    }
    try { [IO.File]::AppendAllText($LogPath, $clean + "`r`n", $Utf8) } catch { }
    Write-Host $clean
}

function Write-Result([string]$Kind, [string]$CheckName, [string]$Detail) {
    $script:Counts[$Kind]++
    $text = ($Detail -replace '\s+', ' ').Trim()
    if ($text.Length -gt 900) { $text = $text.Substring(0, 900) }
    Write-Line ('{0} | {1} | {2}' -f $Kind, $CheckName, $text)
}

function Get-ErrorText($Record) {
    $message = ([string]$Record.Exception.Message -replace '\s+', ' ').Trim()
    if ($message.Length -gt 300) { $message = $message.Substring(0, 300) }
    $line = 0
    try { $line = [int]$Record.InvocationInfo.ScriptLineNumber } catch { }
    if ($line -gt 0) { $message = $message + ' [line ' + $line + ']' }
    $message
}

# A check body returns its detail text and throws to fail. To report INFO instead of PASS it returns New-InfoResult.
function New-InfoResult([string]$Detail) {
    [pscustomobject]@{ BarraKind = 'INFO'; Detail = $Detail }
}

function Invoke-Check([string]$CheckName, [scriptblock]$CheckBody) {
    $script:LastCheckPassed = $false
    try {
        $checkOutput = @(& $CheckBody)
        $checkLast = $null
        if ($checkOutput.Count -gt 0) { $checkLast = $checkOutput[$checkOutput.Count - 1] }
        if ($null -ne $checkLast -and $null -ne $checkLast.PSObject.Properties['BarraKind']) {
            Write-Result ([string]$checkLast.BarraKind) $CheckName ([string]$checkLast.Detail)
        } else {
            Write-Result 'PASS' $CheckName ([string]$checkLast)
        }
        $script:LastCheckPassed = $true
    } catch {
        Write-Result 'FAIL' $CheckName (Get-ErrorText $_)
    }
}

function Invoke-Info([string]$CheckName, [scriptblock]$CheckBody) {
    try {
        $checkOutput = @(& $CheckBody)
        $checkLast = ''
        if ($checkOutput.Count -gt 0) { $checkLast = $checkOutput[$checkOutput.Count - 1] }
        if ($null -ne $checkLast -and $null -ne $checkLast.PSObject.Properties['BarraKind']) { $checkLast = $checkLast.Detail }
        Write-Result 'INFO' $CheckName ([string]$checkLast)
    } catch {
        Write-Result 'INFO' $CheckName ('not measured: ' + (Get-ErrorText $_))
    }
}

# Work between checks that reports only when it fails.
function Invoke-Step([string]$CheckName, [scriptblock]$CheckBody) {
    try {
        $null = @(& $CheckBody)
    } catch {
        Write-Result 'FAIL' ('step: ' + $CheckName) (Get-ErrorText $_)
    }
}

function Skip-Check([string]$CheckName, [string]$Reason) {
    Write-Result 'FAIL' $CheckName ('not run: ' + $Reason)
}

function Stop-Phase([string]$Reason) {
    Write-Result 'FAIL' 'phase stopped' $Reason
    throw $FatalMarker
}

# ---------------------------------------------------------------------------------------------------------
# Waiting and formatting
# ---------------------------------------------------------------------------------------------------------
function Format-Seconds($Value) {
    ([double]$Value).ToString('0.#', $Invariant)
}

function Get-UtcText {
    [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss', $Invariant)
}

# Polls until the condition is true. Returns the seconds it took, or $null on timeout. 0 is a valid result,
# so callers compare with $null.
function Wait-Until([scriptblock]$Condition, [int]$TimeoutSeconds = 60, [int]$IntervalMs = 500) {
    $waitClock = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $waitMet = $false
        $script:InWait++
        try { $waitMet = [bool](& $Condition) } catch { $waitMet = $false } finally { $script:InWait-- }
        if ($waitMet) { return [Math]::Round($waitClock.Elapsed.TotalSeconds, 1) }
        if ($waitClock.Elapsed.TotalSeconds -ge $TimeoutSeconds) { return $null }
        Start-Sleep -Milliseconds $IntervalMs
    }
}

function Wait-OrThrow([string]$What, [int]$TimeoutSeconds, [scriptblock]$Condition, [int]$IntervalMs = 500) {
    $waited = Wait-Until $Condition $TimeoutSeconds $IntervalMs
    if ($null -eq $waited) { throw ('timed out after ' + $TimeoutSeconds + ' s waiting for ' + $What) }
    $waited
}

# Runs the action until Accept approves its result, at most Tries times, and returns the last result.
# The product gives one status poll 900 ms, which a busy single-CPU guest can miss once. The number of
# tries is left in $ctx.Tries so a check can show it.
function Invoke-Repeated([scriptblock]$Action, [scriptblock]$Accept, [int]$Tries = 3) {
    $repeatedResult = $null
    for ($round = 1; $round -le $Tries; $round++) {
        $repeatedResult = & $Action
        $ctx.Tries = $round
        if ([bool](& $Accept $repeatedResult)) { break }
        if ($round -lt $Tries) { Start-Sleep -Milliseconds 2000 }
    }
    $repeatedResult
}

# ---------------------------------------------------------------------------------------------------------
# Running programs
# ---------------------------------------------------------------------------------------------------------
function ConvertTo-ArgLine([string[]]$Items) {
    $parts = foreach ($item in $Items) {
        if ($item -ne '' -and $item -notmatch '[\s"]') {
            $item
        } else {
            '"' + (($item -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"'
        }
    }
    @($parts) -join ' '
}

function Stop-ProcessTree([int]$Id) {
    try {
        Start-Process -FilePath (Join-Path $System32 'taskkill.exe') -ArgumentList ('/PID ' + $Id + ' /T /F') -WindowStyle Hidden -Wait
    } catch { }
}

# Starts a console program with stdin, stdout and stderr on pipes. stdin is always closed after the optional
# text, so nothing can sit waiting for a key press. Returns ExitCode, Output and Error.
function Invoke-Native {
    param([string]$FilePath, [string[]]$Arguments = @(), [int]$TimeoutSeconds = 180, [string]$StdIn = '')
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = ConvertTo-ArgLine $Arguments
    $startInfo.WorkingDirectory = $WorkDir
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = $Utf8
    $startInfo.StandardErrorEncoding = $Utf8
    $child = New-Object System.Diagnostics.Process
    $child.StartInfo = $startInfo
    $null = $child.Start()
    $outTask = $child.StandardOutput.ReadToEndAsync()
    $errTask = $child.StandardError.ReadToEndAsync()
    try {
        # Raw bytes on the base stream: the StreamWriter could add a byte-order mark in front of the answer.
        if ($StdIn.Length -gt 0) {
            $inputBytes = [Text.Encoding]::ASCII.GetBytes($StdIn)
            $child.StandardInput.BaseStream.Write($inputBytes, 0, $inputBytes.Length)
            $child.StandardInput.BaseStream.Flush()
        }
        $child.StandardInput.BaseStream.Close()
    } catch { }
    if (-not $child.WaitForExit($TimeoutSeconds * 1000)) {
        Stop-ProcessTree $child.Id
        throw ('timed out after ' + $TimeoutSeconds + ' s: ' + (Split-Path -Leaf $FilePath) + ' ' + $startInfo.Arguments)
    }
    $child.WaitForExit()
    $outText = ''
    $errText = ''
    try { if ($outTask.Wait(15000)) { $outText = [string]$outTask.Result } } catch { }
    try { if ($errTask.Wait(15000)) { $errText = [string]$errTask.Result } } catch { }
    $exitCode = $child.ExitCode
    try { $child.Dispose() } catch { }
    [pscustomobject]@{ ExitCode = $exitCode; Output = $outText; Error = $errText }
}

function Get-Tail($Result, [int]$Length = 300) {
    $text = ((([string]$Result.Error) + ' ' + ([string]$Result.Output)) -replace '\s+', ' ').Trim()
    if ($text.Length -gt $Length) { $text = $text.Substring($text.Length - $Length) }
    $text
}

# An elevated administration script in its own Windows PowerShell, as the operations guide runs them.
function Invoke-AdminScript([string]$ScriptName, [string[]]$Arguments = @(), [int]$TimeoutSeconds = 600, [switch]$FromBundle) {
    $folder = Join-Path $Root 'admin'
    if ($FromBundle) { $folder = Join-Path $Bundle 'admin' }
    $all = @('-NoProfile', '-NonInteractive', '-OutputFormat', 'Text', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $folder $ScriptName)) + $Arguments
    Invoke-Native $PowerShellExe $all $TimeoutSeconds
}

function Invoke-Cli([string[]]$Arguments, [int]$TimeoutSeconds = 180) {
    Invoke-Native $Cli $Arguments $TimeoutSeconds
}

# Parsed JSON output of an installed CLI command. An array comes back enumerated: wrap the call in @().
function Get-CliObject([string[]]$Arguments) {
    # Outside a polling wait, a failed call is tried again: a status poll can time out once on a busy guest.
    $cliTries = 4
    if ($script:InWait -gt 0) { $cliTries = 1 }
    $cliResult = $null
    for ($cliRound = 1; $cliRound -le $cliTries; $cliRound++) {
        $cliResult = Invoke-Cli $Arguments
        if ($cliResult.ExitCode -eq 0) { break }
        if ($cliRound -lt $cliTries) { Start-Sleep -Milliseconds 1500 }
    }
    if ($cliResult.ExitCode -ne 0) {
        throw ('0xBARRA ' + ($Arguments -join ' ') + ' exited ' + $cliResult.ExitCode + ': ' + (Get-Tail $cliResult))
    }
    $parsed = $cliResult.Output | ConvertFrom-Json
    $parsed
}

function Get-Status { Get-CliObject @('status', '--json') }
function Get-Shield { Get-CliObject @('shield', 'status') }

function Read-JsonFile([string]$Path) {
    $text = [IO.File]::ReadAllText($Path)
    $parsed = $text | ConvertFrom-Json
    $parsed
}

# A windowed program: no console streams, only an exit code.
function Invoke-Windowed([string]$FilePath, [string]$ArgumentLine, [int]$TimeoutSeconds = 180) {
    $windowed = Start-Process -FilePath $FilePath -ArgumentList $ArgumentLine -PassThru
    $null = $windowed.Handle
    if (-not $windowed.WaitForExit($TimeoutSeconds * 1000)) {
        try { $windowed.Kill() } catch { }
        throw ('timed out after ' + $TimeoutSeconds + ' s: ' + (Split-Path -Leaf $FilePath) + ' ' + $ArgumentLine)
    }
    $windowed.ExitCode
}

# Runs a program as the standard test user with Start-Process -Credential. Windows PowerShell hands the new
# process a copy of this process's environment, so the profile variables are pointed at the test user's
# profile for the moment of the launch and put back straight after.
function Invoke-AsStandardUser {
    param([string]$FilePath, [string]$ArgumentLine = '', [int]$TimeoutSeconds = 240)
    if ($null -eq $ctx.Credential) { throw 'the standard test user is not available' }
    if (-not (Test-Path -LiteralPath $PublicDir)) { $null = New-Item -ItemType Directory -Path $PublicDir }
    $tag = [Guid]::NewGuid().ToString('N')
    $outFile = Join-Path $PublicDir ('run-' + $tag + '.out.log')
    $errFile = Join-Path $PublicDir ('run-' + $tag + '.err.log')
    $swap = @{}
    if ($ctx.StdProfile) {
        $swap = @{
            USERPROFILE  = $ctx.StdProfile
            APPDATA      = (Join-Path $ctx.StdProfile 'AppData\Roaming')
            LOCALAPPDATA = (Join-Path $ctx.StdProfile 'AppData\Local')
            TEMP         = (Join-Path $ctx.StdProfile 'AppData\Local\Temp')
            TMP          = (Join-Path $ctx.StdProfile 'AppData\Local\Temp')
            USERNAME     = $ctx.StdUser
            HOMEPATH     = $ctx.StdProfile.Substring(2)
        }
    }
    $saved = @{}
    foreach ($key in @($swap.Keys)) {
        $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, [string]$swap[$key], 'Process')
    }
    try {
        $parameters = @{
            FilePath               = $FilePath
            Credential             = $ctx.Credential
            LoadUserProfile        = $true
            PassThru               = $true
            WorkingDirectory       = $PublicDir
            RedirectStandardOutput = $outFile
            RedirectStandardError  = $errFile
        }
        if ($ArgumentLine) { $parameters.ArgumentList = $ArgumentLine }
        $launched = Start-Process @parameters
    } finally {
        foreach ($key in @($saved.Keys)) { [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process') }
    }
    $null = $launched.Handle
    if (-not $launched.WaitForExit($TimeoutSeconds * 1000)) {
        try { $launched.Kill() } catch { }
        throw ('timed out after ' + $TimeoutSeconds + ' s as the standard user: ' + (Split-Path -Leaf $FilePath) + ' ' + $ArgumentLine)
    }
    $launched.WaitForExit()
    $outText = ''
    $errText = ''
    try { if (Test-Path -LiteralPath $outFile) { $outText = [IO.File]::ReadAllText($outFile, $Utf8) } } catch { }
    try { if (Test-Path -LiteralPath $errFile) { $errText = [IO.File]::ReadAllText($errFile, $Utf8) } } catch { }
    foreach ($file in @($outFile, $errFile)) { try { [IO.File]::Delete($file) } catch { } }
    [pscustomobject]@{ ExitCode = $launched.ExitCode; Output = $outText; Error = $errText }
}

# The Win32 error behind a failed Start-Process, for example 1260: blocked by group policy.
function Get-NativeErrorCode($Record) {
    $current = $Record.Exception
    while ($null -ne $current) {
        if ($current -is [System.ComponentModel.Win32Exception]) { return $current.NativeErrorCode }
        $current = $current.InnerException
    }
    $null
}

# ---------------------------------------------------------------------------------------------------------
# Product state readers. Win32_Service through CIM, never Get-Service: a ServiceController object left
# alive in this long-running process keeps a handle that leaves a deleted service "marked for deletion".
# ---------------------------------------------------------------------------------------------------------
function Get-BarraService {
    Get-CimInstance Win32_Service -Filter "Name='0xBARRASvc'" -ErrorAction SilentlyContinue
}

function Get-ServiceState([string]$ServiceName) {
    $found = Get-CimInstance Win32_Service -Filter ("Name='" + $ServiceName + "'") -ErrorAction SilentlyContinue
    if ($null -eq $found) { return 'absent' }
    [string]$found.State
}

function Get-RunValue {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Run')
    if ($null -eq $key) { return $null }
    try { return $key.GetValue($RunName, $null) } finally { $key.Close() }
}

function Get-ExpectedRunValue { '"' + $Notify + '"' }

function Get-AgentProcesses {
    $all = @(Get-CimInstance Win32_Process -Filter "Name='0xBARRA-notify.exe'" -ErrorAction SilentlyContinue)
    foreach ($candidate in $all) {
        if ($candidate.ExecutablePath -eq $Notify) { $candidate }
    }
}

function Save-State {
    $json = $ctx.State | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($StatePath, $json, $Utf8)
}

function Write-FileRetry([string]$Path, [byte[]]$Bytes) {
    for ($attempt = 1; $attempt -le 20; $attempt++) {
        try {
            [IO.File]::WriteAllBytes($Path, $Bytes)
            return
        } catch {
            if ($attempt -eq 20) { throw }
            Start-Sleep -Milliseconds 200
        }
    }
}

# Remove.ps1 from the installed folder, or from the bundle when nothing is installed. The folder is only ever
# deleted by the product's own -RemoveData, never by this script.
function Invoke-RemoveScript([string[]]$Arguments = @('-ConfirmChange'), [int]$TimeoutSeconds = 900) {
    if (Test-Path -LiteralPath (Join-Path $Root 'admin\Remove.ps1') -PathType Leaf) {
        return (Invoke-AdminScript 'Remove.ps1' $Arguments $TimeoutSeconds)
    }
    Invoke-AdminScript 'Remove.ps1' $Arguments $TimeoutSeconds -FromBundle
}

# Held files as the service counts them: one .bin per held file in the quarantine folder.
function Get-HeldOnDisk {
    $folder = Join-Path $StateDir 'shield\quarantine'
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { return 0 }
    @(Get-ChildItem -LiteralPath $folder -Filter '*.bin' -File -Force).Count
}

# ---------------------------------------------------------------------------------------------------------
# Samples (all inert) and shield observation
# ---------------------------------------------------------------------------------------------------------
# Unique text per sample: a restore allowlists the SHA-256, so two samples must never share content.
function New-InertSample([string]$Path, [string]$Label) {
    $text = '0xBARRA inert acceptance sample. Plain text, not a program. ' + $Label + ' ' + [Guid]::NewGuid().ToString('N')
    [IO.File]::WriteAllText($Path, $text, $Utf8)
    $text
}

function Set-InternetMark([string]$Path) {
    Set-Content -LiteralPath $Path -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"
}

function Test-InternetMark([string]$Path) {
    $lines = @(Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction Stop)
    @($lines | Where-Object { $_ -match '^\s*ZoneId=3\s*$' }).Count -gt 0
}

function Add-Taken([string]$Path) {
    $ctx.Taken.Add($Path)
    $ctx.TakenTotal++
    $ctx.LastQuarantine = Get-Date
}

# Waits for the shield to remove the file and counts it as taken. The receipt is checked later.
function Wait-Gone([string]$Path, [int]$TimeoutSeconds = 120) {
    $goneAfter = Wait-OrThrow ('the shield to take ' + (Split-Path -Leaf $Path)) $TimeoutSeconds { -not (Test-Path -LiteralPath $Path) } 200
    Add-Taken $Path
    $goneAfter
}

# For "kept" checks: waits at least MinSeconds and until the shield's inspected counter shows that it looked
# at the expected number of new files. Throws when it never does, because then "kept" proves nothing.
function Wait-Observation([long]$InspectedBefore, [int]$Expected, [int]$MinSeconds = 8, [int]$MaxSeconds = 120) {
    $observeClock = [Diagnostics.Stopwatch]::StartNew()
    $delta = [long]0
    while ($true) {
        $script:InWait++
        try { $delta = [long](Get-Shield).inspected - $InspectedBefore } catch { } finally { $script:InWait-- }
        if ($observeClock.Elapsed.TotalSeconds -ge $MinSeconds -and $delta -ge $Expected) { break }
        if ($observeClock.Elapsed.TotalSeconds -ge $MaxSeconds) {
            throw ('the shield reported ' + $delta + ' of ' + $Expected + ' expected inspections within ' + $MaxSeconds + ' s, so "kept" is unproven')
        }
        Start-Sleep -Milliseconds 1000
    }
    [pscustomobject]@{ Seconds = [Math]::Round($observeClock.Elapsed.TotalSeconds, 1); Delta = $delta }
}

function Get-Inspected { [long](Get-Shield).inspected }

function Find-Receipt([string]$OriginalPath) {
    $all = @(Get-CliObject @('quarantine', 'list'))
    $match = @($all | Where-Object { $_.originalPath -eq $OriginalPath })
    if ($match.Count -gt 0) { return $match[0] }
    $null
}

# A Microsoft Defender detection whose resources name the file, or '' when there is none in time.
function Find-DefenderDetection([string]$FileName, [int]$TimeoutSeconds = 30) {
    $ctx.DefenderHit = ''
    $null = Wait-Until {
        $hits = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { (@($_.Resources) -join ' ').ToLowerInvariant().Contains($FileName.ToLowerInvariant()) })
        if ($hits.Count -gt 0) { $ctx.DefenderHit = 'threat_id=' + $hits[0].ThreatID }
        $ctx.DefenderHit -ne ''
    } $TimeoutSeconds 3000
    $ctx.DefenderHit
}

function Find-JournalEntry([string]$EntryPath, [string]$Action) {
    $entries = @(Get-CliObject @('shield', 'log', '--last', '400'))
    $match = @($entries | Where-Object { $_.action -eq $Action -and $_.path -eq $EntryPath })
    if ($match.Count -gt 0) { return $match[0] }
    $null
}

# A Microsoft program with an EMBEDDED signature. Most of System32 is catalog-signed, which the shield
# deliberately reports as unsigned (Authenticode.cs), so the candidate is chosen at run time.
function Find-EmbeddedSignedProgram {
    $candidates = @(
        (Join-Path $System32 'MpSigStub.exe'),
        (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
        (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe'),
        (Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'),
        (Join-Path $env:SystemRoot 'explorer.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $System32 'svchost.exe'),
        (Join-Path $System32 'services.exe'),
        (Join-Path $System32 'smss.exe')
    )
    $budget = [Diagnostics.Stopwatch]::StartNew()
    $extra = @()
    try { $extra = @(Get-ChildItem -LiteralPath $System32 -Filter '*.exe' -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName) } catch { }
    foreach ($candidate in @($candidates + $extra)) {
        if ($budget.Elapsed.TotalSeconds -gt 150) { break }
        try {
            if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
            if ((Get-Item -LiteralPath $candidate).Length -gt 24MB) { continue }
            $signature = Get-AuthenticodeSignature -LiteralPath $candidate
            if ([string]$signature.Status -eq 'Valid' -and [string]$signature.SignatureType -eq 'Authenticode' -and
                $signature.SignerCertificate.Subject -match 'O=Microsoft Corporation') {
                return $candidate
            }
        } catch { }
    }
    $null
}

# ---------------------------------------------------------------------------------------------------------
# Signed feed: RSA-PSS SHA-256 over the exact bytes of feed.json, with a PEM SubjectPublicKeyInfo key.
# That is what Intelligence.Verify and Stage-Feed.ps1 require. The key pair lives only in this process.
# ---------------------------------------------------------------------------------------------------------
function ConvertTo-DerElement([byte]$Tag, [byte[]]$Content) {
    $buffer = New-Object 'System.Collections.Generic.List[byte]'
    $buffer.Add($Tag)
    $length = $Content.Length
    if ($length -lt 128) {
        $buffer.Add([byte]$length)
    } elseif ($length -lt 256) {
        $buffer.Add([byte]0x81)
        $buffer.Add([byte]$length)
    } else {
        $buffer.Add([byte]0x82)
        $buffer.Add([byte](($length -shr 8) -band 0xFF))
        $buffer.Add([byte]($length -band 0xFF))
    }
    $buffer.AddRange($Content)
    return , $buffer.ToArray()
}

function ConvertTo-DerInteger([byte[]]$Value) {
    $start = 0
    while ($start -lt ($Value.Length - 1) -and $Value[$start] -eq 0) { $start++ }
    $buffer = New-Object 'System.Collections.Generic.List[byte]'
    if ($Value[$start] -ge 0x80) { $buffer.Add([byte]0) }
    for ($index = $start; $index -lt $Value.Length; $index++) { $buffer.Add($Value[$index]) }
    return , (ConvertTo-DerElement 0x02 $buffer.ToArray())
}

function Get-PublicKeyPem($Rsa) {
    $parameters = $Rsa.ExportParameters($false)
    $modulus = ConvertTo-DerInteger $parameters.Modulus
    $exponent = ConvertTo-DerInteger $parameters.Exponent
    $rsaKey = ConvertTo-DerElement 0x30 ([byte[]]($modulus + $exponent))
    # rsaEncryption 1.2.840.113549.1.1.1 with NULL parameters
    $algorithm = ConvertTo-DerElement 0x30 ([byte[]](0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00))
    $bits = ConvertTo-DerElement 0x03 ([byte[]](@([byte]0) + $rsaKey))
    $spki = ConvertTo-DerElement 0x30 ([byte[]]($algorithm + $bits))
    $body = [Convert]::ToBase64String($spki, [Base64FormattingOptions]::InsertLineBreaks) -replace "`r", ''
    "-----BEGIN PUBLIC KEY-----`n" + $body + "`n-----END PUBLIC KEY-----`n"
}

function Get-Sha256Hex([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return -join ($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2', $Invariant) })
    } finally {
        $sha.Dispose()
    }
}

function Get-FeedTime([DateTime]$Utc) {
    $Utc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $Invariant)
}

function New-Indicator([string]$Id, [string]$Type, [string]$Value, [int]$LifetimeSeconds) {
    $now = [DateTime]::UtcNow
    [ordered]@{
        id           = $Id
        type         = $Type
        value        = $Value
        firstSeen    = (Get-FeedTime $now.AddSeconds(-600))
        validUntil   = (Get-FeedTime $now.AddSeconds($LifetimeSeconds))
        confidence   = 100
        reviewStatus = 'approved'
        rationale    = 'Synthetic acceptance indicator for the isolated lab.'
    }
}

function New-SignedFeed([string]$Label, [object[]]$Indicators) {
    if ($null -eq $ctx.Rsa) { $ctx.Rsa = New-Object System.Security.Cryptography.RSACng 2048 }
    $folder = Join-Path $WorkDir ('feed-' + $Label)
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder }
    $document = [ordered]@{
        schemaVersion = 1
        sourceId      = 'barra-acceptance-lab'
        issuedAt      = (Get-FeedTime ([DateTime]::UtcNow.AddSeconds(-120)))
        indicators    = @($Indicators)
    }
    $json = $document | ConvertTo-Json -Depth 6
    $feedBytes = $Utf8.GetBytes($json)
    $signature = $ctx.Rsa.SignData($feedBytes, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pss)
    $feedFile = Join-Path $folder 'feed.json'
    $signatureFile = Join-Path $folder 'feed.sig'
    $keyFile = Join-Path $folder 'feed.pub'
    [IO.File]::WriteAllBytes($feedFile, $feedBytes)
    [IO.File]::WriteAllBytes($signatureFile, $signature)
    [IO.File]::WriteAllText($keyFile, (Get-PublicKeyPem $ctx.Rsa), (New-Object Text.ASCIIEncoding))
    [pscustomobject]@{ File = $feedFile; Signature = $signatureFile; Key = $keyFile; Sha256 = (Get-Sha256Hex $feedBytes) }
}

function Publish-Feed($Feed) {
    $staged = Invoke-AdminScript 'Stage-Feed.ps1' @('-File', $Feed.File, '-Signature', $Feed.Signature, '-Key', $Feed.Key, '-ExpectedFeedSha256', $Feed.Sha256, '-ConfirmChange') 600
    if ($staged.ExitCode -ne 0) { throw ('Stage-Feed.ps1 exited ' + $staged.ExitCode + ': ' + (Get-Tail $staged)) }
}

function Get-IntelPackageFolder {
    $pointer = [IO.File]::ReadAllText((Join-Path $StateDir 'intel-current')).Trim()
    Join-Path (Join-Path $StateDir 'intel') $pointer
}

# ---------------------------------------------------------------------------------------------------------
# Settings and policy readers
# ---------------------------------------------------------------------------------------------------------
# Set-Settings.ps1 keeps whatever it is not given, so this helper names everything: the profile, the mode,
# the watch folders (or that there are none) and whether running flagged programs are stopped. Each call
# therefore leaves exactly the settings its arguments say. The list last set is kept in $ctx.WatchFolders.
# -LeaveRunning turns off the stopping of running flagged programs.
# -AwaitRead also waits until the service has provably read the file: stopRunning is not in the status
# snapshot, but each monitor cycle stamps its time first and reads the settings next, so a snapshot stamped
# after the file was written was built from it.
function Set-BarraSettings([string]$ProfileName, [string]$Mode, [string[]]$WatchFolder = @(), [switch]$LeaveRunning, [switch]$AwaitRead) {
    $arguments = @('-Profile', $ProfileName, '-ShieldMode', $Mode, '-ConfirmChange')
    if ($WatchFolder.Count -gt 0) { $arguments = $arguments + @('-WatchFolder') + $WatchFolder } else { $arguments = $arguments + @('-NoWatchFolders') }
    if ($LeaveRunning) { $arguments = $arguments + @('-LeaveRunning') } else { $arguments = $arguments + @('-RunningPrograms', 'Stop') }
    $applied = Invoke-AdminScript 'Set-Settings.ps1' $arguments 600
    if ($applied.ExitCode -ne 0) { throw ('Set-Settings.ps1 exited ' + $applied.ExitCode + ': ' + (Get-Tail $applied)) }
    $writtenAt = [DateTimeOffset]::UtcNow
    $ctx.WatchFolders = @($WatchFolder)
    $reported = Wait-OrThrow ('the service to report ' + $ProfileName + '/' + $Mode) 180 {
        $now = Get-Status
        $now.profile -eq $ProfileName -and $now.shield.mode -eq $Mode
    } 1000
    if ($LeaveRunning -or $AwaitRead) {
        $null = Wait-OrThrow 'a status snapshot newer than the settings file' 90 {
            [DateTimeOffset]::Parse([string](Get-Status).updatedAt, $Invariant, [Globalization.DateTimeStyles]::RoundtripKind) -gt $writtenAt
        } 500
    }
    $reported
}

# admin\Fleet.ps1 in its own Windows PowerShell, as an administrator runs it, with the -PassThru rows as JSON.
# ExitCode is 1 when Fleet.ps1 ended with a terminating error.
function Invoke-Fleet([string]$Tail = '', [int]$TimeoutSeconds = 600, [switch]$FromBundle) {
    $fleet = Join-Path $Root 'admin\Fleet.ps1'
    # From the extracted bundle: the new Fleet.ps1, whatever version is installed on this computer.
    if ($FromBundle) { $fleet = Join-Path $Bundle 'admin\Fleet.ps1' }
    if (-not (Test-Path -LiteralPath $fleet -PathType Leaf)) { throw ($fleet + ' is not there') }
    $command = "ConvertTo-Json -InputObject @(& '" + $fleet + "' " + $Tail + " -PassThru) -Depth 4 -Compress"
    $ran = Invoke-Native $PowerShellExe @('-NoProfile', '-NonInteractive', '-OutputFormat', 'Text', '-ExecutionPolicy', 'Bypass', '-Command', $command) $TimeoutSeconds
    $rows = @()
    if ($ran.ExitCode -eq 0 -and $ran.Output.Trim().Length -gt 0) {
        $parsed = $ran.Output | ConvertFrom-Json
        $rows = @(@($parsed) | Where-Object { $null -ne $_ })
    }
    [pscustomobject]@{ ExitCode = $ran.ExitCode; Rows = $rows; Run = $ran }
}

# One line of Windows PowerShell in its own process, with a time limit. For the remoting cmdlets.
function Invoke-PowerShellLine([string]$Line, [int]$TimeoutSeconds = 300) {
    Invoke-Native $PowerShellExe @('-NoProfile', '-NonInteractive', '-OutputFormat', 'Text', '-ExecutionPolicy', 'Bypass', '-Command', $Line) $TimeoutSeconds
}

function Get-RegistryValueInfo([string]$Sub, [string]$ValueName) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Sub)
    if ($null -eq $key) { return [pscustomobject]@{ Present = $false; Value = $null; Kind = $null } }
    try {
        if (@($key.GetValueNames()) -notcontains $ValueName) { return [pscustomobject]@{ Present = $false; Value = $null; Kind = $null } }
        $value = $key.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        return [pscustomobject]@{ Present = $true; Value = $value; Kind = [string]$key.GetValueKind($ValueName) }
    } finally {
        $key.Close()
    }
}

function Get-RegistryText([switch]$WithKind) {
    $parts = foreach ($item in $RegistryPolicy) {
        $info = Get-RegistryValueInfo $item.Sub $item.Name
        if (-not $info.Present) {
            $item.Name + '=<absent>'
        } elseif ($WithKind) {
            $item.Name + '=' + [string]$info.Value + '(' + $info.Kind + ')'
        } else {
            $item.Name + '=' + [string]$info.Value
        }
    }
    @($parts) -join ';'
}

function Get-PolicyValue([string]$ValueName) {
    foreach ($item in $RegistryPolicy) {
        if ($item.Name -eq $ValueName) {
            $info = Get-RegistryValueInfo $item.Sub $item.Name
            if ($info.Present) { return [string]$info.Value }
            return '<absent>'
        }
    }
    '<unknown>'
}

# The nine rule actions in Harden.ps1 order, '-' for a rule that is not configured.
function Get-AsrText {
    try {
        $preference = Get-MpPreference
        $ids = @($preference.AttackSurfaceReductionRules_Ids)
        $actions = @($preference.AttackSurfaceReductionRules_Actions)
        $map = @{}
        for ($index = 0; $index -lt $ids.Count; $index++) {
            if ($ids[$index]) { $map[([string]$ids[$index]).ToLowerInvariant()] = [string][int]$actions[$index] }
        }
        $parts = foreach ($id in $AsrIds) { if ($map.ContainsKey($id)) { $map[$id] } else { '-' } }
        return (@($parts) -join ',')
    } catch {
        return 'unreadable'
    }
}

function Get-AppLockerText([string]$Which) {
    Import-Module AppLocker -ErrorAction Stop
    if ($Which -eq 'Local') { $xml = Get-AppLockerPolicy -Local -Xml } else { $xml = Get-AppLockerPolicy -Effective -Xml }
    $document = New-Object System.Xml.XmlDocument
    $document.PreserveWhitespace = $false
    $document.LoadXml([string]$xml)
    $document.OuterXml
}

function Get-AppLockerModes {
    $document = New-Object System.Xml.XmlDocument
    $document.LoadXml((Get-AppLockerText 'Local'))
    $parts = foreach ($type in @('Exe', 'Msi', 'Script')) {
        $node = $document.SelectSingleNode("/AppLockerPolicy/RuleCollection[@Type='" + $type + "']")
        if ($null -eq $node) { $type + '=absent' } else { $type + '=' + $node.GetAttribute('EnforcementMode') }
    }
    @($parts) -join ','
}

function Get-PolicySnapshot {
    [pscustomobject]@{
        Registry      = (Get-RegistryText -WithKind)
        RegistryShort = (Get-RegistryText)
        Asr           = (Get-AsrText)
        Local         = (Get-AppLockerText 'Local')
        Effective     = (Get-AppLockerText 'Effective')
    }
}

function Compare-PolicySnapshot($Baseline, $Current) {
    if ($null -eq $Baseline) { 'no baseline was recorded'; return }
    if ($Baseline.Registry -ne $Current.Registry) { 'registry now [' + $Current.Registry + ']' }
    if ($Baseline.Asr -ne $Current.Asr) { 'ASR now [' + $Current.Asr + '] baseline [' + $Baseline.Asr + ']' }
    if ($Baseline.Local -cne $Current.Local) { 'local AppLocker policy differs (' + $Current.Local.Length + ' chars)' }
    if ($Baseline.Effective -cne $Current.Effective) { 'effective AppLocker policy differs (' + $Current.Effective.Length + ' chars)' }
}

function Find-AppLockerEvent([int]$Id, [DateTime]$Since, [string]$FileName) {
    try {
        $found = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-AppLocker/EXE and DLL'; Id = $Id; StartTime = $Since } -ErrorAction SilentlyContinue)
        foreach ($entry in $found) {
            if ($entry.ToXml().ToUpperInvariant().Contains($FileName.ToUpperInvariant())) { return $true }
        }
    } catch { }
    $false
}

function Invoke-WshProbe {
    $probe = Join-Path $WorkDir 'wsh-probe.vbs'
    if (-not (Test-Path -LiteralPath $probe)) {
        [IO.File]::WriteAllText($probe, 'WScript.Echo "barra-wsh-ok"' + "`r`n", (New-Object Text.ASCIIEncoding))
    }
    Invoke-Native (Join-Path $System32 'cscript.exe') @('//nologo', $probe) 120
}

# ---------------------------------------------------------------------------------------------------------
# Hardening: one Apply and its read-back, and one Restore compared with the baseline
# ---------------------------------------------------------------------------------------------------------
function Get-HardeningReceipt {
    $path = Join-Path $StateDir 'hardening.json'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    Read-JsonFile $path
}

function Invoke-HardenApply([string]$Mode) {
    $applied = Invoke-AdminScript 'Harden.ps1' @('-Action', 'Apply', '-Mode', $Mode, '-ConfirmChange') 1800
    $receipt = Get-HardeningReceipt
    if ($applied.ExitCode -ne 0) { throw ('Harden.ps1 Apply ' + $Mode + ' exited ' + $applied.ExitCode + ': ' + (Get-Tail $applied)) }
    if ($null -eq $receipt -or $receipt.state -ne 'committed' -or $receipt.mode -ne $Mode) { throw 'hardening.json is not a committed receipt for this mode' }
    $skipped = @($receipt.skipped)
    $problems = @()

    $level = Get-PolicyValue 'ShellSmartScreenLevel'
    $wanted = [ordered]@{ EnableSmartScreen = '1'; NoDriveTypeAutoRun = '255'; NoAutorun = '1'; EnableScriptBlockLogging = '1'; ProcessCreationIncludeCmdLine_Enabled = '1' }
    foreach ($name in $wanted.Keys) {
        $actual = Get-PolicyValue $name
        if ($actual -ne $wanted[$name]) { $problems += ($name + '=' + $actual) }
    }
    if ($Mode -eq 'Enforce') {
        if ($level -cne 'Block') { $problems += ('ShellSmartScreenLevel=' + $level) }
        if ((Get-PolicyValue 'Enabled') -ne '0') { $problems += ('Windows Script Host Enabled=' + (Get-PolicyValue 'Enabled')) }
    } elseif (@('Warn', 'Block') -cnotcontains $level) {
        $problems += ('ShellSmartScreenLevel=' + $level)
    }

    $asr = Get-AsrText
    if ($asr -eq 'unreadable') {
        if ($skipped.Count -eq 0) { $problems += 'ASR is unreadable but nothing was reported as skipped' }
    } else {
        $allowed = @('1', '2', '6')
        if ($Mode -eq 'Enforce') { $allowed = @('1') }
        foreach ($action in $asr.Split(',')) {
            if ($allowed -notcontains $action) { $problems += ('ASR actions ' + $asr); break }
        }
    }

    $modes = Get-AppLockerModes
    $expectedMode = 'AuditOnly'
    if ($Mode -eq 'Enforce') { $expectedMode = 'Enabled' }
    if ($receipt.appLocker.changed) {
        if ($modes -cne ('Exe=' + $expectedMode + ',Msi=' + $expectedMode + ',Script=' + $expectedMode)) { $problems += ('AppLocker ' + $modes) }
    } elseif ($skipped.Count -eq 0) {
        $problems += 'AppLocker was left untouched but nothing was reported as skipped'
    }
    $appId = Get-ServiceState 'AppIDSvc'
    if ($receipt.appLocker.changed -and $appId -ne 'Running') { $problems += ('AppIDSvc ' + $appId) }

    if ($problems.Count -gt 0) { throw ('applied but not read back as expected: ' + ($problems -join '; ')) }
    $detail = 'id=' + $receipt.id + ' skipped=[' + ($skipped -join '; ') + '] asr_actions=[' + $asr + '] applocker=[' + $modes + '] appidsvc=' + $appId
    if ($Mode -eq 'Enforce') { $detail = $detail + ' policy=[' + (Get-RegistryText) + ']' }
    $detail
}

# Restores whatever receipt is on disk and waits for registry, ASR and both AppLocker views to equal the baseline.
function Invoke-HardenRestore {
    $receipt = Get-HardeningReceipt
    if ($null -eq $receipt) { throw 'there is no hardening receipt to restore' }
    $restored = Invoke-AdminScript 'Harden.ps1' @('-Action', 'Restore', '-Snapshot', [string]$receipt.id, '-ConfirmChange') 1800
    if ($restored.ExitCode -ne 0) { throw ('Harden.ps1 Restore exited ' + $restored.ExitCode + ': ' + (Get-Tail $restored)) }
    $after = Get-HardeningReceipt
    if ($after.state -ne 'restored') { throw ('receipt state is ' + $after.state) }
    $matched = Wait-Until {
        $ctx.PolicyDifferences = @(Compare-PolicySnapshot $ctx.Baseline (Get-PolicySnapshot))
        $ctx.PolicyDifferences.Count -eq 0
    } 240 5000
    if ($null -eq $matched) { throw ('differs from the baseline: ' + ($ctx.PolicyDifferences -join '; ')) }
    'appidsvc=' + (Get-ServiceState 'AppIDSvc')
}

function Invoke-ToolAsUser {
    Invoke-AsStandardUser $ctx.Tool '--help' 300
}

# ---------------------------------------------------------------------------------------------------------
# Native helpers for phase boot: token elevation of another process, and this script's own window
# ---------------------------------------------------------------------------------------------------------
function Add-NativeHelpers {
    if ('BarraAcceptNative' -as [type]) { return }
    $source = @'
using System;
using System.Runtime.InteropServices;

public static class BarraAcceptNative
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(IntPtr token, int informationClass, out int information, int length, out int returned);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    public static extern IntPtr GetConsoleWindow();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ShowWindow(IntPtr window, int command);

    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWindowVisible(IntPtr window);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr window, out int processId);

    // informationClass 20 is TokenElevation (1 elevated, 0 not). 18 is TokenElevationType (1 default, 2 full, 3 limited).
    // Negative: -1 the process could not be opened, -2 its token could not be opened, -3 the query failed.
    public static int QueryToken(int processId, int informationClass)
    {
        IntPtr process = OpenProcess(0x1000, false, processId); // PROCESS_QUERY_LIMITED_INFORMATION
        if (process == IntPtr.Zero) return -1;
        try
        {
            IntPtr token;
            if (!OpenProcessToken(process, 0x0008, out token)) return -2; // TOKEN_QUERY
            try
            {
                int value;
                int size;
                if (!GetTokenInformation(token, informationClass, out value, 4, out size)) return -3;
                return value;
            }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(process); }
    }
}
'@
    Add-Type -TypeDefinition $source
}

# Minimises the console this script runs in so the desktop corner is visible. Under Windows Terminal the
# real console window is hidden, so the foreground window is minimised too when it belongs to a terminal.
function Hide-OwnWindow {
    $ctx.Minimized.Clear()
    $console = [BarraAcceptNative]::GetConsoleWindow()
    if ($console -ne [IntPtr]::Zero -and [BarraAcceptNative]::IsWindowVisible($console)) { $ctx.Minimized.Add($console) }
    $front = [BarraAcceptNative]::GetForegroundWindow()
    if ($front -ne [IntPtr]::Zero -and $front -ne $console) {
        $ownerId = 0
        $null = [BarraAcceptNative]::GetWindowThreadProcessId($front, [ref]$ownerId)
        $ownerName = ''
        try { $ownerName = (Get-Process -Id $ownerId -ErrorAction Stop).ProcessName } catch { }
        if (@('WindowsTerminal', 'conhost', 'OpenConsole', 'powershell', 'cmd') -contains $ownerName) { $ctx.Minimized.Add($front) }
    }
    foreach ($window in $ctx.Minimized) { $null = [BarraAcceptNative]::ShowWindow($window, 6) } # SW_MINIMIZE
}

function Show-OwnWindow {
    foreach ($window in $ctx.Minimized) { $null = [BarraAcceptNative]::ShowWindow($window, 9) } # SW_RESTORE
    $ctx.Minimized.Clear()
}

function Find-TrayEntry {
    $base = 'HKCU:\Control Panel\NotifyIconSettings'
    foreach ($key in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
        $path = [string]$key.GetValue('ExecutablePath', '')
        if ($path.EndsWith('0xBARRA-notify.exe', [StringComparison]::OrdinalIgnoreCase)) {
            return [pscustomobject]@{ Path = $path; Tooltip = [string]$key.GetValue('InitialTooltip', ''); Promoted = [string]$key.GetValue('IsPromoted', '') }
        }
    }
    $null
}

# The installed agent where Windows should have put it: in the signed-in user's session (the session of that
# user's explorer.exe), running as that user, with a token that is not elevated. Waits for it to appear.
# Returns the detail line, and throws with the same facts when one of them is wrong.
function Assert-AgentInSession([int]$TimeoutSeconds = 60) {
    Add-NativeHelpers
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $shell = $null
    foreach ($candidate in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'")) {
        $owner = Invoke-CimMethod -InputObject $candidate -MethodName GetOwner
        if (($owner.Domain + '\' + $owner.User) -eq $me) { $shell = $candidate; break }
    }
    if ($null -eq $shell) { throw ('no explorer.exe is owned by ' + $me) }
    $shellSession = [int]$shell.SessionId
    $seen = Wait-OrThrow 'a 0xBARRA-notify process from the installed path' $TimeoutSeconds { @(Get-AgentProcesses).Count -gt 0 } 1000
    $agents = @(Get-AgentProcesses)
    if ($agents.Count -lt 1) { throw 'the agent appeared and ended again at once' }
    $agent = $agents[0]
    $inSession = @($agents | Where-Object { [int]$_.SessionId -eq $shellSession })
    if ($inSession.Count -gt 0) { $agent = $inSession[0] }
    $agentId = [int]$agent.ProcessId
    $agentOwner = Invoke-CimMethod -InputObject $agent -MethodName GetOwner
    $ownerName = [string]$agentOwner.Domain + '\' + [string]$agentOwner.User
    $elevated = [BarraAcceptNative]::QueryToken($agentId, 20)
    $type = [BarraAcceptNative]::QueryToken($agentId, 18)
    $typeName = switch ($type) { 1 { 'default' } 2 { 'full' } 3 { 'limited' } default { 'unknown(' + $type + ')' } }
    $detail = 'pid=' + $agentId + ' session=' + $agent.SessionId + ' explorer_session=' + $shellSession + ' owner=' + $agentOwner.User +
        ' elevated=' + ($elevated -eq 1) + ' token_type=' + $typeName + ' agents=' + $agents.Count + ' seen_after_s=' + (Format-Seconds $seen)
    if ([int]$agent.SessionId -eq 0) { throw ('the agent runs in session 0: ' + $detail) }
    if ([int]$agent.SessionId -ne $shellSession) { throw ('the agent is not in the signed-in user''s session: ' + $detail) }
    if ($ownerName -ne $me) { throw ('the agent runs as ' + $ownerName + ', not as the signed-in user ' + $me + ': ' + $detail) }
    if ($elevated -lt 0) { throw ('the agent''s token could not be read (code ' + $elevated + '): ' + $detail) }
    if ($elevated -ne 0) { throw ('the agent is ELEVATED: ' + $detail) }
    $detail
}

# Starts the installed agent the way a sign-in does: as the signed-in user, in the interactive session, not
# elevated. Only a fallback now that the product starts the agent itself: used when no agent is running, so
# that Remove.ps1 has one to end. Best effort.
function Start-AgentLikeSignIn {
    $taskName = 'BarraAcceptAgent'
    try {
        $action = New-ScheduledTaskAction -Execute $Notify
        $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
        $null = Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Force
        Start-ScheduledTask -TaskName $taskName
        $started = Wait-Until { @(Get-AgentProcesses).Count -gt 0 } 90 1000
        return ($null -ne $started)
    } catch {
        return $false
    } finally {
        try { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue } catch { }
    }
}

# Answers a .cmd wrapper on stdin. The answer feeds "set /p"; the pipe then ends, and "pause" returns at once
# at the end of redirected input.
function Invoke-Wrapper([string]$Name, [string]$Answer, [int]$TimeoutSeconds = 1800) {
    Invoke-Native $CmdExe @('/d', '/c', (Join-Path $Bundle $Name)) $TimeoutSeconds ($Answer + "`r`n")
}

# =========================================================================================================
# Phase main
# =========================================================================================================
function Invoke-MainPhase {
    $ctx.State.startedUtc = Get-UtcText
    $ctx.State.isServer = $ctx.IsServer

    # ----- guest facts -------------------------------------------------------------------------------
    Invoke-Info 'guest' {
        $os = Get-CimInstance Win32_OperatingSystem
        $computer = Get-CimInstance Win32_ComputerSystem
        ('{0} build {1} | model={2} | domain={3} | cpus={4} | ram_mb={5} | server={6}' -f ([string]$os.Caption).Trim(), $os.BuildNumber,
            $computer.Model, $computer.PartOfDomain, $computer.NumberOfLogicalProcessors, [int]($computer.TotalPhysicalMemory / 1MB), $ctx.IsServer)
    }
    Invoke-Info 'network adapters up' { [string]$ctx.AdaptersUp }
    Invoke-Info 'defender' {
        $defender = Get-MpComputerStatus
        'service=' + $defender.AMServiceEnabled + ' antivirus=' + $defender.AntivirusEnabled + ' realtime=' + $defender.RealTimeProtectionEnabled + ' tamper=' + $defender.IsTamperProtected
    }
    Invoke-Info 'release sha256' { (Get-FileHash -LiteralPath $ReleaseExe -Algorithm SHA256).Hash }

    # ----- install -----------------------------------------------------------------------------------
    Invoke-Check 'clean guest' {
        $problems = @()
        if ($null -ne (Get-BarraService)) { $problems += 'the service exists' }
        if (Test-Path -LiteralPath $Root) { $problems += ($Root + ' exists') }
        if (Test-Path -LiteralPath $Bundle) { $problems += ($Bundle + ' exists') }
        if ($null -ne (Get-RunValue)) { $problems += 'the Run value exists' }
        if ($problems.Count -gt 0) { throw ($problems -join '; ') }
        'no prior installation'
    }
    if (-not $script:LastCheckPassed) { Stop-Phase 'the guest is not clean; restore the snapshot' }

    Invoke-Check 'extract bundle' {
        if (-not (Test-Path -LiteralPath $ReleaseExe -PathType Leaf)) { throw ('missing ' + $ReleaseExe) }
        $extracted = Invoke-Native $ReleaseExe @('--extract', $Bundle) 1200
        if ($extracted.ExitCode -ne 0) { throw ('--extract exited ' + $extracted.ExitCode + ': ' + (Get-Tail $extracted)) }
        foreach ($required in @('Install.cmd', 'Uninstall.cmd', 'admin\Install.ps1', 'admin\Remove.ps1', 'admin\Set-Notifications.ps1',
                'admin\Common.ps1', 'admin\Safety.psm1', 'admin\settings.json', 'cli\0xBARRA.exe', 'cli\0xBARRA-notify.exe', 'service\Barra.Service.exe')) {
            if (-not (Test-Path -LiteralPath (Join-Path $Bundle $required) -PathType Leaf)) { throw ('the bundle has no ' + $required) }
        }
        [string]@(Get-ChildItem -LiteralPath $Bundle -Recurse -File -Force).Count + ' files'
    }
    if (-not $script:LastCheckPassed) { Stop-Phase 'the bundle could not be extracted' }

    # Measured only: who besides administrators may change the scripts an administrator is about to run.
    Invoke-Info 'bundle folder write access' {
        # "--extract" now gives the folder to SYSTEM, Administrators and the administrator who extracted it.
        $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
            [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        $writers = @()
        foreach ($rule in @((Get-Acl -LiteralPath (Join-Path $Bundle 'admin')).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
            $rights = [int]$rule.FileSystemRights
            # write data, append data, generic write or generic all
            $canWrite = (($rights -band 0x2) -ne 0) -or (($rights -band 0x4) -ne 0) -or (($rights -band 0x40000000) -ne 0) -or (($rights -band 0x10000000) -ne 0)
            if ([string]$rule.AccessControlType -eq 'Allow' -and $canWrite -and $trusted -notcontains $rule.IdentityReference.Value) { $writers += $rule.IdentityReference.Value }
        }
        $writers = @($writers | Sort-Object -Unique)
        if ($writers.Count -eq 0) { return ('only SYSTEM, administrators and the account that extracted it can write to ' + $Bundle + '\admin') }
        'non-administrator SIDs that can write to ' + $Bundle + '\admin before it is installed from: ' + ($writers -join ',')
    }

    Invoke-Check 'install refuses without -ConfirmChange' {
        $refused = Invoke-AdminScript 'Install.ps1' @() 600 -FromBundle
        if ($refused.ExitCode -eq 0) { throw 'Install.ps1 exited 0 without -ConfirmChange' }
        if ($null -ne (Get-BarraService) -or (Test-Path -LiteralPath $Root)) { throw 'something was installed without -ConfirmChange' }
        'refused'
    }

    Invoke-Check 'Install.ps1' {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $installed = Invoke-AdminScript 'Install.ps1' @('-ConfirmChange') 1800 -FromBundle
        $seconds = [int]$clock.Elapsed.TotalSeconds
        if ($installed.ExitCode -ne 0) { throw ('Install.ps1 exited ' + $installed.ExitCode + ' after ' + $seconds + ' s: ' + (Get-Tail $installed)) }
        $null = Wait-OrThrow 'status online' 180 { (Get-Status).health -eq 'online' } 1000
        $status = Get-Status
        if ($status.host -ne 'Windows service') { throw ('host is ' + $status.host) }
        'health=' + $status.health + ' version=' + $status.version + ' host=' + $status.host + ' install_s=' + $seconds
    }
    if (-not $script:LastCheckPassed) { Stop-Phase 'the installation failed, so nothing else can be checked' }

    Invoke-Check 'notifications registered at install' {
        $value = Get-RunValue
        if ($ctx.IsServer) {
            if ($null -ne $value) { throw ('Windows Server, yet the Run value is present: ' + $value) }
            'server: no Run value (Install default -Notifications Auto is off on Windows Server)'
        } else {
            if ($null -eq $value) { throw 'workstation, yet the Run value is absent' }
            if ([string]$value -ne (Get-ExpectedRunValue)) { throw ('Run value is ' + $value + ', expected ' + (Get-ExpectedRunValue)) }
            if (-not (Test-Path -LiteralPath $Notify -PathType Leaf)) { throw ($Notify + ' does not exist') }
            'workstation: Run value ' + $value + ' and the file exists'
        }
    }

    # The installer starts the tray agent for whoever is signed in, through a one-off scheduled task for the
    # Users group, so that it never inherits the installer's elevation.
    if (-not $ctx.IsServer) {
        Invoke-Check 'agent started right after install, not elevated' { Assert-AgentInSession 60 }
    }

    if ($ctx.IsServer) {
        Invoke-Check 'server: Set-Notifications on adds the registration and off removes it' {
            $on = Invoke-AdminScript 'Set-Notifications.ps1' @('-State', 'On', '-ConfirmChange') 600
            if ($on.ExitCode -ne 0) { throw ('-State On exited ' + $on.ExitCode + ': ' + (Get-Tail $on)) }
            if ([string](Get-RunValue) -ne (Get-ExpectedRunValue)) { throw ('after On the Run value is [' + (Get-RunValue) + ']') }
            $off = Invoke-AdminScript 'Set-Notifications.ps1' @('-State', 'Off', '-ConfirmChange') 600
            if ($off.ExitCode -ne 0) { throw ('-State Off exited ' + $off.ExitCode + ': ' + (Get-Tail $off)) }
            if ($null -ne (Get-RunValue)) { throw ('after Off the Run value is still [' + (Get-RunValue) + ']') }
            $again = Invoke-AdminScript 'Set-Notifications.ps1' @('-State', 'On', '-ConfirmChange') 600
            if ($again.ExitCode -ne 0 -or [string](Get-RunValue) -ne (Get-ExpectedRunValue)) { throw 'could not leave notifications on for phase boot' }
            'on: added, off: removed, left ON for phase boot'
        }
        Invoke-Check 'server: agent started when notifications were turned on, not elevated' {
            if ($null -eq (Get-RunValue)) { throw 'notifications are not on, so no agent is expected' }
            Assert-AgentInSession 60
        }
    }

    Invoke-Check 'service runs as LocalSystem, automatic, with restart actions' {
        $service = Get-BarraService
        if ($null -eq $service) { throw 'the service is not registered' }
        if ($service.StartName -ne 'LocalSystem') { throw ('account is ' + $service.StartName) }
        if ($service.StartMode -ne 'Auto') { throw ('start mode is ' + $service.StartMode) }
        if ($service.State -ne 'Running') { throw ('state is ' + $service.State) }
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\0xBARRASvc')
        try {
            $raw = [byte[]]$key.GetValue('FailureActions', $null)
            $onError = $key.GetValue('FailureActionsOnNonCrashFailures', 0)
        } finally {
            $key.Close()
        }
        if ($null -eq $raw -or $raw.Length -lt 28) { throw 'no recovery actions are stored' }
        # SERVICE_FAILURE_ACTIONS: reset period, two pointers, action count, pointer, then (type, delay) pairs.
        $reset = [BitConverter]::ToInt32($raw, 0)
        $count = [BitConverter]::ToInt32($raw, 12)
        $actions = @()
        for ($index = 0; $index -lt $count -and (28 + 8 * $index) -le $raw.Length; $index++) {
            $type = [BitConverter]::ToInt32($raw, 20 + 8 * $index)
            $delay = [BitConverter]::ToInt32($raw, 24 + 8 * $index)
            if ($type -ne 1) { throw ('recovery action ' + ($index + 1) + ' is type ' + $type + ', not restart') }
            $actions += ('restart/' + $delay)
        }
        if ($actions.Count -lt 3) { throw ('only ' + $actions.Count + ' recovery actions') }
        $ctx.ServiceId = [int]$service.ProcessId
        'account=' + $service.StartName + ' mode=' + $service.StartMode + ' pid=' + $service.ProcessId + ' actions=' + ($actions -join ',') + ' reset_s=' + $reset + ' on_error_exit=' + $onError
    }

    Invoke-Check 'state directory is administrators and SYSTEM only' {
        $acl = Get-Acl -LiteralPath $StateDir
        if (-not $acl.AreAccessRulesProtected) { throw 'the state directory inherits permissions' }
        $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
        if (@($rules | Where-Object { [string]$_.AccessControlType -ne 'Allow' }).Count -gt 0) { throw 'unexpected deny rule' }
        $sids = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) -join ','
        if ($sids -ne 'S-1-5-18,S-1-5-32-544') { throw ('access is granted to ' + $sids) }
        $sids
    }

    Invoke-Check 'shield starts in audit and watches real profile folders' {
        $after = Wait-OrThrow 'the shield to report audit with watched folders' 240 {
            $shield = Get-Shield
            $shield.mode -eq 'audit' -and [int]$shield.roots -gt 0
        } 1000
        $shield = Get-Shield
        $status = Get-Status
        if ($status.profile -ne 'basic') { throw ('profile is ' + $status.profile) }
        $ctx.RootsAtStart = [int]$shield.roots
        'mode=' + $shield.mode + ' roots=' + $shield.roots + ' profile=' + $status.profile + ' after_s=' + (Format-Seconds $after)
    }

    Invoke-Check 'agent poll as administrator' {
        $poll = Invoke-Repeated { [pscustomobject]@{ ExitCode = (Invoke-Windowed $Notify '--once') } } { $args[0].ExitCode -eq 0 }
        if ($poll.ExitCode -ne 0) { throw ('0xBARRA-notify.exe --once exited ' + $poll.ExitCode + ' in each of ' + $ctx.Tries + ' tries') }
        'exit=0, a snapshot was read (tries=' + $ctx.Tries + ')'
    }

    Invoke-Check 'dashboard frames as administrator' {
        $badge = ''
        $mostTries = 0
        foreach ($view in @('overview', 'detections', 'quarantine', 'alerts', 'policies', 'shield')) {
            $frame = Invoke-Repeated { Invoke-Cli @('tui', '--snapshot', '--view', $view) } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
            $mostTries = [Math]::Max($mostTries, [int]$ctx.Tries)
            if ($frame.ExitCode -ne 0) { throw ('view ' + $view + ' exited ' + $frame.ExitCode + ': ' + (Get-Tail $frame)) }
            if ($frame.Output -cnotmatch 'ONLINE|DEGRADED') { throw ('view ' + $view + ' shows neither ONLINE nor DEGRADED') }
            if ($view -eq 'overview') {
                $ctx.OverviewFrame = $frame.Output
                $badge = $Matches[0]
            }
        }
        'overview, detections, quarantine, alerts, policies and shield exit 0; overview shows ' + $badge + ' (most tries for one view=' + $mostTries + ')'
    }
    if ($ctx.OverviewFrame) {
        $shown = 0
        foreach ($frameLine in ($ctx.OverviewFrame -split "`n")) {
            $cleanLine = ($frameLine -replace "\x1B\[[0-9;?]*[A-Za-z]", '').TrimEnd()
            if ($cleanLine.Trim().Length -eq 0 -or $shown -ge 45) { continue }
            $shown++
            Write-Line ('INFO | dashboard overview frame | ' + $cleanLine)
            $script:Counts.INFO++
        }
    }

    # ----- a standard user ---------------------------------------------------------------------------
    Invoke-Check 'create standard user with a profile' {
        $name = 'barrastd' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
        # Random password, kept only in this process: upper, lower, digit and symbol for a complexity policy.
        $random = New-Object byte[] 24
        $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
        $generator.GetBytes($random)
        $generator.Dispose()
        $alphabet = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
        $plain = 'Qa7!' + (-join ($random | ForEach-Object { $alphabet[$_ % $alphabet.Length] })) + '#x'
        $secure = ConvertTo-SecureString $plain -AsPlainText -Force
        $plain = $null
        $account = New-LocalUser -Name $name -Password $secure -PasswordNeverExpires -AccountNeverExpires -Description '0xBARRA acceptance, standard user'
        Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
        $ctx.StdUser = $name
        $ctx.StdSid = $account.SID.Value
        $ctx.Credential = New-Object System.Management.Automation.PSCredential (($env:COMPUTERNAME + '\' + $name), $secure)
        $ctx.State.stdUser = $name
        $ctx.State.stdSid = $ctx.StdSid
        Save-State
        $administrators = @()
        try { $administrators = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop) } catch { $administrators = @() }
        if (@($administrators | Where-Object { $_.SID.Value -eq $ctx.StdSid }).Count -gt 0) { throw 'the new user is an administrator' }

        # The first launch with -LoadUserProfile creates the profile.
        $first = Start-Process -FilePath $CmdExe -ArgumentList '/d /c exit 0' -Credential $ctx.Credential -LoadUserProfile -WorkingDirectory $System32 -PassThru
        $null = $first.Handle
        if (-not $first.WaitForExit(900000)) { throw 'the first launch as the new user did not finish in 15 minutes' }
        $profileKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $ctx.StdSid)
        if ($null -eq $profileKey) { throw 'Windows created no profile for the new user' }
        try { $home1 = [string]$profileKey.GetValue('ProfileImagePath', '') } finally { $profileKey.Close() }
        if (-not $home1 -or -not (Test-Path -LiteralPath $home1 -PathType Container)) { throw ('the profile folder is missing: ' + $home1) }
        $ctx.StdProfile = $home1
        $ctx.ProfileCreatedAt = Get-Date
        $ctx.State.stdProfile = $home1
        Save-State
        $env:COMPUTERNAME + '\' + $name
    }
    Invoke-Step 'make a shared folder the standard user can write to' {
        if (-not (Test-Path -LiteralPath $PublicDir)) { $null = New-Item -ItemType Directory -Path $PublicDir }
        $granted = Invoke-Native (Join-Path $System32 'icacls.exe') @($PublicDir, '/grant', '*S-1-5-32-545:(OI)(CI)M', '/T', '/Q')
        if ($granted.ExitCode -ne 0) { throw ('icacls failed: ' + (Get-Tail $granted)) }
    }

    Invoke-Check 'new profile is picked up within a minute' {
        $null = Wait-OrThrow 'more watched folders' 240 { [int](Get-Shield).roots -gt [int]$ctx.RootsAtStart } 1000
        $seconds = ((Get-Date) - $ctx.ProfileCreatedAt).TotalSeconds
        $roots = [int](Get-Shield).roots
        if ($seconds -gt 60) { throw ('roots=' + $roots + ' only after ' + (Format-Seconds $seconds) + ' s') }
        'roots=' + $roots + ' after_s=' + (Format-Seconds $seconds)
    }

    Invoke-Check 'standard user reads status but not quarantine' {
        $status = Invoke-Repeated { Invoke-AsStandardUser $Cli 'status' } { $args[0].ExitCode -eq 0 }
        if ($status.ExitCode -ne 0 -or $status.Output.Trim().Length -eq 0) { throw ('status exited ' + $status.ExitCode + ': ' + (Get-Tail $status)) }
        $list = Invoke-AsStandardUser $Cli 'quarantine list'
        if ($list.ExitCode -eq 0) { throw 'quarantine list succeeded for a standard user' }
        if ($list.Output -match 'originalPath') { throw 'quarantine list printed receipts to a standard user' }
        'status ok, quarantine denied (exit ' + $list.ExitCode + ')'
    }

    Invoke-Check 'agent poll as the standard user' {
        $poll = Invoke-Repeated { Invoke-AsStandardUser $Notify '--once' } { $args[0].ExitCode -eq 0 }
        if ($poll.ExitCode -ne 0) { throw ('0xBARRA-notify.exe --once exited ' + $poll.ExitCode + ' for the standard user in each of ' + $ctx.Tries + ' tries') }
        'exit=0, a snapshot was read (tries=' + $ctx.Tries + ')'
    }

    Invoke-Check 'dashboard frames as the standard user' {
        $badge = ''
        $mostTries = 0
        foreach ($view in @('overview', 'detections', 'quarantine', 'alerts', 'policies', 'shield')) {
            $frame = Invoke-Repeated { Invoke-AsStandardUser $Cli ('tui --snapshot --view ' + $view) } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
            $mostTries = [Math]::Max($mostTries, [int]$ctx.Tries)
            if ($frame.ExitCode -ne 0) { throw ('view ' + $view + ' exited ' + $frame.ExitCode + ': ' + (Get-Tail $frame)) }
            if ($frame.Output -cnotmatch 'ONLINE|DEGRADED') { throw ('view ' + $view + ' shows neither ONLINE nor DEGRADED') }
            if ($view -eq 'overview') { $badge = $Matches[0] }
        }
        'overview, detections, quarantine, alerts, policies and shield exit 0; overview shows ' + $badge + ' (most tries for one view=' + $mostTries + ')'
    }

    # The home screen is a menu. A standard user gets three entries, an administrator six, and the pages that
    # change something say that they need an administrator. Keys pressed there must change nothing.
    Invoke-Check 'standard user''s dashboard offers no settings' {
        $settingsPath = Join-Path $StateDir 'settings.json'
        $before = [Convert]::ToBase64String([IO.File]::ReadAllBytes($settingsPath))
        $start = Invoke-Repeated { Invoke-AsStandardUser $Cli 'tui --snapshot' } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
        if ($start.ExitCode -ne 0) { throw ('tui --snapshot exited ' + $start.ExitCode + ' for the standard user: ' + (Get-Tail $start)) }
        if ($start.Output -cnotmatch 'ONLINE|DEGRADED') { throw 'the standard user''s home screen shows neither ONLINE nor DEGRADED' }
        $problems = @()
        # A menu row is its number, two spaces and the name.
        foreach ($entry in @('My files', 'Scan a folder', 'Help')) {
            if ($start.Output -cnotmatch ('\d\s{2}' + $entry + '\s')) { $problems += ('the menu lacks "' + $entry + '"') }
        }
        foreach ($entry in @('Protection', 'Hardening', 'Quarantine', 'Detections', 'More')) {
            if ($start.Output -cmatch ('\d\s{2}' + $entry + '\s')) { $problems += ('the menu offers "' + $entry + '"') }
        }
        if ($start.Output -cmatch 'how strict the shield is|stop unknown programs from starting|held files: put one back') { $problems += 'the menu shows an administrator entry''s description' }

        $protection = Invoke-Repeated { Invoke-AsStandardUser $Cli 'tui --snapshot --view protection' } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
        if ($protection.ExitCode -ne 0) { $problems += ('--view protection exited ' + $protection.ExitCode) }
        if ($protection.Output -cnotmatch 'needs an administrator') { $problems += '--view protection does not say that it needs an administrator' }
        $pressed = Invoke-AsStandardUser $Cli 'tui --snapshot --view protection --keys "left enter y"'
        if ($pressed.ExitCode -ne 0) { $problems += ('--view protection with keys exited ' + $pressed.ExitCode) }
        if ($pressed.Output -cmatch 'Saved') { $problems += 'the standard user''s Protection page says Saved' }
        $hardening = Invoke-Repeated { Invoke-AsStandardUser $Cli 'tui --snapshot --view hardening' } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
        if ($hardening.ExitCode -ne 0) { $problems += ('--view hardening exited ' + $hardening.ExitCode) }
        if ($hardening.Output -cnotmatch 'needs an administrator') { $problems += '--view hardening does not say that it needs an administrator' }
        if ($hardening.Output -cmatch 'Apply in (Audit|Enforce)') { $problems += 'the standard user''s Hardening page lists the actions' }
        if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($settingsPath)) -cne $before) { $problems += 'state\settings.json changed' }
        if ($problems.Count -gt 0) { throw ($problems -join '; ') }
        'home lists My files, Scan a folder and Help, and none of Protection, Hardening, Quarantine, Detections, More; protection and hardening exit 0 and need an administrator; keys "left enter y" on protection saved nothing; settings.json byte-identical'
    }

    # ----- audit, then enforce -----------------------------------------------------------------------
    Invoke-Step 'prepare folders' {
        foreach ($folder in @($LabDir, (Join-Path $LabDir 'stage'), $MyDownloads, $PublicDir)) {
            if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder }
        }
        $ctx.StageDir = Join-Path $LabDir 'stage'
    }

    Invoke-Check 'audit records and leaves the file' {
        $sample = Join-Path $MyDownloads 'invoice-audit.pdf.exe'
        $null = New-InertSample $sample 'audit'
        $ctx.AuditSample = $sample
        $after = Wait-OrThrow 'a journal entry for the audit sample' 180 { $null -ne (Find-JournalEntry $sample 'audit') } 1000
        $present = Test-Path -LiteralPath $sample
        if (-not $present) { throw 'audit mode moved the file' }
        'journal_after_s=' + (Format-Seconds $after) + ' file_present=' + $present
    }

    Invoke-Check 'Set-Settings strict enforce' {
        $after = Set-BarraSettings 'strict' 'enforce'
        'enforce_after_s=' + (Format-Seconds $after)
    }
    if (-not $script:LastCheckPassed) { Write-Result 'INFO' 'note' 'strict enforce was not reached: the quarantine checks below are expected to fail' }

    Invoke-Check 'an extra watch folder from settings is protected, and a system folder is refused' {
        $uploads = Join-Path $LabDir 'uploads'
        if (-not (Test-Path -LiteralPath $uploads)) { $null = New-Item -ItemType Directory -Path $uploads }
        $rootsBefore = [int](Get-Shield).roots
        $null = Set-BarraSettings 'strict' 'enforce' @($uploads)
        $watched = Wait-OrThrow 'the extra folder to be watched' 180 { [int](Get-Shield).roots -gt $rootsBefore } 1000
        $sample = Join-Path $uploads 'upload.pdf.exe'
        $null = New-InertSample $sample 'watch folder'
        $gone = Wait-Gone $sample
        $refused = Invoke-AdminScript 'Set-Settings.ps1' @('-Profile', 'strict', '-ShieldMode', 'enforce', '-WatchFolder', (Join-Path $env:SystemRoot 'Temp'), '-ConfirmChange') 600
        if ($refused.ExitCode -eq 0) { throw 'a folder inside Windows was accepted as a watch folder' }
        $settings = Read-JsonFile (Join-Path $StateDir 'settings.json')
        if (@($settings.watchFolders) -notcontains $uploads) { throw 'the refused call changed the stored watch folders' }
        'watched_after_s=' + (Format-Seconds $watched) + ' gone_after_s=' + (Format-Seconds $gone) + ' system_folder=refused'
    }

    # Up to 5.0.0 the script wrote every setting on each run: leaving out -ShieldMode put the shield back to
    # audit and leaving out -WatchFolder removed the folders.
    Invoke-Check 'Set-Settings changes only what is named' {
        $uploads = Join-Path $LabDir 'uploads'
        $settingsPath = Join-Path $StateDir 'settings.json'
        $partial = Invoke-AdminScript 'Set-Settings.ps1' @('-ScanIntervalSeconds', '4', '-ConfirmChange') 600
        if ($partial.ExitCode -ne 0) { throw ('Set-Settings.ps1 -ScanIntervalSeconds 4 exited ' + $partial.ExitCode + ': ' + (Get-Tail $partial)) }
        $kept = Read-JsonFile $settingsPath
        if ([string]$kept.profile -ne 'strict' -or [string]$kept.shieldMode -ne 'enforce' -or [string]$kept.scanIntervalSeconds -ne '4' -or
            $kept.stopRunning -ne $true -or @($kept.watchFolders) -notcontains $uploads) {
            throw ('naming only the interval left ' + $kept.profile + '/' + $kept.shieldMode + '/' + $kept.scanIntervalSeconds + ' stopRunning=' + $kept.stopRunning + ' folders=' + (@($kept.watchFolders) -join '|'))
        }
        $before = [IO.File]::ReadAllText($settingsPath)
        $nothing = Invoke-AdminScript 'Set-Settings.ps1' @('-ConfirmChange') 600
        if ($nothing.ExitCode -eq 0) { throw 'a call that names no setting was accepted' }
        $short = Invoke-AdminScript 'Set-Settings.ps1' @('-WatchFolder', 'C:\PROGRA~1', '-ConfirmChange') 600
        if ($short.ExitCode -eq 0) { throw 'Program Files written as a short name was accepted as a watch folder' }
        if ([IO.File]::ReadAllText($settingsPath) -cne $before) { throw 'a refused call changed settings.json' }
        $back = Invoke-AdminScript 'Set-Settings.ps1' @('-ScanIntervalSeconds', '3', '-ConfirmChange') 600
        if ($back.ExitCode -ne 0) { throw ('Set-Settings.ps1 -ScanIntervalSeconds 3 exited ' + $back.ExitCode + ': ' + (Get-Tail $back)) }
        $restored = Read-JsonFile $settingsPath
        if ([string]$restored.profile -ne 'strict' -or [string]$restored.shieldMode -ne 'enforce' -or [string]$restored.scanIntervalSeconds -ne '3' -or @($restored.watchFolders) -notcontains $uploads) {
            throw 'the interval was not put back with everything else kept'
        }
        $null = Wait-OrThrow 'the service to still report strict/enforce' 120 {
            $now = Get-Status
            $now.profile -eq 'strict' -and $now.shield.mode -eq 'enforce'
        } 1000
        'interval_only=profile, mode, watch folder and stopping kept; no_setting_named=refused short_name=refused; interval put back'
    }

    Invoke-Check 'file flagged during audit is taken once enforcing' {
        if (-not $ctx.AuditSample) { throw 'there is no audit sample' }
        'gone_after_s=' + (Format-Seconds (Wait-Gone $ctx.AuditSample))
    }

    Invoke-Check 'deceptive name in my Downloads is quarantined' {
        $sample = Join-Path $MyDownloads 'invoice.pdf.exe'
        $ctx.DownloadSampleText = New-InertSample $sample 'my Downloads'
        $ctx.DownloadSample = $sample
        'gone_after_s=' + (Format-Seconds (Wait-Gone $sample))
    }

    # A file over 256 MB is not copied into quarantine. When its name is the lie, the shield renames it where
    # it lies, so that a double-click no longer starts it. The sample holds no program: it is empty space.
    Invoke-Check 'deceptive file too large to quarantine is renamed where it is' {
        $large = Join-Path $MyDownloads ('archive-' + [Guid]::NewGuid().ToString('N').Substring(0, 6) + '.pdf.exe')
        $blocked = $large + '.0xBARRA-blocked'
        $length = [long]268435456 + 65536
        try {
            $stream = [IO.File]::Open($large, 'CreateNew', 'Write', 'None')
            try { $stream.SetLength($length) } finally { $stream.Dispose() }
            $renamed = Wait-OrThrow 'the shield to rename the large file' 120 { (Test-Path -LiteralPath $blocked) -and -not (Test-Path -LiteralPath $large) } 200
            if ((Get-Item -LiteralPath $blocked).Length -ne $length) { throw 'the renamed file is not the size it was' }
            $null = Wait-OrThrow 'the journal to say renamed' 60 { $null -ne (Find-JournalEntry $large 'renamed') } 1000
            if (Find-Receipt $large) { throw 'a file too large to hold has a quarantine receipt' }
            'bytes=' + $length + ' renamed_after_s=' + (Format-Seconds $renamed) + ' new_name=' + (Split-Path -Leaf $blocked) + ' journal=renamed receipt=none'
        } finally {
            foreach ($leftover in @($large, $blocked)) {
                if (Test-Path -LiteralPath $leftover) { Remove-Item -LiteralPath $leftover -Force -ErrorAction SilentlyContinue }
            }
        }
    }

    Invoke-Check 'deceptive name in another user''s Downloads is quarantined' {
        if (-not $ctx.StdProfile) { throw 'the standard user has no profile' }
        $folder = Join-Path $ctx.StdProfile 'Downloads'
        if (-not (Test-Path -LiteralPath $folder -PathType Container)) { throw ($folder + ' does not exist') }
        $sample = Join-Path $folder 'payslip.pdf.exe'
        $null = New-InertSample $sample 'other user Downloads'
        'gone_after_s=' + (Format-Seconds (Wait-Gone $sample))
    }

    Invoke-Check 'deceptive name on the Public Desktop is quarantined' {
        $sample = Join-Path (Join-Path $env:PUBLIC 'Desktop') 'timetable.xlsx.exe'
        $null = New-InertSample $sample 'Public Desktop'
        'gone_after_s=' + (Format-Seconds (Wait-Gone $sample))
    }

    Invoke-Check 'file written by the standard user is quarantined' {
        if (-not $ctx.StdProfile) { throw 'the standard user has no profile' }
        $sample = Join-Path $ctx.StdProfile 'Downloads\statement.pdf.exe'
        # The text ends in a word, not a digit: cmd reads a lone digit in front of ">" as a handle number.
        $text = '0xBARRA inert acceptance sample written by the standard user ' + [Guid]::NewGuid().ToString('N') + ' end'
        $written = Invoke-AsStandardUser $CmdExe ('/d /c echo ' + $text + '>"' + $sample + '"')
        if ($written.ExitCode -ne 0) { throw ('the standard user could not write the file: ' + (Get-Tail $written)) }
        'gone_after_s=' + (Format-Seconds (Wait-Gone $sample))
    }

    # Each user is told the name of their own flagged files and of files from shared folders, never another
    # user's. The service keeps the last 200 detections and a reply carries the 20 newest the caller may see,
    # and one frame draws only the newest few, so the three files are made and looked up straight away.
    Invoke-Check 'standard user is shown their own file names and not another user''s' {
        if (-not $ctx.StdProfile) { throw 'the standard user has no profile' }
        $tag = [Guid]::NewGuid().ToString('N').Substring(0, 6)
        $mine = 'own-' + $tag + '.pdf.exe'
        $theirs = 'usr-' + $tag + '.pdf.exe'
        $shared = 'pub-' + $tag + '.pdf.exe'
        $places = [ordered]@{}
        $places[$mine] = Join-Path $MyDownloads $mine
        $places[$theirs] = Join-Path (Join-Path $ctx.StdProfile 'Downloads') $theirs
        $places[$shared] = Join-Path (Join-Path $env:PUBLIC 'Desktop') $shared
        foreach ($name in @($places.Keys)) { $null = New-InertSample $places[$name] ('detections ' + $name) }
        foreach ($name in @($places.Keys)) { $null = Wait-Gone $places[$name] }

        $userFrame = Invoke-Repeated { Invoke-AsStandardUser $Cli 'tui --snapshot --view detections' } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
        $ctx.UserDetectionsFrame = $userFrame.Output
        if ($userFrame.ExitCode -ne 0) { throw ('the standard user''s detections view exited ' + $userFrame.ExitCode + ': ' + (Get-Tail $userFrame)) }
        if ($userFrame.Output -cnotmatch 'ONLINE|DEGRADED') { throw 'the standard user''s detections view shows neither ONLINE nor DEGRADED' }
        $adminFrame = Invoke-Repeated { Invoke-Cli @('tui', '--snapshot', '--view', 'detections') } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
        if ($adminFrame.ExitCode -ne 0) { throw ('the administrator''s detections view exited ' + $adminFrame.ExitCode + ': ' + (Get-Tail $adminFrame)) }
        if ($adminFrame.Output -cnotmatch 'ONLINE|DEGRADED') { throw 'the administrator''s detections view shows neither ONLINE nor DEGRADED' }

        $problems = @()
        if (-not $userFrame.Output.Contains($theirs)) { $problems += ('the standard user is not shown their own file ' + $theirs) }
        if (-not $userFrame.Output.Contains($shared)) { $problems += ('the standard user is not shown the Public Desktop file ' + $shared) }
        if ($userFrame.Output.Contains($mine)) { $problems += ('the standard user IS shown the administrator''s file ' + $mine) }
        if ($userFrame.Output -match '[A-Za-z]:\\') { $problems += 'the standard user''s frame contains a path' }
        foreach ($name in @($places.Keys)) {
            if (-not $adminFrame.Output.Contains($name)) { $problems += ('the elevated administrator is not shown ' + $name) }
        }
        if ($problems.Count -gt 0) { throw ($problems -join '; ') }
        'standard user sees ' + $theirs + ' and ' + $shared + ', not ' + $mine + ', and no path; elevated administrator sees all three; labels in the standard user''s frame: Downloads=' +
            ($userFrame.Output -cmatch 'Downloads') + ' Public Desktop=' + ($userFrame.Output -cmatch 'Public Desktop')
    }
    if ($ctx.UserDetectionsFrame) {
        $shown = 0
        foreach ($frameLine in ($ctx.UserDetectionsFrame -split "`n")) {
            $cleanLine = ($frameLine -replace "\x1B\[[0-9;?]*[A-Za-z]", '').TrimEnd()
            if ($cleanLine.Trim().Length -eq 0 -or $shown -ge 45) { continue }
            $shown++
            Write-Line ('INFO | standard user detections frame | ' + $cleanLine)
            $script:Counts.INFO++
        }
    }

    Invoke-Check 'program behind a picture extension is quarantined' {
        $sample = Join-Path $MyDownloads 'holiday-photo.jpg'
        Copy-Item -LiteralPath (Join-Path $System32 'where.exe') -Destination $sample
        'gone_after_s=' + (Format-Seconds (Wait-Gone $sample))
    }

    Invoke-Check 'shortcut made by Windows with a hidden encoded command is flagged' {
        $name = 'Quarterly figures.lnk'
        $shortcutPath = Join-Path $MyDownloads $name
        # Assembled from fragments. The encoded command only exits. The argument length is kept away from
        # 38, 59 and 124 (mod 256): the shortcut stores that length as a byte right before the text, and
        # ScriptSignals treats '&', ';' and '|' as the end of a PowerShell command line.
        $plain = ('ex' + 'it 0') + ' # 0xBARRA inert acceptance sample'
        do {
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain))
            $argumentText = (@('-NoPro', 'file -Win', 'dowStyle Hid', 'den -Enc', 'odedCommand ') -join '') + $encoded
            $plain = $plain + '.'
        } while (@(0x26, 0x3B, 0x7C) -contains ($argumentText.Length -band 0xFF))
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($shortcutPath)
        $shortcut.TargetPath = $PowerShellExe
        $shortcut.Arguments = $argumentText
        $shortcut.WindowStyle = 7
        $saveError = ''
        try { $shortcut.Save() } catch { $saveError = ([string]$_.Exception.Message -replace '\s+', ' ').Trim() }
        $size = 0
        try { $size = (Get-Item -LiteralPath $shortcutPath -ErrorAction Stop).Length } catch { }
        if ($saveError) {
            $early = Find-DefenderDetection $name 45
            if ($early) { return (New-InfoResult ('Microsoft Defender refused the shortcut as Windows wrote it (' + $early + '); no 0xBARRA result')) }
            throw ('Windows could not save the shortcut: ' + $saveError)
        }

        $gone = Wait-Until { -not (Test-Path -LiteralPath $shortcutPath) } 120 200
        if ($null -eq $gone) {
            $scan = Invoke-Cli @('scan', $shortcutPath, '--json')
            $summary = 'scan exit=' + $scan.ExitCode
            try {
                $report = $scan.Output | ConvertFrom-Json
                $flagged = @($report.flagged)
                if ($flagged.Count -gt 0) {
                    $summary = $summary + ' level=' + $flagged[0].level + ' score=' + $flagged[0].score + ' findings=[' + (@($flagged[0].findings | ForEach-Object { $_.code }) -join ',') + ']'
                } else {
                    $summary = $summary + ' flagged=0'
                }
            } catch { }
            try { Remove-Item -LiteralPath $shortcutPath -Force } catch { }
            throw ('still present after 120 s under strict enforce (' + $size + ' bytes). ' + $summary)
        }
        $ctx.ShortcutReceipt = $null
        $null = Wait-Until { $ctx.ShortcutReceipt = Find-Receipt $shortcutPath; $null -ne $ctx.ShortcutReceipt } 30 1000
        if ($null -ne $ctx.ShortcutReceipt) {
            Add-Taken $shortcutPath
            return ('removed by 0xBARRA after_s=' + (Format-Seconds $gone) + ' level=' + $ctx.ShortcutReceipt.level + ' score=' + $ctx.ShortcutReceipt.score +
                ' findings=[' + (@($ctx.ShortcutReceipt.findings) -join ',') + '] bytes=' + $size)
        }
        $defender = Find-DefenderDetection $name 45
        if ($defender) { return (New-InfoResult ('removed by Microsoft Defender before 0xBARRA inspected it (' + $defender + '); no 0xBARRA result')) }
        throw 'the shortcut disappeared, but no 0xBARRA receipt and no Defender detection names it'
    }

    Invoke-Check 'internet-marked unsigned file is quarantined' {
        $staged = Join-Path $ctx.StageDir 'tool-setup.exe'
        $ctx.MarkedSampleText = New-InertSample $staged 'internet marked'
        Set-InternetMark $staged
        if (-not (Test-InternetMark $staged)) { throw 'the Zone.Identifier stream could not be written' }
        $sample = Join-Path $MyDownloads 'tool-setup.exe'
        Move-Item -LiteralPath $staged -Destination $sample
        $ctx.MarkedSample = $sample
        'gone_after_s=' + (Format-Seconds (Wait-Gone $sample))
    }

    Invoke-Check 'internet-marked Microsoft-signed file is kept' {
        $source = Find-EmbeddedSignedProgram
        if ($null -eq $source) { return (New-InfoResult 'no Microsoft program with an embedded signature was found on this Windows; not checked') }
        $staged = Join-Path $ctx.StageDir 'vendor-installer.exe'
        Copy-Item -LiteralPath $source -Destination $staged
        Set-InternetMark $staged
        $before = Get-Inspected
        $sample = Join-Path $MyDownloads 'vendor-installer.exe'
        Move-Item -LiteralPath $staged -Destination $sample
        $seen = Wait-Observation $before 1
        if (-not (Test-Path -LiteralPath $sample)) { throw ('a copy of ' + $source + ' with the internet mark was removed') }
        if (-not (Test-InternetMark $sample)) { throw 'the file lost its internet mark' }
        'still present after ' + (Format-Seconds $seen.Seconds) + ' s (inspected +' + $seen.Delta + ', copy of ' + (Split-Path -Leaf $source) + ')'
    }

    Invoke-Check 'ordinary files are kept' {
        $before = Get-Inspected
        $program = Join-Path $MyDownloads 'setup.exe'
        $text = Join-Path $MyDownloads 'readme.txt'
        $batch = Join-Path $MyDownloads 'build.cmd'
        Copy-Item -LiteralPath (Join-Path $System32 'where.exe') -Destination $program
        [IO.File]::WriteAllText($text, 'Ordinary notes for the 0xBARRA acceptance run.', $Utf8)
        [IO.File]::WriteAllText($batch, "@echo off`r`necho build step`r`n", (New-Object Text.ASCIIEncoding))
        $seen = Wait-Observation $before 2
        foreach ($file in @($program, $text, $batch)) {
            if (-not (Test-Path -LiteralPath $file)) { throw ((Split-Path -Leaf $file) + ' was removed') }
        }
        'still present after ' + (Format-Seconds $seen.Seconds) + ' s (inspected +' + $seen.Delta + ') setup.exe, readme.txt and build.cmd present'
    }

    Invoke-Check 'file behind a junction is not touched' {
        $outside = Join-Path $LabDir 'outside'
        if (-not (Test-Path -LiteralPath $outside)) { $null = New-Item -ItemType Directory -Path $outside }
        $first = Join-Path $outside 'invoice.pdf.exe'
        $null = New-InertSample $first 'outside, before the junction'
        $link = Join-Path $MyDownloads 'linked'
        $made = Invoke-Native $CmdExe @('/d', '/c', 'mklink', '/J', $link, $outside)
        if ($made.ExitCode -ne 0) { throw ('mklink /J failed: ' + (Get-Tail $made)) }
        try {
            $second = Join-Path $outside 'statement.pdf.exe'
            $null = New-InertSample (Join-Path $link 'statement.pdf.exe') 'written through the junction'
            $seen = Wait-Observation (Get-Inspected) 0
            if (-not (Test-Path -LiteralPath $first) -or -not (Test-Path -LiteralPath $second)) { throw 'a file behind the junction was removed' }
        } finally {
            try { [IO.Directory]::Delete($link) } catch { }
        }
        if (Test-Path -LiteralPath $link) { throw 'the junction could not be removed' }
        $first + ' untouched after ' + (Format-Seconds $seen.Seconds) + ' s, and so was a file written through the junction'
    }

    Invoke-Check 'folder moved into Downloads is swept' {
        $source = Join-Path $ctx.StageDir 'moved-in'
        $null = New-Item -ItemType Directory -Path $source
        $null = New-InertSample (Join-Path $source 'contract.docx.exe') 'moved folder'
        Move-Item -LiteralPath $source -Destination (Join-Path $MyDownloads 'moved-in')
        'gone_after_s=' + (Format-Seconds (Wait-Gone (Join-Path $MyDownloads 'moved-in\contract.docx.exe')))
    }

    Invoke-Check 'Downloads folder deleted and recreated is protected again' {
        if (Test-Path -LiteralPath (Join-Path $MyDownloads 'linked')) { throw 'the junction is still inside Downloads; not deleting the folder' }
        $oldName = 'Downloads-old-' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
        $old = Join-Path $env:USERPROFILE $oldName
        Rename-Item -LiteralPath $MyDownloads -NewName $oldName
        $null = New-Item -ItemType Directory -Path $MyDownloads
        $removed = Invoke-Native $CmdExe @('/d', '/c', 'rd', '/s', '/q', $old) 600
        $sample = Join-Path $MyDownloads 'invoice-recreated.pdf.exe'
        $null = New-InertSample $sample 'recreated Downloads'
        $gone = Wait-Gone $sample 180
        'gone_after_s=' + (Format-Seconds $gone) + ' (renamed away, deleted=' + (-not (Test-Path -LiteralPath $old)) + ', recreated)'
    }

    Invoke-Check 'quarantine holds the taken files with receipts' {
        $receipts = @(Get-CliObject @('quarantine', 'list'))
        $held = @($receipts | Where-Object { $_.state -eq 'held' })
        $missing = @()
        foreach ($taken in $ctx.Taken) {
            $match = @($held | Where-Object { $_.originalPath -eq $taken })
            if ($match.Count -lt 1) {
                $missing += $taken
            } elseif (@($match[0].findings).Count -lt 1 -or [string]$match[0].sha256 -cnotmatch '^[0-9a-f]{64}$') {
                $missing += ($taken + ' (incomplete receipt)')
            }
        }
        if ($missing.Count -gt 0) { throw ('no held receipt for: ' + ($missing -join ', ')) }
        if ($held.Count -ne $ctx.Taken.Count) {
            $extra = @($held | Where-Object { $ctx.Taken -notcontains $_.originalPath } | ForEach-Object { $_.originalPath })
            throw ('held=' + $held.Count + ' but this run saw ' + $ctx.Taken.Count + ' files taken. Unexpected: ' + ($extra -join ', '))
        }
        $shield = Get-Shield
        'held=' + $held.Count + ' inspected=' + $shield.inspected + ' flagged=' + $shield.flagged + ' quarantined=' + $shield.quarantined + ' skipped=' + $shield.skipped
    }

    Invoke-Check 'restore returns the file and the shield leaves it alone' {
        if (-not $ctx.DownloadSample) { throw 'there is no sample to restore' }
        $receipt = Find-Receipt $ctx.DownloadSample
        if ($null -eq $receipt) { throw 'there is no receipt for the sample' }
        $before = Get-Inspected
        $restored = Invoke-Cli @('quarantine', 'restore', '--id', [string]$receipt.id)
        if ($restored.ExitCode -ne 0) { throw ('restore exited ' + $restored.ExitCode + ': ' + (Get-Tail $restored)) }
        if (-not (Test-Path -LiteralPath $ctx.DownloadSample)) { throw 'restore did not return the file' }
        if ([IO.File]::ReadAllText($ctx.DownloadSample) -cne $ctx.DownloadSampleText) { throw 'the restored content differs' }
        $null = $ctx.Taken.Remove($ctx.DownloadSample)
        $seen = Wait-Observation $before 1
        if (-not (Test-Path -LiteralPath $ctx.DownloadSample)) { throw 'the shield took the restored file again' }
        'restored and still present after ' + (Format-Seconds $seen.Seconds) + ' s (inspected +' + $seen.Delta + ')'
    }

    Invoke-Check 'restore keeps the Mark of the Web' {
        if (-not $ctx.MarkedSample) { throw 'there is no internet-marked sample to restore' }
        $receipt = Find-Receipt $ctx.MarkedSample
        if ($null -eq $receipt) { throw 'there is no receipt for the internet-marked sample' }
        $before = Get-Inspected
        $restored = Invoke-Cli @('quarantine', 'restore', '--id', [string]$receipt.id)
        if ($restored.ExitCode -ne 0) { throw ('restore exited ' + $restored.ExitCode + ': ' + (Get-Tail $restored)) }
        $null = $ctx.Taken.Remove($ctx.MarkedSample)
        if (-not (Test-InternetMark $ctx.MarkedSample)) { throw 'the restored file has no ZoneId=3' }
        $seen = Wait-Observation $before 1
        if (-not (Test-Path -LiteralPath $ctx.MarkedSample)) { throw 'the shield took the restored file again' }
        'ZoneId=3 preserved, still present after ' + (Format-Seconds $seen.Seconds) + ' s'
    }

    # The dashboard's single-frame mode presses keys first. In Quarantine, "enter" asks to restore the selected
    # row and "y" confirms. Rows are newest first with the first one selected, so the file is made just before.
    Invoke-Check 'administrator restores a held file from the dashboard' {
        $name = 'dash-' + [Guid]::NewGuid().ToString('N').Substring(0, 6) + '.pdf.exe'
        $sample = Join-Path $MyDownloads $name
        $text = New-InertSample $sample 'dashboard restore'
        $gone = Wait-Gone $sample
        $null = Wait-OrThrow 'a held receipt for the new file' 60 {
            $receipt = Find-Receipt $sample
            $null -ne $receipt -and $receipt.state -eq 'held'
        } 1000
        $marker = [string][char]0x25B8   # the triangle in front of the selected row
        $listed = Invoke-Repeated { Invoke-Cli @('tui', '--snapshot', '--view', 'quarantine') } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
        if ($listed.ExitCode -ne 0) { throw ('the quarantine view exited ' + $listed.ExitCode + ': ' + (Get-Tail $listed)) }
        $selected = @(($listed.Output -split "`n") | Where-Object { $_.Contains($marker) })
        if ($selected.Count -ne 1 -or -not $selected[0].Contains($name)) {
            throw ('the selected row is not the new file ' + $name + ', so no key was pressed: [' + (($selected -join ' / ') -replace '\s+', ' ').Trim() + ']')
        }
        $before = Get-Inspected
        # Not repeated: the keys change something.
        $pressed = Invoke-Cli @('tui', '--snapshot', '--view', 'quarantine', '--keys', 'enter y')
        if ($pressed.ExitCode -ne 0) { throw ('tui --keys "enter y" exited ' + $pressed.ExitCode + ': ' + (Get-Tail $pressed)) }
        if ($pressed.Output -cnotmatch 'Restored') { throw ('the frame does not say Restored: ' + (Get-Tail $pressed 200)) }
        if (-not (Test-Path -LiteralPath $sample)) { throw 'the frame says Restored, but the file is not back' }
        if ([IO.File]::ReadAllText($sample) -cne $text) { throw 'the restored content differs' }
        $null = $ctx.Taken.Remove($sample)
        $seen = Wait-Observation $before 1
        if (-not (Test-Path -LiteralPath $sample)) { throw 'the shield took the restored file again' }
        $after = Find-Receipt $sample
        if ($null -eq $after -or $after.state -ne 'restored') { throw ('the receipt state is ' + $after.state + ', not restored') }
        'held after ' + (Format-Seconds $gone) + ' s, selected row was ' + $name + ', frame says Restored, file back and still present after ' + (Format-Seconds $seen.Seconds) + ' s (inspected +' + $seen.Delta + '), receipt=restored'
    }

    Invoke-Check 'standard user cannot manage quarantine from the dashboard' {
        $receipts = @(Get-CliObject @('quarantine', 'list'))
        $heldBefore = @($receipts | Where-Object { $_.state -eq 'held' }).Count
        $restoredBefore = @($receipts | Where-Object { $_.state -eq 'restored' }).Count
        if ($heldBefore -lt 1) { throw 'nothing is held, so the keys would have nothing to act on' }
        # The keys do nothing for a standard user by design, so trying again after a missed status poll is safe.
        $frame = Invoke-Repeated { Invoke-AsStandardUser $Cli 'tui --snapshot --view quarantine --keys "enter y"' } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
        if ($frame.ExitCode -ne 0) { throw ('tui --keys "enter y" exited ' + $frame.ExitCode + ' for the standard user: ' + (Get-Tail $frame)) }
        if ($frame.Output -cnotmatch 'ONLINE|DEGRADED') { throw 'the standard user''s quarantine view shows neither ONLINE nor DEGRADED' }
        if ($frame.Output -notmatch 'administrator') { throw ('the frame does not say that an administrator is needed: ' + (Get-Tail $frame 200)) }
        if ($frame.Output -cmatch 'Restored') { throw 'the standard user''s frame says Restored' }
        if ($frame.Output -match '[A-Za-z]:\\') { throw 'the standard user''s quarantine view contains a path' }
        $receipts = @(Get-CliObject @('quarantine', 'list'))
        $heldAfter = @($receipts | Where-Object { $_.state -eq 'held' }).Count
        $restoredAfter = @($receipts | Where-Object { $_.state -eq 'restored' }).Count
        if ($heldAfter -ne $heldBefore -or $restoredAfter -ne $restoredBefore) { throw ('held ' + $heldBefore + ' -> ' + $heldAfter + ', restored ' + $restoredBefore + ' -> ' + $restoredAfter) }
        'exit=0, the frame asks for an administrator (held on this computer=' + ($frame.Output -cmatch 'held on this computer') + '), held stays ' + $heldAfter + ' (tries=' + $ctx.Tries + ')'
    }

    # ----- one table across computers ----------------------------------------------------------------
    # Fleet.ps1 asks the local computer directly and others over PowerShell remoting.
    Invoke-Check 'fleet view reports this computer' {
        # Fleet.ps1 reads the status file the service keeps for administrators, which follows the live
        # status by up to one monitor cycle. So the two are compared a few times before it counts as wrong.
        $wrong = @('not compared')
        for ($try = 1; $try -le 10 -and $wrong.Count -gt 0; $try++) {
            if ($try -gt 1) { Start-Sleep -Seconds 2 }
            $own = Invoke-Fleet ''
            if ($own.ExitCode -ne 0) { throw ('Fleet.ps1 -PassThru exited ' + $own.ExitCode + ': ' + (Get-Tail $own.Run)) }
            if ($own.Rows.Count -ne 1) { throw ('Fleet.ps1 -PassThru returned ' + $own.Rows.Count + ' rows: ' + (Get-Tail $own.Run 200)) }
            $row = $own.Rows[0]
            $status = Get-Status
            $wrong = @()
            if ([string]$row.Computer -ne $env:COMPUTERNAME) { $wrong += ('Computer=' + $row.Computer) }
            if ([string]$row.Health -ne 'online') { $wrong += ('Health=' + $row.Health + ' Issue=' + $row.Issue) }
            if ([string]$row.Shield -ne [string]$status.shield.mode) { $wrong += ('Shield=' + $row.Shield + ' but status says ' + $status.shield.mode) }
            if ([string]$row.Profile -ne [string]$status.profile) { $wrong += ('Profile=' + $row.Profile + ' but status says ' + $status.profile) }
            if ([string]$row.Held -ne [string]$status.shield.held) { $wrong += ('Held=' + $row.Held + ' but status says ' + $status.shield.held) }
        }
        if ($wrong.Count -gt 0) { throw ('the status row is wrong: ' + ($wrong -join '; ')) }

        $held = @(@(Get-CliObject @('quarantine', 'list')) | Where-Object { $_.state -eq 'held' }).Count
        $listed = Invoke-Fleet '-Action Quarantine'
        if ($listed.ExitCode -ne 0) { throw ('Fleet.ps1 -Action Quarantine exited ' + $listed.ExitCode + ': ' + (Get-Tail $listed.Run)) }
        if ($listed.Rows.Count -ne $held) { throw ('Fleet.ps1 -Action Quarantine returned ' + $listed.Rows.Count + ' rows for ' + $held + ' held receipts: ' + (Get-Tail $listed.Run 200)) }
        if (@($listed.Rows | Where-Object { -not $_.Id -or -not $_.File }).Count -gt 0) { throw 'a quarantine row has no Id or no File' }

        $settingsPath = Join-Path $StateDir 'settings.json'
        $before = [IO.File]::ReadAllText($settingsPath)
        $refused = Invoke-Fleet '-Action Settings -Profile strict -ShieldMode enforce'
        if ($refused.ExitCode -eq 0) { throw ('Fleet.ps1 -Action Settings ran without -ConfirmChange: ' + (Get-Tail $refused.Run 200)) }
        if ([IO.File]::ReadAllText($settingsPath) -cne $before) { throw 'the settings changed although -ConfirmChange was not given' }

        # The Settings action names only the profile and the mode, and Set-Settings.ps1 keeps the rest. The
        # folders this script had set must still be there. They are set again afterwards whatever happened,
        # so the shield watches what it watched before.
        $keep = @($ctx.WatchFolders)
        try {
            $changed = Invoke-Fleet '-Action Settings -Profile strict -ShieldMode enforce -ConfirmChange'
            if ($changed.ExitCode -ne 0) { throw ('Fleet.ps1 -Action Settings -ConfirmChange exited ' + $changed.ExitCode + ': ' + (Get-Tail $changed.Run)) }
            if ($changed.Rows.Count -ne 1 -or [string]$changed.Rows[0].Health -ne 'changed') {
                throw ('the Settings row is not "changed": rows=' + $changed.Rows.Count + ' ' + (Get-Tail $changed.Run 200))
            }
            if ([string]$changed.Rows[0].Profile -ne 'strict' -or [string]$changed.Rows[0].Shield -ne 'enforce') { throw ('the Settings row says ' + $changed.Rows[0].Profile + '/' + $changed.Rows[0].Shield) }
            $stored = Read-JsonFile $settingsPath
            if ([string]$stored.profile -ne 'strict' -or [string]$stored.shieldMode -ne 'enforce') { throw ('settings.json now holds ' + $stored.profile + '/' + $stored.shieldMode) }
            $storedFolders = @($stored.watchFolders | Where-Object { $_ })
            if (($storedFolders -join '|') -ne ($keep -join '|')) { throw ('the Settings action changed the watch folders from [' + ($keep -join '|') + '] to [' + ($storedFolders -join '|') + ']') }
            $null = Wait-OrThrow 'the service to still report strict/enforce' 120 {
                $now = Get-Status
                $now.profile -eq 'strict' -and $now.shield.mode -eq 'enforce'
            } 1000
        } finally {
            $null = Set-BarraSettings 'strict' 'enforce' $keep -AwaitRead
        }
        'one row for ' + $row.Computer + ': health=online shield=' + $row.Shield + ' profile=' + $row.Profile + ' held=' + $row.Held + ' as status says; quarantine rows=' + $listed.Rows.Count +
            '; Settings without -ConfirmChange refused (exit ' + $refused.ExitCode + '), with it: changed, service still strict/enforce; watch folders kept=' + $keep.Count
    }

    # The Protection page saves settings from the dashboard: left and right change the highlighted row (the
    # Profile row first), enter asks, y saves. One step between Strict and Balanced is used, never through
    # Basic: landing on Basic switches the Shield row to audit, and it stays there when moving on.
    Invoke-Check 'administrator changes protection from the dashboard and the service follows' {
        $settingsPath = Join-Path $StateDir 'settings.json'
        $before = Read-JsonFile $settingsPath
        $from = [string]$before.profile
        $mode = [string]$before.shieldMode
        if ($from -eq 'strict') {
            $to = 'balanced'
            $keys = 'left enter y'
        } elseif ($from -eq 'balanced') {
            $to = 'strict'
            $keys = 'right enter y'
        } else {
            throw ('the stored profile is ' + $from + ', not strict or balanced as this script left it')
        }
        $keep = @($ctx.WatchFolders)
        $followed = $null
        try {
            # Not repeated: the keys change something.
            $pressed = Invoke-Cli @('tui', '--snapshot', '--view', 'protection', '--keys', $keys)
            if ($pressed.ExitCode -ne 0) { throw ('tui --view protection --keys "' + $keys + '" exited ' + $pressed.ExitCode + ': ' + (Get-Tail $pressed)) }
            if ($pressed.Output -cnotmatch 'Saved') { throw ('the frame does not say Saved: ' + (Get-Tail $pressed 250)) }
            $after = Read-JsonFile $settingsPath
            if ([string]$after.profile -ne $to -or [string]$after.shieldMode -ne $mode) { throw ('settings.json holds ' + $after.profile + '/' + $after.shieldMode + ', expected ' + $to + '/' + $mode) }
            if ((@($after.watchFolders) -join '|') -cne (@($before.watchFolders) -join '|')) { throw ('the watch folders changed from [' + (@($before.watchFolders) -join '|') + '] to [' + (@($after.watchFolders) -join '|') + ']') }
            if ([string]$after.guardMode -ne [string]$before.guardMode -or [string]$after.scanIntervalSeconds -ne [string]$before.scanIntervalSeconds) {
                throw ('guard mode or scan interval changed: ' + $after.guardMode + '/' + $after.scanIntervalSeconds)
            }
            if ($after.stopRunning -ne $true) { throw ('stopRunning is ' + $after.stopRunning + ' after a save that left the Running programs row on stop') }
            $followed = Wait-Until {
                $now = Get-Status
                $now.profile -eq $to -and $now.shield.mode -eq $mode
            } 120 1000
            if ($null -eq $followed) { throw ('the service did not report ' + $to + '/' + $mode + ' within 120 s') }
            if ($followed -gt 30) { throw ('the service reported ' + $to + '/' + $mode + ' only after ' + (Format-Seconds $followed) + ' s') }
        } finally {
            # Back to what this script had: strict, enforce, its watch folders, running programs stopped.
            $null = Set-BarraSettings 'strict' 'enforce' $keep -AwaitRead
        }
        $restored = Read-JsonFile $settingsPath
        if ([string]$restored.profile -ne 'strict' -or [string]$restored.shieldMode -ne 'enforce' -or $restored.stopRunning -ne $true) { throw 'the settings were not put back to strict/enforce with stopping on' }
        'keys "' + $keys + '": frame says Saved, settings.json ' + $from + ' -> ' + $to + ' with shield ' + $mode + ', watch folders (' + @($before.watchFolders | Where-Object { $_ }).Count +
            '), guard mode, interval and stopping unchanged, service followed after ' + (Format-Seconds $followed) + ' s; then put back to strict/enforce'
    }

    # Best effort. The guest has no network adapter, so remoting may not come up at all: then this is INFO.
    # Whatever happens, the guest is left with remoting as it was found.
    Invoke-Check 'fleet view over remoting on the loopback' {
        $service = Get-CimInstance Win32_Service -Filter "Name='WinRM'" -ErrorAction SilentlyContinue
        if ($null -eq $service) { return (New-InfoResult 'not set up: this Windows has no WinRM service') }
        $wasRunning = ([string]$service.State -eq 'Running')
        $startMode = [string]$service.StartMode
        $policyKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $filterBefore = Get-RegistryValueInfo $policyKey 'LocalAccountTokenFilterPolicy'
        # Remoting counts as on when the default endpoint does not deny network users (NU).
        $wasEnabled = $false
        if ($wasRunning) {
            $endpoint = Invoke-PowerShellLine '(Get-PSSessionConfiguration -Name Microsoft.PowerShell -ErrorAction Stop).SecurityDescriptorSddl' 180
            $wasEnabled = ($endpoint.ExitCode -eq 0 -and $endpoint.Output.Trim().Length -gt 0 -and $endpoint.Output -notmatch '\(D;;GA;;;NU\)')
        }
        $probeLine = 'Invoke-Command -ComputerName localhost -ScriptBlock { $env:COMPUTERNAME } -ErrorAction Stop'
        $did = @()
        $failure = ''
        $notSetUp = ''
        $result = ''
        try {
            $probe = $null
            if ($wasEnabled) { $probe = Invoke-PowerShellLine $probeLine 180 }
            if ($null -eq $probe -or $probe.ExitCode -ne 0) {
                $enabled = Invoke-PowerShellLine 'Enable-PSRemoting -SkipNetworkProfileCheck -Force' 600
                $did += ('Enable-PSRemoting (exit ' + $enabled.ExitCode + ')')
                $probe = Invoke-PowerShellLine $probeLine 180
                if ($enabled.ExitCode -ne 0 -and $probe.ExitCode -ne 0) { $notSetUp = 'Enable-PSRemoting failed: ' + (Get-Tail $enabled 250) }
            }
            if (-not $notSetUp -and ($probe.ExitCode -ne 0 -or $probe.Output.Trim() -ne $env:COMPUTERNAME)) {
                $notSetUp = 'a plain Invoke-Command to localhost does not work: ' + (Get-Tail $probe 250)
            }
            if (-not $notSetUp) {
                $remote = Invoke-Fleet '-ComputerName localhost -ForceRemote' 600
                if ($remote.ExitCode -ne 0) {
                    $failure = 'Fleet.ps1 -ComputerName localhost -ForceRemote exited ' + $remote.ExitCode + ': ' + (Get-Tail $remote.Run)
                } elseif ($remote.Rows.Count -ne 1 -or [string]$remote.Rows[0].Health -ne 'online') {
                    $failure = 'remoting works, but Fleet.ps1 returned rows=' + $remote.Rows.Count + ' health=' + $remote.Rows[0].Health + ' issue=' + $remote.Rows[0].Issue
                } else {
                    $result = 'one row over remoting: computer=' + $remote.Rows[0].Computer + ' health=online shield=' + $remote.Rows[0].Shield + ' held=' + $remote.Rows[0].Held
                }
            }
        } catch {
            $failure = 'the remoting check itself broke: ' + (Get-ErrorText $_)
        }

        # Put remoting back the way it was found, and say what was done.
        try {
            if (-not $wasEnabled -and $did.Count -gt 0) {
                $disabled = Invoke-PowerShellLine 'Disable-PSRemoting -Force -WarningAction SilentlyContinue' 300
                $did += ('Disable-PSRemoting (exit ' + $disabled.ExitCode + ')')
            }
            if (-not $wasRunning -and (Get-ServiceState 'WinRM') -ne 'Stopped') {
                $null = Invoke-Native (Join-Path $System32 'sc.exe') @('stop', 'WinRM') 120
                $stopped = Wait-Until { (Get-ServiceState 'WinRM') -eq 'Stopped' } 90 1000
                $did += ('stopped the WinRM service (stopped=' + ($null -ne $stopped) + ')')
            }
            $modeNow = [string](Get-CimInstance Win32_Service -Filter "Name='WinRM'").StartMode
            if ($modeNow -ne $startMode) {
                $word = switch ($startMode) { 'Auto' { 'auto' } 'Manual' { 'demand' } default { 'disabled' } }
                $null = Invoke-Native (Join-Path $System32 'sc.exe') @('config', 'WinRM', 'start=', $word) 120
                $did += ('WinRM start type back to ' + $startMode + ' from ' + $modeNow)
            }
            $filterNow = Get-RegistryValueInfo $policyKey 'LocalAccountTokenFilterPolicy'
            if ($filterNow.Present -ne $filterBefore.Present -or [string]$filterNow.Value -ne [string]$filterBefore.Value) {
                $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($policyKey, $true)
                try {
                    if ($filterBefore.Present) {
                        $key.SetValue('LocalAccountTokenFilterPolicy', $filterBefore.Value, [Microsoft.Win32.RegistryValueKind]::DWord)
                    } else {
                        $key.DeleteValue('LocalAccountTokenFilterPolicy', $false)
                    }
                } finally {
                    $key.Close()
                }
                $did += 'LocalAccountTokenFilterPolicy put back'
            }
        } catch {
            $did += ('cleanup problem: ' + (Get-ErrorText $_))
        }
        if ($did.Count -eq 0) { $did = @('nothing: remoting was already on and was left on') }
        $after = 'Remoting before: enabled=' + $wasEnabled + ' WinRM=' + $service.State + '/' + $startMode + '. Done by this check: ' + ($did -join '; ') + '. WinRM now=' + (Get-ServiceState 'WinRM')
        if ($failure) { throw ($failure + ' | ' + $after) }
        if ($notSetUp) { return (New-InfoResult ('not set up, so not checked: ' + $notSetUp + ' | ' + $after)) }
        $result + ' | ' + $after
    }

    Invoke-Check 'quarantine event is written to the Application log without a path' {
        $ctx.QuarantineEvents = @()
        $null = Wait-Until {
            $found = @()
            try { $found = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Barra.Service'; StartTime = $ctx.PhaseStart } -ErrorAction Stop) } catch { $found = @() }
            if ($found.Count -eq 0) {
                try { $found = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 3; StartTime = $ctx.PhaseStart } -ErrorAction Stop) } catch { $found = @() }
            }
            $ctx.QuarantineEvents = @(foreach ($entry in $found) {
                    $text = ([string]$entry.Message) + ' ' + (@($entry.Properties | ForEach-Object { [string]$_.Value }) -join ' ')
                    if ($text -cmatch 'Quarantined a ') { [pscustomobject]@{ Text = $text; Level = [int]$entry.Level; Provider = [string]$entry.ProviderName } }
                })
            $ctx.QuarantineEvents.Count -ge $ctx.TakenTotal
        } 60 2000
        $events = @($ctx.QuarantineEvents)
        if ($events.Count -lt $ctx.TakenTotal) { throw ('events=' + $events.Count + ' for ' + $ctx.TakenTotal + ' quarantines') }
        if (@($events | Where-Object { $_.Level -ne 3 }).Count -gt 0) { throw 'a quarantine event is not at Warning level' }
        $withPath = @($events | Where-Object { $_.Text -match '[A-Za-z]:\\' -or $_.Text -match '\\Users\\' -or $_.Text -match '\.pdf\.exe' })
        if ($withPath.Count -gt 0) { throw ('an event carries a path or file name: ' + $withPath[0].Text) }
        'events=' + $events.Count + ' provider=' + $events[0].Provider + ' level=Warning'
    }

    # ----- the race, measured ------------------------------------------------------------------------
    Invoke-Info 'race: deceptive program launched immediately after it is written' {
        $target = Join-Path $MyDownloads 'payment.pdf.exe'
        Copy-Item -LiteralPath (Join-Path $System32 'whoami.exe') -Destination $target
        $ran = $false
        try {
            $started = Start-Process -FilePath $target -PassThru -WindowStyle Hidden
            $ran = $true
            $null = $started.WaitForExit(20000)
        } catch {
            $ran = $false
        }
        $gone = Wait-Until { -not (Test-Path -LiteralPath $target) } 180 200
        if ($null -eq $gone) { return ('ran_before_inspection=' + $ran + ' removed=False after 180 s') }
        Add-Taken $target
        # With stopping on, a program that wins the race and is still running is ended by the shield. This one
        # exits by itself at once, so "terminated" in the journal is the only way to tell which it was.
        $endedByShield = 'unknown'
        try { $endedByShield = [string]($null -ne (Find-JournalEntry $target 'terminated')) } catch { }
        $exit = ''
        try { if ($ran -and $started.HasExited) { $exit = ' exit=' + $started.ExitCode } } catch { }
        'ran_before_inspection=' + $ran + ' removed_after_s=' + (Format-Seconds $gone) + ' ended_by_shield=' + $endedByShield + $exit
    }

    Invoke-Info 'race: same program launched 3 s after it is written' {
        $target = Join-Path $MyDownloads 'payment-later.pdf.exe'
        Copy-Item -LiteralPath (Join-Path $System32 'whoami.exe') -Destination $target
        Start-Sleep -Seconds 3
        $onDisk = Test-Path -LiteralPath $target
        $ran = $false
        try {
            $started = Start-Process -FilePath $target -PassThru -WindowStyle Hidden
            $ran = $true
            $null = $started.WaitForExit(20000)
        } catch {
            $ran = $false
        }
        $gone = Wait-Until { -not (Test-Path -LiteralPath $target) } 120 200
        if ($null -ne $gone) { Add-Taken $target }
        'ran=' + $ran + ' still_on_disk=' + $onDisk
    }

    # A flagged program that is already running is ended by the shield, with the processes it started, and
    # its file is quarantined at once. Processes are matched by the identity of their program file, so a
    # second copy of the same program in another folder (the bystander) must be left alone. Both are copies
    # of ping.exe that only ping this computer.
    Invoke-Check 'a flagged program that is running is stopped and quarantined at once' {
        $name = 'scan-report-' + [Guid]::NewGuid().ToString('N').Substring(0, 4) + '.pdf.exe'
        $target = Join-Path $MyDownloads $name
        $aside = Join-Path $WorkDir 'bystander'
        if (-not (Test-Path -LiteralPath $aside)) { $null = New-Item -ItemType Directory -Path $aside }
        $bystanderFile = Join-Path $aside 'ping.exe'
        Copy-Item -LiteralPath (Join-Path $System32 'ping.exe') -Destination $bystanderFile -Force
        $bystander = Start-Process -FilePath $bystanderFile -ArgumentList '-n 900 127.0.0.1' -PassThru -WindowStyle Hidden
        $null = $bystander.Handle
        $running = $null
        try {
            Copy-Item -LiteralPath (Join-Path $System32 'ping.exe') -Destination $target
            try {
                $running = Start-Process -FilePath $target -ArgumentList '-n 120 127.0.0.1' -PassThru -WindowStyle Hidden
                $null = $running.Handle
            } catch {
                $running = $null
            }
            if ($null -eq $running) {
                # The shield was first: the file went before Windows could start it.
                $lost = Wait-Until { -not (Test-Path -LiteralPath $target) } 120 200
                if ($null -ne $lost -and $null -ne (Find-Receipt $target)) { Add-Taken $target }
                return (New-InfoResult ('the race was lost: the program could not be started because the shield had already taken the file (file gone=' + ($null -ne $lost) + '). Stopping a running program was not exercised'))
            }
            # The script does not end this process. Only the shield may.
            $ended = Wait-Until { $running.HasExited } 30 200
            if ($null -eq $ended) { throw ('the flagged program is still running 30 s after it was started (file on disk=' + (Test-Path -LiteralPath $target) + ')') }
            $exitState = 'exit code ' + $running.ExitCode
            $gone = Wait-Until { -not (Test-Path -LiteralPath $target) } 60 200
            if ($null -eq $gone) { throw ('the program ended after ' + (Format-Seconds $ended) + ' s (' + $exitState + '), but its file is still on disk 60 s later') }
            Add-Taken $target
            $bystanderAlive = -not $bystander.HasExited
            $null = Wait-OrThrow 'a held receipt for the program' 60 {
                $receipt = Find-Receipt $target
                $null -ne $receipt -and $receipt.state -eq 'held'
            } 1000
            $actions = @(@(Get-CliObject @('shield', 'log', '--last', '400')) | Where-Object { $_.path -eq $target } | ForEach-Object { [string]$_.action })
            if ($actions -notcontains 'terminated' -or $actions -notcontains 'quarantine') { throw ('the journal has [' + ($actions -join ',') + '] for the file, not both terminated and quarantine') }
            $online = Wait-OrThrow 'status online' 180 { (Get-Status).health -eq 'online' } 1000
            $frame = Invoke-Repeated { Invoke-Cli @('tui', '--snapshot', '--view', 'detections') } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
            if ($frame.ExitCode -ne 0) { throw ('the detections view exited ' + $frame.ExitCode + ': ' + (Get-Tail $frame)) }
            $rows = @(($frame.Output -split "`n") | Where-Object { $_.Contains($name) })
            if ($rows.Count -lt 1) { throw ('the administrator''s detections view does not name ' + $name) }
            if (@($rows | Where-Object { $_ -cmatch 'stopped' }).Count -lt 1) { throw ('the detections row does not say stopped: [' + (($rows -join ' / ') -replace '\s+', ' ').Trim() + ']') }
            if (-not $bystanderAlive -or $bystander.HasExited) { throw ('the bystander, another copy of the same program in ' + $aside + ', was ended too') }
            'ended_by_the_shield_after_s=' + (Format-Seconds $ended) + ' (' + $exitState + ') file_gone_after_s=' + (Format-Seconds ($ended + $gone)) + ' receipt=held journal=[' + ($actions -join ',') +
                '] status=online detections_row=stopped bystander_still_running=True'
        } finally {
            foreach ($process in @($running, $bystander)) {
                if ($null -ne $process -and -not $process.HasExited) { try { Stop-Process -Id $process.Id -Force } catch { } }
            }
        }
    }

    # The same scenario with stopping turned off: the program is left running and reported. The shield tries
    # again (2 s five times, 30 s three times, then every 5 minutes), says "in-use" in the journal, and reports
    # a degraded status until the program exits.
    Invoke-Check 'with -LeaveRunning a flagged running program is reported and taken once it exits' {
        $null = Set-BarraSettings 'strict' 'enforce' $ctx.WatchFolders -LeaveRunning
        if ((Read-JsonFile (Join-Path $StateDir 'settings.json')).stopRunning -ne $false) { throw 'Set-Settings.ps1 -LeaveRunning did not store stopRunning=false' }
        $target = Join-Path $MyDownloads ('scan-later-' + [Guid]::NewGuid().ToString('N').Substring(0, 4) + '.pdf.exe')
        Copy-Item -LiteralPath (Join-Path $System32 'ping.exe') -Destination $target
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $running = $null
        try {
            $running = Start-Process -FilePath $target -ArgumentList '-n 120 127.0.0.1' -PassThru -WindowStyle Hidden
            $null = $running.Handle
        } catch {
            $running = $null
        }
        try {
            # Either the journal says in-use, or the file goes: then the shield was first and nothing was in use.
            $ctx.InUseLogged = $false
            $logged = Wait-Until {
                if (-not (Test-Path -LiteralPath $target)) { return $true }
                $ctx.InUseLogged = ($null -ne (Find-JournalEntry $target 'in-use'))
                $ctx.InUseLogged
            } 150 1000
            if (-not $ctx.InUseLogged) {
                if (Test-Path -LiteralPath $target) { throw 'no in-use journal entry within 150 s, and the file is still on disk' }
                if ($null -ne (Find-Receipt $target)) { Add-Taken $target }
                $state = 'was never started'
                if ($null -ne $running) { $state = 'started, exited=' + $running.HasExited }
                return (New-InfoResult ('the race was lost: the file was taken ' + (Format-Seconds $logged) + ' s after it was written, before a running program held it (program ' + $state + '). The in-use path was not exercised'))
            }
            if ($null -eq $running) { throw 'the journal says in-use, but the program was never started by this check' }

            $degraded = Wait-Until {
                $status = Get-Status
                $status.health -eq 'degraded' -and [string]$status.issue -match 'in use by (a )?running program'
            } 90 1000
            if ($running.HasExited) {
                # ping ended by itself. What happened afterwards is the ordinary path, so nothing can be concluded.
                $left = Wait-Until { -not (Test-Path -LiteralPath $target) } 330 500
                if ($null -ne $left -and $null -ne (Find-Receipt $target)) { Add-Taken $target }
                return (New-InfoResult ('the program ended by itself ' + [int]$clock.Elapsed.TotalSeconds + ' s after it was started (exit ' + $running.ExitCode + '), before the checks were done. in-use was logged after ' +
                        (Format-Seconds $logged) + ' s, degraded seen=' + ($null -ne $degraded) + ', file taken afterwards=' + ($null -ne $left)))
            }
            if (-not (Test-Path -LiteralPath $target)) { throw 'the file is gone although its program is still running' }
            if ($null -eq $degraded) {
                $now = Get-Status
                throw ('the program runs and the journal says in-use, but status stayed ' + $now.health + ' for 90 s (issue: ' + $now.issue + ')')
            }

            $endedAt = $clock.Elapsed.TotalSeconds
            Stop-Process -Id $running.Id -Force
            $null = $running.WaitForExit(20000)
            # Ended inside the 2 s and 30 s tries, the next look is at most 30 s away. Later, it is up to 5 minutes away.
            $limit = 150
            if ($endedAt -ge 95) { $limit = 330 }
            $taken = Wait-Until { -not (Test-Path -LiteralPath $target) } 330 500
            if ($null -eq $taken) { throw ('the file is still on disk 330 s after its program was ended (ended ' + [int]$endedAt + ' s after it started)') }
            Add-Taken $target
            if ($taken -gt $limit) { throw ('taken only ' + (Format-Seconds $taken) + ' s after the program ended, limit ' + $limit + ' s (ended ' + [int]$endedAt + ' s after it started)') }
            $null = Wait-OrThrow 'a held receipt for the program' 60 {
                $receipt = Find-Receipt $target
                $null -ne $receipt -and $receipt.state -eq 'held'
            } 1000
            $online = Wait-OrThrow 'status online again' 180 { (Get-Status).health -eq 'online' } 1000
            'in_use_logged_after_s=' + (Format-Seconds $logged) + ' degraded_after_s=' + (Format-Seconds $degraded) + ' program_ended_at_s=' + [int]$endedAt +
                ' taken_after_exit_s=' + (Format-Seconds $taken) + ' (limit ' + $limit + ') receipt=held online_again_after_s=' + (Format-Seconds $online)
        } finally {
            if ($null -ne $running -and -not $running.HasExited) {
                try { Stop-Process -Id $running.Id -Force } catch { }
            }
        }
    }

    # Whatever the check above found, every later check runs with the default again: running programs are stopped.
    Invoke-Step 'stopping of running flagged programs is switched on again' {
        $null = Set-BarraSettings 'strict' 'enforce' $ctx.WatchFolders -AwaitRead
        if ((Read-JsonFile (Join-Path $StateDir 'settings.json')).stopRunning -ne $true) { throw 'settings.json does not say stopRunning=true after Set-Settings.ps1 -RunningPrograms Stop' }
    }

    # ----- robustness --------------------------------------------------------------------------------
    Invoke-Check 'malformed pipe frames from a standard user do not stop the service' {
        $before = [int](Get-BarraService).ProcessId
        # The frames of packaging/Verify-Console.ps1, sent to the installed pipe with the rights a standard
        # user really has on it (the generic "InOut" request asks for more and is refused).
        $lines = @(
            '$ErrorActionPreference = ''Stop'''
            '$rights = [IO.Pipes.PipeAccessRights]''ReadData, WriteData, ReadAttributes, Synchronize, ReadPermissions'''
            '$sent = 0'
            'foreach ($frame in @(@(0,0,0,0), @(255,255,255,127), @(5,0,0,0,123,125,0,0,0))) {'
            '    $pipe = New-Object IO.Pipes.NamedPipeClientStream(''.'', ''0xBARRA.v2'', $rights, [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Identification, [IO.HandleInheritability]::None)'
            '    try { $pipe.Connect(10000); $pipe.Write([byte[]]$frame, 0, $frame.Count); $pipe.Flush(); $sent++ } finally { $pipe.Dispose() }'
            '    Start-Sleep -Milliseconds 300'
            '}'
            '[Console]::Out.WriteLine(''sent='' + $sent)'
            'if ($sent -eq 3) { exit 0 } else { exit 1 }'
        )
        $framesFile = Join-Path $PublicDir 'pipe-frames.ps1'
        [IO.File]::WriteAllLines($framesFile, $lines, (New-Object Text.ASCIIEncoding))
        $sent = Invoke-AsStandardUser $PowerShellExe ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $framesFile + '"')
        if ($sent.ExitCode -ne 0) { throw ('the standard user could not send the frames (exit ' + $sent.ExitCode + '): ' + (Get-Tail $sent)) }
        # Watch for 10 s: a crash shows at once, and Windows would bring the service back under a new pid after 5 s.
        $changed = Wait-Until {
            $now = Get-BarraService
            $null -eq $now -or $now.State -ne 'Running' -or [int]$now.ProcessId -ne $before
        } 10 500
        $after = Get-BarraService
        if ($null -ne $changed -or $null -eq $after) { throw ('the service stopped or restarted after the frames: pid ' + $before + ' -> ' + $after.ProcessId + ' state ' + $after.State) }
        $null = Wait-OrThrow 'status to answer after the frames' 60 { (Get-Status).health -ne $null } 1000
        $user = Invoke-Repeated { Invoke-AsStandardUser $Cli 'status' } { $args[0].ExitCode -eq 0 }
        if ($user.ExitCode -ne 0) { throw 'status no longer answers the standard user' }
        'pid unchanged ' + $before
    }

    Invoke-Check 'invalid settings are ignored and the last valid ones stay active' {
        $settingsPath = Join-Path $StateDir 'settings.json'
        $original = [IO.File]::ReadAllBytes($settingsPath)
        Write-FileRetry $settingsPath ($Utf8.GetBytes('{ this is not a settings file'))
        try {
            $degraded = Wait-OrThrow 'health degraded' 180 { (Get-Status).health -eq 'degraded' } 1000
            $status = Get-Status
            $kept = $status.profile + '/' + $status.shield.mode
            if ($kept -ne 'strict/enforce') { throw ('with invalid settings the service runs ' + $kept) }
        } finally {
            Write-FileRetry $settingsPath $original
        }
        $online = Wait-OrThrow 'health online again' 180 { (Get-Status).health -eq 'online' } 1000
        'degraded_after_s=' + (Format-Seconds $degraded) + ' kept=' + $kept + ' online_again_after_s=' + (Format-Seconds $online)
    }

    Invoke-Check 'Windows restarts the service after it is killed' {
        $oldId = [int](Get-BarraService).ProcessId
        Stop-Process -Id $oldId -Force
        $restarted = Wait-OrThrow 'Windows to restart the service' 300 {
            $now = Get-BarraService
            $null -ne $now -and $now.State -eq 'Running' -and [int]$now.ProcessId -ne 0 -and [int]$now.ProcessId -ne $oldId
        } 500
        $enforcing = Wait-OrThrow 'the shield to enforce again' 300 { (Get-Shield).mode -eq 'enforce' } 1000
        $ctx.ServiceId = [int](Get-BarraService).ProcessId
        'restarted_after_s=' + (Format-Seconds $restarted) + ' enforcing_after_s=' + (Format-Seconds $enforcing) + ' pid ' + $oldId + ' -> ' + $ctx.ServiceId
    }

    # ----- signed feed -------------------------------------------------------------------------------
    Invoke-Check 'stage a signed feed' {
        $ctx.FeedBytes = $Utf8.GetBytes('0xBARRA inert acceptance sample listed in the signed feed. Plain text. ' + [Guid]::NewGuid().ToString('N'))
        $ctx.FeedHash = Get-Sha256Hex $ctx.FeedBytes
        $ctx.Feed1 = New-SignedFeed 'first' @(
            (New-Indicator 'lab-hash' 'sha256' $ctx.FeedHash 2592000),
            (New-Indicator 'lab-address' 'ip' $DocumentationAddress 2592000))
        Publish-Feed $ctx.Feed1
        $after = Wait-OrThrow 'the service to verify the feed' 180 {
            $intel = Get-CliObject @('intel', 'list')
            $intel.state -eq 'verified' -and [int]$intel.active -eq 2
        } 1000
        'verified_after_s=' + (Format-Seconds $after) + ' active=2'
    }
    $feedStaged = $script:LastCheckPassed

    Invoke-Check 'balanced: feed hash is quarantined under an ordinary name, other content is kept' {
        if (-not $feedStaged) { throw 'no verified feed' }
        $null = Set-BarraSettings 'balanced' 'enforce'
        $before = Get-Inspected
        $listed = Join-Path $MyDownloads 'updater.exe'
        $other = Join-Path $MyDownloads 'updater-other.exe'
        $ctx.BalancedOther = $other
        $null = New-InertSample $other 'balanced, not listed'
        [IO.File]::WriteAllBytes($listed, $ctx.FeedBytes)
        $gone = Wait-Gone $listed
        $receipt = Find-Receipt $listed
        if ($null -eq $receipt -or @($receipt.findings) -notcontains 'feed-hash') { throw 'the receipt does not carry the feed-hash finding' }
        $seen = Wait-Observation $before 2
        if (-not (Test-Path -LiteralPath $other)) { throw 'a file that is not listed was removed' }
        'gone_after_s=' + (Format-Seconds $gone) + ' finding=feed-hash, other content still present after ' + (Format-Seconds $seen.Seconds) + ' s'
    }

    Invoke-Check 'balanced: a merely suspicious file is recorded, not taken' {
        $status = Get-Status
        if ($status.profile -ne 'balanced' -or $status.shield.mode -ne 'enforce') { throw ('the service runs ' + $status.profile + '/' + $status.shield.mode) }
        $before = Get-Inspected
        $sample = Join-Path $MyDownloads 'summary.pdf.exe'
        $ctx.BalancedSuspicious = $sample
        $null = New-InertSample $sample 'balanced, suspicious'
        $seen = Wait-Observation $before 1
        if (-not (Test-Path -LiteralPath $sample)) { throw 'balanced removed a suspicious-level file' }
        $null = Wait-OrThrow 'a journal entry for the suspicious file' 60 { $null -ne (Find-JournalEntry $sample 'audit') } 1000
        'still present after ' + (Format-Seconds $seen.Seconds) + ' s, recorded in the journal'
    }

    Invoke-Step 'return to strict enforce' {
        foreach ($file in @($ctx.BalancedOther, $ctx.BalancedSuspicious)) {
            if ($file -and (Test-Path -LiteralPath $file)) { Remove-Item -LiteralPath $file -Force }
        }
        $null = Set-BarraSettings 'strict' 'enforce'
    }

    Invoke-Check 'a tampered feed is rejected and re-staging recovers' {
        if (-not $feedStaged) { throw 'no verified feed' }
        $feedFile = Join-Path (Get-IntelPackageFolder) 'feed.json'
        $bytes = [IO.File]::ReadAllBytes($feedFile)
        Write-FileRetry $feedFile ([byte[]]($bytes + [byte]0x20))
        $rejected = Wait-OrThrow 'the feed to be rejected' 180 {
            $status = Get-Status
            $status.intel.state -eq 'rejected' -and $status.health -eq 'degraded'
        } 1000
        Publish-Feed $ctx.Feed1
        $verified = Wait-OrThrow 'the feed to verify again' 180 {
            $status = Get-Status
            $status.intel.state -eq 'verified' -and $status.health -eq 'online'
        } 1000
        'rejected_after_s=' + (Format-Seconds $rejected) + ' verified_again_after_s=' + (Format-Seconds $verified)
    }

    # ----- firewall ----------------------------------------------------------------------------------
    Invoke-Check 'firewall transaction: apply, read back, restore' {
        if (-not $feedStaged) { throw 'no verified feed' }
        $receiptPath = Join-Path $StateDir 'firewall.json'
        $applied = Invoke-AdminScript 'Firewall.ps1' @('-Action', 'Apply', '-ExpectedFeedSha256', $ctx.Feed1.Sha256, '-ConfirmChange') 1200
        if ($applied.ExitCode -ne 0) { throw ('Firewall.ps1 Apply exited ' + $applied.ExitCode + ': ' + (Get-Tail $applied)) }
        $receipt = Read-JsonFile $receiptPath
        $rules = @($receipt.rules)
        if ($receipt.state -ne 'committed' -or $rules.Count -ne 1 -or $rules[0].target -ne $DocumentationAddress) { throw ('unexpected receipt: state=' + $receipt.state + ' rules=' + $rules.Count) }
        $ruleName = [string]$rules[0].name
        try {
            $live = Get-NetFirewallRule -Name $ruleName -PolicyStore ActiveStore
            $remote = @(($live | Get-NetFirewallAddressFilter).RemoteAddress) -join ','
            if ([string]$live.Enabled -ne 'True' -or [string]$live.Action -ne 'Block' -or [string]$live.Direction -ne 'Outbound' -or -not $remote.Contains($DocumentationAddress)) {
                throw ('active rule is enabled=' + $live.Enabled + ' action=' + $live.Action + ' direction=' + $live.Direction + ' remote=' + $remote)
            }
            $seen = Wait-OrThrow 'the service to report the owned rule as present' 180 {
                $firewall = Get-CliObject @('firewall', 'list', '--owned')
                $firewall.state -eq 'present' -and [int]$firewall.owned -eq 1
            } 1000
        } finally {
            $restored = Invoke-AdminScript 'Firewall.ps1' @('-Action', 'Restore', '-Snapshot', [string]$receipt.id, '-ConfirmChange') 1200
        }
        if ($restored.ExitCode -ne 0) { throw ('Firewall.ps1 Restore exited ' + $restored.ExitCode + ': ' + (Get-Tail $restored)) }
        $gone = $null -eq (Get-NetFirewallRule -Name $ruleName -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
        $state = (Read-JsonFile $receiptPath).state
        if (-not $gone -or $state -ne 'restored') { throw ('after Restore: rule_gone=' + $gone + ' receipt=' + $state) }
        'remote=' + $remote + ' service_saw_it_after_s=' + (Format-Seconds $seen) + ' restored=True'
    }

    Invoke-Check 'expired firewall batch is removed by the service' {
        if (-not $feedStaged) { throw 'no verified feed' }
        $lifetime = 210
        $receiptPath = Join-Path $StateDir 'firewall.json'
        $feed = New-SignedFeed 'short' @(
            (New-Indicator 'lab-hash' 'sha256' $ctx.FeedHash 2592000),
            (New-Indicator 'lab-address-short' 'ip' $DocumentationAddress $lifetime))
        $sinceFeed = [Diagnostics.Stopwatch]::StartNew()
        Publish-Feed $feed
        $null = Wait-OrThrow 'the service to verify the short-lived feed' 120 { (Get-CliObject @('intel', 'list')).state -eq 'verified' } 1000
        $applied = Invoke-AdminScript 'Firewall.ps1' @('-Action', 'Apply', '-ExpectedFeedSha256', $feed.Sha256, '-ConfirmChange') 1200
        if ($applied.ExitCode -ne 0) { throw ('Firewall.ps1 Apply exited ' + $applied.ExitCode + ' ' + [int]$sinceFeed.Elapsed.TotalSeconds + ' s after the feed was made: ' + (Get-Tail $applied)) }
        $appliedAt = [int]$sinceFeed.Elapsed.TotalSeconds
        $receipt = Read-JsonFile $receiptPath
        $ruleName = [string]@($receipt.rules)[0].name
        if ($receipt.state -ne 'committed') { throw ('receipt state is ' + $receipt.state) }
        $removed = Wait-OrThrow 'the service to remove the expired batch' ($lifetime + 300) { (Read-JsonFile $receiptPath).state -eq 'restored' } 2000
        if ($null -ne (Get-NetFirewallRule -Name $ruleName -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { throw 'the receipt says restored but the rule is still active' }
        $after = Read-JsonFile $receiptPath
        if ([string]$after.id -ne [string]$receipt.id) { throw 'the receipt belongs to another transaction' }
        $null = Wait-OrThrow 'health online after the expiry' 180 { (Get-Status).health -eq 'online' } 1000
        'removed_after_s=' + (Format-Seconds $removed) + ' (rule applied ' + $appliedAt + ' s into an indicator lifetime of ' + $lifetime + ' s) receipt=restored'
    }

    # ----- policy hardening --------------------------------------------------------------------------
    Invoke-Check 'record policy baseline' {
        $ctx.Baseline = Get-PolicySnapshot
        $probe = Invoke-WshProbe
        $ctx.WshBaselineOk = ($probe.ExitCode -eq 0 -and $probe.Output -match 'barra-wsh-ok')
        $ctx.State.baselineRegistry = $ctx.Baseline.Registry
        $ctx.State.baselineAsr = $ctx.Baseline.Asr
        $ctx.State.baselineAppLockerChars = $ctx.Baseline.Effective.Length
        Save-State
        $asr = $ctx.Baseline.Asr
        if ($asr -eq '-,-,-,-,-,-,-,-,-') { $asr = 'none' }
        'registry=[' + $ctx.Baseline.RegistryShort + '] asr=[' + $asr + '] applocker_chars=' + $ctx.Baseline.Effective.Length +
            ' local_applocker_chars=' + $ctx.Baseline.Local.Length + ' appidsvc=' + (Get-ServiceState 'AppIDSvc') + ' wsh_runs=' + $ctx.WshBaselineOk
    }

    Invoke-Info 'Harden preview (audit)' {
        $previewed = Invoke-AdminScript 'Harden.ps1' @('-Action', 'Preview', '-Mode', 'Audit') 900
        if ($previewed.ExitCode -ne 0) { throw ('Preview exited ' + $previewed.ExitCode + ': ' + (Get-Tail $previewed)) }
        $preview = $previewed.Output | ConvertFrom-Json
        $registry = @($preview.registry)
        $asr = @($preview.attackSurfaceReduction)
        'defender=' + $preview.defender + ' applocker=' + $preview.appLocker + ' registry_changes=' + @($registry | Where-Object { $_.change }).Count +
            ' asr_changes=' + @($asr | Where-Object { $_.change }).Count
    }

    Invoke-Step 'copy the unsigned program to a user-writable folder' {
        $tools = Join-Path $PublicDir 'tools'
        if (-not (Test-Path -LiteralPath $tools)) { $null = New-Item -ItemType Directory -Path $tools }
        $ctx.Tool = Join-Path $tools 'qa-unsigned-tool.exe'
        Copy-Item -LiteralPath $ReleaseExe -Destination $ctx.Tool
        $ctx.ToolName = 'qa-unsigned-tool.exe'
    }

    Invoke-Info 'unsigned program for the standard user before hardening' {
        $ran = Invoke-ToolAsUser
        $signature = Get-AuthenticodeSignature -LiteralPath $ctx.Tool
        'exit=' + $ran.ExitCode + ' signature=' + $signature.Status
    }

    # Audit
    Invoke-Check 'Harden apply Audit' { Invoke-HardenApply 'Audit' }
    $auditApplied = $script:LastCheckPassed
    if ($auditApplied) {
        $ctx.AuditSince = Get-Date
        Invoke-Check 'Audit: standard user still runs a program from a user-writable folder' {
            $ran = Invoke-ToolAsUser
            if ($ran.ExitCode -ne 0) { throw ('the program exited ' + $ran.ExitCode + ': ' + (Get-Tail $ran)) }
            'ran'
        }
        Invoke-Info 'Audit: AppLocker event 8003 for that program' {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $observed = Wait-Until {
                if (Find-AppLockerEvent 8003 $ctx.AuditSince $ctx.ToolName) { return $true }
                try { $null = Invoke-ToolAsUser } catch { }
                Find-AppLockerEvent 8003 $ctx.AuditSince $ctx.ToolName
            } 240 5000
            if ($null -eq $observed) { return 'not observed within 240 s' }
            'observed_after_s=' + (Format-Seconds $observed)
        }
    } else {
        Skip-Check 'Audit: standard user still runs a program from a user-writable folder' 'Harden apply Audit failed'
        Write-Result 'INFO' 'Audit: AppLocker event 8003 for that program' 'not measured: Harden apply Audit failed'
    }
    Invoke-Check 'Harden restore after Audit returns the exact baseline' {
        $service = Invoke-HardenRestore
        'registry, ASR and AppLocker match the baseline (' + $service + ')'
    }

    # Enforce
    Invoke-Check 'Harden apply Enforce' { Invoke-HardenApply 'Enforce' }
    $enforceApplied = $script:LastCheckPassed
    if ($enforceApplied) {
        $ctx.EnforceSince = Get-Date
        Invoke-Check 'Enforce: standard user cannot run a program from a user-writable folder' {
            if (-not (Test-Path -LiteralPath $ctx.Tool -PathType Leaf)) { throw 'the program is missing, so a failed launch would prove nothing' }
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $blocked = $null
            $lastRun = ''
            while ($clock.Elapsed.TotalSeconds -lt 420) {
                try {
                    $ran = Invoke-ToolAsUser
                    $lastRun = 'it ran and exited ' + $ran.ExitCode
                } catch {
                    $blocked = $_
                    break
                }
                Start-Sleep -Seconds 5
            }
            if ($null -eq $blocked) { throw ('the standard user could still run the unsigned program after 420 s (' + $lastRun + ')') }
            $after = $clock.Elapsed.TotalSeconds
            $code = Get-NativeErrorCode $blocked
            $logged = $false
            if ($code -ne 1260) { $logged = ($null -ne (Wait-Until { Find-AppLockerEvent 8004 $ctx.EnforceSince $ctx.ToolName } 90 3000)) }
            $text = ([string]$blocked.Exception.Message -replace '\s+', ' ').Trim()
            if ($code -ne 1260 -and -not $logged) { throw ('the launch failed, but not provably by policy: win32=' + $code + ' error=[' + $text + ']') }
            'blocked_after_s=' + (Format-Seconds $after) + ' win32_error=' + $code + ' error=[' + $text + ']'
        }
        Invoke-Info 'Enforce: AppLocker event 8004 for that program' {
            $observed = Wait-Until { Find-AppLockerEvent 8004 $ctx.EnforceSince $ctx.ToolName } 120 3000
            if ($null -eq $observed) { return 'not observed within 120 s' }
            'observed_after_s=' + (Format-Seconds $observed)
        }
        Invoke-Check 'Enforce: Windows programs, the 0xBARRA CLI and administrators still work' {
            $windows = Invoke-AsStandardUser (Join-Path $System32 'whoami.exe') ''
            if ($windows.ExitCode -ne 0) { throw ('whoami.exe exited ' + $windows.ExitCode + ' for the standard user') }
            $installed = Invoke-Repeated { Invoke-AsStandardUser $Cli 'status' } { $args[0].ExitCode -eq 0 }
            if ($installed.ExitCode -ne 0) { throw ('the installed CLI exited ' + $installed.ExitCode + ' for the standard user: ' + (Get-Tail $installed)) }
            $admin = Invoke-Native $ctx.Tool @('--help') 600
            if ($admin.ExitCode -ne 0) { throw ('the administrator could not run the unsigned program: exit ' + $admin.ExitCode) }
            $health = (Get-Status).health
            if ($health -ne 'online') { throw ('service health is ' + $health) }
            'System32 ok, CLI ok, administrator ok, service online'
        }
        Invoke-Check 'Enforce: notification agent and dashboard still start for the standard user' {
            $poll = Invoke-Repeated { Invoke-AsStandardUser $Notify '--once' } { $args[0].ExitCode -eq 0 }
            if ($poll.ExitCode -ne 0) { throw ('0xBARRA-notify.exe --once exited ' + $poll.ExitCode + ' in each of ' + $ctx.Tries + ' tries') }
            $pollTries = $ctx.Tries
            $frame = Invoke-Repeated { Invoke-AsStandardUser $Cli 'tui --snapshot' } { $args[0].ExitCode -eq 0 -and $args[0].Output -cmatch 'ONLINE|DEGRADED' }
            if ($frame.ExitCode -ne 0) { throw ('0xBARRA.exe tui --snapshot exited ' + $frame.ExitCode + ': ' + (Get-Tail $frame)) }
            if ($frame.Output -cnotmatch 'ONLINE|DEGRADED') { throw 'tui --snapshot exited 0 but shows neither ONLINE nor DEGRADED' }
            'notify --once exit=0 (tries=' + $pollTries + '), tui --snapshot exit=0 showing ' + $Matches[0] + ' (tries=' + $ctx.Tries + ')'
        }
        Invoke-Info 'Enforce: PowerShell language mode for the standard user' {
            $mode = Invoke-AsStandardUser $PowerShellExe '-NoProfile -NonInteractive -Command "$ExecutionContext.SessionState.LanguageMode"'
            $text = $mode.Output.Trim()
            if (-not $text) { $text = 'no output (exit ' + $mode.ExitCode + ') ' + (Get-Tail $mode) }
            $text
        }
        Invoke-Check 'Enforce: Windows Script Host is disabled' {
            if (-not $ctx.WshBaselineOk) { return (New-InfoResult 'the probe script did not run before hardening either, so nothing can be concluded') }
            $probe = Invoke-WshProbe
            if ($probe.Output -match 'barra-wsh-ok') { throw 'cscript.exe still ran the probe script' }
            if ((Get-PolicyValue 'Enabled') -ne '0') { throw 'the Windows Script Host Enabled value is not 0' }
            'exit=' + $probe.ExitCode + ' ' + (Get-Tail $probe 200)
        }
    } else {
        foreach ($name in @('Enforce: standard user cannot run a program from a user-writable folder',
                'Enforce: Windows programs, the 0xBARRA CLI and administrators still work',
                'Enforce: notification agent and dashboard still start for the standard user',
                'Enforce: Windows Script Host is disabled')) {
            Skip-Check $name 'Harden apply Enforce failed'
        }
    }
    Invoke-Check 'Harden restore after Enforce returns the exact baseline' {
        $service = Invoke-HardenRestore
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $runs = Wait-Until {
            try { (Invoke-ToolAsUser).ExitCode -eq 0 } catch { $false }
        } 420 5000
        if ($null -eq $runs) { throw 'the baseline matches, but the standard user still cannot run the program after 420 s' }
        if ($ctx.WshBaselineOk) {
            $probe = Invoke-WshProbe
            if ($probe.Output -notmatch 'barra-wsh-ok') { throw 'the baseline matches, but Windows Script Host still refuses the probe script' }
        }
        'baseline matches, standard user runs the program again after_s=' + (Format-Seconds $runs) + ' (' + $service + ')'
    }

    # ----- leave the guest ready for the restart ------------------------------------------------------
    Invoke-Check 'set strict enforce for the reboot check' {
        $null = Set-BarraSettings 'strict' 'enforce'
        $shield = Get-Shield
        $ctx.State.heldAtEnd = [int]$shield.held
        $ctx.State.notificationsOn = ($null -ne (Get-RunValue))
        $ctx.State.mainCompletedUtc = Get-UtcText
        # Which boot phase main ran in. Phase boot compares against this, not against a clock reading.
        $ctx.State.mainBootUtc = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o', $Invariant)
        Save-State
        $hardening = Get-HardeningReceipt
        if ($null -ne $hardening -and $hardening.state -ne 'restored') { throw ('strict enforce is set, but hardening is still ' + $hardening.state + ': snapshot ' + $hardening.id) }
        'held=' + $shield.held + ' inspected=' + $shield.inspected + ' flagged=' + $shield.flagged + ' quarantined=' + $shield.quarantined + ' skipped=' + $shield.skipped +
            ' standard_user_kept=' + $ctx.StdUser
    }

    Invoke-Info 'service resource use' {
        $service = Get-Process -Id ([int](Get-BarraService).ProcessId)
        'cpu_seconds=' + (Format-Seconds $service.TotalProcessorTime.TotalSeconds) + ' working_set_mb=' + [int]($service.WorkingSet64 / 1MB) +
            ' handles=' + $service.HandleCount + ' threads=' + $service.Threads.Count
    }
}

# =========================================================================================================
# Phase boot
# =========================================================================================================
function Invoke-BootPhase {
    $saved = $null
    if (Test-Path -LiteralPath $StatePath) {
        try { $saved = Read-JsonFile $StatePath } catch { $saved = $null }
    }
    if ($null -eq $saved) { Write-Result 'INFO' 'state' ('no readable ' + $StatePath + ': checks that need phase main will fail') }
    Invoke-Step 'load native helpers' { Add-NativeHelpers }

    Invoke-Check 'service started by itself after reboot' {
        $after = Wait-OrThrow 'the service to be running' 420 {
            $now = Get-BarraService
            $null -ne $now -and $now.State -eq 'Running' -and [int]$now.ProcessId -ne 0
        } 1000
        $service = Get-BarraService
        $null = Wait-OrThrow 'status to answer' 240 { (Get-Status).health -ne $null } 1000
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        $sinceBoot = [int]((Get-Date) - $boot).TotalSeconds
        $startedAfterBoot = '?'
        try { $startedAfterBoot = [string][int]((Get-Process -Id ([int]$service.ProcessId)).StartTime - $boot).TotalSeconds } catch { }
        $bootProof = 'not compared'
        if ($null -ne $saved -and $saved.mainBootUtc) {
            # A restart is proven by a different boot time than the one phase main ran in. Comparing the boot
            # time with the moment phase main ended is not reliable: the guest's clock is set from the host at
            # every boot and drifts by minutes in between, which once made a real restart look like none.
            $raw = $saved.mainBootUtc
            $mainBoot = if ($raw -is [DateTime]) { $raw.ToUniversalTime() }
                else { [DateTime]::Parse([string]$raw, $Invariant, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() }
            $apart = [Math]::Abs(($boot.ToUniversalTime() - $mainBoot).TotalSeconds)
            if ($apart -lt 30) { throw 'Windows has not been restarted since phase main finished: same boot time as during phase main' }
            $bootProof = 'boot time differs from phase main by ' + [int]$apart + ' s'
        } elseif ($null -ne $saved -and $saved.mainCompletedUtc) {
            $mainEnd = [DateTime]::ParseExact([string]$saved.mainCompletedUtc, 'yyyy-MM-dd HH:mm:ss', $Invariant, [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)
            if ($boot.ToUniversalTime() -lt $mainEnd) { throw 'Windows has not been restarted since phase main finished' }
            $bootProof = 'booted after phase main ended'
        }
        'pid=' + $service.ProcessId + ' seconds_since_boot=' + $sinceBoot + ' service_started_s_after_boot=' + $startedAfterBoot + ' mode=' + $service.StartMode + ' restart=' + $bootProof
    }

    Invoke-Check 'settings and quarantine survived the reboot' {
        $null = Wait-OrThrow 'the shield to enforce' 300 { (Get-Shield).mode -eq 'enforce' } 1000
        $status = Get-Status
        if ($status.profile -ne 'strict' -or $status.shield.mode -ne 'enforce') { throw ('the service runs ' + $status.profile + '/' + $status.shield.mode) }
        $held = @(@(Get-CliObject @('quarantine', 'list')) | Where-Object { $_.state -eq 'held' }).Count
        if ($null -eq $saved) { throw ('held=' + $held + ', but phase main left no state to compare with') }
        if ($held -ne [int]$saved.heldAtEnd) { throw ('held=' + $held + ' but phase main ended with ' + $saved.heldAtEnd) }
        'profile=' + $status.profile + ' shield=' + $status.shield.mode + ' roots=' + $status.shield.roots + ' held=' + $held
    }

    Invoke-Check 'shield quarantines after reboot' {
        if (-not (Test-Path -LiteralPath $MyDownloads)) { $null = New-Item -ItemType Directory -Path $MyDownloads }
        $sample = Join-Path $MyDownloads 'invoice-after-boot.pdf.exe'
        $null = New-InertSample $sample 'after reboot'
        $gone = Wait-Gone $sample 180
        if ($null -eq (Find-Receipt $sample)) { throw 'the file is gone but there is no receipt for it' }
        'gone_after_s=' + (Format-Seconds $gone)
    }

    Invoke-Check 'agent started at sign-in, in the interactive session, not elevated' {
        $after = Wait-OrThrow 'a 0xBARRA-notify process from the installed path' 180 { @(Get-AgentProcesses).Count -gt 0 } 1000
        $agent = @(Get-AgentProcesses)[0]
        $agentId = [int]$agent.ProcessId
        $ctx.AgentId = $agentId
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        $shell = $null
        foreach ($candidate in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'")) {
            $owner = Invoke-CimMethod -InputObject $candidate -MethodName GetOwner
            if (($owner.Domain + '\' + $owner.User) -eq $me) { $shell = $candidate; break }
        }
        if ($null -eq $shell) { throw ('no explorer.exe is owned by ' + $me) }
        $agentOwner = Invoke-CimMethod -InputObject $agent -MethodName GetOwner
        $elevated = [BarraAcceptNative]::QueryToken($agentId, 20)
        $type = [BarraAcceptNative]::QueryToken($agentId, 18)
        $typeName = switch ($type) { 1 { 'default' } 2 { 'full' } 3 { 'limited' } default { 'unknown(' + $type + ')' } }
        $detail = 'pid=' + $agentId + ' session=' + $agent.SessionId + ' explorer_session=' + $shell.SessionId + ' owner=' + $agentOwner.User +
            ' elevated=' + ($elevated -eq 1) + ' token_type=' + $typeName + ' seen_after_s=' + (Format-Seconds $after)
        if ([int]$agent.SessionId -eq 0) { throw ('the agent runs in session 0: ' + $detail) }
        if ([int]$agent.SessionId -ne [int]$shell.SessionId) { throw ('the agent is not in the signed-in user''s session: ' + $detail) }
        if ($elevated -lt 0) { throw ('the agent''s token could not be read (code ' + $elevated + '): ' + $detail) }
        if ($elevated -ne 0) { throw ('the agent is ELEVATED: ' + $detail) }
        $detail
    }

    Invoke-Check 'agent registered its tray icon' {
        $build = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber
        if ($ctx.IsServer -or $build -lt 22000 -or -not (Test-Path -LiteralPath 'HKCU:\Control Panel\NotifyIconSettings')) {
            return (New-InfoResult 'not available on this Windows')
        }
        $ctx.TrayEntry = $null
        $after = Wait-Until { $ctx.TrayEntry = Find-TrayEntry; $null -ne $ctx.TrayEntry } 60 1000
        if ($null -eq $after) { throw 'no NotifyIconSettings entry has an ExecutablePath ending in 0xBARRA-notify.exe after 60 s' }
        'found_after_s=' + (Format-Seconds $after) + ' executable=' + $ctx.TrayEntry.Path + ' initial_tooltip=[' + $ctx.TrayEntry.Tooltip + '] promoted=' + $ctx.TrayEntry.Promoted
    }

    Invoke-Check 'notification on quarantine' {
        $agents = @(Get-AgentProcesses)
        if ($agents.Count -lt 1) { throw 'no notification agent is running' }
        $agentId = [int]$agents[0].ProcessId
        # A quiet period, so the notification on screen belongs to the sample below and not to the one before.
        if ($null -ne $ctx.LastQuarantine) {
            $since = ((Get-Date) - $ctx.LastQuarantine).TotalSeconds
            if ($since -lt 25) { Start-Sleep -Seconds ([int](25 - $since) + 1) }
        }
        $sample = Join-Path $MyDownloads 'delivery-note.pdf.exe'
        $gone = $null
        $markOpen = $false
        $hidden = $true
        try { Hide-OwnWindow } catch { $hidden = $false }
        try {
            Write-Line 'MARK | notify-screenshot | start'
            $markOpen = $true
            Start-Sleep -Seconds 3
            $null = New-InertSample $sample 'notification'
            $gone = Wait-Until { -not (Test-Path -LiteralPath $sample) } 180 200
            # The screenshots are taken from outside during this window. Nothing is drawn or moved meanwhile.
            Start-Sleep -Seconds 25
        } finally {
            if ($markOpen) { Write-Line 'MARK | notify-screenshot | end' }
            try { Show-OwnWindow } catch { }
        }
        if ($null -eq $gone) { throw 'the sample was not quarantined within 180 s' }
        Add-Taken $sample
        if ($null -eq (Find-Receipt $sample)) { throw 'the sample is gone but there is no receipt for it' }
        if (@(Get-AgentProcesses | Where-Object { [int]$_.ProcessId -eq $agentId }).Count -ne 1) { throw 'the agent process ended during the window' }
        'quarantined_after_s=' + (Format-Seconds $gone) + ' agent_pid=' + $agentId + ' alive before and after, own_window_minimised=' + ($hidden -and $true) +
            '. The script cannot see the notification: the visual proof is the outside screenshot taken between the MARK lines'
    }

    Invoke-Check 'Set-Notifications off removes the registration and ends the agent' {
        $before = @(Get-AgentProcesses).Count
        $off = Invoke-AdminScript 'Set-Notifications.ps1' @('-State', 'Off', '-ConfirmChange') 600
        if ($off.ExitCode -ne 0) { throw ('-State Off exited ' + $off.ExitCode + ': ' + (Get-Tail $off)) }
        if ($null -ne (Get-RunValue)) { throw ('the Run value is still [' + (Get-RunValue) + ']') }
        $after = Wait-OrThrow 'the agents to end' 60 { @(Get-AgentProcesses).Count -eq 0 } 500
        'run_value=absent agents_before=' + $before + ' agents_after=0 after_s=' + (Format-Seconds $after)
    }

    Invoke-Check 'Set-Notifications on restores the registration' {
        $on = Invoke-AdminScript 'Set-Notifications.ps1' @('-State', 'On', '-ConfirmChange') 600
        if ($on.ExitCode -ne 0) { throw ('-State On exited ' + $on.ExitCode + ': ' + (Get-Tail $on)) }
        if ([string](Get-RunValue) -ne (Get-ExpectedRunValue)) { throw ('the Run value is [' + (Get-RunValue) + ']') }
        # Turning notifications on now also starts the agent for the signed-in user, through Windows, not elevated.
        $agent = Assert-AgentInSession 60
        'run_value=' + (Get-RunValue) + ' and the agent is running again: ' + $agent
    }

    Invoke-Check 'remove the standard user and its profile' {
        if ($null -eq $saved -or -not $saved.stdSid) { throw 'phase main recorded no standard user' }
        $sid = [string]$saved.stdSid
        $userProfile = Get-CimInstance Win32_UserProfile -Filter ("SID='" + $sid + "'") -ErrorAction SilentlyContinue
        if ($null -ne $userProfile) {
            $null = Wait-Until { -not (Get-CimInstance Win32_UserProfile -Filter ("SID='" + $sid + "'")).Loaded } 120 2000
            Remove-CimInstance -InputObject $userProfile
        }
        if ($null -ne (Get-LocalUser -SID $sid -ErrorAction SilentlyContinue)) { Remove-LocalUser -SID $sid }
        if ($null -ne (Get-LocalUser -SID $sid -ErrorAction SilentlyContinue)) { throw 'the account still exists' }
        $profileKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $sid)
        if ($null -ne $profileKey) { $profileKey.Close(); throw 'the profile is still registered' }
        if ($saved.stdProfile -and (Test-Path -LiteralPath ([string]$saved.stdProfile))) { throw ('the profile folder still exists: ' + $saved.stdProfile) }
        if (Test-Path -LiteralPath $PublicDir) { $null = Invoke-Native $CmdExe @('/d', '/c', 'rd', '/s', '/q', $PublicDir) 300 }
        'removed ' + $saved.stdUser + ' and ' + $saved.stdProfile
    }

    Invoke-Check 'Remove.ps1 unregisters the service and the tray registration' {
        $relaunched = $false
        if (@(Get-AgentProcesses).Count -eq 0) { $relaunched = Start-AgentLikeSignIn }
        $agentsBefore = @(Get-AgentProcesses).Count
        $runBefore = ($null -ne (Get-RunValue))
        $removed = Invoke-AdminScript 'Remove.ps1' @('-ConfirmChange') 900
        if ($removed.ExitCode -ne 0) { throw ('Remove.ps1 exited ' + $removed.ExitCode + ': ' + (Get-Tail $removed)) }
        $gone = Wait-Until { $null -eq (Get-BarraService) } 120 1000
        if ($null -eq $gone) { throw ('the service is still registered (state ' + (Get-ServiceState '0xBARRASvc') + ')') }
        if ($null -ne (Get-RunValue)) { throw ('the Run value is still [' + (Get-RunValue) + ']') }
        $agents = Wait-Until { @(Get-AgentProcesses).Count -eq 0 } 30 500
        if ($null -eq $agents) { throw 'an agent from the installed path is still running' }
        if (-not (Test-Path -LiteralPath $StateDir -PathType Container)) { throw 'the state directory was removed' }
        'service gone, Run value gone (was present=' + $runBefore + '), agents ended (running before=' + $agentsBefore + ', relaunched for this check=' + $relaunched + '), state kept'
    }
}

# =========================================================================================================
# Phase final
# =========================================================================================================
function Invoke-FinalPhase {
    # Phase boot ended with Remove.ps1, which keeps the folder. Nothing here deletes it by hand any more:
    # the product's own scripts are expected to reuse it, and to delete it only with -RemoveData.
    $ctx.ServiceLeftOver = $false
    Invoke-Check 'the uninstall kept the folder, its settings and the held files' {
        if ($null -ne (Get-BarraService)) {
            $ctx.ServiceLeftOver = $true
            throw 'the 0xBARRASvc service still exists. Run phase boot first; nothing was changed'
        }
        if (-not (Test-Path -LiteralPath (Join-Path $Bundle 'Install.cmd') -PathType Leaf)) { throw ($Bundle + '\Install.cmd is missing') }
        if ($null -ne (Get-RunValue)) { throw 'a Run value is left over' }
        $settingsPath = Join-Path $StateDir 'settings.json'
        if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) { throw ($settingsPath + ' is not there, so there is no kept installation to install over') }
        $kept = Read-JsonFile $settingsPath
        $ctx.KeptProfile = [string]$kept.profile
        $ctx.KeptMode = [string]$kept.shieldMode
        $ctx.KeptHeld = [int](Get-HeldOnDisk)
        foreach ($part in @('service\Barra.Service.exe', 'cli\0xBARRA.exe', 'admin\Remove.ps1')) {
            if (-not (Test-Path -LiteralPath (Join-Path $Root $part) -PathType Leaf)) { throw ('the kept folder has no ' + $part) }
        }
        'service absent, folder kept with profile=' + $ctx.KeptProfile + ' shield=' + $ctx.KeptMode + ' held_on_disk=' + $ctx.KeptHeld
    }
    if ($ctx.ServiceLeftOver) { Stop-Phase 'the service is still registered, so the install checks cannot start from an uninstalled state' }

    Invoke-Info 'Install.cmd administrator test' {
        # The wrappers ask fltmc.exe, which answers only to an elevated administrator and does not need the Server service.
        $probe = Invoke-Native (Join-Path $System32 'fltmc.exe') @() 120
        'fltmc_exit=' + $probe.ExitCode + ' server_service=' + (Get-ServiceState 'LanmanServer') + ' (Install.cmd treats a non-zero exit as "not an administrator")'
    }

    Invoke-Check 'Install.cmd refuses any other answer' {
        # The folder may legitimately exist now. What must not happen is a service, or a change to the kept settings.
        $settingsPath = Join-Path $StateDir 'settings.json'
        $before = ''
        if (Test-Path -LiteralPath $settingsPath -PathType Leaf) { $before = [IO.File]::ReadAllText($settingsPath) }
        $refused = Invoke-Wrapper 'Install.cmd' 'NO' 600
        if ($null -ne (Get-BarraService)) { throw 'a service was registered after answering NO' }
        if ($refused.ExitCode -ne 1) { throw ('nothing was installed, but the exit code is ' + $refused.ExitCode + ': ' + (Get-Tail $refused)) }
        $after = ''
        if (Test-Path -LiteralPath $settingsPath -PathType Leaf) { $after = [IO.File]::ReadAllText($settingsPath) }
        if ($after -cne $before) { throw 'the kept settings changed after answering NO' }
        'answered NO: exit=1, no service, kept settings untouched'
    }

    # Reinstall over what the uninstall left: only service, cli and admin are replaced.
    Invoke-Check 'install over a kept folder reuses settings and quarantine' {
        if (-not $ctx.KeptProfile) { throw 'there is no kept folder with settings to install over' }
        if ($null -ne (Get-BarraService)) { throw 'a service is already registered' }
        $heldBefore = [int](Get-HeldOnDisk)
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $installed = Invoke-Wrapper 'Install.cmd' 'YES' 2400
        $seconds = [int]$clock.Elapsed.TotalSeconds
        $service = Get-BarraService
        if ($null -eq $service) { throw ('no service after ' + $seconds + ' s, exit ' + $installed.ExitCode + ': ' + (Get-Tail $installed)) }
        if ($service.State -ne 'Running') { throw ('the service is ' + $service.State) }
        $null = Wait-OrThrow 'status online' 240 { (Get-Status).health -eq 'online' } 1000
        $reused = Wait-Until {
            $status = Get-Status
            $status.profile -eq $ctx.KeptProfile -and $status.shield.mode -eq $ctx.KeptMode
        } 180 1000
        if ($null -eq $reused) {
            $now = Get-Status
            throw ('the service runs ' + $now.profile + '/' + $now.shield.mode + ', but the kept settings were ' + $ctx.KeptProfile + '/' + $ctx.KeptMode)
        }
        $sameHeld = Wait-Until { [int](Get-Shield).held -eq $heldBefore } 90 1000
        $receipts = @(@(Get-CliObject @('quarantine', 'list')) | Where-Object { $_.state -eq 'held' }).Count
        if ($null -eq $sameHeld -or $receipts -ne $heldBefore) {
            throw ('held=' + (Get-Shield).held + ' and ' + $receipts + ' held receipts, but ' + $heldBefore + ' files were held on disk before the install')
        }
        $value = Get-RunValue
        if ($ctx.IsServer) {
            if ($null -ne $value) { throw ('Windows Server, yet the Run value is present: ' + $value) }
        } elseif ([string]$value -ne (Get-ExpectedRunValue)) {
            throw ('workstation, yet the Run value is [' + $value + ']')
        }
        if ($installed.ExitCode -ne 0) { throw ('installed, but Install.cmd exited ' + $installed.ExitCode) }
        'exit=0 health=online profile=' + $ctx.KeptProfile + ' shield=' + $ctx.KeptMode + ' (as before the uninstall) held=' + $heldBefore + ' (as on disk before) run_value_present=' +
            ($null -ne $value) + ' agents=' + @(Get-AgentProcesses).Count + ' installer_said_kept=' + ($installed.Output -match 'Kept the settings') + ' install_s=' + $seconds
    }

    Invoke-Check 'Uninstall.cmd removes the service and the tray registration' {
        if ($null -eq (Get-BarraService)) { throw 'there is no service to remove' }
        $removed = Invoke-Wrapper 'Uninstall.cmd' 'YES' 1200
        $gone = Wait-Until { $null -eq (Get-BarraService) } 120 1000
        if ($null -eq $gone) { throw ('the service is still registered, exit ' + $removed.ExitCode + ': ' + (Get-Tail $removed)) }
        if ($null -ne (Get-RunValue)) { throw ('the Run value is still [' + (Get-RunValue) + ']') }
        # An agent is running before the uninstall now, so its process is given a moment to end.
        if ($null -eq (Wait-Until { @(Get-AgentProcesses).Count -eq 0 } 30 500)) { throw 'an agent from the installed path is still running' }
        'exit=' + $removed.ExitCode + ' service gone, Run value gone, folder kept=' + (Test-Path -LiteralPath $Root)
    }

    Invoke-Check 'Remove.ps1 -RemoveData deletes the installation folder' {
        if ($null -ne (Get-BarraService)) { throw 'the service is still registered, so this would not be the "service already gone" case' }
        if (-not (Test-Path -LiteralPath (Join-Path $Root 'admin\Remove.ps1') -PathType Leaf)) { throw 'there is no installed admin\Remove.ps1 to run' }
        $removed = Invoke-AdminScript 'Remove.ps1' @('-ConfirmChange', '-RemoveData') 900
        if ($removed.ExitCode -ne 0) { throw ('Remove.ps1 -RemoveData exited ' + $removed.ExitCode + ': ' + (Get-Tail $removed)) }
        $gone = Wait-Until { -not (Test-Path -LiteralPath $Root) } 60 1000
        if ($null -eq $gone) { throw ($Root + ' still exists: ' + (Get-Tail $removed)) }
        if ($null -ne (Get-BarraService) -or $null -ne (Get-RunValue)) { throw 'a service or a Run value is left' }
        'exit=0, ' + $Root + ' is gone, run from the installed folder itself'
    }

    Invoke-Step 'no service may be registered before the switch test' {
        if ($null -ne (Get-BarraService)) {
            $cleanup = Invoke-RemoveScript @('-ConfirmChange')
            $null = Wait-Until { $null -eq (Get-BarraService) } 120 1000
            if ($null -ne (Get-BarraService)) { throw ('the service could not be removed: ' + (Get-Tail $cleanup)) }
        }
    }

    Invoke-Check '-Notifications Off leaves no registration' {
        if ($null -ne (Get-BarraService)) { throw 'the previous installation could not be cleared' }
        $fresh = -not (Test-Path -LiteralPath $Root)
        $installed = Invoke-AdminScript 'Install.ps1' @('-Notifications', 'Off', '-ConfirmChange') 1800 -FromBundle
        if ($installed.ExitCode -ne 0) { throw ('Install.ps1 -Notifications Off exited ' + $installed.ExitCode + ': ' + (Get-Tail $installed)) }
        $null = Wait-OrThrow 'status online' 240 { (Get-Status).health -eq 'online' } 1000
        if ($null -ne (Get-RunValue)) { throw ('the Run value is present: ' + (Get-RunValue)) }
        if (-not (Test-Path -LiteralPath $Notify -PathType Leaf)) { throw 'the agent program was not installed' }
        if (@(Get-AgentProcesses).Count -gt 0) { throw 'an agent was started although notifications are off' }
        'service online, no Run value, agent program installed but neither registered nor started (fresh folder=' + $fresh + ')'
    }

    Invoke-Check 'Remove.ps1 after the -Notifications Off install' {
        if ($null -eq (Get-BarraService)) { throw 'there is no service to remove' }
        $removed = Invoke-AdminScript 'Remove.ps1' @('-ConfirmChange') 900
        if ($removed.ExitCode -ne 0) { throw ('Remove.ps1 exited ' + $removed.ExitCode + ': ' + (Get-Tail $removed)) }
        $gone = Wait-Until { $null -eq (Get-BarraService) } 120 1000
        if ($null -eq $gone) { throw 'the service is still registered' }
        if ($null -ne (Get-RunValue)) { throw 'a Run value appeared' }
        'service gone, no Run value, folder kept=' + (Test-Path -LiteralPath $Root)
    }

    # Install.ps1 run from the installed folder registers what is already there.
    Invoke-Check 'in-place repair from the installed folder' {
        if ($null -ne (Get-BarraService)) { throw 'the service is still registered' }
        if (-not (Test-Path -LiteralPath (Join-Path $Root 'admin\Install.ps1') -PathType Leaf)) { throw 'there is no installed admin\Install.ps1 to run' }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $repaired = Invoke-AdminScript 'Install.ps1' @('-ConfirmChange', '-Notifications', 'Off') 1800
        $seconds = [int]$clock.Elapsed.TotalSeconds
        if ($repaired.ExitCode -ne 0) { throw ('the installed Install.ps1 exited ' + $repaired.ExitCode + ': ' + (Get-Tail $repaired 400)) }
        $service = Get-BarraService
        if ($null -eq $service -or $service.State -ne 'Running') { throw 'the service is not running' }
        $null = Wait-OrThrow 'status online' 240 { (Get-Status).health -eq 'online' } 1000
        if ($null -ne (Get-RunValue)) { throw ('the Run value is present although -Notifications Off was given: ' + (Get-RunValue)) }
        'exit=0 service online, no Run value, repair_s=' + $seconds
    }

    # A deployment tool installs as SYSTEM with nobody's token to borrow. The agent must still end up in the
    # signed-in user's session with that user's limited token, never as SYSTEM.
    Invoke-Check 'install as SYSTEM, the way a deployment tool does' {
        if ($null -ne (Get-BarraService) -or (Test-Path -LiteralPath $Root)) {
            $cleared = Invoke-RemoveScript @('-ConfirmChange', '-RemoveData')
            $null = Wait-Until { $null -eq (Get-BarraService) -and -not (Test-Path -LiteralPath $Root) } 120 1000
            if ($null -ne (Get-BarraService) -or (Test-Path -LiteralPath $Root)) { throw ('Remove.ps1 -RemoveData did not clear the previous installation: ' + (Get-Tail $cleared)) }
        }
        $taskName = 'BarraAcceptSystemInstall'
        $log = Join-Path $WorkDir 'system-install.log'
        if (Test-Path -LiteralPath $log) { Remove-Item -LiteralPath $log -Force }
        # No path below has a space, so the command line needs no quotes: cmd runs PowerShell and keeps its output.
        $line = '/d /c ' + $PowerShellExe + ' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + (Join-Path $Bundle 'admin\Install.ps1') + ' -ConfirmChange > ' + $log + ' 2>&1'
        if ($line -match '"' -or $PowerShellExe -match '\s' -or $log -match '\s') { throw 'a path in the SYSTEM command line has a space or a quote' }
        $result = $null
        $text = ''
        try {
            $taskAction = New-ScheduledTaskAction -Execute $CmdExe -Argument $line
            # Priority 4 is normal. The default of 7 would run the installer with background CPU and disk priority.
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1) -Priority 4
            $registered = $false
            foreach ($account in @('S-1-5-18', 'SYSTEM')) {
                try {
                    $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType ServiceAccount -RunLevel Highest
                    $null = Register-ScheduledTask -TaskName $taskName -Action $taskAction -Principal $principal -Settings $settings -Force
                    $registered = $true
                    break
                } catch {
                    $ctx.TaskError = [string]$_.Exception.Message
                }
            }
            if (-not $registered) { throw ('the SYSTEM task could not be registered: ' + $ctx.TaskError) }
            $clock = [Diagnostics.Stopwatch]::StartNew()
            Start-ScheduledTask -TaskName $taskName
            # 267009 is "running" and 267011 is "has not run yet".
            $finished = Wait-Until {
                $info = Get-ScheduledTaskInfo -TaskName $taskName
                $state = [string](Get-ScheduledTask -TaskName $taskName).State
                $state -ne 'Running' -and $state -ne 'Queued' -and [int64]$info.LastTaskResult -ne 267009 -and [int64]$info.LastTaskResult -ne 267011
            } 900 2000
            $seconds = [int]$clock.Elapsed.TotalSeconds
            if (Test-Path -LiteralPath $log) { $text = ([IO.File]::ReadAllText($log) -replace '\s+', ' ').Trim() }
            if ($text.Length -gt 400) { $text = $text.Substring($text.Length - 400) }
            if ($null -eq $finished) { throw ('Install.ps1 as SYSTEM did not finish in 900 s. Output: ' + $text) }
            $result = [int64](Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult
        } finally {
            try { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue } catch { }
        }
        if ($result -ne 0) { throw ('Install.ps1 as SYSTEM exited ' + $result + ' after ' + $seconds + ' s. Output: ' + $text) }
        $online = Wait-Until { (Get-Status).health -eq 'online' } 300 1000
        if ($null -eq $online) { throw ('the service is not online 300 s after the SYSTEM install. Output: ' + $text) }
        $value = Get-RunValue
        if ($ctx.IsServer) {
            if ($null -ne $value) { throw ('Windows Server, yet the Run value is present: ' + $value) }
            if (@(Get-AgentProcesses).Count -gt 0) { throw 'Windows Server with notifications off, yet an agent is running' }
            return ('exit=0 as SYSTEM in ' + $seconds + ' s, service online, server: no Run value and no agent')
        }
        if ([string]$value -ne (Get-ExpectedRunValue)) { throw ('workstation, yet the Run value is [' + $value + ']. Output: ' + $text) }
        $agent = Assert-AgentInSession 60
        'exit=0 as SYSTEM in ' + $seconds + ' s, service online, Run value present, agent runs as the signed-in user and not as SYSTEM: ' + $agent
    }

    # packaging/Setup.ps1, the one-line installer, offline: the guest has no network, so it is handed the release
    # executable with -Executable. Downloading from GitHub is not tested here.
    $setupFolders = { @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -Filter '0xBARRA-setup-*' -ErrorAction SilentlyContinue) }
    $setupRun = {
        param([string[]]$SetupArguments)
        Invoke-Native $PowerShellExe (@('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $SetupScript) + $SetupArguments) 1800
    }

    Invoke-Check 'Setup.ps1 without a YES installs nothing' {
        if (-not (Test-Path -LiteralPath $SetupScript -PathType Leaf)) { throw ($SetupScript + ' is not on the disc') }
        if ($null -ne (Get-BarraService) -or (Test-Path -LiteralPath $Root)) {
            $cleared = Invoke-RemoveScript @('-ConfirmChange', '-RemoveData')
            $null = Wait-Until { $null -eq (Get-BarraService) -and -not (Test-Path -LiteralPath $Root) } 120 1000
            if ($null -ne (Get-BarraService) -or (Test-Path -LiteralPath $Root)) { throw ('the previous installation could not be cleared: ' + (Get-Tail $cleared)) }
        }
        $refused = & $setupRun @('-Executable', $ReleaseExe)
        if ($refused.ExitCode -eq 0) { throw ('exited 0 without a YES: ' + (Get-Tail $refused)) }
        if ($null -ne (Get-BarraService)) { throw 'a service was registered without a YES' }
        if (Test-Path -LiteralPath $Root) { throw ($Root + ' was created without a YES') }
        if (((([string]$refused.Error) + ' ' + ([string]$refused.Output)) -replace '\s+', ' ') -notmatch 'Nothing was installed') { throw ('the refusal does not say that nothing was installed: ' + (Get-Tail $refused)) }
        $left = & $setupFolders
        if ($left.Count -gt 0) { throw ('a setup folder is left in ProgramData: ' + $left[0].Name) }
        'non-interactive, no -ConfirmChange: exit=' + $refused.ExitCode + ', no service, no program folder, no setup folder'
    }

    Invoke-Check 'Setup.ps1 refuses an executable whose SHA-256 does not match' {
        $refused = & $setupRun @('-Executable', $ReleaseExe, '-Sha256', ('0' * 64), '-ConfirmChange')
        if ($refused.ExitCode -eq 0) { throw ('exited 0 with a wrong hash: ' + (Get-Tail $refused)) }
        if ($null -ne (Get-BarraService) -or (Test-Path -LiteralPath $Root)) { throw 'something was installed with a wrong hash' }
        if (((([string]$refused.Error) + ' ' + ([string]$refused.Output)) -replace '\s+', ' ') -notmatch 'not the expected') { throw ('the refusal does not name the hash: ' + (Get-Tail $refused)) }
        $left = & $setupFolders
        if ($left.Count -gt 0) { throw ('a setup folder is left in ProgramData: ' + $left[0].Name) }
        'exit=' + $refused.ExitCode + ', no service, no program folder, no setup folder'
    }

    # The scripted one-line form from the README, "& ([scriptblock]::Create(...)) -ConfirmChange", with the script
    # read from the disc instead of downloaded.
    Invoke-Check 'Setup.ps1 in its one-line form installs from the release executable' {
        $hash = (Get-FileHash -LiteralPath $ReleaseExe -Algorithm SHA256).Hash
        $wrapper = Join-Path $WorkDir 'setup-one-line.ps1'
        $line = "& ([scriptblock]::Create([IO.File]::ReadAllText('" + $SetupScript + "'))) -Executable '" + $ReleaseExe + "' -Sha256 '" + $hash.ToLowerInvariant() + "' -ConfirmChange"
        [IO.File]::WriteAllText($wrapper, $line, $Utf8)
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $installed = Invoke-Native $PowerShellExe @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $wrapper) 1800
        $seconds = [int]$clock.Elapsed.TotalSeconds
        if ($installed.ExitCode -ne 0) { throw ('exited ' + $installed.ExitCode + ' after ' + $seconds + ' s: ' + (Get-Tail $installed 500)) }
        $service = Get-BarraService
        if ($null -eq $service -or $service.State -ne 'Running') { throw 'the service is not running' }
        $null = Wait-OrThrow 'status online' 240 { (Get-Status).health -eq 'online' } 1000
        # Health comes from the monitor's first cycle, and the shield reports its mode on its own two-second
        # tick. For a moment after a start the status is online while the mode still reads "starting".
        $null = Wait-OrThrow 'the shield to report its mode' 60 { (Get-Status).shield.mode -ne 'starting' } 500
        $status = Get-Status
        if ($status.shield.mode -ne 'audit') { throw ('a fresh install should start in audit, but the shield is ' + $status.shield.mode) }
        if ($installed.Output -notmatch 'SHA-256 checked') { throw 'the output does not say the hash was checked' }
        $left = & $setupFolders
        if ($left.Count -gt 0) { throw ('the setup folder was not removed: ' + $left[0].Name) }
        $value = Get-RunValue
        if ($ctx.IsServer) {
            if ($null -ne $value) { throw ('Windows Server, yet the Run value is present: ' + $value) }
        } elseif ([string]$value -ne (Get-ExpectedRunValue)) {
            throw ('workstation, yet the Run value is [' + $value + ']')
        }
        'exit=0 in ' + $seconds + ' s, hash checked, service online, profile=' + $status.profile + ' shield=' + $status.shield.mode + ', setup folder removed, run_value_present=' + ($null -ne $value)
    }

    Invoke-Check 'Setup.ps1 refuses to install over an installed copy' {
        if ($null -eq (Get-BarraService)) { throw 'there is no installed copy to test against' }
        $refused = & $setupRun @('-Executable', $ReleaseExe, '-ConfirmChange')
        if ($refused.ExitCode -eq 0) { throw ('exited 0 over an installed copy: ' + (Get-Tail $refused)) }
        if (((([string]$refused.Error) + ' ' + ([string]$refused.Output)) -replace '\s+', ' ') -notmatch 'already installed') { throw ('the refusal does not say it is already installed: ' + (Get-Tail $refused)) }
        $service = Get-BarraService
        if ($null -eq $service -or $service.State -ne 'Running') { throw 'the installed service is no longer running' }
        if ((Get-Status).health -ne 'online') { throw 'the installed service is not online any more' }
        'exit=' + $refused.ExitCode + ', says it is already installed and how to upgrade, installed service still online'
    }

    # Upgrade from the previous release, when the host put its executable on the disc. The steps are the ones
    # the operations guide gives: the installed Remove.ps1, which keeps the state, then the new Install.ps1.
    if (-not (Test-Path -LiteralPath $PreviousExe -PathType Leaf)) {
        Write-Result 'INFO' 'upgrade from the previous release' ('not run: ' + $PreviousExe + ' is not on the disc')
    } else {
        Invoke-Check 'the previous release installs, for the upgrade test' {
            if ($null -ne (Get-BarraService) -or (Test-Path -LiteralPath $Root)) {
                $cleared = Invoke-RemoveScript @('-ConfirmChange', '-RemoveData')
                $null = Wait-Until { $null -eq (Get-BarraService) -and -not (Test-Path -LiteralPath $Root) } 120 1000
                if ($null -ne (Get-BarraService) -or (Test-Path -LiteralPath $Root)) { throw ('the installation before it could not be cleared: ' + (Get-Tail $cleared)) }
            }
            if (Test-Path -LiteralPath $PreviousBundle) { Remove-Item -LiteralPath $PreviousBundle -Recurse -Force }
            $hash = (Get-FileHash -LiteralPath $PreviousExe -Algorithm SHA256).Hash
            $extracted = Invoke-Native $PreviousExe @('--extract', $PreviousBundle) 1200
            if ($extracted.ExitCode -ne 0) { throw ('--extract of the previous release exited ' + $extracted.ExitCode + ': ' + (Get-Tail $extracted)) }
            $installer = Join-Path $PreviousBundle 'admin\Install.ps1'
            if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw ('the previous bundle has no admin\Install.ps1') }
            $installed = Invoke-Native $PowerShellExe @('-NoProfile', '-NonInteractive', '-OutputFormat', 'Text', '-ExecutionPolicy', 'Bypass', '-File', $installer, '-ConfirmChange') 1800
            if ($installed.ExitCode -ne 0) { throw ('the previous Install.ps1 exited ' + $installed.ExitCode + ': ' + (Get-Tail $installed)) }
            $null = Wait-OrThrow 'status online' 240 { (Get-Status).health -eq 'online' } 1000
            $null = Wait-OrThrow 'the shield to report its mode' 60 { (Get-Status).shield.mode -ne 'starting' } 500
            $status = Get-Status
            if (-not [string]$status.version) { throw 'the previous release reports no version' }
            $ctx.PreviousVersion = [string]$status.version
            'sha256=' + $hash + ' version=' + $status.version + ' health=' + $status.health + ' shield=' + $status.shield.mode
        }
        $previousInstalled = $script:LastCheckPassed

        if (-not $previousInstalled) {
            Skip-Check 'the new Fleet.ps1 changes the settings of the previous release and keeps the rest' 'the previous release was not installed'
        } else {
            # Fleet.ps1 runs the Set-Settings.ps1 that is installed on each computer. One from before
            # -RunningPrograms writes the whole file, so Fleet.ps1 carries the other settings over itself.
            Invoke-Check 'the new Fleet.ps1 changes the settings of the previous release and keeps the rest' {
                $watch = Join-Path $LabDir 'upgrade-watch'
                if (-not (Test-Path -LiteralPath $watch)) { $null = New-Item -ItemType Directory -Path $watch -Force }
                $settingsPath = Join-Path $StateDir 'settings.json'
                # Parameters that the previous script and the new one both have.
                $set = Invoke-AdminScript 'Set-Settings.ps1' @('-Profile', 'balanced', '-ShieldMode', 'enforce', '-ScanIntervalSeconds', '4', '-WatchFolder', $watch, '-LeaveRunning', '-ConfirmChange') 600
                if ($set.ExitCode -ne 0) { throw ('the previous Set-Settings.ps1 exited ' + $set.ExitCode + ': ' + (Get-Tail $set)) }
                $null = Wait-OrThrow 'the previous service to report balanced/enforce' 180 {
                    $now = Get-Status
                    $now.profile -eq 'balanced' -and $now.shield.mode -eq 'enforce'
                } 1000
                $wholeFile = ([IO.File]::ReadAllText((Join-Path $Root 'admin\Set-Settings.ps1')) -notmatch 'RunningPrograms')
                $changed = Invoke-Fleet '-Action Settings -Profile strict -ShieldMode enforce -ConfirmChange' 600 -FromBundle
                if ($changed.ExitCode -ne 0) { throw ('the new Fleet.ps1 -Action Settings exited ' + $changed.ExitCode + ': ' + (Get-Tail $changed.Run)) }
                if ($changed.Rows.Count -ne 1) { throw ('the new Fleet.ps1 returned ' + $changed.Rows.Count + ' rows: ' + (Get-Tail $changed.Run 200)) }
                $said = [string]$changed.Rows[0].Health
                if ($said -ne 'changed' -and $said -ne 'written, not in force yet') { throw ('the Settings row says ' + $said + ': ' + $changed.Rows[0].Issue) }
                $stored = Read-JsonFile $settingsPath
                $folders = @($stored.watchFolders | Where-Object { $_ })
                if ([string]$stored.profile -ne 'strict' -or [string]$stored.shieldMode -ne 'enforce' -or [string]$stored.scanIntervalSeconds -ne '4' -or
                    $stored.stopRunning -ne $false -or ($folders -join '|') -ne $watch) {
                    throw ('settings.json now holds ' + $stored.profile + '/' + $stored.shieldMode + '/' + $stored.scanIntervalSeconds + ' stopRunning=' + $stored.stopRunning + ' folders=' + ($folders -join '|'))
                }
                $null = Wait-OrThrow 'the previous service to report strict/enforce' 180 {
                    $now = Get-Status
                    $now.profile -eq 'strict' -and $now.shield.mode -eq 'enforce'
                } 1000
                $ctx.UpgradeWatch = $watch
                'installed script writes the whole file=' + $wholeFile + ', row=' + $said + ', now strict/enforce with interval 4, the watch folder and stopping off all kept'
            }
        }

        if (-not $previousInstalled -or -not $ctx.UpgradeWatch) {
            Skip-Check 'upgrade from the previous release keeps settings, quarantine, the allowlist and the journal' 'the previous release was not installed and set'
        } else {
            Invoke-Check 'upgrade from the previous release keeps settings, quarantine, the allowlist and the journal' {
                $settingsPath = Join-Path $StateDir 'settings.json'
                $watch = [string]$ctx.UpgradeWatch
                $tag = [Guid]::NewGuid().ToString('N').Substring(0, 6)

                # Under the previous release: one file is held, and one is restored, which writes the allowlist.
                $heldSample = Join-Path $MyDownloads ('upgrade-held-' + $tag + '.pdf.exe')
                $heldText = New-InertSample $heldSample 'held before the upgrade'
                $null = Wait-OrThrow 'the previous release to take the first sample' 120 { -not (Test-Path -LiteralPath $heldSample) } 200
                $allowSample = Join-Path $watch ('upgrade-allowed-' + $tag + '.pdf.exe')
                $allowText = New-InertSample $allowSample 'restored before the upgrade'
                $null = Wait-OrThrow 'the previous release to take the second sample' 120 { -not (Test-Path -LiteralPath $allowSample) } 200
                $allowReceipt = Find-Receipt $allowSample
                if ($null -eq $allowReceipt) { throw 'the previous release wrote no receipt for the second sample' }
                $restored = Invoke-Cli @('quarantine', 'restore', '--id', [string]$allowReceipt.id)
                if ($restored.ExitCode -ne 0) { throw ('restore under the previous release exited ' + $restored.ExitCode + ': ' + (Get-Tail $restored)) }
                if (-not (Test-Path -LiteralPath $allowSample)) { throw 'restore under the previous release did not return the file' }
                $heldReceipt = Find-Receipt $heldSample
                if ($null -eq $heldReceipt -or [string]$heldReceipt.state -ne 'held') { throw 'the previous release holds no receipt for the first sample' }
                $heldId = [string]$heldReceipt.id
                $before = Read-JsonFile $settingsPath

                $removed = Invoke-AdminScript 'Remove.ps1' @('-ConfirmChange') 900
                if ($removed.ExitCode -ne 0) { throw ('the previous Remove.ps1 exited ' + $removed.ExitCode + ': ' + (Get-Tail $removed)) }
                if ($null -eq (Wait-Until { $null -eq (Get-BarraService) } 120 1000)) { throw 'the previous service is still registered' }
                if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) { throw 'the previous Remove.ps1 did not keep settings.json' }
                $clock = [Diagnostics.Stopwatch]::StartNew()
                $installed = Invoke-AdminScript 'Install.ps1' @('-ConfirmChange') 1800 -FromBundle
                $seconds = [int]$clock.Elapsed.TotalSeconds
                if ($installed.ExitCode -ne 0) { throw ('the new Install.ps1 exited ' + $installed.ExitCode + ' over the kept folder: ' + (Get-Tail $installed)) }
                $null = Wait-OrThrow 'status online' 240 { (Get-Status).health -eq 'online' } 1000
                $null = Wait-OrThrow 'the shield to report its mode' 60 { (Get-Status).shield.mode -ne 'starting' } 500
                $status = Get-Status
                if ([string]$status.version -eq [string]$ctx.PreviousVersion) { throw ('the service still reports version ' + $status.version) }

                # Settings: read by the new service, and not rewritten by the installer.
                $reused = Wait-Until {
                    $now = Get-Status
                    $now.profile -eq 'strict' -and $now.shield.mode -eq 'enforce'
                } 180 1000
                if ($null -eq $reused) {
                    $now = Get-Status
                    throw ('the new service runs ' + $now.profile + '/' + $now.shield.mode + ' issue=' + $now.issue + ', but the kept settings were strict/enforce')
                }
                $after = Read-JsonFile $settingsPath
                $folders = @($after.watchFolders | Where-Object { $_ })
                if ([string]$after.profile -ne [string]$before.profile -or [string]$after.shieldMode -ne [string]$before.shieldMode -or
                    [string]$after.scanIntervalSeconds -ne [string]$before.scanIntervalSeconds -or $after.stopRunning -ne $false -or ($folders -join '|') -ne $watch) {
                    throw ('settings.json after the upgrade holds ' + $after.profile + '/' + $after.shieldMode + '/' + $after.scanIntervalSeconds + ' stopRunning=' + $after.stopRunning + ' folders=' + ($folders -join '|'))
                }

                # Quarantine: the receipt the previous release wrote is read, and its file is still held.
                $receipts = @(Get-CliObject @('quarantine', 'list'))
                $stillHeld = @($receipts | Where-Object { [string]$_.id -eq $heldId -and [string]$_.state -eq 'held' })
                if ($stillHeld.Count -ne 1) { throw ('the file held before the upgrade is not listed as held: ' + $receipts.Count + ' receipts read') }
                $heldCount = @($receipts | Where-Object { [string]$_.state -eq 'held' }).Count
                if ($null -eq (Wait-Until { [int](Get-Shield).held -eq $heldCount } 90 1000)) { throw ('the shield counts ' + (Get-Shield).held + ' held, the receipts say ' + $heldCount) }

                # Allowlist: the restored file is written again, so the new shield looks at it and must leave it.
                $inspected = Get-Inspected
                [IO.File]::WriteAllText($allowSample, $allowText, $Utf8)
                $seen = Wait-Observation $inspected 1
                if (-not (Test-Path -LiteralPath $allowSample)) { throw 'the new shield took a file that was restored before the upgrade' }

                # The kept watch folder is protected by the new service.
                $newSample = Join-Path $watch ('upgrade-new-' + $tag + '.pdf.exe')
                $null = New-InertSample $newSample 'after the upgrade'
                $gone = Wait-OrThrow 'the new shield to take a sample in the kept watch folder' 120 { -not (Test-Path -LiteralPath $newSample) } 200

                # Journal and receipt from before: readable, and the held file comes back as it was.
                if ($null -eq (Find-JournalEntry $heldSample 'quarantine')) { throw 'the journal no longer shows the quarantine from before the upgrade' }
                $back = Invoke-Cli @('quarantine', 'restore', '--id', $heldId)
                if ($back.ExitCode -ne 0) { throw ('restoring the file held before the upgrade exited ' + $back.ExitCode + ': ' + (Get-Tail $back)) }
                if (-not (Test-Path -LiteralPath $heldSample) -or [IO.File]::ReadAllText($heldSample) -cne $heldText) { throw 'the file held before the upgrade did not come back with its content' }
                foreach ($leftover in @($heldSample, $allowSample)) { Remove-Item -LiteralPath $leftover -Force -ErrorAction SilentlyContinue }
                'version ' + $ctx.PreviousVersion + ' -> ' + $status.version + ' in ' + $seconds + ' s; strict/enforce, interval, watch folder and stopping off kept; held file still held and restored intact; ' +
                    'allowlisted file left alone (inspected +' + $seen.Delta + '); new sample in the kept folder gone_after_s=' + (Format-Seconds $gone) + '; journal entry from before readable'
            }
        }
    }

    Invoke-Check 'final cleanup leaves nothing installed' {
        $removed = Invoke-RemoveScript @('-ConfirmChange', '-RemoveData')
        if ($removed.ExitCode -ne 0) { throw ('Remove.ps1 -RemoveData exited ' + $removed.ExitCode + ': ' + (Get-Tail $removed)) }
        $left = @()
        if ($null -eq (Wait-Until { $null -eq (Get-BarraService) } 120 1000)) { $left += 'the service' }
        if ($null -ne (Get-RunValue)) { $left += 'the Run value' }
        if ($null -eq (Wait-Until { @(Get-AgentProcesses).Count -eq 0 } 30 500)) { $left += 'an agent process' }
        if ($null -eq (Wait-Until { -not (Test-Path -LiteralPath $Root) } 60 1000)) { $left += $Root }
        if ($left.Count -gt 0) { throw ('still there: ' + ($left -join ', ') + '. ' + (Get-Tail $removed)) }
        'service, Run value, agent processes and ' + $Root + ' are all gone'
    }
}

# =========================================================================================================
# Entry
# =========================================================================================================
if ($PSVersionTable.PSEdition -and $PSVersionTable.PSEdition -ne 'Desktop') {
    Write-Host 'Use Windows PowerShell 5.1 (powershell.exe).'
    exit 2
}

# The guard comes before anything is written or changed.
$guardModel = [string](Get-CimInstance Win32_ComputerSystem).Model
$guardAdapters = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
        [string]$_.OperationalStatus -eq 'Up' -and [string]$_.NetworkInterfaceType -ne 'Loopback' -and [string]$_.NetworkInterfaceType -ne 'Tunnel'
    })
$guardElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$guardProblems = @()
if ($guardModel -ne 'VirtualBox') { $guardProblems += ('the computer model is "' + $guardModel + '", not VirtualBox') }
if ($guardAdapters.Count -gt 0) { $guardProblems += ([string]$guardAdapters.Count + ' network adapter(s) are up') }
if ($guardProblems.Count -gt 0 -and -not $Force) {
    $refusal = 'REFUSED: this script is only for the disposable, isolated VirtualBox guest: ' + ($guardProblems -join '; ') + '. Nothing was changed. (-Force overrides.)'
    Write-Host $refusal
    if ($guardModel -eq 'VirtualBox') {
        # Inside the guest the refusal is also reported outward. On any other computer no port is touched.
        Open-Channel
        Write-Line ('=== 0xBARRA acceptance, phase {0}, {1}Z ===' -f $Phase, (Get-UtcText))
        Write-Result 'FAIL' 'guard' $refusal
        Write-Line ('=== DONE phase {0}, failed={1} ===' -f $Phase, $script:Counts.FAIL)
        Close-Channel
    }
    exit 2
}
if (-not $guardElevated -or -not [Environment]::Is64BitProcess) {
    Write-Host 'REFUSED: run this from an elevated 64-bit Windows PowerShell. Nothing was changed.'
    if ($guardModel -eq 'VirtualBox') {
        Open-Channel
        Write-Line ('=== 0xBARRA acceptance, phase {0}, {1}Z ===' -f $Phase, (Get-UtcText))
        Write-Result 'FAIL' 'guard' 'not an elevated 64-bit Windows PowerShell'
        Write-Line ('=== DONE phase {0}, failed={1} ===' -f $Phase, $script:Counts.FAIL)
        Close-Channel
    }
    exit 2
}

Open-Channel
$ctx.PhaseStart = Get-Date
$ctx.AdaptersUp = $guardAdapters.Count
$ctx.IsServer = ((Get-CimInstance Win32_OperatingSystem).ProductType -ne 1)
Write-Line ('=== 0xBARRA acceptance, phase {0}, {1}Z ===' -f $Phase, (Get-UtcText))
if ($null -eq $script:Port) { Write-Result 'INFO' 'serial port' 'COM1 could not be opened: results are only in C:\BarraAccept\accept.log' }
try {
    switch ($Phase) {
        'main' { Invoke-MainPhase | Out-Null }
        'boot' { Invoke-BootPhase | Out-Null }
        'final' { Invoke-FinalPhase | Out-Null }
    }
} catch {
    if ([string]$_.Exception.Message -ne $FatalMarker) { Write-Result 'FAIL' ('phase ' + $Phase + ' aborted') (Get-ErrorText $_) }
} finally {
    try { if ($ctx.Minimized.Count -gt 0) { Show-OwnWindow } } catch { }
    if ($Phase -eq 'final') {
        Write-Line ('INFO | summary | pass={0} fail={1} info={2}' -f $script:Counts.PASS, $script:Counts.FAIL, $script:Counts.INFO)
    }
    Write-Line ('=== DONE phase {0}, failed={1} ===' -f $Phase, $script:Counts.FAIL)
    Close-Channel
}
if ($Restart) { & (Join-Path ([Environment]::SystemDirectory) 'shutdown.exe') /r /t 3 | Out-Null }
if ($script:Counts.FAIL -gt 0) { exit 1 }
exit 0
