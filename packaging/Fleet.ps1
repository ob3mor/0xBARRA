<#
.SYNOPSIS
One view of 0xBARRA across many computers, and one place to change their settings.

.DESCRIPTION
0xBARRA has no server and opens no network connection. This script is how an administrator looks at a whole
company's computers anyway: it asks each one over Windows PowerShell remoting, the management channel
Windows already has, and puts the answers in one table. Nothing new listens on the computers.

Each computer needs 0xBARRA installed and PowerShell remoting turned on (it is on by default on Windows
Server, and Group Policy turns it on for PCs). You need to be an administrator of the computers you ask.
The local computer is asked directly and needs no remoting.

Actions:
  Status      One row per computer: health, shield mode, profile, held files, last detection, any issue.
  Quarantine  Every held file on every computer.
  Journal     The newest detection journal entries of every computer.
  Settings    Sets the profile and shield mode on every computer, keeping each one's other settings.
              Needs -Profile, -ShieldMode and -ConfirmChange.
  Restore     Puts one held file back on one computer. Needs -Id and -ConfirmChange.

.EXAMPLE
.\Fleet.ps1 -ListPath C:\Admin\computers.txt

.EXAMPLE
.\Fleet.ps1 -ComputerName PC-014, PC-015 -Action Settings -Profile balanced -ShieldMode enforce -ConfirmChange
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName = @(),
    # A text file with one computer name per line. Blank lines and lines starting with # are skipped.
    [string]$ListPath,
    [ValidateSet('Status','Quarantine','Journal','Settings','Restore')][string]$Action = 'Status',
    [pscredential]$Credential,
    [ValidateSet('basic','balanced','strict')][string]$Profile,
    # No default: leaving it out must never switch a whole company's shield to audit by accident.
    [ValidateSet('off','audit','enforce')][string]$ShieldMode,
    # What the shield does with a flagged program that is running: Keep each computer's own setting, Stop
    # the program so its file is taken at once, or Leave it running until it exits.
    [ValidateSet('Keep','Stop','Leave')][string]$RunningPrograms = 'Keep',
    [guid]$Id,
    [ValidateRange(1,200)][int]$Last = 20,
    [ValidateRange(1,64)][int]$Throttle = 16,
    [switch]$ConfirmChange,
    # Objects instead of a formatted table, for a report or a pipeline.
    [switch]$PassThru,
    # Ask this computer over remoting too, instead of directly. For checking that remoting itself works.
    [switch]$ForceRemote
)
$ErrorActionPreference = 'Stop'

$names = @($ComputerName)
if ($ListPath) {
    $names += @(Get-Content -LiteralPath $ListPath | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
}
$names = @($names | Where-Object { $_ } | Select-Object -Unique)
if ($names.Count -eq 0) { $names = @($env:COMPUTERNAME) }
if ($Action -in 'Settings','Restore' -and -not $ConfirmChange) {
    throw 'This changes the computers. Read what it does, then add -ConfirmChange.'
}
if ($Action -eq 'Settings' -and (-not $Profile -or -not $ShieldMode)) {
    throw 'Settings needs both -Profile (basic, balanced or strict) and -ShieldMode (off, audit or enforce).'
}
if ($Action -eq 'Restore' -and ($Id -eq [guid]::Empty -or $names.Count -ne 1)) {
    throw 'Restore needs -Id from the Quarantine action and exactly one -ComputerName.'
}

# What runs on each computer. It only ever starts the installed 0xBARRA programs and scripts with fixed
# arguments, and returns plain objects.
$work = {
    param($Action, $Profile, $ShieldMode, $RunningPrograms, $Id, $Last)
    $root = Join-Path $env:ProgramFiles '0xBARRA'
    $cli = Join-Path $root 'cli\0xBARRA.exe'
    $me = $env:COMPUTERNAME
    if (-not (Test-Path -LiteralPath $cli -PathType Leaf)) {
        return [pscustomobject]@{ Computer = $me; Health = 'not installed'; Issue = "0xBARRA is not installed in $root." }
    }
    function Invoke-Cli([string[]]$Arguments) {
        # Standard output only: Windows PowerShell turns a native program's error stream into error records.
        $text = & $cli @Arguments | Out-String
        if ($LASTEXITCODE -ne 0) { throw "0xBARRA $($Arguments -join ' ') ended with code $LASTEXITCODE. Is this an administrator session?" }
        $text
    }
    try {
        switch ($Action) {
            'Status' {
                # The service refuses its status pipe to every network logon, and a remoting session is one.
                # So the status comes from the file the service keeps for administrators, state\status.json,
                # which it rewrites at least every 30 seconds. Without the rights to read it, or with an older
                # service that writes none, the pipe is asked, which works when this runs on the computer itself.
                $status = $null
                $file = Join-Path $root 'state\status.json'
                try {
                    $status = Get-Content -LiteralPath $file -Raw -ErrorAction Stop | ConvertFrom-Json
                    $written = $status.updatedAt
                    $when = if ($written -is [datetime]) { [DateTimeOffset]$written }
                        else { [DateTimeOffset]::Parse([string]$written, [Globalization.CultureInfo]::InvariantCulture) }
                    $age = [int]([DateTimeOffset]::UtcNow - $when).TotalSeconds
                    $service = Get-Service -Name 0xBARRASvc -ErrorAction SilentlyContinue
                    if (-not $service -or $service.Status -ne 'Running') {
                        return [pscustomobject]@{ Computer = $me; Health = 'service stopped'; Issue = 'The 0xBARRASvc service is not running.' }
                    }
                    if ($age -gt 90) {
                        return [pscustomobject]@{ Computer = $me; Health = 'not answering'; Issue = "The service last wrote its status $age seconds ago." }
                    }
                } catch {
                    $status = & $cli status --json | Out-String | ConvertFrom-Json
                    if ($status.health -eq 'disconnected') {
                        return [pscustomobject]@{ Computer = $me; Health = 'not answering'; Issue = $status.error }
                    }
                }
                [pscustomobject]@{
                    Computer = $me; Health = $status.health; Shield = $status.shield.mode; Profile = $status.profile
                    Held = $status.shield.held; Flagged = $status.shield.flagged; Quarantined = $status.shield.quarantined
                    LastDetection = $status.shield.lastDetection; Folders = $status.shield.roots
                    Version = $status.version; Issue = $status.issue
                }
            }
            'Quarantine' {
                # Assigned first, then looped over: Windows PowerShell hands a JSON list down a pipeline as one
                # object, which made twelve held files come out as a single row.
                $held = Invoke-Cli @('quarantine', 'list') | ConvertFrom-Json
                foreach ($item in $held) {
                    if ($item.state -ne 'held') { continue }
                    [pscustomobject]@{
                        Computer = $me; Id = $item.id; Taken = $item.quarantinedAt; Level = $item.level; Score = $item.score
                        File = $item.originalPath; Findings = ($item.findings -join ', ')
                    }
                }
            }
            'Journal' {
                $entries = Invoke-Cli @('shield', 'log', '--last', [string]$Last) | ConvertFrom-Json
                foreach ($entry in $entries) {
                    [pscustomobject]@{
                        Computer = $me; At = $entry.at; Action = $entry.action; Level = $entry.level; Score = $entry.score
                        File = $entry.path; Findings = ($entry.findings -join ', ')
                    }
                }
            }
            'Settings' {
                $script = Join-Path $root 'admin\Set-Settings.ps1'
                $arguments = @{ Profile = $Profile; ShieldMode = $ShieldMode; ConfirmChange = $true }
                if ((Get-Command $script).Parameters.ContainsKey('RunningPrograms')) {
                    # This computer's Set-Settings.ps1 keeps every setting it is not given: its extra watch
                    # folders, process review and interval.
                    if ($RunningPrograms -ne 'Keep') { $arguments.RunningPrograms = $RunningPrograms }
                } else {
                    # Version 5.0.0 is installed there, and its Set-Settings.ps1 writes the whole file. So
                    # everything this action does not set is carried over from the computer's own settings.
                    $now = Get-Content -LiteralPath (Join-Path $root 'state\settings.json') -Raw | ConvertFrom-Json
                    $arguments.ScanIntervalSeconds = [int]$now.scanIntervalSeconds
                    $arguments.GuardMode = $(if ($Profile -eq 'basic') { 'disabled' } else { [string]$now.guardMode })
                    $folders = @($now.watchFolders | Where-Object { $_ })
                    if ($folders.Count -gt 0) { $arguments.WatchFolder = $folders }
                    $leave = if ($RunningPrograms -eq 'Keep') { $now.PSObject.Properties['stopRunning'] -and $now.stopRunning -eq $false } else { $RunningPrograms -eq 'Leave' }
                    if ($leave) { $arguments.LeaveRunning = $true }
                }
                $null = & $script @arguments
                # Written is not the same as in force: wait until the service itself reports the new values.
                $applied = $false
                for ($i = 0; $i -lt 30 -and -not $applied; $i++) {
                    Start-Sleep -Milliseconds 500
                    # From the status file first, for the same reason as in the Status action.
                    $status = $null
                    try { $status = Get-Content -LiteralPath (Join-Path $root 'state\status.json') -Raw -ErrorAction Stop | ConvertFrom-Json } catch { }
                    if (-not $status) { $status = & $cli status --json | Out-String | ConvertFrom-Json }
                    $applied = $status.profile -eq $Profile -and $status.shield.mode -eq $ShieldMode
                }
                [pscustomobject]@{ Computer = $me; Health = $(if ($applied) { 'changed' } else { 'written, not in force yet' })
                    Profile = $Profile; Shield = $ShieldMode; Issue = $null }
            }
            'Restore' {
                $receipt = Invoke-Cli @('quarantine', 'restore', '--id', [string]$Id) | ConvertFrom-Json
                [pscustomobject]@{ Computer = $me; Id = $receipt.id; State = $receipt.state; File = $receipt.originalPath }
            }
        }
    } catch {
        [pscustomobject]@{ Computer = $me; Health = 'error'; Issue = ([string]$_.Exception.Message).Trim() }
    }
}

$arguments = @($Action, $Profile, $ShieldMode, $RunningPrograms, $Id, $Last)
$local = if ($ForceRemote) { @() } else { @($env:COMPUTERNAME, 'localhost', '.', '127.0.0.1') }
$results = @()
foreach ($name in @($names | Where-Object { $local -contains $_ })) {
    $results += @(& $work @arguments)
}
$remote = @($names | Where-Object { $local -notcontains $_ })
if ($remote.Count -gt 0) {
    $session = @{ ComputerName = $remote; ScriptBlock = $work; ArgumentList = $arguments; ThrottleLimit = $Throttle
        ErrorAction = 'SilentlyContinue'; ErrorVariable = 'unreached' }
    if ($Credential) { $session.Credential = $Credential }
    $results += @(Invoke-Command @session | Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName)
    foreach ($failure in $unreached) {
        $target = if ($failure.TargetObject) { [string]$failure.TargetObject } else { 'unknown' }
        $results += [pscustomobject]@{ Computer = $target; Health = 'unreachable'; Issue = ([string]$failure.Exception.Message).Trim() }
    }
}

if ($PassThru) { return $results }
switch ($Action) {
    'Status' {
        # Computers that need attention first.
        $order = @{ 'unreachable' = 0; 'error' = 0; 'not answering' = 0; 'not installed' = 1; 'degraded' = 2; 'online' = 3 }
        $results | Sort-Object @{ Expression = { if ($order.ContainsKey([string]$_.Health)) { $order[[string]$_.Health] } else { 2 } } }, Computer |
            Format-Table Computer, Health, Shield, Profile, Held, Quarantined, LastDetection, Version, Issue -AutoSize -Wrap
        $online = @($results | Where-Object { $_.Health -eq 'online' }).Count
        Write-Host ("{0} of {1} computers online. {2} files held in total." -f $online, $results.Count,
            (($results | Where-Object { $_.PSObject.Properties['Held'] } | Measure-Object Held -Sum).Sum -as [int]))
    }
    default { $results | Sort-Object Computer | Format-Table -AutoSize -Wrap }
}
