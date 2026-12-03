<#
.SYNOPSIS
Changes the settings of the 0xBARRA service. A setting you do not name stays as it is.

.DESCRIPTION
Name only what you want to change. The profile, the shield mode, process review, the scan interval, the
extra watch folders and what happens to a flagged program that is running are each kept unless you name them.
The service reads the new file by itself within a few seconds.

Up to version 5.0.0 this script wrote every setting on each run, so leaving -ShieldMode out put the shield
back to audit, and leaving -WatchFolder out removed the extra folders. It no longer does.

-WatchFolder replaces the list of extra folders. -NoWatchFolders empties it.
-Profile basic observes only. If the shield was enforcing, or process review was on, they are turned down
and the script says so.

.EXAMPLE
.\Set-Settings.ps1 -ShieldMode enforce -ConfirmChange

.EXAMPLE
.\Set-Settings.ps1 -Profile balanced -ShieldMode audit -WatchFolder D:\Uploads, E:\Shares\Incoming -ConfirmChange

.EXAMPLE
.\Set-Settings.ps1 -RunningPrograms Leave -ConfirmChange
#>
[CmdletBinding()]
param(
    [ValidateSet('basic','balanced','strict')][string]$Profile,
    [ValidateSet('off','audit','enforce')][string]$ShieldMode,
    [ValidateSet('disabled','review-only')][string]$GuardMode,
    [ValidateRange(2,15)][int]$ScanIntervalSeconds,
    # Extra folders to watch besides the user profiles, such as an upload folder on a server. Full local paths.
    # Replaces the stored list.
    [AllowEmptyCollection()][ValidateCount(0,16)][string[]]$WatchFolder,
    # Stops watching every extra folder. For a command line, where an empty list cannot be written.
    [switch]$NoWatchFolders,
    # When the shield quarantines a file that a program is running from: Stop ends that program first, so the
    # file is taken at once. Leave waits for the program to exit and reports it meanwhile.
    [ValidateSet('Stop','Leave')][string]$RunningPrograms,
    # The same as -RunningPrograms Leave.
    [switch]$LeaveRunning,
    [switch]$ConfirmChange
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Confirm-BarraChange $ConfirmChange

$named = $PSBoundParameters
$newFolders = $null
if ($NoWatchFolders) {
    if ($named.ContainsKey('WatchFolder') -and @($WatchFolder).Count -gt 0) { throw 'Use either -WatchFolder or -NoWatchFolders, not both.' }
    $newFolders = @()
} elseif ($named.ContainsKey('WatchFolder')) {
    $newFolders = @($WatchFolder | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') })
}
if ($LeaveRunning -and $named.ContainsKey('RunningPrograms') -and $RunningPrograms -ne 'Leave') {
    throw '-LeaveRunning and -RunningPrograms Stop contradict each other.'
}
$changesSomething = $LeaveRunning -or $null -ne $newFolders -or
    @('Profile','ShieldMode','GuardMode','ScanIntervalSeconds','RunningPrograms' | Where-Object { $named.ContainsKey($_) }).Count -gt 0
if (-not $changesSomething) { throw 'Name at least one setting to change, for example -ShieldMode enforce.' }

foreach ($folder in @($newFolders | Where-Object { $_ })) {
    # The service applies the same rules and would reject the whole file, so fail here with a clear message.
    if ($folder -notmatch '\A[A-Za-z]:\\[^/]+\z' -or $folder -match '\.\.' -or $folder -match '\A[A-Za-z]:\\(Windows|ProgramData|Program Files[^\\]*)(\\|\z)') {
        throw "Watch folder '$folder' must be a full local path outside Windows, Program Files and ProgramData."
    }
    # Windows ignores a dot or a space at the end of a name and accepts a short name such as PROGRA~1. Either
    # can spell a system folder in a way the comparison above does not see. The service checks the folder's
    # real location as well, and refuses it there.
    if ($folder -match '[. ](\\|\z)' -or $folder -match '\\[^\\~.]{1,6}~\d{1,6}(\.[^\\.]{0,3})?(\\|\z)') {
        throw "Write watch folder '$folder' by its real, full name: no short name such as PROGRA~1, and no dot or space at the end of a name."
    }
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { throw "Watch folder '$folder' does not exist." }
}

# The stored settings, or $null when the file cannot be understood. A missing file means a fresh installation.
function Read-BarraSettings([string]$Path) {
    $current = @{ profile = 'basic'; shieldMode = 'audit'; guardMode = 'disabled'; scanIntervalSeconds = 3; watchFolders = @(); stopRunning = $true }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $current }
    try {
        $stored = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        foreach ($name in 'profile','shieldMode','guardMode','scanIntervalSeconds') {
            $property = $stored.PSObject.Properties[$name]
            if (-not $property) { return $null }
            $current[$name] = $property.Value
        }
        $interval = 0
        if ($current.profile -cnotin 'basic','balanced','strict' -or $current.shieldMode -cnotin 'off','audit','enforce' -or
            $current.guardMode -cnotin 'disabled','review-only' -or
            -not [int]::TryParse([string]$current.scanIntervalSeconds, [ref]$interval) -or $interval -lt 2 -or $interval -gt 15) {
            return $null
        }
        $current.scanIntervalSeconds = $interval
        $folders = $stored.PSObject.Properties['watchFolders']
        if ($folders -and $null -ne $folders.Value) { $current.watchFolders = @($folders.Value | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
        $stop = $stored.PSObject.Properties['stopRunning']
        if ($stop -and $stop.Value -is [bool]) { $current.stopRunning = $stop.Value }
        return $current
    } catch {
        return $null
    }
}

$state = Join-Path (Get-BarraRoot) 'state'
$lock = Open-BarraLock $state
try {
    $path = Join-Path $state 'settings.json'
    $current = Read-BarraSettings $path
    if ($null -eq $current) {
        # Nothing to keep. Writing it afresh needs the two settings that decide what the shield does.
        if (-not $named.ContainsKey('Profile') -or -not $named.ContainsKey('ShieldMode')) {
            throw 'The stored settings cannot be read, so there is nothing to keep. Name both -Profile and -ShieldMode to write them afresh.'
        }
        $current = @{ profile = 'basic'; shieldMode = 'audit'; guardMode = 'disabled'; scanIntervalSeconds = 3; watchFolders = @(); stopRunning = $true }
    }

    $newProfile = $current.profile
    if ($named.ContainsKey('Profile')) { $newProfile = $Profile.ToLowerInvariant() }
    $newShield = $current.shieldMode
    if ($named.ContainsKey('ShieldMode')) { $newShield = $ShieldMode.ToLowerInvariant() }
    $newGuard = $current.guardMode
    if ($named.ContainsKey('GuardMode')) { $newGuard = $GuardMode.ToLowerInvariant() }
    $newInterval = $current.scanIntervalSeconds
    if ($named.ContainsKey('ScanIntervalSeconds')) { $newInterval = $ScanIntervalSeconds }
    if ($null -eq $newFolders) { $newFolders = @($current.watchFolders) }
    $stopRunning = $current.stopRunning
    if ($named.ContainsKey('RunningPrograms')) { $stopRunning = $RunningPrograms -eq 'Stop' }
    elseif ($LeaveRunning) { $stopRunning = $false }

    if ($newProfile -eq 'basic') {
        if (($named.ContainsKey('GuardMode') -and $newGuard -ne 'disabled') -or ($named.ContainsKey('ShieldMode') -and $newShield -eq 'enforce')) {
            throw 'Basic observes only. Use balanced or strict to enforce the shield or review processes.'
        }
        # Basic was asked for and the modes were not named: what Basic does not allow is turned down, and said.
        if ($newShield -eq 'enforce') {
            $newShield = 'audit'
            Write-Warning 'Basic observes only: the shield was enforcing and now audits.'
        }
        if ($newGuard -ne 'disabled') {
            $newGuard = 'disabled'
            Write-Warning 'Basic observes only: process review is now disabled.'
        }
        $receiptPath = Join-Path $state 'firewall.json'
        if ((Test-Path -LiteralPath $receiptPath) -and (Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json).state -ne 'restored') {
            throw 'Restore the active firewall transaction before returning to Basic.'
        }
    }
    if (@($newFolders).Count -gt 16) { throw 'At most 16 watch folders.' }

    $settings = [ordered]@{schemaVersion=2; profile=$newProfile; shieldMode=$newShield; guardMode=$newGuard;
        scanIntervalSeconds=[int]$newInterval; watchFolders=@($newFolders); stopRunning=[bool]$stopRunning} | ConvertTo-Json
    Write-BarraAtomic $path ([Text.Encoding]::UTF8.GetBytes($settings))
    $settings
} finally {
    $lock.Dispose()
}
