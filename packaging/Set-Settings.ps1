[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('basic','balanced','strict')][string]$Profile,
    [ValidateSet('off','audit','enforce')][string]$ShieldMode = 'audit',
    [ValidateSet('disabled','review-only')][string]$GuardMode = 'disabled',
    [ValidateRange(2,15)][int]$ScanIntervalSeconds = 3,
    # Extra folders to watch besides the user profiles, such as an upload folder on a server. Full local paths.
    [ValidateCount(0,16)][string[]]$WatchFolder = @(),
    # When the shield quarantines a file that a program is running from, it ends that program first, so the
    # file is taken at once. With this switch it waits for the program to exit instead and reports it meanwhile.
    [switch]$LeaveRunning,
    [switch]$ConfirmChange
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Confirm-BarraChange $ConfirmChange
if ($Profile -eq 'basic' -and ($GuardMode -ne 'disabled' -or $ShieldMode -eq 'enforce')) {
    throw 'Basic observes only. Use balanced or strict to enforce the shield or review processes.'
}
foreach ($folder in $WatchFolder) {
    # The service applies the same rules and would reject the whole file, so fail here with a clear message.
    if ($folder -notmatch '\A[A-Za-z]:\\[^/]+\z' -or $folder -match '\.\.' -or $folder -match '\A[A-Za-z]:\\(Windows|ProgramData|Program Files[^\\]*)(\\|\z)') {
        throw "Watch folder '$folder' must be a full local path outside Windows, Program Files and ProgramData."
    }
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { throw "Watch folder '$folder' does not exist." }
}
$state = Join-Path (Get-BarraRoot) 'state'
$lock = Open-BarraLock $state
try {
    $receiptPath = Join-Path $state 'firewall.json'
    if ($Profile -eq 'basic' -and (Test-Path -LiteralPath $receiptPath) -and
        (Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json).state -ne 'restored') {
        throw 'Restore the active firewall transaction before returning to Basic.'
    }
    $settings = [ordered]@{schemaVersion=2; profile=$Profile.ToLowerInvariant(); shieldMode=$ShieldMode.ToLowerInvariant();
        guardMode=$GuardMode.ToLowerInvariant(); scanIntervalSeconds=$ScanIntervalSeconds;
        watchFolders=@($WatchFolder | ForEach-Object { $_.TrimEnd('\') }); stopRunning=(-not $LeaveRunning)} | ConvertTo-Json
    Write-BarraAtomic (Join-Path $state 'settings.json') ([Text.Encoding]::UTF8.GetBytes($settings))
    $settings
} finally {
    $lock.Dispose()
}
