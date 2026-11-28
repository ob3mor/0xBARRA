[CmdletBinding()]
param(
    [switch]$ConfirmChange,
    # Also delete the installation folder: programs, settings, journal and every quarantined file. Without it
    # they are kept, so a later install carries on where this one stopped. This cannot be undone.
    [switch]$RemoveData
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Confirm-BarraChange $ConfirmChange

$root = Get-BarraRoot
$state = Join-Path $root 'state'
$hardening = Join-Path $state 'hardening.json'
$hardened = (Test-Path -LiteralPath $hardening) -and (Get-Content -LiteralPath $hardening -Raw | ConvertFrom-Json).state -ne 'restored'
if ($RemoveData -and $hardened) {
    # The baseline that Restore needs is in the folder that would be deleted.
    throw 'Policy hardening is still applied. Undo it with Harden.ps1 -Action Restore before removing the data. Nothing was changed.'
}
# If someone deleted the state folder by hand there is nothing to lock, and the service must still be removable.
$lock = if (Test-Path -LiteralPath $state -PathType Container) { Open-BarraLock $state } else { $null }
try {
    $receiptPath = Join-Path $state 'firewall.json'
    if ((Test-Path -LiteralPath $receiptPath) -and (Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json).state -ne 'restored') {
        throw 'Restore the owned firewall transaction before removing the service.'
    }
    # The tray agents go first, so no user is told the service stopped while it is being removed on purpose.
    Set-BarraNotifications $false
    $null = Stop-BarraNotifyAgents
    $service = Get-Service -Name 0xBARRASvc -ErrorAction SilentlyContinue
    if ($service) {
        if ($service.Status -ne 'Stopped') { Stop-Service -Name 0xBARRASvc }
        $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
        & $sc delete 0xBARRASvc
        if ($LASTEXITCODE -ne 0) { throw 'Windows could not unregister the service.' }
    }
    if ($hardened) {
        Write-Warning 'Policy hardening is still applied and keeps working without the service. Undo it with Harden.ps1 -Action Restore.'
    }
} finally {
    if ($lock) { $lock.Dispose() }
}

if (-not $RemoveData) {
    Write-Output "Service and tray notifications removed. Settings, quarantined files and recovery state remain at $root, and installing again reuses them. To delete them too, run Remove.ps1 -ConfirmChange -RemoveData."
    return
}
if (-not (Test-Path -LiteralPath $root)) {
    Write-Output 'Service and tray notifications removed. There was no installation folder to delete.'
    return
}
if ((Get-Item -LiteralPath $root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$root is a link, not a folder. It was not deleted." }
# This script is running from inside the folder it deletes. PowerShell has already read it, and a folder
# cannot be deleted while it is some shell's current directory.
Set-Location -LiteralPath ([Environment]::GetFolderPath('Windows'))
for ($attempt = 1; (Test-Path -LiteralPath $root) -and $attempt -le 5; $attempt++) {
    try {
        Remove-Item -LiteralPath $root -Recurse -Force
    } catch {
        # The service process can hold its files for a moment after it is unregistered.
        if ($attempt -eq 5) { throw "The service is removed, but $root could not be deleted: $($_.Exception.Message) Close any window opened there and delete the folder by hand." }
        Start-Sleep -Seconds 2
    }
}
Write-Output "Service, tray notifications and $root removed, including settings and quarantined files."
