[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('basic','balanced','strict')][string]$Profile,
    [ValidateSet('off','audit','enforce')][string]$ShieldMode = 'audit',
    [ValidateSet('disabled','review-only')][string]$GuardMode = 'disabled',
    [ValidateRange(2,15)][int]$ScanIntervalSeconds = 3,
    [switch]$ConfirmIsolatedLab,
    [Parameter(Mandatory)][string]$LabAttestation
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Confirm-BarraLab $ConfirmIsolatedLab $LabAttestation
if ($Profile -eq 'basic' -and ($GuardMode -ne 'disabled' -or $ShieldMode -eq 'enforce')) {
    throw 'Basic observes only. Use balanced or strict to enforce the shield or review processes.'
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
        guardMode=$GuardMode.ToLowerInvariant(); scanIntervalSeconds=$ScanIntervalSeconds} | ConvertTo-Json
    Write-BarraAtomic (Join-Path $state 'settings.json') ([Text.Encoding]::UTF8.GetBytes($settings))
    $settings
} finally {
    $lock.Dispose()
}
