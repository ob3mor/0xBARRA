[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('basic','balanced','strict')][string]$Profile,
    [ValidateSet('disabled','review-only')][string]$GuardMode = 'disabled',
    [ValidateRange(2,15)][int]$ScanIntervalSeconds = 3,
    [switch]$ConfirmIsolatedLab,
    [Parameter(Mandatory)][string]$LabAttestation
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Lab.ps1')
Confirm-BarraLab $ConfirmIsolatedLab $LabAttestation
if ($Profile -eq 'basic' -and $GuardMode -ne 'disabled') { throw 'Basic requires the guard to stay disabled.' }
$state = Join-Path (Get-BarraRoot) 'state'
$lock = Open-BarraLock $state
try {
    $receiptPath = Join-Path $state 'firewall.json'
    if ($Profile -eq 'basic' -and (Test-Path -LiteralPath $receiptPath) -and
        (Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json).state -ne 'restored') {
        throw 'Restore the active firewall transaction before returning to Basic.'
    }
    $settings = @{schemaVersion=1; profile=$Profile.ToLowerInvariant(); guardMode=$GuardMode.ToLowerInvariant();
        scanIntervalSeconds=$ScanIntervalSeconds} | ConvertTo-Json
    Write-BarraAtomic (Join-Path $state 'settings.json') ([Text.Encoding]::UTF8.GetBytes($settings))
    $settings
} finally {
    $lock.Dispose()
}
