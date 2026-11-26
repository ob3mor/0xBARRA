[CmdletBinding()]
param([switch]$ConfirmIsolatedLab, [Parameter(Mandatory)][string]$LabAttestation)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Confirm-BarraLab $ConfirmIsolatedLab $LabAttestation

$root = Get-BarraRoot
$state = Join-Path $root 'state'
$lock = Open-BarraLock $state
try {
    $receiptPath = Join-Path $state 'firewall.json'
    if ((Test-Path -LiteralPath $receiptPath) -and (Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json).state -ne 'restored') {
        throw 'Restore the owned firewall transaction before removing the service.'
    }
    $service = Get-Service -Name 0xBARRASvc -ErrorAction SilentlyContinue
    if ($service) {
        if ($service.Status -ne 'Stopped') { Stop-Service -Name 0xBARRASvc }
        $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
        & $sc delete 0xBARRASvc
        if ($LASTEXITCODE -ne 0) { throw 'Windows could not unregister the service.' }
    }
    $hardening = Join-Path $state 'hardening.json'
    if ((Test-Path -LiteralPath $hardening) -and (Get-Content -LiteralPath $hardening -Raw | ConvertFrom-Json).state -ne 'restored') {
        Write-Warning 'Policy hardening is still applied and keeps working without the service. Undo it with Harden.ps1 -Action Restore.'
    }
    Write-Output "Service removed. Installed files, quarantined files and transaction state remain at $root."
} finally {
    $lock.Dispose()
}
