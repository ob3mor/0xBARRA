[CmdletBinding()]
param([switch]$ConfirmIsolatedLab, [Parameter(Mandatory)][string]$LabAttestation)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Lab.ps1')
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
    Write-Output "Service removed. Installed files and transaction state are available at $root."
} finally {
    $lock.Dispose()
}
