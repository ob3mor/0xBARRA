[CmdletBinding()]
param([switch]$ConfirmIsolatedLab, [Parameter(Mandatory)][string]$LabAttestation)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Lab.ps1')
Confirm-BarraLab $ConfirmIsolatedLab $LabAttestation

$root = Get-BarraRoot
$bundle = Split-Path -Parent $PSScriptRoot
if ((Test-Path -LiteralPath $root) -or (Get-Service -Name 0xBARRASvc -ErrorAction SilentlyContinue)) {
    throw 'An installation already exists. Review its recovery state before reinstalling.'
}
foreach ($path in 'service\Barra.Service.exe','cli\0xBARRA.exe','admin\settings.json') {
    if (-not (Test-Path -LiteralPath (Join-Path $bundle $path) -PathType Leaf)) {
        throw 'Run install from the trusted published bundle.'
    }
}
$reparse = [IO.FileAttributes]::ReparsePoint
foreach ($name in 'service','cli','admin') {
    $source = Join-Path $bundle $name
    if (((Get-Item -LiteralPath $source).Attributes -band $reparse) -or
        (Get-ChildItem -LiteralPath $source -Recurse -Force | Where-Object { $_.Attributes -band $reparse })) {
        throw 'Bundle contains a filesystem reparse point.'
    }
}

New-Item -ItemType Directory -Path $root | Out-Null
foreach ($name in 'service','cli','admin') {
    Copy-Item -LiteralPath (Join-Path $bundle $name) -Destination (Join-Path $root $name) -Recurse
}
$state = New-Item -ItemType Directory -Path (Join-Path $root 'state')
$acl = Get-Acl -LiteralPath $state.FullName
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
    $access = [Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($access)
}
Set-Acl -LiteralPath $state.FullName -AclObject $acl
$review = New-Item -ItemType Directory -Path (Join-Path $state.FullName 'review-images')
$reviewAcl = Get-Acl -LiteralPath $review.FullName
$reviewAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.SecurityIdentifier]::new('S-1-5-11'), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
Set-Acl -LiteralPath $review.FullName -AclObject $reviewAcl
New-Item -ItemType Directory -Path (Join-Path $state.FullName 'intel') | Out-Null
# Quarantine inherits the state ACL: SYSTEM and Administrators only, so a held file cannot be run or read back.
New-Item -ItemType Directory -Path (Join-Path $state.FullName 'shield\quarantine') | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'settings.json') -Destination (Join-Path $state.FullName 'settings.json')

$exe = Join-Path $root 'service\Barra.Service.exe'
New-Service -Name 0xBARRASvc -DisplayName '0xBARRA File Shield' -BinaryPathName ('"{0}"' -f $exe) -StartupType Automatic `
    -Description 'Inspects new files in user folders and quarantines suspicious ones before they run. Offline.' | Out-Null
# A protection service that stopped unexpectedly should come back by itself: after 5 s twice, then after 60 s.
& (Join-Path ([Environment]::SystemDirectory) 'sc.exe') failure 0xBARRASvc reset= 86400 actions= restart/5000/restart/5000/restart/60000 | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning 'Service recovery actions could not be set.' }
Start-Service -Name 0xBARRASvc
for ($attempt = 0; $attempt -lt 10; $attempt++) {
    $status = & (Join-Path $root 'cli\0xBARRA.exe') status --json
    if ($LASTEXITCODE -eq 0) {
        $status
        return
    }
    Start-Sleep -Milliseconds 200
}
throw 'Service registered but status is unavailable. Inspect the service and retain files for recovery.'
