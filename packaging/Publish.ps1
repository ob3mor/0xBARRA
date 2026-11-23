[CmdletBinding()]
param([switch]$RefreshRuntimeLock)
$ErrorActionPreference = 'Stop'
$repository = Split-Path -Parent $PSScriptRoot
$release = Join-Path $repository 'artifacts\barra'
if (Test-Path -LiteralPath $release) { throw 'Move the previous artifacts\barra bundle before publishing a new one.' }

foreach ($entry in @(@('Barra.Service','service'), @('Barra.Cli','cli'))) {
    $project = Join-Path $repository ("src\{0}" -f $entry[0])
    $locked = if ($RefreshRuntimeLock) { 'false' } else { 'true' }
    $options = @('publish',$project,'-c','Release','-r','win-x64','--self-contained','true','-o',(Join-Path $release $entry[1]),
        '-p:NuGetLockFilePath=packages.win-x64.lock.json', '-p:RestorePackagesWithLockFile=true', "-p:RestoreLockedMode=$locked")
    & dotnet @options
    if ($LASTEXITCODE -ne 0) { throw "Publish failed for $project." }
}

$admin = New-Item -ItemType Directory -Path (Join-Path $release 'admin')
foreach ($file in 'Install.ps1','Firewall.ps1','Stage-Feed.ps1','Remove.ps1','Lab.ps1','Set-Settings.ps1','AppLocker-Preview.ps1') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $admin.FullName
}
Copy-Item -LiteralPath (Join-Path $repository 'windows\policies\LabSafety.psm1') -Destination $admin.FullName
Copy-Item -LiteralPath (Join-Path $repository 'examples\barra\settings.json') -Destination $admin.FullName
Get-ChildItem -LiteralPath $release -File -Recurse |
    Get-FileHash -Algorithm SHA256 |
    ForEach-Object { '{0}  {1}' -f $_.Hash.ToLowerInvariant(), $_.Path.Substring($release.Length + 1) } |
    Set-Content -LiteralPath (Join-Path $release 'SHA256SUMS.txt') -Encoding ASCII
