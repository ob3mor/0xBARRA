[CmdletBinding()]
param([switch]$RefreshRuntimeLock, [string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$repository = Split-Path -Parent $PSScriptRoot
$release = if ($OutputDirectory) { [IO.Path]::GetFullPath($OutputDirectory) } else { Join-Path $repository 'artifacts\barra' }
if (Test-Path -LiteralPath $release) { throw "Bundle output already exists: $release" }

foreach ($entry in @(@('Barra.Service','service'), @('Barra.Cli','cli'))) {
    $project = Join-Path $repository ("src\{0}" -f $entry[0])
    $locked = if ($RefreshRuntimeLock) { 'false' } else { 'true' }
    $options = @('publish',$project,'-c','Release','-r','win-x64','--self-contained','true','-o',(Join-Path $release $entry[1]),
        '-p:DebugType=None', '-p:DebugSymbols=false', '-p:NuGetLockFilePath=packages.win-x64.lock.json',
        '-p:RestorePackagesWithLockFile=true', "-p:RestoreLockedMode=$locked")
    & dotnet @options
    if ($LASTEXITCODE -ne 0) { throw "Publish failed for $project." }
}

$admin = New-Item -ItemType Directory -Path (Join-Path $release 'admin')
foreach ($file in 'Install.ps1','Remove.ps1','Set-Settings.ps1','Stage-Feed.ps1','Harden.ps1','Firewall.ps1','AppLocker-Preview.ps1','Common.ps1','LabSafety.psm1') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $admin.FullName
}
Copy-Item -LiteralPath (Join-Path $repository 'examples\settings.json') -Destination $admin.FullName
Copy-Item -LiteralPath (Join-Path $repository 'examples') -Destination $release -Recurse
$docs = New-Item -ItemType Directory -Path (Join-Path $release 'docs')
Get-ChildItem -LiteralPath (Join-Path $repository 'docs') -Filter *.md | Copy-Item -Destination $docs.FullName
Copy-Item -LiteralPath (Join-Path $repository 'docs\assets\barra-logo.png') -Destination $release
Get-ChildItem -LiteralPath $release -File -Recurse |
    Get-FileHash -Algorithm SHA256 |
    ForEach-Object { '{0}  {1}' -f $_.Hash.ToLowerInvariant(), $_.Path.Substring($release.Length + 1) } |
    Set-Content -LiteralPath (Join-Path $release 'SHA256SUMS.txt') -Encoding ASCII
