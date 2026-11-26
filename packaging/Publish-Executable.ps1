[CmdletBinding()]
param([string]$OutputDirectory = (Join-Path $PSScriptRoot '..\artifacts\win-x64'))
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$out = [IO.Directory]::CreateDirectory([IO.Path]::GetFullPath($OutputDirectory)).FullName
$exe = Join-Path $out '0xBARRA.exe'
if (Test-Path -LiteralPath $exe) { throw "Executable already exists: $exe" }
$stage = [IO.Directory]::CreateDirectory((Join-Path $out ('.build-' + [guid]::NewGuid().ToString('N')))).FullName
try {
    $bundle = Join-Path $stage 'bundle'
    & (Join-Path $PSScriptRoot 'Publish.ps1') -OutputDirectory $bundle
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = Join-Path $stage 'bundle.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($bundle, $archive)
    $single = Join-Path $stage 'single'
    & dotnet publish (Join-Path $repo 'src\Barra.Cli') -c Release -r win-x64 --self-contained true -o $single `
        '-p:NuGetLockFilePath=packages.win-x64.lock.json' '-p:RestoreLockedMode=true' `
        '-p:PublishSingleFile=true' '-p:EnableSingleFileAnalyzer=false' '-p:IncludeNativeLibrariesForSelfExtract=true' `
        '-p:EnableCompressionInSingleFile=true' "-p:BarraBundle=$archive"
    if ($LASTEXITCODE -ne 0) { throw 'Single-file publish failed.' }
    [IO.File]::Move((Join-Path $single '0xBARRA.exe'), $exe)
    Get-FileHash -LiteralPath $exe -Algorithm SHA256
} finally {
    $resolvedStage = [IO.Path]::GetFullPath($stage)
    if ([IO.Path]::GetDirectoryName($resolvedStage) -eq $out -and [IO.Path]::GetFileName($resolvedStage) -match '^\.build-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $resolvedStage -Force -Recurse
    }
}
