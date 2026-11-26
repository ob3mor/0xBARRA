[CmdletBinding()]
param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference = 'Stop'
$exe = (Get-Item -LiteralPath $Executable).FullName
$scratch = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('BarraQA-' + [guid]::NewGuid().ToString('N')))).FullName
try {
    $frame = & $exe | Out-String
    if ($LASTEXITCODE -ne 0 -or $frame -notmatch 'Overview' -or $frame -notmatch 'READ-ONLY|ONLINE|DEGRADED') {
        throw 'The default dashboard did not return a current Windows snapshot.'
    }
    $privacy = & $exe privacy status | Out-String | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $privacy.cloudUpload -ne $false) { throw 'Offline CLI check failed.' }
    $bundle = Join-Path $scratch 'Barra Bundle'
    & $exe --extract $bundle
    if ($LASTEXITCODE -ne 0) { throw 'Extraction failed.' }
    $manifest = Join-Path $bundle 'SHA256SUMS.txt'
    $hashes = @(Get-Content -LiteralPath $manifest)
    $files = @(Get-ChildItem -LiteralPath $bundle -File -Recurse)
    if ($hashes.Count + 1 -ne $files.Count) { throw 'Manifest file count mismatch.' }
    $seen = @{}
    foreach ($line in $hashes) {
        if ($line -notmatch '^([a-f0-9]{64})  (.+)$') { throw 'Invalid checksum entry.' }
        $expected, $name = $Matches[1], $Matches[2]
        if ($seen.ContainsKey($name) -or (Get-FileHash -LiteralPath (Join-Path $bundle $name)).Hash -ne $expected) {
            throw "Duplicate or invalid checksum for $name."
        }
        $seen[$name] = $true
    }
    foreach ($name in 'admin\Install.ps1','admin\Remove.ps1','admin\Harden.ps1','admin\LabSafety.psm1','service\Barra.Service.exe','cli\0xBARRA.exe','examples\settings.json','docs\OPERATIONS.md','barra-logo.png') {
        if (!$seen.ContainsKey($name)) { throw "Missing bundle component: $name" }
    }
    $retry = Start-Process -FilePath $exe -ArgumentList ('--extract "{0}"' -f $bundle) -PassThru -Wait `
        -WindowStyle Hidden -RedirectStandardError (Join-Path $scratch 'retry.txt')
    if ($retry.ExitCode -ne 2) { throw 'Existing directory was not protected.' }
    $service = Start-Process -FilePath (Join-Path $bundle 'service\Barra.Service.exe') -ArgumentList '--console' -WindowStyle Hidden -PassThru
    try {
        $ready = $false
        for ($i = 0; $i -lt 10; $i++) {
            if ($service.HasExited) { throw 'Packaged console service exited.' }
            $status = & $exe --dev status --json | Out-String | ConvertFrom-Json
            if ($LASTEXITCODE -eq 0 -and $status.host -eq 'development console' -and $status.health -eq 'online') {
                $ready = $true
                break
            }
            Start-Sleep -Milliseconds 250
        }
        if (!$ready) { throw 'The standalone EXE could not read the packaged service.' }
        $frame = & (Join-Path $bundle 'cli\0xBARRA.exe') --dev tui --snapshot | Out-String
        if ($LASTEXITCODE -ne 0 -or $frame -notmatch 'ONLINE') { throw 'Extracted CLI check failed.' }
    } finally {
        if (!$service.HasExited) { $service.Kill(); $service.WaitForExit() }
        $service.Dispose()
    }
    Write-Output "PASS: default dashboard, privacy, extraction, $($hashes.Count) checksums, overwrite refusal and packaged IPC."
} finally {
    $target = Get-Item -LiteralPath $scratch
    if ($target.Parent.FullName -eq [IO.Path]::GetTempPath().TrimEnd('\') -and $target.Name -match '^BarraQA-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $target.FullName -Force -Recurse
    }
}
