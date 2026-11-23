[CmdletBinding()]
param([ValidateSet('Debug','Release')][string]$Configuration = 'Debug')
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$serviceExe = Join-Path $repo "src\Barra.Service\bin\$Configuration\net10.0\Barra.Service.exe"
$cli = Join-Path $repo "src\Barra.Cli\bin\$Configuration\net10.0\0xBARRA.exe"

$service = Start-Process -FilePath $serviceExe -ArgumentList '--console' -PassThru -WindowStyle Hidden
try {
    $ready = $false
    for ($attempt = 0; $attempt -lt 5; $attempt++) {
        if ($service.HasExited) { throw 'Development service stopped unexpectedly.' }
        $result = & $cli --dev status --json
        if ($LASTEXITCODE -eq 0) {
            $ready = $true
            break
        }
        Start-Sleep -Milliseconds 200
    }
    if (-not $ready) { throw 'Development service did not return status.' }

    for ($i = 0; $i -lt 6; $i++) {
        $result = & $cli --dev status --json | Out-String | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or $result.host -ne 'development console' -or $result.health -ne 'online') {
            throw 'IPC reconnection failed.'
        }
    }
    $frame = & $cli --dev tui --snapshot | Out-String
    if ($LASTEXITCODE -ne 0 -or $frame -notmatch 'ONLINE' -or $frame -notmatch 'development console') {
        throw 'TUI did not render the current service snapshot.'
    }
    $result = & $cli --dev privacy status | Out-String | ConvertFrom-Json
    if ($result.processEvents -ne $false -or $result.processHistory -ne $false) { throw 'Unexpected privacy state.' }
    Write-Output 'PASS: development console IPC reconnect, CLI status, TUI snapshot and privacy report.'
} finally {
    if (-not $service.HasExited) { Stop-Process -Id $service.Id }
}
