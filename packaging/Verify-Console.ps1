<#
.SYNOPSIS
End-to-end check of the development console: IPC, dashboard and the file shield.

.DESCRIPTION
Runs the service under the current account against a new temporary state folder. The shield watches only
that folder's "watch" subfolder, so no real user file is inspected or moved. The sample is plain text with a
deceptive name. No service is registered and no Windows policy is changed.
#>
[CmdletBinding()]
param([ValidateSet('Debug','Release')][string]$Configuration = 'Debug')
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$serviceExe = Join-Path $repo "src\Barra.Service\bin\$Configuration\net10.0\Barra.Service.exe"
$cli = Join-Path $repo "src\Barra.Cli\bin\$Configuration\net10.0\0xBARRA.exe"

function Wait-Until([scriptblock]$Condition, [string]$Failure) {
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 250
    }
    throw $Failure
}

$scratch = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('BarraConsole-' + [Guid]::NewGuid().ToString('N')))).FullName
$watch = [IO.Directory]::CreateDirectory((Join-Path $scratch 'watch')).FullName
$settings = '{"schemaVersion":2,"profile":"strict","shieldMode":"enforce","guardMode":"disabled","scanIntervalSeconds":2}'
[IO.File]::WriteAllText((Join-Path $scratch 'settings.json'), $settings)

$service = Start-Process -FilePath $serviceExe -ArgumentList '--console','--state',('"{0}"' -f $scratch) -PassThru -WindowStyle Hidden
try {
    Wait-Until {
        if ($service.HasExited) { throw 'Development service stopped unexpectedly.' }
        $null = & $cli --dev status --json
        $LASTEXITCODE -eq 0
    } 'Development service did not return status.'

    for ($i = 0; $i -lt 6; $i++) {
        $result = & $cli --dev status --json | Out-String | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or $result.host -ne 'development console' -or $result.health -ne 'online' -or $result.profile -ne 'strict') {
            throw 'IPC reconnection failed.'
        }
    }

    # Regression: a frame with an invalid length used to stop the service for every user.
    foreach ($frame in @(@(0,0,0,0), @(255,255,255,127), @(5,0,0,0,123,125,0,0,0))) {
        $pipe = New-Object IO.Pipes.NamedPipeClientStream('.', '0xBARRA.dev.v2', 'InOut')
        try {
            $pipe.Connect(2000)
            $pipe.Write([byte[]]$frame, 0, $frame.Count)
            $pipe.Flush()
        } finally {
            $pipe.Dispose()
        }
    }
    Start-Sleep -Milliseconds 300
    $null = & $cli --dev status --json
    if ($LASTEXITCODE -ne 0 -or $service.HasExited) { throw 'A malformed pipe frame stopped the service.' }

    Wait-Until { (& $cli --dev shield status | Out-String | ConvertFrom-Json).mode -eq 'enforce' } 'The shield did not start enforcing.'
    $shield = & $cli --dev shield status | Out-String | ConvertFrom-Json
    if ($shield.roots -ne 1) { throw 'The shield is not watching exactly the temporary folder.' }

    # Arrival: an inert text file named like a document that is really a program.
    $sample = Join-Path $watch 'invoice.pdf.exe'
    $plain = Join-Path $watch 'notes.txt'
    [IO.File]::WriteAllText($sample, '0xBARRA synthetic sample')
    [IO.File]::WriteAllText($plain, 'ordinary file')
    Wait-Until { -not (Test-Path -LiteralPath $sample) } 'The shield did not quarantine the deceptive file.'
    if (-not (Test-Path -LiteralPath $plain)) { throw 'The shield moved an ordinary file.' }

    $held = @(& $cli quarantine list --state $scratch | Out-String | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0 -or $held.Count -ne 1 -or $held[0].state -ne 'held' -or $held[0].findings -notcontains 'double-extension') {
        throw 'Quarantine receipt is missing or wrong.'
    }
    Wait-Until {
        $now = & $cli --dev shield status | Out-String | ConvertFrom-Json
        $now.quarantined -eq 1 -and $now.held -eq 1
    } 'Shield counters did not report the quarantine.'

    # Recovery: restoring allowlists the exact file, so the running shield leaves it alone afterwards.
    $null = & $cli quarantine restore --id $held[0].id --state $scratch
    if ($LASTEXITCODE -ne 0 -or [IO.File]::ReadAllText($sample) -ne '0xBARRA synthetic sample') { throw 'Restore did not return the file.' }
    Start-Sleep -Seconds 4
    if (-not (Test-Path -LiteralPath $sample)) { throw 'The shield took a restored, allowlisted file again.' }
    $journal = @(& $cli shield log --state $scratch | Out-String | ConvertFrom-Json)
    if ($journal.Count -ne 1 -or $journal[0].action -ne 'quarantine') { throw 'Detection journal is missing or wrong.' }

    # On-demand scan flags the same file and moves nothing.
    $scan = & $cli scan $watch --json | Out-String | ConvertFrom-Json
    $flagged = @($scan.flagged)
    if ($LASTEXITCODE -ne 3 -or $flagged.Count -ne 1 -or $flagged[0].level -ne 'suspicious') { throw 'Scan result is wrong.' }
    if (-not (Test-Path -LiteralPath $sample)) { throw 'Scan moved a file.' }

    $frame = & $cli --dev tui --snapshot | Out-String
    if ($LASTEXITCODE -ne 0 -or $frame -notmatch 'ONLINE' -or $frame -notmatch 'development console' -or $frame -notmatch 'Shield') {
        throw 'TUI did not render the current service snapshot.'
    }
    $result = & $cli --dev privacy status | Out-String | ConvertFrom-Json
    if ($result.processEvents -ne $false -or $result.fileExecution -ne $false -or $result.cloudUpload -ne $false) { throw 'Unexpected privacy state.' }
    Write-Output 'PASS: IPC reconnect, malformed-frame survival, shield quarantine, restore with allowlist, journal, scan, TUI and privacy report.'
} finally {
    if (-not $service.HasExited) { Stop-Process -Id $service.Id }
    $service.WaitForExit(5000) | Out-Null
    $target = Get-Item -LiteralPath $scratch
    if ($target.Parent.FullName -eq [IO.Path]::GetTempPath().TrimEnd('\') -and $target.Name -match '^BarraConsole-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $target.FullName -Force -Recurse
    }
}
