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
$notify = Join-Path $repo "src\Barra.Notify\bin\$Configuration\net10.0\0xBARRA-notify.exe"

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

    # The same snapshot is kept as a file for administrators who manage the computer from elsewhere.
    $statusFile = Join-Path $scratch 'status.json'
    Wait-Until { Test-Path -LiteralPath $statusFile } 'The service did not write its status file.'
    $written = Get-Content -LiteralPath $statusFile -Raw | ConvertFrom-Json
    if ($written.health -ne 'online' -or $written.profile -ne 'strict') { throw 'The status file does not match the service.' }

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
    if ($LASTEXITCODE -ne 0 -or $frame -notmatch 'ONLINE' -or $frame -notmatch 'development console' -or $frame -notmatch 'Enforcing' -or $frame -notmatch 'Scan a folder') {
        throw 'TUI did not render the current service snapshot.'
    }

    # The dashboard names a flagged file for whoever may see it, by name and never by path. --keys presses
    # keys before the frame is drawn, which is how the palette and the quarantine actions are checked here.
    $second = Join-Path $watch 'report.docx.exe'
    [IO.File]::WriteAllText($second, '0xBARRA second sample')
    Wait-Until { -not (Test-Path -LiteralPath $second) } 'The shield did not quarantine the second file.'
    $frame = & $cli --dev tui --snapshot --view detections | Out-String
    if ($LASTEXITCODE -ne 0 -or $frame -notmatch 'report\.docx\.exe' -or $frame -notmatch 'invoice\.pdf\.exe' -or $frame -match [regex]::Escape($watch)) {
        throw 'The dashboard did not name the detections, or showed a path.'
    }
    $frame = & $cli --dev tui --snapshot --keys '/ s c a' | Out-String
    if ($LASTEXITCODE -ne 0 -or $frame -notmatch 'Scan a folder' -or $frame -match 'Refresh now') { throw 'The search did not filter.' }
    # A number opens a page from the home screen, and a settings change made there reaches the service.
    $frame = & $cli --dev tui --snapshot --state $scratch --keys '3' | Out-String
    if ($LASTEXITCODE -ne 0 -or $frame -notmatch 'Protection' -or $frame -notmatch 'Running programs') { throw 'The menu did not open Protection with the arrow keys.' }
    $frame = & $cli --dev tui --snapshot --view protection --state $scratch --keys 'left enter y' | Out-String
    if ($frame -notmatch 'Saved') { throw 'The dashboard did not save the settings.' }
    Wait-Until { (& $cli --dev status --json | Out-String | ConvertFrom-Json).profile -eq 'balanced' } 'The service did not pick up settings saved from the dashboard.'
    $frame = & $cli --dev tui --snapshot --view protection --state $scratch --keys 'right enter y' | Out-String
    Wait-Until { (& $cli --dev status --json | Out-String | ConvertFrom-Json).profile -eq 'strict' } 'The service did not pick up the settings being put back.'
    # Without --state the dashboard offers the settings to an elevated terminal only. A build runner is
    # elevated, so there the refusal cannot be shown and the check is reported as skipped, not as passed.
    $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($elevated) {
        $rights = 'settings-refusal check skipped: this terminal is elevated'
    } else {
        $frame = & $cli --dev tui --snapshot --view protection | Out-String
        if ($frame -notmatch 'needs an administrator') { throw 'A terminal without administrator rights was offered the settings.' }
        $rights = 'settings refused to a terminal without administrator rights'
    }
    $frame = & $cli --dev tui --snapshot --view quarantine --state $scratch --keys 'enter n' | Out-String
    if ($frame -notmatch 'Nothing was changed' -or (Test-Path -LiteralPath $second)) { throw 'Answering no still changed quarantine.' }
    $frame = & $cli --dev tui --snapshot --view quarantine --state $scratch --keys 'enter y' | Out-String
    if ($LASTEXITCODE -ne 0 -or $frame -notmatch 'Restored' -or [IO.File]::ReadAllText($second) -ne '0xBARRA second sample') {
        throw 'The dashboard did not restore the held file.'
    }
    Start-Sleep -Seconds 4
    if (-not (Test-Path -LiteralPath $second)) { throw 'The shield took a file the dashboard had restored.' }

    # A flagged program that is already running is ended, and then its file is taken. The program is a copy
    # of a Windows tool under a deceptive name, started before the shield has looked at it.
    $tool = Join-Path $watch 'update.pdf.exe'
    Copy-Item -LiteralPath (Join-Path ([Environment]::SystemDirectory) 'ping.exe') -Destination $tool
    $running = $null
    try { $running = Start-Process -FilePath $tool -ArgumentList '-n 60 127.0.0.1' -PassThru -WindowStyle Hidden } catch { }
    if ($running) {
        Wait-Until { $running.HasExited -and -not (Test-Path -LiteralPath $tool) } 'The shield did not stop and quarantine a flagged running program.'
        $actions = @(& $cli shield log --state $scratch | Out-String | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.path -eq $tool } | ForEach-Object { $_.action })
        if ($actions -notcontains 'terminated' -or $actions -notcontains 'quarantine') { throw 'The journal does not show the program being ended and taken.' }
        $stopped = 'a running program stopped and quarantined'
    } else {
        # The shield took the file before the program could start, or this computer forbids starting it there.
        $stopped = 'running-program check skipped: it could not be started'
    }
    # A deceptive file that is too large to quarantine is renamed where it is. The sample is empty space
    # with a deceptive name, not a program.
    $large = Join-Path $watch 'archive.pdf.exe'
    $blocked = $large + '.0xBARRA-blocked'
    $stream = [IO.File]::Open($large, 'CreateNew', 'Write', 'None')
    try { $stream.SetLength(268435456 + 65536) } finally { $stream.Dispose() }
    Wait-Until { (Test-Path -LiteralPath $blocked) -and -not (Test-Path -LiteralPath $large) } 'The shield did not rename a deceptive file that is too large to quarantine.'
    $actions = @(& $cli shield log --state $scratch | Out-String | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.path -eq $large } | ForEach-Object { $_.action })
    if ($actions -notcontains 'renamed') { throw 'The journal does not show the rename.' }
    $frame = & $cli --dev tui --snapshot --view detections | Out-String
    if ($LASTEXITCODE -ne 0 -or $frame -notmatch 'archive\.pdf\.exe' -or $frame -notmatch 'renamed') { throw 'The dashboard did not show the renamed file.' }
    Remove-Item -LiteralPath $blocked -Force

    $result = & $cli --dev privacy status | Out-String | ConvertFrom-Json
    if ($result.processEvents -ne $false -or $result.fileExecution -ne $false -or $result.cloudUpload -ne $false) { throw 'Unexpected privacy state.' }

    # The notification agent reads the same pipe. --once makes one poll and shows nothing: 0 with a snapshot, 1 without.
    $once = Start-Process -FilePath $notify -ArgumentList '--dev','--once' -PassThru -Wait
    if ($once.ExitCode -ne 0) { throw 'The notification agent could not read the service.' }
    Stop-Process -Id $service.Id
    $service.WaitForExit(5000) | Out-Null
    $once = Start-Process -FilePath $notify -ArgumentList '--dev','--once' -PassThru -Wait
    if ($once.ExitCode -ne 1) { throw 'The notification agent reported a snapshot from a stopped service.' }
    Write-Output "PASS: IPC reconnect, malformed-frame survival, shield quarantine, restore with allowlist, journal, scan, dashboard frames, named detections, command palette, restore from the dashboard, $rights, $stopped, a large deceptive file renamed where it is, privacy report and notification agent poll."
} finally {
    if (-not $service.HasExited) { Stop-Process -Id $service.Id }
    $service.WaitForExit(5000) | Out-Null
    $target = Get-Item -LiteralPath $scratch
    if ($target.Parent.FullName -eq [IO.Path]::GetTempPath().TrimEnd('\') -and $target.Name -match '^BarraConsole-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $target.FullName -Force -Recurse
    }
}
