<#
.SYNOPSIS
Runs the whole 0xBARRA acceptance on one disposable VirtualBox VM, from the host, unattended.

.DESCRIPTION
For a lab VM only: an isolated Windows guest with no network adapter, whose administrator signs in
automatically. Nothing is installed or changed on the host. The steps:

1. Take a temporary snapshot, so the VM can be returned to exactly the state it was found in.
2. Give the guest a virtual disc holding the release executable and Accept.ps1, and a serial port that
   writes to a file on the host. Those are the only ways in and out: the guest has no network.
3. Start the guest and run Accept.ps1 elevated, in three phases: main, boot (after a guest restart, with
   screenshots while the quarantine notification is on screen) and final.
4. Power the guest off, restore the temporary snapshot and delete it, unless -KeepState is given.

The script is started in the guest by typing into the Run dialog and answering the consent prompt with the
keyboard. Timing there varies a lot, so each start is confirmed by the phase header arriving on the serial
port and is retried when it does not.

Results: <Work>\<Vm>-serial.log (every PASS, FAIL and INFO line), <Vm>-progress.log and the screenshots.
Exit code 0 when all three phases finished with failed=0.

.EXAMPLE
./tests/acceptance/Run-Acceptance.ps1 -Vm Barra-Win11-QA -Executable artifacts/win-x64/0xBARRA.exe

.EXAMPLE
./tests/acceptance/Run-Acceptance.ps1 -Vm Barra-Win11-QA -Executable artifacts/win-x64/0xBARRA.exe -PreviousExecutable C:\Releases\5.0.0\0xBARRA.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Vm,
    [Parameter(Mandatory)][string]$Executable,
    # The executable of the release before this one. When given, the final phase installs it, changes its
    # settings with the new Fleet.ps1 and upgrades it to -Executable. Without it those checks come out as INFO.
    [string]$PreviousExecutable,
    [string]$Work = (Join-Path $env:TEMP 'BarraAcceptance'),
    # How long this guest needs from power-on to a usable desktop. A single-CPU guest needs 150 to 250 s.
    [int]$BootSeconds = 240,
    [string]$Controller = 'SATA',
    [int]$Port = 1,
    # Left on a left-to-right Windows, Right on an Arabic or Hebrew one. See Host.ps1.
    [ValidateSet('Left','Right')][string]$ConsentArrow = 'Left',
    [switch]$KeepState
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Host.ps1') -Vm $Vm -Work $Work -ConsentArrow $ConsentArrow
$progress = Join-Path $Pad "$Vm-progress.log"
$snapshot = 'acceptance-temp-' + (Get-Date -Format 'yyyyMMdd-HHmmss')

function Write-Step([string]$Text) {
    $line = "{0}  {1}" -f (Get-Date -Format HH:mm:ss), $Text
    Add-Content -LiteralPath $progress -Value $line
    Write-Host $line
}

function Get-HeaderCount([string]$Phase) {
    if (-not (Test-Path -LiteralPath $Serial)) { return 0 }
    @(Select-String -LiteralPath $Serial -Pattern "acceptance, phase $Phase,").Count
}

function Start-Phase([string]$Phase, [string]$Extra = '') {
    $before = Get-HeaderCount $Phase
    for ($try = 1; $try -le 4; $try++) {
        Send-Scan '01 81'            # Esc, in case a dialog is left open
        Start-Sleep -Seconds 2
        Send-WinR
        Start-Sleep -Seconds 5
        Send-Text "powershell -ep bypass -file D:\Accept.ps1 -Phase $Phase$Extra"   # no quotes: they are dropped in the guest
        Start-Sleep -Seconds 3
        Send-CtrlShiftEnter
        foreach ($wait in 18, 12, 15) {
            Start-Sleep -Seconds $wait
            Send-UacYes
            $deadline = (Get-Date).AddSeconds(25)
            while ((Get-Date) -lt $deadline) {
                if ((Get-HeaderCount $Phase) -gt $before) { Write-Step "phase $Phase started (try $try)"; return }
                Start-Sleep -Seconds 2
            }
        }
        $null = Save-Screen "$Vm-startfail-$Phase-$try"
        Write-Step "phase $Phase did not start on try $try"
    }
    throw "Phase $Phase could not be started. Look at the $Vm-startfail screenshots."
}

function Wait-Phase([string]$Phase, [int]$Timeout) {
    if (-not (Wait-Serial "=== DONE phase $Phase" $Timeout)) {
        $null = Save-Screen "$Vm-timeout-$Phase"
        throw "Phase $Phase did not finish in $Timeout s."
    }
    Write-Step ((Select-String -LiteralPath $Serial -Pattern "=== DONE phase $Phase" | Select-Object -Last 1).Line)
}

if ((Get-VmState) -ne 'poweroff') { throw "Power off $Vm first. Its state is '$(Get-VmState)'." }
foreach ($file in $progress, $Serial) { if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file } }

# The guest locks the files a virtual disc names for as long as it runs, so it gets copies.
Copy-Item -LiteralPath (Get-Item -LiteralPath $Executable).FullName -Destination (Join-Path $Pad '0xBARRA.exe') -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Accept.ps1') -Destination (Join-Path $Pad 'Accept.ps1') -Force
# The one-line installer, tested offline in the final phase.
Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\..\packaging\Setup.ps1') -Destination (Join-Path $Pad 'Setup.ps1') -Force
$viso = Join-Path $Pad 'Accept.viso'
$descriptor = "--iprt-iso-maker-file-marker-bourne-sh $([guid]::NewGuid()) --volume-id=BarraQA --udf --joliet`n" +
    "'/0xBARRA.exe=$(Join-Path $Pad '0xBARRA.exe')'`n'/Accept.ps1=$(Join-Path $Pad 'Accept.ps1')'`n'/Setup.ps1=$(Join-Path $Pad 'Setup.ps1')'`n"
$previousCopy = Join-Path $Pad '0xBARRA-previous.exe'
if (Test-Path -LiteralPath $previousCopy) { Remove-Item -LiteralPath $previousCopy -Force }
if ($PreviousExecutable) {
    Copy-Item -LiteralPath (Get-Item -LiteralPath $PreviousExecutable).FullName -Destination $previousCopy -Force
    $descriptor += "'/0xBARRA-previous.exe=$previousCopy'`n"
}
[IO.File]::WriteAllText($viso, $descriptor, [Text.Encoding]::ASCII)
Write-Step ("release sha256 " + (Get-FileHash -LiteralPath (Join-Path $Pad '0xBARRA.exe')).Hash)
if ($PreviousExecutable) { Write-Step ("previous release sha256 " + (Get-FileHash -LiteralPath $previousCopy).Hash) }

$null = Invoke-Vb snapshot $Vm take $snapshot --description 'Temporary: state before an acceptance run'
Write-Step "snapshot $snapshot taken"
$failed = $true
try {
    $null = Invoke-Vb modifyvm $Vm --uart1 0x3F8 4 --uartmode1 file $Serial
    $null = Invoke-Vb storageattach $Vm --storagectl $Controller --port $Port --device 0 --type dvddrive --medium $viso
    $started = Invoke-Vb startvm $Vm --type headless
    Start-Sleep -Seconds 5
    if ((Get-VmState) -ne 'running') {
        # Most often the host has too little free memory for the guest: close something and run again.
        throw ("The guest did not start. " + (($started | Select-Object -Last 3) -join ' '))
    }
    Write-Step 'guest started'
    Start-Sleep -Seconds $BootSeconds
    $null = Save-Screen "$Vm-desktop-1"

    # Phase main restarts the guest itself when it is over (-Restart). It has to be a real restart, not a
    # power cycle: phase boot checks that Windows booted after phase main ended. The script does it because
    # it is elevated, and Windows Server refuses a shutdown asked for from the plain Run dialog.
    Start-Phase 'main' ' -Restart'
    Wait-Phase 'main' 4800
    Write-Step 'guest is restarting'
    Start-Sleep -Seconds ($BootSeconds + 20)
    $null = Save-Screen "$Vm-desktop-2"

    Start-Phase 'boot'
    if (Wait-Serial 'MARK \| notify-screenshot \| start' 900) {
        for ($i = 1; $i -le 18; $i++) { $null = Save-Screen ("$Vm-notify-{0:d2}" -f $i); Start-Sleep -Milliseconds 1300 }
        Write-Step 'notification window captured'
    } else {
        Write-Step 'the notification marker never appeared'
    }
    Wait-Phase 'boot' 1200

    Start-Phase 'final'
    Wait-Phase 'final' 1800
    $failed = [bool](Select-String -LiteralPath $Serial -Pattern '=== DONE phase \w+, failed=[1-9]') -or
        @(Select-String -LiteralPath $Serial -Pattern '=== DONE phase').Count -ne 3
    Write-Step ("finished, " + $(if ($failed) { 'WITH FAILURES' } else { 'all phases failed=0' }))
} catch {
    Write-Step ("STOPPED: " + $_.Exception.Message)
} finally {
    if (-not $KeepState) {
        if ((Get-VmState) -ne 'poweroff') { $null = Invoke-Vb controlvm $Vm poweroff; Start-Sleep -Seconds 5 }
        $null = Invoke-Vb snapshot $Vm restore $snapshot
        $null = Invoke-Vb snapshot $Vm delete $snapshot
        Write-Step "guest powered off, snapshot $snapshot restored and deleted"
    } else {
        Write-Step "state kept. Snapshot $snapshot is still there: restore and delete it yourself."
    }
}
if ($failed) { exit 1 }
