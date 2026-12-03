param([string]$What = 'status')
# Lab only: opens a visible Windows PowerShell window on the console session of the signed-in domain
# administrator and runs real 0xBARRA commands in it, so that the console can be photographed. Runs as SYSTEM.
# The window says itself that a script opened it: every ">>" line is the command the script runs next.
$ErrorActionPreference = 'Stop'
$folder = 'C:\BarraLab'; if (-not (Test-Path $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
$head = @'
$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
Write-Host ("# Opened by the lab script " + (Split-Path -Leaf $PSCommandPath) + ". Each >> line is the command it runs next.") -ForegroundColor DarkGray
Write-Host ("# " + $cs.Name + "." + $cs.Domain + ", " + $os.Caption + " build " + $os.BuildNumber + ", as " + [Security.Principal.WindowsIdentity]::GetCurrent().Name) -ForegroundColor DarkGray
function Show([string]$Line) { Write-Host (">> " + $Line) -ForegroundColor Yellow; Invoke-Expression $Line | Out-String -Width 118 | ForEach-Object { $_.TrimEnd() } | Write-Host }
Set-Location "$env:ProgramFiles\0xBARRA"
'@
$body = switch ($What) {
    'status' { @'
Show '.\cli\0xBARRA.exe status'
Show '.\admin\Fleet.ps1 -ComputerName BARRA-DC, BARRA-M1'
'@ }
    'fleet' { @'
Show '.\admin\Fleet.ps1 -ComputerName BARRA-DC, BARRA-M1 -Action Quarantine'
Show '.\admin\Fleet.ps1 -ComputerName BARRA-DC, BARRA-M1 -Action Journal -Last 3'
'@ }
    'sample' { @'
$path = Join-Path $env:USERPROFILE 'Downloads\delivery-note.pdf.exe'
Write-Host '# An inert text file with a deceptive name is written to Downloads. It is plain text, not a program.' -ForegroundColor DarkGray
Show ('[IO.File]::WriteAllText("' + $path + '", "0xBARRA inert lab sample. Plain text, not a program.")')
for ($i = 0; $i -lt 120 -and (Test-Path -LiteralPath $path); $i++) { Start-Sleep -Milliseconds 500 }
Show ('Test-Path "' + $path + '"')
Show '.\cli\0xBARRA.exe shield log --last 1'
'@ }
    'harden' { @'
Write-Host '# Hardening on a computer that is joined to a domain, without -AllowManaged:' -ForegroundColor DarkGray
Write-Host '>> .\admin\Harden.ps1 -Action Apply -Mode Audit -ConfirmChange' -ForegroundColor Yellow
try { .\admin\Harden.ps1 -Action Apply -Mode Audit -ConfirmChange } catch { Write-Host $_.Exception.Message -ForegroundColor Red }
Show '(Get-Content .\state\hardening.json -Raw | ConvertFrom-Json).state'
'@ }
    'dashboard' { @'
Write-Host '>> .\cli\0xBARRA.exe tui' -ForegroundColor Yellow
.\cli\0xBARRA.exe tui
'@ }
    default { throw "unknown: $What" }
}
$script = Join-Path $folder "show-$What.ps1"
[IO.File]::WriteAllText($script, $head + "`r`n" + $body)
Get-Process powershell, 0xBARRA -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -eq 'BARRALAB\barralab' } | Stop-Process -Force -ErrorAction SilentlyContinue
$session = (Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -eq 'BARRALAB\barralab' } | Select-Object -First 1).SessionId
if ($null -eq $session) { throw 'the domain administrator is not signed in on the console' }
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NoExit -ExecutionPolicy Bypass -File "' + $script + '"')
$principal = New-ScheduledTaskPrincipal -UserId 'BARRALAB\barralab' -LogonType Interactive -RunLevel Highest
$null = Register-ScheduledTask -TaskName 'BarraLabShow' -Action $action -Principal $principal -Force
Start-ScheduledTask -TaskName 'BarraLabShow'
Start-Sleep -Seconds 30
'shown: ' + $What + ' in session ' + $session + ', 0xBARRA ' + ((& "$env:ProgramFiles\0xBARRA\cli\0xBARRA.exe" status --json | Out-String | ConvertFrom-Json).version) + ' on ' + $env:COMPUTERNAME
