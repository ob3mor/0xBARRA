# Lab: takes the installed 0xBARRA off with its data, so that a release can be installed fresh again.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles '0xBARRA'
if (-not (Test-Path (Join-Path $root 'admin\Remove.ps1'))) { 'nothing installed'; return }
$receipt = Join-Path $root 'state\hardening.json'
if ((Test-Path $receipt) -and (Get-Content $receipt -Raw | ConvertFrom-Json).state -ne 'restored') { throw 'hardening is still applied: restore it first' }
$said = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'admin\Remove.ps1') -RemoveData -ConfirmChange 2>&1 | Out-String
'Remove.ps1 -RemoveData exit=' + $LASTEXITCODE + ' folder_left=' + (Test-Path $root) + ' service=' + [bool](Get-CimInstance Win32_Service -Filter "Name='0xBARRASvc'")
if ($LASTEXITCODE -ne 0) { ($said -replace '\s+', ' ').Substring(0, [Math]::Min(400, $said.Length)) }
foreach ($leftover in 'C:\BarraNew', 'C:\BarraLab\candidate', 'C:\BarraLab\uploads') { if (Test-Path $leftover) { Remove-Item $leftover -Recurse -Force } }
