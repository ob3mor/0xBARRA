# Lab: closes the windows that guest-show.ps1 opened on the console, which keep 0xBARRA's files in use,
# and takes away what a refused removal left behind. Only for a lab computer whose service is already removed.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles '0xBARRA'
if (Get-CimInstance Win32_Service -Filter "Name='0xBARRASvc'") { throw 'the service is still registered: use guest-reset.ps1' }
Unregister-ScheduledTask -TaskName 'BarraLabShow' -Confirm:$false -ErrorAction SilentlyContinue
$closed = @(Get-Process powershell, 0xBARRA, 0xBARRA.Agent -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -eq 'BARRALAB\barralab' })
$closed | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
$using = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) })
if ($using) { 'still running from the folder: ' + (($using | ForEach-Object { $_.Name + '/' + $_.Id }) -join ' ') }
if (Test-Path $root) { Remove-Item $root -Recurse -Force }
foreach ($leftover in 'C:\BarraNew', 'C:\BarraLab\candidate', 'C:\BarraLab\uploads') { if (Test-Path $leftover) { Remove-Item $leftover -Recurse -Force } }
'closed=' + $closed.Count + ' (' + (($closed | ForEach-Object { $_.Name }) -join ',') + ') folder_left=' + (Test-Path $root)
