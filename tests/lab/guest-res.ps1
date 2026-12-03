param([int]$Width = 1280, [int]$Height = 800)
# Lab only: sets the console display size in the session of the signed-in domain administrator, so that the
# console pictures are readable. Runs as SYSTEM; the change itself is made by a task in that session.
$ErrorActionPreference = 'Stop'
$session = (Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -eq 'BARRALAB\barralab' } | Select-Object -First 1).SessionId
if ($null -eq $session) { throw 'the domain administrator is not signed in on the console' }
$out = 'C:\BarraLab\res.txt'; Remove-Item $out -Force -ErrorAction SilentlyContinue
$command = "try { Set-DisplayResolution -Width $Width -Height $Height -Force | Out-Null } catch { `$_.Exception.Message | Set-Content '$out' }; Add-Type -AssemblyName System.Windows.Forms; ([System.Windows.Forms.Screen]::PrimaryScreen.Bounds.Width.ToString() + 'x' + [System.Windows.Forms.Screen]::PrimaryScreen.Bounds.Height) | Add-Content '$out'"
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command "' + $command + '"')
$principal = New-ScheduledTaskPrincipal -UserId 'BARRALAB\barralab' -LogonType Interactive -RunLevel Highest
$null = Register-ScheduledTask -TaskName 'BarraLabRes' -Action $action -Principal $principal -Force
Start-ScheduledTask -TaskName 'BarraLabRes'
Start-Sleep -Seconds 15
Unregister-ScheduledTask -TaskName 'BarraLabRes' -Confirm:$false
'console display now: ' + ((Get-Content $out -ErrorAction SilentlyContinue) -join ' | ')
