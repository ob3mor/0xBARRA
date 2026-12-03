param([string]$Name = 'shot', [string]$BaseHex, [string]$TokenHex)
# Lab only: takes a picture of the console screen from inside the session of the signed-in domain
# administrator, at the screen's own size, and puts the PNG in the lab's private storage. Runs as SYSTEM;
# the capture itself is made by a task in that session. The address and its token are never written to disk.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
function From-Hex([string]$Hex) { -join ($(for ($i = 0; $i -lt $Hex.Length; $i += 2) { [char][Convert]::ToInt32($Hex.Substring($i, 2), 16) })) }
$session = (Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -eq 'BARRALAB\barralab' } | Select-Object -First 1).SessionId
if ($null -eq $session) { throw 'the domain administrator is not signed in on the console' }
$folder = 'C:\BarraLab\shots'; if (-not (Test-Path $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
$png = Join-Path $folder ($Name + '.png'); Remove-Item $png -Force -ErrorAction SilentlyContinue
$capture = Join-Path $folder 'capture.ps1'
[IO.File]::WriteAllText($capture, @'
param([string]$Out)
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -Namespace Lab -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
[void][Lab.Dpi]::SetProcessDPIAware()
$bounds = [Windows.Forms.Screen]::PrimaryScreen.Bounds
$bitmap = New-Object Drawing.Bitmap($bounds.Width, $bounds.Height)
$graphics = [Drawing.Graphics]::FromImage($bitmap)
$graphics.CopyFromScreen($bounds.Location, [Drawing.Point]::Empty, $bounds.Size)
$bitmap.Save($Out, [Drawing.Imaging.ImageFormat]::Png)
$graphics.Dispose(); $bitmap.Dispose()
'@)
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $capture + '" -Out "' + $png + '"')
$principal = New-ScheduledTaskPrincipal -UserId 'BARRALAB\barralab' -LogonType Interactive -RunLevel Limited
$null = Register-ScheduledTask -TaskName 'BarraLabCapture' -Action $action -Principal $principal -Force
Start-ScheduledTask -TaskName 'BarraLabCapture'
for ($i = 0; $i -lt 40 -and -not (Test-Path $png); $i++) { Start-Sleep -Milliseconds 500 }
Start-Sleep -Seconds 1
Unregister-ScheduledTask -TaskName 'BarraLabCapture' -Confirm:$false
if (-not (Test-Path $png)) { throw 'no picture was written' }
$url = (From-Hex $BaseHex) + '/' + $Name + '.png?' + (From-Hex $TokenHex)
$ProgressPreference = 'SilentlyContinue'
$null = Invoke-WebRequest -Uri $url -Method Put -InFile $png -Headers @{ 'x-ms-blob-type' = 'BlockBlob' } -ContentType 'image/png' -UseBasicParsing
Add-Type -AssemblyName System.Drawing
$image = [Drawing.Image]::FromFile($png); $size = [string]$image.Width + 'x' + $image.Height; $image.Dispose()
'captured ' + $Name + '.png ' + $size + ' ' + (Get-Item $png).Length + ' bytes, stored'
