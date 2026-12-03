param([string]$Version = 'latest')
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$cs = Get-CimInstance Win32_ComputerSystem
"computer=" + $cs.Name + " domain=" + $cs.Domain + " as=" + [Security.Principal.WindowsIdentity]::GetCurrent().Name
$clock = [Diagnostics.Stopwatch]::StartNew()
$url = 'https://github.com/ob3mor/0xBARRA/releases/latest/download/setup.ps1'
try {
    if ($Version -eq 'latest') { & ([scriptblock]::Create((Invoke-RestMethod $url))) -ConfirmChange *>&1 | Where-Object { "$_".Trim() -and "$_" -notmatch '^\s*[\{\}\[\]"]' } | ForEach-Object { "setup> $_" } }
    else { & ([scriptblock]::Create((Invoke-RestMethod $url))) -Version $Version -ConfirmChange *>&1 | Where-Object { "$_".Trim() -and "$_" -notmatch '^\s*[\{\}\[\]"]' } | ForEach-Object { "setup> $_" } }
} catch { "setup FAILED: " + $_.Exception.Message }
"seconds=" + [int]$clock.Elapsed.TotalSeconds
$cli = Join-Path $env:ProgramFiles '0xBARRA\cli\0xBARRA.exe'
if (Test-Path $cli) {
    for ($i = 0; $i -lt 40; $i++) { $s = & $cli status --json | Out-String | ConvertFrom-Json; if ($s.health -eq 'online' -and $s.shield.mode -ne 'starting') { break }; Start-Sleep -Seconds 2 }
    "status health=" + $s.health + " version=" + $s.version + " profile=" + $s.profile + " shield=" + $s.shield.mode + " roots=" + $s.shield.roots + " issue=" + $s.issue
    "service=" + (Get-CimInstance Win32_Service -Filter "Name='0xBARRASvc'" | ForEach-Object { $_.State + ' ' + $_.StartMode + ' ' + $_.StartName })
    "setup folders left behind=" + (Get-ChildItem "$env:ProgramData" -Directory -Filter '0xBARRA-setup-*' -ErrorAction SilentlyContinue | Measure-Object).Count
} else { "not installed" }

