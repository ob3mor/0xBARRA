param([string]$Version = 'v5.1.0', [string]$ExpectedHash = '', [string]$UrlHex = '')
# -UrlHex: the address of a candidate executable in the lab's own private storage, hex-encoded. Then nothing is
# downloaded from GitHub: the candidate is fetched, checked against -ExpectedHash, extracted and installed with
# its own admin\Install.ps1, which is the upgrade the operations guide describes.
# Runs as SYSTEM through the Azure run command, on a lab VM that has the previous release installed.
# Every sample is inert text with a deceptive name.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$root = Join-Path $env:ProgramFiles '0xBARRA'
$cli = Join-Path $root 'cli\0xBARRA.exe'
$state = Join-Path $root 'state'
$watch = 'C:\BarraLab\uploads'
$script:failed = 0
function Check([string]$Name, [scriptblock]$Body) {
    try { $detail = [string](@(& $Body) | Select-Object -Last 1); "PASS | $Name | $detail" }
    catch { $script:failed++; "FAIL | $Name | " + (([string]$_.Exception.Message) -replace '\s+', ' ') + ' [line ' + $_.InvocationInfo.ScriptLineNumber + ']' }
}
function Get-Status { & $cli status --json | Out-String | ConvertFrom-Json }
function Wait-For([string]$What, [int]$Seconds, [scriptblock]$Condition) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt $Seconds) { $ok = $false; try { $ok = [bool](& $Condition) } catch { }; if ($ok) { return [Math]::Round($clock.Elapsed.TotalSeconds, 1) }; Start-Sleep -Milliseconds 500 }
    throw "timed out after $Seconds s waiting for $What"
}
function New-Sample([string]$Path, [string]$Label) {
    $text = '0xBARRA inert lab sample. Plain text, not a program. ' + $Label + ' ' + [Guid]::NewGuid().ToString('N')
    [IO.File]::WriteAllText($Path, $text); $text
}
$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
"=== 0xBARRA Azure lab, upgrade over the network, " + [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + "Z ==="
"INFO | computer | " + $cs.Name + ' domain=' + $cs.Domain + ' role=' + $cs.DomainRole + ' os=' + $os.Caption + ' build=' + $os.BuildNumber + ' as=' + [Security.Principal.WindowsIdentity]::GetCurrent().Name
"INFO | new version from | " + $(if ($UrlHex) { 'a candidate executable in the lab''s own private storage, expected sha256=' + $ExpectedHash + '. Nothing is downloaded from GitHub' } else { 'the GitHub release ' + $Version })
$tag = [Guid]::NewGuid().ToString('N').Substring(0, 6)
$held = Join-Path $watch ("invoice-$tag.pdf.exe")
$ctx = @{}

Check 'the previous release is installed and set to strict enforce with its own Set-Settings.ps1' {
    $before = Get-Status
    $ctx.Old = [string]$before.version
    if (-not (Test-Path $watch)) { $null = New-Item -ItemType Directory -Path $watch -Force }
    $null = & (Join-Path $root 'admin\Set-Settings.ps1') -Profile strict -ShieldMode enforce -ScanIntervalSeconds 4 -WatchFolder $watch -LeaveRunning -ConfirmChange
    $after = Wait-For 'strict/enforce' 120 { $s = Get-Status; $s.profile -eq 'strict' -and $s.shield.mode -eq 'enforce' }
    'version=' + $ctx.Old + ' strict/enforce after_s=' + $after
}
Check 'the previous release quarantines a deceptive file in the watch folder' {
    $ctx.HeldText = New-Sample $held 'held before the upgrade'
    $gone = Wait-For 'the sample to be taken' 120 { -not (Test-Path -LiteralPath $held) }
    $receipt = @(& $cli quarantine list | Out-String | ConvertFrom-Json) | ForEach-Object { $_ } | Where-Object { $_.originalPath -eq $held -and $_.state -eq 'held' }
    if (-not $receipt) { throw 'no held receipt' }
    $ctx.HeldId = [string]$receipt.id
    'gone_after_s=' + $gone + ' receipt=' + $ctx.HeldId.Substring(0, 8)
}
if ($UrlHex) {
Check 'upgrade as the guide says: the installed Remove.ps1, then the candidate executable, extracted, and its Install.ps1' {
    if (-not $ExpectedHash) { throw 'no expected hash was given' }
    $url = -join ($(for ($i = 0; $i -lt $UrlHex.Length; $i += 2) { [char][Convert]::ToInt32($UrlHex.Substring($i, 2), 16) }))
    $folder = 'C:\BarraLab\candidate'; if (Test-Path $folder) { Remove-Item $folder -Recurse -Force }
    $null = New-Item -ItemType Directory -Path $folder -Force
    $exe = Join-Path $folder '0xBARRA.exe'
    $ProgressPreference = 'SilentlyContinue'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Invoke-WebRequest -Uri $url -OutFile $exe -UseBasicParsing
    $fetched = [int]$clock.Elapsed.TotalSeconds
    $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    if ($hash -ne $ExpectedHash.ToUpperInvariant()) { throw ('fetched ' + $hash + ', not ' + $ExpectedHash + '. Nothing was installed.') }
    $null = & (Join-Path $root 'admin\Remove.ps1') -ConfirmChange
    $null = Wait-For 'the old service to go' 120 { -not (Get-CimInstance Win32_Service -Filter "Name='0xBARRASvc'") }
    if (-not (Test-Path (Join-Path $state 'settings.json'))) { throw 'Remove.ps1 did not keep settings.json' }
    $bundle = 'C:\BarraNew'; if (Test-Path $bundle) { Remove-Item $bundle -Recurse -Force }
    $clock.Restart()
    $null = & $exe --extract $bundle
    if ($LASTEXITCODE -ne 0) { throw "--extract exited $LASTEXITCODE" }
    $said = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $bundle 'admin\Install.ps1') -ConfirmChange 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw ('Install.ps1 exited ' + $LASTEXITCODE + ': ' + ($said -replace '\s+', ' ').Substring(0, [Math]::Min(300, $said.Length))) }
    $seconds = [int]$clock.Elapsed.TotalSeconds
    $null = Wait-For 'status online' 180 { $s = Get-Status; $s.health -eq 'online' -and $s.shield.mode -ne 'starting' }
    $now = Get-Status
    if ([string]$now.version -eq $ctx.Old) { throw ('still version ' + $now.version) }
    $ctx.New = [string]$now.version
    'version ' + $ctx.Old + ' -> ' + $now.version + '; candidate fetched from the lab storage in ' + $fetched + ' s, sha256=' + $hash + ' as expected; extracted and installed in ' + $seconds + ' s'
}
} else {
Check 'upgrade as the guide says: the installed Remove.ps1, then the one-line installer from GitHub' {
    $null = & (Join-Path $root 'admin\Remove.ps1') -ConfirmChange
    $null = Wait-For 'the old service to go' 120 { -not (Get-CimInstance Win32_Service -Filter "Name='0xBARRASvc'") }
    if (-not (Test-Path (Join-Path $state 'settings.json'))) { throw 'Remove.ps1 did not keep settings.json' }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $said = & ([scriptblock]::Create((Invoke-RestMethod 'https://github.com/ob3mor/0xBARRA/releases/latest/download/setup.ps1'))) -Version $Version -ConfirmChange *>&1 | Out-String
    $seconds = [int]$clock.Elapsed.TotalSeconds
    $hash = [regex]::Match($said, 'SHA-256 checked: ([0-9A-F]{64})').Groups[1].Value
    if (-not $hash) { throw ('the installer did not say the hash was checked: ' + ($said -replace '\s+', ' ').Substring(0, [Math]::Min(300, $said.Length))) }
    if ($ExpectedHash -and $hash -ne $ExpectedHash.ToUpperInvariant()) { throw ('downloaded ' + $hash + ', not the released ' + $ExpectedHash) }
    $installed = (Get-FileHash -LiteralPath $cli -Algorithm SHA256).Hash
    $null = Wait-For 'status online' 180 { $s = Get-Status; $s.health -eq 'online' -and $s.shield.mode -ne 'starting' }
    $now = Get-Status
    if ([string]$now.version -eq $ctx.Old) { throw ('still version ' + $now.version) }
    $ctx.New = [string]$now.version
    'version ' + $ctx.Old + ' -> ' + $now.version + ' in ' + $seconds + ' s, downloaded ' + $Version + ', sha256=' + $hash
}
}
Check 'the upgrade kept the settings, the held file and the journal' {
    $null = Wait-For 'strict/enforce after the upgrade' 180 { $s = Get-Status; $s.profile -eq 'strict' -and $s.shield.mode -eq 'enforce' }
    $kept = Get-Content (Join-Path $state 'settings.json') -Raw | ConvertFrom-Json
    $folders = @($kept.watchFolders | Where-Object { $_ })
    if ([string]$kept.scanIntervalSeconds -ne '4' -or $kept.stopRunning -ne $false -or ($folders -join '|') -ne $watch) { throw ('settings.json holds interval=' + $kept.scanIntervalSeconds + ' stopRunning=' + $kept.stopRunning + ' folders=' + ($folders -join '|')) }
    $receipt = @(& $cli quarantine list | Out-String | ConvertFrom-Json) | ForEach-Object { $_ } | Where-Object { [string]$_.id -eq $ctx.HeldId -and $_.state -eq 'held' }
    if (-not $receipt) { throw 'the file held before the upgrade is not listed as held' }
    $entry = @(& $cli shield log --last 200 | Out-String | ConvertFrom-Json) | ForEach-Object { $_ } | Where-Object { $_.path -eq $held -and $_.action -eq 'quarantine' }
    if (-not $entry) { throw 'the journal entry from before the upgrade is gone' }
    'strict/enforce, interval 4, watch folder and stopping off kept; held receipt and journal entry readable'
}
Check 'the new service protects the kept watch folder, and restores the file the old one held' {
    $fresh = Join-Path $watch ("report-$tag.pdf.exe")
    $null = New-Sample $fresh 'after the upgrade'
    $gone = Wait-For 'the new sample to be taken' 120 { -not (Test-Path -LiteralPath $fresh) }
    $null = & $cli quarantine restore --id $ctx.HeldId
    if ($LASTEXITCODE -ne 0) { throw "restore exited $LASTEXITCODE" }
    if (-not (Test-Path -LiteralPath $held) -or [IO.File]::ReadAllText($held) -cne $ctx.HeldText) { throw 'the held file did not come back with its content' }
    Start-Sleep -Seconds 6
    if (-not (Test-Path -LiteralPath $held)) { throw 'the shield took the restored file again' }
    Remove-Item -LiteralPath $held -Force
    'new sample gone_after_s=' + $gone + '; old held file restored intact and left alone'
}
"=== DONE upgrade, failed=$($script:failed) ==="
