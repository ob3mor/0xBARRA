param([string]$UrlHex, [string]$Name = 'invoice.pdf.html')
# Lab: a real browser download. Microsoft Edge, started in the console session of the signed-in domain
# administrator, downloads an inert text file with a deceptive name from the lab's own storage over HTTPS.
# The browser, not the test, writes the Mark of the Web. Runs as SYSTEM through the Azure run command.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles '0xBARRA'
$cli = Join-Path $root 'cli\0xBARRA.exe'
$script:failed = 0
$ctx = @{}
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
function Get-Receipts { @(& $cli quarantine list | Out-String | ConvertFrom-Json) | ForEach-Object { $_ } }
$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
"=== 0xBARRA Azure lab, a real browser download, " + [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + "Z ==="
"INFO | computer | " + $cs.Name + ' os=' + $os.Caption + ' build=' + $os.BuildNumber + ' 0xBARRA=' + (Get-Status).version + ' browser=Microsoft Edge ' + $(if ($edge) { (Get-Item $edge).VersionInfo.ProductVersion } else { 'not installed' })
$home1 = (Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like '*\barralab' } | Select-Object -First 1).LocalPath
$target = Join-Path $home1 ('Downloads\' + $Name)

Check 'the shield is in strict enforce and the user is signed in at the console' {
    if (-not $edge) { throw 'Microsoft Edge is not installed' }
    $null = & (Join-Path $root 'admin\Set-Settings.ps1') -Profile strict -ShieldMode enforce -ScanIntervalSeconds 4 -ConfirmChange
    $null = Wait-For 'strict/enforce' 120 { $s = Get-Status; $s.health -eq 'online' -and $s.profile -eq 'strict' -and $s.shield.mode -eq 'enforce' }
    $ctx.Session = (Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -eq 'BARRALAB\barralab' } | Select-Object -First 1).SessionId
    if ($null -eq $ctx.Session) { throw 'the domain administrator is not signed in on the console' }
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
    $ctx.Before = @(Get-Receipts | Where-Object { $_.originalPath -eq $target }).Count
    'strict/enforce; BARRALAB\barralab in session ' + $ctx.Session
}
Check 'Edge downloads the deceptive file into Downloads, and the shield takes it with the browser''s Mark of the Web' {
    if ($null -eq $ctx.Session) { throw 'no console session' }
    $url = -join ($(for ($i = 0; $i -lt $UrlHex.Length; $i += 2) { [char][Convert]::ToInt32($UrlHex.Substring($i, 2), 16) }))
    Get-Process msedge -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -eq 'BARRALAB\barralab' } | Stop-Process -Force -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute $edge -Argument ('--no-first-run --no-default-browser-check "' + $url + '"')
    $principal = New-ScheduledTaskPrincipal -UserId 'BARRALAB\barralab' -LogonType Interactive -RunLevel Limited
    $null = Register-ScheduledTask -TaskName 'BarraLabBrowser' -Action $action -Principal $principal -Force
    Start-ScheduledTask -TaskName 'BarraLabBrowser'
    try {
        $after = Wait-For 'a held receipt for the downloaded file' 180 { @(Get-Receipts | Where-Object { $_.originalPath -eq $target -and $_.state -eq 'held' }).Count -gt $ctx.Before }
    } catch {
        $there = @(Get-ChildItem (Join-Path $home1 'Downloads') -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + '(' + $_.Length + ')' }) -join ', '
        throw ($_.Exception.Message + '; Downloads holds [' + $there + ']; Edge running=' + [bool](Get-Process msedge -ErrorAction SilentlyContinue))
    } finally {
        # The task definition holds the address. It is removed at once; the browser window stays for the picture.
        Unregister-ScheduledTask -TaskName 'BarraLabBrowser' -Confirm:$false -ErrorAction SilentlyContinue
    }
    $receipt = Get-Receipts | Where-Object { $_.originalPath -eq $target -and $_.state -eq 'held' } | Sort-Object quarantinedAt | Select-Object -Last 1
    if ([string]$receipt.zoneId -ne '3') { throw ('held, but the receipt''s zone is [' + $receipt.zoneId + '], not 3') }
    if (Test-Path -LiteralPath $target) { throw 'the downloaded file is still in Downloads' }
    $ctx.Id = [string]$receipt.id
    'Edge, started with the address and nothing else, saved ' + $Name + ' to Downloads over HTTPS; held ' + $after + ' s after Edge was started, receipt ' + $ctx.Id.Substring(0, 8) + ' zone=' + $receipt.zoneId + ' (Internet, written by the browser) findings=[' + (@($receipt.findings) -join '; ') + ']'
}
Check 'the journal has the quarantine entry for the download' {
    if (-not $ctx.Id) { throw 'nothing was held' }
    $entry = @(& $cli shield log --last 50 | Out-String | ConvertFrom-Json) | ForEach-Object { $_ } | Where-Object { $_.path -eq $target -and $_.action -eq 'quarantine' } | Select-Object -Last 1
    if (-not $entry) { throw 'no quarantine entry' }
    'at=' + $entry.at + ' level=' + $entry.level + ' score=' + $entry.score
}
"=== DONE browser download, failed=$($script:failed) ==="
