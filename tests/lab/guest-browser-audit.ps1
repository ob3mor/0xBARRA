param([string]$UrlHex, [string]$Name = 'holiday.jpg')
# Lab: does the shield see the Mark of the Web that a real browser writes? The shield is put in audit, so
# the file stays where the browser saved it. Microsoft Edge downloads a file with a picture name that has a
# program header and no code. Afterwards the file's own zone and what the journal recorded are compared.
# Runs as SYSTEM through the Azure run command; Edge runs in the console session of the signed-in user.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles '0xBARRA'
$cli = Join-Path $root 'cli\0xBARRA.exe'
$set = Join-Path $root 'admin\Set-Settings.ps1'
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
function Get-Entries([string]$Path) { @(& $cli shield log --last 200 | Out-String | ConvertFrom-Json) | ForEach-Object { $_ } | Where-Object { $_.path -eq $Path } }
function Get-Zone([string]$Path) { $m = [regex]::Match(((Get-Content -LiteralPath $Path -Stream Zone.Identifier -ErrorAction SilentlyContinue) -join ' '), 'ZoneId=(\d)'); if ($m.Success) { $m.Groups[1].Value } else { 'none' } }
function Describe($Entries) { (@($Entries | ForEach-Object { $_.action + '[' + (@($_.findings) -join ',') + ' score=' + $_.score + ']' }) -join ' ') }
$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
"=== 0xBARRA Azure lab, a browser download in audit, " + [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + "Z ==="
"INFO | computer | " + $cs.Name + ' os=' + $os.Caption + ' build=' + $os.BuildNumber + ' 0xBARRA=' + (Get-Status).version + ' browser=Microsoft Edge ' + (Get-Item $edge).VersionInfo.ProductVersion
$home1 = (Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like '*\barralab' } | Select-Object -First 1).LocalPath
$target = Join-Path $home1 ('Downloads\' + $Name)
try {
    $null = & $set -Profile strict -ShieldMode audit -ScanIntervalSeconds 4 -ConfirmChange
    $null = Wait-For 'strict/audit' 120 { $s = Get-Status; $s.profile -eq 'strict' -and $s.shield.mode -eq 'audit' }
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
    Check 'Edge saves the file, and the journal and the file''s zone are read' {
        $url = -join ($(for ($i = 0; $i -lt $UrlHex.Length; $i += 2) { [char][Convert]::ToInt32($UrlHex.Substring($i, 2), 16) }))
        Get-Process msedge -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -eq 'BARRALAB\barralab' } | Stop-Process -Force -ErrorAction SilentlyContinue
        $action = New-ScheduledTaskAction -Execute $edge -Argument ('--no-first-run --no-default-browser-check "' + $url + '"')
        $principal = New-ScheduledTaskPrincipal -UserId 'BARRALAB\barralab' -LogonType Interactive -RunLevel Limited
        $null = Register-ScheduledTask -TaskName 'BarraLabBrowser' -Action $action -Principal $principal -Force
        Start-ScheduledTask -TaskName 'BarraLabBrowser'
        try { $saved = Wait-For 'the file in Downloads' 120 { Test-Path -LiteralPath $target } }
        finally { Unregister-ScheduledTask -TaskName 'BarraLabBrowser' -Confirm:$false -ErrorAction SilentlyContinue }
        $first = 'none within 45'; try { $first = Wait-For 'a journal entry for it' 45 { @(Get-Entries $target).Count -gt 0 } } catch { }
        $early = Describe (Get-Entries $target); $zoneEarly = Get-Zone $target
        Start-Sleep -Seconds 30
        $late = Describe (Get-Entries $target); $zoneLate = Get-Zone $target
        'saved by Edge after ' + $saved + ' s; first journal entry ' + $first + ' s later: [' + $early + '], file zone then=' + $zoneEarly + '. 30 s later: journal [' + $late + '], file zone=' + $zoneLate
    }
    Check 'the same file inspected again now that the browser has finished with it' {
        if (-not (Test-Path -LiteralPath $target)) { throw 'no file' }
        $scan = & $cli scan $target --json | Out-String
        $text = ($scan -replace '\s+', ' ')
        'file zone=' + (Get-Zone $target) + '; 0xBARRA scan says: ' + $text.Substring(0, [Math]::Min(420, $text.Length))
    }
} finally {
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
    $null = & $set -Profile strict -ShieldMode enforce -ConfirmChange
}
"=== DONE browser audit, failed=$($script:failed) ==="
