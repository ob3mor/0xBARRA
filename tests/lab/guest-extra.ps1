param([string]$Part = 'A')
# Lab: on an installed 0xBARRA 5.1.0, the changes after 5.0.0 that had unit tests only. Runs as SYSTEM through
# the Azure run command on the member server, where the domain administrator barralab has a profile.
# Every sample is inert: plain text with a deceptive name, a header with no code, or a copy of a Windows tool.
#   A  header beyond 4 KB, a folder named like a work OneDrive, a system folder in settings.json
#   B  one user's share of 250, journaled once, retried when room is made
#   C  the whole store of 1000
#   D  a large deceptive file that is running, and programs a standard user started
#   Z  lab clean-up: deletes every held item
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles '0xBARRA'
$cli = Join-Path $root 'cli\0xBARRA.exe'
$set = Join-Path $root 'admin\Set-Settings.ps1'
$settingsPath = Join-Path $root 'state\settings.json'
$lab = 'C:\BarraLab'; $watch = Join-Path $lab 'uploads'; $stage = Join-Path $lab 'stage'
foreach ($folder in $watch, $stage) { if (-not (Test-Path $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force } }
$script:failed = 0
$ctx = @{}
$tag = [Guid]::NewGuid().ToString('N').Substring(0, 6)
$utf8 = New-Object Text.UTF8Encoding($false)
function Check([string]$Name, [scriptblock]$Body) {
    try { $detail = [string](@(& $Body) | Select-Object -Last 1); "PASS | $Name | $detail" }
    catch { $script:failed++; "FAIL | $Name | " + (([string]$_.Exception.Message) -replace '\s+', ' ') + ' [line ' + $_.InvocationInfo.ScriptLineNumber + ']' }
}
function Get-StatusText { ((& $cli status --json | Out-String) -replace '\\u0027', "'") }
function Get-Status { Get-StatusText | ConvertFrom-Json }
function Get-Issue { $m = [regex]::Match((Get-StatusText), '"([^"]*(could not be quarantined|Quarantine is full|is not watched|in use by)[^"]*)"'); if ($m.Success) { $m.Groups[1].Value } else { '' } }
function Wait-For([string]$What, [int]$Seconds, [scriptblock]$Condition, [int]$EveryMs = 500) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt $Seconds) { $ok = $false; try { $ok = [bool](& $Condition) } catch { }; if ($ok) { return [Math]::Round($clock.Elapsed.TotalSeconds, 1) }; Start-Sleep -Milliseconds $EveryMs }
    throw "timed out after $Seconds s waiting for $What"
}
function Wait-Shield([string]$Mode = 'enforce') { Wait-For "status online and $Mode" 180 { $s = Get-Status; @('online', 'degraded') -contains $s.health -and $s.shield.mode -eq $Mode } }
function Get-Held { @(& $cli quarantine list | Out-String | ConvertFrom-Json) | ForEach-Object { $_ } | Where-Object { $_.state -eq 'held' } }
function Get-Journal { @(& $cli shield log --last 1000 | Out-String | ConvertFrom-Json) | ForEach-Object { $_ } }
function Remove-Held($Receipts) { foreach ($r in @($Receipts)) { $null = & $cli quarantine delete --id ([string]$r.id) --confirm } }
function New-Sample([string]$Path, [string]$Label = '') { [IO.File]::WriteAllText($Path, '0xBARRA inert lab sample. Plain text, not a program. ' + $Label + ' ' + [Guid]::NewGuid().ToString('N')) }
function Invoke-Script([string]$File, [string[]]$Arguments) {
    $errFile = Join-Path $env:TEMP ('barra-lab-' + [Guid]::NewGuid().ToString('N') + '.err')
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $text = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $File @Arguments 2>$errFile | Out-String
    $code = $LASTEXITCODE; $ErrorActionPreference = $prev
    $err = ''; if (Test-Path -LiteralPath $errFile) { $err = [string](Get-Content -LiteralPath $errFile -Raw); Remove-Item -LiteralPath $errFile -Force }
    [pscustomobject]@{ ExitCode = $code; All = (($text + ' ' + $err) -replace '\s+', ' ').Trim() }
}
function Get-LabProfile { (Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like '*\barralab' } | Select-Object -First 1).LocalPath }

$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
"=== 0xBARRA Azure lab, installed-service checks part $Part, " + [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + "Z ==="
"INFO | computer | " + $cs.Name + ' os=' + $os.Caption + ' build=' + $os.BuildNumber + ' as=' + [Security.Principal.WindowsIdentity]::GetCurrent().Name + ' 0xBARRA=' + (Get-Status).version + ' cli sha256=' + (Get-FileHash -LiteralPath $cli -Algorithm SHA256).Hash.Substring(0, 16) + '...'

if ($Part -ne 'Z') {
Check 'settings for these checks: strict, enforce, one watch folder' {
    $null = & $set -Profile strict -ShieldMode enforce -ScanIntervalSeconds 4 -WatchFolder $watch -RunningPrograms Leave -ConfirmChange
    $after = Wait-Shield
    $old = @(Get-Held); Remove-Held $old
    $ctx.Start = @(Get-Held).Count
    'strict/enforce after_s=' + $after + ' roots=' + (Get-Status).shield.roots + '; held items left by earlier lab checks and deleted now=' + $old.Count + ', held=' + $ctx.Start
}
}

if ($Part -eq 'A') {
Check 'a program header beyond the first 4 KB, under a picture name, is recognised' {
    $bytes = New-Object byte[] (0x3000 + 0x400)
    $bytes[0] = 0x4D; $bytes[1] = 0x5A; [BitConverter]::GetBytes([int]0x3000).CopyTo($bytes, 0x3C)
    $bytes[0x3000] = 0x50; $bytes[0x3001] = 0x45
    $target = Join-Path $watch "holiday-$tag.jpg"
    [IO.File]::WriteAllBytes((Join-Path $stage "holiday-$tag.jpg"), $bytes); Move-Item (Join-Path $stage "holiday-$tag.jpg") $target
    $gone = Wait-For 'the file to be taken' 90 { -not (Test-Path -LiteralPath $target) }
    $receipt = Get-Held | Where-Object { $_.originalPath -eq $target }
    if (-not $receipt) { throw 'the file is gone but no held receipt names it' }
    $why = (@($receipt.findings) -join '; ')
    if ($why -notmatch 'masquerade|stored with a') { throw ('held, but not as a program under a document name: ' + $why) }
    $plain = New-Object byte[] (0x3000 + 0x400); $plain[0] = 0x4D; $plain[1] = 0x5A
    $control = Join-Path $watch "notes-$tag.jpg"
    [IO.File]::WriteAllBytes((Join-Path $stage "notes-$tag.jpg"), $plain); Move-Item (Join-Path $stage "notes-$tag.jpg") $control
    Start-Sleep -Seconds 16
    if (-not (Test-Path -LiteralPath $control)) { throw 'a .jpg that only begins with MZ and has no program header was taken' }
    Remove-Item -LiteralPath $control -Force; Remove-Held $receipt
    'a 13 KB .jpg whose program header is at byte 12288, with no code in it: taken after ' + $gone + ' s, finding [' + $why + ']. The same file without the header signature was left alone for 16 s'
}
Check 'a folder named like a work OneDrive in a user profile is watched' {
    $home1 = Get-LabProfile; if (-not $home1) { throw 'no barralab profile on this computer' }
    $sync = Join-Path $home1 'OneDrive - Barra Lab'; $docs = Join-Path $sync 'Documents'
    $before = (Get-Status).shield.roots
    try {
        $null = New-Item -ItemType Directory -Path $docs -Force
        Restart-Service 0xBARRASvc; $null = Wait-Shield
        $after = (Get-Status).shield.roots
        $sample = Join-Path $docs "contract-$tag.pdf.exe"; New-Sample $sample 'work OneDrive folder'
        $gone = Wait-For 'the sample to be taken' 90 { -not (Test-Path -LiteralPath $sample) }
        $receipt = Get-Held | Where-Object { $_.originalPath -eq $sample }
        if (-not $receipt) { throw 'no held receipt' }
        Remove-Held $receipt
        'roots ' + $before + ' -> ' + $after + '; a deceptive text file in <profile>\OneDrive - Barra Lab\Documents was taken after ' + $gone + ' s. This is a plain folder with that name: no OneDrive client and no account'
    } finally { if (Test-Path $sync) { Remove-Item $sync -Recurse -Force } }
}
Check 'a watch folder in settings.json that is really inside Program Files is not watched' {
    $real = Join-Path $env:ProgramFiles 'BarraLabProbe'; $short = 'C:\PROGRA~1\BarraLabProbe'
    $null = New-Item -ItemType Directory -Path $real -Force
    $orig = [IO.File]::ReadAllText($settingsPath)
    try {
        if (-not (Test-Path $short)) { throw 'this volume has no short name for Program Files' }
        Restart-Service 0xBARRASvc; $null = Wait-Shield
        $before = (Get-Status).shield.roots
        $ran = Invoke-Script $set @('-WatchFolder', $short, '-ConfirmChange')
        if ($ran.ExitCode -eq 0) { throw 'Set-Settings.ps1 accepted the short name' }
        if ([IO.File]::ReadAllText($settingsPath) -cne $orig) { throw 'the refused call changed settings.json' }
        $obj = $orig | ConvertFrom-Json
        $obj.watchFolders = @(@($obj.watchFolders | Where-Object { $_ }) + $short)
        [IO.File]::WriteAllText($settingsPath, ($obj | ConvertTo-Json -Depth 4), $utf8)
        Restart-Service 0xBARRASvc; $null = Wait-Shield
        $issue = Get-Issue; $health = (Get-Status).health
        if ($health -ne 'degraded') { throw ('health is ' + $health + ', not degraded') }
        if ($issue -notmatch 'is not watched') { throw ('the status does not say the folder is not watched: [' + $issue + ']') }
        $roots = (Get-Status).shield.roots
        if ($roots -ne $before) { throw "roots went from $before to $roots" }
        $sample = Join-Path $real "invoice-$tag.pdf.exe"; New-Sample $sample 'in Program Files'
        Start-Sleep -Seconds 20
        if (-not (Test-Path -LiteralPath $sample)) { throw 'the sample inside Program Files was taken' }
        $other = Join-Path $watch "invoice-$tag.pdf.exe"; New-Sample $other 'in the ordinary watch folder'
        $gone = Wait-For 'the ordinary watch folder to work' 90 { -not (Test-Path -LiteralPath $other) }
        Remove-Held (Get-Held | Where-Object { $_.originalPath -eq $other })
        'Set-Settings.ps1 refused the spelling C:\PROGRA~1\... (exit ' + $ran.ExitCode + '). Written into settings.json by hand: the service started, health=degraded, status says "' + $issue + '", roots stayed ' + $roots + ', a deceptive text file there was left alone for 20 s, and the ordinary watch folder still took one after ' + $gone + ' s'
    } finally {
        [IO.File]::WriteAllText($settingsPath, $orig, $utf8); Restart-Service 0xBARRASvc; $null = Wait-Shield
        Remove-Item $real -Recurse -Force
    }
}
}

if ($Part -eq 'B') {
Check 'one user''s folders fill 250 places and no more; the rest is journaled once and shown' {
    if ($ctx.Start -ne 0) { throw ('the quarantine is not empty at the start: ' + $ctx.Start) }
    $home1 = Get-LabProfile; if (-not $home1) { throw 'no barralab profile on this computer' }
    $down = Join-Path $home1 'Downloads'
    $ctx.Names = @(1..255 | ForEach-Object { Join-Path $down ('scan-{0}-{1:000}.pdf.exe' -f $tag, $_) })
    $clock = [Diagnostics.Stopwatch]::StartNew()
    foreach ($name in $ctx.Names) { New-Sample $name }
    $null = Wait-For '250 held' 900 { @($ctx.Names | Where-Object { Test-Path -LiteralPath $_ }).Count -le 5 } 2000
    $took = [int]$clock.Elapsed.TotalSeconds
    Start-Sleep -Seconds 24
    $mine = @(Get-Held | Where-Object { $_.originalPath -like (Join-Path $down "scan-$tag-*") })
    $ctx.Left = @($ctx.Names | Where-Object { Test-Path -LiteralPath $_ })
    if ($mine.Count -ne 250 -or $ctx.Left.Count -ne 5) { throw ('held=' + $mine.Count + ' left=' + $ctx.Left.Count) }
    $journal = @(Get-Journal | Where-Object { $_.action -eq 'quarantine-full' })
    $counts = @($ctx.Left | ForEach-Object { $p = $_; @($journal | Where-Object { $_.path -eq $p }).Count })
    if (@($counts | Where-Object { $_ -ne 1 }).Count -gt 0) { throw ('quarantine-full entries per waiting file: ' + ($counts -join ',')) }
    $issue = Get-Issue
    if ($issue -notmatch "5 flagged file\(s\) could not be quarantined: one user's share") { throw ('status says [' + $issue + ']') }
    $ctx.Mine = $mine
    '255 deceptive text files in one profile''s Downloads: 250 held after ' + $took + ' s, 5 left in place; 24 s and several looks later still 250 and 5, each of the 5 journaled quarantine-full exactly once; status: "' + $issue + '"'
}
Check 'another folder still has room while that user''s share is full' {
    $other = Join-Path $watch "invoice-$tag.pdf.exe"; New-Sample $other
    $gone = Wait-For 'the watch folder sample to be taken' 90 { -not (Test-Path -LiteralPath $other) }
    'a deceptive text file in the administrator''s watch folder was taken after ' + $gone + ' s; held in all=' + @(Get-Held).Count
}
Check 'when room is made, the waiting files are taken' {
    if (-not $ctx.Mine) { throw 'the share was not filled' }
    Remove-Held ($ctx.Mine | Select-Object -First 5)
    $after = Wait-For 'the five waiting files to be taken' 180 { @($ctx.Left | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 0 } 1000
    Start-Sleep -Seconds 6
    $issue = Get-Issue
    if ($issue -match 'could not be quarantined') { throw ('status still says [' + $issue + ']') }
    $taken = @(Get-Journal | Where-Object { $_.action -eq 'quarantine' -and $ctx.Left -contains $_.path }).Count
    'five held items deleted by an administrator; the five waiting files were taken ' + $after + ' s later (journal quarantine entries for them=' + $taken + '), and the status line is clear'
}
}

if ($Part -eq 'C') {
Check 'the whole store holds 1000 and no more; the rest is journaled once and shown' {
    $have = @(Get-Held).Count
    $need = 1000 - $have + 3
    $ctx.Names = @(1..$need | ForEach-Object { Join-Path $watch ('bill-{0}-{1:0000}.pdf.exe' -f $tag, $_) })
    $clock = [Diagnostics.Stopwatch]::StartNew()
    foreach ($name in $ctx.Names) { New-Sample $name }
    $null = Wait-For 'the store to fill' 1800 { @($ctx.Names | Where-Object { Test-Path -LiteralPath $_ }).Count -le 3 } 3000
    $took = [int]$clock.Elapsed.TotalSeconds
    Start-Sleep -Seconds 24
    $held = @(Get-Held).Count
    $ctx.Left = @($ctx.Names | Where-Object { Test-Path -LiteralPath $_ })
    if ($held -ne 1000 -or $ctx.Left.Count -ne 3) { throw ('held=' + $held + ' left=' + $ctx.Left.Count) }
    $journal = @(Get-Journal | Where-Object { $_.action -eq 'quarantine-full' })
    $counts = @($ctx.Left | ForEach-Object { $p = $_; @($journal | Where-Object { $_.path -eq $p }).Count })
    if (@($counts | Where-Object { $_ -ne 1 }).Count -gt 0) { throw ('quarantine-full entries per waiting file: ' + ($counts -join ',')) }
    $issue = Get-Issue
    if ($issue -notmatch 'Quarantine is full') { throw ('status says [' + $issue + ']') }
    'held before=' + $have + '; ' + $need + ' more deceptive text files in the watch folder: 1000 held after ' + $took + ' s and 3 left in place, each journaled quarantine-full exactly once; status: "' + $issue + '"'
}
Check 'when room is made in the full store, the waiting files are taken' {
    if (-not $ctx.Left) { throw 'the store was not filled' }
    Remove-Held (Get-Held | Select-Object -First 3)
    $after = Wait-For 'the three waiting files to be taken' 180 { @($ctx.Left | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 0 } 1000
    'three held items deleted; the three waiting files were taken ' + $after + ' s later; held=' + @(Get-Held).Count
}
}

if ($Part -eq 'D') {
Check 'a deceptive file over 256 MB that is already running is renamed, and the program is left running' {
    $staged = Join-Path $stage "bigtool-$tag.exe"
    Copy-Item "$env:SystemRoot\System32\PING.EXE" $staged
    $stream = [IO.File]::Open($staged, 'Open', 'Write'); $stream.SetLength(257MB); $stream.Close()
    $info = New-Object Diagnostics.ProcessStartInfo -Property @{ FileName = $staged; Arguments = '-n 900 127.0.0.1'; UseShellExecute = $false; CreateNoWindow = $true }
    $process = [Diagnostics.Process]::Start($info)
    try {
        Start-Sleep -Seconds 2
        if ($process.HasExited) { throw 'the padded copy of ping.exe did not stay running' }
        $target = Join-Path $watch "archive-$tag.pdf.exe"; $blocked = $target + '.0xBARRA-blocked'
        Move-Item -LiteralPath $staged -Destination $target
        $after = Wait-For 'the rename' 120 { (Test-Path -LiteralPath $blocked) -and -not (Test-Path -LiteralPath $target) }
        Start-Sleep -Seconds 6
        $process.Refresh(); $alive = -not $process.HasExited
        $entry = Get-Journal | Where-Object { $_.path -eq $target -and $_.action -eq 'renamed' }
        if (-not $entry) { throw 'no renamed entry in the journal' }
        if (Get-Held | Where-Object { $_.originalPath -eq $target }) { throw 'a receipt was written for a file too large to hold' }
        if (-not $alive) { throw 'the program was ended' }
        'a copy of ping.exe padded to 257 MB, running, then moved into the watch folder as archive.pdf.exe: renamed to .0xBARRA-blocked after ' + $after + ' s, journal renamed, no receipt, and the program was still running 6 s later. As documented: the name is defused, the running program is not ended'
    } finally {
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit(5000) | Out-Null }
        Get-ChildItem $watch, $stage -Filter "*$tag*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}
# A local user who is not an administrator starts copies of Windows tools from deceptive names, through a
# scheduled task. Two are started under the deceptive name at once, as in the VirtualBox acceptance. One is
# started under a plain name and renamed while it runs.
$user = 'barrastd'
$marker = Join-Path $lab "std-$tag.txt"; $marker2 = Join-Path $lab "std2-$tag.txt"; $go = Join-Path $lab "go-$tag.txt"; $scriptFile = Join-Path $lab "std-$tag.ps1"
function Remove-LabUser {
    Get-ScheduledTask -TaskName 'BarraLabStd' -ErrorAction SilentlyContinue | ForEach-Object { Stop-ScheduledTask -TaskName 'BarraLabStd' -ErrorAction SilentlyContinue; $_ | Unregister-ScheduledTask -Confirm:$false }
    Get-Process -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -like "*\$user" } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 4
    for ($i = 0; $i -lt 5; $i++) {
        $left = @(Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*\$user" })
        if ($left.Count -eq 0) { break }
        $left | Remove-CimInstance -ErrorAction SilentlyContinue; Start-Sleep -Seconds 3
    }
    Remove-LocalUser -Name $user -ErrorAction SilentlyContinue
    Remove-Item $marker, $marker2, $go, $scriptFile -Force -ErrorAction SilentlyContinue
}
try {
Check 'a standard user is set up, and the service is watching their folders with stopping on' {
    Remove-LabUser
    $chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'.ToCharArray()
    $plain = 'Lb9!' + (-join (1..24 | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] }))
    $null = New-LocalUser -Name $user -Password (ConvertTo-SecureString $plain -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires
    Add-LocalGroupMember -Group 'Users' -Member $user -ErrorAction SilentlyContinue
    # Only so that a scheduled task may start as this user. The group gives no administrator rights.
    Add-LocalGroupMember -Group 'Performance Log Users' -Member $user
    $body = @'
$d = Join-Path $env:USERPROFILE 'Downloads'; if (-not (Test-Path $d)) { $null = New-Item -ItemType Directory $d }
function Start-Copy([string]$Tool, [string]$Name, [string]$Arguments) {
    $file = Join-Path $d $Name; Copy-Item (Join-Path "$env:SystemRoot\System32" $Tool) $file
    try { [Diagnostics.Process]::Start((New-Object Diagnostics.ProcessStartInfo -Property @{ FileName = $file; Arguments = $Arguments; UseShellExecute = $false; CreateNoWindow = $true })) } catch { $null }
}
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal($me)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
[IO.File]::WriteAllText('MARKER1', ($me.Name + '|' + $admin + '|' + $d))
for ($i = 0; $i -lt 600 -and -not (Test-Path 'GO'); $i++) { Start-Sleep -Seconds 1 }
$one = Start-Copy 'PING.EXE' 'invoice-TAG.pdf.exe' '-n 900 127.0.0.1'
$two = Start-Copy 'cmd.exe' 'report-TAG.pdf.exe' '/c ping -n 900 127.0.0.1'
$child = $null
for ($i = 0; $i -lt 10 -and $two -and -not $child; $i++) { $child = (Get-CimInstance Win32_Process -Filter ("ParentProcessId=" + $two.Id) | Where-Object { $_.Name -eq 'PING.EXE' } | Select-Object -First 1).ProcessId; if (-not $child) { Start-Sleep -Milliseconds 200 } }
$three = Start-Copy 'PING.EXE' 'helper-TAG.tmp' '-n 900 127.0.0.1'
Start-Sleep -Seconds 3
Rename-Item (Join-Path $d 'helper-TAG.tmp') 'statement-TAG.pdf.exe'
[IO.File]::WriteAllText('MARKER2', ([string]$one.Id + '|' + [string]$two.Id + '|' + [string]$child + '|' + [string]$three.Id))
Start-Sleep -Seconds 900
'@
    [IO.File]::WriteAllText($scriptFile, $body.Replace('TAG', $tag).Replace('MARKER1', $marker).Replace('MARKER2', $marker2).Replace('GO', $go))
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $scriptFile + '"')
    $null = Register-ScheduledTask -TaskName 'BarraLabStd' -Action $action -User "$env:COMPUTERNAME\$user" -Password $plain -RunLevel Limited -Force
    Start-ScheduledTask -TaskName 'BarraLabStd'
    $null = Wait-For 'the standard user''s task to start' 240 { Test-Path $marker } 1000
    $ctx.Who, $isAdmin, $ctx.Down = ([IO.File]::ReadAllText($marker)).Split('|')
    if ($isAdmin -ne 'False') { throw ('the task ran as an administrator: ' + $ctx.Who) }
    # The profile was made a moment ago: the service lists the profiles again when it starts.
    $before = (Get-Status).shield.roots
    $null = & $set -RunningPrograms Stop -ConfirmChange
    Restart-Service 0xBARRASvc; $null = Wait-Shield
    if ((Get-Content $settingsPath -Raw | ConvertFrom-Json).stopRunning -ne $true) { throw 'stopRunning is not true in settings.json' }
    'user=' + $ctx.Who + ' administrator=' + $isAdmin + ' (a local account, started by a scheduled task, not signed in at the console); roots ' + $before + ' -> ' + (Get-Status).shield.roots + '; stopping on'
}
Check 'programs a standard user starts from deceptive names are ended, with the process one of them started, and quarantined' {
    if (-not $ctx.Down) { throw 'no standard user' }
    New-Item -ItemType File -Path $go -Force | Out-Null
    $null = Wait-For 'the standard user''s programs' 120 { Test-Path $marker2 } 500
    $one, $two, $child, $three = ([IO.File]::ReadAllText($marker2)).Split('|')
    $ctx.Three = $three
    $first = Join-Path $ctx.Down "invoice-$tag.pdf.exe"; $second = Join-Path $ctx.Down "report-$tag.pdf.exe"
    $after = Wait-For 'both files to be quarantined' 120 { @(Get-Held | Where-Object { $_.originalPath -eq $first -or $_.originalPath -eq $second }).Count -eq 2 -and -not (Test-Path -LiteralPath $first) -and -not (Test-Path -LiteralPath $second) } 1000
    $alive = @($one, $two, $child | Where-Object { $_ -and (Get-Process -Id $_ -ErrorAction SilentlyContinue) })
    if ($alive.Count -gt 0) { throw ('still running: ' + ($alive -join ',')) }
    $journal = @(Get-Journal | Where-Object { $_.action -eq 'terminated' })
    $ended = @($first, $second | Where-Object { $p = $_; @($journal | Where-Object { $_.path -eq $p }).Count -ge 1 })
    Remove-Held (Get-Held | Where-Object { $_.originalPath -eq $first -or $_.originalPath -eq $second })
    if (-not $one -or -not $two) { return ('the race was lost for ' + $(if (-not $one) { 'the ping copy ' }) + $(if (-not $two) { 'the cmd copy ' }) + ': the shield took the file before Windows could start it. Both files held after ' + $after + ' s; terminated entries=' + $ended.Count) }
    if ($ended.Count -ne 2) { throw ('terminated entries for ' + $ended.Count + ' of the 2 files') }
    'a copy of ping.exe and a copy of cmd.exe that had started Windows'' own ping.exe (child seen=' + [bool]$child + '): both ended, the child too, journaled terminated, and both files held ' + $after + ' s after the go'
}
Check 'OBSERVED: a program started under a plain name, whose file is then renamed to a deceptive one' {
    if (-not $ctx.Three) { throw 'the third program was not started' }
    $third = Join-Path $ctx.Down "statement-$tag.pdf.exe"
    Start-Sleep -Seconds 30
    $running = [bool](Get-Process -Id $ctx.Three -ErrorAction SilentlyContinue)
    $there = Test-Path -LiteralPath $third
    $issue = Get-Issue
    $actions = (@(Get-Journal | Where-Object { $_.path -eq $third } | ForEach-Object { $_.action }) -join ',')
    $later = 'n/a'
    if ($running) { Stop-Process -Id $ctx.Three -Force; try { $later = [string](Wait-For 'the file to be taken once the program is gone' 120 { -not (Test-Path -LiteralPath $third) } 1000) + ' s' } catch { $later = 'not within 120 s' } }
    Remove-Held (Get-Held | Where-Object { $_.originalPath -eq $third })
    '30 s after the rename: program still running=' + $running + ', file still in Downloads=' + $there + ', journal for it=[' + $actions + '], status="' + $issue + '". After the lab script ended the program itself, the file was taken after ' + $later + '. The service finds a program by the name Windows recorded when it started, so a file renamed while its program runs is not matched'
}
} finally {
    Remove-LabUser
    $null = & $set -RunningPrograms Leave -ConfirmChange
}
}

if ($Part -eq 'Z') {
Check 'lab clean-up: every held item deleted' {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $all = @(Get-Held); Remove-Held $all
    Get-ChildItem $watch -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    'deleted=' + $all.Count + ' in ' + [int]$clock.Elapsed.TotalSeconds + ' s; held now=' + @(Get-Held).Count
}
}
"=== DONE extra part $Part, failed=$($script:failed) ==="
