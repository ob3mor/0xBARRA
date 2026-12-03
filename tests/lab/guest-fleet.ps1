param([string]$Password, [string]$Target = 'BARRA-M1')
# Runs as SYSTEM on one lab computer and asks ANOTHER computer of the same domain over PowerShell remoting,
# with a domain administrator's credential, the way Fleet.ps1 -Credential is meant to be used.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles '0xBARRA'
$fleet = Join-Path $root 'admin\Fleet.ps1'
$cli = Join-Path $root 'cli\0xBARRA.exe'
$cred = New-Object pscredential('BARRALAB\barralab', (ConvertTo-SecureString $Password -AsPlainText -Force))
$script:failed = 0
function Check([string]$Name, [scriptblock]$Body) {
    try { $detail = [string](@(& $Body) | Select-Object -Last 1); "PASS | $Name | $detail" }
    catch { $script:failed++; "FAIL | $Name | " + (([string]$_.Exception.Message) -replace '\s+', ' ') + ' [line ' + $_.InvocationInfo.ScriptLineNumber + ']' }
}
$cs = Get-CimInstance Win32_ComputerSystem
"=== 0xBARRA Azure lab, Fleet.ps1 between two computers, " + [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + "Z ==="
"INFO | from | " + $cs.Name + '.' + $cs.Domain + ' (' + (Get-CimInstance Win32_OperatingSystem).Caption + ') to ' + $Target + ', as ' + [Security.Principal.WindowsIdentity]::GetCurrent().Name + ' with the credential of a domain administrator'
"INFO | Fleet.ps1 | installed 0xBARRA here=" + ((& $cli status --json | Out-String | ConvertFrom-Json).version) + ' sha256=' + (Get-FileHash -LiteralPath $fleet -Algorithm SHA256).Hash
$ctx = @{}
$remote = { param($Block, $Arguments) Invoke-Command -ComputerName $Target -Credential $cred -ScriptBlock $Block -ArgumentList $Arguments }

Check 'remoting to the other computer works and it is a different computer' {
    $there = Invoke-Command -ComputerName $Target -Credential $cred -ScriptBlock { $env:COMPUTERNAME + '|' + (Get-CimInstance Win32_OperatingSystem).Caption + '|' + (Get-Content "$env:ProgramFiles\0xBARRA\state\status.json" -Raw | ConvertFrom-Json).version }
    if (($there -split '\|')[0] -eq $env:COMPUTERNAME) { throw 'the target is this computer' }
    $ctx.ThereVersion = ($there -split '\|')[2]
    [string]$there
}
Check 'the other computer is put in strict enforce with one watch folder, by its own Set-Settings.ps1' {
    Invoke-Command -ComputerName $Target -Credential $cred -ScriptBlock {
        $root = "$env:ProgramFiles\0xBARRA"; $watch = 'C:\BarraLab\uploads'
        if (-not (Test-Path $watch)) { $null = New-Item -ItemType Directory -Path $watch -Force }
        $null = & "$root\admin\Set-Settings.ps1" -Profile strict -ShieldMode enforce -ScanIntervalSeconds 4 -WatchFolder $watch -LeaveRunning -ConfirmChange
        for ($i = 0; $i -lt 240; $i++) {
            $s = Get-Content "$root\state\status.json" -Raw | ConvertFrom-Json   # the status pipe is refused to a network logon
            if ($s.profile -eq 'strict' -and $s.shield.mode -eq 'enforce') { return 'strict/enforce after_s=' + ($i / 2) + ' watch=' + $watch }
            Start-Sleep -Milliseconds 500
        }
        throw 'the other computer did not reach strict/enforce'
    }
}
Check 'Status: one row for the other computer, matching what it says itself' {
    $rows = @(& $fleet -ComputerName $Target -Credential $cred -PassThru)
    if ($rows.Count -ne 1) { throw ('rows=' + $rows.Count) }
    $row = $rows[0]
    if ([string]$row.Computer -ne $Target) { throw ('Computer=' + $row.Computer + ' Health=' + $row.Health + ' Issue=' + $row.Issue) }
    if ([string]$row.Health -ne 'online') { throw ('Health=' + $row.Health + ' Issue=' + $row.Issue) }
    if ([string]$row.Version -ne $ctx.ThereVersion) { throw ('Version=' + $row.Version + ' but the computer says ' + $ctx.ThereVersion) }
    'computer=' + $row.Computer + ' health=' + $row.Health + ' shield=' + $row.Shield + ' profile=' + $row.Profile + ' held=' + $row.Held + ' version=' + $row.Version
}
Check '-ListPath: both computers in one table, this one asked directly and the other over remoting' {
    $list = Join-Path $env:TEMP 'barra-fleet-list.txt'
    [IO.File]::WriteAllLines($list, [string[]]@('# lab computers', $env:COMPUTERNAME, '', $Target))
    $rows = @(& $fleet -ListPath $list -Credential $cred -PassThru)
    Remove-Item $list -Force
    $names = @($rows | ForEach-Object { [string]$_.Computer }) | Sort-Object
    if ($rows.Count -ne 2 -or ($names -join ',') -ne ((@($env:COMPUTERNAME, $Target) | Sort-Object) -join ',')) { throw ('rows=' + $rows.Count + ' names=' + ($names -join ',')) }
    if (@($rows | Where-Object { $_.Health -ne 'online' }).Count -gt 0) { throw ('not all online: ' + (($rows | ForEach-Object { $_.Computer + '=' + $_.Health }) -join ' ')) }
    ($rows | ForEach-Object { $_.Computer + '=' + $_.Health + '/' + $_.Shield + '/' + $_.Profile }) -join ' '
}
Check 'Settings: changes the other computer and keeps its watch folder' {
    $before = Invoke-Command -ComputerName $Target -Credential $cred -ScriptBlock { Get-Content "$env:ProgramFiles\0xBARRA\state\settings.json" -Raw } | ConvertFrom-Json
    $keep = (@($before.watchFolders | Where-Object { $_ }) -join '|')
    $refused = $false
    try { $null = & $fleet -ComputerName $Target -Credential $cred -Action Settings -Profile balanced -ShieldMode enforce -PassThru } catch { $refused = $true }
    if (-not $refused) { throw 'Settings ran without -ConfirmChange' }
    $rows = @(& $fleet -ComputerName $Target -Credential $cred -Action Settings -Profile balanced -ShieldMode enforce -ConfirmChange -PassThru)
    if ($rows.Count -ne 1 -or [string]$rows[0].Health -notin 'changed', 'written, not in force yet') { throw ('row: ' + $rows[0].Health + ' ' + $rows[0].Issue) }
    $after = Invoke-Command -ComputerName $Target -Credential $cred -ScriptBlock { Get-Content "$env:ProgramFiles\0xBARRA\state\settings.json" -Raw } | ConvertFrom-Json
    $now = (@($after.watchFolders | Where-Object { $_ }) -join '|')
    if ([string]$after.profile -ne 'balanced' -or [string]$after.shieldMode -ne 'enforce' -or $now -ne $keep -or [string]$after.scanIntervalSeconds -ne [string]$before.scanIntervalSeconds -or $after.stopRunning -ne $before.stopRunning) {
        throw ('now ' + $after.profile + '/' + $after.shieldMode + ' interval=' + $after.scanIntervalSeconds + ' stopRunning=' + $after.stopRunning + ' folders=' + $now)
    }
    $back = @(& $fleet -ComputerName $Target -Credential $cred -Action Settings -Profile strict -ShieldMode enforce -ConfirmChange -PassThru)
    'without -ConfirmChange refused; ' + $before.profile + ' -> balanced row=' + $rows[0].Health + ', watch folder [' + $keep + '], interval and stopping kept; put back to strict row=' + $back[0].Health
}
Check 'Quarantine, Journal and Restore on the other computer' {
    $tag = [Guid]::NewGuid().ToString('N').Substring(0, 6)
    $made = Invoke-Command -ComputerName $Target -Credential $cred -ArgumentList $tag -ScriptBlock {
        param($tag)
        $folder = @((Get-Content "$env:ProgramFiles\0xBARRA\state\settings.json" -Raw | ConvertFrom-Json).watchFolders | Where-Object { $_ })[0]
        $path = Join-Path $folder "fleet-$tag.pdf.exe"
        [IO.File]::WriteAllText($path, '0xBARRA inert lab sample. Plain text, not a program. fleet ' + [Guid]::NewGuid().ToString('N'))
        for ($i = 0; $i -lt 240 -and (Test-Path -LiteralPath $path); $i++) { Start-Sleep -Milliseconds 500 }
        $path + '|' + (-not (Test-Path -LiteralPath $path))
    }
    $path = ($made -split '\|')[0]
    if (($made -split '\|')[1] -ne 'True') { throw 'the shield on the other computer did not take the sample' }
    $held = @(& $fleet -ComputerName $Target -Credential $cred -Action Quarantine -PassThru)
    $mine = @($held | Where-Object { [string]$_.File -eq $path })
    if ($mine.Count -ne 1 -or -not $mine[0].Id) { throw ('Quarantine rows=' + $held.Count + ', mine=' + $mine.Count) }
    $journal = @(& $fleet -ComputerName $Target -Credential $cred -Action Journal -Last 20 -PassThru)
    if (@($journal | Where-Object { [string]$_.File -eq $path -and [string]$_.Action -eq 'quarantine' }).Count -lt 1) { throw ('Journal rows=' + $journal.Count + ' without the quarantine') }
    $restored = @(& $fleet -ComputerName $Target -Credential $cred -Action Restore -Id ([guid]$mine[0].Id) -ConfirmChange -PassThru)
    if ($restored.Count -ne 1 -or [string]$restored[0].State -ne 'restored') { throw ('Restore row: ' + $restored[0].State + ' ' + $restored[0].Health + ' ' + $restored[0].Issue) }
    $back = Invoke-Command -ComputerName $Target -Credential $cred -ArgumentList $path -ScriptBlock { param($p) Start-Sleep -Seconds 6; $there = Test-Path -LiteralPath $p; if ($there) { Remove-Item -LiteralPath $p -Force }; $there }
    if (-not $back) { throw 'the restored file is not on the other computer' }
    'sample taken there; Quarantine rows=' + $held.Count + ' with it; Journal rows=' + $journal.Count + ' with its quarantine; Restore state=restored and the file was back'
}
Check 'a computer that is not there is reported, not thrown' {
    $rows = @(& $fleet -ComputerName 'BARRA-NOSUCH' -Credential $cred -PassThru)
    if ($rows.Count -ne 1 -or [string]$rows[0].Health -ne 'unreachable') { throw ('rows=' + $rows.Count + ' health=' + $rows[0].Health) }
    'health=unreachable'
}
"=== DONE fleet, failed=$($script:failed) ==="
