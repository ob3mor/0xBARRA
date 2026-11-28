# Shared helpers for the elevated administration scripts. Dot-source it.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Safety.psm1') -Force

function Get-BarraRoot {
    Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) '0xBARRA'
}

# Every script that changes the computer needs an elevated 64-bit Windows PowerShell on a supported
# Windows: Windows 10 1809 or later, Windows 11, or Windows Server 2019 or later (build 17763 and up).
function Assert-BarraAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this from an elevated PowerShell (Run as administrator).'
    }
    if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
    if ([Environment]::OSVersion.Version.Build -lt 17763) {
        throw 'Windows 10 version 1809, Windows 11 or Windows Server 2019 or later is required.'
    }
}

# The administrator check plus an explicit yes. $Confirmation is a [bool], not a [switch]: callers pass it by
# position, and PowerShell never binds a switch parameter by position.
function Confirm-BarraChange([bool]$Confirmation) {
    Assert-BarraAdministrator
    if (-not $Confirmation) { throw 'This changes the computer. Read what it does, then add -ConfirmChange.' }
}

# Domain Group Policy, Entra ID or MDM can overwrite local policy at the next refresh, and a local change can
# surprise whoever manages the computer. So a managed computer is refused unless the caller says it is intended.
function Assert-BarraStandalone([bool]$AllowManaged) {
    $reasons = @()
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { $reasons += 'joined to a domain' }
    $dsreg = Join-Path ([Environment]::SystemDirectory) 'dsregcmd.exe'
    if (Test-Path -LiteralPath $dsreg) {
        $registration = & $dsreg /status | Out-String
        if ($registration -match '(?m)^\s*AzureAdJoined\s*:\s*YES\s*$') { $reasons += 'joined to Entra ID' }
        if ($registration -match '(?m)^\s*WorkplaceJoined\s*:\s*YES\s*$') { $reasons += 'workplace registered' }
    }
    if (Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts' -ErrorAction SilentlyContinue) { $reasons += 'enrolled in MDM' }
    if ($reasons.Count -eq 0) { return }
    $what = $reasons -join ', '
    if (-not $AllowManaged) {
        throw "This computer is $what. Central policy may override or conflict with local policy. Nothing was changed. Add -AllowManaged if this is intended."
    }
    Write-Warning "This computer is $what. Central policy may override these local settings at its next refresh."
}

# The notification agent is a per-user tray program. Windows starts it at sign-in from the machine-wide Run
# key, which only administrators can write, with the rights of the user who signs in.
function Get-BarraNotifyPath {
    Join-Path (Get-BarraRoot) 'cli\0xBARRA-notify.exe'
}

function Set-BarraNotifications([bool]$Enabled) {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    if ($Enabled) {
        $exe = Get-BarraNotifyPath
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'The notification agent is not installed.' }
        Set-ItemProperty -LiteralPath $key -Name '0xBARRA Notify' -Value ('"{0}"' -f $exe) -Type String
    } elseif (Get-ItemProperty -LiteralPath $key -Name '0xBARRA Notify' -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -LiteralPath $key -Name '0xBARRA Notify'
    }
}

function Test-BarraNotifications {
    [bool](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name '0xBARRA Notify' -ErrorAction SilentlyContinue)
}

function Get-BarraNotifyAgents {
    $exe = Get-BarraNotifyPath
    @(Get-CimInstance Win32_Process -Filter "Name = '0xBARRA-notify.exe'" | Where-Object { $_.ExecutablePath -eq $exe })
}

# Starts the agent now for whoever is signed in, so the tray icon does not wait for the next sign-in. The
# caller is elevated, or is SYSTEM when a deployment tool installs, and the agent must never inherit that.
# So Windows starts it: a one-off scheduled task for the Users group runs in the signed-in user's session
# with that user's limited token. Returns $true when an agent is running afterwards. With nobody signed in
# nothing starts, and the Run key covers the next sign-in.
function Start-BarraNotifyAgents {
    $task = '0xBARRA Notify start'
    try {
        $action = New-ScheduledTaskAction -Execute (Get-BarraNotifyPath)
        $principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
        # The defaults would refuse to start on battery power, stop the agent after three days, and run it
        # at background priority for as long as it lives.
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -Priority 4
        $null = Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings -Force
        # Started even when an agent already runs somewhere: another user may be signed in without one, and
        # a second copy in the same session leaves at once. @(...) because an empty result has no Count.
        Start-ScheduledTask -TaskName $task
        for ($i = 0; $i -lt 20; $i++) {
            if (@(Get-BarraNotifyAgents).Count -gt 0) { return $true }
            Start-Sleep -Milliseconds 500
        }
        return $false
    } catch {
        return $false
    } finally {
        # Removing the task leaves the program it started running.
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    }
}

# Ends the agents running from the installed path, in every signed-in session. Returns how many were ended.
function Stop-BarraNotifyAgents {
    $stopped = 0
    foreach ($process in Get-BarraNotifyAgents) {
        Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue
        $stopped++
    }
    $stopped
}

function Write-BarraAtomic([string]$Path, [byte[]]$Bytes) {
    $temporary = "$Path.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllBytes($temporary, $Bytes)
        if ([IO.File]::Exists($Path)) {
            # PowerShell turns $null into an empty string for a .NET string parameter, and File.Replace rejects
            # an empty backup path. NullString passes a real null, meaning "keep no backup".
            [IO.File]::Replace($temporary, $Path, [NullString]::Value)
        } else {
            [IO.File]::Move($temporary, $Path)
        }
    } finally {
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

# One administrative change at a time. The service takes the same lock before it removes expired rules.
function Open-BarraLock([string]$State) {
    [IO.File]::Open((Join-Path $State 'admin.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
}

function Get-BarraInput([string]$Path, [int]$Limit) {
    $inputFile = Get-Item -LiteralPath $Path
    if ($inputFile -isnot [IO.FileInfo]) { throw 'Expected an input file.' }
    $stream = [IO.File]::Open($inputFile.FullName, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -lt 1 -or $stream.Length -gt $Limit) { throw 'Invalid input size.' }
        $bytes = New-Object byte[] ([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($read -eq 0) { throw 'Unexpected end of input.' }
            $offset += $read
        }
        if ($stream.ReadByte() -ne -1) { throw 'Input changed during reading.' }
        return ,$bytes
    } finally {
        $stream.Dispose()
    }
}

function Get-BarraIntelDirectory([string]$State) {
    $pointer = Join-Path $State 'intel-current'
    if (-not (Test-Path -LiteralPath $pointer)) { return }
    $guid = [Guid]::Empty
    if (-not [Guid]::TryParseExact([IO.File]::ReadAllText($pointer), 'D', [ref]$guid) -or $guid -eq [Guid]::Empty) {
        throw 'Invalid intelligence package pointer.'
    }
    Join-Path (Join-Path $State 'intel') ($guid.ToString('D'))
}
