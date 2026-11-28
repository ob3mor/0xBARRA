[CmdletBinding()]
param(
    [switch]$ConfirmChange,
    # The tray icon and quarantine notifications for each user who signs in. Auto turns them on for a PC and
    # leaves them off on Windows Server, where many users may share one computer.
    [ValidateSet('Auto','On','Off')][string]$Notifications = 'Auto'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Confirm-BarraChange $ConfirmChange

$root = Get-BarraRoot
$bundle = Split-Path -Parent $PSScriptRoot
if (Get-Service -Name 0xBARRASvc -ErrorAction SilentlyContinue) {
    throw 'The 0xBARRA service is already installed. To repair or upgrade, run Uninstall.cmd or Remove.ps1 first. It keeps the settings and quarantined files, and this installer then reuses them.'
}
# After an uninstall the folder is still there, with the settings, the quarantine and the hardening baseline.
# A new install keeps that state and replaces only the programs and scripts. Run from the installed folder
# itself, it re-registers what is already there.
$reuse = Test-Path -LiteralPath $root
$inPlace = [string]::Equals($bundle.TrimEnd('\'), $root, [StringComparison]::OrdinalIgnoreCase)
if ($reuse -and ((Get-Item -LiteralPath $root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "$root is a link, not a folder. Nothing was installed."
}
foreach ($path in 'service\Barra.Service.exe','cli\0xBARRA.exe','cli\0xBARRA-notify.exe','admin\settings.json') {
    if (-not (Test-Path -LiteralPath (Join-Path $bundle $path) -PathType Leaf)) {
        throw 'Run install from the trusted published bundle.'
    }
}

# These files are about to run as an administrator and as SYSTEM. If another account may change them, that
# account decides what runs. "0xBARRA.exe --extract" makes a folder only its creator and administrators can
# write. A folder made by hand directly under C:\ lets every signed-in user write, and is refused here.
# SYSTEM, Administrators, TrustedInstaller and whoever runs this. CREATOR OWNER (S-1-3-0) is on every folder
# under Program Files: it grants rights only to whoever was already allowed to create the file.
$trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','S-1-3-0',
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
# Each administrator of this computer counts too: one of them may have extracted the bundle that a
# deployment tool now installs as SYSTEM. Get-LocalGroupMember fails on a group with an orphaned or cloud
# member, so the directory interface is the second try. If neither answers, only the fixed identities count.
try {
    $trusted += @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.SID.Value })
} catch {
    try {
        $groupName = ([Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
        foreach ($member in @(([ADSI]"WinNT://./$groupName,group").Invoke('Members'))) {
            $bytes = $member.GetType().InvokeMember('objectSid', 'GetProperty', $null, $member, $null)
            $trusted += [Security.Principal.SecurityIdentifier]::new([byte[]]$bytes, 0).Value
        }
    } catch { }
}
# Write, append, delete, change permissions, take ownership, and the generic write and all rights.
$writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000
foreach ($item in @(Get-Item -LiteralPath $bundle) + @(Get-ChildItem -LiteralPath $bundle -Recurse -Force)) {
    $acl = $item.GetAccessControl('Access,Owner')
    $sid = [Security.Principal.SecurityIdentifier]
    $writers = @($acl.GetAccessRules($true, $true, $sid) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band $writeMask) -and $trusted -notcontains $_.IdentityReference.Value
    } | ForEach-Object { $_.IdentityReference.Value })
    $owner = $acl.GetOwner($sid).Value
    if ($trusted -notcontains $owner) { $writers += "owner $owner" }
    if ($writers.Count -gt 0) {
        throw ("Other accounts can change '{0}' ({1}). Nothing was installed. Extract the bundle again with " +
            "'0xBARRA.exe --extract FOLDER' from this administrator window and install from there.") -f $item.FullName, (($writers | Select-Object -Unique) -join ', ')
    }
}

$reparse = [IO.FileAttributes]::ReparsePoint
foreach ($name in 'service','cli','admin') {
    $source = Join-Path $bundle $name
    if (((Get-Item -LiteralPath $source).Attributes -band $reparse) -or
        (Get-ChildItem -LiteralPath $source -Recurse -Force | Where-Object { $_.Attributes -band $reparse })) {
        throw 'Bundle contains a filesystem reparse point.'
    }
}

if (-not $reuse) { New-Item -ItemType Directory -Path $root | Out-Null }
if (-not $inPlace) {
    if ($reuse) {
        # A tray icon or a dashboard left open from the old installation would keep its files locked.
        $null = Stop-BarraNotifyAgents
        foreach ($name in 'service','cli','admin') {
            $old = Join-Path $root $name
            if (-not (Test-Path -LiteralPath $old)) { continue }
            try {
                Remove-Item -LiteralPath $old -Recurse -Force
            } catch {
                throw "The old program files in $old are in use. Close any 0xBARRA dashboard or terminal that is open in that folder and run the installer again. Settings and quarantine were not touched."
            }
        }
    }
    foreach ($name in 'service','cli','admin') {
        Copy-Item -LiteralPath (Join-Path $bundle $name) -Destination (Join-Path $root $name) -Recurse
    }
}
$statePath = Join-Path $root 'state'
$keptState = Test-Path -LiteralPath $statePath
if ($keptState -and ((Get-Item -LiteralPath $statePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "$statePath is a link, not a folder. Nothing was registered."
}
# -Force on an existing folder returns it unchanged. The permissions below are applied again either way.
$state = New-Item -ItemType Directory -Path $statePath -Force
$acl = Get-Acl -LiteralPath $state.FullName
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
    $access = [Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($access)
}
Set-Acl -LiteralPath $state.FullName -AclObject $acl
$review = New-Item -ItemType Directory -Path (Join-Path $state.FullName 'review-images') -Force
$reviewAcl = Get-Acl -LiteralPath $review.FullName
$reviewAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.SecurityIdentifier]::new('S-1-5-11'), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
Set-Acl -LiteralPath $review.FullName -AclObject $reviewAcl
New-Item -ItemType Directory -Path (Join-Path $state.FullName 'intel') -Force | Out-Null
# Quarantine inherits the state ACL: SYSTEM and Administrators only, so a held file cannot be run or read back.
New-Item -ItemType Directory -Path (Join-Path $state.FullName 'shield\quarantine') -Force | Out-Null
$settingsPath = Join-Path $state.FullName 'settings.json'
if (Test-Path -LiteralPath $settingsPath -PathType Leaf) {
    Write-Host "Kept the settings, quarantine and recovery state found in $($state.FullName)."
} else {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'settings.json') -Destination $settingsPath
}

$exe = Join-Path $root 'service\Barra.Service.exe'
New-Service -Name 0xBARRASvc -DisplayName '0xBARRA File Shield' -BinaryPathName ('"{0}"' -f $exe) -StartupType Automatic `
    -Description 'Inspects new files in user folders and quarantines suspicious ones before they run. Offline.' | Out-Null
# A protection service that stopped unexpectedly should come back by itself: after 5 s twice, then after 60 s.
& (Join-Path ([Environment]::SystemDirectory) 'sc.exe') failure 0xBARRASvc reset= 86400 actions= restart/5000/restart/5000/restart/60000 | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning 'Service recovery actions could not be set.' }
# Also restart when the service stops itself with an error, not only when its process is killed.
& (Join-Path ([Environment]::SystemDirectory) 'sc.exe') failureflag 0xBARRASvc 1 | Out-Null

# Windows gives a service 30 seconds to start. The first launch of freshly copied files is the slow one,
# because the antivirus scans each runtime file as it is loaded. Measured on a single-CPU VM: over 30 s
# for the first start, under 8 s for the next. So a start that times out is simply tried again: the files
# it loaded have been scanned by then. (Reading every file beforehand was tried and was slower overall.)
$started = $false
for ($attempt = 1; $attempt -le 3 -and -not $started; $attempt++) {
    try {
        Start-Service -Name 0xBARRASvc
        $started = $true
    } catch {
        if ($attempt -eq 3) { throw }
        Start-Sleep -Seconds 5
    }
}
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    $status = & (Join-Path $root 'cli\0xBARRA.exe') status --json
    if ($LASTEXITCODE -eq 0) {
        # ProductType 1 is a workstation. 2 and 3 are a domain controller and a server.
        $server = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
        if ($Notifications -eq 'On' -or ($Notifications -eq 'Auto' -and -not $server)) {
            Set-BarraNotifications $true
            if (Start-BarraNotifyAgents) {
                Write-Host 'Notifications: on. The tray icon is running for the signed-in user. Other users get it when they sign in.'
            } else {
                Write-Host 'Notifications: on. Each user gets the tray icon at their next sign-in.'
            }
        } elseif ($server -and $Notifications -eq 'Auto') {
            Write-Host 'Notifications: off on Windows Server. Turn them on with Set-Notifications.ps1 -State On -ConfirmChange.'
        } else {
            Write-Host 'Notifications: off.'
        }
        $status
        return
    }
    Start-Sleep -Milliseconds 500
}
throw 'Service registered but status is unavailable. Inspect the service and retain files for recovery.'
