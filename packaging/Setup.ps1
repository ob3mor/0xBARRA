<#
.SYNOPSIS
Downloads 0xBARRA from its GitHub release, checks the download, and installs it.

.DESCRIPTION
From an elevated PowerShell (Run as administrator), one line installs the latest release:

    irm https://github.com/ob3mor/0xBARRA/releases/latest/download/setup.ps1 | iex

It says what it will do and waits for you to type YES. From a script or a deployment tool, pass the answer:

    & ([scriptblock]::Create((irm https://github.com/ob3mor/0xBARRA/releases/latest/download/setup.ps1))) -ConfirmChange

What it does, in order:
  1. Downloads 0xBARRA.exe and SHA256SUMS.txt from the release, into a new folder under ProgramData that only
     SYSTEM and Administrators can write.
  2. Refuses the file unless its SHA-256 matches the one published with the release.
  3. Extracts the bundle the executable carries and runs its admin\Install.ps1, the same installer Install.cmd
     runs. The service starts in audit: it records and moves nothing until you turn quarantine on.
  4. Deletes the download folder.

The download is checked against a hash from the same release, which catches a damaged or swapped download
but trusts GitHub and its TLS certificate. The executable is not code-signed.

Without a network, or to install a copy you already checked: -Executable PATH, optionally with -Sha256.
To fetch and check without installing: -DownloadOnly.

.EXAMPLE
.\Setup.ps1 -Executable .\0xBARRA.exe -Sha256 D7463630... -ConfirmChange
#>
[CmdletBinding()]
param(
    # The answer the installer would otherwise ask for. Without it, an interactive session is asked to type YES.
    [switch]$ConfirmChange,
    # A release tag such as v5.0.0. The default is the latest release.
    [string]$Version = 'latest',
    # Install this executable instead of downloading one. Nothing is fetched.
    [string]$Executable,
    # The SHA-256 the executable given with -Executable must have.
    [string]$Sha256,
    # Passed to Install.ps1: Auto turns the tray notifications on for a PC and leaves them off on a server.
    [ValidateSet('Auto', 'On', 'Off')][string]$Notifications = 'Auto',
    # Download and check the executable, print where it is, and install nothing. Needs no administrator.
    [switch]$DownloadOnly
)

# Everything runs inside this function, so that "irm ... | iex" leaves no settings or variables behind in the
# caller's session, and never uses exit, which would close that session.
function Invoke-BarraSetup {
    param([bool]$Confirmed, [string]$Tag, [string]$LocalExe, [string]$Expected, [string]$Tray, [bool]$FetchOnly)
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'   # the progress bar makes downloads in Windows PowerShell 5.1 crawl
    $repository = 'https://github.com/ob3mor/0xBARRA'

    if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) {
        throw '0xBARRA runs on 64-bit Windows only.'
    }
    if ([Environment]::OSVersion.Version.Build -lt 17763) {
        throw 'Windows 10 version 1809, Windows 11 or Windows Server 2019 or later is required.'
    }
    if ($PSVersionTable.PSEdition -ne 'Core') {
        # Windows PowerShell 5.1 may still default to TLS 1.0, which GitHub refuses.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $elevated = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $systemRoot = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
    $powershell = Join-Path $systemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

    if (-not $FetchOnly) {
        if (-not $elevated) {
            throw 'Run this from an elevated PowerShell: right-click PowerShell, choose "Run as administrator", and paste the command again.'
        }
        if (Get-Service -Name 0xBARRASvc -ErrorAction SilentlyContinue) {
            throw ('0xBARRA is already installed. To upgrade, remove it first, which keeps its settings and quarantine:' +
                [Environment]::NewLine + '  & "$env:ProgramFiles\0xBARRA\admin\Remove.ps1" -ConfirmChange' +
                [Environment]::NewLine + 'then run this command again.')
        }
        Write-Host ''
        Write-Host '0xBARRA file shield setup'
        Write-Host ''
        Write-Host 'This will:'
        if ($LocalExe) { Write-Host "  - use the executable $LocalExe" }
        else { Write-Host "  - download 0xBARRA.exe from $repository (release: $Tag) and check its SHA-256" }
        Write-Host "  - copy the program to $(Join-Path $env:ProgramFiles '0xBARRA')"
        Write-Host '  - register the Windows service 0xBARRASvc, started automatically with Windows'
        Write-Host '  - start in AUDIT mode: it records suspicious files and moves nothing'
        Write-Host '  - show each signed-in user a tray icon and a notification when one of their files is quarantined (off on Windows Server)'
        Write-Host ''
        Write-Host 'It does not change Windows policy. To remove it later: admin\Remove.ps1 -ConfirmChange in the installed folder.'
        Write-Host ''
        if (-not $Confirmed) {
            $answer = $null
            try { $answer = Read-Host 'Type YES to install' } catch { }
            if ($answer -cne 'YES') {
                throw 'Nothing was installed. Type YES when asked, or pass -ConfirmChange from a script.'
            }
        }
    }

    # A new folder with a name nobody can guess, created with its permissions already in place: only SYSTEM and
    # Administrators may write, so no standard user can swap a file between the check and the install.
    $setupParent = if ($FetchOnly -and -not $elevated) { [IO.Path]::GetTempPath() } else { [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData) }
    $work = Join-Path $setupParent ('0xBARRA-setup-' + [guid]::NewGuid().ToString('N'))
    if ($elevated) {
        $security = New-Object Security.AccessControl.DirectorySecurity
        $security.SetAccessRuleProtection($true, $false)
        $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        foreach ($sid in @([Security.Principal.WellKnownSidType]::LocalSystemSid, [Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid)) {
            $account = New-Object Security.Principal.SecurityIdentifier($sid, $null)
            $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($account, 'FullControl', $inherit, 'None', 'Allow')))
        }
        if ($PSVersionTable.PSEdition -eq 'Core') {
            [IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo($work)), $security)
        } else {
            $null = [IO.Directory]::CreateDirectory($work, $security)
        }
    } else {
        $null = New-Item -ItemType Directory -Path $work
    }

    # Only a successful -DownloadOnly leaves the folder behind, for the caller to use.
    $keep = $false
    try {
        $exe = Join-Path $work '0xBARRA.exe'
        if ($LocalExe) {
            $source = (Resolve-Path -LiteralPath $LocalExe).ProviderPath
            Copy-Item -LiteralPath $source -Destination $exe
            $want = $Expected
        } else {
            $base = if ($Tag -eq 'latest') { "$repository/releases/latest/download" } else { "$repository/releases/download/$Tag" }
            Write-Host "Downloading $base/0xBARRA.exe"
            try {
                Invoke-WebRequest -Uri "$base/SHA256SUMS.txt" -OutFile (Join-Path $work 'SHA256SUMS.txt') -UseBasicParsing
                Invoke-WebRequest -Uri "$base/0xBARRA.exe" -OutFile $exe -UseBasicParsing
            } catch {
                throw ("The download failed: $($_.Exception.Message)" + [Environment]::NewLine +
                    'Check the network, and that the release exists and the repository is public. Nothing was installed.')
            }
            $listed = @(Get-Content -LiteralPath (Join-Path $work 'SHA256SUMS.txt') | ForEach-Object {
                    if ($_ -match '^\s*([0-9A-Fa-f]{64})\s+\*?0xBARRA\.exe\s*$') { $Matches[1] }
                })
            if ($listed.Count -ne 1) { throw 'SHA256SUMS.txt in the release does not list 0xBARRA.exe exactly once. Nothing was installed.' }
            $want = $listed[0]
        }

        $actual = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        if ($want) {
            if ($actual -ne $want.Trim().ToUpperInvariant()) {
                throw "The executable's SHA-256 is $actual, not the expected $($want.Trim().ToUpperInvariant()). Nothing was installed."
            }
            Write-Host "SHA-256 checked: $actual"
        } else {
            Write-Host "SHA-256: $actual (not compared: no -Sha256 was given)"
        }

        if ($FetchOnly) {
            $keep = $true
            Write-Host "Ready, nothing installed: $exe"
            return
        }

        # The executable writes its bundle into a new folder that other accounts cannot change, and Install.ps1
        # refuses a bundle they could.
        $bundle = Join-Path $work 'bundle'
        & $exe --extract $bundle | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "0xBARRA.exe --extract ended with code $LASTEXITCODE. Nothing was installed." }
        $installer = Join-Path $bundle 'admin\Install.ps1'
        if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw 'The bundle has no admin\Install.ps1. Nothing was installed.' }

        & $powershell -NoProfile -ExecutionPolicy Bypass -File $installer -ConfirmChange -Notifications $Tray
        if ($LASTEXITCODE -ne 0) {
            throw ("Install.ps1 ended with code $LASTEXITCODE. The reason is in the message above." + [Environment]::NewLine +
                'If the service was registered, remove it with Remove.ps1 -ConfirmChange from the installed folder, then try again.')
        }
        $cli = Join-Path $env:ProgramFiles '0xBARRA\cli\0xBARRA.exe'
        Write-Host ''
        Write-Host 'Installed. The shield is in audit mode: it records and moves nothing yet.'
        Write-Host "Open the dashboard:  & `"$cli`""
        Write-Host 'Turn quarantine on there under Protection, or with admin\Set-Settings.ps1 in the installed folder.'
    } finally {
        if (-not $keep -and (Test-Path -LiteralPath $work)) {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Invoke-BarraSetup -Confirmed:$ConfirmChange.IsPresent -Tag $Version -LocalExe $Executable -Expected $Sha256 -Tray $Notifications -FetchOnly:$DownloadOnly.IsPresent
