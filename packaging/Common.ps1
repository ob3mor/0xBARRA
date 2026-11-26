# Shared helpers for the elevated administration scripts. Dot-source it.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'LabSafety.psm1') -Force

function Get-BarraRoot {
    Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) '0xBARRA'
}

# Every script that changes the computer goes through this gate: an elevated administrator on a
# disposable virtual machine with a matching attestation file. See LabSafety.psm1.
# $Confirmation is a [bool], not a [switch]: callers pass both values by position, and PowerShell never
# binds a switch parameter by position, so a switch here silently stayed false and every script refused.
function Confirm-BarraLab([bool]$Confirmation, [string]$Attestation) {
    Assert-DisposableLab -ConfirmIsolatedLab:$Confirmation -LabAttestation $Attestation
}

# Domain, Entra ID and MDM policy would overwrite or fight local policy. Refuse rather than guess.
function Assert-BarraStandalone {
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { throw 'Domain-managed system. No changes made.' }
    $registration = & (Join-Path ([Environment]::SystemDirectory) 'dsregcmd.exe') /status | Out-String
    if ($LASTEXITCODE -ne 0 -or $registration -notmatch '(?m)^\s*AzureAdJoined\s*:\s*NO\s*$' -or
        $registration -notmatch '(?m)^\s*WorkplaceJoined\s*:\s*NO\s*$' -or
        (Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts' -ErrorAction SilentlyContinue)) {
        throw 'Join or device management state is ambiguous. No changes made.'
    }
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
