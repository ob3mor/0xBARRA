Set-StrictMode -Version Latest

function Get-BarraRoot {
    Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) '0xBARRA'
}

function Confirm-BarraLab([switch]$Confirmation, [string]$Attestation) {
    $module = Join-Path $PSScriptRoot 'LabSafety.psm1'
    if (-not (Test-Path -LiteralPath $module)) {
        $module = Join-Path (Split-Path -Parent $PSScriptRoot) 'windows\policies\LabSafety.psm1'
    }
    Import-Module $module -Force
    Assert-DisposableLab -ConfirmIsolatedLab:$Confirmation -LabAttestation $Attestation
}

function Write-BarraAtomic([string]$Path, [byte[]]$Bytes) {
    $temporary = "$Path.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllBytes($temporary, $Bytes)
        if ([IO.File]::Exists($Path)) {
            [IO.File]::Replace($temporary, $Path, $null)
        } else {
            [IO.File]::Move($temporary, $Path)
        }
    } finally {
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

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
