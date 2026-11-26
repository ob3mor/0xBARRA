[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$File,
    [Parameter(Mandatory)][string]$Signature,
    [Parameter(Mandatory)][string]$Key,
    [Parameter(Mandatory)][ValidatePattern('\A[a-f0-9]{64}\z')][string]$ExpectedFeedSha256,
    [switch]$ConfirmIsolatedLab,
    [Parameter(Mandatory)][string]$LabAttestation
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Confirm-BarraLab $ConfirmIsolatedLab $LabAttestation

$root = Get-BarraRoot
$state = Join-Path $root 'state'
$lock = Open-BarraLock $state
try {
    $archive = Join-Path $state 'intel'
    $previous = Get-BarraIntelDirectory $state
    $id = [Guid]::NewGuid().ToString('D')
    $validation = New-Item -ItemType Directory -Path (Join-Path $archive $id)
    $feedFile = Join-Path $validation.FullName 'feed.json'
    $sigFile = Join-Path $validation.FullName 'feed.sig'
    $keyFile = Join-Path $validation.FullName 'feed.pub'
    $activated = $false
    try {
        [IO.File]::WriteAllBytes($feedFile, (Get-BarraInput $File 524288))
        [IO.File]::WriteAllBytes($sigFile, (Get-BarraInput $Signature 512))
        [IO.File]::WriteAllBytes($keyFile, (Get-BarraInput $Key 4096))
        if ($previous -and (Get-FileHash -LiteralPath (Join-Path $previous 'feed.pub')).Hash -cne
            (Get-FileHash -LiteralPath $keyFile).Hash) {
            throw 'The public key differs from the originally enrolled trust key.'
        }
        $preview = & (Join-Path $root 'cli\0xBARRA.exe') intel import --file $feedFile --signature $sigFile --key $keyFile --dry-run
        if ($LASTEXITCODE -ne 0) { throw 'Signed feed validation failed.' }
        $result = $preview | Out-String | ConvertFrom-Json
        if ($result.feedSha256 -cne $ExpectedFeedSha256) { throw 'Feed does not match the reviewed SHA-256.' }
        Write-BarraAtomic (Join-Path $state 'intel-current') ([Text.Encoding]::ASCII.GetBytes($id))
        $activated = $true

        # Keep the prior package available if the service was already reading it.
        foreach ($item in @(Get-ChildItem -LiteralPath $archive -Directory)) {
            if ($item.FullName -in @($validation.FullName, $previous) -or $item.Name -notmatch '\A[0-9a-f-]{36}\z' -or
                ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
            try {
                foreach ($name in 'feed.pub','feed.sig','feed.json') {
                    [IO.File]::Delete((Join-Path $item.FullName $name))
                }
                [IO.Directory]::Delete($item.FullName)
            } catch {
                Write-Warning 'An obsolete package could not be cleaned up.'
            }
        }
        $result | ConvertTo-Json -Depth 8
    } finally {
        if (-not $activated) {
            foreach ($name in 'feed.pub','feed.sig','feed.json') {
                [IO.File]::Delete((Join-Path $validation.FullName $name))
            }
            [IO.Directory]::Delete($validation.FullName)
        }
    }
} finally {
    $lock.Dispose()
}
