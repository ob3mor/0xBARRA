Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-DisposableLab {
    param([switch]$ConfirmIsolatedLab)
    if (-not $ConfirmIsolatedLab) { throw 'Explicit -ConfirmIsolatedLab is required.' }
    if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
        throw 'Automated policy mutation is restricted to disposable GitHub-hosted Windows runners. Use a separately reviewed VM procedure elsewhere.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Disposable lab execution requires an elevated administrator.'
    }
}

function Save-RegistryValue {
    param([string]$Path, [string]$Name)
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    $present = $null -ne $key -and $key.GetValueNames() -contains $Name
    @{ Path=$Path; Name=$Name; KeyPresent=($null -ne $key); Present=$present;
       Value=$(if ($present) { $key.GetValue($Name) } else { $null });
       Kind=$(if ($present) { $key.GetValueKind($Name).ToString() } else { $null }) }
}

function Restore-RegistryValue {
    param($Baseline)
    if ($Baseline.Present) {
        New-Item -Path $Baseline.Path -Force | Out-Null
        New-ItemProperty -Path $Baseline.Path -Name $Baseline.Name -Value $Baseline.Value -PropertyType $Baseline.Kind -Force | Out-Null
    } else {
        Remove-ItemProperty -LiteralPath $Baseline.Path -Name $Baseline.Name -ErrorAction SilentlyContinue
        # Do not recursively remove a policy key: another setting may now use it.
        $key = Get-Item -LiteralPath $Baseline.Path -ErrorAction SilentlyContinue
        if (-not $Baseline.KeyPresent -and $null -ne $key -and $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0) {
            Remove-Item -LiteralPath $Baseline.Path
        }
    }
    $actual = Save-RegistryValue -Path $Baseline.Path -Name $Baseline.Name
    if ($actual.Present -ne $Baseline.Present -or ($Baseline.Present -and ($actual.Value -ne $Baseline.Value -or $actual.Kind -ne $Baseline.Kind))) {
        throw 'Registry baseline restoration did not match the saved value/type/presence.'
    }
}

function Write-LabJson {
    param($Value, [string]$Path)
    $Value | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $Path -Encoding UTF8
}

Export-ModuleMember -Function Assert-DisposableLab,Save-RegistryValue,Restore-RegistryValue,Write-LabJson
