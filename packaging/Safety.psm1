# Exact save and restore of single registry values, used by the hardening rollback.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Save-RegistryValue {
    param([string]$Path, [string]$Name)
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    $present = $null -ne $key -and $key.GetValueNames() -contains $Name
    @{ Path=$Path; Name=$Name; KeyPresent=($null -ne $key); Present=$present;
       Value=$(if ($present) { $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') } else { $null });
       Kind=$(if ($present) { $key.GetValueKind($Name).ToString() } else { $null }) }
}

function Restore-RegistryValue {
    param($Baseline)
    if ($Baseline.Present) {
        # Never New-Item -Force on a key that exists: the registry provider deletes the key and everything in it first.
        if (-not (Test-Path -LiteralPath $Baseline.Path)) { New-Item -Path $Baseline.Path -Force | Out-Null }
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

Export-ModuleMember -Function Save-RegistryValue,Restore-RegistryValue
