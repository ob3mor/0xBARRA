Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-DisposableLab {
    param([switch]$ConfirmIsolatedLab, [string]$LabAttestation)
    if (-not $ConfirmIsolatedLab) { throw 'Explicit -ConfirmIsolatedLab is required.' }
    $hosted = $env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and $env:RUNNER_OS -eq 'Windows'
    if (-not $hosted) {
        if (-not $LabAttestation) { throw 'A disposable hosted runner or explicit machine-bound isolated-VM attestation is required.' }
        $attestation = Get-Content -LiteralPath $LabAttestation -Raw | ConvertFrom-Json
        $machine = Get-CimInstance Win32_ComputerSystem
        if ($machine.Model -notmatch 'Virtual|VMware|KVM|HVM|VirtualBox|QEMU|Bochs|Google Compute') { throw 'Refusing policy mutation on a non-VM system.' }
        $guid = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
        $hash = [Security.Cryptography.SHA256]::Create()
        $binding = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($guid))).Replace('-','').ToLowerInvariant()
        if ($attestation.isolated -ne $true -or $attestation.primary_workstation -ne $false -or $attestation.recovery_admin_verified -ne $true -or
            -not $attestation.snapshot_recovery_evidence -or $attestation.machine_binding -ne $binding) {
            throw 'Isolated-VM attestation must match this machine and declare verified snapshot/recovery access.'
        }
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

Export-ModuleMember -Function Assert-DisposableLab,Save-RegistryValue,Restore-RegistryValue
