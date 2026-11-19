[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$template = Join-Path $env:WINDIR 'schemas\CodeIntegrity\ExamplePolicies\DefaultWindows_Audit.xml'
if (-not (Test-Path -LiteralPath $template -PathType Leaf)) {
    throw 'The Windows DefaultWindows_Audit.xml example is unavailable on this build.'
}
Get-Command Set-CIPolicyIdInfo, Set-RuleOption, ConvertFrom-CIPolicy -Module ConfigCI -ErrorAction Stop | Out-Null

$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$windows = [IO.Path]::GetFullPath($env:WINDIR).TrimEnd('\')
if ($output -eq $windows -or $output.StartsWith($windows + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Use a private output directory outside Windows.'
}
if (Test-Path -LiteralPath $output) {
    throw 'The output directory already exists. Choose a new directory.'
}

$templatePolicy = ([xml](Get-Content -LiteralPath $template -Raw)).SiPolicy
New-Item -ItemType Directory -Path $output -ErrorAction Stop | Out-Null
$xmlPath = Join-Path $output 'app-control-audit.xml'
$binaryPath = Join-Path $output 'app-control-audit.cip'
try {
    Copy-Item -LiteralPath $template -Destination $xmlPath
    Set-CIPolicyIdInfo -FilePath $xmlPath -PolicyName 'CommandShield binary audit pilot' -ResetPolicyID | Out-Null
    Set-RuleOption -FilePath $xmlPath -Option 11 | Out-Null
    if ('Enabled:Dynamic Code Security' -in @($templatePolicy.Rules.Rule.Option)) {
        Set-RuleOption -FilePath $xmlPath -Option 19 -Delete | Out-Null
    }

    $policy = ([xml](Get-Content -LiteralPath $xmlPath -Raw)).SiPolicy
    $options = @($policy.Rules.Rule.Option)
    $required = 'Enabled:Audit Mode', 'Enabled:UMCI', 'Disabled:Script Enforcement', 'Enabled:Unsigned System Integrity Policy'
    if (@($required | Where-Object { $_ -notin $options }).Count -gt 0 -or
        'Enabled:Dynamic Code Security' -in $options -or $policy.PolicyType -ne 'Base Policy' -or
        $policy.PolicyID -eq $templatePolicy.PolicyID -or $policy.PolicyID -ne $policy.BasePolicyID) {
        throw 'The generated policy does not match the binary-only audit pilot requirements.'
    }
    ConvertFrom-CIPolicy -XmlFilePath $xmlPath -BinaryFilePath $binaryPath | Out-Null
    if ((Get-Item -LiteralPath $binaryPath).Length -le 0) {
        throw 'ConfigCI did not produce a usable candidate file.'
    }
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = [BitConverter]::ToString($hasher.ComputeHash([IO.File]::ReadAllBytes($binaryPath))).Replace('-', '')
    } finally {
        $hasher.Dispose()
    }
} catch {
    foreach ($path in $xmlPath, $binaryPath) {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Remove-Item -LiteralPath $path
        }
    }
    Remove-Item -LiteralPath $output
    throw
}

[pscustomobject]@{
    status = 'AUDIT_CANDIDATE_ONLY'
    policy_id = $policy.PolicyID
    xml = $xmlPath
    binary = $binaryPath
    sha256 = $digest
}
