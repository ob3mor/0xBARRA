[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Preview','Apply','Restore','Expire')][string]$Action,
    [ValidatePattern('\A[a-f0-9]{64}\z')][string]$ExpectedFeedSha256,
    [Guid]$Snapshot,
    [switch]$ConfirmChange,
    [switch]$ConfirmIsolatedLab,
    [string]$LabAttestation
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Lab.ps1')
$root = Get-BarraRoot
$state = Join-Path $root 'state'
$receiptPath = Join-Path $state 'firewall.json'
$group = '0xBARRA managed'

if ($Action -eq 'Expire') {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18' -or
        $PSScriptRoot -ne (Join-Path $root 'admin')) { throw 'Expiry requires the installed LocalSystem service.' }
} else {
    Confirm-BarraLab $ConfirmIsolatedLab $LabAttestation
}

function Get-ApprovedPlan {
    $settings = Get-Content -LiteralPath (Join-Path $state 'settings.json') -Raw | ConvertFrom-Json
    $package = Get-BarraIntelDirectory $state
    if (-not $package) { throw 'Stage a signed intelligence package first.' }
    $options = @('policies','preview','--profile',$settings.profile,'--file',(Join-Path $package 'feed.json'),
        '--signature',(Join-Path $package 'feed.sig'),'--key',(Join-Path $package 'feed.pub'))
    $result = & (Join-Path $root 'cli\0xBARRA.exe') @options
    if ($LASTEXITCODE -ne 0) { throw 'Cannot compile a verified local feed.' }
    $result | Out-String | ConvertFrom-Json
}

function Write-Receipt($Receipt, [string]$Status) {
    $Receipt.state = $Status
    $Receipt.changedAt = [DateTimeOffset]::UtcNow.ToString('o')
    $json = $Receipt | ConvertTo-Json -Depth 5
    Write-BarraAtomic $receiptPath ([Text.Encoding]::UTF8.GetBytes($json))
}

function Remove-OwnedRules($Receipt) {
    $id = [Guid]::Parse($Receipt.id).ToString('D')
    if (@($Receipt.rules).Count -notin (1..20)) { throw 'Invalid transaction manifest.' }
    $persistent = @(Get-NetFirewallRule -PolicyStore PersistentStore)
    for ($i = 0; $i -lt $Receipt.rules.Count; $i++) {
        $name = "0xBARRA-$id-$i"
        if ($Receipt.rules[$i].name -cne $name) { throw 'Invalid owned-rule identifier.' }
        $rule = @($persistent | Where-Object Name -CEQ $name)
        if ($rule.Count -eq 0) { continue }
        if ($rule.Count -ne 1 -or $rule[0].Group -cne $group -or $rule[0].Description -cne $id) {
            throw 'Ownership changed. Inspect the rule before restoring.'
        }
        Remove-NetFirewallRule -InputObject $rule[0]
    }
    $remaining = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
        $_.Group -ceq $group -and $_.Description -ceq $id
    })
    if ($remaining.Count) { throw 'Rollback verification found transaction rules still present.' }
    Write-Receipt $Receipt 'restored'
}

function Get-IPv4Number([string]$Address) {
    $bytes = ([Net.IPAddress]::Parse($Address)).GetAddressBytes()
    if ($bytes.Length -ne 4) { throw 'Expected an IPv4 address.' }
    [uint64]$bytes[0] * 16777216 + [uint64]$bytes[1] * 65536 + [uint64]$bytes[2] * 256 + $bytes[3]
}

function Test-NetworkOverlap([string]$One, [string]$Other) {
    $left = $One.Split('/')
    $right = $Other.Split('/')
    $bits = 32
    if ($left.Length -gt 1) { $bits = [Math]::Min($bits, [int]$left[1]) }
    if ($right.Length -gt 1) { $bits = [Math]::Min($bits, [int]$right[1]) }
    return ((Get-IPv4Number $left[0]) -shr (32 - $bits)) -eq ((Get-IPv4Number $right[0]) -shr (32 - $bits))
}

$lock = Open-BarraLock $state
try {
    if ($Action -eq 'Preview') {
        Get-ApprovedPlan | ConvertTo-Json -Depth 8
        return
    }

    $receipt = $null
    if (Test-Path -LiteralPath $receiptPath) {
        $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
        if ($receipt.schemaVersion -ne 1 -or $receipt.state -cnotin @('restored','pending','committed')) {
            throw 'Unrecognized transaction state.'
        }
    }
    if ($Action -eq 'Expire') {
        if ($receipt -and $receipt.state -ceq 'committed' -and
            ($receipt.rules | Where-Object { [DateTimeOffset]$_.validUntil -le [DateTimeOffset]::UtcNow })) {
            Remove-OwnedRules $receipt
        }
        return
    }
    if ($Action -eq 'Restore') {
        if (-not $ConfirmChange -or -not $receipt -or $Snapshot -eq [Guid]::Empty -or $Snapshot -ne [Guid]$receipt.id) {
            throw 'Provide the matching snapshot ID and -ConfirmChange.'
        }
        if ($receipt.state -cne 'restored') { Remove-OwnedRules $receipt }
        Get-Content -LiteralPath $receiptPath -Raw
        return
    }

    if (-not $ConfirmChange -or -not $ExpectedFeedSha256) { throw 'Review the preview and approve its feed SHA-256.' }
    if ($receipt -and $receipt.state -cne 'restored') { throw 'Restore the previous owned batch first.' }
    $plan = Get-ApprovedPlan
    if ($plan.feedSha256 -cne $ExpectedFeedSha256) { throw 'Feed does not match the reviewed SHA-256.' }
    $entries = @($plan.decisions | Where-Object Action -CEQ 'firewall-candidate')
    if ($entries.Count -notin (1..20)) { throw 'Approve one to twenty eligible targets in the local feed.' }
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { throw 'Domain-managed system. No firewall changes made.' }
    $dsreg = Join-Path ([Environment]::SystemDirectory) 'dsregcmd.exe'
    $registration = & $dsreg /status | Out-String
    if ($LASTEXITCODE -ne 0 -or $registration -notmatch '(?m)^\s*AzureAdJoined\s*:\s*NO\s*$' -or
        $registration -notmatch '(?m)^\s*WorkplaceJoined\s*:\s*NO\s*$' -or
        (Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts' -ErrorAction SilentlyContinue)) {
        throw 'Join or device management state is ambiguous.'
    }
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or ($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' })) {
        throw 'Effective firewall profiles do not allow verified local enforcement.'
    }

    $protected = @(
        Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }
        Get-NetRoute -AddressFamily IPv4 | Where-Object NextHop -NE '0.0.0.0' | Select-Object -ExpandProperty NextHop
        Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses }
    )
    foreach ($entry in $entries) {
        foreach ($network in $protected) {
            if (Test-NetworkOverlap $entry.value $network) { throw 'A candidate overlaps local addressing or network infrastructure.' }
        }
    }

    $id = [Guid]::NewGuid().ToString('D')
    $rules = for ($i = 0; $i -lt $entries.Count; $i++) {
        @{name = "0xBARRA-$id-$i"; target = $entries[$i].value; validUntil = ([DateTimeOffset]$entries[$i].validUntil).ToString('o')}
    }
    $receipt = @{schemaVersion = 1; id = $id; rules = @($rules); state = 'pending'; changedAt = ''}
    Write-Receipt $receipt 'pending'
    try {
        foreach ($rule in $receipt.rules) {
            if ([DateTimeOffset]$rule.validUntil -le [DateTimeOffset]::UtcNow) { throw 'Indicator expired during application.' }
            $parameters = @{
                Name = $rule.name; DisplayName = $rule.name; Group = $group; Description = $id
                PolicyStore = 'PersistentStore'; Direction = 'Outbound'; Action = 'Block'
                Enabled = 'True'; Profile = 'Any'; RemoteAddress = $rule.target
            }
            New-NetFirewallRule @parameters | Out-Null
            $live = Get-NetFirewallRule -Name $rule.name -PolicyStore ActiveStore
            $actual = @(($live | Get-NetFirewallAddressFilter).RemoteAddress)
            $target = $rule.target.Split('/')
            $expectedBits = 32
            if ($target.Length -gt 1) { $expectedBits = [int]$target[1] }
            $maskOctet = (255 -shl (32 - $expectedBits)) -band 255
            $accepted = @($rule.target, "$($target[0])/$expectedBits", "$($target[0])/255.255.255.$maskOctet")
            if ($live.Enabled -ne 'True' -or $live.Action -ne 'Block' -or $live.Direction -ne 'Outbound' -or
                $live.Group -cne $group -or $live.Description -cne $id -or $actual.Count -ne 1 -or $actual[0] -notin $accepted) {
                throw 'ActiveStore verification failed.'
            }
        }
        Write-Receipt $receipt 'committed'
    } catch {
        Remove-OwnedRules $receipt
        throw
    }
    Get-Content -LiteralPath $receiptPath -Raw
} finally {
    $lock.Dispose()
}
