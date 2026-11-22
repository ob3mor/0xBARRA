# Hager: CS-04/14/15/21/28. Real mutation only on a disposable hosted VM.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [switch]$ConfirmIsolatedLab,
    [string]$LabAttestation,
    [string]$OfflineProbeContext,
    [switch]$AppLockerOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'LabSafety.psm1') -Force
Assert-DisposableLab -ConfirmIsolatedLab:$ConfirmIsolatedLab -LabAttestation $LabAttestation
if ($AppLockerOnly -and $OfflineProbeContext) {
    throw 'The AppLocker-only lab cannot use an integration probe.'
}
$root = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $root) { throw 'A new policy output directory is required.' }
New-Item -ItemType Directory -Path $root | Out-Null
$private = New-Item -ItemType Directory -Path (Join-Path $root 'private')
$safe = New-Item -ItemType Directory -Path (Join-Path $root 'redacted')
$checks = [Collections.Generic.List[object]]::new()
$events = [Collections.Generic.List[object]]::new()
$baseline = Join-Path $private 'applocker-before.xml'
$testUser = $null
$originalService = $null
$policyChanged = $false
$asrBefore = @{}
$asrChanged = [Collections.Generic.List[string]]::new()
$ruleIds = @('d1e49aac-8f56-4280-b9ba-993a6d77406c','5beb7efe-fd9a-4556-801d-275e5ffc04cc')
$start = Get-Date
$stage = 'prerequisites'
$elasticOffline = $false
$offlineSource = Join-Path $private 'offline-policy-source.json'
$channel = Get-WinEvent -ListLog 'Microsoft-Windows-AppLocker/EXE and DLL'
$channelWasEnabled = $channel.IsEnabled
$converterTask = Get-ScheduledTask -TaskPath '\Microsoft\Windows\AppID\' -ErrorAction SilentlyContinue | Where-Object {
    $_.TaskName -match 'PolicyConverter' -and @($_.Actions | Where-Object { $_.Execute -match 'appidpolicyconverter\.exe$' }).Count -gt 0
} | Select-Object -First 1
$converterWasDisabled = $null -ne $converterTask -and $converterTask.State -eq 'Disabled'
$driverServices = @{}
foreach ($serviceName in @('AppID','AppIDSvc','AppLockerFltr')) {
    $service = Get-Service $serviceName -ErrorAction SilentlyContinue
    if ($null -ne $service) { $driverServices[$serviceName] = [string]$service.Status }
}

function Invoke-PolicyConversion {
    if ($null -eq $converterTask) { return }
    if ($converterWasDisabled) { Enable-ScheduledTask -TaskName $converterTask.TaskName -TaskPath $converterTask.TaskPath | Out-Null }
    Start-ScheduledTask -TaskName $converterTask.TaskName -TaskPath $converterTask.TaskPath
    $deadline=(Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Seconds 1
        $state=(Get-ScheduledTask -TaskName $converterTask.TaskName -TaskPath $converterTask.TaskPath).State
    } while ($state -eq 'Running' -and (Get-Date) -lt $deadline)
    if ($state -eq 'Running') { throw 'Policy converter did not finish in the bounded window.' }
}

function Get-PolicyFingerprint([string]$Xml) {
    $document = New-Object Xml.XmlDocument
    $document.PreserveWhitespace = $false
    $document.LoadXml($Xml)
    $document.OuterXml
}

function Invoke-LabExecutable([string]$Path, [PSCredential]$Credential, [string]$Label) {
    $stdout = Join-Path $private "$Label.out"
    $stderr = Join-Path $private "$Label.err"
    try {
        $p = Start-Process -FilePath $Path -ArgumentList '/c echo COMMANDSHIELD_POLICY_MARKER' -Credential $Credential -WorkingDirectory $root -WindowStyle Hidden -PassThru -Wait -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        return ($p.ExitCode -eq 0 -and (Test-Path $stdout) -and (Get-Content $stdout -Raw).Contains('COMMANDSHIELD_POLICY_MARKER'))
    } catch {
        if ($Label -eq 'restored') {
            $nativeCode = $null
            if ($_.Exception.PSObject.Properties['NativeErrorCode']) { $nativeCode=$_.Exception.NativeErrorCode }
            Write-LabJson @{stage=$Label;error_type=$_.Exception.GetType().Name;hresult=$_.Exception.HResult;native_error_code=$nativeCode} (Join-Path $safe 'restore-launch-diagnostic.json')
        }
        return $false
    }
}

try {
    # ASR remains audit-only. A missing/inactive Defender is NOT RUN, never a pass.
    if ($AppLockerOnly) {
        $checks.Add(@{name='ASR per-rule Audit configuration';status='NOT RUN';reason='AppLocker-only lab'})
    } elseif (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $status = Get-MpComputerStatus
            if (-not $status.AMServiceEnabled -or -not $status.AntivirusEnabled) { throw 'Defender inactive' }
            $preference = Get-MpPreference
            $ids = @($preference.AttackSurfaceReductionRules_Ids)
            $actions = @($preference.AttackSurfaceReductionRules_Actions)
            foreach ($id in $ruleIds) {
                $index = [Array]::IndexOf($ids, $id)
                $asrBefore[$id] = $(if ($index -ge 0) { [int]$actions[$index] } else { $null })
            }
            Write-LabJson $asrBefore (Join-Path $private 'asr-before.json')
            foreach ($id in $ruleIds) {
                Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions AuditMode
                $asrChanged.Add($id)
            }
            $current = Get-MpPreference
            foreach ($id in $ruleIds) {
                $index = [Array]::IndexOf(@($current.AttackSurfaceReductionRules_Ids), $id)
                if ($index -lt 0 -or [int]$current.AttackSurfaceReductionRules_Actions[$index] -ne 2) { throw 'ASR Audit state not effective' }
            }
            $checks.Add(@{name='ASR per-rule Audit configuration';status='PASS';rule_ids=$ruleIds;limitation='No applicable ASR behavior/1122 event is claimed'})
            $attempt = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd.exe /c echo COMMANDSHIELD_ASR_BENIGN'}
            Start-Sleep -Seconds 5
            $asrEvents = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1122;StartTime=$start} -ErrorAction SilentlyContinue | Where-Object {
                $text=$_.ToXml(); @($ruleIds | Where-Object { $text -match $_ }).Count -gt 0
            })
            $checks.Add(@{name='ASR applicable benign WMI behavior';status=$(if($asrEvents.Count){'PASS'}else{'NOT RUN'});
                audit_events=$asrEvents.Count; benign_process_create_return=[int]$attempt.ReturnValue;
                limitation='No 1122 record means this behavioral audit is unproven, even when per-rule Audit state is configured'})
            foreach ($e in $asrEvents) {
                $events.Add(@{'@timestamp'=$e.TimeCreated.ToUniversalTime().ToString('o');host=@{name='COMMANDSHIELD-LAB'};
                    event=@{kind='event';code='1122'};winlog=@{channel='Microsoft-Windows-Windows Defender/Operational';record_id=[string]$e.RecordId};
                    commandshield=@{synthetic=$false;origin='redacted-windows-lab-source';policy_outcome='audited'}})
            }
        } catch {
            $checks.Add(@{name='ASR per-rule Audit configuration';status='NOT RUN';reason='Defender unavailable, inactive, or policy change not permitted';error_type=$_.Exception.GetType().Name})
        }
    } else { $checks.Add(@{name='ASR per-rule Audit configuration';status='NOT RUN';reason='Defender cmdlets unavailable'}) }

    $stage = 'AppLocker baseline and service'
    Import-Module AppLocker -ErrorAction Stop
    $beforeXml = Get-AppLockerPolicy -Local -Xml
    $beforeEffectiveXml = Get-AppLockerPolicy -Effective -Xml
    $beforeXml | Set-Content -LiteralPath $baseline -Encoding UTF8
    $originalService = Get-Service AppIDSvc
    $serviceWasRunning = $originalService.Status -eq 'Running'
    Start-Service AppIDSvc
    if (-not $channelWasEnabled) {
        & wevtutil.exe sl 'Microsoft-Windows-AppLocker/EXE and DLL' /e:true
        if ($LASTEXITCODE -ne 0) { throw 'Cannot enable AppLocker event channel.' }
    }
    $name = 'csLab' + [Guid]::NewGuid().ToString('N').Substring(0,10)
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $password = ConvertTo-SecureString ('Cs!' + [BitConverter]::ToString($bytes).Replace('-','') + 'a1') -AsPlainText -Force
    $stage = 'temporary standard account'
    $testUser = New-LocalUser -Name $name -Password $password -AccountNeverExpires -Description 'Disposable CommandShield policy test'
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    Add-LocalGroupMember -Group $users.Name -Member $testUser
    $credential = [PSCredential]::new("$env:COMPUTERNAME\$name", $password)
    $exe = Join-Path $root 'COMMANDSHIELD_POLICY_TARGET.exe'
    Copy-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Destination $exe
    & icacls.exe $root /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot grant test user read/execute access to its lab directory.' }
    $escaped = [Security.SecurityElement]::Escape($exe)
    $sid = $testUser.SID.Value
    $allowId = [Guid]::NewGuid().ToString()
    $denyId = [Guid]::NewGuid().ToString()
    $audit = Join-Path $private 'applocker-audit.xml'
    $policy = @"
<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="AuditOnly">
<FilePathRule Id="$allowId" Name="Lab allow control" Description="Disposable lab only" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>
<FilePathRule Id="$denyId" Name="CommandShield narrow test deny" Description="Only copied marker executable for temporary test SID" UserOrGroupSid="$sid" Action="Deny"><Conditions><FilePathCondition Path="$escaped" /></Conditions></FilePathRule>
</RuleCollection></AppLockerPolicy>
"@
    $policy | Set-Content -LiteralPath $audit -Encoding UTF8
    $stage = 'AuditOnly action and 8003 record'
    Set-AppLockerPolicy -XmlPolicy $audit
    $policyChanged = $true
    & gpupdate.exe /target:computer /force /wait:60 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Group policy refresh failed after AuditOnly configuration.' }
    Invoke-PolicyConversion
    Start-Sleep -Seconds 30
    if (-not (Invoke-LabExecutable $exe $credential 'audit')) { throw 'AuditOnly unexpectedly denied the benign target or test account could not run it.' }
    Start-Sleep -Seconds 3
    $auditEvents = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-AppLocker/EXE and DLL';Id=8003;StartTime=$start} -ErrorAction SilentlyContinue | Where-Object { $_.ToXml() -match 'COMMANDSHIELD_POLICY_TARGET' })
    if (-not $auditEvents.Count) {
        [xml]$effective = Get-AppLockerPolicy -Effective -Xml
        $decisions = @(Test-AppLockerPolicy -XmlPolicy $audit -Path $exe -User $sid | ForEach-Object { [string]$_.PolicyDecision })
        $logCounts = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-AppLocker/EXE and DLL';StartTime=$start} -ErrorAction SilentlyContinue | Group-Object Id | ForEach-Object { @{event_code=$_.Name;count=$_.Count} })
        Write-LabJson @{exe_modes=@($effective.AppLockerPolicy.RuleCollection | Where-Object {$_.Type -eq 'Exe'} | ForEach-Object {$_.EnforcementMode});
            static_decisions=$decisions;service_state=[string](Get-Service AppIDSvc).Status;event_counts=$logCounts;
            channel_initially_enabled=$channelWasEnabled;appid_driver_state=[string](Get-Service AppID -ErrorAction SilentlyContinue).Status;
            policy_converter_present=($null -ne $converterTask);policy_converter_initially_disabled=$converterWasDisabled;
            compiled_exe_policy_present=(Test-Path "$env:SystemRoot\System32\AppLocker\Exe.AppLocker")} (Join-Path $safe 'applocker-diagnostic.json')
        throw 'AuditOnly action ran but no matching 8003 event was observed.'
    }
    $checks.Add(@{name='AppLocker AuditOnly';status='PASS';allowed=$true;event_code='8003'})
    $enforce = Join-Path $private 'applocker-enforce.xml'
    $policy.Replace('EnforcementMode="AuditOnly"','EnforcementMode="Enabled"') | Set-Content -LiteralPath $enforce -Encoding UTF8
    $stage = 'narrow enforcement, ordinary control and 8004 record'
    Set-AppLockerPolicy -XmlPolicy $enforce
    & gpupdate.exe /target:computer /force /wait:60 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Group policy refresh failed after scoped enforcement.' }
    Invoke-PolicyConversion
    Start-Sleep -Seconds 5
    if ($OfflineProbeContext) {
        & python (Join-Path $PSScriptRoot '../../scripts/windows_direct_lab.py') --action outage --context $OfflineProbeContext
        if ($LASTEXITCODE -ne 0) { throw 'Could not verify native Elasticsearch outage.' }
        $elasticOffline = $true
    }
    if (Invoke-LabExecutable $exe $credential 'enforce') { throw 'Scoped target was not blocked.' }
    if (-not (Invoke-LabExecutable "$env:SystemRoot\System32\cmd.exe" $credential 'allowed-control')) { throw 'Ordinary CMD control failed.' }
    Start-Sleep -Seconds 3
    $blockEvents = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-AppLocker/EXE and DLL';Id=8004;StartTime=$start} -ErrorAction SilentlyContinue | Where-Object { $_.ToXml() -match 'COMMANDSHIELD_POLICY_TARGET' })
    if (-not $blockEvents.Count) { throw 'Action failed but no corresponding 8004 policy block event was observed.' }
    if ($elasticOffline) {
        $offlineRecords = @($blockEvents | ForEach-Object {
            [xml]$eventXml=$_.ToXml()
            @{timestamp=$_.TimeCreated.ToUniversalTime().ToString('o');channel='Microsoft-Windows-AppLocker/EXE and DLL';code='8004';
                record_id=[string]$_.RecordId;provider=[string]$eventXml.Event.System.Provider.Name;computer=[string]$eventXml.Event.System.Computer;data=@{}}
        })
        Write-LabJson $offlineRecords $offlineSource
    }
    $checks.Add(@{name='Scoped AppLocker enforcement';status='PASS';blocked=$true;ordinary_cmd_allowed=$true;event_code='8004'})
    foreach ($e in @($auditEvents) + @($blockEvents)) {
        $events.Add(@{'@timestamp'=$e.TimeCreated.ToUniversalTime().ToString('o'); host=@{name='COMMANDSHIELD-LAB'};
            event=@{kind='event';code=[string]$e.Id;category=@('process')}; winlog=@{channel='Microsoft-Windows-AppLocker/EXE and DLL';record_id=[string]$e.RecordId};
            commandshield=@{synthetic=$false;origin='redacted-windows-lab-source';policy_outcome=$(if($e.Id -eq 8003){'audited'}else{'blocked'})}})
    }
} catch {
    $checks.Add(@{name='AppLocker runtime';status='FAIL';stage=$stage;reason=$_.Exception.Message;error_type=$_.Exception.GetType().Name})
} finally {
    $restored = $false
    if ($elasticOffline) {
        try {
            & python (Join-Path $PSScriptRoot '../../scripts/windows_direct_lab.py') --action recover --context $OfflineProbeContext --source $offlineSource
            if ($LASTEXITCODE -ne 0) { throw 'Offline policy delivery/recovery was not verified.' }
            $checks.Add(@{name='Native Elastic outage with local prevention';status='PASS';ordinary_cmd_allowed=$true;actual_block_while_offline=$true})
        } catch {
            $checks.Add(@{name='Native Elastic outage with local prevention';status='FAIL';error_type=$_.Exception.GetType().Name})
        }
    }
    try {
        if ($policyChanged) {
            # First replace the enforced deny with AuditOnly while AppIDSvc is still
            # running. Clearing an empty baseline alone can leave the driver cache
            # enforcing the previous collection on hosted images.
            Set-AppLockerPolicy -XmlPolicy $audit
            Invoke-PolicyConversion
            Start-Sleep -Seconds 5
            Set-AppLockerPolicy -XmlPolicy $baseline
            & gpupdate.exe /target:computer /force /wait:60 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Group policy refresh failed during rollback.' }
            Invoke-PolicyConversion
            $deadline = (Get-Date).AddSeconds(60)
            do {
                Start-Sleep -Seconds 3
                $targetRestored = Invoke-LabExecutable $exe $credential 'restored'
            } while (-not $targetRestored -and (Get-Date) -lt $deadline)
            if (-not $targetRestored) {
                # Microsoft's local-policy removal procedure also stops the AppID
                # runtime. Never alter startup configuration or delete system files.
                & "$env:SystemRoot\System32\appidtel.exe" stop | Out-Null
                $refreshResults = @{}
                foreach ($serviceName in @('AppLockerFltr','AppIDSvc','AppID')) {
                    if ($driverServices.ContainsKey($serviceName)) {
                        & sc.exe stop $serviceName | Out-Null
                        $refreshResults[$serviceName] = $LASTEXITCODE
                    }
                }
                foreach ($serviceName in @('AppID','AppIDSvc','AppLockerFltr')) {
                    if ($driverServices.ContainsKey($serviceName) -and $driverServices[$serviceName] -eq 'Running') {
                        Start-Service $serviceName -ErrorAction Stop
                    }
                }
                Write-LabJson @{stop_return_codes=$refreshResults;converter_last_result=$(if($converterTask){(Get-ScheduledTaskInfo -TaskName $converterTask.TaskName -TaskPath $converterTask.TaskPath).LastTaskResult}else{$null})} (Join-Path $safe 'rollback-refresh.json')
                Start-Sleep -Seconds 5
                $targetRestored = Invoke-LabExecutable $exe $credential 'restored'
            }
            if ((Get-PolicyFingerprint (Get-AppLockerPolicy -Local -Xml)) -ne (Get-PolicyFingerprint $beforeXml)) { throw 'AppLocker baseline mismatch' }
            if ((Get-PolicyFingerprint (Get-AppLockerPolicy -Effective -Xml)) -ne (Get-PolicyFingerprint $beforeEffectiveXml)) { throw 'Effective AppLocker baseline mismatch' }
            if (-not $targetRestored) { throw 'Restored target did not run' }
        }
        $checks.Add(@{name='AppLocker baseline rollback';status='PASS';local_and_effective_policy_match=$true;ordinary_target_allowed=$policyChanged})
    } catch {
        $checks.Add(@{name='AppLocker baseline rollback';status='FAIL';reason=$_.Exception.Message;error_type=$_.Exception.GetType().Name})
    }
    # Restore Defender independently even if AppLocker recovery failed.
    try {
        foreach ($id in $asrChanged) {
            if ($null -eq $asrBefore[$id]) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $id }
            else { Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions $asrBefore[$id] }
            $current = Get-MpPreference
            $index = [Array]::IndexOf(@($current.AttackSurfaceReductionRules_Ids), $id)
            if ($null -eq $asrBefore[$id]) { if ($index -ge 0) { throw 'ASR removal did not restore original absence' } }
            elseif ($index -lt 0 -or [int]$current.AttackSurfaceReductionRules_Actions[$index] -ne $asrBefore[$id]) { throw 'ASR original state mismatch' }
        }
        $restored = @($checks | Where-Object { $_.name -eq 'AppLocker baseline rollback' -and $_.status -eq 'PASS' }).Count -eq 1
        $checks.Add(@{name='Exact policy rollback';status=$(if($restored){'PASS'}else{'FAIL'});applocker_restored=$restored;asr_rules_restored=$asrChanged.Count;ordinary_target_allowed=($policyChanged -and $restored)})
    } catch {
        $checks.Add(@{name='Exact policy rollback';status='FAIL';reason=$_.Exception.Message;error_type=$_.Exception.GetType().Name})
    } finally {
        if ($null -ne $testUser) { Remove-LocalUser -SID $testUser.SID }
        if ($null -ne $originalService -and -not $serviceWasRunning) { Stop-Service AppIDSvc -ErrorAction SilentlyContinue }
        if (-not $channelWasEnabled) { & wevtutil.exe sl 'Microsoft-Windows-AppLocker/EXE and DLL' /e:false }
        if ($converterWasDisabled) { Disable-ScheduledTask -TaskName $converterTask.TaskName -TaskPath $converterTask.TaskPath | Out-Null }
        Write-LabJson @{checks=$checks.ToArray();synthetic=$false;rollback_verified=$restored;
            limitations=@('Disposable Windows lab only','Reboot and snapshot restore are outside this run','ASR audit configuration is not proof of a behavior event or prevention')
        } (Join-Path $safe 'policy-summary.json')
        $events.ToArray() | ForEach-Object { $_ | ConvertTo-Json -Depth 12 -Compress } | Set-Content -LiteralPath (Join-Path $safe 'policy-events.ndjson') -Encoding UTF8
    }
}
if (@($checks | Where-Object { $_.status -eq 'FAIL' }).Count) { throw 'Policy lab recorded a failure; see redacted summary.' }
Write-Output 'PASS: narrow lab policy checks and baseline restoration. See the redacted summary for each outcome.'
