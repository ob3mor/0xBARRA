# Rawda: CS-03/08/09/10. Mutation is refused outside disposable hosted Windows.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory, [switch]$ConfirmIsolatedLab, [string]$LabAttestation, [string]$PrivateCollectorContext)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../policies/LabSafety.psm1') -Force
Assert-DisposableLab -ConfirmIsolatedLab:$ConfirmIsolatedLab -LabAttestation $LabAttestation
$root = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $root) { throw 'Use a new lab output directory; previous baseline must not be overwritten.' }
New-Item -ItemType Directory -Path $root | Out-Null
$private = New-Item -ItemType Directory -Path (Join-Path $root 'private')
$safe = New-Item -ItemType Directory -Path (Join-Path $root 'redacted')
$started = Get-Date
$marker = 'COMMANDSHIELD_' + [Guid]::NewGuid().ToString('N')
$auditPath = Join-Path $private 'audit-before.csv'
$auditAfter = Join-Path $private 'audit-after.csv'
$values = @(
    (Save-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'),
    (Save-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'),
    (Save-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging' 'EnableScriptBlockLogging')
)
Write-LabJson $values (Join-Path $private 'registry-before.json')
& auditpol.exe /backup /file:$auditPath | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Cannot back up advanced audit policy.' }
$sysmonInstalled = $false
$records = [Collections.Generic.List[object]]::new()
$checks = [Collections.Generic.List[object]]::new()
$rollback = $false
$stage = 'logging configuration'
function Invoke-Sysmon([string[]]$Arguments, [string]$Label) {
    $out = Join-Path $private "$Label.stdout.txt"
    $err = Join-Path $private "$Label.stderr.txt"
    $p = Start-Process -FilePath $sysmon -ArgumentList $Arguments -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
    $text = ''
    foreach ($path in @($out,$err)) {
        $bytes = [IO.File]::ReadAllBytes($path)
        if ($bytes.Length -gt 1 -and $bytes[1] -eq 0) { $text += [Text.Encoding]::Unicode.GetString($bytes) }
        else { $text += [Text.Encoding]::UTF8.GetString($bytes) }
    }
    if ($Label -eq 'schema') {
        Write-LabJson @{exit_code=$p.ExitCode; public_schema_prefix=$text.Substring(0,[Math]::Min(1200,$text.Length))} (Join-Path $safe 'sysmon-schema-diagnostic.json')
    }
    if ($p.ExitCode -ne 0) { throw "Sysmon $Label returned a nonzero exit status." }
    return $text
}
function Get-AuditState([string]$Path) {
    # Compare effective policy bitfields, not export formatting or localized labels.
    @(Import-Csv -LiteralPath $Path | Where-Object { $_.'Subcategory GUID' -match '^\{[0-9A-Fa-f-]{36}\}$' } | ForEach-Object {
        if (-not $_.PSObject.Properties['Subcategory GUID'] -or -not $_.PSObject.Properties['Setting Value']) { throw 'Unsupported audit backup schema.' }
        '{0}|{1}|{2}' -f $_.'Policy Target', $_.'Subcategory GUID', $_.'Setting Value'
    } | Sort-Object)
}
try {
    & auditpol.exe /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enable Process Creation audit.' }
    foreach ($value in $values) {
        New-Item -Path $value.Path -Force | Out-Null
        New-ItemProperty -Path $value.Path -Name $value.Name -PropertyType DWord -Value 1 -Force | Out-Null
    }
    if (Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue) { throw 'Refusing to replace a pre-existing Sysmon installation.' }
    $stage = 'Sysmon download and signature'
    $archive = Join-Path $private 'Sysmon.zip'
    Invoke-WebRequest 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $archive -UseBasicParsing
    Expand-Archive -LiteralPath $archive -DestinationPath (Join-Path $private 'sysmon')
    $sysmon = Join-Path $private 'sysmon/Sysmon64.exe'
    $signature = Get-AuthenticodeSignature -LiteralPath $sysmon
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Microsoft Corporation') { throw 'Sysmon signature/publisher verification failed.' }
    $stage = 'Sysmon schema'
    $schema = Invoke-Sysmon @('-accepteula','-s') 'schema'
    if ($schema -notmatch '<manifest schemaversion="([\d.]+)"') {
        if ($schema -notmatch 'schemaversion="([\d.]+)"') { throw 'Cannot determine installed Sysmon schema version.' }
    }
    $schemaVersion = $Matches[1]
    $config = Join-Path $private 'sysmon.xml'
    @"
<Sysmon schemaversion="$schemaVersion"><HashAlgorithms>sha256</HashAlgorithms><EventFiltering>
<ProcessCreate onmatch="exclude" />
<RegistryEvent onmatch="include"><TargetObject condition="contains">CommandShieldLab</TargetObject></RegistryEvent>
</EventFiltering></Sysmon>
"@ | Set-Content -LiteralPath $config -Encoding UTF8
    $stage = 'Sysmon installation'
    Invoke-Sysmon @('-accepteula','-i',('"' + $config + '"')) 'install' | Out-Null
    $sysmonInstalled = $true
    $stage = 'benign command execution'
    # Exclude setup chatter from the event scan, while retaining the real
    # creation time of every marker. Setup can generate large script blocks.
    $markerStarted = Get-Date
    & powershell.exe -NoProfile -NonInteractive -Command "Write-Output '$marker'" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Benign PowerShell command failed.' }
    & cmd.exe /c "echo $marker" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Benign CMD command failed.' }
    $core = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    if ($core) { & $core.Source -NoProfile -NonInteractive -Command "Write-Output '$marker'" | Out-Null }
    Start-Sleep -Seconds 8
    $sources = @(
        @{Name='Security'; Id=4688; Required=$true},
        @{Name='Microsoft-Windows-PowerShell/Operational'; Id=4104; Required=$true},
        @{Name='Microsoft-Windows-Sysmon/Operational'; Id=1; Required=$true},
        @{Name='PowerShellCore/Operational'; Id=4104; Required=$false}
    )
    $stage = 'source collection'
    foreach ($source in $sources) {
        $found = @(Get-WinEvent -FilterHashtable @{LogName=$source.Name; Id=$source.Id; StartTime=$markerStarted} -ErrorAction SilentlyContinue | Where-Object { $_.ToXml().Contains($marker) })
        foreach ($event in $found) {
            [xml]$xml = $event.ToXml()
            $data = @{}
            foreach ($node in $xml.Event.EventData.Data) { $data[[string]$node.GetAttribute('Name')] = [string]$node.InnerText }
            $records.Add(@{timestamp=$event.TimeCreated.ToUniversalTime().ToString('o'); channel=$source.Name; code=[string]$source.Id;
                record_id=[string]$event.RecordId; provider=[string]$xml.Event.System.Provider.Name; computer=[string]$xml.Event.System.Computer; data=$data})
        }
        $checks.Add(@{name=$source.Name; event_code=$source.Id; status=$(if($found.Count){'PASS'}elseif($source.Required){'FAIL'}else{'NOT RUN'}); matches=$found.Count})
    }
    # Raw records are temporary/private only; a separate allowlist mapper redacts them.
    Write-LabJson $records.ToArray() (Join-Path $private 'source-records.json')
    Write-LabJson @{marker_generation_and_source_scan_seconds=[Math]::Round(((Get-Date)-$markerStarted).TotalSeconds,2)} (Join-Path $safe 'collection-timing.json')
    if ($PrivateCollectorContext) {
        & python (Join-Path $PSScriptRoot '../../scripts/windows_direct_lab.py') --action source --context $PrivateCollectorContext --source (Join-Path $private 'source-records.json')
        if ($LASTEXITCODE -ne 0) { throw 'Direct native source delivery verification failed.' }
    }
    $os = Get-CimInstance Win32_OperatingSystem
    $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
    $cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction SilentlyContinue
    $totalSysmon = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=$started} -ErrorAction SilentlyContinue).Count
    Write-LabJson @{os_caption=$os.Caption; os_version=$os.Version; os_build=$os.BuildNumber;
        disposable_hosted_vm=($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted'); snapshot_recovery='NOT RUN: this harness does not perform Windows VM snapshot recovery';
        system_disk_bytes=[long]$disk.Size;system_disk_free_bytes=[long]$disk.FreeSpace;
        gpedit_present=(Test-Path "$env:SystemRoot\System32\gpedit.msc");secpol_present=(Test-Path "$env:SystemRoot\System32\secpol.msc");
        sysmon_file_version=(Get-Item -LiteralPath $sysmon).VersionInfo.FileVersion;
        sysmon_signature='Valid Microsoft publisher'; sysmon_schema=$schemaVersion;
        sysmon_sha256=(Get-FileHash $sysmon -Algorithm SHA256).Hash.ToLowerInvariant();
        started_at=$started.ToUniversalTime().ToString('o'); checks=$checks.ToArray();
        source_records=$records.Count; synthetic=$false; limitations=@('Only generated benign marker events are exported','No snapshot recovery or teammate environment is claimed')
        sample_seconds=[Math]::Round(((Get-Date)-$started).TotalSeconds,2);sysmon_process_events_in_window=$totalSysmon;
        endpoint_cpu_percent=$(if($cpu){$cpu.PercentProcessorTime}else{$null});
        endpoint_total_ram_bytes=[long]$os.TotalVisibleMemorySize*1024;endpoint_free_ram_bytes=[long]$os.FreePhysicalMemory*1024
    } (Join-Path $safe 'telemetry-summary.json')
} catch {
    Write-LabJson @{status='FAIL';stage=$stage;error_type=$_.Exception.GetType().Name;
        reason=$(if($stage -eq 'Sysmon schema'){$_.Exception.Message}else{'See stage; raw diagnostic remains private'})} (Join-Path $safe 'telemetry-error.json')
    throw
} finally {
    if ($sysmonInstalled) {
        Invoke-Sysmon @('-u','force') 'uninstall' | Out-Null
    }
    foreach ($value in $values) { Restore-RegistryValue $value }
    & auditpol.exe /restore /file:$auditPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Advanced audit policy restore failed.' }
    & auditpol.exe /backup /file:$auditAfter | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot verify restored audit policy.' }
    $before = Get-AuditState $auditPath
    $after = Get-AuditState $auditAfter
    $differences = @(Compare-Object $before $after)
    if ($differences.Count) {
        $safeDiff = @($differences | ForEach-Object { $parts=$_.InputObject.Split('|'); @{subcategory_guid=$parts[1];setting_value=$parts[2];side=$_.SideIndicator} })
        Write-LabJson @{status='FAIL';differences=$safeDiff} (Join-Path $safe 'audit-restore-diagnostic.json')
        throw 'Restored audit policy differs from the baseline.'
    }
    $rollback = $true
    Write-LabJson @{registry_values_restored=$true; audit_policy_restored=$rollback; sysmon_removed=$sysmonInstalled;
        verified_at=[DateTime]::UtcNow.ToString('o')} (Join-Path $safe 'telemetry-rollback.json')
}
if (@($checks | Where-Object { $_.status -eq 'FAIL' }).Count) { throw 'A required source event was not observed.' }
Write-Output 'PASS: benign source-event collection and exact logging baseline restoration. Raw data stays private.'
