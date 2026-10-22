# Rawda: CS-03/08/09/10. Mutation is refused outside disposable hosted Windows.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory, [switch]$ConfirmIsolatedLab)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../policies/LabSafety.psm1') -Force
Assert-DisposableLab -ConfirmIsolatedLab:$ConfirmIsolatedLab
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
try {
    & auditpol.exe /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enable Process Creation audit.' }
    foreach ($value in $values) {
        New-Item -Path $value.Path -Force | Out-Null
        New-ItemProperty -Path $value.Path -Name $value.Name -PropertyType DWord -Value 1 -Force | Out-Null
    }
    if (Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue) { throw 'Refusing to replace a pre-existing Sysmon installation.' }
    $archive = Join-Path $private 'Sysmon.zip'
    Invoke-WebRequest 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $archive -UseBasicParsing
    Expand-Archive -LiteralPath $archive -DestinationPath (Join-Path $private 'sysmon')
    $sysmon = Join-Path $private 'sysmon/Sysmon64.exe'
    $signature = Get-AuthenticodeSignature -LiteralPath $sysmon
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Microsoft Corporation') { throw 'Sysmon signature/publisher verification failed.' }
    $schema = & $sysmon -accepteula -s 2>&1 | Out-String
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
    & $sysmon -accepteula -i $config 2>&1 | Out-File (Join-Path $private 'sysmon-install.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Sysmon did not accept the generated configuration.' }
    $sysmonInstalled = $true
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
    foreach ($source in $sources) {
        $found = @(Get-WinEvent -FilterHashtable @{LogName=$source.Name; Id=$source.Id; StartTime=$started} -ErrorAction SilentlyContinue | Where-Object { $_.ToXml().Contains($marker) })
        foreach ($event in $found) {
            [xml]$xml = $event.ToXml()
            $data = @{}
            foreach ($node in $xml.Event.EventData.Data) { $data[[string]$node.Name] = [string]$node.'#text' }
            $records.Add(@{timestamp=$event.TimeCreated.ToUniversalTime().ToString('o'); channel=$source.Name; code=[string]$source.Id;
                record_id=[string]$event.RecordId; provider=[string]$xml.Event.System.Provider.Name; data=$data})
        }
        $checks.Add(@{name=$source.Name; event_code=$source.Id; status=$(if($found.Count){'PASS'}elseif($source.Required){'FAIL'}else{'NOT RUN'}); matches=$found.Count})
    }
    # Raw records are temporary/private only; a separate allowlist mapper redacts them.
    Write-LabJson $records.ToArray() (Join-Path $private 'source-records.json')
    $os = Get-CimInstance Win32_OperatingSystem
    Write-LabJson @{os_caption=$os.Caption; os_version=$os.Version; os_build=$os.BuildNumber;
        disposable_hosted_vm=$true; snapshot_recovery='NOT RUN: no snapshot API on standard hosted runners';
        sysmon_signature='Valid Microsoft publisher'; sysmon_schema=$schemaVersion;
        sysmon_sha256=(Get-FileHash $sysmon -Algorithm SHA256).Hash.ToLowerInvariant();
        started_at=$started.ToUniversalTime().ToString('o'); checks=$checks.ToArray();
        source_records=$records.Count; synthetic=$false; limitations=@('Only generated benign marker events are exported','No snapshot recovery or teammate environment is claimed')
    } (Join-Path $safe 'telemetry-summary.json')
} finally {
    if ($sysmonInstalled) {
        & $sysmon -u force 2>&1 | Out-File (Join-Path $private 'sysmon-uninstall.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Sysmon uninstall failed; disposable runner cleanup is required.' }
    }
    foreach ($value in $values) { Restore-RegistryValue $value }
    & auditpol.exe /restore /file:$auditPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Advanced audit policy restore failed.' }
    & auditpol.exe /backup /file:$auditAfter | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot verify restored audit policy.' }
    $before = @(Get-Content -LiteralPath $auditPath | Where-Object { $_.Trim() })
    $after = @(Get-Content -LiteralPath $auditAfter | Where-Object { $_.Trim() })
    if (Compare-Object $before $after) { throw 'Restored audit policy differs from the baseline.' }
    $rollback = $true
    Write-LabJson @{registry_values_restored=$true; audit_policy_restored=$rollback; sysmon_removed=$sysmonInstalled;
        verified_at=[DateTime]::UtcNow.ToString('o')} (Join-Path $safe 'telemetry-rollback.json')
}
if (@($checks | Where-Object { $_.status -eq 'FAIL' }).Count) { throw 'A required source event was not observed.' }
Write-Output 'PASS: benign source-event collection and exact logging baseline restoration. Raw data stays private.'
