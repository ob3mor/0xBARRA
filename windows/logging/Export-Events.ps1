# Rawda: read-only bounded Windows event export. Caller keeps this data private.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Security','Microsoft-Windows-PowerShell/Operational','PowerShellCore/Operational','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-AppLocker/EXE and DLL','Microsoft-Windows-AppLocker/MSI and Script','Microsoft-Windows-Windows Defender/Operational','System')][string]$Channel,
    [long]$AfterRecordId=0,
    [ValidateRange(1,1000)][int]$Limit=200,
    [Parameter(Mandatory)][string]$SinceUtc
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$since=[DateTimeOffset]::Parse($SinceUtc).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$supported=@{
    'Security'=@(4688,4697);'Microsoft-Windows-PowerShell/Operational'=@(4104);'PowerShellCore/Operational'=@(4104);
    'Microsoft-Windows-Sysmon/Operational'=@(1);'Microsoft-Windows-AppLocker/EXE and DLL'=@(8003,8004);
    'Microsoft-Windows-AppLocker/MSI and Script'=@(8006,8007);'Microsoft-Windows-Windows Defender/Operational'=@(1121,1122);
    'System'=@(7045)
}
$log=Get-WinEvent -ListLog $Channel -ErrorAction Stop
if (-not $log.IsEnabled) { throw 'Requested source channel is disabled.' }
$latest=Get-WinEvent -LogName $Channel -MaxEvents 1 -ErrorAction SilentlyContinue
if ($null -ne $latest -and $AfterRecordId -gt $latest.RecordId) { throw 'Channel record IDs reset; explicit checkpoint recovery is required.' }
$ids=($supported[$Channel] | ForEach-Object { "EventID=$_" }) -join ' or '
$xpath="*[System[(EventRecordID > $AfterRecordId) and ($ids) and TimeCreated[@SystemTime >= '$since']]]"
$events=@(Get-WinEvent -LogName $Channel -FilterXPath $xpath -Oldest -MaxEvents $Limit -ErrorAction SilentlyContinue)
$output=[Collections.Generic.List[object]]::new()
foreach ($event in $events) {
    [xml]$xml=$event.ToXml()
    $data=@{}
    foreach ($node in $xml.SelectNodes('//*[local-name()="EventData"]/*[local-name()="Data"]')) { $data[$node.GetAttribute('Name')]=$node.InnerText }
    if (-not $data.Count) {
        foreach ($node in $xml.SelectNodes('//*[local-name()="UserData"]//*[not(*)]')) { $data[$node.LocalName]=$node.InnerText }
    }
    $output.Add(@{timestamp=$event.TimeCreated.ToUniversalTime().ToString('o');channel=$Channel;code=[string]$event.Id;
        record_id=[string]$event.RecordId;provider=[string]$xml.Event.System.Provider.Name;computer=[string]$xml.Event.System.Computer;data=$data})
}
@{records=$output.ToArray();channel=$Channel;source_enabled=$true} | ConvertTo-Json -Depth 12 -Compress
