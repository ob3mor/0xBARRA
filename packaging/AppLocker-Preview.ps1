# Laboratory helper. Not part of the product and not shipped in the bundle: Harden.ps1 is what applies
# AppLocker. This only prints an audit-only sample policy for one reviewed file and one standard lab
# account, to look at what Windows generates. It changes nothing on the computer.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][ValidatePattern('\A[a-f0-9]{64}\z')][string]$ApprovedSha256,
    [Parameter(Mandatory)][ValidatePattern('\AS-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{3,10}\z')][string]$LabUserSid
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1.' }

$inputFile = Get-Item -LiteralPath $Executable
if ($inputFile -isnot [IO.FileInfo] -or $inputFile.Extension -ne '.exe' -or
    ($inputFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $inputFile.PSDrive.Root -notmatch '\A[A-Za-z]:\\\z') {
    throw 'Select a local executable file.'
}
# Keep the file open without write/delete sharing while deriving its AppLocker-native identity.
$handle = [IO.File]::Open($inputFile.FullName, 'Open', 'Read', 'Read')
try {
    $hash = (Get-FileHash -InputStream $handle -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -cne $ApprovedSha256) { throw 'The file does not match the reviewed flat SHA-256.' }
    $account = (Get-LocalUser -SID $LabUserSid)
    if (-not $account.Enabled) { throw 'The selected local account must be enabled.' }
    $administrators = Get-LocalGroupMember -SID 'S-1-5-32-544'
    if ($administrators | Where-Object { $_.ObjectClass -eq 'Group' -or $_.SID.Value -eq $LabUserSid }) {
        throw 'Administrator membership is direct or ambiguous. Select a standard account on a standalone computer.'
    }
    $native = @(Get-AppLockerFileInformation -Path $inputFile.FullName)
    [xml]$preview = New-AppLockerPolicy -FileInformation $native -RuleType Hash -User $account.SID.Value -Xml
    $collection = $preview.SelectSingleNode('/AppLockerPolicy/RuleCollection[@Type="Exe"]')
    if ($null -eq $collection -or $collection.SelectNodes('FileHashRule').Count -ne 1) {
        throw 'Windows did not generate one native executable hash rule.'
    }
    $deny = $collection.SelectSingleNode('FileHashRule')
    $deny.SetAttribute('Action','Deny')
    $deny.SetAttribute('Name','0xBARRA reviewed laboratory image')
    $deny.SetAttribute('UserOrGroupSid',$account.SID.Value)
    $collection.SetAttribute('EnforcementMode','AuditOnly')
    $allow = $preview.CreateElement('FilePathRule')
    $allow.SetAttribute('Id',([Guid]::NewGuid().ToString('D')))
    $allow.SetAttribute('Name','Laboratory audit allow control')
    $allow.SetAttribute('Description','Audit sample for a clean computer; do not merge into an existing allowlist.')
    $allow.SetAttribute('UserOrGroupSid','S-1-1-0')
    $allow.SetAttribute('Action','Allow')
    $conditions = $preview.CreateElement('Conditions')
    $path = $preview.CreateElement('FilePathCondition')
    $path.SetAttribute('Path','*')
    $conditions.AppendChild($path) | Out-Null
    $allow.AppendChild($conditions) | Out-Null
    $collection.AppendChild($allow) | Out-Null
    $preview.OuterXml
} finally {
    $handle.Dispose()
}
