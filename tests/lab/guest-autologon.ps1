param([string]$Password)
# Lab only: the domain administrator signs in on the console at boot, so that the console can be photographed
# through Azure boot diagnostics. The VM has no public address and is deleted with its resource group.
$ErrorActionPreference = 'Stop'
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $winlogon -Name AutoAdminLogon -Value '1' -Type String
Set-ItemProperty $winlogon -Name DefaultDomainName -Value 'BARRALAB' -Type String
Set-ItemProperty $winlogon -Name DefaultUserName -Value 'barralab' -Type String
Set-ItemProperty $winlogon -Name DefaultPassword -Value $Password -Type String
# No first-sign-in privacy page, no Server Manager, no lock on idle, no Ctrl+Alt+Del page.
$null = New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE' -Force
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE' -Name DisablePrivacyExperience -Value 1 -Type DWord
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\ServerManager' -Name DoNotOpenServerManagerAtLogon -Value 1 -Type DWord
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name DisableCAD -Value 1 -Type DWord
powercfg /change monitor-timeout-ac 0 | Out-Null
'autologon set for BARRALAB\barralab on ' + $env:COMPUTERNAME + '; restarting'
shutdown.exe /r /t 5 /f | Out-Null
