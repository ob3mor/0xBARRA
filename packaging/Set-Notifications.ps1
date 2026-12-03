<#
.SYNOPSIS
Turns the per-user tray icon and quarantine notifications on or off for this computer.

.DESCRIPTION
On registers the notification agent to start when a user signs in. It runs with that user's rights and
reads the same status as the dashboard. A notification names a flagged file only to the user whose folder
it was in, or when it was in a Public folder: nobody is told the name of another user's file. Off removes
the registration and ends the agents that are running now. The file shield service is not affected either way.

On a server that several users sign in to, every one of them gets the icon, and the counts are the same
for all of them. The installer leaves it off on Windows Server. Turn it on there only if that is what you want.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('On','Off')][string]$State,
    [switch]$ConfirmChange
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Confirm-BarraChange $ConfirmChange

if ($State -eq 'On') {
    Set-BarraNotifications $true
    if (Start-BarraNotifyAgents) {
        Write-Output 'Notifications: on. The tray icon is running for the signed-in user. Other users get it when they sign in.'
    } else {
        Write-Output 'Notifications: on. Each user gets the tray icon at their next sign-in.'
    }
} else {
    Set-BarraNotifications $false
    $stopped = Stop-BarraNotifyAgents
    Write-Output "Notifications: off. $stopped running agent(s) ended."
}
