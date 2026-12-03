# Host-side helper for the two-computer domain lab. Dot-source it, then call Invoke-Guest.
# It needs the Azure CLI, signed in, and three values of your own: nothing here names an account.
#   $env:BARRA_LAB_SUBSCRIPTION   the subscription id the lab is in
#   $env:BARRA_LAB_GROUP          the resource group that holds the two lab computers
# The lab computers have no public address. Every script in this folder is sent to a guest with the Azure
# run command and runs there as SYSTEM. The run command returns at most about 4 KB of output and runs one
# script at a time on each computer.
$ErrorActionPreference = 'Stop'
if (-not $env:BARRA_LAB_SUBSCRIPTION -or -not $env:BARRA_LAB_GROUP) { throw 'Set BARRA_LAB_SUBSCRIPTION and BARRA_LAB_GROUP first.' }

function Invoke-Guest([string]$Vm, [string]$ScriptPath, [string[]]$Parameters = @()) {
    $call = @('vm', 'run-command', 'invoke', '--subscription', $env:BARRA_LAB_SUBSCRIPTION, '-g', $env:BARRA_LAB_GROUP, '-n', $Vm,
        '--command-id', 'RunPowerShellScript', '--scripts', "@$ScriptPath", '-o', 'json')
    if ($Parameters.Count -gt 0) { $call += '--parameters'; $call += $Parameters }
    $previous = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $json = & az @call 2>$null | Out-String
    $ErrorActionPreference = $previous
    if (-not $json.Trim()) { throw "run-command on $Vm returned nothing" }
    $parsed = $json | ConvertFrom-Json
    $out = [string]$parsed.value[0].message; $err = [string]$parsed.value[1].message
    if ($err.Trim()) { $out + "`n--- stderr ---`n" + $err } else { $out }
}

# The console of a lab computer as Azure's boot diagnostics sees it, saved as a PNG.
function Save-ConsolePicture([string]$Vm, [string]$Out) {
    $uri = az vm boot-diagnostics get-boot-log-uris --subscription $env:BARRA_LAB_SUBSCRIPTION -g $env:BARRA_LAB_GROUP -n $Vm --query consoleScreenshotBlobUri -o tsv
    if (-not $uri) { throw "no console picture for $Vm" }
    $bmp = [IO.Path]::ChangeExtension($Out, '.bmp')
    Invoke-WebRequest -Uri $uri -OutFile $bmp -UseBasicParsing
    Add-Type -AssemblyName System.Drawing
    $image = [Drawing.Image]::FromFile($bmp)
    try { $image.Save($Out, [Drawing.Imaging.ImageFormat]::Png) } finally { $image.Dispose() }
    Remove-Item $bmp -Force
}
