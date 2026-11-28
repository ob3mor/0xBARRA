# Host-side helpers for driving a lab VM through VBoxManage. Dot-source: . .\Host.ps1 -Vm 'Barra-Win11-QA'
param(
    [Parameter(Mandatory)][string]$Vm,
    [string]$Work = (Join-Path $env:TEMP 'BarraAcceptance'),
    # Which arrow moves from No to Yes on the consent prompt: Left on a left-to-right Windows, Right on an Arabic or Hebrew one.
    [ValidateSet('Left','Right')][string]$ConsentArrow = 'Left'
)
$script:ConsentArrow = $ConsentArrow
$script:Vm = $Vm
$script:Vb = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe"
$script:Pad = [IO.Directory]::CreateDirectory($Work).FullName
$script:Serial = Join-Path $script:Pad "$Vm-serial.log"

function Invoke-Vb {
    # VBoxManage writes progress to stderr. Run it through cmd so PowerShell 5.1 does not turn that into errors.
    $line = ($args | ForEach-Object { if ($_ -match '[\s"]') { '"{0}"' -f ($_ -replace '"','\"') } else { $_ } }) -join ' '
    cmd /c "`"$script:Vb`" $line 2>&1"
}

function Get-VmState { ((Invoke-Vb showvminfo $script:Vm --machinereadable) | Select-String '^VMState=').Line -replace 'VMState=|"','' }

function Save-Screen([string]$Name) {
    $path = Join-Path $script:Pad "$Name.png"
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    $null = Invoke-Vb controlvm $script:Vm screenshotpng $path
    $path
}

# Scancodes are passed as one quoted string: PowerShell reads a bare 1d or 9d as a decimal number.
function Send-Scan([string]$Codes) {
    $out = Invoke-Vb controlvm $script:Vm keyboardputscancode @($Codes -split ' ')
    if ($LASTEXITCODE -ne 0) { throw "keyboardputscancode failed: $out" }
}
function Send-Text([string]$Text) { $null = Invoke-Vb controlvm $script:Vm keyboardputstring $Text }
function Send-Enter { Send-Scan '1c 9c' }
function Send-WinR { Send-Scan 'e0 5b 13 93 e0 db' }
function Send-CtrlShiftEnter { Send-Scan '1d 2a 1c 9c aa 9d' }
function Send-UacYes {
    # Focus starts on No. Move to Yes, then Space.
    Send-Scan $(if ($script:ConsentArrow -eq 'Right') { 'e0 4d e0 cd' } else { 'e0 4b e0 cb' })
    Start-Sleep -Milliseconds 400
    Send-Scan '39 b9'
}

function Get-SerialTail([int]$Lines = 15) {
    if (Test-Path -LiteralPath $script:Serial) { Get-Content -LiteralPath $script:Serial -Tail $Lines } else { '(no serial log yet)' }
}

# Waits until the serial log contains a line matching $Pattern, or the timeout passes. Returns $true when found.
function Wait-Serial([string]$Pattern, [int]$TimeoutSeconds = 600) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ((Test-Path -LiteralPath $script:Serial) -and (Select-String -LiteralPath $script:Serial -Pattern $Pattern -Quiet)) { return $true }
        Start-Sleep -Seconds 2
    }
    $false
}

