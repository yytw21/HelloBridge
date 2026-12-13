#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot

function Find-Artifact($rel1, $rel2) {
    $p1 = Join-Path $root $rel1
    if (Test-Path $p1) { return $p1 }
    $p2 = Join-Path $root $rel2
    if (Test-Path $p2) { return $p2 }
    throw "Missing artifact: tried $p1 and $p2"
}

$serviceSrc = Find-Artifact "hellobridge-service.exe" "target\release\hellobridge-service.exe"
$cliSrc     = Find-Artifact "hellobridge-cli.exe"     "target\release\hellobridge-cli.exe"
$guiSrc     = Find-Artifact "hellobridge-gui.exe"     "target\release\hellobridge-gui.exe"
$cpSrc      = Find-Artifact "HelloBridgeCP.dll"       "native\HelloBridgeCP\out\HelloBridgeCP.dll"

$installDir = "C:\Program Files\HelloBridge"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null

# Ensure config directory is writable by standard users (for GUI QR pairing)
New-Item -ItemType Directory -Force -Path "C:\ProgramData\HelloBridge" | Out-Null
icacls "C:\ProgramData\HelloBridge" /grant "*S-1-5-32-545:(OI)(CI)M" /T | Out-Null

# Stop existing service/GUI if running
sc.exe stop HelloBridgeService 2>$null | Out-Null
Stop-Process -Name "hellobridge-gui" -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

Copy-Item $serviceSrc (Join-Path $installDir "hellobridge-service.exe") -Force
Copy-Item $cliSrc     (Join-Path $installDir "hellobridge-cli.exe")     -Force
Copy-Item $guiSrc     (Join-Path $installDir "hellobridge-gui.exe")     -Force

# Create or update Windows Service (runs as LocalSystem at boot before login)
$binPath = "`"$installDir\hellobridge-service.exe`""
sc.exe query HelloBridgeService 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    sc.exe create HelloBridgeService binPath= $binPath start= auto DisplayName= "HelloBridge Biometric Unlock Service" | Out-Null
} else {
    sc.exe config HelloBridgeService binPath= $binPath start= auto | Out-Null
}
sc.exe start HelloBridgeService | Out-Null

# Allow inbound LAN ports (47832 unlock, 47833 one-time QR pairing)
if (-not (Get-NetFirewallRule -DisplayName "HelloBridge Service" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "HelloBridge Service" -Direction Inbound -Protocol TCP -LocalPort 47832 -Action Allow | Out-Null
    New-NetFirewallRule -DisplayName "HelloBridge Service UDP" -Direction Inbound -Protocol UDP -LocalPort 47832 -Action Allow | Out-Null
}
if (-not (Get-NetFirewallRule -DisplayName "HelloBridge Pairing" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "HelloBridge Pairing" -Direction Inbound -Protocol TCP -LocalPort 47833 -Action Allow | Out-Null
}

# Install Credential Provider V2 DLL (alongside existing Password/PIN providers)
Copy-Item $cpSrc "C:\Windows\System32\HelloBridgeCP.dll" -Force

$clsid = "{7E110B01-8890-4A1C-9C3A-AA0000000001}"
$clsidPath = "HKLM:\SOFTWARE\Classes\CLSID\$clsid"
$inprocPath = "$clsidPath\InprocServer32"
$cpPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$clsid"

New-Item -Path $inprocPath -Force | Out-Null
Set-ItemProperty -Path $clsidPath -Name "(Default)" -Value "HelloBridgeCredentialProvider"
Set-ItemProperty -Path $inprocPath -Name "(Default)" -Value "C:\Windows\System32\HelloBridgeCP.dll"
Set-ItemProperty -Path $inprocPath -Name "ThreadingModel" -Value "Apartment"

New-Item -Path $cpPath -Force | Out-Null
Set-ItemProperty -Path $cpPath -Name "(Default)" -Value "HelloBridgeCredentialProvider"

Write-Host "HelloBridge installed successfully!"
Write-Host "Launch: $installDir\hellobridge-gui.exe"
