#Requires -RunAsAdministrator
$ErrorActionPreference = "Continue"

$clsid = "{7E110B01-8890-4A1C-9C3A-AA0000000001}"
Remove-Item "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$clsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "HKLM:\SOFTWARE\Classes\CLSID\$clsid" -Recurse -Force -ErrorAction SilentlyContinue

sc.exe stop HelloBridgeService | Out-Null
sc.exe delete HelloBridgeService | Out-Null

Remove-NetFirewallRule -DisplayName "HelloBridge Service" -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName "HelloBridge Service UDP" -ErrorAction SilentlyContinue

Write-Host "HelloBridge Credential Provider unregistered and service removed."
