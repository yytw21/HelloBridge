; HelloBridge Windows x64 Installer Script (Inno Setup 6)

#define MyAppName "HelloBridge"
#define MyAppVersion "0.1.2"
#define MyAppPublisher "yytw21"
#define MyAppURL "https://github.com/yytw21/HelloBridge"
#define MyAppExeName "hellobridge-gui.exe"

[Setup]
AppId={{7E110B01-8890-4A1C-9C3A-BB0000000001}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=HelloBridge-Setup-v{#MyAppVersion}-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\target\release\hellobridge-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\hellobridge-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\hellobridge-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\native\HelloBridgeCP\out\HelloBridgeCP.dll"; DestDir: "{sys}"; Flags: ignoreversion restartreplace uninsrestartdelete
Source: "..\scripts\*.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
Name: "{commonappdata}\HelloBridge"; Permissions: users-modify

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
; Register HelloBridge Credential Provider V2 COM CLSID (auto-removed on uninstall)
Root: HKLM; Subkey: "SOFTWARE\Classes\CLSID\{{7E110B01-8890-4A1C-9C3A-AA0000000001}"; ValueType: string; ValueName: ""; ValueData: "HelloBridgeCredentialProvider"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\Classes\CLSID\{{7E110B01-8890-4A1C-9C3A-AA0000000001}\InprocServer32"; ValueType: string; ValueName: ""; ValueData: "{sys}\HelloBridgeCP.dll"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\Classes\CLSID\{{7E110B01-8890-4A1C-9C3A-AA0000000001}\InprocServer32"; ValueType: string; ValueName: "ThreadingModel"; ValueData: "Apartment"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{{7E110B01-8890-4A1C-9C3A-AA0000000001}"; ValueType: string; ValueName: ""; ValueData: "HelloBridgeCredentialProvider"; Flags: uninsdeletekey

[Run]
; Install and start HelloBridgeService (Session 0 LocalSystem, auto-start at boot)
Filename: "sc.exe"; Parameters: "stop HelloBridgeService"; Flags: runhidden; StatusMsg: "Stopping existing HelloBridge service..."
Filename: "sc.exe"; Parameters: "delete HelloBridgeService"; Flags: runhidden
Filename: "sc.exe"; Parameters: "create HelloBridgeService binPath= ""\""{app}\hellobridge-service.exe\"""" start= auto DisplayName= ""HelloBridge Biometric Unlock Service"""; Flags: runhidden; StatusMsg: "Registering HelloBridge boot service..."
Filename: "sc.exe"; Parameters: "start HelloBridgeService"; Flags: runhidden; StatusMsg: "Starting HelloBridge service..."
; Open firewall ports for LAN fast path (BLE GATT requires no firewall port)
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""HelloBridge Service"" dir=in action=allow protocol=TCP localport=47832"; Flags: runhidden
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""HelloBridge Service UDP"" dir=in action=allow protocol=UDP localport=47832"; Flags: runhidden
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""HelloBridge Pairing"" dir=in action=allow protocol=TCP localport=47833"; Flags: runhidden
; Launch GUI after install
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM hellobridge-gui.exe"; Flags: runhidden; RunOnceId: "KillGui"
Filename: "sc.exe"; Parameters: "stop HelloBridgeService"; Flags: runhidden; RunOnceId: "StopSvc"
Filename: "sc.exe"; Parameters: "delete HelloBridgeService"; Flags: runhidden; RunOnceId: "DelSvc"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""HelloBridge Service"""; Flags: runhidden; RunOnceId: "DelFw1"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""HelloBridge Service UDP"""; Flags: runhidden; RunOnceId: "DelFw2"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""HelloBridge Pairing"""; Flags: runhidden; RunOnceId: "DelFw3"
