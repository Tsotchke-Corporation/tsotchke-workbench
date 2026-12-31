; Q-Veil Post-Quantum VPN — Native Windows Installer (Inno Setup 6)
#ifndef MyAppVersion
  #define MyAppVersion "1.6.9"
#endif

[Setup]
AppName=Q-Veil Post-Quantum VPN
AppVersion={#MyAppVersion}
AppPublisher=Tsotchke Corporation
AppPublisherURL=https://vpn.tsotchke.net
DefaultDirName={autopf}\Q-Veil VPN
DefaultGroupName=Q-Veil VPN
OutputDir=..\..\..\dist\qveil-release
OutputBaseFilename=Q-Veil-v{#MyAppVersion}-windows-amd64-setup
SetupIconFile=..\..\assets\qveil-icon.ico
UninstallDisplayIcon={app}\qveil-icon.ico
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Files]
Source: "..\..\..\dist\qveil-release\qveil-v{#MyAppVersion}-windows-amd64\qveil-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\..\dist\qveil-release\qveil-v{#MyAppVersion}-windows-amd64\qveild.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\..\dist\qveil-release\qveil-v{#MyAppVersion}-windows-amd64\qveil-whisper.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "qveil-whisper-desktop.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "qveil-whisper-launch.vbs"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\assets\qveil-icon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\assets\qveil-whisper-icon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\..\dist\qveil-release\qveil-v{#MyAppVersion}-windows-amd64\qveil-voucher-mint.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\..\dist\qveil-release\qveil-v{#MyAppVersion}-windows-amd64\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Q-Veil VPN"; Filename: "{app}\qveil-ui.exe"; Parameters: "-listen 127.0.0.1:9443"; IconFilename: "{app}\qveil-icon.ico"
Name: "{group}\Q-Veil Whisper"; Filename: "wscript.exe"; Parameters: "//B ""{app}\qveil-whisper-launch.vbs"""; WorkingDir: "{app}"; IconFilename: "{app}\qveil-whisper-icon.ico"
Name: "{autodesktop}\Q-Veil VPN"; Filename: "{app}\qveil-ui.exe"; Parameters: "-listen 127.0.0.1:9443"; IconFilename: "{app}\qveil-icon.ico"
Name: "{autodesktop}\Q-Veil Whisper"; Filename: "wscript.exe"; Parameters: "//B ""{app}\qveil-whisper-launch.vbs"""; WorkingDir: "{app}"; IconFilename: "{app}\qveil-whisper-icon.ico"

[Run]
Filename: "{app}\qveil-ui.exe"; Parameters: "-listen 127.0.0.1:9443"; Description: "Launch Q-Veil Post-Quantum VPN"; Flags: nowait postinstall skipifsilent
