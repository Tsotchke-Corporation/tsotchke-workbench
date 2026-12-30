; Q-Veil Post-Quantum VPN — Native Windows Installer (Inno Setup 6)
[Setup]
AppName=Q-Veil Post-Quantum VPN
AppVersion=1.6.2
AppPublisher=Tsotchke Corporation
AppPublisherURL=https://vpn.tsotchke.net
DefaultDirName={autopf}\Q-Veil VPN
DefaultGroupName=Q-Veil VPN
OutputDir=..\..\..\dist\qveil-release
OutputBaseFilename=Q-Veil-v1.6.2-windows-amd64-setup
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Files]
Source: "..\..\..\dist\qveil-release\qveil-v1.6.2-windows-amd64\qveil-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\..\dist\qveil-release\qveil-v1.6.2-windows-amd64\qveild.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\..\dist\qveil-release\qveil-v1.6.2-windows-amd64\qveil-voucher-mint.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\..\dist\qveil-release\qveil-v1.6.2-windows-amd64\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\Q-Veil VPN"; Filename: "{app}\qveil-ui.exe"; Parameters: "-listen 127.0.0.1:9443"
Name: "{autodesktop}\Q-Veil VPN"; Filename: "{app}\qveil-ui.exe"; Parameters: "-listen 127.0.0.1:9443"

[Run]
Filename: "{app}\qveil-ui.exe"; Parameters: "-listen 127.0.0.1:9443"; Description: "Launch Q-Veil Post-Quantum VPN"; Flags: nowait postinstall skipifsilent
