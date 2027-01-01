; Per-user installer: no administrator rights, data kept when the program is removed.
; iscc /DSource=<extracted ZIP folder> /DOutput=<folder> /DVersion=2.0.0-rc15 eye-horus.iss
[Setup]
AppId={{6E0B6B0E-5C0E-4C39-9C52-9F6B9E1D2A15}
AppName=Eye Horus
AppVersion={#Version}
AppPublisher=Eye Horus Project
AppPublisherURL=https://github.com/hoang12122/Network-monitoring
DefaultDirName={autopf}\Eye Horus
DefaultGroupName=Eye Horus
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile={#Source}\LICENSE.txt
OutputDir={#Output}
OutputBaseFilename=EyeHorus-{#Version}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
UninstallDisplayName=Eye Horus
UninstallDisplayIcon={app}\eye-horus.ico
SetupIconFile={#Source}\eye-horus.ico

[Tasks]
Name: desktopicon; Description: "{cm:CreateDesktopIcon}"

[Files]
Source: "{#Source}\*"; DestDir: "{app}"; Excludes: "\data\*"; Flags: recursesubdirs ignoreversion
Source: "{#Source}\data\devices.csv"; DestDir: "{app}\data"; Flags: onlyifdoesntexist uninsneveruninstall

[Icons]
; The command window behind the interface starts minimised.
Name: "{group}\Eye Horus"; Filename: "{app}\eye-horus.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\eye-horus.ico"; Flags: runminimized
Name: "{group}\Eye Horus (browser)"; Filename: "{app}\eye-horus.cmd"; Parameters: "--browser"; WorkingDir: "{app}"; IconFilename: "{app}\eye-horus.ico"; Flags: runminimized
Name: "{group}\Eye Horus (Administrator)"; Filename: "{app}\eye-horus-admin.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\eye-horus.ico"
Name: "{autodesktop}\Eye Horus"; Filename: "{app}\eye-horus.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\eye-horus.ico"; Flags: runminimized; Tasks: desktopicon

[Run]
Filename: "{app}\eye-horus.cmd"; Description: "{cm:LaunchProgram,Eye Horus}"; Flags: postinstall nowait skipifsilent shellexec runminimized
