; Inno Setup script (free: https://jrsoftware.org/isinfo.php).
; Build with installer\build.ps1

#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif

[Setup]
; Never change AppId: it is how updates find the previous installation.
AppId={{7B0F4C2E-9D1A-4F57-A6C3-2E8B5D90F1A4}
AppName=Aftermath
AppVersion={#AppVersion}
AppPublisher=PsickOSSH
AppPublisherURL=https://github.com/PsickOSSH
DefaultDirName={autopf}\Aftermath
DisableProgramGroupPage=yes
; Installs for the current user without administrator rights, or for everyone.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile=..\LICENSE
UninstallDisplayIcon={app}\aftermath.exe
; Created from assets\logo.png when the app is built.
SetupIconFile=..\target\aftermath.ico
OutputDir=..\dist
OutputBaseFilename=Aftermath-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "german"; MessagesFile: "compiler:Languages\German.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\aftermath.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\aftermath-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
; Required by the license of the detection rules built into the program.
Source: "..\rules\third-party\reversinglabs\LICENSE"; DestDir: "{app}"; DestName: "LICENSE-ReversingLabs.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Aftermath"; Filename: "{app}\aftermath.exe"
Name: "{autodesktop}\Aftermath"; Filename: "{app}\aftermath.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\aftermath.exe"; Description: "{cm:LaunchProgram,Aftermath}"; Flags: nowait postinstall skipifsilent

; The user's data (quarantined files, trusted list, settings) is deliberately
; kept when uninstalling, so that nothing quarantined is lost.
