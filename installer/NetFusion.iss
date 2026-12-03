#define AppName "NetFusion"
#ifndef AppVersion
#define AppVersion "1.1.0"
#endif
#define AppPublisher "NetFusion"
#define AppExeName "NetFusion.exe"
#ifndef AppBuildDir
#define AppBuildDir "..\dist-v1.1.0\NetFusion"
#endif

[Setup]
AppId={{F843E344-FA0F-4FAB-8EF2-5BDA8025B407}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={localappdata}\Programs\NetFusion
DefaultGroupName={#AppName}
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\{#AppExeName}
OutputDir=..\dist-v1.1.0
OutputBaseFilename=NetFusion-{#AppVersion}-Setup-x64
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ShowLanguageDialog=no
SetupIconFile=..\icon\netfusion.ico
VersionInfoVersion={#AppVersion}.0
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "{#AppBuildDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

; Replace the entire bundled runtime on upgrades so DLLs removed from a newer
; PyInstaller/Qt build cannot remain beside the current runtime and be loaded.
[InstallDelete]
Type: filesandordirs; Name: "{app}\_internal"

[Icons]
Name: "{autoprograms}\NetFusion"; Filename: "{app}\{#AppExeName}"; IconFilename: "{app}\{#AppExeName}"
Name: "{autodesktop}\NetFusion"; Filename: "{app}\{#AppExeName}"; IconFilename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Launch NetFusion"; Flags: nowait postinstall skipifsilent
