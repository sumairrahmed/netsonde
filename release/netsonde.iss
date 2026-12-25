; The installer, for Inno Setup 6.7 or later. release\build.ps1 calls it with the version and the files.
; NOT BUILT OR TRIED YET: Inno Setup was not on the PC this was written on.
#ifndef Version
  #error Run release\build.ps1, which knows the version and the files
#endif
#define Numbers Pos("-", Version) > 0 ? Copy(Version, 1, Pos("-", Version) - 1) : Version

[Setup]
; Never change this: it is how a newer installer finds the older version.
AppId={{3731695C-2196-4EE8-8B67-2E0E73DDBDD1}
AppName=Netsonde
AppVersion={#Version}
AppVerName=Netsonde {#Version}
VersionInfoVersion={#Numbers}
DefaultDirName={autopf}\Netsonde
DisableProgramGroupPage=yes
DisableDirPage=auto
; For this user, without administrator rights. /ALLUSERS installs for everyone, /VERYSILENT asks nothing.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog commandline
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
WizardStyle=modern
SetupIconFile=..\crates\app\assets\brand\netsonde.ico
UninstallDisplayIcon={app}\netsonde.exe
UninstallDisplayName=Netsonde
CloseApplications=yes
Compression=lzma2/max
SolidCompression=yes
OutputDir={#Out}
OutputBaseFilename={#Name}

[Tasks]
Name: desktop; Description: "Put an icon on the desktop"; Flags: unchecked

[Files]
Source: "{#Program}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Licences}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Netsonde"; Filename: "{app}\netsonde.exe"
Name: "{autodesktop}\Netsonde"; Filename: "{app}\netsonde.exe"; Tasks: desktop

[Run]
Filename: "https://nmap.org/download.html"; Description: "Open nmap.org to install Nmap, which Netsonde needs"; Flags: postinstall shellexec nowait skipifsilent unchecked; Check: not NmapThere
Filename: "{app}\netsonde.exe"; Description: "Start Netsonde"; Flags: postinstall nowait skipifsilent

[Code]
function NmapThere: Boolean;
begin
  Result := FileExists(ExpandConstant('{commonpf32}\Nmap\nmap.exe')) or FileExists(ExpandConstant('{commonpf64}\Nmap\nmap.exe'));
end;

{ Scan history stays unless the person says otherwise. A silent uninstall never deletes it. }
procedure CurUninstallStepChanged(Step: TUninstallStep);
var Data: String;
begin
  Data := ExpandConstant('{localappdata}\Netsonde');
  if (Step = usPostUninstall) and DirExists(Data) and not UninstallSilent then
    if MsgBox('Delete your scan history, names, notes and settings too? This cannot be undone.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(Data, True, True, True);
end;
