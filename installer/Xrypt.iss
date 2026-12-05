; Inno Setup 6 script for the Xrypt setup program. The release workflow builds it from the published
; single-file Xrypt.exe. The result is unsigned, as is the zip beside it.
;
; The default is a per-user install into %LOCALAPPDATA%\Programs\Xrypt, which needs no administrator
; rights. The first dialog also offers an install for all users. Setup and the uninstaller handle the
; program files only. The vault and the settings in %APPDATA%\Xrypt are never written, moved or deleted.
;
; To build locally from the repository root, publish win-x64 into .\out, copy README.md, SECURITY.md,
; CHANGELOG.md, LICENSE and THIRD-PARTY-NOTICES.md next to the exe, and run:
;   iscc /DAppVersion=1.0.0 /DAppNumericVersion=1.0.0.0 /DSourceDir=%CD%\out /DOutputDir=%CD%\dist installer\Xrypt.iss

#ifndef AppVersion
  #define AppVersion "0.0.0-dev"
#endif
#ifndef AppNumericVersion
  #define AppNumericVersion "0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\out"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#ifndef OutputBaseName
  #define OutputBaseName "Xrypt-setup"
#endif

[Setup]
; AppId stays fixed for good, because a later setup program uses it to find and upgrade this install.
AppId={{8FC6C658-F3B5-47A2-A483-E41FA05EED1D}
AppName=Xrypt
AppVersion={#AppVersion}
AppVerName=Xrypt {#AppVersion}
AppPublisher=Xrypt contributors
AppPublisherURL=https://github.com/Xrypt-Wallet/Xrypt-Wallet
AppSupportURL=https://github.com/Xrypt-Wallet/Xrypt-Wallet/issues
AppUpdatesURL=https://github.com/Xrypt-Wallet/Xrypt-Wallet/releases
AppCopyright=Copyright (c) 2026 Xrypt contributors
AppComments=Monero wallet with a duress password
VersionInfoVersion={#AppNumericVersion}
VersionInfoProductTextVersion={#AppVersion}
VersionInfoCompany=Xrypt contributors
VersionInfoProductName=Xrypt
VersionInfoDescription=Xrypt Setup
VersionInfoCopyright=Copyright (c) 2026 Xrypt contributors
DefaultDirName={autopf}\Xrypt
DefaultGroupName=Xrypt
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseName}
SetupIconFile=..\src\Xrypt.App\Assets\app.ico
UninstallDisplayIcon={app}\Xrypt.exe
UninstallDisplayName=Xrypt
LicenseFile=..\LICENSE
; The wizard art in art\ is made from the app mark, palette and font. Each list holds one size per display
; scale, and Setup picks the one that suits the screen. The images are dark, so they fit the light and the
; dark wizard alike.
WizardImageFile=art\setup-wizard-164x314.bmp,art\setup-wizard-202x386.bmp,art\setup-wizard-269x515.bmp,art\setup-wizard-336x643.bmp,art\setup-wizard-403x772.bmp,art\setup-wizard-534x1022.bmp
WizardSmallImageFile=art\setup-small-55x55.bmp,art\setup-small-58x58.bmp,art\setup-small-77x77.bmp,art\setup-small-97x97.bmp,art\setup-small-116x116.bmp,art\setup-small-124x124.bmp,art\setup-small-143x143.bmp,art\setup-small-159x159.bmp
#if VER >= EncodeVer(6, 6, 0)
; Inno Setup 6.6 and later follow the Windows light or dark setting.
WizardStyle=modern dynamic
WizardImageBackColor=#03070F
WizardImageBackColorDynamicDark=#03070F
#else
WizardStyle=modern
#endif
Compression=lzma2/max
SolidCompression=yes
; The program holds this mutex while it runs, so Setup asks the user to close it before files are replaced.
AppMutex=Xrypt.Instance
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
WelcomeLabel2=This will install [name/ver] on your computer.%n%nXrypt is distributed only at github.com/Xrypt-Wallet/Xrypt-Wallet. If this setup program came from anywhere else, close it and download it from there.%n%nIt is recommended that you close all other applications before continuing.
FinishedLabel=[name] is now installed on this computer.%n%nThe vault and the settings are kept in AppData\Roaming\Xrypt. Setup does not change that folder, and uninstalling leaves it in place.%n%nGet Xrypt and its updates only from github.com/Xrypt-Wallet/Xrypt-Wallet.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\Xrypt.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\THIRD-PARTY-NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Xrypt"; Filename: "{app}\Xrypt.exe"; Comment: "Monero wallet with a duress password"
Name: "{autodesktop}\Xrypt"; Filename: "{app}\Xrypt.exe"; Tasks: desktopicon

[Run]
; After an all-users install the program starts as the user who ran Setup (runasoriginaluser), not as the
; elevated administrator. An elevated wallet would sit outside its own process protection and could use the
; AppData folder of a different account.
Filename: "{app}\Xrypt.exe"; Description: "{cm:LaunchProgram,Xrypt}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; Browser connections and the monero: link handler created in Settings name this program, so the
; uninstaller removes the ones that still point here. An upgrade over this install does not run it.
; An all-users install skips it, because that uninstaller runs as an administrator. It would start a
; program from a folder a user may be able to change, and it would clean the administrator's settings.
Filename: "{app}\Xrypt.exe"; Parameters: "--remove-registrations"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveRegistrations"; Check: not IsAdminInstallMode

[Code]
// An all-users uninstall does not start the program with --remove-registrations. It removes what it can
// without starting it, which is the monero: link handler when that handler points at this program: its command
// starts with this program's quoted path, as the program writes it, and does not merely contain the path.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Command: String;
begin
  if (CurUninstallStep = usUninstall) and IsAdminInstallMode then
  begin
    if RegQueryStringValue(HKCU, 'Software\Classes\monero\shell\open\command', '', Command) then
    begin
      if Pos(Lowercase('"' + ExpandConstant('{app}\Xrypt.exe') + '"'), Lowercase(Command)) = 1 then
        RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Classes\monero');
    end;
  end;
end;
