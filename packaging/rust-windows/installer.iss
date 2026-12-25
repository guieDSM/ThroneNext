; Inno Setup 6 script for the Rust desktop client.
; All product metadata is injected from package-config.json by build-installer.ps1.
; To rebrand, edit package-config.json (and regenerate innoAppId + supply iconFile).

#ifndef ProductName
  #define ProductName "ThroneNext"
#endif
#ifndef DisplayName
  #define DisplayName "ThroneNext"
#endif
#ifndef Publisher
  #define Publisher "ThroneNext"
#endif
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef VersionInfo
  #define VersionInfo "0.1.0.0"
#endif
#ifndef InstallDirName
  #define InstallDirName "ThroneNext"
#endif
#ifndef ArchivePrefix
  #define ArchivePrefix "ThroneNext"
#endif
#ifndef InstallerMutex
  #define InstallerMutex "ThroneNextRustInstaller"
#endif
#ifndef InnoAppId
  #define InnoAppId "{{7D7A2F4B-91D3-4B78-B2C5-3F6F6D5A1C01}"
#endif
#ifndef AutoStartValueName
  #define AutoStartValueName "ThroneNext"
#endif
#ifndef HomepageUrl
  #define HomepageUrl "https://github.com/ThroneNext/ThroneNext"
#endif
#ifndef UiDataDirName
  #define UiDataDirName "ThroneNext-UI"
#endif
#ifndef CoreDataDirName
  #define CoreDataDirName "ThroneNext"
#endif
#ifndef UiExe
  #define UiExe "throne-ui.exe"
#endif
#ifndef CoreExe
  #define CoreExe "throne-core.exe"
#endif
#ifndef EnginesDir
  #define EnginesDir "engines"
#endif
#ifndef StageDir
  #error "StageDir must be passed via /DStageDir=..."
#endif
#ifndef OutputDir
  #error "OutputDir must be passed via /DOutputDir=..."
#endif
#ifndef IconFile
  #define IconFile ""
#endif

[Setup]
AppId={#InnoAppId}
AppName={#DisplayName}
AppVersion={#AppVersion}
AppVerName={#DisplayName} {#AppVersion}
AppPublisher={#Publisher}
AppPublisherURL={#HomepageUrl}
AppSupportURL={#HomepageUrl}
AppUpdatesURL={#HomepageUrl}
AppMutex={#InstallerMutex}
DefaultDirName={autopf}\{#InstallDirName}
DefaultGroupName={#DisplayName}
AllowNoIcons=yes
LicenseFile={#StageDir}\LICENSE
OutputDir={#OutputDir}
OutputBaseFilename={#ArchivePrefix}-{#AppVersion}-windows-x64-setup
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=auto
UninstallDisplayIcon={app}\{#UiExe}
UninstallDisplayName={#DisplayName}
CloseApplications=force
CloseApplicationsFilter={#UiExe},{#CoreExe},sing-box.exe,xray.exe
RestartApplications=no
VersionInfoVersion={#VersionInfo}
VersionInfoCompany={#Publisher}
VersionInfoProductName={#DisplayName}
VersionInfoProductVersion={#VersionInfo}
VersionInfoDescription={#DisplayName} Setup
#if IconFile != ""
SetupIconFile={#IconFile}
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[CustomMessages]
english.AutoStartTask=Start {#DisplayName} automatically when I sign in
russian.AutoStartTask=Запускать {#DisplayName} при входе в систему
english.LaunchNow=Launch {#DisplayName}
russian.LaunchNow=Запустить {#DisplayName}
english.CannotStopRunning=Could not close the running {#DisplayName} process. Please quit it from the tray (or close it with elevated rights) and try again.
russian.CannotStopRunning=Не удалось завершить запущенный процесс {#DisplayName}. Закройте приложение из трея (или завершите его от имени администратора) и повторите попытку.
english.RemoveUserData=Also remove saved settings, profiles, routes and backups stored in %LOCALAPPDATA%?%n%nChoose No to keep your data for future installations.
russian.RemoveUserData=Удалить также сохранённые настройки, профили, маршруты и резервные копии из %LOCALAPPDATA%?%n%nВыберите «Нет», чтобы сохранить данные для будущей установки.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "{cm:AutoStartTask}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#DisplayName}"; Filename: "{app}\{#UiExe}"; Parameters: "--core ""{app}\{#CoreExe}"" --engine-dir ""{app}\{#EnginesDir}"""; WorkingDir: "{app}"
Name: "{autodesktop}\{#DisplayName}"; Filename: "{app}\{#UiExe}"; Parameters: "--core ""{app}\{#CoreExe}"" --engine-dir ""{app}\{#EnginesDir}"""; WorkingDir: "{app}"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#AutoStartValueName}"; ValueData: """{app}\{#UiExe}"" --core ""{app}\{#CoreExe}"" --engine-dir ""{app}\{#EnginesDir}"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#UiExe}"; Parameters: "--core ""{app}\{#CoreExe}"" --engine-dir ""{app}\{#EnginesDir}"""; Description: "{cm:LaunchNow}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\{#EnginesDir}"
Type: dirifempty; Name: "{app}"

[Code]
function StopProcess(const ExeName: string; const Required: Boolean): Boolean;
var
  Code: Integer;
  TaskKill: string;
begin
  Result := True;
  TaskKill := ExpandConstant('{sys}\taskkill.exe');
  if not Exec(TaskKill, '/IM "' + ExeName + '"', '', SW_HIDE, ewWaitUntilTerminated, Code) then
  begin
    Log('taskkill graceful launch failed for ' + ExeName);
    Result := not Required;
    Exit;
  end;
  { taskkill exit code 128 means the process is not running. }
  if Code = 128 then
    Exit;
  if Code = 0 then
    Sleep(500)
  else
    Log('taskkill graceful returned ' + IntToStr(Code) + ' for ' + ExeName + '; retrying with /F /T');
  { Apps minimized to the tray intercept WM_CLOSE; force-stop the remaining process tree. }
  if not Exec(TaskKill, '/F /T /IM "' + ExeName + '"', '', SW_HIDE, ewWaitUntilTerminated, Code) then
  begin
    Log('taskkill force launch failed for ' + ExeName);
    Result := not Required;
    Exit;
  end;
  if (Code <> 0) and (Code <> 128) then
  begin
    Log('taskkill /F /T failed with code ' + IntToStr(Code) + ' for ' + ExeName);
    Result := not Required;
  end;
end;

function StopRunningApp: Boolean;
var
  OkUi, OkCore: Boolean;
begin
  OkUi := StopProcess('{#UiExe}', True);
  OkCore := StopProcess('{#CoreExe}', True);
  StopProcess('sing-box.exe', False);
  StopProcess('xray.exe', False);
  Result := OkUi and OkCore;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  if not StopRunningApp then
    Result := CustomMessage('CannotStopRunning')
  else
    Result := '';
end;

function InitializeUninstall: Boolean;
begin
  StopRunningApp;
  Result := True;
end;

procedure RemoveDataSubdir(const DirName: string);
var
  Target: string;
begin
  if (DirName = '') or (Pos('\', DirName) > 0) or (Pos('/', DirName) > 0) or
     (Pos(':', DirName) > 0) or (Pos('*', DirName) > 0) or (Pos('?', DirName) > 0) or
     (DirName = '.') or (DirName = '..') then
    Exit;
  Target := ExpandConstant('{localappdata}\' + DirName);
  if DirExists(Target) then
    DelTree(Target, True, True, True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usUninstall) and (not UninstallSilent) then
  begin
    if MsgBox(CustomMessage('RemoveUserData'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
    begin
      RemoveDataSubdir('{#UiDataDirName}');
      RemoveDataSubdir('{#CoreDataDirName}');
    end;
  end;
end;
