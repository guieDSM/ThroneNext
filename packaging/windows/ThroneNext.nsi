Unicode true
!ifndef APP_VERSION
  !define APP_VERSION "1.0.1"
!endif

Name "Throne Next"
OutFile "${OUTPUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\ThroneNext"
InstallDirRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ThroneNext" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "LogicLib.nsh"
!define MUI_ICON "${SOURCE_DIR}\res\Throne.ico"
!define MUI_UNICON "${SOURCE_DIR}\res\ThroneDel.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\Throne.exe"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchAfterInstall
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var DetectMode
Var LegacyInstallDir
Var PortableVbsPath

Function .onInit
  InitPluginsDir
  StrCpy $DetectMode "fresh"
  StrCpy $LegacyInstallDir ""
  StrCpy $PortableVbsPath ""

  File "/oname=$PLUGINSDIR\detect-existing.ps1" "${SOURCE_DIR}\packaging\windows\detect-existing.ps1"
  nsExec::ExecToStack 'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$PLUGINSDIR\detect-existing.ps1" -OutIni "$PLUGINSDIR\detect.ini"'
  Pop $0
  Pop $1

  ${If} $0 == "0"
    ReadINIStr $2 "$PLUGINSDIR\detect.ini" "Detect" "InstallDir"
    ReadINIStr $DetectMode "$PLUGINSDIR\detect.ini" "Detect" "Mode"
    ReadINIStr $LegacyInstallDir "$PLUGINSDIR\detect.ini" "Detect" "LegacyDir"
    ReadINIStr $PortableVbsPath "$PLUGINSDIR\detect.ini" "Detect" "PortableVbs"
    ${If} $2 != ""
      StrCpy $INSTDIR $2
    ${EndIf}
  ${EndIf}
FunctionEnd

Function LaunchAfterInstall
  ${If} $DetectMode == "portable-app"
  ${AndIf} $PortableVbsPath != ""
    ExecShell "" "wscript.exe" '"$PortableVbsPath"'
  ${Else}
    Exec '"$INSTDIR\Throne.exe"'
  ${EndIf}
FunctionEnd

Section "Install"
  SetShellVarContext current
  File "/oname=$PLUGINSDIR\stop-existing.ps1" "${SOURCE_DIR}\packaging\windows\stop-existing.ps1"

retry_running_check:
  nsExec::ExecToStack 'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$PLUGINSDIR\stop-existing.ps1" -TargetDir "$INSTDIR" -LegacyDir "$LegacyInstallDir" -Mode "$DetectMode"'
  Pop $0
  Pop $1
  ${If} $0 == "2"
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Throne Next is currently running in '$INSTDIR'.$\n$\nPlease close it (Tray -> Exit) and click Retry to update in place without losing your profiles." IDRETRY retry_running_check
    Abort
  ${EndIf}

  !include "${INSTALL_FILES}"
  Delete "$INSTDIR\updater.old"
  Delete "$INSTDIR\uninstall.exe"

  ; Clean up old upstream Throne shortcuts/uninstall entries so only one Throne Next remains.
  Delete "$DESKTOP\Throne.lnk"
  Delete "$SMPROGRAMS\Throne.lnk"
  RMDir "$SMPROGRAMS\Throne"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Throne"
  DeleteRegKey HKCU "Software\Throne"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ${If} $DetectMode == "portable-app"
  ${AndIf} $PortableVbsPath != ""
    CreateShortcut "$DESKTOP\Throne Next.lnk" "wscript.exe" '"$PortableVbsPath"' "$INSTDIR\Throne.exe" 0
    CreateShortcut "$SMPROGRAMS\Throne Next.lnk" "wscript.exe" '"$PortableVbsPath"' "$INSTDIR\Throne.exe" 0
  ${Else}
    CreateShortcut "$DESKTOP\Throne Next.lnk" "$INSTDIR\Throne.exe" "" "$INSTDIR\Throne.exe" 0
    CreateShortcut "$SMPROGRAMS\Throne Next.lnk" "$INSTDIR\Throne.exe" "" "$INSTDIR\Throne.exe" 0
  ${EndIf}

  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ThroneNext" "DisplayName" "Throne Next"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ThroneNext" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ThroneNext" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ThroneNext" "DisplayIcon" "$INSTDIR\Throne.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ThroneNext" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ThroneNext" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ThroneNext" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  Delete "$DESKTOP\Throne Next.lnk"
  Delete "$SMPROGRAMS\Throne Next.lnk"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ThroneNext"
  !include "${UNINSTALL_FILES}"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  ; The config directory remains in place so uninstalling does not erase profiles.
SectionEnd
