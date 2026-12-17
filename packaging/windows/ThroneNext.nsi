Unicode true
!ifndef APP_VERSION
  !define APP_VERSION "1.0.0"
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
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "Install"
  SetShellVarContext current

retry_running_check:
  nsExec::ExecToStack 'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "$$exe = Join-Path ''$INSTDIR'' ''Throne.exe''; if (Test-Path -LiteralPath $$exe) { $$locked = $$false; try { $$s = [IO.File]::Open($$exe, ''Open'', ''ReadWrite'', ''None''); $$s.Close() } catch { $$locked = $$true }; if ($$locked) { $$dir = [IO.Path]::GetFullPath(''$INSTDIR'').TrimEnd(''\'') + ''\''; foreach ($$p in (Get-Process -Name ''Throne'', ''ThroneCore'' -ErrorAction SilentlyContinue)) { try { if ($$p.Path -and $$p.Path.StartsWith($$dir, [StringComparison]::OrdinalIgnoreCase)) { Stop-Process -Id $$p.Id -Force -ErrorAction SilentlyContinue } } catch {} }; Start-Sleep -Milliseconds 700; try { $$s2 = [IO.File]::Open($$exe, ''Open'', ''ReadWrite'', ''None''); $$s2.Close() } catch { exit 2 } } }"'
  Pop $0
  Pop $1
  ${If} $0 == "2"
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Throne Next is currently running in '$INSTDIR'.$\n$\nPlease close Throne Next (Tray -> Exit) and click Retry to update in place without losing your profiles." IDRETRY retry_running_check
    Abort
  ${EndIf}

  !include "${INSTALL_FILES}"
  Delete "$INSTDIR\updater.old"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\Throne Next.lnk" "$INSTDIR\Throne.exe" "" "$INSTDIR\Throne.exe" 0
  CreateShortcut "$SMPROGRAMS\Throne Next.lnk" "$INSTDIR\Throne.exe" "" "$INSTDIR\Throne.exe" 0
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
