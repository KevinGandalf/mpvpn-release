; Installer of MPVPN Lite. Built by scripts/build.sh (makensis runs on Linux).
; It brings everything along: the program and the Wintun network driver of the
; WireGuard project for this kind of PC. Nothing is downloaded.
Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "FileFunc.nsh"

Name "MPVPN Lite"
OutFile "${OUT}"
InstallDir "$PROGRAMFILES64\MPVPN Lite"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ManifestDPIAware true
VIProductVersion "${VERSION4}"
VIAddVersionKey "ProductName" "MPVPN Lite"
VIAddVersionKey "FileDescription" "MPVPN Lite Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "GPL-3.0"

!define UNINST "Software\Microsoft\Windows\CurrentVersion\Uninstall\MPVPN Lite"

!define MUI_ICON "${BUILD}\mpvpn-lite.ico"
!define MUI_UNICON "${BUILD}\mpvpn-lite.ico"
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\mpvpn-lite.exe"
!define MUI_FINISHPAGE_RUN_TEXT "MPVPN Lite starten"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "German"

Function .onInit
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "MPVPN Lite braucht Windows 10 oder 11." /SD IDOK
    Abort
  ${EndIf}
  ${IfNot} ${RunningX64}
  ${AndIfNot} ${IsNativeARM64}
    MessageBox MB_ICONSTOP "MPVPN Lite braucht ein 64-Bit-Windows." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Section "MPVPN Lite"
  SetShellVarContext all
  ; an update: end the running program first, it holds its own file
  ${If} ${FileExists} "$INSTDIR\mpvpn-lite.exe"
    DetailPrint "Beende laufendes MPVPN Lite ..."
    nsExec::ExecToLog '"$INSTDIR\mpvpn-lite.exe" -quit'
    Pop $0
  ${EndIf}
  SetOutPath "$INSTDIR"
  ${If} ${IsNativeARM64}
    File "${BUILD}\arm64\mpvpn-lite.exe"
    File "..\third_party\wintun\arm64\wintun.dll"
  ${Else}
    File "${BUILD}\amd64\mpvpn-lite.exe"
    File "..\third_party\wintun\amd64\wintun.dll"
  ${EndIf}
  File "${BUILD}\mpvpn-lite.ico"
  File /oname=LICENSE.txt "..\LICENSE"
  File /oname=LICENSE-Wintun.txt "..\third_party\wintun\LICENSE.txt"
  File /oname=THIRD-PARTY.txt "${BUILD}\THIRD-PARTY.txt"

  DetailPrint "Lege Regeln in der Windows-Firewall an ..."
  nsExec::ExecToLog '"$INSTDIR\mpvpn-lite.exe" -firewall add'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Die Firewall-Regeln fehlen noch. Die Systemprüfung im Programm kann sie anlegen."
  ${EndIf}

  CreateShortcut "$SMPROGRAMS\MPVPN Lite.lnk" "$INSTDIR\mpvpn-lite.exe" "" "$INSTDIR\mpvpn-lite.ico"
  CreateShortcut "$SMPROGRAMS\MPVPN Lite - Internet freigeben.lnk" "$INSTDIR\mpvpn-lite.exe" "-unlock" "$INSTDIR\mpvpn-lite.ico"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNINST}" "DisplayName" "MPVPN Lite"
  WriteRegStr HKLM "${UNINST}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST}" "Publisher" "MPVPN"
  WriteRegStr HKLM "${UNINST}" "DisplayIcon" "$INSTDIR\mpvpn-lite.ico"
  WriteRegStr HKLM "${UNINST}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST}" "NoRepair" 1

  ; started by the program's own update: it goes on where it was
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/UPDATE" $1
  ${IfNot} ${Errors}
    Exec '"$INSTDIR\mpvpn-lite.exe"'
  ${EndIf}
SectionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

Section "Uninstall"
  SetShellVarContext all
  nsExec::ExecToLog '"$INSTDIR\mpvpn-lite.exe" -quit'
  Pop $0
  nsExec::ExecToLog '"$INSTDIR\mpvpn-lite.exe" -firewall remove'
  Pop $0
  nsExec::Exec '"$SYSDIR\schtasks.exe" /Delete /TN "MPVPN Lite" /F'
  Pop $0
  ; the kill switch outlives the program
  nsExec::ExecToLog '"$INSTDIR\mpvpn-lite.exe" -unlock -quiet'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "Die Sperre des Kill-Switch ließ sich nicht aufheben. Falls das Internet nicht geht, bitte Windows neu starten." /SD IDOK
  ${EndIf}
  Delete "$INSTDIR\mpvpn-lite.exe"
  Delete "$INSTDIR\mpvpn-lite.ico"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\LICENSE-Wintun.txt"
  Delete "$INSTDIR\THIRD-PARTY.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\MPVPN Lite.lnk"
  Delete "$SMPROGRAMS\MPVPN Lite - Internet freigeben.lnk"
  DeleteRegKey HKLM "${UNINST}"
  ReadEnvStr $1 ProgramData
  ${If} $1 != ""
    RMDir /r "$1\MPVPN Lite\sinkhole" ; downloaded block lists
    RMDir /r "$1\MPVPN Lite\update"
  ${EndIf}
  ${If} $1 != ""
  ${AndIf} ${FileExists} "$1\MPVPN Lite\config.json"
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Auch die gespeicherten Tunnel mit ihren Schlüsseln löschen?" /SD IDNO IDNO keep
    Delete "$1\MPVPN Lite\config.json"
    Delete "$1\MPVPN Lite\log.txt"
    Delete "$1\MPVPN Lite\log.txt.old"
    Delete "$1\MPVPN Lite\running"
    RMDir "$1\MPVPN Lite"
    keep:
  ${EndIf}
SectionEnd
