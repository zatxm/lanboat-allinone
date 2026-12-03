Unicode true
RequestExecutionLevel user
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!define APP_KEY "Software\LanboatAllinone"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\LanboatAllinone"
Name "Lanboat All-in-One"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\Programs\Lanboat All-in-One"
InstallDirRegKey HKCU "${APP_KEY}" "InstallDir"

!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

Section
  SetOutPath "$INSTDIR"
  File "${PAYLOAD}/lanboat-allinone.exe"
  File "${PAYLOAD}/wintun.dll"
  SetOutPath "$INSTDIR\lanboat-allinone-doc"
  File /r "${PAYLOAD}/doc/*"
  WriteUninstaller "$INSTDIR\Uninstall-Lanboat-Allinone.exe"
  WriteRegStr HKCU "${APP_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "Lanboat All-in-One"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall-Lanboat-Allinone.exe"'
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\lanboat-allinone.exe"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\lanboat-allinone-doc\LICENSE"
  Delete "$INSTDIR\lanboat-allinone-doc\README.md"
  Delete "$INSTDIR\lanboat-allinone-doc\README.en.md"
  Delete "$INSTDIR\lanboat-allinone-doc\independent-client.json"
  Delete "$INSTDIR\lanboat-allinone-doc\independent-server.json"
  Delete "$INSTDIR\lanboat-allinone-doc\independent-tun.json"
  Delete "$INSTDIR\lanboat-allinone-doc\Wintun-LICENSE.txt"
  RMDir "$INSTDIR\lanboat-allinone-doc"
  Delete "$INSTDIR\Uninstall-Lanboat-Allinone.exe"
  RMDir "$INSTDIR"
  ReadRegStr $0 HKCU "${APP_KEY}" "InstallDir"
  StrCmp $0 $INSTDIR 0 done
  DeleteRegKey HKCU "${APP_KEY}"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  done:
SectionEnd
