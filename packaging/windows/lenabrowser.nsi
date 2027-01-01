; LenaBrowser Windows installer (NSIS).
; Jeff's gate: signing route prepared, nothing signed or
; published without his word. Default-browser registration
; only registers capability; Windows/user chooses default.
Unicode True
Name "LenaBrowser alpha"
OutFile "..\..\dist\LenaBrowser-Setup.exe"
InstallDir "$PROGRAMFILES64\LenaBrowser"
RequestExecutionLevel admin

Page directory
Page instfiles
UninstPage instfiles

Section "LenaBrowser"
  SetOutPath "$INSTDIR"
  File "..\..\target\x86_64-pc-windows-gnu\release\lenabrowser.exe"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$DESKTOP\LenaBrowser.lnk" "$INSTDIR\lenabrowser.exe"
  CreateDirectory "$SMPROGRAMS\LenaBrowser"
  CreateShortcut "$SMPROGRAMS\LenaBrowser\LenaBrowser.lnk" \
    "$INSTDIR\lenabrowser.exe"

  ; Register as a browser candidate (capability only).
  ; The user picks the default in Windows Settings;
  ; this installer never sets it.
  WriteRegStr HKLM "Software\Clients\StartMenuInternet\LenaBrowser" \
    "" "LenaBrowser"
  WriteRegStr HKLM "Software\Clients\StartMenuInternet\LenaBrowser\DefaultIcon" \
    "" "$INSTDIR\lenabrowser.exe,0"
  WriteRegStr HKLM "Software\Clients\StartMenuInternet\LenaBrowser\shell\open\command" \
    "" '"$INSTDIR\lenabrowser.exe" "%1"'
  WriteRegStr HKLM "Software\Clients\StartMenuInternet\LenaBrowser\Capabilities" \
    "ApplicationName" "LenaBrowser"
  WriteRegStr HKLM "Software\Clients\StartMenuInternet\LenaBrowser\Capabilities" \
    "ApplicationDescription" \
    "LenaOS own-engine browser. Alpha, host TLS (Schannel)."
  WriteRegStr HKLM "Software\Clients\StartMenuInternet\LenaBrowser\Capabilities\URLAssociations" \
    "http" "LenaBrowserHTML"
  WriteRegStr HKLM "Software\Clients\StartMenuInternet\LenaBrowser\Capabilities\URLAssociations" \
    "https" "LenaBrowserHTML"
  WriteRegStr HKLM "Software\RegisteredApplications" \
    "LenaBrowser" \
    "Software\Clients\StartMenuInternet\LenaBrowser\Capabilities"
  WriteRegStr HKCR "LenaBrowserHTML" "" "LenaBrowser Document"
  WriteRegStr HKCR "LenaBrowserHTML\shell\open\command" \
    "" '"$INSTDIR\lenabrowser.exe" "%1"'

  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LenaBrowser" \
    "DisplayName" "LenaBrowser alpha"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LenaBrowser" \
    "UninstallString" "$INSTDIR\uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\lenabrowser.exe"
  Delete "$INSTDIR\uninstall.exe"
  Delete "$DESKTOP\LenaBrowser.lnk"
  RMDir /r "$SMPROGRAMS\LenaBrowser"
  DeleteRegKey HKLM "Software\Clients\StartMenuInternet\LenaBrowser"
  DeleteRegValue HKLM "Software\RegisteredApplications" "LenaBrowser"
  DeleteRegKey HKCR "LenaBrowserHTML"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LenaBrowser"
  RMDir "$INSTDIR"
SectionEnd
