;--------------------------------
;Include Modern UI
  !include "TextFunc.nsh" ;Needed for the $GetSize function. I know, doesn't sound logical, it isn't.
  !include "MUI2.nsh"

;--------------------------------
;Variables

  !ifndef PRODUCT_NAME
    !define PRODUCT_NAME "ElectrumG"
  !endif
  !ifndef URI_SCHEME
    !define URI_SCHEME "bitcoingold"
  !endif
  !ifndef EXECUTABLE_NAME
    !define EXECUTABLE_NAME "electrumg-${PRODUCT_VERSION}.exe"
  !endif
  !ifndef DEBUG_EXECUTABLE_NAME
    !define DEBUG_EXECUTABLE_NAME "electrumg-${PRODUCT_VERSION}-debug.exe"
  !endif
  !ifndef DIST_DIR
    !define DIST_DIR "dist\electrum"
  !endif
  !ifndef OUTPUT_FILE
    !define OUTPUT_FILE "dist/electrumg-setup.exe"
  !endif
  !define PRODUCT_WEB_SITE "https://github.com/BTCGPU/electrum"
  !define PRODUCT_PUBLISHER "ElectrumG contributors"
  !define PRODUCT_UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}"

;--------------------------------
;General

  ;Name and file
  Name "${PRODUCT_NAME}"
  OutFile "${OUTPUT_FILE}"

  ;Default installation folder
  InstallDir "$LOCALAPPDATA\Programs\${PRODUCT_NAME}"

  ;Get installation folder from registry if available
  InstallDirRegKey HKCU "Software\${PRODUCT_NAME}" ""

  ;Request application privileges for Windows Vista
  RequestExecutionLevel user

  ;Specifies whether or not the installer will perform a CRC on itself before allowing an install
  CRCCheck on

  ;Sets whether or not the details of the install are shown. Can be 'hide' (the default) to hide the details by default, allowing the user to view them, or 'show' to show them by default, or 'nevershow', to prevent the user from ever seeing them.
  ShowInstDetails show

  ;Sets whether or not the details of the uninstall  are shown. Can be 'hide' (the default) to hide the details by default, allowing the user to view them, or 'show' to show them by default, or 'nevershow', to prevent the user from ever seeing them.
  ShowUninstDetails show

  ;Sets the colors to use for the install info screen (the default is 00FF00 000000. Use the form RRGGBB (in hexadecimal, as in HTML, only minus the leading '#', since # can be used for comments). Note that if "/windows" is specified as the only parameter, the default windows colors will be used.
  InstallColors /windows

  ;This command sets the compression algorithm used to compress files/data in the installer. (http://nsis.sourceforge.net/Reference/SetCompressor)
  SetCompressor /SOLID lzma

  ;Sets the dictionary size in megabytes (MB) used by the LZMA compressor (default is 8 MB).
  SetCompressorDictSize 64

  ;Sets the text that is shown (by default it is 'Nullsoft Install System vX.XX') in the bottom of the install window. Setting this to an empty string ("") uses the default; to set the string to blank, use " " (a space).
  BrandingText "${PRODUCT_NAME} Installer v${PRODUCT_VERSION}"

  ;Sets what the titlebars of the installer will display. By default, it is 'Name Setup', where Name is specified with the Name command. You can, however, override it with 'MyApp Installer' or whatever. If you specify an empty string (""), the default will be used (you can however specify " " to achieve a blank string)
  Caption "${PRODUCT_NAME}"

  ;Adds the Product Version on top of the Version Tab in the Properties of the file.
  VIProductVersion 1.0.0.0

  ;VIAddVersionKey - Adds a field in the Version Tab of the File Properties. This can either be a field provided by the system or a user defined field.
  VIAddVersionKey ProductName "${PRODUCT_NAME} Installer"
  VIAddVersionKey Comments "The installer for ${PRODUCT_NAME}"
  VIAddVersionKey CompanyName "ElectrumG project"
  VIAddVersionKey LegalCopyright "2013-2026 Electrum and ElectrumG contributors"
  VIAddVersionKey FileDescription "${PRODUCT_NAME} Installer"
  VIAddVersionKey FileVersion ${PRODUCT_VERSION}
  VIAddVersionKey ProductVersion ${PRODUCT_VERSION}
  VIAddVersionKey InternalName "${PRODUCT_NAME} Installer"
  VIAddVersionKey LegalTrademarks "${PRODUCT_NAME} project name"
  VIAddVersionKey OriginalFilename "${PRODUCT_NAME}.exe"

;--------------------------------
;Interface Settings

  !define MUI_ABORTWARNING
  !define MUI_ABORTWARNING_TEXT "Are you sure you wish to abort the installation of ${PRODUCT_NAME}?"

  !define MUI_ICON "..\..\electrum\gui\icons\electrum.ico"

;--------------------------------
;Pages

  !insertmacro MUI_PAGE_DIRECTORY
  !insertmacro MUI_PAGE_INSTFILES
  !insertmacro MUI_UNPAGE_CONFIRM
  !insertmacro MUI_UNPAGE_INSTFILES

;--------------------------------
;Languages

  !insertmacro MUI_LANGUAGE "English"

;--------------------------------
;Functions

!macro CreateEnsureNotRunning prefix operation

Function ${prefix}EnsureNotRunning
  ; pop the directory to check from the stack into $R0
  Pop $R0
  ; if the dir at $R0 doesn't exist, jump to nodir
  IfFileExists "$R0" 0 nodir
    ; Find all .exe files in the directory, $1 is the handle, $2 is the filename
    FindFirst $1 $2 "$R0\*.exe"
    IfErrors noexe 0

    checkloop:
    ; Skip checking the uninstaller if we are the uninstaller to avoid locking the uninstaller itself
    !if "${prefix}" == "un."
        StrCmp $2 "Uninstall.exe" skipfile 0
    !endif

    ; Check if we can append to the .exe file. If we can't that means it is still running.
    retryopen:
    FileOpen $0 "$R0\$2" a
    IfErrors 0 closeexe
      MessageBox MB_RETRYCANCEL "Can not ${operation} because $2 is still running. Close it and retry." /SD IDCANCEL IDRETRY retryopen
      FindClose $1
      Abort
    closeexe:
    FileClose $0

    skipfile:
    ; Find next .exe file
    FindNext $1 $2
    IfErrors done 0
    Goto checkloop

    done:
    FindClose $1

  noexe:
  nodir:
FunctionEnd

!macroend

; The function has to be created twice, once for the installer and once for the uninstaller
!insertmacro CreateEnsureNotRunning "" "install"
!insertmacro CreateEnsureNotRunning "un." "uninstall"

;--------------------------------
;Installer Sections

Function .onInit
  SetShellVarContext current

  ; Check if already installed and ensure the process is not running if it is
  ReadRegStr $R0 HKCU "Software\${PRODUCT_NAME}" ""
  IfErrors noinstdir 0
    Push $R0
    Call EnsureNotRunning
  noinstdir:
  ClearErrors
FunctionEnd

Section
  SetOutPath $INSTDIR

  ; Refuse to overwrite an unrelated PyInstaller installation. On upgrade,
  ; clear only our marked runtime so obsolete modules cannot remain active.
  IfFileExists "$INSTDIR\_internal\*.*" 0 copyfiles
    ReadINIStr $R0 "$INSTDIR\electrumg-install.ini" "Install" "Product"
    StrCmp $R0 "${PRODUCT_NAME}" 0 foreignruntime
    ReadINIStr $R0 "$INSTDIR\electrumg-install.ini" "Install" "Directory"
    StrCmp $R0 $INSTDIR 0 foreignruntime
    RMDir /r "$INSTDIR\_internal"
    Goto copyfiles
  foreignruntime:
    MessageBox MB_OK|MB_ICONSTOP "This folder contains another application's runtime. Choose a separate installation folder." /SD IDOK
    Abort
  copyfiles:

  ; Only remove the previous owned executables. Never recursively erase an
  ; installation directory: users may have put wallet/config files there.
  ReadRegStr $R0 HKCU "Software\${PRODUCT_NAME}" "Executable"
  StrCmp $R0 "" nooldexe
    Delete "$INSTDIR\$R0"
  nooldexe:
  ReadRegStr $R0 HKCU "Software\${PRODUCT_NAME}" "DebugExecutable"
  StrCmp $R0 "" noolddebug
    Delete "$INSTDIR\$R0"
  noolddebug:
  Delete "$DESKTOP\${PRODUCT_NAME}.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME} Testnet.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall.lnk"

  ;Files to pack into the installer
  File /r "${DIST_DIR}\*.*"
  File "..\..\electrum\gui\icons\electrum.ico"

  ;Store installation folder
  WriteRegStr HKCU "Software\${PRODUCT_NAME}" "" $INSTDIR
  WriteRegStr HKCU "Software\${PRODUCT_NAME}" "Executable" "${EXECUTABLE_NAME}"
  WriteRegStr HKCU "Software\${PRODUCT_NAME}" "DebugExecutable" "${DEBUG_EXECUTABLE_NAME}"
  WriteINIStr "$INSTDIR\electrumg-install.ini" "Install" "Product" "${PRODUCT_NAME}"
  WriteINIStr "$INSTDIR\electrumg-install.ini" "Install" "Directory" "$INSTDIR"

  ;Create uninstaller
  DetailPrint "Creating uninstaller..."
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ;Create desktop shortcut
  DetailPrint "Creating desktop shortcut..."
  CreateShortCut "$DESKTOP\${PRODUCT_NAME}.lnk" "$INSTDIR\${EXECUTABLE_NAME}" ""

  ;Create start-menu items
  DetailPrint "Creating start-menu items..."
  CreateDirectory "$SMPROGRAMS\${PRODUCT_NAME}"
  CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0
  CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk" "$INSTDIR\${EXECUTABLE_NAME}" "" "$INSTDIR\${EXECUTABLE_NAME}" 0
  CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME} Testnet.lnk" "$INSTDIR\${EXECUTABLE_NAME}" "--testnet" "$INSTDIR\${EXECUTABLE_NAME}" 0


  ;Register the Bitcoin Gold URI without claiming Bitcoin's shared scheme.
  WriteRegStr HKCU "Software\Classes\${URI_SCHEME}" "" "URL:Bitcoin Gold Protocol"
  WriteRegStr HKCU "Software\Classes\${URI_SCHEME}" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\${URI_SCHEME}" "DefaultIcon" "$\"$INSTDIR\electrum.ico, 0$\""
  WriteRegStr HKCU "Software\Classes\${URI_SCHEME}\shell\open\command" "" "$\"$INSTDIR\${EXECUTABLE_NAME}$\" $\"%1$\""

  ;Adds an uninstaller possibility to Windows Uninstall or change a program section
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "DisplayName" "$(^Name)"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "UninstallString" "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "URLInfoAbout" "${PRODUCT_WEB_SITE}"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "DisplayIcon" "$INSTDIR\electrum.ico"

  ;Fixes Windows broken size estimates
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${PRODUCT_UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

;--------------------------------
;Descriptions

;--------------------------------
;Uninstaller Section

Section "Uninstall"
  ; PyInstaller's private runtime is owned by this application; all other
  ; unrecognised files and directories are deliberately preserved.
  ReadINIStr $R0 "$INSTDIR\electrumg-install.ini" "Install" "Product"
  StrCmp $R0 "${PRODUCT_NAME}" 0 keepruntime
  ReadINIStr $R0 "$INSTDIR\electrumg-install.ini" "Install" "Directory"
  StrCmp $R0 $INSTDIR 0 keepruntime
    RMDir /r "$INSTDIR\_internal"
    Delete "$INSTDIR\electrumg-install.ini"
  keepruntime:
  Delete "$INSTDIR\${EXECUTABLE_NAME}"
  Delete "$INSTDIR\${DEBUG_EXECUTABLE_NAME}"
  Delete "$INSTDIR\electrum.ico"
  Delete "$INSTDIR\Uninstall.exe"

  RMDir "$INSTDIR"

  ; Another wallet may have taken ownership since installation.
  ReadRegStr $R0 HKCU "Software\Classes\${URI_SCHEME}\shell\open\command" ""
  StrCmp $R0 "$\"$INSTDIR\${EXECUTABLE_NAME}$\" $\"%1$\"" 0 keepscheme
    DeleteRegKey HKCU "Software\Classes\${URI_SCHEME}"
  keepscheme:
  ; A later installation may use a different directory. Its registration and
  ; shared shortcuts belong to that installation, not this old uninstaller.
  ReadRegStr $R0 HKCU "Software\${PRODUCT_NAME}" ""
  StrCmp $R0 $INSTDIR 0 keepregistration
    Delete "$DESKTOP\${PRODUCT_NAME}.lnk"
    Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"
    Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME} Testnet.lnk"
    Delete "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall.lnk"
    RMDir "$SMPROGRAMS\${PRODUCT_NAME}"
    DeleteRegKey HKCU "Software\${PRODUCT_NAME}"
    DeleteRegKey HKCU "${PRODUCT_UNINST_KEY}"
  keepregistration:
SectionEnd

Function UN.onInit
  SetShellVarContext current
  ; Ensure the process is not running in the uninstallation directory
  Push $INSTDIR
  Call un.EnsureNotRunning
FunctionEnd
