!macro NSIS_HOOK_POSTINSTALL
  ExecWait 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\resources\scripts\install-bundle.ps1" -BundleDir "$INSTDIR\resources"' $0
  ${If} $0 != 0
    Abort
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ExecWait 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\resources\scripts\uninstall-service.ps1"' $0
  ${If} $0 != 0
    Abort
  ${EndIf}
!macroend
