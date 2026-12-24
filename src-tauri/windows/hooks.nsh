; AEGIRN branded installer theme (dark #11141B + lime #C1FA71).
; Bitmaps are configured in tauri.conf.json (headerImage / sidebarImage).
!define MUI_BGCOLOR "11141B"
!define MUI_TEXTCOLOR "F1F3F5"
!define MUI_INSTFILESPAGE_COLORS "11141B F1F3F5"
!define MUI_WELCOMEPAGE_TITLE "AEGIRN 安全中枢 安装向导"
!define MUI_WELCOMEPAGE_TEXT "欢迎安装 AEGIRN 安全中枢。$\r$\n$\r$\n安装程序将同时部署桌面控制台与后台安全服务；后台服务以 Windows 服务形式常驻运行，用于持续采集系统活动并生成风险告警。$\r$\n$\r$\n点击「下一步」继续，安装过程需要管理员权限。"
!define MUI_DIRECTORYPAGE_TEXT_TOP "选择桌面控制台的安装目录。后台核心服务与运行数据会自动部署到系统目录，无需手动配置。"
!define MUI_FINISHPAGE_TITLE "AEGIRN 安装完成"
!define MUI_FINISHPAGE_TEXT "后台安全服务已启动，桌面控制台即将打开。$\r$\n$\r$\n点击「完成」开始使用。"
!define MUI_FINISHPAGE_RUN_TEXT "启动 AEGIRN 安全中枢"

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
