# AEGIRN Minifilter 构建脚本（需要 Windows 10/11 + WDK + Visual Studio Build Tools）。
#
# 用法（管理员 PowerShell）：
#   powershell -ExecutionPolicy Bypass -File drivers\aegirn-minifilter\build.ps1 `
#       -WdkVersion 10.0.26100.0 -Configuration Release
#
# 产物：
#   drivers\aegirn-minifilter\build\<Configuration>\x64\aegirn_minifilter.sys
#
# 测试签名（仅隔离实验环境；生产发布必须使用 EV 代码签名 + Microsoft 硬件开发者门户 Attestation 签名）：
#   1. 管理员 PowerShell 创建测试证书：
#        New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=AEGIRN Dev Test" `
#          -FriendlyName "AEGIRN Test Signing" -CertStoreLocation "Cert:\LocalMachine\My"
#   2. 导出证书并导入受信任根（管理员）：
#        $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=AEGIRN Dev Test"
#        Export-Certificate -Cert $cert -FilePath aegirn-test.cer
#        Import-Certificate -FilePath aegirn-test.cer -CertStoreLocation Cert:\LocalMachine\Root
#   3. 开启测试签名（管理员，需重启）：
#        bcdedit /set testsigning on
#   4. 签署驱动：
#        signtool sign /v /s My /n "AEGIRN Dev Test" /fd sha256 /tr http://timestamp.digicert.com /td sha256 `
#          build\Release\x64\aegirn_minifilter.sys
#   5. 安装：pnputil /add-driver aegirn_minifilter.inf /install
#   6. 加载：fltmc load AegirnMinifilter
#
# 说明：本脚本在缺少 WDK/VS 构建环境时会明确失败并提示，不会伪造编译成功。

param(
    [string]$WdkVersion = "",
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",
    [ValidateSet("x64")]
    [string]$Platform = "x64"
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$source = Join-Path $scriptDir "aegirn_minifilter.c"
$inf = Join-Path $scriptDir "aegirn_minifilter.inf"
$outDir = Join-Path $scriptDir "build\$Configuration\$Platform"

if (-not (Test-Path $source)) {
    throw "minifilter source not found: $source"
}

$kitsRoot = "C:\Program Files (x86)\Windows Kits\10"
if (-not (Test-Path $kitsRoot)) {
    throw "Windows Kits 10 not found. Install the Windows Driver Kit (WDK) before building the driver."
}

if (-not $WdkVersion) {
    $latest = Get-ChildItem (Join-Path $kitsRoot "Include") -Directory |
        Where-Object { Test-Path (Join-Path $_.FullName "km") } |
        Sort-Object Name -Descending |
        Select-Object -First 1
    if ($null -eq $latest) {
        throw "No WDK kernel headers found under $kitsRoot\Include."
    }
    $WdkVersion = $latest.Name
}

$kmInclude = Join-Path $kitsRoot "Include\$WdkVersion\km"
$kmLib = Join-Path $kitsRoot "Lib\$WdkVersion\km"
$sharedInclude = Join-Path $kitsRoot "Include\$WdkVersion\shared"
$crtInclude = Join-Path $kitsRoot "Include\$WdkVersion\km\crt"
$crtLib = Join-Path $kitsRoot "Lib\$WdkVersion\km\crt"

if (-not (Test-Path $kmInclude)) {
    throw "WDK kernel headers not found: $kmInclude"
}
if (-not (Test-Path $kmLib)) {
    throw "WDK kernel libraries not found: $kmLib"
}

$vcvars = Get-ChildItem "C:\Program Files\Microsoft Visual Studio" -Recurse -Filter "vcvars64.bat" -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($null -eq $vcvars) {
    throw "Visual Studio 2022 Build Tools (vcvars64.bat) not found."
}

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$obj = Join-Path $outDir "aegirn_minifilter.obj"
$sys = Join-Path $outDir "aegirn_minifilter.sys"
$buildCmd = Join-Path $outDir "build.cmd"

$lines = @(
    '@echo off'
    "call `"$($vcvars.FullName)`" >nul"
    "cl /nologo /c /kernel /GS- /W4 /WX /Zi /Zl /D UNICODE /D _UNICODE /I `"$kmInclude`" /I `"$sharedInclude`" /I `"$crtInclude`" /Fo`"$obj`" `"$source`""
    'if errorlevel 1 exit /b 1'
    "link /nologo /DRIVER /SUBSYSTEM:NATIVE /OUT:`"$sys`" /INCREMENTAL:NO /LIBPATH:`"$kmLib`" /LIBPATH:`"$crtLib`" `"$obj`" fltmgr.lib ntoskrnl.lib hal.lib BufferOverflowK.lib"
    'if errorlevel 1 exit /b 1'
)
Set-Content -Path $buildCmd -Value $lines -Encoding ASCII
& cmd.exe /c $buildCmd
if ($LASTEXITCODE -ne 0) {
    throw "Minifilter build failed (exit $LASTEXITCODE). Check WDK version and include/lib paths."
}
if (-not (Test-Path $sys)) {
    throw "Build reported success but $sys is missing."
}
Write-Host "Built: $sys"
Write-Host "Next: sign with signtool, then: pnputil /add-driver `"$inf`" /install; fltmc load AegirnMinifilter"
