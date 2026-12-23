# AEGIRN

AEGIRN 是一套面向 Windows 终端的本地安全监测与响应工作台：后台服务采集系统活动并生成风险告警，桌面端提供调查、隔离与信任管理界面。

## 核心特性

- Windows ETW 采集：进程、文件、网络、DNS 与注册表持久化活动
- 规则检测、活动关联、风险告警聚合与证据引用
- 有界事件流水线、WAL 暂存重放与 SQLite 持久化
- 进程终止、网络阻断、文件隔离/恢复/删除与信任管理
- Tauri 桌面界面：安全提醒、活动追踪、隔离区、信任与健康诊断
- 本机优先：API 仅绑定 `127.0.0.1`，支持可选的本机 LLM 辅助研判

## 技术栈与架构

- **后端**：Rust、Tokio、Axum、SQLx、SQLite（Windows 服务 `AegirnService`）
- **前端**：React、TypeScript、Vite、TanStack Query
- **桌面端**：Tauri 2，单实例、托盘通知与告警轮询
- **数据流**：ETW 采集 → 隔离队列/预处理 → 检测与关联 → WAL → SQLite → 本机 HTTP API → 桌面端

后端与桌面端为独立进程，仅通过带 Bearer Token 的环回 API 通信。

## 快速开始

环境要求：Windows 10/11（64 位）、Rust 1.82+、Node.js 20+、WebView2；服务安装需要管理员权限。

```powershell
# 安装前端依赖
npm install --prefix frontend

# 构建后端与前端
cargo build --release -p aegirn-app --manifest-path backend/Cargo.toml
npm run build --prefix frontend

# 构建桌面安装包（从仓库根目录执行）
.\frontend\node_modules\.bin\tauri.cmd build

# 或一键构建后端、前端、MSI 并生成合一分发包（dist\AEGIRN-<version>-win64，含 SHA256SUMS.txt）
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1
```

开发运行：

```powershell
# 控制台模式后端
cargo build -p aegirn-app --manifest-path backend/Cargo.toml
.\backend\target\debug\aegirn-service.exe --console

# 前端开发服务
npm run dev --prefix frontend

# 或启动 Tauri 开发界面
.\scripts\dev-ui.cmd
```

## 安装与使用

从 GitHub Releases 下载 `AEGIRN_<version>_x64_en-US.msi` 后双击安装即可（需要管理员权限）。MSI 会同时完成：

- 安装桌面端 `aegirn-desktop.exe` 与后台服务文件（`service\aegirn-service.exe`、`service\backend\config.json`、`service\scripts\*`）
- 注册并启动 Windows 服务 `AegirnService`（自动启动、LocalSystem，异常退出后自动重启）
- 生成/保留引导凭据 `%ProgramData%\AEGIRN Security\{service.env, service.public.env, desktop.token}`（升级时保留令牌与数据目录，桌面端无需重新配对）
- 运行数据默认写入 `%ProgramData%\AEGIRN Security\data`
- 卸载时停止并移除 `AegirnService` 及凭据文件，保留运行数据目录

手动安装/修复服务（管理员 PowerShell，先完成 Release 构建）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\provision-service.ps1
powershell -ExecutionPolicy Bypass -File scripts\install-service.ps1
```

默认配置见 [backend/config/default.json](backend/config/default.json)。发布前可用 `powershell -ExecutionPolicy Bypass -File scripts\release-gate.ps1 -DryRun` 执行只读检查。

## 测试

```powershell
cargo test --workspace --locked --manifest-path backend/Cargo.toml
cargo test --locked --manifest-path src-tauri/Cargo.toml
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\release-gate.selftest.ps1
```

## 许可证

本仓库为专有项目（`PROPRIETARY`），未附开源许可证；除非获得明确书面许可，默认保留所有权利。