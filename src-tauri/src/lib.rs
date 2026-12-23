//! AEGIRN 桌面端入口：普通用户权限的纯 UI 壳。
//!
//! 进程模型（与 `backend/crates/app/src/service.rs` 对应）：
//! - 后台：Windows 服务 `AegirnService`（SCM 以 LocalSystem 启动，常驻采集）；
//! - 前端：本进程（普通用户），不含任何后端启动/监控/终止逻辑；
//! - 通信：WebView 直接 `fetch('http://127.0.0.1:8787')`，仅本机回环。
//!
//! 桌面端不再请求 UAC 提权：后端服务由安装器/开发脚本以管理员身份注册，
//! 之后以 SYSTEM 身份自行运行，与当前登录会话无关。

use std::sync::Arc;
use std::time::Duration;

use backend_manager::{
    BackendManager, BackendState, BackendStatus, SingleInstanceGuard, OFFLINE_MESSAGE,
};
use tauri::{Manager, State, Webview, WindowEvent};

mod api_client;
mod backend_manager;
mod diagnostics;
mod monitor;
mod tray;

/// 受信任的调用来源：主窗口 WebView 且页面 origin 属于 Tauri 专属 scheme。
///
/// 这是对 IPC 的基础防护：`get_api_token` 返回的令牌一旦泄露即可完全控制本机
/// 管理 API。仅凭"能调用 invoke"不等于"是自家前端"，因此在命令侧复核
/// 调用窗口标签与页面 origin，拒绝任何非主窗口 / 非受信 origin 的请求。
fn is_trusted_console_caller(webview: &Webview) -> bool {
    // 只有 main 窗口是受信任的控制台前端。
    if webview.label() != "main" {
        return false;
    }
    let Ok(url) = webview.url() else {
        return false;
    };
    let host = url.host_str().unwrap_or("");
    match url.scheme() {
        // 生产：Tauri 自定义协议（tauri://localhost 与 http(s)://tauri.localhost）。
        "tauri" => host == "localhost",
        "http" | "https" => {
            host == "tauri.localhost"
                // 开发构建才允许 Vite dev server 的 localhost origin。
                || (cfg!(debug_assertions) && matches!(host, "localhost" | "127.0.0.1"))
        }
        _ => false,
    }
}

/// 向前端提供本机 API 令牌。
///
/// 桌面端只读取 `%ProgramData%\AEGIRN Security\desktop.token` 中的受限作用域令牌
/// （不读取 service.env 的全权令牌），不生成、不落盘、不写日志。缺失时返回可操作的错误文案，
/// 前端据此提示"后台服务未启动/未配置"，而不是静默 401。
#[tauri::command]
fn get_api_token(webview: Webview, manager: State<'_, Arc<BackendManager>>) -> Result<String, String> {
    if !is_trusted_console_caller(&webview) {
        return Err("token request rejected: untrusted caller".to_string());
    }
    let token = manager.token();
    if token.is_empty() {
        return Err(
            "桌面受限令牌未配置：请以管理员身份运行 scripts\\configure-service-env.ps1，或重新安装本机服务"
                .to_string(),
        );
    }
    Ok(token.to_string())
}

/// 后台服务状态（running / unauthorized / offline）。
/// 每次调用实测本机 API，不使用前端缓存，也不管理任何进程。
#[tauri::command]
fn get_backend_status(manager: State<'_, Arc<BackendManager>>) -> BackendStatus {
    manager.status()
}

/// 服务健康自检：SCM 服务状态、8787 端口、360/火绒冲突进程。
#[tauri::command]
async fn get_service_diagnostics() -> diagnostics::ServiceDiagnostics {
    tauri::async_runtime::spawn_blocking(diagnostics::collect_diagnostics)
        .await
        .unwrap_or_else(|_| diagnostics::unknown_diagnostics())
}

/// 一键重启服务：仅在当前用户具备服务控制权限时成功；权限不足返回操作提示。
#[tauri::command]
async fn restart_backend_service() -> diagnostics::RestartServiceResult {
    tauri::async_runtime::spawn_blocking(diagnostics::restart_service)
        .await
        .unwrap_or_else(|_| diagnostics::RestartServiceResult {
            ok: false,
            needs_admin: false,
            state: "unknown".to_string(),
            message: "重启服务任务执行失败".to_string(),
        })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // 桌面单实例保护（命名互斥体）。
    //
    // 互斥体句柄必须在整个进程生命周期内持有：若在 match 分支结束时即随临时
    // 绑定丢弃，第二个启动的进程会通过互斥体检查，进而再建一套托盘图标与轮询。
    // 这里绑定到函数作用域的 `_single_instance_guard`，直到 `app.run()` 返回、
    // 进程退出才随栈帧析构（`Drop` 关闭句柄）。
    let _single_instance_guard: Option<SingleInstanceGuard> =
        match backend_manager::ensure_single_instance() {
            Ok(Some(guard)) => Some(guard),
            Ok(None) => {
                backend_manager::show_already_running_message();
                std::process::exit(1);
            }
            Err(e) => {
                backend_manager::show_error_message(&format!(
                    "单实例保护初始化失败，无法安全启动：{e}"
                ));
                std::process::exit(1);
            }
        };

    let manager = Arc::new(BackendManager::new());
    let probe_manager = manager.clone();

    let app = tauri::Builder::default()
        .manage(manager)
        .manage(tray::TrayRuntime::new())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .invoke_handler(tauri::generate_handler![
            get_api_token,
            get_backend_status,
            get_service_diagnostics,
            restart_backend_service
        ])
        .setup(move |app| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title("AEGIRN 安全中枢");
            }
            // 系统托盘：三态图标 + 菜单（打开主窗口 / 暂停恢复防护 / 退出）。
            if let Err(error) = tray::setup_tray(app) {
                eprintln!("[aegirn] failed to create system tray: {error}");
            }
            // 后台轮询：托盘状态与 health/online 同步；Critical/High 新告警弹通知。
            monitor::spawn_monitors(app.handle().clone());
            // 启动诊断：不阻塞窗口创建。服务由 SCM 管理，连不上时前端会显示
            // "后台服务未启动，请检查服务状态"，这里只把结果写入桌面端日志。
            std::thread::spawn(move || {
                // 给 SCM 一点时间完成服务启动（开发脚本 sc start 后立即拉起 UI）。
                std::thread::sleep(Duration::from_millis(500));
                let status = probe_manager.status();
                match status.state {
                    BackendState::Running => {
                        eprintln!("[aegirn] local service is ready on 127.0.0.1:{}", status.port);
                    }
                    BackendState::Unauthorized => {
                        eprintln!(
                            "[aegirn] local service is up but rejected the token: {}",
                            status.message
                        );
                    }
                    BackendState::Offline => {
                        eprintln!("[aegirn] {OFFLINE_MESSAGE} ({})", status.message);
                    }
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // 关闭窗口最小化到托盘：后台服务由 SCM 独立运行，UI 隐藏不停止采集；
            // 真正退出仅由托盘“退出”菜单触发（置位 QUITTING 后 app.exit）。
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    if tray::should_minimize_to_tray() {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building AEGIRN desktop console");

    // 桌面退出不触碰后台服务：采集必须在 UI 关闭后继续。
    app.run(|_app_handle, _event| {});
}
