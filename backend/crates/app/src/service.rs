//! Windows 服务生命周期集成（仅在 Windows 目标编译）。
//!
//! 权限与进程模型：本二进制由 SCM 以 `LocalSystem` 启动，承担 ETW 采集、
//! 流水线、数据库与 127.0.0.1:8787 本机 API；桌面端只是普通用户权限的 UI 壳，
//! 不再启动、监视或终止本进程。
//!
//! 设计约束：
//! - 服务名固定为 [`SERVICE_NAME`]，开发脚本与安装器都依赖该名称；
//! - SCM 状态机必须真实反映启动/停止进度（StartPending → Running →
//!   StopPending → Stopped），不能"注册即 Running"；
//! - Stop/Shutdown 只置位停止标志，由服务主循环调用 `Runtime::shutdown()`
//!   优雅关闭 ETW 采集器（关闭会话、排空桥接队列）、流水线与数据库连接池；
//! - 服务没有标准输出：致命错误与 panic 必须同步追加到磁盘日志，
//!   绝不能因为 `eprintln!` 无处可去而丢失诊断信息。

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::{define_windows_service, service_dispatcher};

/// SCM 服务名。必须与 `scripts/dev-desktop.cmd`、`scripts/install-service.ps1` 一致。
pub const SERVICE_NAME: &str = "AegirnService";

/// 服务显示名（诊断信息用）。
pub const SERVICE_DISPLAY_NAME: &str = "AEGIRN Security Service";

/// 启动阶段 SCM 等待提示：数据库连接与采集器启动通常远小于该值。
const START_WAIT_HINT: Duration = Duration::from_secs(30);
/// 停止阶段 SCM 等待提示：留给 ETW 会话关闭、WAL 刷盘与连接池关闭。
const STOP_WAIT_HINT: Duration = Duration::from_secs(15);
/// 停止标志轮询周期。控制处理器运行在 SCM 线程，主循环只做轻量检查。
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(200);

define_windows_service!(ffi_service_main, service_main);

/// 由 SCM 调用的服务入口。
///
/// `extern "system"` 函数不能让 panic 越过 FFI 边界（Rust 会直接 abort，
/// 且没有任何日志）。因此这里安装 panic hook 并显式 `catch_unwind`，
/// 保证异常路径也能把原因写进服务日志后正常返回。
fn service_main(_arguments: Vec<OsString>) {
    install_panic_hook();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(service_body));
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(error)) => report_fatal(&format!(
            "service terminated with error: {} ({})",
            error,
            error.code()
        )),
        Err(_) => report_fatal("service terminated by panic (see panic entry above)"),
    }
}

/// 由 `main.rs` 调用：把当前进程注册为 `AegirnService` 的服务控制分发器。
pub fn run_service() -> AEGIRNResult<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|error| {
        AEGIRNError::Windows(format!(
            "service dispatcher failed: {error} (started outside SCM? use --console for interactive mode)"
        ))
    })
}

fn service_body() -> AEGIRNResult<()> {
    let stop_requested = Arc::new(AtomicBool::new(false));

    let handler = {
        let stop_flag = stop_requested.clone();
        move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                // Stop：用户/脚本停止服务；Shutdown/Preshutdown：系统关机。
                // 都走同一条优雅关闭路径，绝不在此线程里做阻塞清理。
                ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                    stop_flag.store(true, Ordering::SeqCst);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        }
    };

    let status_handle =
        service_control_handler::register(SERVICE_NAME, handler).map_err(|error| {
            AEGIRNError::Windows(format!("service handler registration failed: {error}"))
        })?;

    // 1) StartPending：bootstrap 可能包含 MySQL 连接/迁移与 4 个 ETW 会话启动。
    set_status(
        &status_handle,
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        1,
        START_WAIT_HINT,
    )?;

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let message = format!("tokio runtime build failed: {error}");
            set_status(
                &status_handle,
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(1),
                0,
                Duration::default(),
            )
            .ok();
            return Err(AEGIRNError::Internal(message));
        }
    };

    // 2) bootstrap：配置 → 日志 → 令牌 → 数据库 → 流水线/采集器 → API。
    //    服务模式下日志在 bootstrap 内部切换为固定文件同步写入。
    let app = match runtime.block_on(crate::bootstrap::bootstrap(false)) {
        Ok(app) => app,
        Err(error) => {
            tracing::error!(
                code = error.code(),
                "service bootstrap failed; the service will stop"
            );
            set_status(
                &status_handle,
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(1),
                0,
                Duration::default(),
            )
            .ok();
            return Err(error);
        }
    };

    // 3) Running：只有 API/采集器/数据库全部就绪后才向 SCM 报告可服务。
    //    同时接受 STOP 与 SHUTDOWN：系统关机时也走优雅关闭，而不是被直接终止。
    set_status(
        &status_handle,
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ServiceExitCode::Win32(0),
        0,
        Duration::default(),
    )?;
    tracing::info!(
        service = SERVICE_NAME,
        "AEGIRN service is running; local API is listening on 127.0.0.1"
    );

    // 4) 主循环：只做停止标志轮询，不参与采集热路径。
    runtime.block_on(async {
        while !stop_requested.load(Ordering::SeqCst) {
            tokio::time::sleep(STOP_POLL_INTERVAL).await;
        }
        tracing::info!("stop signal received from SCM; shutting down gracefully");
    });

    // 5) StopPending：显式告知 SCM 正在清理（ETW 会话、流水线排空、WAL 刷盘、连接池）。
    set_status(
        &status_handle,
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        1,
        STOP_WAIT_HINT,
    )?;

    runtime.block_on(app.shutdown());

    // 6) Stopped：清理完成后再报告，避免 SCM 提前认为进程已退出。
    set_status(
        &status_handle,
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        0,
        Duration::default(),
    )?;
    tracing::info!(service = SERVICE_NAME, "AEGIRN service stopped cleanly");
    Ok(())
}

fn set_status(
    handle: &ServiceStatusHandle,
    current_state: ServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    checkpoint: u32,
    wait_hint: Duration,
) -> AEGIRNResult<()> {
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted,
            exit_code,
            checkpoint,
            wait_hint,
            process_id: None,
        })
        .map_err(|error| AEGIRNError::Windows(format!("service status update failed: {error}")))
}

/// 安装 panic hook：默认 hook 仍保留，另外把 panic 位置同步追加到服务日志。
fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report_fatal(&format!("panic: {info}"));
        default_hook(info);
    }));
}

/// 致命错误落盘。任何失败都不得再次 panic：此函数只做尽力而为的同步写入。
///
/// 路径规则与 bootstrap 一致：`AEGIRN_DATA_DIR` → `<root>\var\log\aegirn-service.log`；
/// 未配置时退回 `%ProgramData%\AEGIRN Security`。配置加载失败时也能看到原因。
pub fn report_fatal(message: &str) {
    // 服务无控制台：stderr 供调试器/`--console` 场景，日志文件才是主通道。
    eprintln!("[aegirn-service] {message}");

    let path = fatal_log_path();
    if let Some(parent) = path.parent() {
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    let line = format!(
        "{} [{}] {}\r\n",
        chrono::Utc::now().to_rfc3339(),
        SERVICE_NAME,
        message
    );
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = file.write_all(line.as_bytes());
        // 服务可能因 SCM 停止而立即退出：显式 flush + sync 保证可读。
        let _ = file.flush();
        let _ = file.sync_data();
    }
}

fn fatal_log_path() -> PathBuf {
    let root = std::env::var_os("AEGIRN_DATA_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("ProgramData").map(|base| PathBuf::from(base).join("AEGIRN Security"))
        })
        .unwrap_or_else(|| PathBuf::from("."));
    root.join("var")
        .join("log")
        .join(aegirn_diagnostics::SERVICE_LOG_NAME)
}
