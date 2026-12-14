//! AEGIRN 核心服务二进制入口。
//!
//! 进程模型：
//! - 默认：由 SCM 以 `LocalSystem` 启动，注册为 Windows 服务 `AegirnService`；
//! - `--console`：以前台控制台模式运行（开发/排障），不经过 SCM；
//! - 兼容旧脚本：`AEGIRN_CONSOLE_MODE=1` 等价于 `--console`
//!   （`scripts/isolated-instance.ps1` 仍在使用）。
//!
//! 实际启动逻辑在 `lib.rs`（`bootstrap` / `service`），本文件只负责入口分派，
//! 使集成测试可复用同一实现。

#[cfg(windows)]
use aegirn_app::service;

fn main() {
    let console_mode = console_mode_requested();

    // 服务模式最早执行：把 %ProgramData%\AEGIRN Security\service.env 中的
    // 配置路径 / 数据目录 / 令牌装入进程环境。SYSTEM 服务从 services.exe
    // 继承的环境块只在开机时构建，setx /M 后重启服务不保证生效（KB821761）。
    // `--console` 不读取引导文件，避免开发调试被已安装服务的配置干扰。
    if !console_mode {
        aegirn_app::service_env::apply_bootstrap_env();
    }

    if console_mode {
        run_console();
        return;
    }

    #[cfg(windows)]
    {
        if let Err(error) = service::run_service() {
            // 服务模式下没有标准输出：致命错误必须同步落盘。
            service::report_fatal(&format!(
                "cannot start AEGIRN service: {error} ({})",
                error.code()
            ));
            std::process::exit(1);
        }
    }

    #[cfg(not(windows))]
    {
        eprintln!("Windows service mode requires Windows; pass --console for interactive mode");
        std::process::exit(1);
    }
}

/// 显式 `--console` 优先；保留环境变量兼容既有开发脚本。
fn console_mode_requested() -> bool {
    std::env::args()
        .skip(1)
        .any(|argument| argument == "--console")
        || std::env::var_os("AEGIRN_CONSOLE_MODE").is_some()
}

fn run_console() {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("tokio runtime build failed: {error}");
            std::process::exit(1);
        }
    };

    runtime.block_on(async {
        let app = match aegirn_app::bootstrap::bootstrap(true).await {
            Ok(app) => app,
            Err(err) => {
                eprintln!("bootstrap failed: {} ({})", err, err.code());
                std::process::exit(1);
            }
        };

        let mut shutdown_rx = app.shutdown_tx.subscribe();
        // 测试/隔离实例通道：仅当 AEGIRN_STDIN_SHUTDOWN=1 时启用。
        // 父进程向 stdin 写入 "shutdown" 即触发优雅关闭；stdin 关闭（EOF）仅在
        // 启动 3 秒后才视为关闭信号，避免管道未真正建立时（测试夹具/IDE 重定向）误停。
        // 桌面端已不再启动本进程，该通道仅保留给自动化脚本。
        let stdin_shutdown = async {
            if std::env::var_os("AEGIRN_STDIN_SHUTDOWN").is_none() {
                std::future::pending::<()>().await;
            }
            use tokio::io::{AsyncBufReadExt, BufReader};
            let started = std::time::Instant::now();
            let mut lines = BufReader::new(tokio::io::stdin()).lines();
            loop {
                match lines.next_line().await {
                    Ok(Some(line)) => {
                        if line.trim().eq_ignore_ascii_case("shutdown") {
                            tracing::info!("shutdown signal received from parent (stdin)");
                            break;
                        }
                    }
                    Ok(None) | Err(_) => {
                        if started.elapsed() >= std::time::Duration::from_secs(3) {
                            tracing::info!("stdin closed by parent; shutting down");
                            break;
                        }
                        std::future::pending::<()>().await;
                    }
                }
            }
        };
        println!("AEGIRN console mode running. Press Ctrl+C to stop.");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = shutdown_rx.recv() => {},
            _ = stdin_shutdown => {},
        }

        app.shutdown().await;
    });
}
