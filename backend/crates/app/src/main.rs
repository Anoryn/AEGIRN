//! USP 核心服务二进制入口。
//!
//! - 默认：作为 Windows 服务由 SCM 启动。
//! - 开发/测试：设置环境变量 `USP_CONSOLE_MODE=1` 以控制台模式运行。
//!
//! 实际实现在 `lib.rs`（`usp_app` crate），本文件只负责进程入口与运行时编排，
//! 使集成测试可复用同一 `bootstrap` / `monitoring` 实现。

use usp_app::bootstrap;

fn main() {
    let console_mode = std::env::var_os("USP_CONSOLE_MODE").is_some();

    if console_mode {
        run_console();
        return;
    }

    #[cfg(windows)]
    {
        if let Err(err) = usp_app::service::run_service() {
            eprintln!("cannot start USP service: {} ({})", err, err.code());
            std::process::exit(1);
        }
    }

    #[cfg(not(windows))]
    {
        eprintln!("Windows service mode is unavailable on this platform; use USP_CONSOLE_MODE=1");
        std::process::exit(1);
    }
}

fn run_console() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime must build");

    runtime.block_on(async {
        let app = match bootstrap::bootstrap(true).await {
            Ok(app) => app,
            Err(err) => {
                eprintln!("bootstrap failed: {} ({})", err, err.code());
                std::process::exit(1);
            }
        };

        let mut shutdown_rx = app.shutdown_tx.subscribe();
        println!("USP console mode running. Press Ctrl+C to stop.");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = shutdown_rx.recv() => {},
        }

        app.shutdown().await;
    });
}
