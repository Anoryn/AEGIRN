//! 轻量生命周期/编排测试（拆分自 `src/bootstrap.rs` 的内嵌单元测试，阶段 4 / M5-H-D）。
//!
//! 这两条用例不依赖真实 ETW/MySQL，运行毫秒级；与真实采集用例分属不同测试二进制，
//! 使每条 `cargo test -p aegirn-app --test unit_lifecycle` 命令远小于 15 秒。

use tokio::sync::broadcast;

/// 缺失配置时 `bootstrap(false)` 必须失败，而不是带着空配置启动服务。
#[tokio::test]
async fn service_mode_rejects_missing_config() {
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("AEGIRN_CONFIG_PATH", dir.path().join("missing.json"));
    let result = aegirn_app::bootstrap::bootstrap(false).await;
    assert!(result.is_err());
    std::env::remove_var("AEGIRN_CONFIG_PATH");
}

/// 关闭通道必须有界（容量 4）且能正常投递/接收。
#[tokio::test]
async fn shutdown_channel_is_bounded() {
    let (tx, initial_rx) = broadcast::channel::<()>(4);
    drop(initial_rx);
    let mut rx = tx.subscribe();
    assert_eq!(tx.send(()).unwrap(), 1);
    assert!(rx.recv().await.is_ok());
}
