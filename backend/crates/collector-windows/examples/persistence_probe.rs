//! 持久化防护采集器探针（阶段 5）。
//!
//! 用途：手工验证 `Microsoft-Windows-Kernel-Registry` 订阅是否真的能捕获
//! Run / RunOnce 写入。运行后向 HKCU Run 写入测试值，终端会打印归一化后的告警字段。
//!
//! 运行：`cargo run -p aegirn-collector-windows --example persistence_probe -- 20`
//! （参数为运行秒数，默认 15）。需要管理员/SYSTEM 权限才能订阅内核提供程序。

#[cfg(windows)]
fn main() {
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use aegirn_app_common::{AEGIRNResult, DeviceId};
    use aegirn_collector_core::{
        PersistenceAlert, PersistenceCollectorMetrics, PersistenceEventSink,
        RegistryCollectorConfig, SubmitOutcome,
    };
    use aegirn_collector_windows::WindowsRegistryCollector;

    struct PrintSink;

    #[async_trait]
    impl PersistenceEventSink for PrintSink {
        async fn submit(&self, alert: PersistenceAlert) -> AEGIRNResult<SubmitOutcome> {
            println!(
                "ALERT kind={:?} pid={:?} process={:?} image={:?} key={:?} value={:?} data={:?} monitor={}",
                alert.kind,
                alert.pid,
                alert.process_name,
                alert.image_path,
                alert.registry_key_path,
                alert.registry_value_name,
                alert.registry_value_data,
                alert.monitor,
            );
            Ok(SubmitOutcome::Accepted)
        }

        fn name(&self) -> &'static str {
            "probe"
        }
    }

    let seconds: u64 = std::env::args()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(15);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async move {
        let config = RegistryCollectorConfig {
            // 探针模式：缩短轮询周期，便于观察降级通道。
            scan_interval_sec: 5,
            ..RegistryCollectorConfig::default()
        };
        let sink = Arc::new(PrintSink);
        let mut collector = WindowsRegistryCollector::new(config, sink);
        match collector.start_with_device(DeviceId::new()).await {
            Ok(()) => {}
            Err(error) => {
                eprintln!("collector start failed: {} ({})", error, error.code());
                return;
            }
        }
        let status = collector.status();
        println!(
            "collector state={} etw_available={} polling_fallback={} last_error={:?}",
            status.state.as_str(),
            status.etw_available,
            status.polling_fallback,
            status.last_error
        );
        println!("watching for {seconds}s ...");
        tokio::time::sleep(Duration::from_secs(seconds)).await;
        let metrics: Arc<PersistenceCollectorMetrics> = collector.metrics();
        println!("metrics: {}", metrics.snapshot().summary());
        if let Err(error) = collector.stop_collector().await {
            eprintln!("collector stop failed: {} ({})", error, error.code());
        }
    });
}

#[cfg(not(windows))]
fn main() {
    eprintln!("persistence_probe requires Windows");
}
