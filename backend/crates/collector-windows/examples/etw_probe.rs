//! 手工验证工具：启动进程采集器，打印真实捕获到的创建/退出事件。
//!
//! 用途：在目标机上确认 ETW 会话、TDH 解码与实例关联确实工作（需管理员权限）。
//!
//! 运行：
//! ```text
//! cargo run -p aegirn-collector-windows --example etw_probe
//! ```

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_collector_core::{
    ProcessCollectorConfig, ResolvedEvent, ResolvedEventSink, SubmitOutcome,
};
use aegirn_collector_windows::WindowsProcessCollector;

struct Printer;

#[async_trait]
impl ResolvedEventSink for Printer {
    async fn submit(&self, event: ResolvedEvent) -> AEGIRNResult<SubmitOutcome> {
        let live_name = event.live.as_ref().and_then(|live| live.process_name.clone());
        println!(
            "kind={} pid={} instance_id={} matched={} name={:?} image_raw={:?} image_path={:?} cmd={:?} sid={:?} session={:?} exit={:?} event_time={} missing={:?}",
            event.kind.as_str(),
            event.raw.pid,
            event.instance_id,
            event.instance_matched,
            live_name,
            event.raw.image_name,
            event.raw.image_path,
            event.raw.command_line,
            event.raw.user_sid,
            event.raw.session_id,
            event.raw.exit_status,
            event.raw.event_time().to_rfc3339(),
            event.raw.missing,
        );
        Ok(SubmitOutcome::Accepted)
    }

    fn name(&self) -> &'static str {
        "probe-printer"
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_target(false)
        .init();

    let config = ProcessCollectorConfig::default();
    let mut collector = WindowsProcessCollector::new(config, Arc::new(Printer));
    collector.start_with_device(DeviceId::new()).await?;

    println!("collector started; launching test child processes");
    for index in 0..3 {
        let status = std::process::Command::new("cmd.exe")
            .args(["/c", &format!("echo aegirn-probe-{index}")])
            .status()?;
        println!("child #{} exited with {:?}", index, status.code());
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    tokio::time::sleep(Duration::from_secs(2)).await;
    collector.stop_collector().await?;
    let status = collector.status();
    println!("final status: {:?}", status);
    Ok(())
}
