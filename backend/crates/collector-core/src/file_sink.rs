//! 文件采集器与下游的分界。
//!
//! 采集层只负责把"已解析的文件事件"交给下游；下游负责标准化、流水线投递与持久化。
//! 该边界让 M2-B（采集 + 路径关联）与 M2-C（标准化接入）可以分别验证，
//! 也避免采集层直接依赖存储。

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use aegirn_app_common::{CorrelationId, InstanceId, AEGIRNResult};

use crate::file_normalize::ResolvedFileEvent;
use crate::sink::SubmitOutcome;

/// 大文件外发与异常写入聚合后产生的告警。
///
/// 采集层只携带检测事实；如何构造 `UnifiedEvent::alert` 由下游 sink 决定，
/// 因此本结构不依赖 `aegirn-event-model`，保持平台层与告警模型解耦。
#[derive(Debug, Clone)]
pub struct FileAlert {
    pub event_time: DateTime<Utc>,
    pub pid: u32,
    pub path: String,
    /// 窗口内累计写入字节数。
    pub total_bytes: u64,
    /// 触发阈值（可移动盘 10MB，其它 50MB）。
    pub threshold_bytes: u64,
    pub window_secs: u64,
    pub removable_drive: bool,
    pub process_instance_id: Option<InstanceId>,
    pub correlation_id: Option<CorrelationId>,
}

/// 下游接收器。由 M2-C 提供的流水线实现负责构造 `UnifiedEvent`。
#[async_trait]
pub trait ResolvedFileEventSink: Send + Sync {
    async fn submit(&self, event: ResolvedFileEvent) -> AEGIRNResult<SubmitOutcome>;

    /// 提交聚合检测告警。默认返回 `Dropped`：不支持告警的 sink 仍可编译，
    /// 同时投递结果不会被伪装成成功。
    async fn submit_alert(&self, _alert: FileAlert) -> AEGIRNResult<SubmitOutcome> {
        Ok(SubmitOutcome::Dropped)
    }

    fn name(&self) -> &'static str;
}
