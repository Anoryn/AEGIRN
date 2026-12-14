//! 采集器与下游的分界。
//!
//! 采集层只负责把"已解析的进程事件"交给下游；下游负责标准化、流水线投递与持久化。
//! 该边界让 M1-B（采集）与 M1-C（标准化接入）可以分别验证，也避免采集层直接依赖存储。

use async_trait::async_trait;
use aegirn_app_common::{InstanceId, AEGIRNResult};

use crate::event::{ProcessEventKind, RawProcessEvent};
use crate::instance::LiveInstance;

/// 下游投递结果。与流水线 `SendOutcome` 语义一一对应，禁止把失败伪装成成功。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// 已进入流水线有界队列。
    Accepted,
    /// 被背压策略丢弃（低优先级让步）：必须计入丢失统计。
    Dropped,
    /// 受保护事件在队列满时投递失败：必须显式上报。
    ProtectionFailed,
    /// 下游已关闭（停止中）或投递通道断开。
    Closed,
}

impl SubmitOutcome {
    pub fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// 已完成实例关联的进程事件。
#[derive(Debug, Clone)]
pub struct ResolvedEvent {
    pub kind: ProcessEventKind,
    pub instance_id: InstanceId,
    /// 命中的存活实例信息（退出事件可能为空）。
    pub live: Option<LiveInstance>,
    /// 退出事件是否成功匹配到创建事件。
    pub instance_matched: bool,
    /// 原始事件（含缺失标记）。
    pub raw: RawProcessEvent,
}

/// 下游接收器。由 M1-C 提供的流水线实现负责构造 `UnifiedEvent`。
#[async_trait]
pub trait ResolvedEventSink: Send + Sync {
    async fn submit(&self, event: ResolvedEvent) -> AEGIRNResult<SubmitOutcome>;

    fn name(&self) -> &'static str;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepted_counts_as_success() {
        assert!(SubmitOutcome::Accepted.is_accepted());
        for outcome in [
            SubmitOutcome::Dropped,
            SubmitOutcome::ProtectionFailed,
            SubmitOutcome::Closed,
        ] {
            assert!(!outcome.is_accepted());
        }
    }
}
