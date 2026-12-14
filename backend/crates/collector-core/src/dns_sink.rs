//! DNS 事件流水线接入层：标准化后投递到既有 Pipeline。
//!
//! 与 [`crate::network_sink`] 结构一致：采集器只依赖 [`DnsEventSink`] 抽象，
//! 具体投递实现复用既有 `EventProducer`，因此 DNS 事件与进程/文件事件走**同一条**
//! 持久化链路（WAL → BatchWriter → MySQL），不绕过 Pipeline。

use async_trait::async_trait;
use aegirn_app_common::AEGIRNResult;
use aegirn_event_pipeline::{EventProducer, Intake};

use crate::dns_normalize::{DnsEventNormalizer, DnsEventSink, ResolvedDnsEvent};
use crate::pipeline_sink::map_outcome;
use crate::sink::SubmitOutcome;

/// 把 DNS 查询事件投递到既有流水线。
pub struct DnsPipelineEventSink {
    /// 出站句柄：共享队列（兼容路径）或采集器独立 lane（M4-B）。
    intake: Intake,
    normalizer: DnsEventNormalizer,
}

impl DnsPipelineEventSink {
    pub fn new(producer: EventProducer, normalizer: DnsEventNormalizer) -> Self {
        Self {
            intake: Intake::Shared(producer),
            normalizer,
        }
    }

    /// 用采集器独立队列构造（阶段 3 / M4-B 的生产路径）。
    pub fn with_intake(intake: Intake, normalizer: DnsEventNormalizer) -> Self {
        Self { intake, normalizer }
    }

    pub fn intake(&self) -> &Intake {
        &self.intake
    }

    pub fn normalizer(&self) -> &DnsEventNormalizer {
        &self.normalizer
    }
}

#[async_trait]
impl DnsEventSink for DnsPipelineEventSink {
    async fn submit(&self, event: ResolvedDnsEvent) -> AEGIRNResult<SubmitOutcome> {
        let unified = self.normalizer.normalize(&event)?;
        Ok(map_outcome(self.intake.send(unified).await))
    }

    fn name(&self) -> &'static str {
        "aegirn-event-pipeline"
    }
}
