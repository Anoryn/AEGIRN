//! DNS 事件流水线接入层：标准化后投递到既有 Pipeline。
//!
//! 与 [`crate::network_sink`] 结构一致：采集器只依赖 [`DnsEventSink`] 抽象，
//! 具体投递实现复用既有 `EventProducer`，因此 DNS 事件与进程/文件事件走**同一条**
//! 持久化链路（WAL → BatchWriter → MySQL），不绕过 Pipeline。

use async_trait::async_trait;
use usp_app_common::USPResult;
use usp_event_pipeline::EventProducer;

use crate::dns_normalize::{DnsEventNormalizer, DnsEventSink, ResolvedDnsEvent};
use crate::pipeline_sink::map_outcome;
use crate::sink::SubmitOutcome;

/// 把 DNS 查询事件投递到既有流水线。
pub struct DnsPipelineEventSink {
    producer: EventProducer,
    normalizer: DnsEventNormalizer,
}

impl DnsPipelineEventSink {
    pub fn new(producer: EventProducer, normalizer: DnsEventNormalizer) -> Self {
        Self {
            producer,
            normalizer,
        }
    }

    pub fn normalizer(&self) -> &DnsEventNormalizer {
        &self.normalizer
    }
}

#[async_trait]
impl DnsEventSink for DnsPipelineEventSink {
    async fn submit(&self, event: ResolvedDnsEvent) -> USPResult<SubmitOutcome> {
        let unified = self.normalizer.normalize(&event)?;
        Ok(map_outcome(self.producer.send(unified).await))
    }

    fn name(&self) -> &'static str {
        "usp-event-pipeline"
    }
}
