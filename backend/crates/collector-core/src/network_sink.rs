//! 网络事件流水线接入层：标准化后投递到既有 Pipeline。

use async_trait::async_trait;
use aegirn_app_common::AEGIRNResult;
use aegirn_event_pipeline::{EventProducer, Intake};

use crate::network_normalize::{NetworkEventNormalizer, ResolvedNetworkEvent};
use crate::pipeline_sink::map_outcome;
use crate::sink::SubmitOutcome;

pub struct NetworkPipelineEventSink {
    /// 出站句柄：共享队列（兼容路径）或采集器独立 lane（M4-B）。
    intake: Intake,
    normalizer: NetworkEventNormalizer,
}

impl NetworkPipelineEventSink {
    pub fn new(producer: EventProducer, normalizer: NetworkEventNormalizer) -> Self {
        Self {
            intake: Intake::Shared(producer),
            normalizer,
        }
    }

    /// 用采集器独立队列构造（阶段 3 / M4-B 的生产路径）。
    pub fn with_intake(intake: Intake, normalizer: NetworkEventNormalizer) -> Self {
        Self { intake, normalizer }
    }

    pub fn intake(&self) -> &Intake {
        &self.intake
    }

    pub fn normalizer(&self) -> &NetworkEventNormalizer {
        &self.normalizer
    }
}

#[async_trait]
impl NetworkEventSink for NetworkPipelineEventSink {
    async fn submit(&self, event: ResolvedNetworkEvent) -> AEGIRNResult<SubmitOutcome> {
        let unified = self.normalizer.build(&event)?;
        Ok(map_outcome(self.intake.send(unified).await))
    }

    fn name(&self) -> &'static str {
        "aegirn-event-pipeline"
    }
}

#[async_trait]
pub trait NetworkEventSink: Send + Sync {
    async fn submit(&self, event: ResolvedNetworkEvent) -> AEGIRNResult<SubmitOutcome>;
    fn name(&self) -> &'static str;
}
