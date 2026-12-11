//! 网络事件流水线接入层：标准化后投递到既有 Pipeline。

use async_trait::async_trait;
use usp_app_common::USPResult;
use usp_event_pipeline::EventProducer;

use crate::network_normalize::{NetworkEventNormalizer, ResolvedNetworkEvent};
use crate::pipeline_sink::map_outcome;
use crate::sink::SubmitOutcome;

pub struct NetworkPipelineEventSink {
    producer: EventProducer,
    normalizer: NetworkEventNormalizer,
}

impl NetworkPipelineEventSink {
    pub fn new(producer: EventProducer, normalizer: NetworkEventNormalizer) -> Self {
        Self {
            producer,
            normalizer,
        }
    }

    pub fn normalizer(&self) -> &NetworkEventNormalizer {
        &self.normalizer
    }
}

#[async_trait]
impl NetworkEventSink for NetworkPipelineEventSink {
    async fn submit(&self, event: ResolvedNetworkEvent) -> USPResult<SubmitOutcome> {
        let unified = self.normalizer.build(&event)?;
        Ok(map_outcome(self.producer.send(unified).await))
    }

    fn name(&self) -> &'static str {
        "usp-event-pipeline"
    }
}

#[async_trait]
pub trait NetworkEventSink: Send + Sync {
    async fn submit(&self, event: ResolvedNetworkEvent) -> USPResult<SubmitOutcome>;
    fn name(&self) -> &'static str;
}
