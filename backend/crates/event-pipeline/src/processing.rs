use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;
use usp_app_common::metrics::{LatencyHistogram, LatencySnapshot};
use usp_app_common::USPResult;
use usp_event_model::{ConsumeOutcome, EventSink, UnifiedEvent};

use crate::{
    DedupConfig, DedupEngine, DedupOutcome, FilterConfig, FilterEngine, FilterOutcome,
    NormalizeConfig, Normalizer,
};

pub struct ProcessingSink {
    pub filter: FilterEngine,
    pub normalizer: Normalizer,
    pub dedup: DedupEngine,
    next: Arc<dyn EventSink>,
    filter_latency: LatencyHistogram,
    normalize_latency: LatencyHistogram,
    dedup_latency: LatencyHistogram,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessingMetrics {
    pub event_filtered: u64,
    pub event_deduplicated: u64,
    pub filter_latency: Option<LatencySnapshot>,
    pub normalize_latency: Option<LatencySnapshot>,
    pub dedup_latency: Option<LatencySnapshot>,
}

impl ProcessingSink {
    pub fn new(
        filter: FilterConfig,
        normalize: NormalizeConfig,
        dedup: DedupConfig,
        next: Arc<dyn EventSink>,
    ) -> USPResult<Self> {
        Ok(Self {
            filter: FilterEngine::new(filter)?,
            normalizer: Normalizer::new(normalize)?,
            dedup: DedupEngine::new(dedup)?,
            next,
            filter_latency: LatencyHistogram::default(),
            normalize_latency: LatencyHistogram::default(),
            dedup_latency: LatencyHistogram::default(),
        })
    }

    pub fn metrics(&self) -> ProcessingMetrics {
        ProcessingMetrics {
            event_filtered: self.filter.stats().denied.load(Relaxed),
            event_deduplicated: self.dedup.stats().snapshot().duplicate,
            filter_latency: self.filter_latency.snapshot(),
            normalize_latency: self.normalize_latency.snapshot(),
            dedup_latency: self.dedup_latency.snapshot(),
        }
    }
}

#[async_trait::async_trait]
impl EventSink for ProcessingSink {
    async fn consume(&self, event: UnifiedEvent) -> USPResult<ConsumeOutcome> {
        self.consume_received(event, Instant::now()).await
    }

    async fn consume_received(
        &self,
        event: UnifiedEvent,
        received_at: Instant,
    ) -> USPResult<ConsumeOutcome> {
        let start = Instant::now();
        let filter = self.filter.evaluate(&event).await;
        self.filter_latency.record(start.elapsed());
        if matches!(filter, FilterOutcome::Denied { .. }) {
            return Ok(ConsumeOutcome::Success);
        }

        let start = Instant::now();
        let normalized = self.normalizer.normalize(event);
        self.normalize_latency.record(start.elapsed());
        let event = normalized?.event;

        let start = Instant::now();
        let dedup = self.dedup.check(&event).await;
        self.dedup_latency.record(start.elapsed());
        if matches!(dedup, DedupOutcome::Duplicate { .. }) {
            return Ok(ConsumeOutcome::Success);
        }
        self.next.consume_received(event, received_at).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use usp_app_common::DeviceId;
    use usp_event_model::{EventType, Severity};

    struct Sink;

    #[async_trait::async_trait]
    impl EventSink for Sink {
        async fn consume(&self, _: UnifiedEvent) -> USPResult<ConsumeOutcome> {
            Ok(ConsumeOutcome::Success)
        }
    }

    #[tokio::test]
    async fn measures_real_filter_and_dedup_outcomes() {
        let filter = serde_json::from_value(serde_json::json!({
            "rules": [{"id": "skip", "action": "deny", "source_prefixes": ["skip"]}]
        }))
        .unwrap();
        let stages = ProcessingSink::new(
            filter,
            Default::default(),
            Default::default(),
            Arc::new(Sink),
        )
        .unwrap();
        let mut event = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Dns,
            Utc::now(),
            "skip",
            Severity::Info,
            serde_json::json!({}),
        );
        stages.consume(event.clone()).await.unwrap();
        event.source = "allowed".into();
        stages.consume(event.clone()).await.unwrap();
        stages.consume(event).await.unwrap();
        let metrics = stages.metrics();
        assert_eq!(metrics.event_filtered, 1);
        assert_eq!(metrics.event_deduplicated, 1);
        assert_eq!(metrics.filter_latency.unwrap().count, 3);
        assert_eq!(metrics.normalize_latency.unwrap().count, 2);
        assert_eq!(metrics.dedup_latency.unwrap().count, 2);
    }
}
