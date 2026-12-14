use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;
use aegirn_app_common::metrics::{LatencyHistogram, LatencySnapshot};
use aegirn_app_common::AEGIRNResult;
use aegirn_event_model::{ConsumeOutcome, EventSink, UnifiedEvent};

use crate::persistence::EventPreprocessor;
use crate::{
    DedupConfig, DedupEngine, DedupOutcome, FilterConfig, FilterEngine, FilterOutcome,
    NormalizeConfig, Normalizer,
};

pub struct ProcessingSink {
    pub filter: FilterEngine,
    pub normalizer: Normalizer,
    pub dedup: DedupEngine,
    /// 下游接收器。`None` 表示只做预处理（M4-C 的调度器自行批量落盘）。
    next: Option<Arc<dyn EventSink>>,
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
    ) -> AEGIRNResult<Self> {
        Ok(Self {
            filter: FilterEngine::new(filter)?,
            normalizer: Normalizer::new(normalize)?,
            dedup: DedupEngine::new(dedup)?,
            next: Some(next),
            filter_latency: LatencyHistogram::default(),
            normalize_latency: LatencyHistogram::default(),
            dedup_latency: LatencyHistogram::default(),
        })
    }

    /// 只做预处理，不挂下游接收器。供 M4-C 的调度器使用：调度器把批量事件交给
    /// `BatchEventSink`，因此这里不再需要一个逐条的 `EventSink`。
    pub fn staged(
        filter: FilterConfig,
        normalize: NormalizeConfig,
        dedup: DedupConfig,
    ) -> AEGIRNResult<Self> {
        Ok(Self {
            filter: FilterEngine::new(filter)?,
            normalizer: Normalizer::new(normalize)?,
            dedup: DedupEngine::new(dedup)?,
            next: None,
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
    async fn consume(&self, event: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
        self.consume_received(event, Instant::now()).await
    }

    async fn consume_received(
        &self,
        event: UnifiedEvent,
        received_at: Instant,
    ) -> AEGIRNResult<ConsumeOutcome> {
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
        match self.next.as_ref() {
            Some(next) => next.consume_received(event, received_at).await,
            None => Ok(ConsumeOutcome::Success),
        }
    }
}

#[async_trait::async_trait]
impl EventPreprocessor for ProcessingSink {
    /// 过滤 → 规范化 → 去重。返回 `None` 表示有意过滤或重复，不进入持久化。
    async fn prepare(&self, event: UnifiedEvent) -> AEGIRNResult<Option<UnifiedEvent>> {
        let start = Instant::now();
        let filter = self.filter.evaluate(&event).await;
        self.filter_latency.record(start.elapsed());
        if matches!(filter, FilterOutcome::Denied { .. }) {
            return Ok(None);
        }

        let start = Instant::now();
        let normalized = self.normalizer.normalize(event);
        self.normalize_latency.record(start.elapsed());
        let event = normalized?.event;

        let start = Instant::now();
        let dedup = self.dedup.check(&event).await;
        self.dedup_latency.record(start.elapsed());
        if matches!(dedup, DedupOutcome::Duplicate { .. }) {
            return Ok(None);
        }
        Ok(Some(event))
    }

    fn name(&self) -> &'static str {
        "processing"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity};

    struct Sink;

    #[async_trait::async_trait]
    impl EventSink for Sink {
        async fn consume(&self, _: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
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
