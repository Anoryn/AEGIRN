//! 文件采集器指标。全部为单调递增原子量，快照用于健康检查与诊断。

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use serde::Serialize;

use crate::file_resolver::PathCacheStats;

/// 文件采集器运行计数器。
#[derive(Debug, Default)]
pub struct FileCollectorMetrics {
    /// 从 ETW 收到并通过解码的原始事件数。
    pub decoded: AtomicU64,
    /// 解码失败（schema 不可用、关键字段异常）事件数。
    pub decode_failures: AtomicU64,
    /// ETW 报告的真实丢缓冲事件数（提供程序侧丢失）。
    pub etw_events_lost: AtomicU64,
    /// 有界桥接队列满而丢弃的事件数。
    pub bridge_dropped: AtomicU64,
    /// 校验失败被拒绝的事件数。
    pub invalid: AtomicU64,
    /// 路径无法通过事件或文件对象关联确定的事件数（事件仍保留）。
    pub path_unresolved: AtomicU64,
    /// 进程实例未关联（含 PID 复用拒绝）的事件数（事件仍保留）。
    pub process_unmatched: AtomicU64,
    /// 成功交给下游（进入流水线队列）的事件数。
    pub submitted: AtomicU64,
    /// 流水线背压丢弃的事件数。
    pub pipeline_dropped: AtomicU64,
    /// 受保护事件在队列满时投递失败的事件数。
    pub pipeline_protection_failed: AtomicU64,
    /// 下游已关闭时未能投递的事件数。
    pub pipeline_closed: AtomicU64,
    /// 下游返回错误的事件数。
    pub sink_errors: AtomicU64,
    /// 按配置主动跳过的高频 `Read`/`Write` 事件数（有意过滤，不计为丢失）。
    pub read_write_skipped: AtomicU64,
    /// 路径命中黑名单被丢弃的事件数（有意过滤，不计为丢失）。
    pub path_filtered: AtomicU64,
    /// 已提交（交给 sink）且携带 Open 聚合摘要的事件数（每窗口至多一条）。
    ///
    /// 对账口径：`open_summaries` 只在事件携带 `open_summary` 且进入投递路径时递增，
    /// 与抑制路径无关（抑制统一计入 `opens_suppressed`）。
    pub open_summaries: AtomicU64,
    /// 被折叠进已提交摘要的原始 Open 事件总数（各摘要 `count` 之和）。
    pub opens_summarized: AtomicU64,
    /// `persist_open_summary_only=true` 时被抑制、不投递的 Open 事件数
    /// （单次孤立 Open、窗口过期时仍为单次、无法聚合的未归因/未解析 Open）。
    /// 有意过滤，不计为丢失；与 `opens_summarized`、`path_filtered`（Open 部分）
    /// 共同闭合 Open 事件的总账。
    pub opens_suppressed: AtomicU64,
}

impl FileCollectorMetrics {
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Relaxed);
    }

    /// 记录 ETW 报告的最大丢失数（该值由提供程序累计，取最大值避免回退）。
    pub fn observe_events_lost(&self, lost: u32) {
        self.etw_events_lost.fetch_max(lost as u64, Relaxed);
    }

    pub fn snapshot(&self, cache: Option<PathCacheStats>) -> FileMetricsSnapshot {
        FileMetricsSnapshot {
            decoded: self.decoded.load(Relaxed),
            decode_failures: self.decode_failures.load(Relaxed),
            etw_events_lost: self.etw_events_lost.load(Relaxed),
            bridge_dropped: self.bridge_dropped.load(Relaxed),
            invalid: self.invalid.load(Relaxed),
            path_unresolved: self.path_unresolved.load(Relaxed),
            process_unmatched: self.process_unmatched.load(Relaxed),
            submitted: self.submitted.load(Relaxed),
            pipeline_dropped: self.pipeline_dropped.load(Relaxed),
            pipeline_protection_failed: self.pipeline_protection_failed.load(Relaxed),
            pipeline_closed: self.pipeline_closed.load(Relaxed),
            sink_errors: self.sink_errors.load(Relaxed),
            read_write_skipped: self.read_write_skipped.load(Relaxed),
            path_filtered: self.path_filtered.load(Relaxed),
            open_summaries: self.open_summaries.load(Relaxed),
            opens_summarized: self.opens_summarized.load(Relaxed),
            opens_suppressed: self.opens_suppressed.load(Relaxed),
            path_cache: cache,
        }
    }
}

/// 文件采集器指标快照。
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct FileMetricsSnapshot {
    pub decoded: u64,
    pub decode_failures: u64,
    pub etw_events_lost: u64,
    pub bridge_dropped: u64,
    pub invalid: u64,
    pub path_unresolved: u64,
    pub process_unmatched: u64,
    pub submitted: u64,
    pub pipeline_dropped: u64,
    pub pipeline_protection_failed: u64,
    pub pipeline_closed: u64,
    pub sink_errors: u64,
    /// 按配置主动跳过的高频 `Read`/`Write` 事件数（有意过滤，不计为丢失）。
    pub read_write_skipped: u64,
    /// 路径命中黑名单被丢弃的事件数（有意过滤，不计为丢失）。
    pub path_filtered: u64,
    pub open_summaries: u64,
    pub opens_summarized: u64,
    /// summary_only 模式下被抑制不投递的 Open 事件数（有意过滤）。
    pub opens_suppressed: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_cache: Option<PathCacheStats>,
}

impl FileMetricsSnapshot {
    /// 是否存在可观测的丢失或不可关联。
    pub fn has_loss(&self) -> bool {
        self.etw_events_lost > 0
            || self.bridge_dropped > 0
            || self.pipeline_dropped > 0
            || self.pipeline_protection_failed > 0
            || self.decode_failures > 0
            || self.invalid > 0
            || self.sink_errors > 0
    }

    /// 供健康消息使用的紧凑描述（不含路径等敏感内容）。
    pub fn summary(&self) -> String {
        format!(
            "decoded={} submitted={} etw_lost={} bridge_dropped={} pipeline_dropped={} invalid={} decode_failed={} path_unresolved={} process_unmatched={} read_write_skipped={} path_filtered={} open_summaries={} opens_summarized={} opens_suppressed={}",
            self.decoded,
            self.submitted,
            self.etw_events_lost,
            self.bridge_dropped,
            self.pipeline_dropped,
            self.invalid,
            self.decode_failures,
            self.path_unresolved,
            self.process_unmatched,
            self.read_write_skipped,
            self.path_filtered,
                self.open_summaries,
                self.opens_summarized,
                self.opens_suppressed
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file_resolver::FilePathCache;

    fn at(seconds: i64) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
    }

    #[test]
    fn snapshot_reflects_counters_and_loss() {
        let metrics = FileCollectorMetrics::default();
        FileCollectorMetrics::inc(&metrics.decoded);
        FileCollectorMetrics::inc(&metrics.path_unresolved);
        metrics.observe_events_lost(5);
        metrics.observe_events_lost(3);
        let snapshot = metrics.snapshot(Some(PathCacheStats::default()));
        assert_eq!(snapshot.decoded, 1);
        assert_eq!(snapshot.etw_events_lost, 5, "lost counters must not regress");
        assert!(snapshot.has_loss());
        assert!(snapshot.summary().contains("path_unresolved=1"));
        assert!(snapshot.path_cache.is_some());
    }

    #[test]
    fn unresolved_paths_alone_are_not_reported_as_loss() {
        let metrics = FileCollectorMetrics::default();
        FileCollectorMetrics::inc(&metrics.path_unresolved);
        FileCollectorMetrics::inc(&metrics.process_unmatched);
        assert!(!metrics.snapshot(None).has_loss());
    }

    /// F2 对账口径：摘要计数（open_summaries/opens_summarized）与抑制计数
    /// （opens_suppressed）必须分离且如实进入快照与健康摘要。
    #[test]
    fn open_counters_distinguish_summaries_from_suppression() {
        let metrics = FileCollectorMetrics::default();
        FileCollectorMetrics::inc(&metrics.open_summaries);
        metrics.opens_summarized.fetch_add(12, Relaxed);
        FileCollectorMetrics::inc(&metrics.opens_suppressed);
        let snapshot = metrics.snapshot(None);
        assert_eq!(snapshot.open_summaries, 1);
        assert_eq!(snapshot.opens_summarized, 12);
        assert_eq!(snapshot.opens_suppressed, 1);
        assert!(!snapshot.has_loss(), "有意抑制不计为丢失");
        assert!(snapshot.summary().contains("opens_suppressed=1"));
    }

    /// 生产指标链路：`snapshot(Some(cache.stats()))` 必须透传真实缓存快照
    /// （file_collector.rs `cache_snapshot()` → 本方法 → `FileMetricsSnapshot.path_cache`），
    /// 不得出现默认值/占位值；`None` 时字段省略序列化。
    #[test]
    fn snapshot_passes_through_live_cache_stats_not_defaults() {
        let mut cache = FilePathCache::new(4, 600);
        cache.observe(Some(1), Some(2), r"C:\Temp\a.txt", at(0));
        let _ = cache.resolve(Some(1), Some(2), at(1));
        let _ = cache.resolve(Some(9), None, at(1));
        let live = cache.stats();

        let metrics = FileCollectorMetrics::default();
        let snapshot = metrics.snapshot(Some(live));
        let reported = snapshot.path_cache.expect("真实快照必须存在");
        assert_eq!(reported, live);
        assert_eq!(reported.insertions, 1);
        assert_eq!(reported.hits, 1);
        assert_eq!(reported.misses, 1);
        assert_eq!(reported.hit_rate(), Some(0.5));
        assert_ne!(
            reported,
            PathCacheStats::default(),
            "不得用默认/测试值冒充生产快照"
        );
        // 无缓存时（如 try_lock 失败）省略字段，不伪造零值快照。
        let without = metrics.snapshot(None);
        assert!(without.path_cache.is_none());
    }
}
