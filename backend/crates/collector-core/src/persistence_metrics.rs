//! 持久化防护采集指标（阶段 5）。
//!
//! 只做原子计数，不持有事件与路径；健康检查与诊断按快照读取。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::Serialize;

/// 指标快照（可序列化，进入健康消息与诊断视图）。
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct PersistenceMetricsSnapshot {
    /// ETW 注册表事件总数（含未命中高危路径的事件）。
    pub events_seen: u64,
    /// 解码失败 / 缺少键路径被丢弃的事件数。
    pub decode_errors: u64,
    /// KeyObject → 键路径缓存未命中次数（SetValue 无法归位）。
    pub key_cache_misses: u64,
    /// 命中高危路径并产生告警的事件数。
    pub alerts: u64,
    /// 同键值短时重复写入被抑制的次数（防告警风暴）。
    pub repeat_suppressed: u64,
    /// 扫描轮数。
    pub scan_rounds: u64,
    /// 扫描发现并产生告警的变更数。
    pub scan_alerts: u64,
    /// 扫描读取失败轮数（权限不足 / 路径不存在）。
    pub scan_errors: u64,
    /// 成功投递到流水线的告警数。
    pub submitted: u64,
    /// 流水线背压 / 关闭导致的丢弃数。
    pub dropped: u64,
    /// sink 返回错误次数。
    pub sink_errors: u64,
    /// ETW 注册表提供程序当前是否可用。
    pub etw_available: bool,
}

impl PersistenceMetricsSnapshot {
    pub fn summary(&self) -> String {
        format!(
            "etw={} seen={} alerts={} decode_errors={} cache_miss={} suppressed={} scan_alerts={} scan_errors={} submitted={} dropped={}",
            self.etw_available,
            self.events_seen,
            self.alerts,
            self.decode_errors,
            self.key_cache_misses,
            self.repeat_suppressed,
            self.scan_alerts,
            self.scan_errors,
            self.submitted,
            self.dropped,
        )
    }
}

/// 采集指标（原子计数）。
#[derive(Debug, Default)]
pub struct PersistenceCollectorMetrics {
    pub events_seen: AtomicU64,
    pub decode_errors: AtomicU64,
    pub key_cache_misses: AtomicU64,
    pub alerts: AtomicU64,
    pub repeat_suppressed: AtomicU64,
    pub scan_rounds: AtomicU64,
    pub scan_alerts: AtomicU64,
    pub scan_errors: AtomicU64,
    pub submitted: AtomicU64,
    pub dropped: AtomicU64,
    pub sink_errors: AtomicU64,
    pub etw_available: AtomicBool,
}

impl PersistenceCollectorMetrics {
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_events(&self, count: u64) {
        self.events_seen.fetch_add(count, Ordering::Relaxed);
    }

    pub fn set_etw_available(&self, available: bool) {
        self.etw_available.store(available, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> PersistenceMetricsSnapshot {
        PersistenceMetricsSnapshot {
            events_seen: self.events_seen.load(Ordering::Relaxed),
            decode_errors: self.decode_errors.load(Ordering::Relaxed),
            key_cache_misses: self.key_cache_misses.load(Ordering::Relaxed),
            alerts: self.alerts.load(Ordering::Relaxed),
            repeat_suppressed: self.repeat_suppressed.load(Ordering::Relaxed),
            scan_rounds: self.scan_rounds.load(Ordering::Relaxed),
            scan_alerts: self.scan_alerts.load(Ordering::Relaxed),
            scan_errors: self.scan_errors.load(Ordering::Relaxed),
            submitted: self.submitted.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            sink_errors: self.sink_errors.load(Ordering::Relaxed),
            etw_available: self.etw_available.load(Ordering::Relaxed),
        }
    }
}
