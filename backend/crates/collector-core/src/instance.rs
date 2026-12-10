//! 进程实例追踪（PID 复用安全的 InstanceId 生成）。
//!
//! 关键规则（ADR D3）：
//! - PID 只是属性，**永不**作为跨事件唯一标识；
//! - `InstanceId` 由「设备 + PID + 进程创建时间」确定性派生，因此重复投递的同一起点事件
//!   得到同一个实例标识，天然满足幂等；
//! - 追踪表有容量上限，超出按插入顺序淘汰，绝不无界增长；
//! - 退出事件优先按 PID 命中存活实例；若载荷给出的创建时间与记录不一致（PID 已复用或
//!   采集期间丢失事件），则判定为"未匹配退出"，绝不把退出误绑到新实例上。

use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, Utc};
use serde::Serialize;
use usp_app_common::{CorrelationId, DeviceId, InstanceId};
use uuid::Uuid;

use crate::event::{fields, ProcessEventKind, RawProcessEvent};

/// 实例标识的固定命名空间。变更即代表实例标识语义变更，必须评估历史数据兼容性。
const INSTANCE_NAMESPACE: Uuid = Uuid::from_u128(0x5f2c_4a55_9d0e_4a3a_9a54_1b7f_2c6f_0d31);
/// 关联标识的固定命名空间（进程谱系根）。
const CORRELATION_NAMESPACE: Uuid = Uuid::from_u128(0x1c9a_5f70_3b2d_4e18_9c62_7a41_d0b5_6e83);

/// 创建时间与记录差异的容忍窗口。超出即判定为 PID 复用或事件丢失。
const CREATE_TIME_TOLERANCE_SEC: i64 = 2;

/// 存活进程实例。
#[derive(Debug, Clone)]
pub struct LiveInstance {
    pub instance_id: InstanceId,
    pub pid: u32,
    pub created_at: DateTime<Utc>,
    pub process_name: Option<String>,
    pub image_path: Option<String>,
    pub parent_pid: Option<u32>,
    pub parent_instance_id: Option<InstanceId>,
    /// 创建时采集到的用户 SID（供退出事件补齐）。
    pub user_sid: Option<String>,
    /// 创建时解析到的账户名（供退出事件补齐）。
    pub user_name: Option<String>,
    /// 创建时采集到的会话 ID（供退出事件补齐）。
    pub session_id: Option<u32>,
    /// 关联标识：同一进程谱系（父链）共享一个值。
    ///
    /// 链根进程的关联标识由其实例标识确定性派生；子进程继承父进程的关联标识。
    /// 这样"进程树"内的事件天然归入同一 investigate 链，且不发明跨谱系语义。
    pub correlation: CorrelationId,
}

/// 创建事件的解析结果。
#[derive(Debug, Clone)]
pub struct StartOutcome {
    pub instance: LiveInstance,
    /// 同 PID 上未被退出的旧实例（表示采集器遗漏了退出事件）。
    pub displaced: Option<LiveInstance>,
    /// 因容量上限被淘汰的实例标识。
    pub evicted: Option<InstanceId>,
}

/// 退出事件的解析结果。
#[derive(Debug, Clone)]
pub struct ExitOutcome {
    pub instance_id: InstanceId,
    /// 是否命中了追踪表中的存活实例。
    pub matched: bool,
    /// 命中的存活实例（提供进程名/路径/创建时间等缓存信息）。
    pub live: Option<LiveInstance>,
    /// 创建时间与记录不一致（PID 复用或事件丢失）。
    pub create_time_mismatch: bool,
}

/// 追踪统计快照。
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct TrackerStatsSnapshot {
    pub starts: u64,
    pub exits: u64,
    pub matched_exits: u64,
    pub unmatched_exits: u64,
    pub missed_exits: u64,
    pub duplicate_starts: u64,
    pub evicted_instances: u64,
    pub create_time_mismatch: u64,
    pub tracked_live: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct TrackerStats {
    starts: u64,
    exits: u64,
    matched_exits: u64,
    unmatched_exits: u64,
    missed_exits: u64,
    duplicate_starts: u64,
    evicted_instances: u64,
    create_time_mismatch: u64,
}

/// 进程实例追踪器。单线程持有（由采集器分发任务独占），无需内部锁。
pub struct InstanceTracker {
    device_id: DeviceId,
    max_tracked: usize,
    live: HashMap<u32, LiveInstance>,
    order: VecDeque<u32>,
    stats: TrackerStats,
}

impl InstanceTracker {
    pub fn new(device_id: DeviceId, max_tracked: usize) -> Self {
        Self {
            device_id,
            max_tracked: max_tracked.max(1),
            live: HashMap::new(),
            order: VecDeque::new(),
            stats: TrackerStats::default(),
        }
    }

    /// 派生实例标识。相同输入必然得到相同标识。
    pub fn derive_instance_id(
        device_id: DeviceId,
        pid: u32,
        created_at: DateTime<Utc>,
    ) -> InstanceId {
        let name = format!(
            "usp/process-instance/{}/{}/{}",
            device_id,
            pid,
            created_at.timestamp_micros()
        );
        InstanceId::from_uuid(Uuid::new_v5(&INSTANCE_NAMESPACE, name.as_bytes()))
    }

    pub fn tracked_len(&self) -> usize {
        self.live.len()
    }

    pub fn stats(&self) -> TrackerStatsSnapshot {
        TrackerStatsSnapshot {
            starts: self.stats.starts,
            exits: self.stats.exits,
            matched_exits: self.stats.matched_exits,
            unmatched_exits: self.stats.unmatched_exits,
            missed_exits: self.stats.missed_exits,
            duplicate_starts: self.stats.duplicate_starts,
            evicted_instances: self.stats.evicted_instances,
            create_time_mismatch: self.stats.create_time_mismatch,
            tracked_live: self.live.len() as u64,
        }
    }

    /// 解析创建事件。
    pub fn on_start(&mut self, raw: &RawProcessEvent) -> StartOutcome {
        debug_assert!(raw.kind == ProcessEventKind::Start);
        let created_at = raw.effective_create_time();
        let instance_id = Self::derive_instance_id(self.device_id, raw.pid, created_at);

        let displaced = self.live.get(&raw.pid).cloned();
        if let Some(previous) = displaced.as_ref() {
            if previous.instance_id == instance_id {
                self.stats.duplicate_starts += 1;
            } else {
                // 同一 PID 上出现新实例：上一个实例的退出事件没被采集到。
                self.stats.missed_exits += 1;
            }
        }

        let parent = raw
            .parent_pid
            .filter(|parent| *parent != 0 && *parent != raw.pid)
            .and_then(|parent| self.live.get(&parent))
            .map(|live| (live.instance_id, live.correlation));
        let parent_instance_id = parent.map(|(instance, _)| instance);

        let correlation = parent.map(|(_, correlation)| correlation).unwrap_or_else(|| {
            CorrelationId::from_uuid(Uuid::new_v5(
                &CORRELATION_NAMESPACE,
                format!("usp/process-chain/{}/{instance_id}", self.device_id).as_bytes(),
            ))
        });

        let instance = LiveInstance {
            instance_id,
            pid: raw.pid,
            created_at,
            process_name: self.process_name_of(raw),
            image_path: raw.image_path.clone(),
            parent_pid: raw.parent_pid,
            parent_instance_id,
            user_sid: raw.user_sid.clone(),
            user_name: raw.user_name.clone(),
            session_id: raw.session_id,
            correlation,
        };

        self.live.insert(raw.pid, instance.clone());
        self.order.push_back(raw.pid);
        self.stats.starts += 1;
        let evicted = self.enforce_capacity(Some(instance_id));

        StartOutcome {
            instance,
            displaced,
            evicted,
        }
    }

    /// 解析退出事件。
    pub fn on_exit(&mut self, raw: &RawProcessEvent) -> ExitOutcome {
        debug_assert!(raw.kind == ProcessEventKind::Exit);
        self.stats.exits += 1;
        self.order_compact_if_needed();

        match self.live.remove(&raw.pid) {
            Some(live) => {
                self.stats.matched_exits += 1;
                let mismatch = raw.process_create_time.is_some_and(|reported| {
                    (reported - live.created_at).num_seconds().abs() > CREATE_TIME_TOLERANCE_SEC
                });
                if mismatch {
                    // PID 已被复用或采集期间丢失事件：不把退出绑到已记录的实例上，
                    // 仍由载荷创建时间派生标识，便于与"未采集到的创建事件"对齐。
                    self.stats.create_time_mismatch += 1;
                    self.stats.matched_exits -= 1;
                    let instance_id = Self::derive_instance_id(
                        self.device_id,
                        raw.pid,
                        raw.effective_create_time(),
                    );
                    ExitOutcome {
                        instance_id,
                        matched: false,
                        live: Some(live),
                        create_time_mismatch: true,
                    }
                } else {
                    ExitOutcome {
                        instance_id: live.instance_id,
                        matched: true,
                        live: Some(live),
                        create_time_mismatch: false,
                    }
                }
            }
            None => {
                self.stats.unmatched_exits += 1;
                ExitOutcome {
                    instance_id: Self::derive_instance_id(
                        self.device_id,
                        raw.pid,
                        raw.effective_create_time(),
                    ),
                    matched: false,
                    live: None,
                    create_time_mismatch: false,
                }
            }
        }
    }

    /// 尽可能补充进程名：优先映像名，其次路径末段。
    fn process_name_of(&self, raw: &RawProcessEvent) -> Option<String> {
        raw.image_file_name()
    }

    /// 容量控制。返回本次被淘汰的实例标识。
    fn enforce_capacity(&mut self, protected: Option<InstanceId>) -> Option<InstanceId> {
        let mut evicted = None;
        while self.live.len() > self.max_tracked {
            let Some(pid) = self.order.pop_front() else {
                break;
            };
            match self.live.get(&pid) {
                Some(instance)
                    if Some(instance.instance_id) == protected && self.live.len() > 1 =>
                {
                    // 最新插入的实例不应被自己淘汰，放回队尾继续淘汰更早的条目。
                    self.order.push_back(pid);
                }
                Some(_) => {
                    if let Some(removed) = self.live.remove(&pid) {
                        self.stats.evicted_instances += 1;
                        evicted = Some(removed.instance_id);
                    }
                }
                // 过期队列条目（对应进程已退出），直接丢弃。
                None => continue,
            }
        }
        evicted
    }

    /// 队列长度超过存活实例两倍时重建，避免历史条目长期堆积。
    fn order_compact_if_needed(&mut self) {
        if self.order.len() > self.live.len().saturating_mul(2) + 64 {
            self.order = self.live.keys().copied().collect();
        }
    }
}

/// 由追踪器决定事件中的缺失标记。
pub fn apply_instance_missing(raw: &mut RawProcessEvent, missing_instance: bool) {
    if missing_instance {
        raw.mark_missing(fields::INSTANCE_MATCH);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_start(pid: u32, parent: Option<u32>, created: DateTime<Utc>) -> RawProcessEvent {
        RawProcessEvent {
            kind: ProcessEventKind::Start,
            recorded_at: RawProcessEvent::truncate_to_micros(created),
            pid,
            parent_pid: parent,
            image_name: Some(format!("C:\\Windows\\System32\\{pid}.exe")),
            image_path: Some(format!("C:\\Windows\\System32\\{pid}.exe")),
            command_line: None,
            user_sid: None,
            user_name: None,
            session_id: None,
            exit_status: None,
            process_exit_time: None,
            process_create_time: Some(RawProcessEvent::truncate_to_micros(created)),
            provider_event_id: 1,
            provider_event_version: 3,
            missing: Vec::new(),
        }
    }

    fn raw_exit(pid: u32, created: Option<DateTime<Utc>>, at: DateTime<Utc>) -> RawProcessEvent {
        RawProcessEvent {
            kind: ProcessEventKind::Exit,
            recorded_at: RawProcessEvent::truncate_to_micros(at),
            pid,
            parent_pid: None,
            image_name: None,
            image_path: None,
            command_line: None,
            user_sid: None,
            user_name: None,
            session_id: None,
            exit_status: Some(0),
            process_exit_time: None,
            process_create_time: created.map(RawProcessEvent::truncate_to_micros),
            provider_event_id: 2,
            provider_event_version: 3,
            missing: Vec::new(),
        }
    }

    #[test]
    fn instance_id_is_deterministic_and_pid_independent() {
        let device = DeviceId::new();
        let created = RawProcessEvent::truncate_to_micros(Utc::now());
        let a = InstanceTracker::derive_instance_id(device, 100, created);
        let b = InstanceTracker::derive_instance_id(device, 100, created);
        assert_eq!(a, b);
        let c = InstanceTracker::derive_instance_id(device, 100, created + chrono::Duration::microseconds(1));
        assert_ne!(a, c, "同一 PID 的不同创建时间必须是不同实例");
        let d = InstanceTracker::derive_instance_id(DeviceId::new(), 100, created);
        assert_ne!(a, d, "不同设备必须得到不同实例标识");
    }

    #[test]
    fn exit_matches_the_start_instance() {
        let mut tracker = InstanceTracker::new(DeviceId::new(), 16);
        let created = RawProcessEvent::truncate_to_micros(Utc::now());
        let started = tracker.on_start(&raw_start(4321, None, created));
        let exited = tracker.on_exit(&raw_exit(4321, Some(created), created + chrono::Duration::seconds(5)));
        assert!(exited.matched);
        assert_eq!(exited.instance_id, started.instance.instance_id);
        assert_eq!(tracker.stats().matched_exits, 1);
        assert_eq!(tracker.tracked_len(), 0);
    }

    #[test]
    fn pid_reuse_produces_two_instances_and_keeps_exit_correlated() {
        let mut tracker = InstanceTracker::new(DeviceId::new(), 16);
        let first_created = RawProcessEvent::truncate_to_micros(Utc::now() - chrono::Duration::seconds(10));
        let first = tracker.on_start(&raw_start(777, None, first_created));
        let first_exit = tracker.on_exit(&raw_exit(777, Some(first_created), first_created + chrono::Duration::seconds(1)));

        let second_created = RawProcessEvent::truncate_to_micros(Utc::now());
        let second = tracker.on_start(&raw_start(777, None, second_created));
        assert_ne!(first.instance.instance_id, second.instance.instance_id);
        assert_eq!(first_exit.instance_id, first.instance.instance_id);

        let second_exit = tracker.on_exit(&raw_exit(777, Some(second_created), second_created + chrono::Duration::seconds(1)));
        assert_eq!(second_exit.instance_id, second.instance.instance_id);
        assert!(second_exit.matched);
    }

    #[test]
    fn exit_with_stale_create_time_is_not_attached_to_new_instance() {
        let mut tracker = InstanceTracker::new(DeviceId::new(), 16);
        let created = RawProcessEvent::truncate_to_micros(Utc::now());
        let started = tracker.on_start(&raw_start(888, None, created));
        let stale = created - chrono::Duration::minutes(30);
        let outcome = tracker.on_exit(&raw_exit(888, Some(stale), created + chrono::Duration::seconds(1)));
        assert!(!outcome.matched);
        assert!(outcome.create_time_mismatch);
        assert_ne!(outcome.instance_id, started.instance.instance_id);
        assert_eq!(tracker.stats().create_time_mismatch, 1);
    }

    #[test]
    fn exit_without_start_is_reported_as_unmatched() {
        let mut tracker = InstanceTracker::new(DeviceId::new(), 16);
        let at = RawProcessEvent::truncate_to_micros(Utc::now());
        let outcome = tracker.on_exit(&raw_exit(999, None, at));
        assert!(!outcome.matched);
        assert_eq!(outcome.instance_id, InstanceTracker::derive_instance_id(tracker.device_id, 999, at));
        assert_eq!(tracker.stats().unmatched_exits, 1);
    }

    #[test]
    fn parent_instance_is_resolved_only_when_parent_is_tracked() {
        let mut tracker = InstanceTracker::new(DeviceId::new(), 16);
        let created = RawProcessEvent::truncate_to_micros(Utc::now());
        let parent = tracker.on_start(&raw_start(1000, None, created));
        let child = tracker.on_start(&raw_start(1001, Some(1000), created + chrono::Duration::milliseconds(5)));
        assert_eq!(
            child.instance.parent_instance_id,
            Some(parent.instance.instance_id)
        );
        assert_eq!(child.instance.parent_pid, Some(1000));
        let orphan = tracker.on_start(&raw_start(1002, Some(4321), created + chrono::Duration::milliseconds(6)));
        assert_eq!(orphan.instance.parent_instance_id, None);
    }

    #[test]
    fn correlation_is_shared_across_the_process_chain() {
        let mut tracker = InstanceTracker::new(DeviceId::new(), 16);
        let created = RawProcessEvent::truncate_to_micros(Utc::now());
        let root = tracker.on_start(&raw_start(3000, None, created));
        let child = tracker.on_start(&raw_start(3001, Some(3000), created + chrono::Duration::milliseconds(1)));
        let grandchild = tracker.on_start(&raw_start(3002, Some(3001), created + chrono::Duration::milliseconds(2)));
        assert_eq!(root.instance.correlation, child.instance.correlation);
        assert_eq!(child.instance.correlation, grandchild.instance.correlation);
        // 根进程的关联标识由实例标识确定性派生。
        let replay = InstanceTracker::derive_instance_id(tracker.device_id, 3000, root.instance.created_at);
        assert_eq!(replay, root.instance.instance_id);
    }

    #[test]
    fn independent_processes_get_distinct_correlations() {
        let mut tracker = InstanceTracker::new(DeviceId::new(), 16);
        let created = RawProcessEvent::truncate_to_micros(Utc::now());
        let first = tracker.on_start(&raw_start(4000, None, created));
        let second = tracker.on_start(&raw_start(4001, None, created + chrono::Duration::milliseconds(1)));
        assert_ne!(first.instance.correlation, second.instance.correlation);
    }

    #[test]
    fn duplicated_start_is_counted_and_keeps_one_instance() {
        let mut tracker = InstanceTracker::new(DeviceId::new(), 16);
        let created = RawProcessEvent::truncate_to_micros(Utc::now());
        let first = tracker.on_start(&raw_start(555, None, created));
        let second = tracker.on_start(&raw_start(555, None, created));
        assert_eq!(first.instance.instance_id, second.instance.instance_id);
        assert_eq!(tracker.stats().duplicate_starts, 1);
        assert_eq!(tracker.tracked_len(), 1);
    }

    #[test]
    fn tracker_is_bounded_and_evicts_oldest() {
        let mut tracker = InstanceTracker::new(DeviceId::new(), 4);
        let created = RawProcessEvent::truncate_to_micros(Utc::now());
        for pid in 1..=10u32 {
            tracker.on_start(&raw_start(pid, None, created + chrono::Duration::microseconds(pid as i64)));
            assert!(tracker.tracked_len() <= 4, "tracker must stay bounded");
        }
        assert_eq!(tracker.stats().evicted_instances, 6);
    }

    #[test]
    fn missed_exit_is_counted_when_pid_restarts() {
        let mut tracker = InstanceTracker::new(DeviceId::new(), 16);
        let created = RawProcessEvent::truncate_to_micros(Utc::now());
        tracker.on_start(&raw_start(321, None, created));
        tracker.on_start(&raw_start(321, None, created + chrono::Duration::seconds(1)));
        assert_eq!(tracker.stats().missed_exits, 1);
    }
}
