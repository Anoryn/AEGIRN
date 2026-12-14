//! `Microsoft-Windows-Kernel-Registry` 元数据解码（阶段 5 / 持久化防护）。
//!
//! 关键事实（官方 manifest + 实测反馈）：
//! - `SetValueKey`（事件 5）载荷包含 `KeyObject`（内核对象地址）、`Type`、`CapturedData`，
//!   但 `KeyName` 在多数 Windows 版本为空；不能依赖它拿到键路径；
//! - `OpenKey`（事件 2）/ `CreateKey`（事件 1）载荷包含 `RelativeName`（完整 NT 路径）
//!   与 `KeyObject`，因此必须先建立 `KeyObject → 路径` 的有界映射，再解析 SetValueKey；
//! - 映射只在**高危自启动路径**上建立，避免为整机注册表操作维护无界缓存或放大回调延迟；
//! - 未命中映射且载荷没有有效路径时，事件被丢弃并计入 `decode_errors`，绝不猜路径。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use aegirn_collector_core::{
    classify_registry_path, decode_registry_value, PersistenceCollectorMetrics, RawRegistryEvent,
    RegistryOperation, RegistryPersistenceTarget,
};
use tracing::error;
use windows_sys::core::GUID;
use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;

use crate::constants::{
    EVENT_REGISTRY_CREATE_KEY, EVENT_REGISTRY_OPEN_KEY, EVENT_REGISTRY_SET_VALUE,
    KERNEL_REGISTRY_PROVIDER,
};
use crate::etw::RecordSink;
use crate::{tdh, time};

/// `KeyObject → 键路径` 映射容量。只缓存高危路径，正常规模远小于该上限。
const KEY_CACHE_CAPACITY: usize = 4_096;

/// 有界 FIFO 映射。回调线程独占写入（外层 `Mutex` 仅满足 `Sync` 约束）。
#[derive(Debug)]
pub(crate) struct KeyNameCache {
    entries: HashMap<u64, String>,
    order: VecDeque<u64>,
    capacity: usize,
    hits: u64,
    misses: u64,
}

impl KeyNameCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
            hits: 0,
            misses: 0,
        }
    }

    pub(crate) fn insert(&mut self, key_object: u64, path: String) {
        if self.entries.contains_key(&key_object) {
            self.entries.insert(key_object, path);
            return;
        }
        if self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key_object, path);
        self.order.push_back(key_object);
    }

    pub(crate) fn get(&mut self, key_object: u64) -> Option<String> {
        match self.entries.get(&key_object) {
            Some(path) => {
                self.hits += 1;
                Some(path.clone())
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn misses(&self) -> u64 {
        self.misses
    }
}

/// ETW 回调上下文。运行在 `ProcessTrace` 消费线程上，**不得阻塞**。
pub struct RegistryCallbackContext {
    pub metrics: Arc<PersistenceCollectorMetrics>,
    pub bridge: aegirn_collector_core::bridge::Bridge<RawRegistryEvent>,
    cache: Mutex<KeyNameCache>,
}

impl RegistryCallbackContext {
    pub fn new(
        metrics: Arc<PersistenceCollectorMetrics>,
        bridge: aegirn_collector_core::bridge::Bridge<RawRegistryEvent>,
    ) -> Self {
        Self {
            metrics,
            bridge,
            cache: Mutex::new(KeyNameCache::new(KEY_CACHE_CAPACITY)),
        }
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, KeyNameCache> {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl RecordSink for RegistryCallbackContext {
    fn on_event(&self, record: &EVENT_RECORD) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            decode_record(record, self);
        }))
        .is_err()
        {
            error!("ETW registry decode panicked; event dropped");
            PersistenceCollectorMetrics::inc(&self.metrics.decode_errors);
        }
    }

    fn on_events_lost(&self, _lost: u32) {
        // 缓冲丢失本身不是持久化证据；计入丢弃由桥接层负责，不在回调里刷日志。
    }
}

fn guid_matches(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

/// 路径是否足够用于归类。
///
/// 实测（Windows 11，管理员会话）：`OpenKey`/`CreateKey` 的 `RelativeName` 既可能是
/// 完整 NT 路径（`\REGISTRY\MACHINE\...`），也可能是**配置单元相对路径**
/// （`Software\Microsoft\Windows\CurrentVersion\Run`）。两者都以自启动键名结尾，
/// 因此归类只依赖后缀，不再要求 `\REGISTRY\` 前缀；证据保留原始形式，不伪造根路径。
fn has_usable_path(path: &str) -> bool {
    !path.trim().is_empty() && path.contains('\\')
}

unsafe fn decode_record(record: &EVENT_RECORD, context: &RegistryCallbackContext) {
    let provider = GUID::from_u128(KERNEL_REGISTRY_PROVIDER);
    if !guid_matches(&record.EventHeader.ProviderId, &provider) {
        return;
    }
    let event_id = record.EventHeader.EventDescriptor.Id;
    if !matches!(
        event_id,
        EVENT_REGISTRY_CREATE_KEY | EVENT_REGISTRY_OPEN_KEY | EVENT_REGISTRY_SET_VALUE
    ) {
        return;
    }
    PersistenceCollectorMetrics::inc(&context.metrics.events_seen);

    let Some(schema) = tdh::EventSchema::resolve(record) else {
        PersistenceCollectorMetrics::inc(&context.metrics.decode_errors);
        return;
    };
    let Some(timestamp) = time::filetime_to_utc(record.EventHeader.TimeStamp as u64) else {
        PersistenceCollectorMetrics::inc(&context.metrics.decode_errors);
        return;
    };
    let pid = record.EventHeader.ProcessId;

    match event_id {
        EVENT_REGISTRY_CREATE_KEY | EVENT_REGISTRY_OPEN_KEY => {
            let key_object = schema.first_u64(record, &["KeyObject"]);
            let Some(raw_path) = schema
                .first_string(record, &["RelativeName", "KeyName"])
                .filter(|path| has_usable_path(path))
            else {
                return;
            };
            let Some(target) = classify_registry_path(&raw_path) else {
                return;
            };
            // `KeyObject` 偶发为 0（同一路径会再补发一条带真实对象地址的事件）；
            // 0 不能作为缓存键，否则所有零值事件会互相覆盖。
            if let Some(key_object) = key_object.filter(|object| *object != 0) {
                context.lock_cache().insert(key_object, raw_path.clone());
            }
            // 只有 CreateKey 落在 TaskCache\Tree 下才代表任务注册；
            // Run/RunOnce 的建键本身不携带命令值，交给后续 SetValueKey。
            if event_id == EVENT_REGISTRY_CREATE_KEY
                && target == RegistryPersistenceTarget::ScheduledTask
            {
                offer(
                    context,
                    RawRegistryEvent {
                        event_id,
                        operation: RegistryOperation::CreateKey,
                        pid,
                        timestamp,
                        key_path: raw_path,
                        value_name: None,
                        value_type: None,
                        value_data: None,
                    },
                );
            }
        }
        EVENT_REGISTRY_SET_VALUE => {
            // 只处理成功的写入；失败状态不是持久化事实。
            if schema
                .first_i32(record, &["Status"])
                .is_some_and(|status| status != 0)
            {
                return;
            }
            let key_object = schema.first_u64(record, &["KeyObject"]);
            let payload_path = schema
                .first_string(record, &["KeyName", "RelativeName"])
                .filter(|path| has_usable_path(path));
            let key_path = match payload_path {
                Some(path) => {
                    if let Some(key_object) = key_object.filter(|object| *object != 0) {
                        context.lock_cache().insert(key_object, path.clone());
                    }
                    path
                }
                None => {
                    let Some(key_object) = key_object.filter(|object| *object != 0) else {
                        PersistenceCollectorMetrics::inc(&context.metrics.decode_errors);
                        return;
                    };
                    match context.lock_cache().get(key_object) {
                        Some(path) => path,
                        None => {
                            PersistenceCollectorMetrics::inc(&context.metrics.key_cache_misses);
                            return;
                        }
                    }
                }
            };
            let Some(target) = classify_registry_path(&key_path) else {
                return;
            };
            // 计划任务的值写入量远大于建键，且 TaskCache 建键已覆盖"任务注册"事实，
            // 这里只对 Run/RunOnce 产生告警，避免同一任务重复多条。
            if target == RegistryPersistenceTarget::ScheduledTask {
                return;
            }
            let value_name = schema.first_string(record, &["ValueName"]);
            let value_type = schema.first_u32(record, &["Type"]);
            let value_data = schema
                .raw_property(record, "CapturedData")
                .or_else(|| schema.raw_property(record, "Data"))
                .and_then(|bytes| decode_registry_value(value_type, &bytes));
            offer(
                context,
                RawRegistryEvent {
                    event_id,
                    operation: RegistryOperation::SetValue,
                    pid,
                    timestamp,
                    key_path,
                    value_name,
                    value_type,
                    value_data,
                },
            );
        }
        _ => {}
    }
}

fn offer(context: &RegistryCallbackContext, event: RawRegistryEvent) {
    match context.bridge.try_offer(event) {
        aegirn_collector_core::BridgeOffer::Accepted => {
            PersistenceCollectorMetrics::inc(&context.metrics.alerts);
        }
        aegirn_collector_core::BridgeOffer::DroppedFull => {
            PersistenceCollectorMetrics::inc(&context.metrics.dropped);
        }
        aegirn_collector_core::BridgeOffer::Closed => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_cache_is_bounded_and_evicts_oldest() {
        let mut cache = KeyNameCache::new(2);
        cache.insert(1, r"\REGISTRY\MACHINE\A".into());
        cache.insert(2, r"\REGISTRY\MACHINE\B".into());
        cache.insert(3, r"\REGISTRY\MACHINE\C".into());
        assert_eq!(cache.len(), 2);
        assert!(cache.get(1).is_none());
        assert!(cache.get(3).is_some());
        assert_eq!(cache.misses(), 1);
    }

    #[test]
    fn same_key_updates_in_place_without_growing() {
        let mut cache = KeyNameCache::new(2);
        cache.insert(7, r"\REGISTRY\MACHINE\Run".into());
        cache.insert(7, r"\REGISTRY\MACHINE\RunOnce".into());
        assert_eq!(cache.len(), 1);
        assert_eq!(
            cache.get(7).as_deref(),
            Some(r"\REGISTRY\MACHINE\RunOnce")
        );
    }

    #[test]
    fn usable_path_accepts_full_and_hive_relative_names() {
        assert!(has_usable_path(
            r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        ));
        // 实测形态：OpenKey 的 RelativeName 可能是配置单元相对路径。
        assert!(has_usable_path(
            r"Software\Microsoft\Windows\CurrentVersion\Run"
        ));
        assert!(!has_usable_path("Run"));
        assert!(!has_usable_path("   "));
    }
}
