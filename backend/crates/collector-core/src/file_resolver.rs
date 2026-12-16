//! 文件对象 → 路径关联缓存（阶段 3 / M2-B）。
//!
//! ETW 的 `Read`/`Write`/`Close` 事件只带 `FileObject` 与 `FileKey`，不带路径；
//! 路径只能来自同一句柄此前的 `Create`（`FileName`）或 `NameCreate`/`DeletePath`/
//! `RenamePath`（`FileName`/`FilePath`）。本缓存保存这些**已观测到的**关联：
//!
//! - 键：内核文件对象指针（每句柄唯一）与文件键（FCB，跨句柄标识同一文件对象）；
//! - 值：当时观测到的**标准化路径**与观测时间；
//! - 容量与存活时间都有上限，绝不无界增长；
//! - `Close` 事件到达即释放对应对象条目，降低指针复用时串号风险；
//! - 关联结果始终带 `PathSource`，调用方据此写 `path_source`，不把关联值伪装成
//!   事件自带路径。
//!
//! 已知限制（如实记录，不掩盖）：若 `Close` 事件被丢弃，内核可能复用同一对象指针，
//! 之后的 I/O 事件会被关联到旧路径，直到该对象再次 `Create` 覆盖或 TTL 到期。

use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, Utc};
use serde::Serialize;

/// 路径来源。写入 `FileCollectorMetadata.path_source`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathSource {
    /// 事件自身携带路径。
    Event,
    /// 通过文件对象关联得到。
    FileObject,
    /// 通过文件键关联得到。
    FileKey,
}

impl PathSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::FileObject => "file_object",
            Self::FileKey => "file_key",
        }
    }
}

/// 关联结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPath {
    pub path: String,
    pub source: PathSource,
}

/// 缓存统计快照。
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct PathCacheStats {
    pub insertions: u64,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub expired: u64,
    pub releases: u64,
    pub objects: u64,
    pub keys: u64,
    /// 当前缓存条目占用的路径字节量（实测，不含 Rust 结构开销）。
    pub cached_path_bytes: u64,
    /// 内存上界（字节）：`capacity × MAX_CACHED_PATH_BYTES`。实测值超过该值
    /// 即为实现错误；真实占用 ≈ 实测字节 + 每条目约 120B 结构开销。
    pub memory_bound_bytes: u64,
}

impl PathCacheStats {
    /// 固定输入下的缓存命中率：hits/(hits+misses)；无访问时返回 None，不伪造 0。
    pub fn hit_rate(&self) -> Option<f64> {
        let total = self.hits + self.misses;
        (total > 0).then(|| self.hits as f64 / total as f64)
    }

    /// 淘汰占实际插入（观测次数）的比例；insertions=0 时返回 None，不伪造 0。
    /// 口径说明：一次观测最多写入 object+key 两个槽位，故分母是"观测次数"而非
    /// "条目数"，该比率可能大于 1（两个槽位均被淘汰时最多趋近 2）。
    pub fn eviction_rate(&self) -> Option<f64> {
        (self.insertions > 0).then(|| self.evictions as f64 / self.insertions as f64)
    }
}

/// 单条缓存路径的最大字节数（UTF-8）。超过该长度的路径不缓存（解析仍按 miss 处理）。
///
/// 内存上界推算：`capacity × 1024B + capacity × ~120B 结构开销`。
/// 默认容量 65,536 时最坏 ≈ 75MiB、常态（路径 ~150B）≈ 17MiB；
/// 容量与 TTL 均可配置，绝对上界恒成立。
pub const MAX_CACHED_PATH_BYTES: usize = 1024;

/// 缓存键构成（记录）：内核文件对象指针（每句柄唯一）+ 文件键（FCB，跨句柄）。
/// **不含 PID**——对象指针/FCB 由内核分配、跨进程空间不冲突，进程无关；
/// PID 复用只影响进程实例追踪（`InstanceTracker`，见 `process_unmatched`），
/// 不影响本缓存。指针复用风险由 `release`（Close 释放）+ 重新 `Create` 覆盖 + TTL
/// 三重机制收敛，见模块级"已知限制"。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Object,
    Key,
}

#[derive(Debug, Clone)]
struct Entry {
    path: String,
    observed_at: DateTime<Utc>,
    /// 单调递增的插入序号：同一时间戳的覆盖也产生新序号，
    /// 使淘汰队列能区分"旧观测的残留队列项"与"当前条目"。
    serial: u64,
}

#[derive(Debug, Clone)]
struct Queued {
    id: u64,
    slot: Slot,
    observed_at: DateTime<Utc>,
    serial: u64,
}

/// 有界的文件对象/文件键 → 路径关联缓存。
#[derive(Debug)]
pub struct FilePathCache {
    capacity: usize,
    ttl_sec: i64,
    objects: HashMap<u64, Entry>,
    keys: HashMap<u64, Entry>,
    order: VecDeque<Queued>,
    insertions: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
    expired: u64,
    releases: u64,
    /// 当前所有条目的路径字节总量（实测内存占用口径）。
    path_bytes: u64,
    /// 下一次插入使用的单调序号（Entry.serial / Queued.serial 的来源）。
    next_serial: u64,
}

impl FilePathCache {
    pub fn new(capacity: usize, ttl_sec: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_sec: ttl_sec.min(86_400) as i64,
            objects: HashMap::new(),
            keys: HashMap::new(),
            order: VecDeque::new(),
            insertions: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
            expired: 0,
            releases: 0,
            path_bytes: 0,
            next_serial: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn stats(&self) -> PathCacheStats {
        let memory_bound = self.capacity as u64 * MAX_CACHED_PATH_BYTES as u64;
        PathCacheStats {
            insertions: self.insertions,
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
            expired: self.expired,
            releases: self.releases,
            objects: self.objects.len() as u64,
            keys: self.keys.len() as u64,
            cached_path_bytes: self.path_bytes,
            memory_bound_bytes: memory_bound,
        }
    }

    /// 记录一次已观测的关联。路径为空、超长（> MAX_CACHED_PATH_BYTES）或标识缺失时
    /// 不做任何事（不写入空路径；超长路径只参与本次事件、不进入缓存，解析按 miss 处理）。
    pub fn observe(
        &mut self,
        file_object: Option<u64>,
        file_key: Option<u64>,
        path: &str,
        at: DateTime<Utc>,
    ) {
        let path = path.trim();
        if path.is_empty() {
            return;
        }
        // 内存硬上界的一部分：超长路径不缓存。绝大多数真实路径 < 260 字符（MAX_PATH），
        // 超过 1024 字节的路径极少且缓存收益为负。
        if path.len() > MAX_CACHED_PATH_BYTES {
            return;
        }
        // 标识缺失：与文档语义一致，不计数、不写队列（否则 insertion 与
        // eviction_rate 分母会被虚增）。
        if file_object.is_none() && file_key.is_none() {
            return;
        }
        self.next_serial += 1;
        let serial = self.next_serial;
        if let Some(object) = file_object {
            if let Some(old) = self.objects.insert(
                object,
                Entry {
                    path: path.to_string(),
                    observed_at: at,
                    serial,
                },
            ) {
                // 覆盖旧条目：先扣减旧路径字节，避免重复计数。
                self.path_bytes = self.path_bytes.saturating_sub(old.path.len() as u64);
            }
            self.path_bytes = self.path_bytes.saturating_add(path.len() as u64);
            self.order.push_back(Queued {
                id: object,
                slot: Slot::Object,
                observed_at: at,
                serial,
            });
        }
        if let Some(key) = file_key {
            if let Some(old) = self.keys.insert(
                key,
                Entry {
                    path: path.to_string(),
                    observed_at: at,
                    serial,
                },
            ) {
                self.path_bytes = self.path_bytes.saturating_sub(old.path.len() as u64);
            }
            self.path_bytes = self.path_bytes.saturating_add(path.len() as u64);
            self.order.push_back(Queued {
                id: key,
                slot: Slot::Key,
                observed_at: at,
                serial,
            });
        }
        self.insertions += 1;
        self.enforce_capacity();
    }

    /// 解析事件路径：优先文件对象（句柄级、最精确），其次文件键。
    pub fn resolve(
        &mut self,
        file_object: Option<u64>,
        file_key: Option<u64>,
        at: DateTime<Utc>,
    ) -> Option<ResolvedPath> {
        if let Some(object) = file_object {
            if let Some(path) = self.lookup(Slot::Object, object, at) {
                self.hits += 1;
                return Some(ResolvedPath {
                    path,
                    source: PathSource::FileObject,
                });
            }
        }
        if let Some(key) = file_key {
            if let Some(path) = self.lookup(Slot::Key, key, at) {
                self.hits += 1;
                return Some(ResolvedPath {
                    path,
                    source: PathSource::FileKey,
                });
            }
        }
        self.misses += 1;
        None
    }

    /// 句柄关闭：释放对象与文件键条目。
    ///
    /// 同时释放文件键：关掉的句柄不再产生 I/O，保留其文件键只会增加"指针复用时串号"
    /// 的窗口。其它句柄仍持有自己的对象条目，不受影响。
    pub fn release(&mut self, file_object: Option<u64>, file_key: Option<u64>) {
        let mut removed = false;
        if let Some(object) = file_object {
            if let Some(entry) = self.objects.remove(&object) {
                self.path_bytes = self.path_bytes.saturating_sub(entry.path.len() as u64);
                removed = true;
            }
        }
        if let Some(key) = file_key {
            if let Some(entry) = self.keys.remove(&key) {
                self.path_bytes = self.path_bytes.saturating_sub(entry.path.len() as u64);
                removed = true;
            }
        }
        if removed {
            self.releases += 1;
        }
    }

    fn lookup(&mut self, slot: Slot, id: u64, at: DateTime<Utc>) -> Option<String> {
        let map = match slot {
            Slot::Object => &mut self.objects,
            Slot::Key => &mut self.keys,
        };
        let entry = map.get(&id)?;
        if (at - entry.observed_at).num_seconds() > self.ttl_sec {
            self.expired += 1;
            let entry = map.remove(&id);
            if let Some(entry) = entry {
                self.path_bytes = self.path_bytes.saturating_sub(entry.path.len() as u64);
            }
            return None;
        }
        Some(entry.path.clone())
    }

    /// 容量控制：按观测顺序淘汰最旧条目。队列条目过期（对应条目已被覆盖或释放）
    /// 时直接跳过；匹配以单调 `serial` 判定——即使覆盖发生在同一时间戳，
    /// 残留的旧队列项也不会误淘汰当前新条目。
    fn enforce_capacity(&mut self) {
        while self.objects.len() + self.keys.len() > self.capacity {
            let Some(queued) = self.order.pop_front() else {
                break;
            };
            let map = match queued.slot {
                Slot::Object => &mut self.objects,
                Slot::Key => &mut self.keys,
            };
            let removable = map
                .get(&queued.id)
                .is_some_and(|entry| entry.serial == queued.serial);
            if removable {
                if let Some(entry) = map.remove(&queued.id) {
                    self.path_bytes = self.path_bytes.saturating_sub(entry.path.len() as u64);
                }
                self.evictions += 1;
            }
        }
        // 队列长度超过条目数两倍时重建，避免历史条目长期堆积。
        if self.order.len() > (self.objects.len() + self.keys.len()).saturating_mul(2) + 64 {
            self.rebuild_order();
        }
    }

    fn rebuild_order(&mut self) {
        let mut queued: Vec<Queued> = self
            .objects
            .iter()
            .map(|(id, entry)| Queued {
                id: *id,
                slot: Slot::Object,
                observed_at: entry.observed_at,
                serial: entry.serial,
            })
            .chain(self.keys.iter().map(|(id, entry)| Queued {
                id: *id,
                slot: Slot::Key,
                observed_at: entry.observed_at,
                serial: entry.serial,
            }))
            .collect();
        queued.sort_by_key(|item| item.observed_at);
        self.order = queued.into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
    }

    #[test]
    fn resolves_reads_by_file_object() {
        let mut cache = FilePathCache::new(64, 120);
        cache.observe(Some(1), Some(9), r"C:\Temp\a.txt", at(0));
        let resolved = cache.resolve(Some(1), Some(9), at(1)).expect("hit");
        assert_eq!(resolved.path, r"C:\Temp\a.txt");
        assert_eq!(resolved.source, PathSource::FileObject);
        assert_eq!(cache.stats().hits, 1);
    }

    #[test]
    fn falls_back_to_file_key_when_object_unknown() {
        let mut cache = FilePathCache::new(64, 120);
        // NameCreate 事件只提供 FileKey。
        cache.observe(None, Some(9), r"C:\Temp\a.txt", at(0));
        let resolved = cache.resolve(Some(2), Some(9), at(1)).expect("hit");
        assert_eq!(resolved.source, PathSource::FileKey);
    }

    #[test]
    fn unknown_object_is_a_miss_without_fabrication() {
        let mut cache = FilePathCache::new(64, 120);
        assert!(cache.resolve(Some(7), None, at(0)).is_none());
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn entries_expire_after_the_ttl() {
        let mut cache = FilePathCache::new(64, 60);
        cache.observe(Some(1), None, r"C:\Temp\a.txt", at(0));
        assert!(cache.resolve(Some(1), None, at(30)).is_some());
        assert!(cache.resolve(Some(1), None, at(61)).is_none());
        assert_eq!(cache.stats().expired, 1);
    }

    #[test]
    fn cache_is_bounded_and_evicts_oldest() {
        let mut cache = FilePathCache::new(4, 600);
        for id in 1..=20u64 {
            cache.observe(Some(id), None, &format!(r"C:\Temp\{id}.txt"), at(id as i64));
            assert!(cache.objects.len() + cache.keys.len() <= 4, "must stay bounded");
        }
        assert_eq!(cache.stats().evictions, 16);
        assert!(cache.resolve(Some(20), None, at(20)).is_some());
        assert!(cache.resolve(Some(1), None, at(20)).is_none());
    }

    #[test]
    fn close_releases_both_object_and_key() {
        let mut cache = FilePathCache::new(64, 120);
        cache.observe(Some(1), Some(9), r"C:\Temp\a.txt", at(0));
        cache.release(Some(1), Some(9));
        assert!(cache.resolve(Some(1), None, at(1)).is_none());
        assert!(cache.resolve(None, Some(9), at(1)).is_none());
        assert_eq!(cache.stats().releases, 1);
        // 其它句柄的对象条目不受影响。
        cache.observe(Some(2), Some(9), r"C:\Temp\a.txt", at(2));
        assert!(cache.resolve(Some(2), None, at(3)).is_some());
    }

    #[test]
    fn reobserved_object_wins_over_stale_value() {
        let mut cache = FilePathCache::new(8, 600);
        cache.observe(Some(1), None, r"C:\Temp\a.txt", at(0));
        cache.observe(Some(1), None, r"C:\Temp\b.txt", at(10));
        let resolved = cache.resolve(Some(1), None, at(11)).expect("hit");
        assert_eq!(resolved.path, r"C:\Temp\b.txt");
    }

    #[test]
    fn empty_paths_are_never_cached() {
        let mut cache = FilePathCache::new(8, 600);
        cache.observe(Some(1), Some(2), "   ", at(0));
        assert_eq!(cache.stats().insertions, 0);
        assert!(cache.resolve(Some(1), Some(2), at(1)).is_none());
    }

    #[test]
    fn oversized_paths_are_not_cached_memory_bound_holds() {
        let mut cache = FilePathCache::new(4, 600);
        let long = "C:\\".to_string() + &"a".repeat(MAX_CACHED_PATH_BYTES + 1);
        cache.observe(Some(1), None, &long, at(0));
        // 超长路径不进入缓存（内存上界的一部分），解析按 miss 处理。
        assert!(cache.resolve(Some(1), None, at(1)).is_none());
        assert_eq!(cache.stats().cached_path_bytes, 0);

        // 正常路径计入实测字节，且不超过 capacity × MAX_CACHED_PATH_BYTES。
        let mut expected_bytes = 0u64;
        for i in 0..4u64 {
            let path = format!(r"C:\Temp\file{i}.txt");
            expected_bytes += path.len() as u64;
            cache.observe(Some(i + 10), None, &path, at(0));
        }
        let stats = cache.stats();
        assert_eq!(stats.cached_path_bytes, expected_bytes);
        assert!(stats.cached_path_bytes <= stats.memory_bound_bytes);
        assert_eq!(
            stats.memory_bound_bytes,
            (4 * MAX_CACHED_PATH_BYTES) as u64
        );
    }

    #[test]
    fn eviction_and_expiry_reclaim_path_bytes() {
        let mut cache = FilePathCache::new(2, 60);
        cache.observe(Some(1), None, r"C:\Temp\a.txt", at(0));
        cache.observe(Some(2), None, r"C:\Temp\b.txt", at(1));
        cache.observe(Some(3), None, r"C:\Temp\ccc.txt", at(2)); // 触发淘汰
        let stats = cache.stats();
        assert_eq!(stats.evictions, 1);
        assert!(stats.cached_path_bytes <= stats.memory_bound_bytes);
        // TTL 过期同样回收字节。
        cache.observe(Some(9), None, r"C:\Temp\d.txt", at(10));
        assert!(cache.resolve(Some(9), None, at(200)).is_none(), "TTL 过期");
        let after = cache.stats();
        assert!(after.cached_path_bytes < stats.cached_path_bytes + 9);
    }

    #[test]
    fn fixed_input_reports_hit_rate_eviction_rate_and_bounded_memory() {
        let mut cache = FilePathCache::new(24, 600);
        let mut expected_hits = 0u64;
        let mut expected_misses = 0u64;
        // 固定输入：前 16 个对象各 observe 一次（触发 8 次淘汰），随后每个对象 resolve 4 次。
        for id in 0..16u64 {
            cache.observe(Some(id), Some(id + 100), &format!(r"C:\Temp\f{id}.txt"), at(id as i64));
        }
        for round in 0..4i64 {
            for id in 0..16u64 {
                if cache.resolve(Some(id), Some(id + 100), at(20 + round)).is_some() {
                    expected_hits += 1;
                } else {
                    expected_misses += 1;
                }
            }
        }
        let stats = cache.stats();
        assert_eq!(stats.hits, expected_hits);
        assert_eq!(stats.misses, expected_misses);
        // 容量按 object+key 合计 24：最后 12 个对象（24 条目）仍缓存，前 4 个 miss。
        assert_eq!(expected_hits, 48);
        assert_eq!(expected_misses, 16);
        assert_eq!(stats.evictions, 8);
        assert_eq!(stats.hit_rate(), Some(0.75));
        assert_eq!(stats.eviction_rate(), Some(0.5));
        assert!(stats.objects + stats.keys <= 24, "object+key entries must respect capacity");
        assert!(stats.cached_path_bytes <= stats.memory_bound_bytes);
    }

    #[test]
    fn concurrent_access_keeps_cache_bounded_and_counts_all_operations() {
        use std::sync::{Arc, Mutex};
        let cache = Arc::new(Mutex::new(FilePathCache::new(16, 600)));
        std::thread::scope(|scope| {
            for thread in 0..4u64 {
                let cache = cache.clone();
                scope.spawn(move || {
                    for index in 0..500u64 {
                        let id = (thread * 100 + index % 24) as u64;
                        let path = format!(r"C:\Temp\t{thread}\f{}.txt", index % 24);
                        let mut guard = cache.lock().unwrap();
                        guard.observe(Some(id), Some(id + 500), &path, at((index % 100) as i64));
                        let _ = guard.resolve(Some(id), Some(id + 500), at((index % 100) as i64));
                        if index % 7 == 0 {
                            guard.release(Some(id), Some(id + 500));
                        }
                    }
                });
            }
        });
        let stats = cache.lock().unwrap().stats();
        assert!(stats.objects + stats.keys <= 16, "concurrent access must stay bounded");
        assert!(stats.cached_path_bytes <= stats.memory_bound_bytes);
        assert!(stats.hit_rate().is_some());
        assert!(stats.insertions > 0);
        assert!(stats.evictions + stats.releases > 0, "reclamation must be observable");
    }

    #[test]
    fn released_object_or_key_never_returns_stale_path() {
        let mut cache = FilePathCache::new(8, 600);
        cache.observe(Some(7), Some(9), r"C:\Temp\old.txt", at(0));
        assert_eq!(
            cache.resolve(Some(7), Some(9), at(1)).map(|resolved| resolved.path),
            Some(r"C:\Temp\old.txt".to_string())
        );
        cache.release(Some(7), Some(9));
        assert!(cache.resolve(Some(7), Some(9), at(2)).is_none());
        // 内核复用同一对象指针/文件键并重新 Create：必须获得新路径，不能串号。
        cache.observe(Some(7), Some(9), r"C:\Temp\new.txt", at(3));
        let resolved = cache.resolve(Some(7), Some(9), at(4)).unwrap();
        assert_eq!(resolved.path, r"C:\Temp\new.txt");
        assert_ne!(resolved.path, r"C:\Temp\old.txt");
    }

    /// 除零冷启动：0 请求时 hit_rate/eviction_rate 必须为 None（不伪造 0 或 NaN）。
    #[test]
    fn cold_start_rates_are_none_not_zero() {
        let cache = FilePathCache::new(8, 600);
        let stats = cache.stats();
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.misses, 0);
        assert_eq!(stats.insertions, 0);
        assert_eq!(stats.hit_rate(), None, "0 请求不得伪造命中率");
        assert_eq!(stats.eviction_rate(), None, "0 插入不得伪造淘汰率");
        assert_eq!(stats.cached_path_bytes, 0);
        assert_eq!(stats.memory_bound_bytes, 8 * MAX_CACHED_PATH_BYTES as u64);
    }

    /// 并发计数原子性（生产同款 Arc<Mutex<>> 包装）：4 线程各 observe/resolve 500 次，
    /// 计数必须与操作总数严格一致，不丢不重。
    #[test]
    fn concurrent_counters_match_exact_operation_totals() {
        use std::sync::{Arc, Mutex};
        let cache = Arc::new(Mutex::new(FilePathCache::new(16, 600)));
        const THREADS: u64 = 4;
        const ITERS: u64 = 500;
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let cache = cache.clone();
                scope.spawn(move || {
                    for index in 0..ITERS {
                        let id = (thread * 100 + index % 24) as u64;
                        let path = format!(r"C:\Temp\t{thread}\f{}.txt", index % 24);
                        let mut guard = cache.lock().unwrap();
                        guard.observe(Some(id), Some(id + 500), &path, at((index % 100) as i64));
                        let _ = guard.resolve(Some(id), Some(id + 500), at((index % 100) as i64));
                        if index % 7 == 0 {
                            guard.release(Some(id), Some(id + 500));
                        }
                    }
                });
            }
        });
        let stats = cache.lock().unwrap().stats();
        // 每线程恰好 500 次 observe（object+key 双槽计入一次 insertion）与 500 次 resolve。
        assert_eq!(stats.insertions, THREADS * ITERS, "insertions 不丢不重");
        assert_eq!(
            stats.hits + stats.misses,
            THREADS * ITERS,
            "resolve 计数必须闭合（每次恰记一次 hit 或 miss）"
        );
        assert!(stats.hit_rate().is_some());
        assert!(stats.eviction_rate().is_some());
        assert!(stats.objects + stats.keys <= 16);
        assert!(stats.cached_path_bytes <= stats.memory_bound_bytes);
    }

    /// 缺陷回归：同时间戳覆盖后，残留的旧队列项不得把"刚覆盖的新条目"当旧条目
    /// 淘汰——应淘汰真正的最旧条目（obj2）。
    #[test]
    fn identical_timestamp_overwrite_keeps_fresh_entry_in_eviction_order() {
        let mut cache = FilePathCache::new(2, 600);
        cache.observe(Some(1), None, r"C:\Temp\A.txt", at(0));
        cache.observe(Some(2), None, r"C:\Temp\B.txt", at(0));
        // 同时间戳覆盖 obj1：新条目与旧队列项 observed_at 相同，只有 serial 能区分。
        cache.observe(Some(1), None, r"C:\Temp\C.txt", at(0));
        cache.observe(Some(3), None, r"C:\Temp\D.txt", at(1)); // 触发一次淘汰
        // 正确行为：淘汰最旧的 obj2；obj1 保留最新路径 C.txt。
        assert_eq!(cache.stats().evictions, 1);
        assert_eq!(
            cache.resolve(Some(1), None, at(1)).map(|r| r.path),
            Some(r"C:\Temp\C.txt".to_string()),
            "同时间戳覆盖的新条目不得被残留队列项误淘汰"
        );
        assert!(cache.resolve(Some(2), None, at(1)).is_none(), "应淘汰最旧的 obj2");
    }

    /// 标识缺失（object 与 key 均为 None）不计数、不写字节，与文档语义一致。
    #[test]
    fn observe_without_identifiers_is_not_counted() {
        let mut cache = FilePathCache::new(8, 600);
        cache.observe(None, None, r"C:\Temp\a.txt", at(0));
        let stats = cache.stats();
        assert_eq!(stats.insertions, 0);
        assert_eq!(stats.cached_path_bytes, 0);
        assert_eq!(stats.objects + stats.keys, 0);
    }

    /// 字节记账全路径闭环：插入（双槽）→ 覆盖 → 释放 → 过期，每一步精确对账。
    #[test]
    fn byte_accounting_closes_loop_across_insert_overwrite_release_and_expiry() {
        let mut cache = FilePathCache::new(8, 60);
        let p1 = r"C:\Temp\x"; // 10 字节
        cache.observe(Some(1), Some(9), p1, at(0));
        assert_eq!(cache.stats().cached_path_bytes, (p1.len() * 2) as u64, "object+key 双槽各计一次");

        // 覆盖 object 槽：扣旧（10）加新（12），key 槽不变。
        let p2 = r"C:\Temp\xyz"; // 12 字节
        cache.observe(Some(1), None, p2, at(1));
        assert_eq!(cache.stats().cached_path_bytes, (p1.len() + p2.len()) as u64);

        // Close 释放双槽：全部回收。
        cache.release(Some(1), Some(9));
        assert_eq!(cache.stats().cached_path_bytes, 0);
        assert_eq!(cache.stats().releases, 1);

        // TTL 过期回收：不漏计。
        cache.observe(Some(5), None, p1, at(10));
        assert_eq!(cache.stats().cached_path_bytes, p1.len() as u64);
        assert!(cache.resolve(Some(5), None, at(71)).is_none(), "TTL 过期");
        assert_eq!(cache.stats().cached_path_bytes, 0, "过期后字节必须归零");
        assert_eq!(cache.stats().expired, 1);
    }

    /// 缓存键 = 内核文件对象指针 + 文件键（FCB），不含 PID：不同"进程"（此处以
    /// 独立 object/key 标识模拟）互不串号；同一标识被复用时按"最后观测获胜"。
    #[test]
    fn cache_keys_are_pid_independent_last_observation_wins() {
        let mut cache = FilePathCache::new(8, 600);
        // 进程 A（对象 100/键 200）与进程 B（对象 300/键 400）天然隔离。
        cache.observe(Some(100), Some(200), r"C:\ProcA\a.txt", at(0));
        cache.observe(Some(300), Some(400), r"C:\ProcB\b.txt", at(0));
        assert_eq!(
            cache.resolve(Some(100), Some(200), at(1)).map(|r| r.path),
            Some(r"C:\ProcA\a.txt".to_string())
        );
        assert_eq!(
            cache.resolve(Some(300), Some(400), at(1)).map(|r| r.path),
            Some(r"C:\ProcB\b.txt".to_string())
        );
        // 内核复用同一对象指针/文件键（新进程 Create）：必须取新路径，不留旧进程路径。
        cache.release(Some(100), Some(200));
        cache.observe(Some(100), Some(200), r"C:\ProcC\c.txt", at(2));
        let resolved = cache.resolve(Some(100), Some(200), at(3)).unwrap();
        assert_eq!(resolved.path, r"C:\ProcC\c.txt");
        assert_ne!(resolved.path, r"C:\ProcA\a.txt");
    }
}
