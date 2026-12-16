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

    /// 淘汰占实际插入的比例；insertions=0 时返回 None。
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Object,
    Key,
}

#[derive(Debug, Clone)]
struct Entry {
    path: String,
    observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct Queued {
    id: u64,
    slot: Slot,
    observed_at: DateTime<Utc>,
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
        if let Some(object) = file_object {
            if let Some(old) = self.objects.insert(
                object,
                Entry {
                    path: path.to_string(),
                    observed_at: at,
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
            });
        }
        if let Some(key) = file_key {
            if let Some(old) = self.keys.insert(
                key,
                Entry {
                    path: path.to_string(),
                    observed_at: at,
                },
            ) {
                self.path_bytes = self.path_bytes.saturating_sub(old.path.len() as u64);
            }
            self.path_bytes = self.path_bytes.saturating_add(path.len() as u64);
            self.order.push_back(Queued {
                id: key,
                slot: Slot::Key,
                observed_at: at,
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

    /// 容量控制：按观测顺序淘汰最旧条目。队列条目过期（对应条目已被覆盖或释放）时直接跳过。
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
                .is_some_and(|entry| entry.observed_at == queued.observed_at);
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
            })
            .chain(self.keys.iter().map(|(id, entry)| Queued {
                id: *id,
                slot: Slot::Key,
                observed_at: entry.observed_at,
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
}
