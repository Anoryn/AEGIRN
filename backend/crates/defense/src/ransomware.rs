//! 反勒索保护：高频修改 / 批量重命名 / 熵变化检测、诱捕文件与版本化备份恢复。
//!
//! 设计目标：
//! - 单一弱信号不触发：写入频率、重命名、熵变化均须组合评分达到阈值；
//! - 对已知合法批量处理进程（压缩、备份、复制工具）降权，避免误杀；
//! - 备份采用内容寻址 + SHA-256 校验，恢复前复核完整性；
//! - 只承诺恢复「已备份且校验通过」的文件，不宣称可回滚所有加密后果。

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};


/// 香农熵（bit/byte，范围 0..=8）。空输入返回 0。
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for byte in data {
        counts[*byte as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let p = *count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// 计算文件前 `max_bytes` 的熵（限制读取量，避免大文件拖慢检测）。
pub fn file_entropy(path: &Path, max_bytes: u64) -> Result<f64, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    file.take(max_bytes).read_to_end(&mut data).map_err(|e| e.to_string())?;
    Ok(shannon_entropy(&data))
}

/// 文件操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    Create,
    Write,
    Rename,
    Delete,
}

/// 文件活动事件（由文件防护/ETW 或测试输入）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileActivity {
    pub timestamp: DateTime<Utc>,
    pub pid: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    pub path: String,
    pub op: FileOp,
    /// 写入后内容熵（0..=8）。
    pub entropy: Option<f64>,
    /// 写入前内容熵（若有基线）。
    pub previous_entropy: Option<f64>,
    pub bytes: u64,
}

/// 反勒索检测配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RansomConfig {
    pub window_secs: u64,
    /// 窗口内写入次数阈值。
    pub write_threshold: usize,
    /// 窗口内重命名次数阈值。
    pub rename_threshold: usize,
    /// 高熵写入次数阈值。
    pub high_entropy_count: usize,
    /// 高熵阈值（bit/byte）。
    pub high_entropy: f64,
    /// 熵增阈值（写入后 - 写入前）。
    pub entropy_delta: f64,
    /// 触发风险评分阈值。
    pub score_threshold: u32,
    /// 每进程窗口最大事件数。
    pub max_window_events: usize,
}

impl Default for RansomConfig {
    fn default() -> Self {
        Self {
            window_secs: 30,
            write_threshold: 20,
            rename_threshold: 10,
            high_entropy_count: 3,
            high_entropy: 7.5,
            entropy_delta: 1.2,
            score_threshold: 60,
            max_window_events: 2048,
        }
    }
}

/// 单条风险信号。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RansomSignal {
    pub kind: String,
    pub weight: u32,
    pub detail: String,
}

/// 反勒索判定结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RansomVerdict {
    pub malicious: bool,
    pub score: u8,
    pub signals: Vec<RansomSignal>,
    pub mitre_attack: Vec<String>,
    pub event_count: usize,
    /// 证据：最近涉及路径与时间。
    pub evidence_paths: Vec<String>,
    pub benign_mitigation: bool,
}

/// 已知合法批量处理进程（默认降权，不直接豁免诱捕文件命中）。
pub const DEFAULT_BENIGN_PROCESSES: &[&str] = &[
    "7z.exe",
    "7zg.exe",
    "winrar.exe",
    "rar.exe",
    "zip.exe",
    "explorer.exe",
    "robocopy.exe",
    "xcopy.exe",
    "backup.exe",
    "dropbox.exe",
    "onedrive.exe",
    "googledrivefs.exe",
    "baidunetdisk.exe",
    "weiyun.exe",
    "acronisagent.exe",
];

/// 反勒索状态机检测器。
#[derive(Debug, Clone)]
pub struct RansomDetector {
    config: RansomConfig,
    windows: HashMap<u32, VecDeque<FileActivity>>,
    benign_processes: HashSet<String>,
    canary_paths: HashSet<String>,
}

impl Default for RansomDetector {
    fn default() -> Self {
        Self::new(RansomConfig::default())
    }
}

impl RansomDetector {
    pub fn new(config: RansomConfig) -> Self {
        Self {
            config,
            windows: HashMap::new(),
            benign_processes: DEFAULT_BENIGN_PROCESSES
                .iter()
                .map(|name| name.to_ascii_lowercase())
                .collect(),
            canary_paths: HashSet::new(),
        }
    }

    pub fn config(&self) -> &RansomConfig {
        &self.config
    }

    /// 注册诱捕文件路径（规范化小写）。
    pub fn register_canary(&mut self, path: impl Into<String>) {
        self.canary_paths.insert(path.into().replace('/', "\\").to_ascii_lowercase());
    }

    pub fn set_benign_processes(&mut self, names: impl IntoIterator<Item = String>) {
        self.benign_processes = names
            .into_iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
    }

    /// 评估一条文件活动。仅在多信号综合评分达到阈值时返回 `malicious = true`。
    pub fn observe(&mut self, activity: FileActivity) -> RansomVerdict {
        let now = activity.timestamp;
        let window = self.windows.entry(activity.pid).or_default();
        window.push_back(activity.clone());
        let cutoff = now - chrono::Duration::seconds(self.config.window_secs as i64);
        while window.front().is_some_and(|a| a.timestamp < cutoff) {
            window.pop_front();
        }
        while window.len() > self.config.max_window_events {
            window.pop_front();
        }
        let events: Vec<&FileActivity> = window.iter().collect();

        let process_lower = activity.process_name.to_ascii_lowercase();
        let benign = self.benign_processes.contains(&process_lower)
            || activity
                .process_path
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().contains("\\windows\\system32\\"));

        // 按「不同文件路径」计数而非原始事件次数：合法应用常反复重写/重命名同一文件
        // （如配置/租约文件的原子替换：tmp 创建 + 目标重命名），按事件次数会误判为批量加密；
        // 勒索加密的本质是短时间覆盖大量不同文件。
        let write_paths: HashSet<&str> = events
            .iter()
            .filter(|a| matches!(a.op, FileOp::Write | FileOp::Create))
            .map(|a| a.path.as_str())
            .collect();
        let rename_paths: HashSet<&str> = events
            .iter()
            .filter(|a| a.op == FileOp::Rename)
            .map(|a| a.path.as_str())
            .collect();
        let high_entropy_paths: HashSet<&str> = events
            .iter()
            .filter(|a| matches!(a.op, FileOp::Write | FileOp::Create))
            .filter(|a| a.entropy.is_some_and(|e| e >= self.config.high_entropy))
            .map(|a| a.path.as_str())
            .collect();
        let entropy_jump_paths: HashSet<&str> = events
            .iter()
            .filter(|a| matches!(a.op, FileOp::Write | FileOp::Create))
            .filter(|a| {
                a.entropy.zip(a.previous_entropy).is_some_and(|(after, before)| {
                    after >= self.config.high_entropy && after - before >= self.config.entropy_delta
                })
            })
            .map(|a| a.path.as_str())
            .collect();
        let write_count = write_paths.len();
        let rename_count = rename_paths.len();
        let high_entropy_count = high_entropy_paths.len();
        let entropy_jumps = entropy_jump_paths.len();
        let renamed_to_suspicious_ext = events
            .iter()
            .filter(|a| a.op == FileOp::Rename)
            .any(|a| {
                let lower = a.path.to_ascii_lowercase();
                [".locked", ".encrypted", ".crypt", ".lock", ".enc", ".zepto", ".cerber"]
                    .iter()
                    .any(|ext| lower.ends_with(ext))
            });
        let touched_canary = self.canary_paths.contains(&activity.path.replace('/', "\\").to_ascii_lowercase())
            || events.iter().any(|a| {
                self.canary_paths.contains(&a.path.replace('/', "\\").to_ascii_lowercase())
            });

        let mut signals = Vec::new();
        if write_count >= self.config.write_threshold {
            signals.push(RansomSignal {
                kind: "high_frequency_write".into(),
                weight: 30,
                detail: format!(
                    "{} distinct files written within {}s",
                    write_count, self.config.window_secs
                ),
            });
        }
        if rename_count >= self.config.rename_threshold {
            signals.push(RansomSignal {
                kind: "mass_rename".into(),
                weight: 35,
                detail: format!(
                    "{} distinct files renamed within {}s",
                    rename_count, self.config.window_secs
                ),
            });
        }
        if high_entropy_count >= self.config.high_entropy_count || entropy_jumps > 0 {
            signals.push(RansomSignal {
                kind: "entropy_change".into(),
                weight: 30,
                detail: format!(
                    "{} high-entropy writes, {} entropy jumps >= {:.1}",
                    high_entropy_count, entropy_jumps, self.config.entropy_delta
                ),
            });
        }
        if renamed_to_suspicious_ext {
            signals.push(RansomSignal {
                kind: "ransom_extension".into(),
                weight: 20,
                detail: "file renamed to ransomware-like extension".into(),
            });
        }
        if touched_canary {
            signals.push(RansomSignal {
                kind: "canary_touched".into(),
                weight: 70,
                detail: "canary file modified or renamed".into(),
            });
        }

        let raw_score: u32 = signals.iter().map(|s| s.weight).sum();
        // 合法批量处理工具降权 50%（诱捕文件命中不降权）。
        let has_canary = signals.iter().any(|s| s.kind == "canary_touched");
        let score = if benign && !has_canary {
            raw_score / 2
        } else {
            raw_score
        };
        // 至少 2 类独立行为信号，且必须有内容/扩展名类佐证（熵变化、勒索扩展名或诱捕文件命中）
        // 才可能判定恶意：合法应用（浏览器/编辑器/同步工具）的原子写入常表现为
        // 「高频写临时文件 + 批量重命名到目标路径」的纯元数据模式（高频写+批量重命名），
        // 若仅凭这两类元数据信号即可定罪，会对正常应用产生系统性误报。
        let independent = signals.iter().filter(|s| s.kind != "ransom_extension").count();
        let has_content_or_extension_signal = signals
            .iter()
            .any(|s| s.kind == "entropy_change" || s.kind == "ransom_extension");
        let malicious = (has_canary
            || (independent >= 2 && !benign && has_content_or_extension_signal))
            && score >= self.config.score_threshold;

        let evidence_paths: Vec<String> = events
            .iter()
            .rev()
            .take(10)
            .map(|a| a.path.clone())
            .collect();

        RansomVerdict {
            malicious,
            score: score.min(100) as u8,
            mitre_attack: if malicious {
                vec!["T1486".to_string(), "T1490".to_string()]
            } else {
                Vec::new()
            },
            event_count: events.len(),
            signals,
            evidence_paths,
            benign_mitigation: benign,
        }
    }

    /// 清理空闲进程窗口（周期调用避免长时间运行内存增长）。
    pub fn prune(&mut self, now: DateTime<Utc>) {
        let cutoff = now - chrono::Duration::seconds(self.config.window_secs as i64);
        self.windows.retain(|_, window| {
            while window.front().is_some_and(|a| a.timestamp < cutoff) {
                window.pop_front();
            }
            !window.is_empty()
        });
    }
}

/// 诱捕文件管理器：在受保护目录创建随机内容诱饵并校验完整性。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryFile {
    pub path: String,
    pub sha256: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryAlert {
    pub path: String,
    pub kind: String,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
}

/// 诱捕文件集合。
#[derive(Debug, Clone, Default)]
pub struct CanaryManager {
    canaries: Vec<CanaryFile>,
}

impl CanaryManager {
    pub fn canaries(&self) -> &[CanaryFile] {
        &self.canaries
    }

    /// 在指定目录创建诱捕文件（已存在时不覆盖）。
    pub fn create_in_dir(&mut self, dir: &Path, count: usize) -> Result<Vec<CanaryFile>, String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let mut created = Vec::new();
        for index in 0..count {
            let path = dir.join(format!("_AEGIRN_CANARY_{index:02}.docx"));
            if path.exists() {
                if let Ok(sha256) = sha256_file(&path) {
                    let entry = CanaryFile {
                        path: path.to_string_lossy().to_string(),
                        sha256,
                        created_at: Utc::now(),
                    };
                    self.canaries.push(entry.clone());
                    created.push(entry);
                }
                continue;
            }
            let token = format!("AEGIRN-CANARY-{}-{index}-{}", Utc::now().timestamp_nanos_opt().unwrap_or(0), uuid_like());
            let content = token.as_bytes();
            std::fs::write(&path, content).map_err(|e| e.to_string())?;
            let entry = CanaryFile {
                path: path.to_string_lossy().to_string(),
                sha256: crate::identity::sha256_bytes(content),
                created_at: Utc::now(),
            };
            self.canaries.push(entry.clone());
            created.push(entry);
        }
        Ok(created)
    }

    /// 校验全部诱捕文件；缺失或内容变化均产生告警。
    pub fn check(&self) -> Vec<CanaryAlert> {
        let mut alerts = Vec::new();
        for canary in &self.canaries {
            let path = Path::new(&canary.path);
            match sha256_file(path) {
                Ok(actual) if actual == canary.sha256 => {}
                Ok(actual) => alerts.push(CanaryAlert {
                    path: canary.path.clone(),
                    kind: "modified".to_string(),
                    expected_sha256: canary.sha256.clone(),
                    actual_sha256: Some(actual),
                }),
                Err(_) => alerts.push(CanaryAlert {
                    path: canary.path.clone(),
                    kind: "missing_or_unreadable".to_string(),
                    expected_sha256: canary.sha256.clone(),
                    actual_sha256: None,
                }),
            }
        }
        alerts
    }
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:x}")
}

fn sha256_file(path: &Path) -> Result<String, String> {
    crate::identity::sha256_file(path).map_err(|e| e.to_string())
}

/// 备份记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRecord {
    pub id: String,
    pub original_path: String,
    pub backup_path: String,
    pub sha256: String,
    pub file_size: u64,
    pub created_at: DateTime<Utc>,
    pub trigger_event: Option<String>,
}

/// 版本化备份存储：内容寻址 + 元数据 + 恢复完整性校验。
#[derive(Debug, Clone)]
pub struct BackupStore {
    root: PathBuf,
    max_versions_per_file: usize,
    max_file_bytes: u64,
}

impl BackupStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            max_versions_per_file: 5,
            max_file_bytes: 64 * 1024 * 1024,
        }
    }

    pub fn with_limits(mut self, max_versions_per_file: usize, max_file_bytes: u64) -> Self {
        self.max_versions_per_file = max_versions_per_file.max(1);
        self.max_file_bytes = max_file_bytes;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn dir_for(&self, original: &Path) -> PathBuf {
        let normalized = original.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        let hash = crate::identity::sha256_bytes(normalized.as_bytes());
        self.root.join(&hash[..16])
    }

    /// 备份文件。目标已存在相同内容时直接复用（幂等）。
    pub fn backup_file(&self, path: &Path, trigger_event: Option<&str>) -> Result<BackupRecord, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("stat failed: {e}"))?;
        if !meta.is_file() {
            return Err("backup target is not a regular file".to_string());
        }
        if meta.len() > self.max_file_bytes {
            return Err(format!("file exceeds backup limit of {} bytes", self.max_file_bytes));
        }
        let sha256 = sha256_file(path)?;
        let dir = self.dir_for(path);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let backup_path = dir.join(format!("{}-{}.bak", Utc::now().timestamp_millis(), &sha256[..12]));
        let record = BackupRecord {
            id: uuid_like() + &sha256[..8],
            original_path: path.to_string_lossy().to_string(),
            backup_path: backup_path.to_string_lossy().to_string(),
            sha256,
            file_size: meta.len(),
            created_at: Utc::now(),
            trigger_event: trigger_event.map(|s| s.to_string()),
        };
        if !backup_path.exists() {
            std::fs::copy(path, &backup_path).map_err(|e| format!("backup copy failed: {e}"))?;
        }
        // 复核备份内容一致性，失败则清理。
        if sha256_file(&backup_path).ok().as_deref() != Some(record.sha256.as_str()) {
            let _ = std::fs::remove_file(&backup_path);
            return Err("backup verification failed".to_string());
        }
        self.write_meta(&record)?;
        self.prune(&record.original_path);
        Ok(record)
    }

    fn meta_path(backup_path: &Path) -> PathBuf {
        backup_path.with_extension("bak.json")
    }

    fn write_meta(&self, record: &BackupRecord) -> Result<(), String> {
        let meta_path = Self::meta_path(Path::new(&record.backup_path));
        let body = serde_json::to_string_pretty(record).map_err(|e| e.to_string())?;
        std::fs::write(meta_path, body).map_err(|e| e.to_string())
    }

    /// 列出某个原路径的全部可用备份（新→旧）。
    pub fn list_versions(&self, original: &Path) -> Vec<BackupRecord> {
        let dir = self.dir_for(original);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut records: Vec<BackupRecord> = entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
            .filter_map(|text| serde_json::from_str::<BackupRecord>(&text).ok())
            .filter(|record| record.original_path.eq_ignore_ascii_case(&original.to_string_lossy()))
            .collect();
        records.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        records
    }

    /// 恢复备份：先校验备份文件 SHA-256，再写入目标并复核；可选保留被覆盖文件的备份。
    pub fn restore(&self, record: &BackupRecord) -> Result<(), String> {
        let backup = Path::new(&record.backup_path);
        let actual = sha256_file(backup)?;
        if actual != record.sha256 {
            return Err("backup file integrity check failed; restore aborted".to_string());
        }
        let target = Path::new(&record.original_path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        // 目标已存在且内容不同于备份时，先做一次保护性备份，避免覆盖未保存内容。
        if target.exists() {
            let current = sha256_file(target).ok();
            if current.as_deref() != Some(record.sha256.as_str()) {
                let _ = self.backup_file(target, Some("pre-restore"));
            }
        }
        let writing = target.with_extension(format!("aegirn-restore-{}", uuid_like()));
        std::fs::copy(backup, &writing).map_err(|e| format!("restore copy failed: {e}"))?;
        if sha256_file(&writing).ok().as_deref() != Some(record.sha256.as_str()) {
            let _ = std::fs::remove_file(&writing);
            return Err("restored file hash mismatch".to_string());
        }
        std::fs::rename(&writing, target).map_err(|e| {
            let _ = std::fs::remove_file(&writing);
            format!("restore replace failed: {e}")
        })?;
        Ok(())
    }

    fn prune(&self, original_path: &str) {
        let path = Path::new(original_path);
        let records = self.list_versions(path);
        for record in records.into_iter().skip(self.max_versions_per_file) {
            let _ = std::fs::remove_file(&record.backup_path);
            let _ = std::fs::remove_file(Self::meta_path(Path::new(&record.backup_path)));
        }
    }

    /// 恢复系统/模块自身的全部备份（用于更新回滚场景不适用，仅文件级恢复）。
    pub fn verify_all(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return problems;
        };
        for dir in entries.flatten() {
            let Ok(metas) = std::fs::read_dir(dir.path()) else { continue };
            for meta in metas.flatten() {
                if meta.path().extension().is_none_or(|ext| ext != "json") {
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(meta.path()) else {
                    problems.push(format!("unreadable metadata: {}", meta.path().display()));
                    continue;
                };
                match serde_json::from_str::<BackupRecord>(&text) {
                    Ok(record) => {
                        if sha256_file(Path::new(&record.backup_path)).ok().as_deref()
                            != Some(record.sha256.as_str())
                        {
                            problems.push(format!("corrupt backup: {}", record.backup_path));
                        }
                    }
                    Err(_) => problems.push(format!("invalid metadata: {}", meta.path().display())),
                }
            }
        }
        problems
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_activity(ts: DateTime<Utc>, pid: u32, name: &str, path: &str, entropy: Option<f64>) -> FileActivity {
        FileActivity {
            timestamp: ts,
            pid,
            process_name: name.to_string(),
            process_path: Some(format!(r"C:\Users\Public\{name}")),
            path: path.to_string(),
            op: FileOp::Write,
            entropy,
            previous_entropy: Some(3.0),
            bytes: 4096,
        }
    }

    #[test]
    fn entropy_of_known_data() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert!((shannon_entropy(&[0u8; 1000]) - 0.0).abs() < 1e-9);
        let alternating: Vec<u8> = (0..1000).map(|i| (i % 2) as u8).collect();
        assert!((shannon_entropy(&alternating) - 1.0).abs() < 1e-9);
        let all_bytes: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&all_bytes) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn single_weak_signal_is_not_malicious() {
        let mut detector = RansomDetector::default();
        let now = Utc::now();
        let mut last = None;
        // 仅高频写入（低熵，无重命名、无熵变化）：不应判定勒索。
        for i in 0..25 {
            let verdict = detector.observe(write_activity(
                now + chrono::Duration::milliseconds(i * 100),
                10,
                "editor.exe",
                &format!(r"C:\docs\file{i}.txt"),
                Some(3.5),
            ));
            last = Some(verdict);
        }
        let verdict = last.unwrap();
        assert!(!verdict.malicious, "write burst alone must not convict: {verdict:?}");
        assert!(verdict.score < 60);
    }

    #[test]
    fn combined_signals_trigger_ransomware_verdict() {
        let mut detector = RansomDetector::default();
        let now = Utc::now();
        let mut verdict = None;
        for i in 0..20 {
            let mut ev = write_activity(
                now + chrono::Duration::milliseconds(i * 100),
                20,
                "encryptor.exe",
                &format!(r"C:\docs\file{i}.docx"),
                Some(7.95),
            );
            ev.entropy = Some(7.95);
            verdict = Some(detector.observe(ev));
        }
        let verdict = verdict.unwrap();
        assert!(verdict.malicious, "combined signals should trigger: {verdict:?}");
        assert!(verdict.score >= 60);
        assert_eq!(verdict.mitre_attack, vec!["T1486", "T1490"]);
    }

    #[test]
    fn repeated_same_file_rewrites_and_renames_do_not_trigger() {
        // 模拟合法应用（如 WorkBuddy 轮询租约/配置文件的原子替换）：
        // 30s 内对同一小批路径反复 create + rename（共 25 次写、25 次重命名），
        // 但不同文件路径数远低于阈值，不得判定为勒索。
        let mut detector = RansomDetector::default();
        let now = Utc::now();
        let paths = [
            r"C:\Users\Public\polling-lease.json",
            r"C:\Users\Public\conversation.json",
            r"C:\Users\Public\failover.json",
        ];
        let mut last = None;
        for i in 0..25 {
            let path = paths[i % paths.len()];
            let mut create = write_activity(
                now + chrono::Duration::milliseconds((i * 200) as i64),
                50,
                "app.exe",
                &format!("{path}.tmp"),
                Some(7.9),
            );
            create.op = FileOp::Create;
            last = Some(detector.observe(create));
            let mut rename = write_activity(
                now + chrono::Duration::milliseconds((i * 200 + 50) as i64),
                50,
                "app.exe",
                path,
                None,
            );
            rename.op = FileOp::Rename;
            last = Some(detector.observe(rename));
        }
        let verdict = last.unwrap();
        assert!(
            !verdict.malicious,
            "same-file repeated rewrites/renames must not be convicted: {verdict:?}"
        );
        assert!(
            verdict.signals.iter().all(|s| s.kind != "high_frequency_write" && s.kind != "mass_rename"),
            "distinct-file thresholds must not fire: {verdict:?}"
        );
    }

    #[test]
    fn metadata_only_atomic_save_pattern_does_not_convict() {
        // 模拟真实合法应用（如 WorkBuddy/浏览器）的原子保存：30s 内对大量不同目标
        // 路径创建 .tmp 并重命名为正式文件（纯元数据信号，内容为低熵文本）。
        let mut detector = RansomDetector::default();
        let now = Utc::now();
        let mut last = None;
        for i in 0..30 {
            let tmp = format!(r"C:\Users\Public\state\file{i}.json.tmp");
            let target = format!(r"C:\Users\Public\state\file{i}.json");
            let mut create = write_activity(
                now + chrono::Duration::milliseconds((i * 300) as i64),
                60,
                "app.exe",
                &tmp,
                Some(3.2),
            );
            create.op = FileOp::Create;
            last = Some(detector.observe(create));
            if i < 25 {
                let mut rename = write_activity(
                    now + chrono::Duration::milliseconds((i * 300 + 50) as i64),
                    60,
                    "app.exe",
                    &target,
                    None,
                );
                rename.op = FileOp::Rename;
                last = Some(detector.observe(rename));
            }
        }
        let verdict = last.unwrap();
        assert!(
            verdict.signals.iter().any(|s| s.kind == "high_frequency_write")
                && verdict.signals.iter().any(|s| s.kind == "mass_rename"),
            "pattern should produce metadata signals: {verdict:?}"
        );
        assert!(
            !verdict.malicious,
            "metadata-only write+rename pattern must not convict without content/extension corroboration: {verdict:?}"
        );
    }

    #[test]
    fn benign_compressor_is_mitigated() {
        let mut detector = RansomDetector::default();
        let now = Utc::now();
        let mut last = None;
        for i in 0..30 {
            let mut ev = write_activity(
                now + chrono::Duration::milliseconds(i * 50),
                30,
                "7z.exe",
                &format!(r"C:\docs\archive{i}.7z"),
                Some(7.9),
            );
            ev.process_path = Some(r"C:\Program Files\7-Zip\7z.exe".into());
            last = Some(detector.observe(ev));
        }
        let verdict = last.unwrap();
        assert!(verdict.benign_mitigation);
        assert!(!verdict.malicious, "benign compressor must not be convicted: {verdict:?}");
    }

    #[test]
    fn canary_touch_triggers_even_for_non_benign() {
        let mut detector = RansomDetector::default();
        detector.register_canary(r"C:\docs\_AEGIRN_CANARY_00.docx");
        let mut ev = write_activity(Utc::now(), 40, "evil.exe", r"C:\docs\_AEGIRN_CANARY_00.docx", Some(7.9));
        ev.op = FileOp::Rename;
        let verdict = detector.observe(ev);
        assert!(verdict.malicious);
        assert!(verdict.signals.iter().any(|s| s.kind == "canary_touched"));
    }

    #[test]
    fn canary_manager_detects_modification_and_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = CanaryManager::default();
        let created = manager.create_in_dir(dir.path(), 2).unwrap();
        assert_eq!(created.len(), 2);
        assert!(manager.check().is_empty());
        std::fs::write(&created[0].path, b"tampered").unwrap();
        std::fs::remove_file(&created[1].path).unwrap();
        let alerts = manager.check();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].kind, "modified");
        assert_eq!(alerts[1].kind, "missing_or_unreadable");
    }

    #[test]
    fn backup_restore_verifies_integrity_and_keeps_versions() {
        let dir = tempfile::tempdir().unwrap();
        let store = BackupStore::new(dir.path().join("backups")).with_limits(2, 1_000_000);
        let file = dir.path().join("doc.txt");
        std::fs::write(&file, b"original content").unwrap();
        let record = store.backup_file(&file, Some("evt-1")).unwrap();
        assert_eq!(record.sha256, crate::identity::sha256_bytes(b"original content"));
        assert_eq!(store.list_versions(&file).len(), 1);

        std::fs::write(&file, b"ransom encrypted").unwrap();
        store.restore(&record).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"original content");

        // 备份文件被篡改后必须拒绝恢复。
        std::fs::write(&record.backup_path, b"corrupted").unwrap();
        assert!(store.restore(&record).is_err());
        assert!(!store.verify_all().is_empty());
    }

    #[test]
    fn backup_prunes_old_versions() {
        let dir = tempfile::tempdir().unwrap();
        let store = BackupStore::new(dir.path().join("backups")).with_limits(2, 1_000_000);
        let file = dir.path().join("doc.txt");
        for i in 0..4 {
            std::fs::write(&file, format!("version {i}")).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
            store.backup_file(&file, None).unwrap();
        }
        assert_eq!(store.list_versions(&file).len(), 2);
    }
}
