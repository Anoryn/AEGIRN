//! 按需病毒扫描引擎：单文件 / 目录 / 快速 / 全盘 / 自定义扫描。
//!
//! 每个文件结合真实文件身份、Authenticode 签名、信誉名单、IOC 情报与 YARA 规则
//! 得出分类结果；支持取消、进度查询、文件数/字节上限与报告导出。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use walkdir::WalkDir;

use crate::identity::{identify_file, FileIdentity};
use crate::intel::IntelStore;
use crate::model::Severity;
use crate::reputation::{ReputationStore, Verdict};
use crate::yara::{YaraEngine, YaraMatch};

/// 扫描类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    File,
    Directory,
    Quick,
    Full,
    Custom,
}

impl ScanKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Quick => "quick",
            Self::Full => "full",
            Self::Custom => "custom",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "file" => Some(Self::File),
            "directory" | "folder" => Some(Self::Directory),
            "quick" => Some(Self::Quick),
            "full" => Some(Self::Full),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

/// 文件分类结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanVerdict {
    Malicious,
    Suspicious,
    Clean,
    Error,
    Skipped,
}

impl ScanVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malicious => "malicious",
            Self::Suspicious => "suspicious",
            Self::Clean => "clean",
            Self::Error => "error",
            Self::Skipped => "skipped",
        }
    }
}

/// 单个文件的扫描结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanFinding {
    pub file_path: String,
    pub sha256: String,
    pub verdict: ScanVerdict,
    pub rule_id: Option<String>,
    pub severity: Option<Severity>,
    pub detail: serde_json::Value,
}

/// 扫描报告汇总。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub task_id: String,
    pub kind: ScanKind,
    pub target: String,
    /// completed | cancelled | failed
    pub status: String,
    pub total_files: u64,
    pub scanned_files: u64,
    pub threat_count: u64,
    pub bytes_scanned: u64,
    pub cancelled: bool,
    pub findings: Vec<ScanFinding>,
    pub errors: Vec<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_ms: u64,
}

impl ScanSummary {
    /// 导出为格式化 JSON 报告。
    pub fn to_report_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }
}

/// 扫描进度快照（来自真实原子计数）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub total_files: u64,
    pub scanned_files: u64,
    pub threat_count: u64,
    pub bytes_scanned: u64,
    pub current_path: Option<String>,
    pub cancelled: bool,
}

/// 扫描控制句柄：取消标志与进度计数。
#[derive(Debug, Clone, Default)]
pub struct ScanControl {
    cancel: Arc<AtomicBool>,
    total: Arc<AtomicU64>,
    scanned: Arc<AtomicU64>,
    threats: Arc<AtomicU64>,
    bytes: Arc<AtomicU64>,
    current: Arc<Mutex<Option<String>>>,
}

impl ScanControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    pub fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::SeqCst);
    }

    pub fn progress(&self) -> ScanProgress {
        ScanProgress {
            total_files: self.total.load(Ordering::SeqCst),
            scanned_files: self.scanned.load(Ordering::SeqCst),
            threat_count: self.threats.load(Ordering::SeqCst),
            bytes_scanned: self.bytes.load(Ordering::SeqCst),
            current_path: self.current.lock().ok().and_then(|g| g.clone()),
            cancelled: self.is_cancelled(),
        }
    }

    fn set_current(&self, path: &Path) {
        if let Ok(mut guard) = self.current.lock() {
            *guard = Some(path.to_string_lossy().to_string());
        }
    }

    fn record(&self, bytes: u64, malicious: bool) {
        self.scanned.fetch_add(1, Ordering::SeqCst);
        self.bytes.fetch_add(bytes, Ordering::SeqCst);
        if malicious {
            self.threats.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// 扫描选项（均有界默认值）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub max_files: u64,
    /// 单文件最大分析字节数，超出则跳过（避免扫描超大镜像拖垮服务）。
    pub max_file_bytes: u64,
    pub follow_links: bool,
    /// 可信白名单文件跳过 YARA 与深度检测。
    pub skip_trusted: bool,
    /// 最多保留的问题项（Malicious/Suspicious/Error）。
    pub max_findings: usize,
    pub roots: Vec<String>,
    pub extensions: Vec<String>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_files: 100_000,
            max_file_bytes: 128 * 1024 * 1024,
            follow_links: false,
            skip_trusted: true,
            max_findings: 5_000,
            roots: Vec::new(),
            extensions: Vec::new(),
        }
    }
}

/// 共享检测依赖。
#[derive(Clone)]
pub struct ScanEngine {
    pub yara: Arc<Mutex<YaraEngine>>,
    pub reputation: Arc<RwLock<ReputationStore>>,
    pub intel: Arc<RwLock<IntelStore>>,
}

impl ScanEngine {
    pub fn new(
        yara: Arc<Mutex<YaraEngine>>,
        reputation: Arc<RwLock<ReputationStore>>,
        intel: Arc<RwLock<IntelStore>>,
    ) -> Self {
        Self { yara, reputation, intel }
    }

    /// 扫描单个文件（实时防护与按需扫描共用）。
    pub fn scan_file_path(&self, path: &Path) -> ScanFinding {
        let path_text = path.to_string_lossy().to_string();
        let identity = match identify_file(path) {
            Ok(identity) => identity,
            Err(error) => {
                return ScanFinding {
                    file_path: path_text,
                    sha256: String::new(),
                    verdict: ScanVerdict::Error,
                    rule_id: None,
                    severity: None,
                    detail: json!({ "error": error.to_string() }),
                };
            }
        };
        self.evaluate_identity(identity)
    }

    /// 基于已采集身份执行信誉 / 情报 / YARA 联合判定。
    pub fn evaluate_identity(&self, identity: FileIdentity) -> ScanFinding {
        let reputation_store = self
            .reputation
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reputation = reputation_store.evaluate(&identity);
        let intel_match = self
            .intel
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .lookup_hash(&identity.sha256)
            .cloned();

        let mut yara_matches: Vec<YaraMatch> = Vec::new();
        let mut yara_error: Option<String> = None;
        let skip_trusted = reputation.level == Verdict::Trusted;
        if !skip_trusted {
            let mut yara = self
                .yara
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match yara.scan_file(Path::new(&identity.path)) {
                Ok(matches) => {
                    yara_matches = matches
                        .into_iter()
                        .filter(|m| !reputation_store.is_yara_excluded(&m.rule_id, &identity.path))
                        .collect();
                }
                Err(error) => yara_error = Some(error),
            }
        }

        let (verdict, rule_id, severity) = if reputation.level == Verdict::Malicious {
            (
                ScanVerdict::Malicious,
                Some("reputation.malicious".to_string()),
                Some(Severity::Critical),
            )
        } else if let Some(ioc) = &intel_match {
            (
                ScanVerdict::Malicious,
                Some(format!("intel.{}", ioc.kind.as_str())),
                Some(ioc.severity),
            )
        } else if !yara_matches.is_empty() {
            let top = yara_matches
                .iter()
                .max_by_key(|m| m.severity)
                .expect("non-empty matches");
            (
                ScanVerdict::Malicious,
                Some(top.rule_id.clone()),
                Some(top.severity),
            )
        } else if reputation.level == Verdict::Suspicious {
            (
                ScanVerdict::Suspicious,
                Some("reputation.suspicious".to_string()),
                Some(Severity::Medium),
            )
        } else {
            (ScanVerdict::Clean, None, None)
        };

        ScanFinding {
            file_path: identity.path.clone(),
            sha256: identity.sha256.clone(),
            verdict,
            rule_id,
            severity,
            detail: json!({
                "identity": identity,
                "reputation": reputation,
                "intel": intel_match,
                "yara_matches": yara_matches,
                "yara_error": yara_error,
                "signature": identity.signature,
                "pe": identity.pe,
                "size": identity.size,
                "trusted_skip": skip_trusted,
            }),
        }
    }

    /// 执行扫描任务。同步阻塞（由调用方放入阻塞线程），支持取消与实时进度。
    pub fn scan_task(
        &self,
        task_id: &str,
        kind: ScanKind,
        target: &str,
        options: &ScanOptions,
        control: &ScanControl,
    ) -> ScanSummary {
        let started_at = Utc::now();
        let timer = Instant::now();
        let mut summary = ScanSummary {
            task_id: task_id.to_string(),
            kind,
            target: target.to_string(),
            status: "completed".to_string(),
            total_files: 0,
            scanned_files: 0,
            threat_count: 0,
            bytes_scanned: 0,
            cancelled: false,
            findings: Vec::new(),
            errors: Vec::new(),
            started_at,
            finished_at: started_at,
            duration_ms: 0,
        };

        if control.is_cancelled() {
            summary.cancelled = true;
            summary.status = "cancelled".to_string();
            summary.finished_at = Utc::now();
            summary.duration_ms = timer.elapsed().as_millis() as u64;
            return summary;
        }

        let roots = match resolve_roots(kind, target, options) {
            Ok(roots) => roots,
            Err(error) => {
                summary.status = "failed".to_string();
                summary.errors.push(error);
                summary.finished_at = Utc::now();
                summary.duration_ms = timer.elapsed().as_millis() as u64;
                return summary;
            }
        };

        // 第一阶段：枚举目标文件，得到真实 total（受 max_files 限制）。
        let files = self.enumerate_files(&roots, options, control, &mut summary.errors);
        let total = files.len() as u64;
        let truncated = total >= options.max_files;
        control.set_total(total);

        for path in files {
            if control.is_cancelled() {
                summary.cancelled = true;
                summary.status = "cancelled".to_string();
                break;
            }
            let Some(file_path) = path else { continue };
            control.set_current(&file_path);
            match std::fs::metadata(&file_path) {
                Ok(meta) => {
                    if !meta.is_file() {
                        continue;
                    }
                    if meta.len() > options.max_file_bytes {
                        control.record(0, false);
                        push_finding(
                            &mut summary,
                            options,
                            ScanFinding {
                                file_path: file_path.to_string_lossy().to_string(),
                                sha256: String::new(),
                                verdict: ScanVerdict::Skipped,
                                rule_id: None,
                                severity: None,
                                detail: json!({ "reason": "file exceeds max_file_bytes", "size": meta.len() }),
                            },
                        );
                        continue;
                    }
                    let finding = self.scan_file_path(&file_path);
                    control.record(meta.len(), matches!(finding.verdict, ScanVerdict::Malicious));
                    if finding.verdict != ScanVerdict::Clean {
                        push_finding(&mut summary, options, finding);
                    }
                }
                Err(error) => {
                    control.record(0, false);
                    if summary.errors.len() < 200 {
                        summary.errors.push(format!("{}: {error}", file_path.display()));
                    }
                }
            }
        }

        let progress = control.progress();
        summary.total_files = progress.total_files;
        summary.scanned_files = progress.scanned_files;
        summary.threat_count = progress.threat_count;
        summary.bytes_scanned = progress.bytes_scanned;
        if truncated && summary.errors.len() < 200 {
            summary
                .errors
                .push(format!("file enumeration capped at {} entries", options.max_files));
        }
        summary.finished_at = Utc::now();
        summary.duration_ms = timer.elapsed().as_millis() as u64;
        summary
    }

    fn enumerate_files(
        &self,
        roots: &[PathBuf],
        options: &ScanOptions,
        control: &ScanControl,
        errors: &mut Vec<String>,
    ) -> Vec<Option<PathBuf>> {
        let mut files: Vec<Option<PathBuf>> = Vec::new();
        for root in roots {
            if files.len() as u64 >= options.max_files || control.is_cancelled() {
                break;
            }
            if root.is_file() {
                files.push(Some(root.clone()));
                continue;
            }
            if !root.exists() {
                if errors.len() < 200 {
                    errors.push(format!("scan root does not exist: {}", root.display()));
                }
                continue;
            }
            let walker = WalkDir::new(root)
                .follow_links(options.follow_links)
                .into_iter()
                .filter_entry(|entry| entry.depth() == 0 || !is_skipped_dir(entry.path()));
            for entry in walker {
                if files.len() as u64 >= options.max_files || control.is_cancelled() {
                    // 超出上限时保留 None 填充，使总数反映真实截断。
                    if files.len() as u64 >= options.max_files {
                        files.push(None);
                    }
                    break;
                }
                match entry {
                    Ok(entry) if entry.file_type().is_file() => {
                        let path = entry.into_path();
                        if !options.extensions.is_empty() {
                            let ext = path
                                .extension()
                                .and_then(|e| e.to_str())
                                .map(|e| e.to_ascii_lowercase());
                            let wanted = options
                                .extensions
                                .iter()
                                .any(|e| Some(e.trim_start_matches('.').to_ascii_lowercase()) == ext);
                            if !wanted {
                                continue;
                            }
                        }
                        files.push(Some(path));
                    }
                    Ok(_) => {}
                    Err(error) => {
                        if errors.len() < 200 {
                            errors.push(error.to_string());
                        }
                    }
                }
            }
        }
        files
    }
}

fn push_finding(summary: &mut ScanSummary, options: &ScanOptions, finding: ScanFinding) {
    if summary.findings.len() < options.max_findings {
        summary.findings.push(finding);
    }
}

/// 跳过系统伪文件系统与回收站等目录，避免无效遍历与权限噪声。
pub fn is_skipped_dir(path: &Path) -> bool {
    let text = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    [
        "\\$recycle.bin",
        "\\system volume information",
        "\\windows\\winsxs",
        "\\windows\\softwaredistribution",
        "\\windows\\serviceprofiles",
        "\\windows\\assembly",
    ]
    .iter()
    .any(|segment| text.ends_with(segment))
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from).filter(|p| p.exists())
}

/// 解析扫描根目录。
pub fn resolve_roots(kind: ScanKind, target: &str, options: &ScanOptions) -> Result<Vec<PathBuf>, String> {
    match kind {
        ScanKind::File => {
            let path = PathBuf::from(target.trim());
            if target.trim().is_empty() {
                return Err("file target must not be empty".to_string());
            }
            if !path.is_file() {
                return Err(format!("target is not a regular file: {}", path.display()));
            }
            Ok(vec![path])
        }
        ScanKind::Directory => {
            let path = PathBuf::from(target.trim());
            if target.trim().is_empty() {
                return Err("directory target must not be empty".to_string());
            }
            if !path.is_dir() {
                return Err(format!("target is not a directory: {}", path.display()));
            }
            Ok(vec![path])
        }
        ScanKind::Quick => Ok(quick_scan_roots()),
        ScanKind::Full => Ok(full_scan_roots()),
        ScanKind::Custom => {
            let roots: Vec<PathBuf> = if !options.roots.is_empty() {
                options.roots.iter().map(PathBuf::from).collect()
            } else if !target.trim().is_empty() {
                target
                    .split(';')
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| PathBuf::from(s.trim()))
                    .collect()
            } else {
                Vec::new()
            };
            if roots.is_empty() {
                return Err("custom scan requires at least one root path".to_string());
            }
            let missing: Vec<String> = roots
                .iter()
                .filter(|r| !r.exists())
                .map(|r| r.display().to_string())
                .collect();
            if !missing.is_empty() {
                return Err(format!("custom scan roots not found: {}", missing.join(", ")));
            }
            Ok(roots)
        }
    }
}

/// 快速扫描目录：用户可写高频落地位置与系统启动/临时目录。
pub fn quick_scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for key in ["TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "ProgramData"] {
        if let Some(path) = env_path(key) {
            if !roots.contains(&path) {
                roots.push(path);
            }
        }
    }
    if let Some(profile) = env_path("USERPROFILE") {
        let downloads = profile.join("Downloads");
        if downloads.is_dir() {
            roots.push(downloads);
        }
        let startup = profile.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
        if startup.is_dir() {
            roots.push(startup);
        }
    }
    if let Some(root) = env_path("SystemRoot") {
        let temp = root.join("Temp");
        if temp.is_dir() {
            roots.push(temp);
        }
    }
    roots
}

/// 全盘扫描根：所有存在的固定/可移动盘符根目录。
pub fn full_scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for letter in b'A'..=b'Z' {
        let path = PathBuf::from(format!("{}:\\", letter as char));
        if path.exists() {
            roots.push(path);
        }
    }
    roots
}

#[cfg(test)]
mod tests {
    use super::*;
    

    use crate::reputation::{ListKind, ReputationStore};

    fn engine(rules: &str) -> (ScanEngine, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut yara = YaraEngine::new();
        yara.add_rule_set("test", "test", rules, true).unwrap();
        let mut reputation = ReputationStore::new();
        reputation
            .add(ListKind::HashBlack, &"b".repeat(64), Some("known bad".into()))
            .unwrap();
        (
            ScanEngine::new(
                Arc::new(Mutex::new(yara)),
                Arc::new(RwLock::new(reputation)),
                Arc::new(RwLock::new(IntelStore::new("0"))),
            ),
            dir,
        )
    }

    #[test]
    fn single_file_scan_detects_yara_match_and_clean_file() {
        let (engine, dir) = engine(r#"rule TestMarker : test { strings: $a = "AEGIRN_TEST_MARKER" condition: $a }"#);
        let bad = dir.path().join("bad.bin");
        std::fs::write(&bad, b"prefix AEGIRN_TEST_MARKER suffix").unwrap();
        let finding = engine.scan_file_path(&bad);
        assert_eq!(finding.verdict, ScanVerdict::Malicious);
        assert_eq!(finding.rule_id.as_deref(), Some("TestMarker"));
        assert!(!finding.sha256.is_empty());

        let clean = dir.path().join("clean.txt");
        std::fs::write(&clean, b"hello world").unwrap();
        let finding = engine.scan_file_path(&clean);
        assert_eq!(finding.verdict, ScanVerdict::Clean);
        assert_eq!(finding.rule_id, None);
        assert!(finding.sha256.len() == 64);
    }

    #[test]
    fn yara_exclusion_and_trusted_whitelist_suppress_false_positives() {
        let (engine, dir) = engine(r#"rule Noisy { strings: $a = "NOISY_MARKER" condition: $a }"#);
        let file = dir.path().join("tool.exe");
        std::fs::write(&file, b"NOISY_MARKER").unwrap();
        assert_eq!(engine.scan_file_path(&file).verdict, ScanVerdict::Malicious);

        // 规则排除后不再命中。
        {
            let mut reputation = engine.reputation.write().unwrap();
            reputation.add(ListKind::YaraExclusion, "Noisy", None).unwrap();
        }
        assert_eq!(engine.scan_file_path(&file).verdict, ScanVerdict::Clean);

        // 哈希信任白名单：直接可信。
        {
            let mut reputation = engine.reputation.write().unwrap();
            reputation.remove(ListKind::YaraExclusion, "Noisy").unwrap();
            let sha = crate::identity::sha256_file(&file).unwrap();
            reputation.add(ListKind::HashWhite, &sha, None).unwrap();
        }
        let finding = engine.scan_file_path(&file);
        assert_eq!(finding.verdict, ScanVerdict::Clean);
        assert_eq!(finding.detail["trusted_skip"], true);
    }

    #[test]
    fn blacklisted_hash_and_intel_ioc_are_malicious() {
        let (engine, dir) = engine("rule Never { condition: false }");
        let file = dir.path().join("known.bin");
        std::fs::write(&file, b"payload bytes").unwrap();
        let sha = crate::identity::sha256_file(&file).unwrap();

        {
            let mut reputation = engine.reputation.write().unwrap();
            reputation.add(ListKind::HashBlack, &sha, None).unwrap();
        }
        let finding = engine.scan_file_path(&file);
        assert_eq!(finding.verdict, ScanVerdict::Malicious);
        assert_eq!(finding.rule_id.as_deref(), Some("reputation.malicious"));

        {
            let mut reputation = engine.reputation.write().unwrap();
            reputation.remove(ListKind::HashBlack, &sha).unwrap();
            let mut intel = engine.intel.write().unwrap();
            intel
                .upsert_ioc(crate::intel::Ioc {
                    kind: crate::intel::IocKind::Sha256,
                    value: sha.clone(),
                    severity: Severity::Critical,
                    source: "test".into(),
                    description: None,
                    expires_at: None,
                })
                .unwrap();
        }
        let finding = engine.scan_file_path(&file);
        assert_eq!(finding.verdict, ScanVerdict::Malicious);
        assert_eq!(finding.rule_id.as_deref(), Some("intel.sha256"));
    }

    #[test]
    fn directory_scan_tracks_progress_and_respects_extension_filter() {
        let (engine, dir) = engine(r#"rule Marker { strings: $a = "EVIL" condition: $a }"#);
        std::fs::write(dir.path().join("a.exe"), b"EVIL").unwrap();
        std::fs::write(dir.path().join("b.txt"), b"clean").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub").join("c.exe"), b"EVIL").unwrap();

        let mut options = ScanOptions::default();
        options.extensions = vec!["exe".into()];
        let control = ScanControl::new();
        let summary = engine.scan_task(
            "task-1",
            ScanKind::Directory,
            &dir.path().to_string_lossy(),
            &options,
            &control,
        );
        assert_eq!(summary.status, "completed");
        assert_eq!(summary.total_files, 2);
        assert_eq!(summary.scanned_files, 2);
        assert_eq!(summary.threat_count, 2);
        assert_eq!(summary.findings.len(), 2);
        assert!(summary.findings.iter().all(|f| f.verdict == ScanVerdict::Malicious));
        let report = summary.to_report_json().unwrap();
        assert!(report.contains("Marker"));
    }

    #[test]
    fn cancelled_scan_stops_and_reports_cancelled() {
        let (engine, dir) = engine(r#"rule Marker { strings: $a = "EVIL" condition: $a }"#);
        for i in 0..20 {
            std::fs::write(dir.path().join(format!("f{i}.bin")), b"clean").unwrap();
        }
        let control = ScanControl::new();
        control.cancel();
        let summary = engine.scan_task(
            "task-cancel",
            ScanKind::Directory,
            &dir.path().to_string_lossy(),
            &ScanOptions::default(),
            &control,
        );
        assert!(summary.cancelled);
        assert_eq!(summary.status, "cancelled");
        assert_eq!(summary.scanned_files, 0);
    }

    #[test]
    fn missing_targets_are_reported_as_failures() {
        let (engine, dir) = engine("rule Never { condition: false }");
        let control = ScanControl::new();
        let summary = engine.scan_task(
            "t",
            ScanKind::File,
            &dir.path().join("missing.exe").to_string_lossy(),
            &ScanOptions::default(),
            &control,
        );
        assert_eq!(summary.status, "failed");
        assert!(!summary.errors.is_empty());

        let summary = engine.scan_task(
            "t2",
            ScanKind::Custom,
            "",
            &ScanOptions::default(),
            &control,
        );
        assert_eq!(summary.status, "failed");
    }

    #[test]
    fn scan_kind_parsing_and_roots() {
        assert_eq!(ScanKind::parse("folder"), Some(ScanKind::Directory));
        assert_eq!(ScanKind::parse("bogus"), None);
        assert!(!quick_scan_roots().is_empty());
        assert!(!full_scan_roots().is_empty());
    }
}
