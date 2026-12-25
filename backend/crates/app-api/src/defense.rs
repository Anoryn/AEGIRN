//! V2 防御子系统运行时状态（注入 `AppState`）。
//!
//! 持有文件身份/信誉、YARA 引擎、扫描任务、行为规则引擎、反勒索、响应编排、
//! 威胁情报与 WFP 引擎的真实实例；所有状态在启动时从磁盘/数据库恢复。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use aegirn_defense::behavior::{default_rules, BehaviorEngine, BehaviorRule};
use aegirn_defense::identity::FileIdentity;
use aegirn_defense::intel::{IntelStore, Ioc};
use aegirn_defense::minifilter::{
    MinifilterHandle, MinifilterPolicy, MinifilterReceiverStats, MinifilterStatus,
};
use aegirn_defense::ransomware::{BackupStore, CanaryManager, RansomDetector};
use aegirn_defense::reputation::{ReputationStore, Verdict};
use aegirn_defense::response::{ResponseOrchestrator, ResponsePolicy};
use aegirn_defense::scan::{ScanControl, ScanEngine, ScanKind, ScanOptions, ScanSummary};
use aegirn_defense::selfprotect::{
    generate_signing_key, verifying_key_hex, IntegrityManifest, IntegrityReport, verify_manifest,
};
use aegirn_defense::wfp::WfpEngine;
use aegirn_defense::yara::YaraEngine;

/// 扫描任务内存态：控制句柄与最新进度（持久化由 API 层写库）。
#[derive(Debug, Clone)]
pub struct RunningScan {
    pub task_id: String,
    pub kind: ScanKind,
    pub target: String,
    pub control: ScanControl,
    pub started_at: DateTime<Utc>,
}

/// V2 防御子系统共享状态。
pub struct DefenseState {
    pub data_root: PathBuf,
    pub defense_dir: PathBuf,
    pub yara: Arc<Mutex<YaraEngine>>,
    pub reputation: Arc<RwLock<ReputationStore>>,
    pub intel: Arc<RwLock<IntelStore>>,
    pub scanner: ScanEngine,
    pub behavior: Mutex<BehaviorEngine>,
    pub ransom: Mutex<RansomDetector>,
    pub canaries: Mutex<CanaryManager>,
    pub backups: BackupStore,
    pub orchestrator: tokio::sync::Mutex<ResponseOrchestrator>,
    pub response_policy: RwLock<ResponsePolicy>,
    pub wfp: Mutex<Option<WfpEngine>>,
    /// Minifilter 常驻消息接收器（用户态 FilterGetMessage 循环；None 表示未启动）。
    pub minifilter: Mutex<Option<MinifilterHandle>>,
    pub intel_public_key_hex: RwLock<Option<String>>,
    pub intel_signing_key_hex: Option<String>,
    pub integrity_manifest: RwLock<Option<IntegrityManifest>>,
    pub last_integrity: RwLock<Option<IntegrityReport>>,
    pub scans: Mutex<HashMap<String, RunningScan>>,
    pub database: Option<aegirn_storage::Database>,
}

/// 持久化的 YARA 规则集元数据。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct YaraMeta {
    id: String,
    name: String,
    enabled: bool,
    version: String,
    file: String,
}

/// 启动初始化结果（部分模块失败时降级并记录错误，不阻断主服务）。
pub struct DefenseInitReport {
    pub state: DefenseState,
    pub warnings: Vec<String>,
}

fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content).map_err(|e| e.to_string())?;
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

impl DefenseState {
    /// 从数据目录与数据库恢复状态。返回初始化告警列表（不吞掉关键错误）。
    pub async fn init(
        data_root: PathBuf,
        database: Option<&aegirn_storage::Database>,
    ) -> Result<DefenseInitReport, String> {
        let defense_dir = data_root.join("defense");
        std::fs::create_dir_all(&defense_dir).map_err(|e| format!("create defense dir: {e}"))?;
        let mut warnings = Vec::new();

        // 信誉名单
        let reputation_path = defense_dir.join("reputation.json");
        let reputation = ReputationStore::load(&reputation_path)
            .map_err(|e| format!("load reputation list: {e}"))?;

        // 情报库
        let intel_path = defense_dir.join("intel.json");
        let intel = if intel_path.exists() {
            let text = std::fs::read_to_string(&intel_path)
                .map_err(|e| format!("load intel store: {e}"))?;
            serde_json::from_str::<IntelStore>(&text)
                .map_err(|e| format!("parse intel store: {e}"))?
        } else {
            IntelStore::new("local-1")
        };

        // 威胁情报签名密钥：优先环境变量，其次本地生成并持久化（仅本地导入签名）。
        let signing_key_hex = std::env::var("AEGIRN_INTEL_SIGNING_KEY")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                let local = defense_dir.join("intel_signing_key.hex");
                std::fs::read_to_string(&local).ok().map(|s| s.trim().to_string())
            })
            .or_else(|| {
                let key = generate_signing_key();
                let hex_key = aegirn_defense::identity::hex(&key.to_bytes());
                let local = defense_dir.join("intel_signing_key.hex");
                if let Err(e) = write_atomic(&local, &hex_key) {
                    warnings.push(format!("cannot persist local intel signing key: {e}"));
                }
                Some(hex_key)
            });
        let env_public_key = std::env::var("AEGIRN_INTEL_PUBLIC_KEY")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let intel_public_key_hex = env_public_key.or_else(|| {
            signing_key_hex
                .as_deref()
                .and_then(|seed| aegirn_defense::selfprotect::signing_key_from_hex(seed).ok())
                .map(|key| verifying_key_hex(&key))
        });

        // YARA 规则集
        let yara_dir = defense_dir.join("yara");
        std::fs::create_dir_all(&yara_dir).map_err(|e| format!("create yara dir: {e}"))?;
        let meta_path = defense_dir.join("yara_sets.json");
        let metas: Vec<YaraMeta> = std::fs::read_to_string(&meta_path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let mut yara_engine = YaraEngine::new();
        for meta in &metas {
            let path = yara_dir.join(&meta.file);
            match std::fs::read_to_string(&path) {
                Ok(source) => {
                    if let Err(error) = yara_engine.add_rule_set(&meta.id, &meta.name, &source, meta.enabled) {
                        warnings.push(format!("yara ruleset {} failed to compile: {error}", meta.id));
                        yara_engine.record_external_error(&meta.id, &meta.name, &source, meta.enabled, &error);
                    } else if meta.version != yara_engine.rule_set_version(&meta.id).unwrap_or_default() {
                        let _ = yara_engine.set_version(&meta.id, &meta.version);
                    }
                }
                Err(error) => warnings.push(format!("yara ruleset {} unreadable: {error}", meta.id)),
            }
        }
        let yara = Arc::new(Mutex::new(yara_engine));

        // 行为规则：从 DB 读取，首次启动写入默认规则。
        let mut rules = Vec::new();
        if let Some(pool) = database.and_then(|db| db.sqlite_pool()) {
            let rows: Result<Vec<(String, String)>, _> = sqlx::query_as(
                "SELECT id, definition FROM behavior_rule WHERE enabled = 1 ORDER BY id",
            )
            .fetch_all(pool)
            .await;
            match rows {
                Ok(rows) if !rows.is_empty() => {
                    for (id, definition) in rows {
                        match serde_json::from_str::<BehaviorRule>(&definition) {
                            Ok(rule) => rules.push(rule),
                            Err(error) => warnings.push(format!("behavior rule {id} invalid: {error}")),
                        }
                    }
                }
                Ok(_) => {
                    rules = default_rules();
                    for rule in &rules {
                        if let Err(error) = persist_behavior_rule(pool, rule).await {
                            warnings.push(format!("persist default behavior rule {}: {error}", rule.id));
                        }
                    }
                }
                Err(error) => warnings.push(format!("load behavior rules failed: {error}")),
            }
        } else {
            rules = default_rules();
        }
        let behavior = BehaviorEngine::new(rules).unwrap_or_else(|error| {
            warnings.push(format!("behavior engine init failed, using empty ruleset: {error}"));
            BehaviorEngine::default()
        });

        // 反勒索：诱捕文件与版本化备份
        let backups = BackupStore::new(defense_dir.join("backups"));
        let canary_dir = defense_dir.join("canaries");
        let mut canary_manager = CanaryManager::default();
        match canary_manager.create_in_dir(&canary_dir, 2) {
            Ok(_) => {}
            Err(error) => warnings.push(format!("create canary files failed: {error}")),
        }
        let mut ransom_detector = RansomDetector::default();
        for canary in canary_manager.canaries() {
            ransom_detector.register_canary(&canary.path);
        }

        // 响应策略
        let policy_path = defense_dir.join("response_policy.json");
        let response_policy = std::fs::read_to_string(&policy_path)
            .ok()
            .and_then(|text| serde_json::from_str::<ResponsePolicy>(&text).ok())
            .filter(|policy| policy.validate().is_ok())
            .unwrap_or_default();

        // 完整性清单（由 API 初始化后按受保护文件构建）
        let integrity_path = defense_dir.join("integrity.json");
        let integrity_manifest = std::fs::read_to_string(&integrity_path)
            .ok()
            .and_then(|text| serde_json::from_str::<IntegrityManifest>(&text).ok());
        let last_integrity = integrity_manifest
            .as_ref()
            .map(|manifest| verify_manifest(&data_root, manifest));

        let scanner = ScanEngine::new(
            yara.clone(),
            Arc::new(RwLock::new(reputation)),
            Arc::new(RwLock::new(intel)),
        );

        let minifilter_policy_path =
            defense_dir.join(aegirn_defense::minifilter::POLICY_FILE_NAME);
        Ok(DefenseInitReport {
            state: Self {
                data_root: data_root.clone(),
                defense_dir,
                yara,
                reputation: scanner.reputation.clone(),
                intel: scanner.intel.clone(),
                scanner,
                behavior: Mutex::new(behavior),
                ransom: Mutex::new(ransom_detector),
                canaries: Mutex::new(canary_manager),
                backups,
                orchestrator: tokio::sync::Mutex::new(ResponseOrchestrator::new()),
                response_policy: RwLock::new(response_policy),
                wfp: Mutex::new(None),
                minifilter: Mutex::new(Some(MinifilterHandle::start(Some(
                    minifilter_policy_path,
                )))),
                intel_public_key_hex: RwLock::new(intel_public_key_hex),
                intel_signing_key_hex: signing_key_hex,
                integrity_manifest: RwLock::new(integrity_manifest),
                last_integrity: RwLock::new(last_integrity),
                scans: Mutex::new(HashMap::new()),
                database: database.cloned(),
            },
            warnings,
        })
    }

    /// Minifilter 状态：优先返回常驻接收器状态；未启动时回退到一次性端口探测。
    pub fn minifilter_status(&self) -> MinifilterStatus {
        let guard = self.minifilter.lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(handle) => handle.status(),
            None => aegirn_defense::minifilter::probe_minifilter(),
        }
    }

    /// Minifilter 常驻接收器统计（未启动时返回 None）。
    pub fn minifilter_stats(&self) -> Option<MinifilterReceiverStats> {
        let guard = self.minifilter.lock().unwrap_or_else(|p| p.into_inner());
        guard.as_ref().map(|handle| handle.stats())
    }

    /// 当前 Minifilter 策略（文件缺失时为默认全部放行策略）。
    pub fn minifilter_policy(&self) -> MinifilterPolicy {
        aegirn_defense::minifilter::load_policy(
            &self
                .defense_dir
                .join(aegirn_defense::minifilter::POLICY_FILE_NAME),
        )
    }

    pub fn save_reputation(&self) -> Result<(), String> {
        let store = self
            .reputation
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        store.save(&self.defense_dir.join("reputation.json"))
    }

    pub fn save_intel(&self) -> Result<(), String> {
        let store = self.intel.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        let body = serde_json::to_string_pretty(&*store).map_err(|e| e.to_string())?;
        write_atomic(&self.defense_dir.join("intel.json"), &body)
    }

    pub fn save_response_policy(&self) -> Result<(), String> {
        let policy = self
            .response_policy
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let body = serde_json::to_string_pretty(&*policy).map_err(|e| e.to_string())?;
        write_atomic(&self.defense_dir.join("response_policy.json"), &body)
    }

    /// 持久化 YARA 规则集元数据。
    pub fn save_yara_meta(&self) -> Result<(), String> {
        let engine = self.yara.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let yara_dir = self.defense_dir.join("yara");
        let mut metas = Vec::new();
        for info in engine.list_rule_sets() {
            let file = format!("{}.yar", sanitize_id(&info.id));
            let path = yara_dir.join(&file);
            if let Some(source) = engine.rule_set_source(&info.id) {
                write_atomic(&path, source)?;
            }
            metas.push(YaraMeta {
                id: info.id.clone(),
                name: info.name.clone(),
                enabled: info.enabled,
                version: info.version.clone(),
                file,
            });
        }
        let body = serde_json::to_string_pretty(&metas).map_err(|e| e.to_string())?;
        write_atomic(&self.defense_dir.join("yara_sets.json"), &body)
    }

    /// 校验文件身份并补充信誉结论。
    pub fn identify_with_reputation(&self, identity: FileIdentity) -> (FileIdentity, aegirn_defense::reputation::ReputationVerdict) {
        let verdict = self
            .reputation
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .evaluate(&identity);
        (identity, verdict)
    }

    /// 启动一个扫描任务（在阻塞线程中执行），返回任务 ID 与控制句柄。
    pub fn start_scan(
        self: &Arc<Self>,
        task_id: String,
        kind: ScanKind,
        target: String,
        options: ScanOptions,
    ) -> ScanControl {
        let control = ScanControl::new();
        let running = RunningScan {
            task_id: task_id.clone(),
            kind,
            target: target.clone(),
            control: control.clone(),
            started_at: Utc::now(),
        };
        self.scans
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(task_id.clone(), running);
        let state = self.clone();
        let control_for_task = control.clone();
        tokio::spawn(async move {
            let task_id_for_blocking = task_id.clone();
            let scanner = state.scanner.clone();
            let control_for_blocking = control_for_task;
            let options_for_blocking = options.clone();
            let summary = tokio::task::spawn_blocking(move || {
                scanner.scan_task(
                    &task_id_for_blocking,
                    kind,
                    &target,
                    &options_for_blocking,
                    &control_for_blocking,
                )
            })
            .await;
            match summary {
                Ok(summary) => {
                    let _ = state.persist_scan_summary(&summary).await;
                }
                Err(error) => {
                    tracing::error!(task_id = %task_id, %error, "scan blocking task failed");
                    let _ = state
                        .mark_scan_failed(&task_id, &format!("scan task panicked or cancelled: {error}"))
                        .await;
                }
            }
            state
                .scans
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&task_id);
        });
        control
    }

    async fn persist_scan_summary(&self, summary: &ScanSummary) -> Result<(), String> {
        use sqlx::SqlitePool;
        let pool: &SqlitePool = self
            .database
            .as_ref()
            .and_then(|db| db.sqlite_pool())
            .ok_or_else(|| "database unavailable for scan persistence".to_string())?;
        let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query(
            "UPDATE scan_task SET status = ?, total_files = ?, scanned_files = ?, threat_count = ?, bytes_scanned = ?, error = ?, finished_at = ? WHERE id = ?",
        )
        .bind(&summary.status)
        .bind(summary.total_files as i64)
        .bind(summary.scanned_files as i64)
        .bind(summary.threat_count as i64)
        .bind(summary.bytes_scanned as i64)
        .bind(if summary.errors.is_empty() {
            None
        } else {
            Some(summary.errors.join("; "))
        })
        .bind(summary.finished_at.to_rfc3339())
        .bind(&summary.task_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        sqlx::query("DELETE FROM scan_result WHERE task_id = ?")
            .bind(&summary.task_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        for finding in &summary.findings {
            if matches!(finding.verdict, aegirn_defense::scan::ScanVerdict::Clean) {
                continue;
            }
            sqlx::query(
                "INSERT INTO scan_result (id, task_id, file_path, sha256, verdict, rule_id, severity, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&summary.task_id)
            .bind(&finding.file_path)
            .bind(&finding.sha256)
            .bind(finding.verdict.as_str())
            .bind(&finding.rule_id)
            .bind(finding.severity.map(|s| s.as_str()))
            .bind(serde_json::to_string(&finding.detail).unwrap_or_else(|_| "null".to_string()))
            .bind(summary.finished_at.to_rfc3339())
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;

            // 扫描命中的恶意/可疑文件统一写入威胁事件，供响应编排消费。
            if matches!(
                finding.verdict,
                aegirn_defense::scan::ScanVerdict::Malicious
                    | aegirn_defense::scan::ScanVerdict::Suspicious
            ) {
                let severity = finding.severity.unwrap_or(aegirn_defense::model::Severity::Medium);
                let identity = finding
                    .detail
                    .get("identity")
                    .cloned()
                    .and_then(|value| serde_json::from_value::<aegirn_defense::identity::FileIdentity>(value).ok());
                let mut event = aegirn_defense::model::ThreatEvent::new(
                    aegirn_defense::model::SourceModule::Scan,
                    if finding.verdict == aegirn_defense::scan::ScanVerdict::Malicious {
                        "malware"
                    } else {
                        "suspicious_file"
                    },
                    severity,
                    finding.severity.map(|s| s.base_score()).unwrap_or(50),
                    format!(
                        "scan task {} detected {}: {}",
                        summary.task_id,
                        finding.verdict.as_str(),
                        finding.file_path
                    ),
                )
                .with_dedup_key(format!(
                    "scan:{}:{}:{}",
                    finding.file_path,
                    finding.sha256,
                    finding.rule_id.clone().unwrap_or_default()
                ));
                if let Some(id) = &finding.rule_id {
                    event = event.with_rule(id.clone());
                }
                if let Some(identity) = identity {
                    event = event.with_file(identity);
                }
                event = event.with_evidence(format!("scan_task:{}", summary.task_id));
                let event_id = insert_threat_event_with(&mut *tx, &event).await?;
                tracing::info!(task_id = %summary.task_id, threat_event_id = %event_id, "scan threat event recorded");
            }
        }
        tx.commit().await.map_err(|e| e.to_string())
    }

    async fn mark_scan_failed(&self, task_id: &str, error: &str) -> Result<(), String> {
        let pool = self
            .database
            .as_ref()
            .and_then(|db| db.sqlite_pool())
            .ok_or_else(|| "database unavailable".to_string())?;
        sqlx::query("UPDATE scan_task SET status = 'failed', error = ?, finished_at = ? WHERE id = ?")
            .bind(error)
            .bind(Utc::now().to_rfc3339())
            .bind(task_id)
            .execute(pool)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// 重新生成完整性清单（覆盖防御数据目录下的配置/规则/密钥文件以及服务二进制摘要）。
    pub fn rebuild_integrity_manifest(&self, version: &str) -> Result<IntegrityManifest, String> {
        self.rebuild_integrity_manifest_with_report(version)
            .map(|(manifest, _)| manifest)
    }

    /// 重新生成清单并返回实时校验报告。
    /// 服务二进制只做一次真实 SHA-256（复用于写入基线与校验），避免对数十 MB 镜像重复全量哈希。
    pub fn rebuild_integrity_manifest_with_report(
        &self,
        version: &str,
    ) -> Result<(IntegrityManifest, IntegrityReport), String> {
        let mut files = std::collections::BTreeMap::new();
        collect_manifest_files(&self.data_root, &self.defense_dir, &mut files)?;
        let manifest = IntegrityManifest {
            version: version.to_string(),
            generated_at: Utc::now(),
            files,
        };
        let body = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
        write_atomic(&self.defense_dir.join("integrity.json"), &body)?;
        // 记录当前服务二进制摘要，供后续校验服务自身是否被替换。
        let binary_sha = std::env::current_exe()
            .ok()
            .and_then(|exe| aegirn_defense::identity::sha256_file(&exe).ok());
        if let Some(sha) = &binary_sha {
            let _ = write_atomic(&self.defense_dir.join("binary.sha256"), sha);
        }
        let report = self.verify_with_binary_known(&manifest, binary_sha.as_deref());
        *self
            .integrity_manifest
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(manifest.clone());
        *self.last_integrity.write().unwrap_or_else(|p| p.into_inner()) = Some(report.clone());
        Ok((manifest, report))
    }

    fn verify_with_binary_known(
        &self,
        manifest: &IntegrityManifest,
        actual_sha: Option<&str>,
    ) -> IntegrityReport {
        let mut report = verify_manifest(&self.data_root, manifest);
        if let Ok(expected) = std::fs::read_to_string(self.defense_dir.join("binary.sha256")) {
            let expected = expected.trim().to_string();
            if !expected.is_empty() {
                let actual = actual_sha.map(str::to_string);
                if actual.as_deref() != Some(expected.as_str()) {
                    report.issues.push(aegirn_defense::selfprotect::IntegrityIssue {
                        path: "__service_binary__".to_string(),
                        kind: if actual.is_some() { "modified" } else { "unreadable" }.to_string(),
                        expected,
                        actual,
                    });
                    report.ok = false;
                }
            }
        }
        report
    }

    fn verify_with_binary(&self, manifest: &IntegrityManifest) -> IntegrityReport {
        let actual_sha = std::env::current_exe()
            .ok()
            .and_then(|exe| aegirn_defense::identity::sha256_file(&exe).ok());
        self.verify_with_binary_known(manifest, actual_sha.as_deref())
    }

    /// 重新校验当前完整性清单（含服务二进制）。
    pub fn check_integrity(&self) -> Option<IntegrityReport> {
        let manifest = self
            .integrity_manifest
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()?;
        let report = self.verify_with_binary(&manifest);
        *self.last_integrity.write().unwrap_or_else(|p| p.into_inner()) = Some(report.clone());
        Some(report)
    }
}

fn collect_manifest_files(
    data_root: &Path,
    dir: &Path,
    out: &mut std::collections::BTreeMap<String, String>,
) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| e.to_string())?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            collect_manifest_files(data_root, &path, out)?;
        } else if path.is_file() {
            // 清单自身不参与摘要，否则每次重建都会自我失效。
            if path.file_name().and_then(|n| n.to_str()) == Some("integrity.json") {
                continue;
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if matches!(ext, "json" | "yar" | "hex") {
                let relative = path
                    .strip_prefix(data_root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let sha = aegirn_defense::identity::sha256_file(&path)
                    .map_err(|e| e.to_string())?;
                out.insert(relative, sha);
            }
        }
    }
    Ok(())
}

pub fn sanitize_id(id: &str) -> String {
    id.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

pub(crate) async fn persist_behavior_rule(pool: &sqlx::SqlitePool, rule: &BehaviorRule) -> Result<(), String> {
    let definition = serde_json::to_string(rule).map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO behavior_rule (id, version, name, enabled, severity, score, definition, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(id, version) DO UPDATE SET name=excluded.name, enabled=excluded.enabled, \
         severity=excluded.severity, score=excluded.score, definition=excluded.definition, updated_at=excluded.updated_at",
    )
    .bind(&rule.id)
    .bind(&rule.version)
    .bind(&rule.name)
    .bind(if rule.enabled { 1_i64 } else { 0_i64 })
    .bind(rule.severity.as_str())
    .bind(rule.score as i64)
    .bind(definition)
    .bind(Utc::now().to_rfc3339())
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// 写入统一威胁事件并返回其 id。`dedup_key` 冲突时返回已存在记录 id（幂等）。
pub async fn insert_threat_event(
    pool: &sqlx::SqlitePool,
    event: &aegirn_defense::model::ThreatEvent,
) -> Result<String, String> {
    insert_threat_event_with(pool, event).await
}

/// 泛化执行器版本：可在事务或连接上写入威胁事件（单次查询完成幂等写入）。
async fn insert_threat_event_with<'e, E>(
    executor: E,
    event: &aegirn_defense::model::ThreatEvent,
) -> Result<String, String>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let file_json = serde_json::to_string(&event.file_identity).ok();
    let proc_json = serde_json::to_string(&event.process_identity).ok();
    let net_json = serde_json::to_string(&event.network_info).ok();
    let mitre_json = serde_json::to_string(&event.mitre_attack).ok();
    let evidence_json = serde_json::to_string(&event.evidence_refs).ok();
    let now = Utc::now().to_rfc3339();
    sqlx::query_scalar::<_, String>(
        "INSERT INTO threat_event (id, dedup_key, event_time, created_at, source_module, threat_type, severity, risk_score, message, status, file_identity, process_identity, network_info, mitre_attack, rule_id, evidence_refs, response_state, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(dedup_key) DO UPDATE SET updated_at = threat_event.updated_at RETURNING id",
    )
    .bind(&event.id)
    .bind(&event.dedup_key)
    .bind(event.event_time.to_rfc3339())
    .bind(event.created_at.to_rfc3339())
    .bind(&event.source_module)
    .bind(&event.threat_type)
    .bind(event.severity.as_str())
    .bind(event.risk_score as i64)
    .bind(&event.message)
    .bind(&event.status)
    .bind(file_json)
    .bind(proc_json)
    .bind(net_json)
    .bind(mitre_json)
    .bind(&event.rule_id)
    .bind(evidence_json)
    .bind(&event.response_state)
    .bind(&now)
    .fetch_one(executor)
    .await
    .map_err(|e| e.to_string())
}

/// 读取文件身份并评估信誉（用于 API 响应组装）。
pub fn verdict_summary(identity: &FileIdentity, verdict: &aegirn_defense::reputation::ReputationVerdict) -> serde_json::Value {
    json!({
        "path": identity.path,
        "sha256": identity.sha256,
        "size": identity.size,
        "created_at": identity.created_at,
        "modified_at": identity.modified_at,
        "pe": identity.pe,
        "pe_error": identity.pe_error,
        "signature": identity.signature,
        "reputation": verdict,
        "verdict": verdict.level,
        "is_trusted": verdict.level == Verdict::Trusted,
    })
}

/// 生成情报签名包（本地导入或外部调用使用）。
pub fn sign_ioc_bundle(
    key_hex: &str,
    version: &str,
    incremental: bool,
    iocs: Vec<Ioc>,
    yara_rules: std::collections::BTreeMap<String, String>,
) -> Result<aegirn_defense::intel::SignedIntelBundle, String> {
    let key = aegirn_defense::selfprotect::signing_key_from_hex(key_hex)?;
    let bundle = aegirn_defense::intel::IntelBundle {
        version: version.to_string(),
        created_at: Utc::now(),
        incremental,
        entries: iocs
            .into_iter()
            .map(|ioc| aegirn_defense::intel::BundleEntry { ioc, removed: false })
            .collect(),
        yara_rules,
    };
    aegirn_defense::intel::sign_bundle(&bundle, &key).map_err(|e| e.to_string())
}
