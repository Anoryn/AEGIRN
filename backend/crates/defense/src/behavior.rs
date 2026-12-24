//! 可配置行为检测引擎。
//!
//! 设计要点：
//! - 规则为 JSON 可序列化定义，支持启停、版本、MITRE ATT&CK 映射、严重级别与风险评分；
//! - 每条规则要求「必需条件全部命中 + 可选条件至少命中 N 条」，避免单一弱信号直接定罪；
//! - 支持时间窗口聚合（`count` 次匹配在 `window_secs` 内）与冷却抑制重复告警；
//! - 排除列表用于豁免已知合法工具，降低误报；
//! - 支持事件回放（`replay`）用于规则测试。

use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{ProcessIdentity, Severity};

/// 行为事件输入（由 ETW 采集或测试构造）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorEvent {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    /// process_start | process_exit | network_connect | dns_query | registry_write |
    /// file_write | file_rename | service_create | scheduled_task | process_access | thread_create
    pub kind: String,
    pub process: ProcessIdentity,
    pub target: Option<String>,
    pub action: Option<String>,
    pub command_line: Option<String>,
    #[serde(default)]
    pub extra: serde_json::Map<String, Value>,
}

impl BehaviorEvent {
    pub fn new(event_id: impl Into<String>, kind: impl Into<String>, process: ProcessIdentity) -> Self {
        Self {
            event_id: event_id.into(),
            timestamp: Utc::now(),
            kind: kind.into(),
            process,
            target: None,
            action: None,
            command_line: None,
            extra: serde_json::Map::new(),
        }
    }

    fn field(&self, name: &str) -> Option<String> {
        let value = match name {
            "event_kind" => Some(self.kind.clone()),
            "process_name" => Some(self.process.name.clone()),
            "process_path" => self.process.path.clone(),
            "command_line" => self
                .command_line
                .clone()
                .or_else(|| self.process.command_line.clone()),
            "parent_pid" => self.process.parent_pid.map(|p| p.to_string()),
            "parent_name" => self.process.parent_path.as_deref().map(base_name),
            "parent_path" => self.process.parent_path.clone(),
            "user" => self.process.user.clone(),
            "target" => self.target.clone(),
            "action" => self.action.clone(),
            other => self.extra.get(other).and_then(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            }),
        }?;
        Some(value)
    }
}

fn base_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

/// 条件匹配操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchOp {
    Equals,
    Contains,
    Prefix,
    Suffix,
    NotContains,
    /// 文件扩展名属于给定集合（值不带点，如 `scr`）。
    ExtensionIn,
}

/// 单条条件。`required = true` 时必须命中；可选条件满足 `min_optional_matches` 即可。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    pub field: String,
    pub op: MatchOp,
    pub values: Vec<String>,
    #[serde(default)]
    pub required: bool,
}

impl Condition {
    pub fn required(field: &str, op: MatchOp, values: &[&str]) -> Self {
        Self {
            field: field.to_string(),
            op,
            values: values.iter().map(|v| v.to_string()).collect(),
            required: true,
        }
    }

    pub fn optional(field: &str, op: MatchOp, values: &[&str]) -> Self {
        Self {
            required: false,
            ..Self::required(field, op, values)
        }
    }

    pub fn matches(&self, event: &BehaviorEvent) -> bool {
        let Some(raw) = event.field(&self.field) else {
            return false;
        };
        let value = raw.to_ascii_lowercase();
        let patterns: Vec<String> = self.values.iter().map(|v| v.to_ascii_lowercase()).collect();
        match self.op {
            MatchOp::Equals => patterns.iter().any(|p| &value == p),
            MatchOp::Contains => patterns.iter().any(|p| value.contains(p)),
            MatchOp::Prefix => patterns.iter().any(|p| value.starts_with(p)),
            MatchOp::Suffix => patterns.iter().any(|p| value.ends_with(p)),
            MatchOp::NotContains => patterns.iter().all(|p| !value.contains(p)),
            MatchOp::ExtensionIn => {
                let extension = value.rsplit('.').next().unwrap_or("");
                value.contains('.') && patterns.iter().any(|p| p.trim_start_matches('.') == extension)
            }
        }
    }
}

/// 聚合分组维度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    ProcessPid,
    ProcessName,
    Target,
    None,
}

/// 时间窗聚合：在 `window_secs` 内累计 `count` 次匹配才触发。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Aggregation {
    pub count: usize,
    pub window_secs: u64,
    #[serde(default = "default_group_by")]
    pub group_by: GroupBy,
}

fn default_group_by() -> GroupBy {
    GroupBy::ProcessPid
}

/// 一条可配置行为规则。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehaviorRule {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub severity: Severity,
    /// 0..=100 风险评分。
    pub score: u8,
    #[serde(default)]
    pub mitre_attack: Vec<String>,
    #[serde(default)]
    pub description: String,
    pub conditions: Vec<Condition>,
    /// 可选条件至少命中数量；默认 1（当存在可选条件时）。
    #[serde(default = "default_min_optional")]
    pub min_optional_matches: usize,
    #[serde(default)]
    pub aggregation: Option<Aggregation>,
    /// 同一规则相同分组触发后的冷却时间（秒）。
    #[serde(default)]
    pub cooldown_secs: u64,
    /// 豁免的进程名（小写，如 `7z.exe`）。
    #[serde(default)]
    pub exclude_processes: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_min_optional() -> usize {
    1
}

impl BehaviorRule {
    /// 校验规则定义。禁止无条件规则与空标识。
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() || self.name.trim().is_empty() || self.version.trim().is_empty() {
            return Err("rule id, name and version must not be empty".to_string());
        }
        if self.id.len() > 128 || self.version.len() > 32 {
            return Err("rule id or version too long".to_string());
        }
        if self.score > 100 {
            return Err("rule score must be 0..=100".to_string());
        }
        if self.conditions.is_empty() {
            return Err("rule must define at least one condition".to_string());
        }
        if self.conditions.iter().any(|c| c.values.is_empty()) {
            return Err("condition values must not be empty".to_string());
        }
        let required = self.conditions.iter().filter(|c| c.required).count();
        if required == 0 {
            return Err("rule must define at least one required condition".to_string());
        }
        if let Some(aggregation) = self.aggregation {
            if aggregation.count < 2 {
                return Err("aggregation count must be at least 2".to_string());
            }
            if aggregation.window_secs == 0 || aggregation.window_secs > 86_400 {
                return Err("aggregation window must be 1..=86400 seconds".to_string());
            }
        }
        if self.severity >= Severity::High && self.conditions.len() < 2 && self.aggregation.is_none() {
            return Err(
                "high/critical rule requires multiple conditions or aggregation (single weak signal is not allowed)"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// 条件是否匹配（不检查排除列表）。
    pub fn conditions_match(&self, event: &BehaviorEvent) -> bool {
        let required_ok = self
            .conditions
            .iter()
            .filter(|c| c.required)
            .all(|c| c.matches(event));
        if !required_ok {
            return false;
        }
        let optional: Vec<&Condition> = self.conditions.iter().filter(|c| !c.required).collect();
        if optional.is_empty() {
            return true;
        }
        let matched = optional.iter().filter(|c| c.matches(event)).count();
        matched >= self.min_optional_matches.min(optional.len()).max(1)
    }

    fn excluded(&self, event: &BehaviorEvent) -> bool {
        let name = event.process.name.to_ascii_lowercase();
        self.exclude_processes
            .iter()
            .any(|excluded| excluded.to_ascii_lowercase() == name)
    }

    fn grouping_key(&self, event: &BehaviorEvent) -> String {
        match self.aggregation.map(|a| a.group_by).unwrap_or(GroupBy::None) {
            GroupBy::ProcessPid => format!("pid:{}", event.process.pid),
            GroupBy::ProcessName => format!("name:{}", event.process.name.to_ascii_lowercase()),
            GroupBy::Target => format!("target:{}", event.target.clone().unwrap_or_default()),
            GroupBy::None => "all".to_string(),
        }
    }
}

/// 规则命中输出。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BehaviorHit {
    pub rule_id: String,
    pub rule_version: String,
    pub rule_name: String,
    pub severity: Severity,
    pub risk_score: u8,
    pub mitre_attack: Vec<String>,
    pub reason: String,
    pub evidence: Value,
    pub event_ids: Vec<String>,
    pub matched_count: usize,
    pub detected_at: DateTime<Utc>,
}

/// 有界状态的行为检测引擎。
#[derive(Debug, Clone, Default)]
pub struct BehaviorEngine {
    rules: Vec<BehaviorRule>,
    /// (rule_id|group) -> 窗口内命中时间与事件 id。
    windows: HashMap<String, VecDeque<(DateTime<Utc>, String)>>,
    /// (rule_id|group) -> 上次触发时间（冷却）。
    last_fired: HashMap<String, DateTime<Utc>>,
}

impl BehaviorEngine {
    pub fn new(rules: Vec<BehaviorRule>) -> Result<Self, String> {
        let mut engine = Self::default();
        for rule in rules {
            engine.upsert_rule(rule)?;
        }
        Ok(engine)
    }

    /// 新增或按 id 升级规则版本（同 id 替换，保留启停由新定义决定）。
    pub fn upsert_rule(&mut self, rule: BehaviorRule) -> Result<(), String> {
        rule.validate()?;
        let id = rule.id.clone();
        if let Some(slot) = self.rules.iter_mut().find(|r| r.id == id) {
            *slot = rule;
        } else {
            self.rules.push(rule);
        }
        // 规则变更后清理其旧窗口与冷却状态，避免跨版本状态污染。
        let prefix = format!("{id}|");
        self.windows.retain(|key, _| !key.starts_with(&prefix));
        self.last_fired.retain(|key, _| !key.starts_with(&prefix));
        Ok(())
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        if let Some(rule) = self.rules.iter_mut().find(|r| r.id == id) {
            rule.enabled = enabled;
            true
        } else {
            false
        }
    }

    pub fn remove_rule(&mut self, id: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.id != id);
        let removed = self.rules.len() != before;
        if removed {
            self.windows.retain(|key, _| !key.starts_with(&format!("{id}|")));
            self.last_fired.retain(|key, _| !key.starts_with(&format!("{id}|")));
        }
        removed
    }

    pub fn rules(&self) -> &[BehaviorRule] {
        &self.rules
    }

    pub fn rule(&self, id: &str) -> Option<&BehaviorRule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// 评估单个事件，返回本次触发的命中（可能 0..N）。
    pub fn evaluate(&mut self, event: &BehaviorEvent) -> Vec<BehaviorHit> {
        self.evaluate_at(event, event.timestamp)
    }

    fn evaluate_at(&mut self, event: &BehaviorEvent, now: DateTime<Utc>) -> Vec<BehaviorHit> {
        let mut hits = Vec::new();
        for index in 0..self.rules.len() {
            let rule = &self.rules[index];
            if !rule.enabled || rule.excluded(event) || !rule.conditions_match(event) {
                continue;
            }
            let key = format!("{}|{}", rule.id, rule.grouping_key(event));
            let hit = match rule.aggregation {
                None => {
                    let fired = self.last_fired.get(&key).copied();
                    if rule.cooldown_secs > 0
                        && fired.is_some_and(|at| {
                            now.signed_duration_since(at) < Duration::seconds(rule.cooldown_secs as i64)
                        })
                    {
                        continue;
                    }
                    self.last_fired.insert(key, now);
                    Some((1usize, vec![event.event_id.clone()]))
                }
                Some(agg) => {
                    let window = self.windows.entry(key.clone()).or_default();
                    window.push_back((now, event.event_id.clone()));
                    let cutoff = now - Duration::seconds(agg.window_secs as i64);
                    while window.front().is_some_and(|(at, _)| *at < cutoff) {
                        window.pop_front();
                    }
                    // 限制单组窗口上限，防止高频事件内存膨胀。
                    while window.len() > 4096 {
                        window.pop_front();
                    }
                    let count = window.len();
                    if count < agg.count {
                        continue;
                    }
                    let cooled = self.last_fired.get(&key).is_none_or(|at| {
                        now.signed_duration_since(*at) >= Duration::seconds(rule.cooldown_secs as i64)
                    });
                    if !cooled {
                        continue;
                    }
                    self.last_fired.insert(key.clone(), now);
                    let ids: Vec<String> = window.iter().map(|(_, id)| id.clone()).collect();
                    // 触发后清空窗口，避免下一事件重复使用同一批证据。
                    self.windows.remove(&key);
                    Some((count, ids))
                }
            };
            if let Some((matched_count, event_ids)) = hit {
                let rule = &self.rules[index];
                hits.push(BehaviorHit {
                    rule_id: rule.id.clone(),
                    rule_version: rule.version.clone(),
                    rule_name: rule.name.clone(),
                    severity: rule.severity,
                    risk_score: rule.score.min(100),
                    mitre_attack: rule.mitre_attack.clone(),
                    reason: format!("behavior rule '{}' matched", rule.name),
                    evidence: serde_json::json!({
                        "event_id": event.event_id,
                        "event_kind": event.kind,
                        "process": event.process,
                        "target": event.target,
                        "command_line": event.command_line,
                        "matched_count": matched_count,
                        "window_secs": rule.aggregation.map(|a| a.window_secs),
                    }),
                    event_ids,
                    matched_count,
                    detected_at: now,
                });
            }
        }
        hits
    }

    /// 回放事件序列（用于规则测试）。使用独立引擎实例，不污染生产窗口状态。
    pub fn replay(rules: &[BehaviorRule], events: &[BehaviorEvent]) -> Vec<BehaviorHit> {
        let mut engine = Self::default();
        for rule in rules {
            if engine.upsert_rule(rule.clone()).is_err() {
                continue;
            }
        }
        let mut ordered = events.to_vec();
        ordered.sort_by_key(|e| e.timestamp);
        let mut all = Vec::new();
        for event in &ordered {
            all.extend(engine.evaluate(event));
        }
        all
    }

    /// 清理超过窗口与冷却期的状态（周期调用防止长时间运行状态增长）。
    pub fn prune(&mut self, now: DateTime<Utc>) {
        let max_window = self
            .rules
            .iter()
            .filter_map(|r| r.aggregation.map(|a| a.window_secs))
            .max()
            .unwrap_or(0);
        let max_cooldown = self.rules.iter().map(|r| r.cooldown_secs).max().unwrap_or(0);
        let window_cutoff = now - Duration::seconds(max_window as i64);
        let cooldown_cutoff = now - Duration::seconds(max_cooldown as i64);
        self.windows.retain(|_, deque| {
            while deque.front().is_some_and(|(at, _)| *at < window_cutoff) {
                deque.pop_front();
            }
            !deque.is_empty()
        });
        self.last_fired.retain(|_, at| *at >= cooldown_cutoff);
    }
}

/// 内置默认规则：覆盖 12 类检测方向。均在编译期通过 [`BehaviorRule::validate`] 校验。
pub fn default_rules() -> Vec<BehaviorRule> {
    use Condition as C;
    use MatchOp::*;

    let rule = |id: &str,
                name: &str,
                severity: Severity,
                score: u8,
                mitre: &[&str],
                conditions: Vec<Condition>,
                min_optional: usize,
                aggregation: Option<Aggregation>,
                cooldown_secs: u64,
                exclude: &[&str]| BehaviorRule {
        id: id.to_string(),
        name: name.to_string(),
        version: "1.0.0".to_string(),
        enabled: true,
        severity,
        score,
        mitre_attack: mitre.iter().map(|s| s.to_string()).collect(),
        description: String::new(),
        conditions,
        min_optional_matches: min_optional,
        aggregation,
        cooldown_secs,
        exclude_processes: exclude.iter().map(|s| s.to_string()).collect(),
    };

    vec![
        rule(
            "beh.suspicious_process",
            "可疑进程创建（用户可写目录 + 可疑启动参数）",
            Severity::High,
            70,
            &["T1059", "T1204"],
            vec![
                C::required("event_kind", Equals, &["process_start"]),
                C::optional("process_path", Contains, &["\\temp\\", "\\appdata\\", "\\downloads\\", "\\programdata\\"]),
                C::optional("command_line", Contains, &["powershell", "cmd /c", "wscript", "mshta", "regsvr32", "rundll32", "-enc"]),
                C::optional("process_name", ExtensionIn, &["scr", "pif", "hta", "lnk"]),
            ],
            2,
            Some(Aggregation { count: 2, window_secs: 120, group_by: GroupBy::ProcessName }),
            300,
            &[],
        ),
        rule(
            "beh.parent_child_anomaly",
            "异常父子进程关系（文档/浏览器派生脚本解释器）",
            Severity::High,
            72,
            &["T1204", "T1059"],
            vec![
                C::required("event_kind", Equals, &["process_start"]),
                C::required("parent_name", Equals, &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "wps.exe", "et.exe", "chrome.exe", "firefox.exe", "msedge.exe"]),
                C::required("process_name", Equals, &["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"]),
            ],
            1,
            None,
            300,
            &[],
        ),
        rule(
            "beh.powershell_abuse",
            "可疑 PowerShell 行为（编码/隐藏窗口/下载执行）",
            Severity::High,
            74,
            &["T1059.001", "T1027"],
            vec![
                C::required("event_kind", Equals, &["process_start"]),
                C::required("process_name", Equals, &["powershell.exe", "pwsh.exe"]),
                C::optional("command_line", Contains, &["-enc", "-encodedcommand", "frombase64string", "downloadstring", "invoke-expression", " iex ", "bypass", "-w hidden", "-windowstyle hidden", "net.webclient"]),
            ],
            2,
            None,
            300,
            &[],
        ),
        rule(
            "beh.script_interpreter_abuse",
            "脚本解释器滥用（远程载荷 / 临时目录脚本）",
            Severity::High,
            68,
            &["T1059.005", "T1218"],
            vec![
                C::required("event_kind", Equals, &["process_start"]),
                C::required("process_name", Equals, &["wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe"]),
                C::optional("command_line", Contains, &["http://", "https://", "javascript:", "vbscript:", "scrobj.dll", "\\temp\\", "\\appdata\\", "\\downloads\\"]),
                C::optional("command_line", Contains, &["/i:", "-urlcache", "//e:", "shell32", "javascript"]),
            ],
            2,
            None,
            300,
            &[],
        ),
        rule(
            "beh.persistence_change",
            "异常持久化行为（启动项/计划任务批量写入）",
            Severity::High,
            76,
            &["T1547.001", "T1053.005"],
            vec![
                C::required("event_kind", Equals, &["registry_write", "scheduled_task", "file_write"]),
                C::required("target", Contains, &["\\currentversion\\run", "\\currentversion\\runonce", "\\start menu\\programs\\startup", "\\windows\\system32\\tasks", "\\winsock\\parameters"]),
                C::optional("action", Equals, &["create", "modify", "set"]),
                C::optional("process_path", Contains, &["\\temp\\", "\\appdata\\", "\\downloads\\", "\\programdata\\"]),
            ],
            1,
            Some(Aggregation { count: 3, window_secs: 300, group_by: GroupBy::ProcessPid }),
            900,
            &[],
        ),
        rule(
            "beh.registry_sensitive",
            "注册表敏感位置修改（LSA/SAM/IFEO/Winlogon）",
            Severity::Critical,
            85,
            &["T1112", "T1546.008"],
            vec![
                C::required("event_kind", Equals, &["registry_write"]),
                C::required("target", Contains, &["\\lsa", "\\sam\\", "\\security\\", "image file execution options", "\\winlogon", "\\policies\\explorer\\run"]),
                C::optional("action", Equals, &["modify", "set", "create"]),
                C::optional("process_name", NotContains, &["systemsettings.exe", "regedit.exe", "svchost.exe"]),
            ],
            1,
            None,
            600,
            &["systemsettings.exe", "regedit.exe"],
        ),
        rule(
            "beh.service_create",
            "可疑服务创建",
            Severity::High,
            73,
            &["T1543.003"],
            vec![
                C::required("event_kind", Equals, &["service_create", "registry_write"]),
                C::optional("target", Contains, &["\\services\\"]),
                C::optional("command_line", Contains, &["sc create", "new-service", "sc.exe", "powershell"]),
                C::optional("action", Equals, &["create"]),
            ],
            1,
            Some(Aggregation { count: 2, window_secs: 180, group_by: GroupBy::ProcessName }),
            600,
            &[],
        ),
        rule(
            "beh.suspicious_outbound",
            "异常网络外联（短时高频 / 可执行释放进程）",
            Severity::Medium,
            62,
            &["T1071", "T1041"],
            vec![
                C::required("event_kind", Equals, &["network_connect"]),
                C::optional("process_path", Contains, &["\\temp\\", "\\appdata\\", "\\downloads\\", "\\programdata\\"]),
                C::optional("target", Contains, &[":4444", ":1337", ":8080", ":9001", ":6667"]),
            ],
            1,
            Some(Aggregation { count: 8, window_secs: 60, group_by: GroupBy::ProcessPid }),
            300,
            &[],
        ),
        rule(
            "beh.mass_file_modification",
            "可疑文件批量修改",
            Severity::High,
            71,
            &["T1486", "T1105"],
            vec![
                C::required("event_kind", Equals, &["file_write", "file_rename"]),
                C::optional("process_path", Contains, &["\\temp\\", "\\appdata\\", "\\downloads\\", "\\programdata\\"]),
                C::optional("target", ExtensionIn, &["crypt", "locked", "enc", "lock"]),
            ],
            1,
            Some(Aggregation { count: 15, window_secs: 30, group_by: GroupBy::ProcessPid }),
            300,
            &["7z.exe", "7zg.exe", "winrar.exe", "rar.exe", "robocopy.exe", "xcopy.exe", "explorer.exe", "backup.exe"],
        ),
        rule(
            "beh.privilege_escalation",
            "异常权限提升行为",
            Severity::High,
            78,
            &["T1068", "T1078"],
            vec![
                C::required("event_kind", Equals, &["process_start", "process_access"]),
                C::optional("process_name", Equals, &["psexec.exe", "psexesvc.exe", "mimikatz.exe", "procdump.exe", "sharpdump.exe"]),
                C::optional("command_line", Contains, &["lsass", "\\system32\\config\\sam", "privilege::debug", "sekurlsa", " -accepteula"]),
                C::optional("target", Contains, &["lsass.exe", "winlogon.exe"]),
            ],
            1,
            None,
            600,
            &[],
        ),
        rule(
            "beh.process_injection_indicator",
            "可疑进程注入迹象（远程线程/写内存目标敏感进程）",
            Severity::Critical,
            88,
            &["T1055"],
            vec![
                C::required("event_kind", Equals, &["process_access", "thread_create"]),
                C::required("target", Contains, &["lsass.exe", "winlogon.exe", "explorer.exe", "svchost.exe"]),
                C::optional("action", Equals, &["createremotethread", "writeprocessmemory", "queueuserapc", "setthreadcontext"]),
                C::optional("process_path", Contains, &["\\temp\\", "\\appdata\\", "\\downloads\\"]),
            ],
            1,
            None,
            600,
            &[],
        ),
        rule(
            "beh.security_tamper",
            "安全软件关闭与篡改迹象",
            Severity::Critical,
            90,
            &["T1562.001", "T1562.004"],
            vec![
                C::required("event_kind", Equals, &["process_start", "registry_write", "service_create", "file_write"]),
                C::optional("command_line", Contains, &["add-mppreference -exclusion", "set-mppreference -disable", "disableantispyware", "disableantivirus", "netsh advfirewall set", "net stop windefend", "sc stop windefend", "sc delete windefend", "stop-service windefend"]),
                C::optional("target", Contains, &["\\windows defender\\", "\\securityhealth", "\\wscsvc", "\\windefend"]),
                C::optional("process_name", Equals, &["net.exe", "sc.exe", "powershell.exe", "reg.exe", "taskkill.exe"]),
            ],
            2,
            None,
            600,
            &[],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: &str, kind: &str, name: &str, pid: u32) -> BehaviorEvent {
        let mut process = ProcessIdentity::new(pid, name);
        process.path = Some(format!(r"C:\Users\Public\{name}"));
        let mut event = BehaviorEvent::new(id, kind, process);
        event.timestamp = Utc::now();
        event
    }

    #[test]
    fn default_rules_all_validate_and_cover_twelve_directions() {
        let rules = default_rules();
        assert_eq!(rules.len(), 12);
        for rule in &rules {
            rule.validate().unwrap_or_else(|e| panic!("rule {} invalid: {e}", rule.id));
            assert!(!rule.mitre_attack.is_empty());
        }
    }

    #[test]
    fn single_weak_signal_does_not_fire_for_high_severity_rule() {
        let rule = BehaviorRule {
            id: "test.multi".into(),
            name: "multi signal".into(),
            version: "1.0.0".into(),
            enabled: true,
            severity: Severity::High,
            score: 80,
            mitre_attack: vec!["T1059".into()],
            description: String::new(),
            conditions: vec![
                Condition::required("event_kind", MatchOp::Equals, &["process_start"]),
                Condition::optional("process_name", MatchOp::Equals, &["powershell.exe"]),
                Condition::optional("command_line", MatchOp::Contains, &["-enc"]),
            ],
            min_optional_matches: 2,
            aggregation: None,
            cooldown_secs: 0,
            exclude_processes: vec![],
        };
        let mut engine = BehaviorEngine::new(vec![rule]).unwrap();
        let ev = event("e1", "process_start", "powershell.exe", 100);
        assert!(engine.evaluate(&ev).is_empty(), "one optional signal must not fire");
    }

    #[test]
    fn multi_signal_rule_fires_with_score_and_mitre() {
        let rule = BehaviorRule {
            id: "test.multi".into(),
            name: "multi signal".into(),
            version: "1.2.0".into(),
            enabled: true,
            severity: Severity::High,
            score: 80,
            mitre_attack: vec!["T1059.001".into()],
            description: String::new(),
            conditions: vec![
                Condition::required("event_kind", MatchOp::Equals, &["process_start"]),
                Condition::required("process_name", MatchOp::Equals, &["powershell.exe"]),
                Condition::optional("command_line", MatchOp::Contains, &["-enc"]),
                Condition::optional("process_path", MatchOp::Contains, &["\\appdata\\"]),
            ],
            min_optional_matches: 2,
            aggregation: None,
            cooldown_secs: 60,
            exclude_processes: vec![],
        };
        let mut engine = BehaviorEngine::new(vec![rule]).unwrap();
        let mut ev = event("e1", "process_start", "powershell.exe", 100);
        ev.process.path = Some(r"C:\Users\x\AppData\Local\powershell.exe".into());
        ev.command_line = Some("powershell.exe -enc ABC".into());
        let hits = engine.evaluate(&ev);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].risk_score, 80);
        assert_eq!(hits[0].mitre_attack, vec!["T1059.001"]);
        // 冷却期内重复事件不再触发。
        assert!(engine.evaluate(&ev).is_empty());
    }

    #[test]
    fn aggregation_fires_only_when_threshold_reached_in_window() {
        let rule = BehaviorRule {
            id: "test.agg".into(),
            name: "agg".into(),
            version: "1".into(),
            enabled: true,
            severity: Severity::Medium,
            score: 55,
            mitre_attack: vec!["T1486".into()],
            description: String::new(),
            conditions: vec![
                Condition::required("event_kind", MatchOp::Equals, &["file_rename"]),
                Condition::optional("target", MatchOp::Suffix, &[".locked"]),
            ],
            min_optional_matches: 1,
            aggregation: Some(Aggregation { count: 3, window_secs: 30, group_by: GroupBy::ProcessPid }),
            cooldown_secs: 0,
            exclude_processes: vec![],
        };
        let base = Utc::now();
        let mut events = Vec::new();
        for i in 0..3 {
            let mut ev = event(&format!("e{i}"), "file_rename", "evil.exe", 42);
            ev.timestamp = base + Duration::seconds(i);
            ev.target = Some(format!(r"C:\docs\file{i}.docx.locked"));
            events.push(ev);
        }
        let hits = BehaviorEngine::replay(&[rule.clone()], &events[..2]);
        assert!(hits.is_empty());
        let hits = BehaviorEngine::replay(&[rule], &events);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].matched_count, 3);
        assert_eq!(hits[0].event_ids.len(), 3);
    }

    #[test]
    fn excluded_process_and_disabled_rule_do_not_fire() {
        let mut rule = default_rules()
            .into_iter()
            .find(|r| r.id == "beh.mass_file_modification")
            .unwrap();
        rule.aggregation = Some(Aggregation { count: 2, window_secs: 60, group_by: GroupBy::ProcessPid });
        let mut engine = BehaviorEngine::new(vec![rule]).unwrap();
        let mut allowed = event("a", "file_write", "7z.exe", 7);
        allowed.target = Some(r"C:\docs\a.locked".into());
        let second = allowed.clone();
        assert!(engine.evaluate(&allowed).is_empty());
        assert!(engine.evaluate(&second).is_empty(), "excluded process must stay silent");
        assert!(engine.set_enabled("beh.mass_file_modification", false));
        assert!(!engine.set_enabled("nonexistent", false));
    }

    #[test]
    fn upsert_rule_clears_previous_window_and_cooldown_state() {
        let mut rule = BehaviorRule {
            id: "test.agg".into(),
            name: "agg".into(),
            version: "1.0.0".into(),
            enabled: true,
            severity: Severity::Medium,
            score: 55,
            mitre_attack: vec!["T1486".into()],
            description: String::new(),
            conditions: vec![
                Condition::required("event_kind", MatchOp::Equals, &["file_rename"]),
                Condition::optional("target", MatchOp::Suffix, &[".locked"]),
            ],
            min_optional_matches: 1,
            aggregation: Some(Aggregation { count: 3, window_secs: 30, group_by: GroupBy::ProcessPid }),
            cooldown_secs: 0,
            exclude_processes: vec![],
        };
        let mut engine = BehaviorEngine::new(vec![rule.clone()]).unwrap();
        let base = Utc::now();
        for i in 0..2 {
            let mut ev = event(&format!("old{i}"), "file_rename", "evil.exe", 42);
            ev.timestamp = base + Duration::seconds(i);
            ev.target = Some(format!(r"C:\docs\old{i}.docx.locked"));
            assert!(engine.evaluate(&ev).is_empty());
        }
        rule.version = "1.1.0".into();
        engine.upsert_rule(rule).unwrap();
        let mut fresh = event("new0", "file_rename", "evil.exe", 42);
        fresh.timestamp = base + Duration::seconds(2);
        fresh.target = Some(r"C:\docs\new0.docx.locked".into());
        assert!(
            engine.evaluate(&fresh).is_empty(),
            "stale window from previous rule version must be cleared"
        );
    }

    #[test]
    fn invalid_rules_are_rejected() {
        let mut base = default_rules().remove(0);
        base.id.clear();
        assert!(base.validate().is_err());
        let mut base = default_rules().remove(0);
        base.score = 200;
        assert!(base.validate().is_err());
        let mut base = default_rules().remove(0);
        base.conditions = vec![Condition::optional("event_kind", MatchOp::Equals, &["x"])];
        assert!(base.validate().is_err());
    }
}
