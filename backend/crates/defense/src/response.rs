//! 统一自动响应编排器（Response Orchestrator）。
//!
//! 所有检测模块只提交 [`ThreatEvent`]；是否响应、执行哪些动作、是否需要显式确认
//! 全部由本模块依据 [`ResponsePolicy`] 决策，检测模块不得绕过策略引擎直接执行系统操作。
//!
//! 能力：自动/人工响应、风险评分门槛、高风险操作显式授权、幂等键、超时、失败重试、
//! 回滚与结构化结果（供 API 层写入 `response_action` 审计表）。

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::ThreatEvent;

/// 响应动作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionType {
    RecordEvent,
    CreateAlert,
    TerminateProcess,
    QuarantineFile,
    BlockNetwork,
    DisablePersistence,
    RestoreFile,
    RevokeRule,
}

impl ActionType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RecordEvent => "record_event",
            Self::CreateAlert => "create_alert",
            Self::TerminateProcess => "terminate_process",
            Self::QuarantineFile => "quarantine_file",
            Self::BlockNetwork => "block_network",
            Self::DisablePersistence => "disable_persistence",
            Self::RestoreFile => "restore_file",
            Self::RevokeRule => "revoke_rule",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "record_event" => Some(Self::RecordEvent),
            "create_alert" => Some(Self::CreateAlert),
            "terminate_process" => Some(Self::TerminateProcess),
            "quarantine_file" => Some(Self::QuarantineFile),
            "block_network" => Some(Self::BlockNetwork),
            "disable_persistence" => Some(Self::DisablePersistence),
            "restore_file" => Some(Self::RestoreFile),
            "revoke_rule" => Some(Self::RevokeRule),
            _ => None,
        }
    }

    /// 高风险系统操作：必须显式确认（人工或策略显式授权）。
    pub fn is_high_risk(self) -> bool {
        matches!(
            self,
            Self::TerminateProcess
                | Self::QuarantineFile
                | Self::BlockNetwork
                | Self::DisablePersistence
                | Self::RestoreFile
        )
    }

    /// 回滚时对应的逆动作（仅对可逆动作有意义）。
    pub fn inverse(self) -> Option<Self> {
        match self {
            Self::QuarantineFile => Some(Self::RestoreFile),
            Self::BlockNetwork => Some(Self::RevokeRule),
            Self::DisablePersistence => Some(Self::RevokeRule),
            _ => None,
        }
    }
}

/// 响应策略（可持久化）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponsePolicy {
    /// 总开关；关闭时仅记录事件与告警，不执行任何主动操作。
    pub enabled: bool,
    /// 后台自动响应 worker 开关。默认关闭：必须通过策略显式配置为 true
    /// 才会由后台任务消费 `threat_event` 中待处理事件并执行自动动作。
    #[serde(default)]
    pub auto_respond_enabled: bool,
    pub auto_terminate: bool,
    pub auto_quarantine: bool,
    pub auto_block_network: bool,
    pub auto_disable_persistence: bool,
    /// 自动响应最低风险评分（0..=100）。
    pub min_score_for_auto: u8,
    /// 即使满足自动条件，执行高风险动作仍需显式确认。
    pub require_confirmation_for_high_risk: bool,
    /// 失败重试次数（总尝试次数 = 1 + retries）。
    pub max_retries: u32,
    /// 单动作超时秒数。
    pub action_timeout_secs: u64,
}

impl Default for ResponsePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_respond_enabled: false,
            auto_terminate: true,
            auto_quarantine: true,
            auto_block_network: true,
            auto_disable_persistence: false,
            min_score_for_auto: 70,
            require_confirmation_for_high_risk: true,
            max_retries: 2,
            action_timeout_secs: 15,
        }
    }
}

impl ResponsePolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.min_score_for_auto > 100 {
            return Err("min_score_for_auto must be 0..=100".to_string());
        }
        if self.max_retries > 5 {
            return Err("max_retries must be <= 5".to_string());
        }
        if self.action_timeout_secs == 0 || self.action_timeout_secs > 300 {
            return Err("action_timeout_secs must be 1..=300".to_string());
        }
        Ok(())
    }
}

/// 计划中的单个动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedAction {
    pub action_type: ActionType,
    pub target: String,
    /// automatic | manual
    pub policy_level: String,
    /// 真表示在执行前仍需调用方传入显式授权。
    pub requires_confirmation: bool,
    pub reason: String,
}

/// 响应计划。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponsePlan {
    pub threat_event_id: String,
    pub risk_score: u8,
    pub actions: Vec<PlannedAction>,
}

impl ResponsePlan {
    /// 可在无额外确认的情况下自动执行的动作。
    pub fn auto_executable(&self) -> Vec<&PlannedAction> {
        self.actions
            .iter()
            .filter(|a| a.policy_level == "automatic" && !a.requires_confirmation)
            .collect()
    }

    /// 需要人工确认的动作。
    pub fn confirmation_required(&self) -> Vec<&PlannedAction> {
        self.actions.iter().filter(|a| a.requires_confirmation).collect()
    }
}

/// `execute` 幂等跳过时的固定原因文本：表示该动作此前已在本进程内成功执行。
/// 持久化层据此把 skipped 记录按 succeeded 落库，避免重启后重复执行危险动作。
pub const IDEMPOTENT_SKIP_REASON: &str = "already completed (idempotent skip)";

/// 计算幂等键：相同威胁 + 动作 + 目标只执行一次。
pub fn idempotency_key(threat_event_id: &str, action: ActionType, target: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(threat_event_id.as_bytes());
    hasher.update([0]);
    hasher.update(action.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(target.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// 动作执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOutcome {
    pub threat_event_id: String,
    pub action_type: ActionType,
    pub target: String,
    pub idempotency_key: String,
    /// succeeded | failed | skipped | pending_confirmation
    pub status: String,
    pub attempts: u32,
    /// 执行器返回的引用（如隔离记录 id / 防火墙规则名 / 备份路径）。
    pub result: Option<String>,
    pub error: Option<String>,
}

/// 系统动作执行器（由 API/服务层用真实系统调用实现）。
#[async_trait]
pub trait ResponseExecutor: Send + Sync {
    async fn execute(&self, action_type: ActionType, target: &str) -> Result<String, String>;
    async fn rollback(
        &self,
        action_type: ActionType,
        target: &str,
        result_ref: &str,
    ) -> Result<(), String>;
}

/// 响应编排器：持有已成功动作的幂等缓存（幂等键 → 执行结果引用）。
#[derive(Debug, Default)]
pub struct ResponseOrchestrator {
    completed: std::collections::HashMap<String, String>,
}

impl ResponseOrchestrator {
    pub fn new() -> Self {
        Self::default()
    }

    /// 根据策略与授权状态规划响应动作。`authorized = true` 表示调用方已显式确认高风险操作。
    pub fn plan(
        &self,
        policy: &ResponsePolicy,
        event: &ThreatEvent,
        authorized: bool,
    ) -> ResponsePlan {
        let mut actions = Vec::new();
        // 记录事件与生成告警始终是低风险动作，不受自动响应开关限制。
        actions.push(PlannedAction {
            action_type: ActionType::RecordEvent,
            target: event.id.clone(),
            policy_level: "automatic".to_string(),
            requires_confirmation: false,
            reason: "persist threat event".to_string(),
        });
        actions.push(PlannedAction {
            action_type: ActionType::CreateAlert,
            target: event.id.clone(),
            policy_level: "automatic".to_string(),
            requires_confirmation: false,
            reason: "raise alert for threat event".to_string(),
        });
        if !policy.enabled {
            return ResponsePlan {
                threat_event_id: event.id.clone(),
                risk_score: event.risk_score,
                actions,
            };
        }

        let auto_eligible = event.risk_score >= policy.min_score_for_auto;
        let mut push = |action_type: ActionType, target: String, reason: &str| {
            if target.trim().is_empty() {
                return;
            }
            let high_risk = action_type.is_high_risk();
            // 低于自动响应门槛的高风险动作绝不允许自动执行：
            // 即使策略关闭了“高风险必须确认”，也只能以需确认的人工动作出现，
            // 否则 `execute` 会因 `requires_confirmation == false` 直接执行它。
            let automatic = auto_eligible && !(high_risk && policy.require_confirmation_for_high_risk);
            let requires_confirmation = high_risk
                && !authorized
                && (policy.require_confirmation_for_high_risk || !auto_eligible);
            actions.push(PlannedAction {
                action_type,
                target,
                policy_level: if automatic && !requires_confirmation {
                    "automatic".to_string()
                } else {
                    "manual".to_string()
                },
                requires_confirmation,
                reason: reason.to_string(),
            });
        };

        let threat_type = event.threat_type.to_ascii_lowercase();
        let is_ransomware = event.source_module == "ransomware" || threat_type.contains("ransom");
        let is_persistence = threat_type.contains("persist") || threat_type.contains("registry");

        if policy.auto_terminate {
            if let Some(process) = &event.process_identity {
                push(
                    ActionType::TerminateProcess,
                    process.pid.to_string(),
                    "terminate malicious or suspicious process",
                );
            }
        }
        if policy.auto_quarantine {
            if let Some(file) = &event.file_identity {
                if file.path.trim().is_empty() || (!is_ransomware && event.risk_score < 60) {
                    // 低风险线索不隔离文件，避免误伤。
                } else {
                    push(
                        ActionType::QuarantineFile,
                        file.path.clone(),
                        "quarantine malicious file",
                    );
                }
            }
        }
        if policy.auto_block_network {
            if let Some(network) = &event.network_info {
                let target = network
                    .domain
                    .clone()
                    .or_else(|| {
                        network.remote_ip.as_ref().map(|ip| match network.remote_port {
                            Some(port) => format!("{ip}:{port}"),
                            None => ip.clone(),
                        })
                    })
                    .unwrap_or_default();
                push(ActionType::BlockNetwork, target, "block malicious network access");
            }
        }
        if policy.auto_disable_persistence && is_persistence {
            let target = event
                .rule_id
                .clone()
                .or_else(|| event.process_identity.as_ref().and_then(|p| p.path.clone()))
                .or_else(|| event.network_info.as_ref().and_then(|n| n.domain.clone()))
                .unwrap_or_else(|| event.id.clone());
            push(
                ActionType::DisablePersistence,
                target,
                "disable suspicious persistence entry",
            );
        }
        // 已授权的人工请求可附加恢复动作（由 API 传入 target 时通过 plan_manual 构造）。
        if !authorized {
            for action in &mut actions {
                if action.action_type.is_high_risk() && policy.require_confirmation_for_high_risk {
                    action.policy_level = "manual".to_string();
                    action.requires_confirmation = true;
                }
            }
        }
        ResponsePlan {
            threat_event_id: event.id.clone(),
            risk_score: event.risk_score,
            actions,
        }
    }

    /// 人工发起的单动作计划（必须显式 `confirmed = true` 才可执行高风险操作）。
    pub fn plan_manual(
        &self,
        event_id: &str,
        action_type: ActionType,
        target: &str,
        confirmed: bool,
    ) -> Result<PlannedAction, String> {
        if target.trim().is_empty() {
            return Err("action target must not be empty".to_string());
        }
        if action_type.is_high_risk() && !confirmed {
            return Err("high-risk action requires explicit confirmation".to_string());
        }
        Ok(PlannedAction {
            action_type,
            target: target.to_string(),
            policy_level: "manual".to_string(),
            requires_confirmation: false,
            reason: format!("manual action for threat event {event_id}"),
        })
    }

    /// 执行计划：按幂等键去重、超时控制、失败重试；返回每个动作的结果。
    pub async fn execute(
        &mut self,
        plan: &ResponsePlan,
        executor: &dyn ResponseExecutor,
        policy: &ResponsePolicy,
    ) -> Vec<ActionOutcome> {
        let mut outcomes = Vec::new();
        for action in &plan.actions {
            let key = idempotency_key(&plan.threat_event_id, action.action_type, &action.target);
            if let Some(previous_result) = self.completed.get(&key) {
                outcomes.push(ActionOutcome {
                    threat_event_id: plan.threat_event_id.clone(),
                    action_type: action.action_type,
                    target: action.target.clone(),
                    idempotency_key: key,
                    status: "skipped".to_string(),
                    attempts: 0,
                    result: Some(previous_result.clone()),
                    error: Some(IDEMPOTENT_SKIP_REASON.to_string()),
                });
                continue;
            }
            if action.requires_confirmation {
                outcomes.push(ActionOutcome {
                    threat_event_id: plan.threat_event_id.clone(),
                    action_type: action.action_type,
                    target: action.target.clone(),
                    idempotency_key: key,
                    status: "pending_confirmation".to_string(),
                    attempts: 0,
                    result: None,
                    error: Some("high-risk action awaiting explicit confirmation".to_string()),
                });
                continue;
            }
            let max_attempts = 1 + policy.max_retries.min(5);
            let mut attempts = 0;
            let mut last_error = None;
            let mut result_ref = None;
            let timeout = Duration::from_secs(policy.action_timeout_secs.max(1));
            while attempts < max_attempts {
                attempts += 1;
                match tokio::time::timeout(timeout, executor.execute(action.action_type, &action.target))
                    .await
                {
                    Ok(Ok(value)) => {
                        result_ref = Some(value);
                        last_error = None;
                        break;
                    }
                    Ok(Err(error)) => last_error = Some(error),
                    Err(_) => last_error = Some(format!("action timed out after {}s", timeout.as_secs())),
                }
                if attempts < max_attempts {
                    tokio::time::sleep(Duration::from_millis(50 * attempts as u64)).await;
                }
            }
            match (result_ref, last_error) {
                (Some(result), _) => {
                    self.completed.insert(key.clone(), result.clone());
                    outcomes.push(ActionOutcome {
                        threat_event_id: plan.threat_event_id.clone(),
                        action_type: action.action_type,
                        target: action.target.clone(),
                        idempotency_key: key,
                        status: "succeeded".to_string(),
                        attempts,
                        result: Some(result),
                        error: None,
                    });
                }
                (None, error) => outcomes.push(ActionOutcome {
                    threat_event_id: plan.threat_event_id.clone(),
                    action_type: action.action_type,
                    target: action.target.clone(),
                    idempotency_key: key,
                    status: "failed".to_string(),
                    attempts,
                    result: None,
                    error,
                }),
            }
        }
        outcomes
    }

    /// 回滚已成功的动作。需要原动作的执行结果引用（如隔离记录 id）。
    pub async fn rollback(
        &mut self,
        outcome: &ActionOutcome,
        executor: &dyn ResponseExecutor,
    ) -> Result<(), String> {
        if outcome.status != "succeeded" {
            return Err("only succeeded actions can be rolled back".to_string());
        }
        let Some(inverse) = outcome.action_type.inverse() else {
            return Err("action has no rollback operation".to_string());
        };
        let result_ref = outcome
            .result
            .clone()
            .ok_or_else(|| "missing result reference for rollback".to_string())?;
        executor.rollback(inverse, &outcome.target, &result_ref).await?;
        self.completed.remove(&outcome.idempotency_key);
        Ok(())
    }

    pub fn is_completed(&self, key: &str) -> bool {
        self.completed.contains_key(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use crate::identity::{FileIdentity, SignatureInfo, SignatureStatus};
    use crate::model::{NetworkInfo, ProcessIdentity, Severity, SourceModule};

    struct MockExecutor {
        calls: AtomicUsize,
        fail_first: AtomicUsize,
        executed: Mutex<Vec<(String, String)>>,
    }

    impl MockExecutor {
        fn new(fail_first: usize) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                fail_first: AtomicUsize::new(fail_first),
                executed: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl ResponseExecutor for MockExecutor {
        async fn execute(&self, action_type: ActionType, target: &str) -> Result<String, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let remaining = self.fail_first.load(Ordering::SeqCst);
            if remaining > 0 {
                self.fail_first.store(remaining - 1, Ordering::SeqCst);
                return Err("transient failure".to_string());
            }
            self.executed
                .lock()
                .unwrap()
                .push((action_type.as_str().to_string(), target.to_string()));
            Ok(format!("ref:{}", action_type.as_str()))
        }

        async fn rollback(&self, action_type: ActionType, _target: &str, _result: &str) -> Result<(), String> {
            self.executed
                .lock()
                .unwrap()
                .push((format!("rollback:{}", action_type.as_str()), String::new()));
            Ok(())
        }
    }

    fn threat(score: u8) -> ThreatEvent {
        ThreatEvent::new(SourceModule::Yara, "malware", Severity::High, score, "test")
            .with_file(FileIdentity {
                path: r"C:\Users\Public\evil.exe".into(),
                sha256: "a".repeat(64),
                size: 100,
                created_at: None,
                modified_at: None,
                pe: None,
                pe_error: None,
                signature: SignatureInfo {
                    status: SignatureStatus::NotSigned,
                    signer: None,
                    issuer: None,
                    detail: None,
                },
            })
            .with_process(ProcessIdentity::new(4242, "evil.exe"))
            .with_network(NetworkInfo {
                remote_ip: Some("203.0.113.9".into()),
                remote_port: Some(443),
                protocol: Some("tcp".into()),
                domain: None,
            })
    }

    #[tokio::test]
    async fn high_risk_actions_require_confirmation_by_default() {
        let orchestrator = ResponseOrchestrator::new();
        let policy = ResponsePolicy::default();
        let event = threat(90);
        let plan = orchestrator.plan(&policy, &event, false);
        assert_eq!(plan.auto_executable().len(), 2, "only record+alert auto execute");
        assert_eq!(plan.confirmation_required().len(), 3);
        let mut orchestrator = orchestrator;
        let executor = MockExecutor::new(0);
        let outcomes = orchestrator.execute(&plan, &executor, &policy).await;
        assert_eq!(outcomes.iter().filter(|o| o.status == "pending_confirmation").count(), 3);
        assert_eq!(outcomes.iter().filter(|o| o.status == "succeeded").count(), 2);
        // 未确认的高风险动作未被执行。
        assert_eq!(executor.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn authorized_execution_is_idempotent_and_retries() {
        let policy = ResponsePolicy {
            require_confirmation_for_high_risk: false,
            max_retries: 2,
            ..ResponsePolicy::default()
        };
        let event = threat(90);
        let mut orchestrator = ResponseOrchestrator::new();
        let plan = orchestrator.plan(&policy, &event, false);
        assert_eq!(plan.auto_executable().len(), 5);
        let executor = MockExecutor::new(1); // 第一次失败，重试成功
        let outcomes = orchestrator.execute(&plan, &executor, &policy).await;
        assert!(outcomes.iter().all(|o| o.status == "succeeded"), "{outcomes:?}");
        let terminate = outcomes
            .iter()
            .find(|o| o.action_type == ActionType::TerminateProcess)
            .unwrap();
        assert_eq!(terminate.target, "4242");
        assert!(
            outcomes.iter().any(|o| o.attempts == 2),
            "transient failure must be retried: {outcomes:?}"
        );

        // 相同计划再次执行：全部幂等跳过。
        let calls_before = executor.calls.load(Ordering::SeqCst);
        let again = orchestrator.execute(&plan, &executor, &policy).await;
        assert!(again.iter().all(|o| o.status == "skipped"));
        assert_eq!(executor.calls.load(Ordering::SeqCst), calls_before);
    }

    #[tokio::test]
    async fn low_score_and_disabled_policy_do_not_auto_execute() {
        let orchestrator = ResponseOrchestrator::new();
        let policy = ResponsePolicy::default();
        let plan = orchestrator.plan(&policy, &threat(30), false);
        assert_eq!(plan.auto_executable().len(), 2);
        assert!(plan
            .actions
            .iter()
            .filter(|a| a.action_type.is_high_risk())
            .all(|a| a.policy_level == "manual" && a.requires_confirmation),
            "low score must not auto-execute high-risk actions: {:?}",
            plan.actions);

        let disabled = ResponsePolicy { enabled: false, ..ResponsePolicy::default() };
        let plan = orchestrator.plan(&disabled, &threat(99), true);
        assert_eq!(plan.actions.len(), 2, "disabled policy only records and alerts");
    }

    #[tokio::test]
    async fn below_threshold_high_risk_actions_never_auto_execute_without_confirmation_requirement() {
        // 策略关闭“高风险必须确认”时，低于 min_score_for_auto 的高风险动作仍不得自动执行。
        let policy = ResponsePolicy {
            require_confirmation_for_high_risk: false,
            min_score_for_auto: 70,
            ..ResponsePolicy::default()
        };
        let mut orchestrator = ResponseOrchestrator::new();
        let plan = orchestrator.plan(&policy, &threat(30), false);
        assert_eq!(plan.auto_executable().len(), 2, "only record+alert auto execute");
        assert!(plan
            .actions
            .iter()
            .filter(|a| a.action_type.is_high_risk())
            .all(|a| a.policy_level == "manual" && a.requires_confirmation));
        let executor = MockExecutor::new(0);
        let outcomes = orchestrator.execute(&plan, &executor, &policy).await;
        assert_eq!(outcomes.iter().filter(|o| o.status == "succeeded").count(), 2);
        // score=30 且非勒索：不生成 QuarantineFile，仅 TerminateProcess + BlockNetwork 需确认。
        assert_eq!(plan.actions.iter().filter(|a| a.action_type.is_high_risk()).count(), 2);
        assert_eq!(
            outcomes.iter().filter(|o| o.status == "pending_confirmation").count(),
            2
        );
        assert_eq!(executor.calls.load(Ordering::SeqCst), 2, "high-risk actions must not run");
    }

    #[tokio::test]
    async fn manual_action_requires_confirmation_and_can_rollback() {
        let mut orchestrator = ResponseOrchestrator::new();
        let err = orchestrator
            .plan_manual("e1", ActionType::QuarantineFile, r"C:\tmp\a.exe", false)
            .unwrap_err();
        assert!(err.contains("confirmation"));
        let action = orchestrator
            .plan_manual("e1", ActionType::QuarantineFile, r"C:\tmp\a.exe", true)
            .unwrap();
        let plan = ResponsePlan {
            threat_event_id: "e1".into(),
            risk_score: 90,
            actions: vec![action],
        };
        let executor = MockExecutor::new(0);
        let outcomes = orchestrator
            .execute(&plan, &executor, &ResponsePolicy::default())
            .await;
        assert_eq!(outcomes[0].status, "succeeded");
        orchestrator.rollback(&outcomes[0], &executor).await.unwrap();
        let executed = executor.executed.lock().unwrap();
        assert!(executed.iter().any(|(a, _)| a == "rollback:restore_file"));
    }

    #[tokio::test]
    async fn failing_action_exhausts_retries_and_reports_failure() {
        let policy = ResponsePolicy {
            max_retries: 2,
            require_confirmation_for_high_risk: false,
            ..ResponsePolicy::default()
        };
        let mut orchestrator = ResponseOrchestrator::new();
        let action = orchestrator
            .plan_manual("e2", ActionType::TerminateProcess, "1234", true)
            .unwrap();
        let plan = ResponsePlan { threat_event_id: "e2".into(), risk_score: 95, actions: vec![action] };
        let executor = MockExecutor::new(10);
        let outcomes = orchestrator.execute(&plan, &executor, &policy).await;
        assert_eq!(outcomes[0].status, "failed");
        assert_eq!(outcomes[0].attempts, 3);
        assert!(!orchestrator.is_completed(&outcomes[0].idempotency_key));
    }

    #[test]
    fn auto_respond_worker_is_disabled_by_default_and_serde_compatible() {
        let policy = ResponsePolicy::default();
        assert!(!policy.auto_respond_enabled, "background auto response must default to off");
        let legacy: ResponsePolicy = serde_json::from_str("{}").unwrap();
        assert!(!legacy.auto_respond_enabled, "missing field must deserialize as disabled");
        let enabled: ResponsePolicy =
            serde_json::from_str(r#"{"auto_respond_enabled": true}"#).unwrap();
        assert!(enabled.auto_respond_enabled);
    }

    #[test]
    fn policy_validation_and_action_parsing() {
        let mut policy = ResponsePolicy::default();
        policy.validate().unwrap();
        policy.min_score_for_auto = 101;
        assert!(policy.validate().is_err());
        for action in [
            ActionType::RecordEvent,
            ActionType::CreateAlert,
            ActionType::TerminateProcess,
            ActionType::QuarantineFile,
            ActionType::BlockNetwork,
            ActionType::DisablePersistence,
            ActionType::RestoreFile,
            ActionType::RevokeRule,
        ] {
            assert_eq!(ActionType::parse(action.as_str()), Some(action));
        }
        assert!(ActionType::QuarantineFile.is_high_risk());
        assert!(!ActionType::RecordEvent.is_high_risk());
    }
}
