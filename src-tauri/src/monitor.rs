//! 后台轮询：同步托盘状态到后端 health/online，监听 Critical/High 新告警并弹
//! Windows 通知（同规则/对象短时间只弹一次，点击打开主窗口并定位）。

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tauri::{AppHandle, Manager};

use crate::api_client;
use crate::backend_manager::BackendManager;
use crate::tray::{self, ProtectionFlags, TrayRuntime, TrayState};

const STATUS_INTERVAL: Duration = Duration::from_secs(5);
const ALERT_INTERVAL: Duration = Duration::from_secs(8);
/// 同一规则 × 同一对象的通知去重窗口（秒）。
const NOTIFY_DEDUP_WINDOW: Duration = Duration::from_secs(120);
const SEEN_CAPACITY: usize = 512;
const NOTIFIED_CAPACITY: usize = 1024;
/// 首次轮询最多读取的历史告警数（仅用于建立已见基线，不通知）。
const ALERT_POLL_LIMIT: u16 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertItem {
    pub event_id: String,
    pub rule_id: String,
    pub risk_level: String,
    pub reason: String,
    /// 去重对象：优先进程实例 ID，缺省用进程无关的全局键。
    pub target: String,
}

impl AlertItem {
    pub fn from_json(value: &Value) -> Option<Self> {
        let event_id = value.get("event_id")?.as_str()?.trim().to_string();
        if event_id.is_empty() {
            return None;
        }
        let rule_id = value
            .get("rule_id")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let risk_level = value
            .get("risk_level")
            .and_then(Value::as_str)
            .unwrap_or("medium")
            .to_string();
        let reason = value
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("检测到安全风险")
            .to_string();
        let target = value
            .get("process_instance_id")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .unwrap_or("global")
            .to_string();
        Some(Self {
            event_id,
            rule_id,
            risk_level,
            reason,
            target,
        })
    }

    pub fn is_notifiable(&self) -> bool {
        matches!(self.risk_level.as_str(), "critical" | "high")
    }
}

/// 告警通知去重判定（纯逻辑，便于单测）。
pub struct AlertNotifier {
    seeded: bool,
    seen: HashSet<String>,
    order: VecDeque<String>,
    notified: HashMap<String, Instant>,
    window: Duration,
}

impl AlertNotifier {
    pub fn new(window: Duration) -> Self {
        Self {
            seeded: false,
            seen: HashSet::new(),
            order: VecDeque::new(),
            notified: HashMap::new(),
            window,
        }
    }

    fn mark_seen(&mut self, event_id: &str) {
        if !self.seen.insert(event_id.to_string()) {
            return;
        }
        self.order.push_back(event_id.to_string());
        while self.order.len() > SEEN_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
    }

    /// 投喂一批告警（按接口顺序，通常新→旧）。返回本次应弹通知的告警。
    ///
    /// 首次成功轮询只建立基线、不通知，避免启动时对历史告警轰炸。
    pub fn ingest(&mut self, items: &[AlertItem], now: Instant) -> Vec<AlertItem> {
        if !self.seeded {
            for item in items {
                self.mark_seen(&item.event_id);
            }
            self.seeded = true;
            return Vec::new();
        }
        let mut fresh: Vec<AlertItem> = Vec::new();
        for item in items {
            if self.seen.contains(&item.event_id) {
                continue;
            }
            self.mark_seen(&item.event_id);
            if item.is_notifiable() {
                fresh.push(item.clone());
            }
        }
        // 接口新→旧，通知按旧→新发出更符合时间顺序。
        fresh.reverse();
        let mut to_notify = Vec::new();
        for item in fresh {
            let key = format!("{}|{}", item.rule_id, item.target);
            if let Some(last) = self.notified.get(&key) {
                if now.duration_since(*last) < self.window {
                    continue;
                }
            }
            self.notified.insert(key, now);
            to_notify.push(item);
        }
        if self.notified.len() > NOTIFIED_CAPACITY {
            let cutoff = now.checked_sub(self.window).unwrap_or(now);
            self.notified.retain(|_, at| *at >= cutoff);
        }
        to_notify
    }
}

fn backend(handle: &AppHandle) -> (u16, String) {
    let manager = handle.state::<Arc<BackendManager>>();
    api_client::token_of(manager.inner())
}

/// 启动托盘状态轮询与告警通知轮询线程。
pub fn spawn_monitors(app: AppHandle) {
    let status_app = app.clone();
    std::thread::Builder::new()
        .name("aegirn-tray-status".to_string())
        .spawn(move || loop {
            poll_status_once(&status_app);
            std::thread::sleep(STATUS_INTERVAL);
        })
        .ok();
    std::thread::Builder::new()
        .name("aegirn-alert-poll".to_string())
        .spawn(move || {
            let mut notifier = AlertNotifier::new(NOTIFY_DEDUP_WINDOW);
            loop {
                poll_alerts_once(&app, &mut notifier);
                std::thread::sleep(ALERT_INTERVAL);
            }
        })
        .ok();
}

fn poll_status_once(app: &AppHandle) {
    let (port, token) = backend(app);
    let health = api_client::request_json(port, &token, "GET", "/api/v1/health", None);
    let health_status = health
        .as_ref()
        .filter(|response| response.status == 200)
        .and_then(|response| response.json.as_ref())
        .and_then(|json| json.get("status"))
        .and_then(Value::as_str);
    let state = TrayState::from_health_status(health_status);

    let flags = api_client::request_json(port, &token, "GET", "/api/v1/protection/policy", None)
        .filter(|response| response.status == 200)
        .and_then(|response| response.json)
        .and_then(|json| serde_json::from_value::<ProtectionFlags>(json).ok());

    // 同步到共享快照：离线时 flags 置空，菜单项禁用。
    if let Some(runtime) = app.try_state::<TrayRuntime>() {
        if let Ok(mut snapshot) = runtime.snapshot.lock() {
            snapshot.state = state;
            snapshot.flags = flags;
        }
    }
    tray::apply_tray_state(app, state, flags);
}

fn poll_alerts_once(app: &AppHandle, notifier: &mut AlertNotifier) {
    let (port, token) = backend(app);
    let path = format!("/api/v1/risk-events?limit={ALERT_POLL_LIMIT}");
    let Some(response) = api_client::request_json(port, &token, "GET", &path, None) else {
        return;
    };
    if response.status != 200 {
        return;
    }
    let Some(items) = response
        .json
        .as_ref()
        .and_then(|json| json.get("items"))
        .and_then(Value::as_array)
    else {
        return;
    };
    let alerts: Vec<AlertItem> = items.iter().filter_map(AlertItem::from_json).collect();
    let due = notifier.ingest(&alerts, Instant::now());
    // 限制单次通知数量，防止极端堆积时连续弹窗。
    for alert in due.into_iter().take(5) {
        show_alert_toast(app, &alert);
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let mut truncated: String = text.chars().take(max_chars).collect();
    truncated.push('…');
    truncated
}

#[cfg(windows)]
fn show_alert_toast(app: &AppHandle, alert: &AlertItem) {
    use tauri_winrt_notification::{Duration as ToastDuration, Toast};

    let level = if alert.risk_level == "critical" { "严重" } else { "高危" };
    let title = format!("AEGIRN {level}告警");
    let body = truncate_chars(&alert.reason, 120);
    let detail = format!("规则：{} · 点击查看并定位", alert.rule_id);
    let handle = app.clone();
    let event_id = alert.event_id.clone();
    let toast = Toast::new(Toast::POWERSHELL_APP_ID)
        .title(&title)
        .text1(&body)
        .text2(&detail)
        .duration(ToastDuration::Long)
        .on_activated(move |_| {
            tray::open_alert(&handle, &event_id);
            Ok(())
        });
    if let Err(error) = toast.show() {
        eprintln!("[aegirn] windows toast failed: {error}");
    }
}

#[cfg(not(windows))]
fn show_alert_toast(_app: &AppHandle, _alert: &AlertItem) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, level: &str, rule: &str, target: &str) -> AlertItem {
        AlertItem {
            event_id: id.to_string(),
            rule_id: rule.to_string(),
            risk_level: level.to_string(),
            reason: "reason".to_string(),
            target: target.to_string(),
        }
    }

    #[test]
    fn parses_alert_item_with_defaults() {
        let value = serde_json::json!({
            "event_id": "e1",
            "rule_id": "net.high_conn_rate",
            "risk_level": "high",
            "reason": "连接频次异常",
            "process_instance_id": "p1"
        });
        let item = AlertItem::from_json(&value).unwrap();
        assert_eq!(item.target, "p1");
        assert!(item.is_notifiable());
        let value = serde_json::json!({"event_id": "e2", "risk_level": "low"});
        let item = AlertItem::from_json(&value).unwrap();
        assert_eq!(item.target, "global");
        assert!(!item.is_notifiable());
    }

    #[test]
    fn first_poll_seeds_without_notifying() {
        let mut notifier = AlertNotifier::new(Duration::from_secs(120));
        let now = Instant::now();
        let items = vec![item("a", "critical", "r1", "p1"), item("b", "high", "r2", "p2")];
        assert!(notifier.ingest(&items, now).is_empty());
        assert!(notifier.ingest(&items, now).is_empty());
    }

    #[test]
    fn new_critical_and_high_are_notified_but_medium_is_not() {
        let mut notifier = AlertNotifier::new(Duration::from_secs(120));
        let now = Instant::now();
        notifier.ingest(&[], now);
        let fresh = notifier.ingest(
            &[
                item("n1", "critical", "r1", "p1"),
                item("n2", "high", "r2", "p2"),
                item("n3", "medium", "r3", "p3"),
            ],
            now,
        );
        // 输入按接口顺序（新→旧），通知按旧→新发出。
        let ids: Vec<&str> = fresh.iter().map(|a| a.event_id.as_str()).collect();
        assert_eq!(ids, vec!["n2", "n1"]);
        // 已见告警不重复通知。
        assert!(notifier
            .ingest(&[item("n1", "critical", "r1", "p1")], now)
            .is_empty());
    }

    #[test]
    fn same_rule_and_target_is_deduped_within_window_then_notifies_again() {
        let mut notifier = AlertNotifier::new(Duration::from_secs(120));
        let now = Instant::now();
        notifier.ingest(&[], now);
        let first = notifier.ingest(&[item("e1", "high", "r1", "p1")], now);
        assert_eq!(first.len(), 1);
        // 同规则同对象，窗口内（新事件 ID 也不同）不再通知。
        let second = notifier.ingest(&[item("e2", "high", "r1", "p1")], now + Duration::from_secs(30));
        assert!(second.is_empty());
        // 不同对象仍通知。
        let third = notifier.ingest(&[item("e3", "high", "r1", "p2")], now + Duration::from_secs(31));
        assert_eq!(third.len(), 1);
        // 超过窗口后同规则同对象恢复通知。
        let fourth = notifier.ingest(&[item("e4", "critical", "r1", "p1")], now + Duration::from_secs(200));
        assert_eq!(fourth.len(), 1);
    }

    #[test]
    fn truncation_is_char_safe() {
        assert_eq!(truncate_chars("中文测试", 2), "中文…");
        assert_eq!(truncate_chars("短", 5), "短");
    }
}
