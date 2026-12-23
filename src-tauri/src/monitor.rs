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
/// 单页最多告警数（后端契约：limit 1..=100；时间窗上限 7 天）。
const ALERT_POLL_LIMIT: u16 = 100;
/// 一轮最多续页数，防止异常响应导致死循环。
const MAX_PAGES_PER_POLL: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertItem {
    pub event_id: String,
    pub rule_id: String,
    pub risk_level: String,
    pub reason: String,
    /// 去重对象：优先进程实例 ID，缺省用进程无关的全局键。
    pub target: String,
    /// 事件时间（RFC3339 原始字符串），用于 keyset 续页；缺失则无法构造游标。
    pub event_time: Option<String>,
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
        let event_time = value
            .get("event_time")
            .and_then(Value::as_str)
            .map(str::to_string);
        Some(Self {
            event_id,
            rule_id,
            risk_level,
            reason,
            target,
            event_time,
        })
    }

    pub fn is_notifiable(&self) -> bool {
        matches!(self.risk_level.as_str(), "critical" | "high")
    }

    /// 构造 `after` keyset 游标：`<RFC3339 event_time>|<event_id>`。
    pub fn keyset(&self) -> Option<String> {
        self.event_time
            .as_ref()
            .map(|time| format!("{time}|{}", self.event_id))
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

    /// 事件 ID 是否已在已见集合中（续页边界判定用）。
    pub fn is_seen(&self, event_id: &str) -> bool {
        self.seen.contains(event_id)
    }

    /// 是否已建立首轮基线（首轮只标记已见、不通知）。
    pub fn is_seeded(&self) -> bool {
        self.seeded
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

/// 一次风险事件分页响应（接口按 `event_time` 倒序，新→旧）。
#[derive(Debug, Clone)]
pub(crate) struct AlertPage {
    items: Vec<AlertItem>,
    next_cursor: Option<String>,
}

/// 告警轮询状态：记录已见基线。
///
/// 每轮都从最新一页（`cursor = None`）开始，沿 `next_cursor` 向旧翻页，直到遇到
/// 已见条目或没有下一页。所有页面先缓冲，整轮走通后才一次性投喂 `AlertNotifier`；
/// 任何一页瞬时失败（网络错误 / 非 200 / 解析失败）都丢弃缓冲、不改动已见集合与
/// 边界，下一轮从最新重读，由已见集合去重，既不漏报也不重复弹窗。
pub struct AlertPoller {
    notifier: AlertNotifier,
    /// 已确认读到的最旧告警 keyset（仅诊断 / 续跑参考；不会作为下一轮 `after` 发送）。
    boundary: Option<String>,
}

impl AlertPoller {
    pub fn new(window: Duration) -> Self {
        Self {
            notifier: AlertNotifier::new(window),
            boundary: None,
        }
    }

    /// 当前高水位游标（测试 / 诊断用）。
    // 仅在单测中断言边界推进；lib 静态分析会标记为未使用。
    #[allow(dead_code)]
    pub fn boundary_cursor(&self) -> Option<&str> {
        self.boundary.as_deref()
    }

    /// 事件 ID 是否已在已见集合中（测试断言用）。
    #[allow(dead_code)]
    pub fn has_seen(&self, event_id: &str) -> bool {
        self.notifier.is_seen(event_id)
    }

    /// 拉取并处理一轮新告警。
    ///
    /// `fetch` 按当前游标请求一页；首轮与每轮首页都传 `None`（最新一页）。返回
    /// `None` 表示瞬时失败：本轮不通知任何条目，已见集合 / 边界保持原样。
    pub fn poll<F>(&mut self, mut fetch: F, now: Instant) -> Vec<AlertItem>
    where
        F: FnMut(Option<&str>) -> Option<AlertPage>,
    {
        let first_round = !self.notifier.is_seeded();
        let mut buffer: Vec<AlertItem> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut completed = false;

        for _ in 0..MAX_PAGES_PER_POLL {
            let Some(page) = fetch(cursor.as_deref()) else {
                // 瞬时失败：缓冲丢弃，seen / boundary 保持原样，下一轮从最新重读。
                return Vec::new();
            };
            // 遇到已见条目即到达基线 / 上一轮边界：更旧的条目属于历史，无需再拉。
            let reached_seen = page
                .items
                .iter()
                .any(|item| self.notifier.is_seen(&item.event_id));
            buffer.extend(page.items);
            cursor = page.next_cursor.clone();

            if reached_seen || cursor.is_none() || first_round {
                completed = true;
                break;
            }
        }

        if !completed {
            // 翻页触顶但未走完：本轮不标记任何未读条目，避免下一轮在它们处提前
            // 停止造成永久缺口；下一轮重新从最新开始续走。
            return Vec::new();
        }

        // 整轮成功：按 API 顺序（新→旧）一次性投喂；notifier 内部反转为旧→新并
        // 完成去重 / 单次通知封顶。空缓冲也投喂一次，用于翻首轮基线标记。
        let due = self.notifier.ingest(&buffer, now);
        if let Some(oldest) = buffer.last().and_then(AlertItem::keyset) {
            self.boundary.get_or_insert(oldest);
        }
        due
    }
}

/// 百分号编码 keyset 游标（RFC3339 中的 `:` / `+` 与 `|` 必须转义，
/// 否则 form_urlencoded 会把 `+` 解成空格、`|` 破坏查询串结构）。
fn encode_cursor(cursor: &str) -> String {
    let mut out = String::with_capacity(cursor.len());
    for byte in cursor.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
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
            let mut poller = AlertPoller::new(NOTIFY_DEDUP_WINDOW);
            loop {
                poll_alerts_once(&app, &mut poller);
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

fn poll_alerts_once(app: &AppHandle, poller: &mut AlertPoller) {
    let (port, token) = backend(app);
    let due = poller.poll(
        |cursor| {
            let mut path = format!("/api/v1/risk-events?limit={ALERT_POLL_LIMIT}");
            if let Some(cursor) = cursor {
                path.push_str("&after=");
                path.push_str(&encode_cursor(cursor));
            }
            let response = api_client::request_json(port, &token, "GET", &path, None)?;
            if response.status != 200 {
                return None;
            }
            let json = response.json.as_ref()?;
            let items = json.get("items").and_then(Value::as_array)?;
            let alerts: Vec<AlertItem> = items.iter().filter_map(AlertItem::from_json).collect();
            let next_cursor = json
                .get("next_cursor")
                .and_then(Value::as_str)
                .map(str::to_string);
            Some(AlertPage {
                items: alerts,
                next_cursor,
            })
        },
        Instant::now(),
    );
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
    use std::cell::RefCell;

    fn item(id: &str, level: &str, rule: &str, target: &str) -> AlertItem {
        AlertItem {
            event_id: id.to_string(),
            rule_id: rule.to_string(),
            risk_level: level.to_string(),
            reason: "reason".to_string(),
            target: target.to_string(),
            event_time: None,
        }
    }

    fn item_at(
        id: &str,
        level: &str,
        rule: &str,
        target: &str,
        time: &str,
    ) -> AlertItem {
        AlertItem {
            event_time: Some(time.to_string()),
            ..item(id, level, rule, target)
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

    #[test]
    fn cursor_is_percent_encoded_for_query() {
        assert_eq!(
            encode_cursor("2026-12-23T13:00:00.000000+00:00|9f1b"),
            "2026-12-23T13%3A00%3A00.000000%2B00%3A00%7C9f1b"
        );
    }

    #[test]
    fn poller_first_poll_seeds_without_notifying() {
        let mut poller = AlertPoller::new(Duration::from_secs(120));
        let now = Instant::now();
        let page = AlertPage {
            items: vec![
                item_at("a", "critical", "r1", "p1", "2026-12-23T12:00:00Z"),
                item_at("b", "high", "r2", "p2", "2026-12-23T11:00:00Z"),
            ],
            next_cursor: None,
        };
        assert!(poller.poll(|_| Some(page.clone()), now).is_empty());
        // 首轮已见，再次投喂不重复通知。
        let again = AlertPage {
            items: vec![item_at(
                "a",
                "critical",
                "r1",
                "p1",
                "2026-12-23T12:00:00Z",
            )],
            next_cursor: None,
        };
        assert!(poller.poll(|_| Some(again.clone()), now).is_empty());
        assert_eq!(
            poller.boundary_cursor(),
            Some("2026-12-23T11:00:00Z|b")
        );
    }

    /// 回归 finding 8：25 条较新的中危告警压在一条高危告警之前，单页 20 条会把
    /// 高危永久挡住；跨页续拉必须在后续页找到它并送达。
    #[test]
    fn high_alert_behind_many_newer_alerts_is_notified_across_pages() {
        let mut poller = AlertPoller::new(Duration::from_secs(120));
        let now = Instant::now();

        // 非空基线：首轮只标记已见、不通知。
        let baseline = AlertPage {
            items: vec![item_at(
                "b1",
                "medium",
                "r-b",
                "p-b",
                "2026-12-23T12:30:00Z",
            )],
            next_cursor: None,
        };
        assert!(poller.poll(|_| Some(baseline.clone()), now).is_empty());

        // 第 1 页：25 条较新中危；第 2 页：被压住的高危 h1。
        let page1: Vec<AlertItem> = (1..=25)
            .map(|n| {
                item_at(
                    &format!("f{n}"),
                    "medium",
                    "r-m",
                    "p-m",
                    &format!("2026-12-23T13:{n:02}:00Z"),
                )
            })
            .collect();
        let cursor1 = page1.last().and_then(|item| item.keyset()).unwrap();
        let pages = [
            AlertPage {
                items: page1,
                next_cursor: Some(cursor1.clone()),
            },
            AlertPage {
                items: vec![item_at(
                    "h1",
                    "high",
                    "r-h",
                    "p-h",
                    "2026-12-23T12:00:00Z",
                )],
                next_cursor: None,
            },
        ];
        // 每轮首页必须以 cursor=None（最新一页）请求，而不是把基线游标当作 after 发送。
        let cursors = RefCell::new(Vec::new());
        let index = RefCell::new(0usize);
        let due = poller.poll(
            |cursor| {
                cursors.borrow_mut().push(cursor.map(str::to_string));
                let i = *index.borrow();
                *index.borrow_mut() = i + 1;
                pages.get(i).cloned()
            },
            now,
        );
        assert_eq!(
            &*cursors.borrow(),
            &[None, Some(cursor1)],
            "首页必须取最新一页，续页才用 next_cursor 向旧翻"
        );
        let ids: Vec<&str> = due.iter().map(|alert| alert.event_id.as_str()).collect();
        assert_eq!(ids, vec!["h1"], "被 20+ 较新告警压住的高危必须跨页送达");

        // 已见去重：重放同一批不重复通知。
        let index = RefCell::new(0usize);
        let again = poller.poll(
            |_| {
                let i = *index.borrow();
                *index.borrow_mut() = i + 1;
                pages.get(i).cloned()
            },
            now,
        );
        assert!(again.is_empty());
    }

    /// 瞬时失败不得推进已见集合或边界；重试从最新重读，未确认的高危告警仍能送达。
    #[test]
    fn transient_failure_leaves_seen_and_boundary_untouched_then_retry_delivers() {
        let mut poller = AlertPoller::new(Duration::from_secs(120));
        let now = Instant::now();
        // 空基线首轮。
        poller.poll(
            |_| Some(AlertPage {
                items: vec![],
                next_cursor: None,
            }),
            now,
        );

        let cursor1 = "2026-12-23T13:01:00Z|f1";
        let mut fail_page2 = true;
        // 第 1 轮：首页成功（中危 f1），续页请求瞬时失败。
        let first = poller.poll(
            |cursor| match cursor {
                None => Some(AlertPage {
                    items: vec![item_at(
                        "f1",
                        "medium",
                        "r-m",
                        "p-m",
                        "2026-12-23T13:01:00Z",
                    )],
                    next_cursor: Some(cursor1.to_string()),
                }),
                Some(_) if fail_page2 => {
                    fail_page2 = false;
                    None
                }
                Some(_) => Some(AlertPage {
                    items: vec![item_at(
                        "h1",
                        "high",
                        "r-h",
                        "p-h",
                        "2026-12-23T12:00:00Z",
                    )],
                    next_cursor: None,
                }),
            },
            now,
        );
        assert!(first.is_empty(), "失败轮不得推送尚未确认的高危告警");
        // 失败轮：首页条目不得进入已见集合，边界保持原样。
        assert!(!poller.has_seen("f1"), "失败页条目不得标记为已见");
        assert_eq!(poller.boundary_cursor(), None);

        // 重试：从最新重读，f1 与 h1 重新入缓冲，h1 送达。
        let second = poller.poll(
            |cursor| match cursor {
                None => Some(AlertPage {
                    items: vec![item_at(
                        "f1",
                        "medium",
                        "r-m",
                        "p-m",
                        "2026-12-23T13:01:00Z",
                    )],
                    next_cursor: Some(cursor1.to_string()),
                }),
                Some(_) => Some(AlertPage {
                    items: vec![item_at(
                        "h1",
                        "high",
                        "r-h",
                        "p-h",
                        "2026-12-23T12:00:00Z",
                    )],
                    next_cursor: None,
                }),
            },
            now,
        );
        let ids: Vec<&str> = second.iter().map(|alert| alert.event_id.as_str()).collect();
        assert_eq!(ids, vec!["h1"]);
    }

    /// 续页一旦回到已见条目即停止，避免重复扫描历史。
    #[test]
    fn paging_stops_at_already_seen_boundary() {
        let mut poller = AlertPoller::new(Duration::from_secs(120));
        let now = Instant::now();
        poller.poll(
            |_| Some(AlertPage {
                items: vec![item_at(
                    "s1",
                    "low",
                    "r0",
                    "p0",
                    "2026-12-23T11:00:00Z",
                )],
                next_cursor: None,
            }),
            now,
        );

        let pages = [
            AlertPage {
                items: vec![item_at(
                    "f1",
                    "high",
                    "r1",
                    "p1",
                    "2026-12-23T13:00:00Z",
                )],
                next_cursor: Some("c1".to_string()),
            },
            AlertPage {
                items: vec![item_at(
                    "s1",
                    "low",
                    "r0",
                    "p0",
                    "2026-12-23T11:00:00Z",
                )],
                next_cursor: None,
            },
        ];
        let index = RefCell::new(0usize);
        let due = poller.poll(
            |_| {
                let i = *index.borrow();
                *index.borrow_mut() = i + 1;
                pages.get(i).cloned()
            },
            now,
        );
        let ids: Vec<&str> = due.iter().map(|alert| alert.event_id.as_str()).collect();
        assert_eq!(ids, vec!["f1"]);
    }

    /// 基线之后的轮次不得回溯到基线之前的历史告警：Walker 在已见基线处停止，
    /// 更旧的预基线条目不会被拉取或通知。
    #[test]
    fn pre_baseline_history_is_not_notified() {
        let mut poller = AlertPoller::new(Duration::from_secs(120));
        let now = Instant::now();

        // 首轮基线：b1（较新）、b2（较旧）。
        let baseline = AlertPage {
            items: vec![
                item_at("b1", "medium", "r-b", "p-b", "2026-12-23T12:30:00Z"),
                item_at("b2", "medium", "r-b", "p-b", "2026-12-23T11:00:00Z"),
            ],
            next_cursor: None,
        };
        assert!(poller.poll(|_| Some(baseline.clone()), now).is_empty());

        // 第二轮：P1 新高危 f1 → P2 回到已见 b2 → P3 预基线旧条目 x1（不应被到达）。
        let pages = [
            AlertPage {
                items: vec![item_at(
                    "f1",
                    "high",
                    "r1",
                    "p1",
                    "2026-12-23T13:00:00Z",
                )],
                next_cursor: Some("c-b2".to_string()),
            },
            AlertPage {
                items: vec![item_at(
                    "b2",
                    "medium",
                    "r-b",
                    "p-b",
                    "2026-12-23T11:00:00Z",
                )],
                next_cursor: Some("c-x1".to_string()),
            },
            AlertPage {
                items: vec![item_at(
                    "x1",
                    "high",
                    "r-x",
                    "p-x",
                    "2026-12-23T10:00:00Z",
                )],
                next_cursor: None,
            },
        ];
        let fetches = RefCell::new(0usize);
        let index = RefCell::new(0usize);
        let due = poller.poll(
            |_| {
                *fetches.borrow_mut() += 1;
                let i = *index.borrow();
                *index.borrow_mut() = i + 1;
                pages.get(i).cloned()
            },
            now,
        );
        assert_eq!(*fetches.borrow(), 2, "在已见基线处停止，不得翻到预基线页");
        let ids: Vec<&str> = due.iter().map(|alert| alert.event_id.as_str()).collect();
        assert_eq!(ids, vec!["f1"]);
        assert!(!poller.has_seen("x1"), "预基线条目不得进入已见集合");
    }
}
