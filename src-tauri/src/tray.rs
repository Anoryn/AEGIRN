//! 系统托盘：三态图标（正常/降级/异常）、菜单（打开主窗口 / 暂停恢复防护 / 退出）、
//! 关闭窗口最小化到托盘（不退出后台服务）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::image::Image;
use tauri::menu::{MenuBuilder, MenuItem, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Wry};

use crate::api_client;
use crate::backend_manager::BackendManager;

pub const TRAY_ID: &str = "main-tray";
pub const MENU_OPEN: &str = "tray-open";
pub const MENU_PAUSE: &str = "tray-pause";
pub const MENU_QUIT: &str = "tray-quit";

/// 托盘图标尺寸（像素）。
const ICON_SIZE: u32 = 32;

/// 真正退出标志：由托盘“退出”菜单置位，窗口关闭事件据此决定是否拦截。
static QUITTING: AtomicBool = AtomicBool::new(false);

/// 托盘三态，与后端 `/api/v1/health` 的 status 同步。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState {
    Normal,
    Degraded,
    Abnormal,
}

impl TrayState {
    pub fn from_health_status(status: Option<&str>) -> Self {
        match status {
            Some("healthy") => Self::Normal,
            Some("degraded") => Self::Degraded,
            _ => Self::Abnormal,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "正常",
            Self::Degraded => "降级",
            Self::Abnormal => "异常",
        }
    }

    /// RGBA 颜色（与界面 lime 主题一致；红=异常、黄=降级、绿=正常）。
    pub fn rgba(self) -> [u8; 4] {
        match self {
            Self::Normal => [193, 250, 113, 255],
            Self::Degraded => [250, 196, 80, 255],
            Self::Abnormal => [240, 90, 90, 255],
        }
    }

    /// 生成 32x32 RGBA 图标（透明背景 + 实心圆）。
    pub fn icon_rgba(self) -> Vec<u8> {
        let color = self.rgba();
        let size = ICON_SIZE as f32;
        let center = (size - 1.0) / 2.0;
        let radius = 13.0f32;
        let inner = 5.0f32;
        let mut pixels = vec![0u8; (ICON_SIZE * ICON_SIZE * 4) as usize];
        for y in 0..ICON_SIZE {
            for x in 0..ICON_SIZE {
                let dx = x as f32 - center;
                let dy = y as f32 - center;
                let distance = (dx * dx + dy * dy).sqrt();
                let index = ((y * ICON_SIZE + x) * 4) as usize;
                if distance <= radius {
                    if distance <= inner {
                        // 中心白点提高小尺寸下的辨识度。
                        pixels[index..index + 4].copy_from_slice(&[255, 255, 255, 255]);
                    } else {
                        pixels[index..index + 4].copy_from_slice(&color);
                    }
                }
            }
        }
        pixels
    }

    pub fn tooltip(self) -> String {
        format!("AEGIRN：服务{}", self.label())
    }

    fn image(self) -> Image<'static> {
        Image::new_owned(self.icon_rgba(), ICON_SIZE, ICON_SIZE)
    }
}

/// 防护策略开关（与后端 `ProtectionFlags` JSON 对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtectionFlags {
    pub paused: bool,
    pub behavior_correlation: bool,
    pub malicious_file_drop: bool,
    pub persistence_monitoring: bool,
    pub large_file_monitoring: bool,
}

impl Default for ProtectionFlags {
    fn default() -> Self {
        Self {
            paused: false,
            behavior_correlation: true,
            malicious_file_drop: true,
            persistence_monitoring: true,
            large_file_monitoring: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TraySnapshot {
    pub state: TrayState,
    pub flags: Option<ProtectionFlags>,
}

impl Default for TraySnapshot {
    fn default() -> Self {
        Self {
            state: TrayState::Abnormal,
            flags: None,
        }
    }
}

/// 托盘运行时共享状态（由状态轮询线程写入、菜单事件与命令读取）。
pub struct TrayRuntime {
    pub snapshot: Mutex<TraySnapshot>,
}

impl TrayRuntime {
    pub fn new() -> Self {
        Self {
            snapshot: Mutex::new(TraySnapshot::default()),
        }
    }
}

/// 保存暂停/恢复菜单项句柄，供轮询线程更新文案与可用性。
pub struct TrayMenuHandle {
    pub pause_item: MenuItem<Wry>,
}

pub fn pause_label(flags: Option<ProtectionFlags>) -> &'static str {
    match flags {
        Some(flags) if flags.paused => "恢复防护",
        _ => "暂停防护",
    }
}

/// 标记退出并关闭应用（后台 Windows 服务不受影响，继续采集）。
pub fn quit_app(app: &AppHandle) {
    QUITTING.store(true, Ordering::SeqCst);
    app.exit(0);
}

/// 关闭窗口请求：未显式退出时拦截并隐藏到托盘。
pub fn should_minimize_to_tray() -> bool {
    !QUITTING.load(Ordering::SeqCst)
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// 点击通知后展示主窗口，并通知前端定位到对应告警。
pub fn open_alert(app: &AppHandle, event_id: &str) {
    show_main_window(app);
    let payload = serde_json::json!({ "event_id": event_id });
    if let Err(error) = app.emit("aegirn://open-alert", payload) {
        eprintln!("[aegirn] failed to emit open-alert event: {error}");
    }
}

/// 更新托盘图标 / 提示文案 / 暂停菜单项。
pub fn apply_tray_state(app: &AppHandle, state: TrayState, flags: Option<ProtectionFlags>) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_icon(Some(state.image()));
        let tooltip = match (state, flags) {
            (TrayState::Normal, Some(flags)) if flags.paused => {
                "AEGIRN：服务正常（防护已暂停）".to_string()
            }
            (TrayState::Abnormal, _) => "AEGIRN：服务异常或未连接".to_string(),
            (_, _) => state.tooltip(),
        };
        let _ = tray.set_tooltip(Some(tooltip));
    }
    if let Some(handle) = app.try_state::<TrayMenuHandle>() {
        let _ = handle.pause_item.set_text(pause_label(flags));
        let _ = handle.pause_item.set_enabled(flags.is_some());
    }
    if let Some(runtime) = app.try_state::<TrayRuntime>() {
        if let Ok(mut snapshot) = runtime.snapshot.lock() {
            snapshot.state = state;
            snapshot.flags = flags;
        }
    }
}

/// 创建托盘图标与菜单。必须在主线程（setup）调用。
pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let pause_item = MenuItemBuilder::with_id(MENU_PAUSE, "暂停防护")
        .enabled(false)
        .build(app)?;
    let open_item = MenuItemBuilder::with_id(MENU_OPEN, "打开主窗口").build(app)?;
    let quit_item = MenuItemBuilder::with_id(MENU_QUIT, "退出").build(app)?;
    let menu = MenuBuilder::new(app)
        .item(&open_item)
        .separator()
        .item(&pause_item)
        .separator()
        .item(&quit_item)
        .build()?;

    app.manage(TrayMenuHandle {
        pause_item: pause_item.clone(),
    });

    let initial = TrayState::Abnormal;
    TrayIconBuilder::with_id(TRAY_ID)
        .icon(initial.image())
        .tooltip("AEGIRN：正在检查服务")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            MENU_OPEN => show_main_window(app),
            MENU_PAUSE => {
                let handle = app.clone();
                std::thread::spawn(move || toggle_pause(&handle));
            }
            MENU_QUIT => quit_app(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

fn backend(handle: &AppHandle) -> (u16, String) {
    let manager = handle.state::<Arc<BackendManager>>();
    api_client::token_of(manager.inner())
}

/// 菜单“暂停/恢复防护”：读取当前策略 → 翻转 paused → PUT 写回并刷新托盘状态。
pub fn toggle_pause(app: &AppHandle) {
    let (port, token) = backend(app);
    let Some(current) = api_client::request_json(port, &token, "GET", "/api/v1/protection/policy", None)
    else {
        eprintln!("[aegirn] pause toggle failed: backend unreachable");
        return;
    };
    if current.status != 200 {
        eprintln!("[aegirn] pause toggle failed: policy GET status {}", current.status);
        return;
    }
    let Some(flags_value) = current.json else {
        return;
    };
    let Ok(mut flags) = serde_json::from_value::<ProtectionFlags>(flags_value) else {
        eprintln!("[aegirn] pause toggle failed: unexpected policy payload");
        return;
    };
    flags.paused = !flags.paused;
    let body = serde_json::to_value(flags).ok();
    match api_client::request_json(
        port,
        &token,
        "PUT",
        "/api/v1/protection/policy",
        body.as_ref(),
    ) {
        Some(response) if response.status == 200 => {
            let updated = response
                .json
                .and_then(|value| serde_json::from_value::<ProtectionFlags>(value).ok())
                .unwrap_or(flags);
            let runtime_state = app
                .try_state::<TrayRuntime>()
                .and_then(|runtime| runtime.snapshot.lock().ok().map(|snapshot| snapshot.state))
                .unwrap_or(TrayState::Normal);
            apply_tray_state(app, runtime_state, Some(updated));
        }
        Some(response) => {
            eprintln!("[aegirn] pause toggle failed: policy PUT status {}", response.status);
        }
        None => eprintln!("[aegirn] pause toggle failed: backend unreachable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_status_maps_to_three_tray_states() {
        assert_eq!(TrayState::from_health_status(Some("healthy")), TrayState::Normal);
        assert_eq!(TrayState::from_health_status(Some("degraded")), TrayState::Degraded);
        assert_eq!(TrayState::from_health_status(Some("unhealthy")), TrayState::Abnormal);
        assert_eq!(TrayState::from_health_status(None), TrayState::Abnormal);
    }

    #[test]
    fn tray_icons_are_distinct_and_well_formed() {
        let normal = TrayState::Normal.icon_rgba();
        let degraded = TrayState::Degraded.icon_rgba();
        let abnormal = TrayState::Abnormal.icon_rgba();
        assert_eq!(normal.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
        assert_ne!(normal, degraded);
        assert_ne!(degraded, abnormal);
        // 角落透明，中心白点。
        assert_eq!(&normal[0..4], &[0, 0, 0, 0]);
        let center = (((ICON_SIZE / 2) * ICON_SIZE + ICON_SIZE / 2) * 4) as usize;
        assert_eq!(&normal[center..center + 4], &[255, 255, 255, 255]);
        // 圆环颜色对应状态。
        let ring = (((ICON_SIZE / 2) * ICON_SIZE + ICON_SIZE / 2 + 9) * 4) as usize;
        assert_eq!(&normal[ring..ring + 4], &TrayState::Normal.rgba());
        assert_eq!(&abnormal[ring..ring + 4], &TrayState::Abnormal.rgba());
    }

    #[test]
    fn pause_label_reflects_paused_flag() {
        assert_eq!(pause_label(None), "暂停防护");
        assert_eq!(pause_label(Some(ProtectionFlags::default())), "暂停防护");
        let paused = ProtectionFlags { paused: true, ..ProtectionFlags::default() };
        assert_eq!(pause_label(Some(paused)), "恢复防护");
    }

    #[test]
    fn protection_flags_roundtrip() {
        let flags = ProtectionFlags { paused: true, ..ProtectionFlags::default() };
        let json = serde_json::to_value(flags).unwrap();
        let decoded: ProtectionFlags = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, flags);
    }
}
