//! 面向国内用户的系统安全工具（P2）：启动项、服务、计划任务、已安装软件、
//! 磁盘空间、Windows 更新状态、防火墙规则、摄像头/麦克风权限、浏览器扩展与临时文件清理。
//!
//! 除临时文件清理外均为只读真实枚举；清理操作必须显式 `confirm = true` 且仅作用于
//! `%TEMP%` 下超过 7 天的普通文件，并写入审计日志。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use axum::extract::{Extension, State};
use axum::Json;
use serde::Serialize;
use serde_json::{json, Value};

use crate::audit::{begin, finish, finish_failure, RequestId};
use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// 注册表辅助（仅 Windows）
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use super::*;
    use windows::core::PCWSTR;
    pub use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use windows::Win32::System::Registry::{
        HKEY, KEY_READ, RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
        RegQueryValueExW, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    pub fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn open(root: HKEY, subkey: &str) -> Option<HKEY> {
        let path = wide(subkey);
        let mut handle = HKEY(std::ptr::null_mut());
        let status = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(path.as_ptr()),
                Some(0),
                KEY_READ,
                &mut handle,
            )
        };
        (status.0 == 0).then_some(handle)
    }

    pub fn close(handle: HKEY) {
        unsafe {
            let _ = RegCloseKey(handle);
        }
    }

    pub fn query(handle: HKEY, name: &str) -> Option<(u32, Vec<u8>)> {
        let wide_name = wide(name);
        let mut value_type: REG_VALUE_TYPE = REG_VALUE_TYPE(0);
        let mut size: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                handle,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut value_type),
                None,
                Some(&mut size),
            )
        };
        if status.0 != 0 || size > 1024 * 1024 {
            return None;
        }
        let mut data = vec![0u8; size.max(1) as usize];
        let mut data_size = data.len() as u32;
        let status = unsafe {
            RegQueryValueExW(
                handle,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut value_type),
                Some(data.as_mut_ptr()),
                Some(&mut data_size),
            )
        };
        if status.0 != 0 {
            return None;
        }
        data.truncate(data_size as usize);
        Some((value_type.0, data))
    }

    pub fn decode_string(value_type: u32, data: &[u8]) -> Option<String> {
        if value_type != REG_SZ.0 && value_type != REG_EXPAND_SZ.0 {
            return None;
        }
        let mut units: Vec<u16> = data
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        Some(String::from_utf16_lossy(&units))
    }

    pub fn decode_dword(data: &[u8]) -> Option<u32> {
        (data.len() >= 4).then(|| u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    }

    pub fn get_string(handle: HKEY, name: &str) -> Option<String> {
        query(handle, name).and_then(|(ty, data)| decode_string(ty, &data))
    }

    pub fn get_dword(handle: HKEY, name: &str) -> Option<u32> {
        query(handle, name).and_then(|(ty, data)| {
            (ty == REG_DWORD.0).then(|| decode_dword(&data)).flatten()
        })
    }

    /// 查询完整路径下的单个字符串值。
    pub fn read_string(root: HKEY, subkey: &str, value: &str) -> Option<String> {
        let handle = open(root, subkey)?;
        let result = get_string(handle, value);
        close(handle);
        result
    }

    pub fn enum_subkeys(handle: HKEY) -> Vec<String> {
        let mut names = Vec::new();
        let mut index = 0u32;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let status = unsafe {
                RegEnumKeyExW(
                    handle,
                    index,
                    Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if status.0 != 0 {
                break;
            }
            names.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
            index += 1;
            if names.len() > 5000 {
                break;
            }
        }
        names
    }

    /// 枚举键下全部值：名称 → (类型, 原始数据)。
    pub fn enum_values(handle: HKEY) -> Vec<(String, u32, Vec<u8>)> {
        let mut values = Vec::new();
        let mut index = 0u32;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut value_type: u32 = 0;
            let mut data = vec![0u8; 1024 * 1024];
            let mut data_len = data.len() as u32;
            let status = unsafe {
                RegEnumValueW(
                    handle,
                    index,
                    Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    Some(&mut value_type),
                    Some(data.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            if status.0 != 0 {
                break;
            }
            data.truncate(data_len as usize);
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            values.push((name, value_type, data));
            index += 1;
            if values.len() > 2000 {
                break;
            }
        }
        values
    }

    pub fn roots() -> [(HKEY, &'static str); 2] {
        [(HKEY_LOCAL_MACHINE, "HKLM"), (HKEY_CURRENT_USER, "HKCU")]
    }
}

// ---------------------------------------------------------------------------
// 1. 启动项
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct StartupItem {
    location: String,
    name: String,
    command: String,
}

fn enumerate_startup() -> Vec<StartupItem> {
    let mut items = Vec::new();
    #[cfg(windows)]
    {
        use win::*;
        let run_keys = [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ];
        for (root, root_name) in roots() {
            for key in run_keys {
                if let Some(handle) = open(root, key) {
                    for (name, ty, data) in enum_values(handle) {
                        if let Some(command) = decode_string(ty, &data) {
                            items.push(StartupItem {
                                location: format!("{root_name}\\{key}"),
                                name,
                                command,
                            });
                        }
                    }
                    close(handle);
                }
            }
        }
    }
    // 启动文件夹中的快捷方式/脚本。
    let startup_dirs = [
        std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs\Startup")),
        std::env::var_os("ProgramData").map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs\Startup")),
    ];
    for dir in startup_dirs.into_iter().flatten() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    items.push(StartupItem {
                        location: dir.to_string_lossy().to_string(),
                        name: path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default(),
                        command: path.to_string_lossy().to_string(),
                    });
                }
            }
        }
    }
    items
}

/// GET /api/v1/tools/startup
pub(crate) async fn tools_startup() -> Json<Value> {
    let items = enumerate_startup();
    Json(json!({ "items": items, "total": items.len() }))
}

// ---------------------------------------------------------------------------
// 2. 服务管理（只读枚举）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct ServiceItem {
    name: String,
    display_name: String,
    image_path: String,
    start_type: String,
    service_type: u32,
}

fn start_type_label(value: u32) -> &'static str {
    match value {
        0 => "boot",
        1 => "system",
        2 => "automatic",
        3 => "manual",
        4 => "disabled",
        _ => "unknown",
    }
}

fn enumerate_services() -> Vec<ServiceItem> {
    let mut items = Vec::new();
    #[cfg(windows)]
    {
        use win::*;
        if let Some(root) = open(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") {
            for name in enum_subkeys(root) {
                let path = format!(r"SYSTEM\CurrentControlSet\Services\{name}");
                let Some(handle) = open(HKEY_LOCAL_MACHINE, &path) else { continue };
                let image_path = get_string(handle, "ImagePath").unwrap_or_default();
                if image_path.is_empty() {
                    close(handle);
                    continue;
                }
                let display_name = get_string(handle, "DisplayName").unwrap_or_else(|| name.clone());
                let start = get_dword(handle, "Start").unwrap_or(3);
                let service_type = get_dword(handle, "Type").unwrap_or(0);
                close(handle);
                items.push(ServiceItem {
                    name,
                    display_name,
                    image_path,
                    start_type: start_type_label(start).to_string(),
                    service_type,
                });
            }
            close(root);
        }
    }
    items.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()));
    items
}

/// GET /api/v1/tools/services
pub(crate) async fn tools_services() -> Json<Value> {
    let items = enumerate_services();
    Json(json!({ "items": items, "total": items.len() }))
}

// ---------------------------------------------------------------------------
// 3. 计划任务
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct ScheduledTaskItem {
    name: String,
    path: String,
    modified_at: Option<String>,
}

fn enumerate_scheduled_tasks() -> Vec<ScheduledTaskItem> {
    let mut items = Vec::new();
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join(r"System32\Tasks");
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let relative = path
                    .strip_prefix(&root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let modified = std::fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .ok()
                    .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339());
                items.push(ScheduledTaskItem {
                    name: path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default(),
                    path: relative,
                    modified_at: modified,
                });
            }
            if items.len() >= 1000 {
                break;
            }
        }
    }
    items.sort_by(|a, b| a.path.cmp(&b.path));
    items
}

/// GET /api/v1/tools/scheduled-tasks
pub(crate) async fn tools_scheduled_tasks() -> Json<Value> {
    let items = enumerate_scheduled_tasks();
    Json(json!({ "items": items, "total": items.len() }))
}

// ---------------------------------------------------------------------------
// 4. 已安装软件（含卸载入口信息）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct SoftwareItem {
    name: String,
    version: Option<String>,
    publisher: Option<String>,
    install_location: Option<String>,
    uninstall_string: Option<String>,
    estimated_size_kb: Option<u32>,
    source: String,
}

fn enumerate_software() -> Vec<SoftwareItem> {
    let mut items = Vec::new();
    #[cfg(windows)]
    {
        use win::*;
        let uninstall_roots = [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ];
        for (root, root_name) in roots() {
            for key in uninstall_roots {
                let Some(parent) = open(root, key) else { continue };
                for subkey in enum_subkeys(parent) {
                    let path = format!(r"{key}\{subkey}");
                    let Some(handle) = open(root, &path) else { continue };
                    let name = get_string(handle, "DisplayName");
                    let version = get_string(handle, "DisplayVersion");
                    let publisher = get_string(handle, "Publisher");
                    let install_location = get_string(handle, "InstallLocation");
                    let uninstall_string = get_string(handle, "UninstallString");
                    let estimated_size_kb = get_dword(handle, "EstimatedSize");
                    close(handle);
                    if let Some(name) = name.filter(|n| !n.trim().is_empty()) {
                        items.push(SoftwareItem {
                            name,
                            version,
                            publisher,
                            install_location,
                            uninstall_string,
                            estimated_size_kb,
                            source: format!("{root_name}\\{key}\\{subkey}"),
                        });
                    }
                }
                close(parent);
            }
        }
    }
    items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    items
}

/// GET /api/v1/tools/software
pub(crate) async fn tools_software() -> Json<Value> {
    let items = enumerate_software();
    Json(json!({
        "items": items,
        "total": items.len(),
        "note": "卸载入口仅展示 UninstallString，不自动执行，避免未经确认的软件卸载",
    }))
}

// ---------------------------------------------------------------------------
// 5. 磁盘空间
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct DiskItem {
    drive: String,
    total_bytes: u64,
    free_bytes: u64,
    used_bytes: u64,
    used_percent: f64,
}

fn enumerate_disks() -> Vec<DiskItem> {
    let mut disks = Vec::new();
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
        for letter in b'A'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            let path = PathBuf::from(&root);
            if !path.exists() {
                continue;
            }
            let wide = win::wide(&root);
            let mut free_available = 0u64;
            let mut total = 0u64;
            let mut total_free = 0u64;
            let result = unsafe {
                GetDiskFreeSpaceExW(
                    PCWSTR(wide.as_ptr()),
                    Some(&mut free_available),
                    Some(&mut total),
                    Some(&mut total_free),
                )
            };
            if result.is_ok() && total > 0 {
                let used = total.saturating_sub(total_free);
                disks.push(DiskItem {
                    drive: root,
                    total_bytes: total,
                    free_bytes: total_free,
                    used_bytes: used,
                    used_percent: (used as f64 / total as f64 * 1000.0).round() / 10.0,
                });
            }
        }
    }
    disks
}

/// GET /api/v1/tools/disk
pub(crate) async fn tools_disk() -> Json<Value> {
    let items = enumerate_disks();
    Json(json!({ "items": items, "total": items.len() }))
}

// ---------------------------------------------------------------------------
// 6. Windows 更新 / 基础漏洞检查
// ---------------------------------------------------------------------------

/// GET /api/v1/tools/windows-update
pub(crate) async fn tools_windows_update() -> Json<Value> {
    let mut os_name = None;
    let mut display_version = None;
    let mut current_build = None;
    let mut ubr = None;
    let mut last_success = None;
    #[cfg(windows)]
    {
        use win::*;
        let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        if let Some(handle) = open(HKEY_LOCAL_MACHINE, key) {
            os_name = get_string(handle, "ProductName");
            display_version = get_string(handle, "DisplayVersion");
            current_build = get_string(handle, "CurrentBuild");
            ubr = get_dword(handle, "UBR");
            close(handle);
        }
        last_success = read_string(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install",
            "LastSuccessTime",
        );
    }
    let build = current_build
        .as_deref()
        .and_then(|b| b.parse::<u32>().ok())
        .unwrap_or(0);
    // 基础检查：仅基于真实 OS 构建号与上次更新成功时间，不做虚假漏洞库宣称。
    let mut findings: Vec<Value> = Vec::new();
    if build > 0 && build < 19045 {
        findings.push(json!({
            "severity": "high",
            "title": "Windows 构建版本较旧",
            "detail": format!("当前构建号 {build} 低于 Windows 10 22H2 (19045)"),
        }));
    }
    let last_update_age_days = last_success.as_deref().and_then(|text| {
        chrono::DateTime::parse_from_rfc3339(text)
            .ok()
            .map(|dt| (chrono::Utc::now() - dt.with_timezone(&chrono::Utc)).num_days())
    });
    if let Some(days) = last_update_age_days {
        if days > 60 {
            findings.push(json!({
                "severity": "medium",
                "title": "系统补丁长期未更新",
                "detail": format!("上次成功安装更新距今 {days} 天"),
            }));
        }
    }
    Json(json!({
        "os_name": os_name,
        "display_version": display_version,
        "current_build": current_build,
        "ubr": ubr,
        "full_build": current_build.as_deref().map(|b| match ubr {
            Some(ubr) => format!("{b}.{ubr}"),
            None => b.to_string(),
        }),
        "last_success_install": last_success,
        "last_update_age_days": last_update_age_days,
        "findings": findings,
        "note": "基础检查基于真实 OS 构建号与 Windows Update 上次成功安装时间，不含在线漏洞库比对",
    }))
}

// ---------------------------------------------------------------------------
// 7. 防火墙规则（只读）
// ---------------------------------------------------------------------------

/// GET /api/v1/tools/firewall-rules
pub(crate) async fn tools_firewall_rules() -> Json<Value> {
    let mut items = Vec::new();
    #[cfg(windows)]
    {
        use win::*;
        let key = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
        if let Some(handle) = open(HKEY_LOCAL_MACHINE, key) {
            for (name, ty, data) in enum_values(handle) {
                if let Some(text) = decode_string(ty, &data) {
                    let mut fields = BTreeMap::new();
                    for part in text.split('|') {
                        if let Some((k, v)) = part.split_once('=') {
                            fields.insert(k.to_string(), v.to_string());
                        }
                    }
                    if items.len() < 500 {
                        items.push(json!({
                            "name": name,
                            "display_name": fields.get("Name"),
                            "action": fields.get("Action"),
                            "direction": fields.get("Dir"),
                            "enabled": fields.get("Active"),
                            "profile": fields.get("Profile"),
                            "protocol": fields.get("Protocol"),
                            "local_port": fields.get("LPort"),
                            "remote_port": fields.get("RPort"),
                            "application": fields.get("App"),
                        }));
                    }
                }
            }
            close(handle);
        }
    }
    Json(json!({ "items": items, "total": items.len() }))
}

// ---------------------------------------------------------------------------
// 8. 摄像头 / 麦克风权限
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct PrivacyEntry {
    app: String,
    value: String,
}

fn enumerate_consent_store(capability: &str) -> Vec<PrivacyEntry> {
    let mut entries = Vec::new();
    #[cfg(windows)]
    {
        use win::*;
        let key = format!(
            r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{capability}"
        );
        if let Some(handle) = open(HKEY_CURRENT_USER, &key) {
            for (name, ty, data) in enum_values(handle) {
                if let Some(value) = decode_string(ty, &data) {
                    entries.push(PrivacyEntry { app: name, value });
                }
            }
            for subkey in enum_subkeys(handle) {
                let sub_path = format!(r"{key}\{subkey}");
                if let Some(sub) = open(HKEY_CURRENT_USER, &sub_path) {
                    if let Some(value) = get_string(sub, "Value") {
                        entries.push(PrivacyEntry { app: subkey, value });
                    }
                    close(sub);
                }
            }
            close(handle);
        }
    }
    entries
}

/// GET /api/v1/tools/privacy-permissions
pub(crate) async fn tools_privacy_permissions() -> Json<Value> {
    let camera = enumerate_consent_store("webcam");
    let microphone = enumerate_consent_store("microphone");
    Json(json!({
        "camera": { "items": camera, "total": camera.len() },
        "microphone": { "items": microphone, "total": microphone.len() },
    }))
}

// ---------------------------------------------------------------------------
// 9. 浏览器扩展
// ---------------------------------------------------------------------------

fn enumerate_browser_extensions() -> Vec<Value> {
    let mut items = Vec::new();
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let Some(local) = local else { return items };
    let browsers = [
        ("chrome", local.join(r"Google\Chrome\User Data")),
        ("edge", local.join(r"Microsoft\Edge\User Data")),
        ("brave", local.join(r"BraveSoftware\Brave-Browser\User Data")),
    ];
    for (browser, user_data) in browsers {
        if !user_data.is_dir() {
            continue;
        }
        let Ok(profiles) = std::fs::read_dir(&user_data) else { continue };
        for profile in profiles.flatten() {
            let profile_path = profile.path();
            let name = profile.file_name().to_string_lossy().to_string();
            if !(name == "Default" || name.starts_with("Profile ")) {
                continue;
            }
            let extensions_dir = profile_path.join("Extensions");
            let Ok(extensions) = std::fs::read_dir(&extensions_dir) else { continue };
            for extension in extensions.flatten() {
                let extension_id = extension.file_name().to_string_lossy().to_string();
                let Ok(versions) = std::fs::read_dir(extension.path()) else { continue };
                let mut version_dirs: Vec<PathBuf> = versions.flatten().map(|v| v.path()).collect();
                version_dirs.sort();
                for version_dir in version_dirs.into_iter().rev() {
                    let manifest_path = version_dir.join("manifest.json");
                    if !manifest_path.is_file() {
                        continue;
                    }
                    let Ok(text) = std::fs::read_to_string(&manifest_path) else { continue };
                    let Ok(manifest) = serde_json::from_str::<Value>(&text) else { continue };
                    let raw_name = manifest.get("name").and_then(|v| v.as_str()).unwrap_or(&extension_id);
                    let localized = raw_name.starts_with("__MSG_");
                    let permissions: Vec<String> = manifest
                        .get("permissions")
                        .and_then(|v| v.as_array())
                        .map(|arr| arr.iter().filter_map(|p| p.as_str().map(|s| s.to_string())).collect())
                        .unwrap_or_default();
                    let host_permissions: Vec<String> = manifest
                        .get("host_permissions")
                        .and_then(|v| v.as_array())
                        .map(|arr| arr.iter().filter_map(|p| p.as_str().map(|s| s.to_string())).collect())
                        .unwrap_or_default();
                    items.push(json!({
                        "browser": browser,
                        "profile": name,
                        "id": extension_id,
                        "name": raw_name,
                        "name_localized": localized,
                        "version": manifest.get("version").and_then(|v| v.as_str()),
                        "manifest_version": manifest.get("manifest_version").and_then(|v| v.as_u64()),
                        "permissions": permissions,
                        "host_permissions": host_permissions,
                        "path": manifest_path.to_string_lossy(),
                    }));
                    break;
                }
                if items.len() >= 300 {
                    return items;
                }
            }
        }
    }
    items
}

/// GET /api/v1/tools/browser-extensions
pub(crate) async fn tools_browser_extensions() -> Json<Value> {
    let items = enumerate_browser_extensions();
    Json(json!({
        "items": items,
        "total": items.len(),
        "note": "扩展名称可能使用 __MSG_ 本地化占位符，已保留原始名称并标明",
    }))
}

// ---------------------------------------------------------------------------
// 10. 临时文件扫描与清理（仅 %TEMP% 下 7 天前普通文件，需显式确认）
// ---------------------------------------------------------------------------

const JUNK_MIN_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
const JUNK_MAX_FILES: usize = 50_000;

fn scan_junk_files() -> (usize, u64, Vec<PathBuf>) {
    let Some(temp) = std::env::var_os("TEMP").map(PathBuf::from) else {
        return (0, 0, Vec::new());
    };
    if !temp.is_dir() {
        return (0, 0, Vec::new());
    }
    let now = SystemTime::now();
    let mut count = 0usize;
    let mut bytes = 0u64;
    let mut candidates = Vec::new();
    let mut stack = vec![temp.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            if count >= JUNK_MAX_FILES {
                break;
            }
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else { continue };
            if metadata.is_dir() {
                stack.push(path);
            } else if metadata.is_file() {
                let old_enough = metadata
                    .modified()
                    .ok()
                    .and_then(|modified| now.duration_since(modified).ok())
                    .is_some_and(|age| age >= JUNK_MIN_AGE);
                if old_enough {
                    count += 1;
                    bytes += metadata.len();
                    candidates.push(path);
                }
            }
        }
    }
    (count, bytes, candidates)
}

/// GET /api/v1/tools/junk-scan
pub(crate) async fn tools_junk_scan() -> Json<Value> {
    let temp = std::env::var_os("TEMP").map(|p| PathBuf::from(p).to_string_lossy().to_string());
    let (count, bytes, candidates) = scan_junk_files();
    let sample: Vec<String> = candidates
        .iter()
        .take(20)
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    Json(json!({
        "temp_dir": temp,
        "candidate_files": count,
        "candidate_bytes": bytes,
        "min_age_days": 7,
        "sample": sample,
        "warning": "清理仅删除 %TEMP% 中超过 7 天的普通文件，不处理目录与正在使用的文件",
    }))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JunkCleanRequest {
    confirm: bool,
}

/// POST /api/v1/tools/junk-clean
pub(crate) async fn tools_junk_clean(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<JunkCleanRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let action = "tools.junk.clean";
    let target = "temp-files";
    if !request.confirm {
        return Err(ApiFailure::invalid("junk cleanup requires explicit confirm=true"));
    }
    begin(&state, &request_id.0, action, target).await?;
    let (_, _, candidates) = tokio::task::spawn_blocking(scan_junk_files)
        .await
        .map_err(|_| ApiFailure::new(ErrorCode::Internal, "junk scan task failed"))?;
    let result = tokio::task::spawn_blocking(move || {
        let mut deleted = 0usize;
        let mut failed = 0usize;
        let mut freed = 0u64;
        for path in candidates {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    deleted += 1;
                    freed += size;
                }
                Err(_) => failed += 1,
            }
        }
        (deleted, failed, freed)
    })
    .await
    .map_err(|_| ApiFailure::new(ErrorCode::Internal, "junk cleanup task failed"))?;
    let (deleted, failed, freed) = result;
    if failed > 0 && deleted == 0 {
        finish_failure(&state, &request_id.0, action, target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "temp files could not be deleted"));
    }
    finish(&state, &request_id.0, action, target, "success").await?;
    Ok(Json(json!({
        "deleted_files": deleted,
        "failed_files": failed,
        "freed_bytes": freed,
    })))
}
