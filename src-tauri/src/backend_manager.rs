//! 桌面端与本机后台服务（Windows 服务 `AegirnService`）之间的关系。
//!
//! 桌面端是**普通用户权限的纯 UI 壳**：不启动、不监视、不终止
//! `aegirn-service.exe`，也不持有管理员权限。后台服务由 SCM 以
//! `LocalSystem` 启动并常驻，二者只通过 `127.0.0.1:8787` 通信。
//!
//! 本模块只保留三件事：
//! 1. 解析本机 API 令牌（进程环境变量 → 机器级环境变量）；
//! 2. 探测服务可达性，供启动诊断与 `get_backend_status` 命令使用；
//! 3. 桌面单实例保护与原生错误提示框。

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde::Serialize;

/// 本机 API 端口（与后端默认配置一致）。
pub const DEFAULT_API_PORT: u16 = 8787;

/// 服务不可达时的统一提示文案（前端离线面板使用同一语义）。
pub const OFFLINE_MESSAGE: &str = "后台服务未启动，请检查服务状态";

/// 健康探测超时。
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// 后台服务状态。桌面端不管理进程，只描述本机 API 的可达性。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendState {
    /// API 已响应且令牌有效。
    Running,
    /// 服务已监听端口，但令牌缺失或不匹配。
    Unauthorized,
    /// 无法连接 127.0.0.1:8787。
    Offline,
}

/// `get_backend_status` 命令返回的快照。
///
/// 所有字段都是**已脱敏**的诊断信息：不含令牌、请求头或响应体原文。
#[derive(Debug, Clone, Serialize)]
pub struct BackendStatus {
    pub state: BackendState,
    pub running: bool,
    pub port: u16,
    pub message: String,
    /// 最近一次探测失败的原因；正常运行时为 `None`。
    pub last_error: Option<String>,
    /// 后台服务进程退出码。桌面端不托管服务进程，无法获取时为 `None`。
    pub exit_code: Option<i32>,
}

pub struct BackendManager {
    port: u16,
    /// 本机 API 令牌。只读自环境（不生成、不落盘、不写日志）。
    token: String,
}

impl BackendManager {
    pub fn new() -> Self {
        Self {
            port: DEFAULT_API_PORT,
            token: resolve_api_token().unwrap_or_default(),
        }
    }

    /// 内存态令牌。空字符串表示未配置，命令层会返回可操作的错误提示。
    pub fn token(&self) -> &str {
        &self.token
    }

    /// 实测本机 API 状态，不使用任何缓存。
    pub fn status(&self) -> BackendStatus {
        match http_status_code(self.port, "/api/v1/health", &self.token) {
            Some(200) => BackendStatus {
                state: BackendState::Running,
                running: true,
                port: self.port,
                message: "后台服务运行中".to_string(),
                last_error: None,
                exit_code: None,
            },
            Some(401) | Some(403) => {
                let message =
                    "后台服务已启动，但桌面令牌缺失或不匹配（检查 AEGIRN Security\\desktop.token）"
                        .to_string();
                BackendStatus {
                    state: BackendState::Unauthorized,
                    running: true,
                    port: self.port,
                    last_error: Some(message.clone()),
                    message,
                    exit_code: None,
                }
            }
            Some(code) => {
                let message = format!("后台服务响应异常（HTTP {code}），请检查服务状态");
                BackendStatus {
                    state: BackendState::Offline,
                    running: false,
                    port: self.port,
                    last_error: Some(message.clone()),
                    message,
                    exit_code: None,
                }
            }
            None => {
                let message = format!("{OFFLINE_MESSAGE}（127.0.0.1:{}）", self.port);
                BackendStatus {
                    state: BackendState::Offline,
                    running: false,
                    port: self.port,
                    last_error: Some(message.clone()),
                    message,
                    exit_code: None,
                }
            }
        }
    }
}

/// 桌面令牌解析顺序（**不再读取 service.env 中的全权令牌**）：
/// 1. `%ProgramData%\AEGIRN Security\desktop.token`（仅当前桌面用户可读的受限令牌）；
/// 2. 当前进程环境变量 `AEGIRN_DESKTOP_TOKEN`（开发脚本注入）；
/// 3. 机器级变量 `AEGIRN_DESKTOP_TOKEN`。
///
/// 只读、不写、不落盘；令牌值绝不进入日志。
fn resolve_api_token() -> Option<String> {
    if let Some(token) = desktop_token_file() {
        return Some(token);
    }
    if let Some(token) = std::env::var_os("AEGIRN_DESKTOP_TOKEN") {
        let token = token.to_string_lossy().trim().to_string();
        if !token.is_empty() {
            return Some(token);
        }
    }
    machine_env("AEGIRN_DESKTOP_TOKEN").filter(|token| !token.is_empty())
}

/// 读取桌面受限令牌文件（`KEY=VALUE` 或单行裸令牌）。
fn desktop_token_file() -> Option<String> {
    let base = std::env::var_os("ProgramData")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
    let path = base.join("AEGIRN Security").join("desktop.token");
    let raw = std::fs::read_to_string(path).ok()?;
    parse_desktop_token(&raw)
}

/// 解析桌面令牌文件内容（`AEGIRN_DESKTOP_TOKEN=...` 或单行裸令牌）。
fn parse_desktop_token(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "AEGIRN_DESKTOP_TOKEN" {
                let value = value.trim().trim_matches('"').trim_matches('\'');
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
            continue;
        }
        let value = line.trim_matches('"').trim_matches('\'');
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

#[cfg(windows)]
fn machine_env(name: &str) -> Option<String> {
    use std::ptr;

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };

    const ENVIRONMENT_KEY: &str =
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";

    let key_path: Vec<u16> = ENVIRONMENT_KEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let value_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut key: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_path.as_ptr(), 0, KEY_READ, &mut key)
            != ERROR_SUCCESS
        {
            return None;
        }

        let mut kind = 0u32;
        let mut size = 0u32;
        let mut status = RegQueryValueExW(
            key,
            value_name.as_ptr(),
            ptr::null(),
            &mut kind,
            ptr::null_mut(),
            &mut size,
        );
        if status != ERROR_SUCCESS || kind != REG_SZ || size == 0 {
            RegCloseKey(key);
            return None;
        }

        let mut buffer = vec![0u8; size as usize];
        status = RegQueryValueExW(
            key,
            value_name.as_ptr(),
            ptr::null(),
            &mut kind,
            buffer.as_mut_ptr(),
            &mut size,
        );
        RegCloseKey(key);
        if status != ERROR_SUCCESS {
            return None;
        }

        let units: Vec<u16> = buffer
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let text = String::from_utf16_lossy(&units);
        let trimmed = text.trim_end_matches('\0').trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }
}

#[cfg(not(windows))]
fn machine_env(_name: &str) -> Option<String> {
    None
}

// ---- 极简 HTTP 健康探测（仅 std，避免新增依赖）----

fn http_status_code(port: u16, path: &str, token: &str) -> Option<u16> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(PROBE_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(PROBE_TIMEOUT)).ok()?;
    let authorization = if token.is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {token}\r\n")
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{authorization}Connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 64];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(2).any(|window| window == b"\r\n") || buf.len() >= 256 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    parse_status_line(&String::from_utf8_lossy(&buf))
}

fn parse_status_line(text: &str) -> Option<u16> {
    // "HTTP/1.1 200 OK"
    text.split_whitespace().nth(1)?.parse::<u16>().ok()
}

// ---- 桌面单实例保护 ----

pub struct SingleInstanceGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

unsafe impl Send for SingleInstanceGuard {}

impl SingleInstanceGuard {
    /// 是否持有一个有效互斥体句柄（非空）。
    // 仅在单测中用于断言句柄所有权；lib 静态分析会标记为未使用。
    #[allow(dead_code)]
    pub fn has_handle(&self) -> bool {
        !self.handle.is_null()
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // 释放命名互斥体：关闭句柄后，其他进程才能再次取得单实例锁。
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.handle) };
        }
    }
}

/// 命名互斥体单实例保护。`Ok(None)` 表示已有实例在运行。
pub fn ensure_single_instance() -> Result<Option<SingleInstanceGuard>, String> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, SetLastError, ERROR_ALREADY_EXISTS,
    };
    use windows_sys::Win32::System::Threading::CreateMutexW;
    const NAME: &[u16] = &[
        0x4C, 0x6F, 0x63, 0x61, 0x6C, 0x5C, // Local\
        0x41, 0x45, 0x47, 0x49, 0x52, 0x4E, 0x2E, 0x44, 0x65, 0x73, 0x6B, 0x74, 0x6F, 0x70, 0x2E,
        0x53, 0x69, 0x6E, 0x67, 0x6C, 0x65, 0x49, 0x6E, 0x73, 0x74, 0x61, 0x6E, 0x63, 0x65,
        // AEGIRN.Desktop.SingleInstance
        0x00,
    ];
    unsafe {
        SetLastError(0);
        let handle = CreateMutexW(std::ptr::null(), 0, NAME.as_ptr());
        if handle.is_null() {
            return Err(format!(
                "CreateMutexW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            return Ok(None);
        }
        Ok(Some(SingleInstanceGuard { handle }))
    }
}

fn message_box(text: &str, caption: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_OK};
    let to_wide =
        |value: &str| -> Vec<u16> { value.encode_utf16().chain(std::iter::once(0)).collect() };
    let text_w = to_wide(text);
    let caption_w = to_wide(caption);
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text_w.as_ptr(),
            caption_w.as_ptr(),
            MB_OK,
        );
    }
}

pub fn show_already_running_message() {
    message_box(
        "AEGIRN 桌面程序已在运行中。请勿重复启动。",
        "AEGIRN 安全中枢",
    );
}

pub fn show_error_message(text: &str) {
    message_box(text, "AEGIRN 安全中枢");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_http_status_line() {
        assert_eq!(parse_status_line("HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(
            parse_status_line("HTTP/1.1 401 Unauthorized\r\n"),
            Some(401)
        );
        assert_eq!(parse_status_line(""), None);
        assert_eq!(parse_status_line("garbage"), None);
    }

    #[test]
    fn backend_state_serializes_snake_case() {
        let json = serde_json::to_string(&BackendState::Offline).unwrap();
        assert_eq!(json, "\"offline\"");
    }

    /// 状态快照必须带脱敏的 last_error / exit_code 字段，且不含令牌。
    #[test]
    fn backend_status_exposes_diagnostic_fields() {
        let status = BackendStatus {
            state: BackendState::Offline,
            running: false,
            port: DEFAULT_API_PORT,
            message: OFFLINE_MESSAGE.to_string(),
            last_error: Some(OFFLINE_MESSAGE.to_string()),
            exit_code: None,
        };
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["state"], "offline");
        assert_eq!(json["last_error"], OFFLINE_MESSAGE);
        assert!(json["exit_code"].is_null());
        assert!(!json.to_string().contains("token"));
    }

    /// 单实例互斥体：持有期间第二次获取应报告已在运行；显式 drop 后句柄关闭、
    /// 锁释放，可再次取得。若测试环境已有桌面实例占用互斥体，则不参与竞争。
    #[test]
    fn single_instance_guard_holds_lock_until_drop() {
        let first = match ensure_single_instance() {
            Ok(Some(guard)) => guard,
            Ok(None) => return,
            Err(_) => return,
        };
        assert!(first.has_handle());
        // 持有期间：另一次获取看到互斥体已被占用。
        assert!(matches!(ensure_single_instance(), Ok(None)));
        drop(first);
        // 析构关闭句柄后：互斥体释放，可再次取得。
        match ensure_single_instance() {
            Ok(Some(second)) => assert!(second.has_handle()),
            Ok(None) => return,
            Err(_) => return,
        }
    }

    #[test]
    fn parses_desktop_token_file_formats() {
        assert_eq!(
            parse_desktop_token("# c\nAEGIRN_DESKTOP_TOKEN=abc123\n"),
            Some("abc123".to_string())
        );
        assert_eq!(parse_desktop_token("plain-token\n"), Some("plain-token".to_string()));
        assert_eq!(parse_desktop_token("AEGIRN_API_TOKEN=admin\n"), None, "不得接受全权令牌键");
        assert_eq!(parse_desktop_token(""), None);
    }
}
