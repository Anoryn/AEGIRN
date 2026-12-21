//! 服务健康自检（桌面端）：SCM 服务状态、8787 端口、360/火绒冲突进程，
//! 以及一键重启服务（权限不足时返回需管理员提示，不弹 UAC）。

use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde::Serialize;

use crate::backend_manager::DEFAULT_API_PORT;

/// 服务名（与安装器 / `backend/crates/app/src/service.rs` 一致）。
pub const SERVICE_NAME: &str = "AegirnService";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConflictInfo {
    pub id: String,
    pub label: String,
    pub processes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Running,
    Stopped,
    StartPending,
    StopPending,
    Paused,
    NotInstalled,
    Unknown,
}

impl ServiceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::StartPending => "start_pending",
            Self::StopPending => "stop_pending",
            Self::Paused => "paused",
            Self::NotInstalled => "not_installed",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceDiagnostics {
    pub service_state: ServiceState,
    pub port_open: bool,
    pub conflicts: Vec<ConflictInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestartServiceResult {
    pub ok: bool,
    pub needs_admin: bool,
    pub state: String,
    pub message: String,
}

/// 已知会抢占 ETW / 内核回调的安全软件进程（小写文件名）。
const CONFLICT_GROUPS: [(&str, &str, &[&str]); 2] = [
    (
        "360",
        "360 安全软件",
        &[
            "360tray.exe",
            "360sd.exe",
            "360rp.exe",
            "360safe.exe",
            "zhudongfangyu.exe",
            "qhsafe.exe",
        ],
    ),
    (
        "huorong",
        "火绒安全软件",
        &[
            "hipstray.exe",
            "hipsdaemon.exe",
            "hipsmain.exe",
            "sysdiag.exe",
            "hrsword.exe",
            "hrscan.exe",
        ],
    ),
];

/// 从进程名列表匹配 360 / 火绒冲突（大小写不敏感、去重、稳定顺序）。
pub fn match_conflicts<'a>(process_names: impl Iterator<Item = &'a str>) -> Vec<ConflictInfo> {
    let names: Vec<String> = process_names
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();
    let mut result = Vec::new();
    for (id, label, candidates) in CONFLICT_GROUPS {
        let mut matched: Vec<String> = Vec::new();
        for name in &names {
            if candidates.iter().any(|candidate| candidate == name) && !matched.contains(name) {
                matched.push(name.clone());
            }
        }
        if !matched.is_empty() {
            result.push(ConflictInfo {
                id: id.to_string(),
                label: label.to_string(),
                processes: matched,
            });
        }
    }
    result
}

/// 探测本机 8787 端口是否可连接。
pub fn probe_port(port: u16) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&address, Duration::from_millis(300)).is_ok()
}

pub fn collect_diagnostics() -> ServiceDiagnostics {
    ServiceDiagnostics {
        service_state: query_service_state(),
        port_open: probe_port(DEFAULT_API_PORT),
        conflicts: match_conflicts(enumerate_process_names().iter().map(String::as_str)),
    }
}

pub fn unknown_diagnostics() -> ServiceDiagnostics {
    ServiceDiagnostics {
        service_state: ServiceState::Unknown,
        port_open: false,
        conflicts: Vec::new(),
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::OsString;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::null;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
        StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_PAUSED,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING,
        SERVICE_STOPPED,
    };

    use super::{ServiceState, SERVICE_NAME};

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn enumerate_process_names() -> Vec<String> {
        let mut names = Vec::new();
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
                return names;
            }
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snapshot, &mut entry);
            while ok != 0 {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&unit| unit == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = OsString::from_wide(&entry.szExeFile[..len])
                    .to_string_lossy()
                    .into_owned();
                if !name.is_empty() {
                    names.push(name);
                }
                ok = Process32NextW(snapshot, &mut entry);
            }
            CloseHandle(snapshot);
        }
        names
    }

    fn state_from_code(code: u32) -> ServiceState {
        match code {
            SERVICE_RUNNING => ServiceState::Running,
            SERVICE_STOPPED => ServiceState::Stopped,
            SERVICE_START_PENDING => ServiceState::StartPending,
            SERVICE_STOP_PENDING => ServiceState::StopPending,
            SERVICE_PAUSED => ServiceState::Paused,
            _ => ServiceState::Unknown,
        }
    }

    fn query_state(service: SC_HANDLE) -> Option<ServiceState> {
        unsafe {
            let mut status: SERVICE_STATUS_PROCESS = zeroed();
            let mut needed = 0u32;
            let ok = QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS) as *mut u8,
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            );
            if ok == 0 {
                None
            } else {
                Some(state_from_code(status.dwCurrentState))
            }
        }
    }

    pub fn query_service_state() -> ServiceState {
        let name = wide(SERVICE_NAME);
        unsafe {
            let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                return ServiceState::Unknown;
            }
            let service = OpenServiceW(manager, name.as_ptr(), SERVICE_QUERY_STATUS);
            if service.is_null() {
                let error = GetLastError();
                CloseServiceHandle(manager);
                return if error == ERROR_SERVICE_DOES_NOT_EXIST {
                    ServiceState::NotInstalled
                } else {
                    ServiceState::Unknown
                };
            }
            let state = query_state(service).unwrap_or(ServiceState::Unknown);
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
            state
        }
    }

    fn sleep(millis: u64) {
        std::thread::sleep(std::time::Duration::from_millis(millis));
    }

    pub fn restart_service() -> super::RestartServiceResult {
        let name = wide(SERVICE_NAME);
        unsafe {
            let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                let error = GetLastError();
                return if error == ERROR_ACCESS_DENIED {
                    super::RestartServiceResult {
                        ok: false,
                        needs_admin: true,
                        state: "access_denied".to_string(),
                        message: "需要管理员权限才能重启 AegirnService".to_string(),
                    }
                } else {
                    super::RestartServiceResult {
                        ok: false,
                        needs_admin: false,
                        state: "unknown".to_string(),
                        message: format!("无法连接服务管理器（错误码 {error}）"),
                    }
                };
            }
            let service = OpenServiceW(
                manager,
                name.as_ptr(),
                SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_START,
            );
            if service.is_null() {
                let error = GetLastError();
                CloseServiceHandle(manager);
                return match error {
                    ERROR_SERVICE_DOES_NOT_EXIST => super::RestartServiceResult {
                        ok: false,
                        needs_admin: false,
                        state: "not_installed".to_string(),
                        message: "AegirnService 未安装，请以管理员身份运行 scripts\\install-service.ps1"
                            .to_string(),
                    },
                    ERROR_ACCESS_DENIED => super::RestartServiceResult {
                        ok: false,
                        needs_admin: true,
                        state: "access_denied".to_string(),
                        message: "需要管理员权限才能重启 AegirnService".to_string(),
                    },
                    other => super::RestartServiceResult {
                        ok: false,
                        needs_admin: false,
                        state: "unknown".to_string(),
                        message: format!("无法打开服务 AegirnService（错误码 {other}）"),
                    },
                };
            }

            let result = restart_with_handle(service);
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
            result
        }
    }

    unsafe fn restart_with_handle(service: SC_HANDLE) -> super::RestartServiceResult {
        let mut current = query_state(service).unwrap_or(ServiceState::Unknown);
        if current != ServiceState::Stopped {
            let mut status: SERVICE_STATUS = zeroed();
            if ControlService(service, SERVICE_STOP, &mut status) == 0 {
                let error = GetLastError();
                if error == ERROR_ACCESS_DENIED {
                    return super::RestartServiceResult {
                        ok: false,
                        needs_admin: true,
                        state: "access_denied".to_string(),
                        message: "需要管理员权限才能停止 AegirnService".to_string(),
                    };
                }
            }
            // 等待服务停止（最多约 15 秒：留给 ETW 会话关闭与 WAL 排空）。
            for _ in 0..60 {
                sleep(250);
                current = query_state(service).unwrap_or(ServiceState::Unknown);
                if current == ServiceState::Stopped {
                    break;
                }
            }
            if current != ServiceState::Stopped {
                return super::RestartServiceResult {
                    ok: false,
                    needs_admin: false,
                    state: current.as_str().to_string(),
                    message: format!("服务未能停止（当前状态：{}）", current.as_str()),
                };
            }
        }

        if StartServiceW(service, 0, null()) == 0 {
            let error = GetLastError();
            if error == ERROR_ACCESS_DENIED {
                return super::RestartServiceResult {
                    ok: false,
                    needs_admin: true,
                    state: "access_denied".to_string(),
                    message: "需要管理员权限才能启动 AegirnService".to_string(),
                };
            }
            // 1056 = ERROR_SERVICE_ALREADY_RUNNING：并发启动，按状态确认即可。
            if error != 1056 {
                return super::RestartServiceResult {
                    ok: false,
                    needs_admin: false,
                    state: query_state(service)
                        .unwrap_or(ServiceState::Unknown)
                        .as_str()
                        .to_string(),
                    message: format!("启动服务失败（错误码 {error}）"),
                };
            }
        }
        for _ in 0..60 {
            sleep(250);
            let state = query_state(service).unwrap_or(ServiceState::Unknown);
            if state == ServiceState::Running {
                return super::RestartServiceResult {
                    ok: true,
                    needs_admin: false,
                    state: "running".to_string(),
                    message: "AegirnService 已重启".to_string(),
                };
            }
        }
        let state = query_state(service)
            .unwrap_or(ServiceState::Unknown)
            .as_str()
            .to_string();
        super::RestartServiceResult {
            ok: false,
            needs_admin: false,
            state: state.clone(),
            message: format!("服务已提交启动，但未在等待时间内进入运行状态（当前：{state}）"),
        }
    }
}

#[cfg(windows)]
pub use win::{enumerate_process_names, query_service_state, restart_service};

#[cfg(not(windows))]
pub fn enumerate_process_names() -> Vec<String> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn query_service_state() -> ServiceState {
    ServiceState::Unknown
}

#[cfg(not(windows))]
pub fn restart_service() -> RestartServiceResult {
    RestartServiceResult {
        ok: false,
        needs_admin: false,
        state: "unsupported".to_string(),
        message: "仅 Windows 支持服务控制".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_matching_is_case_insensitive_and_deduplicated() {
        let conflicts = match_conflicts(
            ["explorer.exe", "360TRAY.EXE", "360tray.exe", "HipsDaemon.exe"].into_iter(),
        );
        assert_eq!(conflicts.len(), 2);
        assert_eq!(conflicts[0].id, "360");
        assert_eq!(conflicts[0].processes, vec!["360tray.exe"]);
        assert_eq!(conflicts[1].id, "huorong");
        assert_eq!(conflicts[1].processes, vec!["hipsdaemon.exe"]);
    }

    #[test]
    fn no_conflict_when_only_regular_processes() {
        assert!(match_conflicts(["explorer.exe", "notepad.exe"].into_iter()).is_empty());
    }

    #[test]
    fn service_state_serializes_snake_case() {
        let json = serde_json::to_string(&ServiceState::NotInstalled).unwrap();
        assert_eq!(json, "\"not_installed\"");
    }
}
