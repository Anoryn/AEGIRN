//! 响应处置：进程终止（KillProcess）。
//!
//! 使用 `OpenProcess(PROCESS_TERMINATE)` + `TerminateProcess` 强制结束目标进程。
//! 安全防范（必须全部通过才允许终止）：
//! 1. 拒绝 PID <= 4（System Idle Process / System）；
//! 2. 拒绝 AEGIRN 自身（当前进程 PID）；
//! 3. 拒绝 `C:\Windows\System32\` 下的核心系统进程（csrss / winlogon / services 等），
//!    终止它们会导致蓝屏或系统不可用。

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

/// 终止进程请求体。
#[derive(Debug, Deserialize)]
pub struct TerminateRequest {
    pub pid: u32,
}

/// 终止进程结果。
#[derive(Debug, Serialize)]
pub struct TerminateResult {
    pub ok: bool,
    pub pid: u32,
}

/// POST /api/v1/response/terminate
///
/// 按 PID 强制终止进程（需要 KillProcess 权限，高风险能力）。
pub async fn terminate_handler(
    State(state): State<crate::AppState>,
    Extension(request_id): Extension<crate::audit::RequestId>,
    Json(request): Json<TerminateRequest>,
) -> Response {
    let target = format!("pid:{}", request.pid);
    let action = "process.terminate";
    if let Err(failure) = crate::audit::begin(&state, &request_id.0, action, &target).await {
        return failure.into_response();
    }
    match terminate_process(request.pid) {
        Ok(()) => {
            if let Err(failure) = crate::audit::finish(
                &state,
                &request_id.0,
                action,
                &target,
                "success",
            )
            .await
            {
                return failure.into_response();
            }
            (
                StatusCode::OK,
                Json(TerminateResult {
                    ok: true,
                    pid: request.pid,
                }),
            )
                .into_response()
        }
        Err(error) => {
            // 拒绝类错误（保护策略）返回 403，调用失败返回 500。
            let status = if error.starts_with("refusing") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            tracing::warn!(pid = request.pid, %error, "process terminate rejected or failed");
            let outcome = if error.starts_with("refusing") {
                "refused"
            } else {
                "failed"
            };
            crate::audit::finish_failure(&state, &request_id.0, action, &target, outcome).await;
            (status, Json(TerminateResult { ok: false, pid: request.pid })).into_response()
        }
    }
}

#[cfg(windows)]
mod imp {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    /// 核心系统进程名单：终止任何一个都可能导致蓝屏或系统崩溃。
    pub(super) const CRITICAL_SYSTEM_PROCESSES: &[&str] = &[
        "csrss.exe", "winlogon.exe", "services.exe", "lsass.exe", "wininit.exe", "smss.exe",
        "dwm.exe", "svchost.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe", "explorer.exe",
    ];
    const SYSTEM32_PREFIX: &str = "c:\\windows\\system32\\";

    /// 按 PID 强制终止进程。带三层保护：PID<=4 / 自身 / System32 核心系统进程。
    pub fn terminate_process(pid: u32) -> Result<(), String> {
        if pid <= 4 {
            return Err(format!(
                "refusing to terminate PID {pid}: system-critical (Idle/System)"
            ));
        }
        if pid == std::process::id() {
            return Err("refusing to terminate the AEGIRN service itself".to_string());
        }

        unsafe {
            let handle = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                false,
                pid,
            )
            .map_err(|error| format!("OpenProcess({pid}) failed: {error}"))?;

            let result = (|| {
                // 查询镜像路径以执行核心进程保护；查询失败不阻断终止（用户态进程）。
                let mut buffer = [0u16; 1024];
                let mut size = buffer.len() as u32;
                if QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_WIN32,
                    PWSTR(buffer.as_mut_ptr()),
                    &mut size,
                )
                .is_ok()
                {
                    let image_path = String::from_utf16_lossy(&buffer[..size as usize]);
                    let lower = image_path.to_ascii_lowercase();
                    if lower.starts_with(SYSTEM32_PREFIX) {
                        let file_name = lower
                            .rsplit('\\')
                            .next()
                            .unwrap_or_default();
                        if CRITICAL_SYSTEM_PROCESSES.contains(&file_name) {
                            return Err(format!(
                                "refusing to terminate critical system process: {image_path}"
                            ));
                        }
                    }
                }

                TerminateProcess(handle, 1)
                    .map_err(|error| format!("TerminateProcess({pid}) failed: {error}"))
            })();

            let _ = CloseHandle(handle);
            result?;
        }

        tracing::warn!(pid, "process terminated via response API");
        Ok(())
    }
}

#[cfg(windows)]
pub use imp::terminate_process;

#[cfg(not(windows))]
pub fn terminate_process(_pid: u32) -> Result<(), String> {
    Err("process termination is only supported on Windows".to_string())
}

#[cfg(all(test, windows))]
mod tests {
    use super::imp::CRITICAL_SYSTEM_PROCESSES;
    use super::*;

    #[test]
    fn refuses_system_critical_pids() {
        // PID 0 (Idle) / 4 (System) 必须被拒绝，且错误信息以 refusing 开头（用于 403 判定）。
        assert!(terminate_process(0).unwrap_err().starts_with("refusing"));
        assert!(terminate_process(4).unwrap_err().starts_with("refusing"));
    }

    #[test]
    fn refuses_self() {
        let own_pid = std::process::id();
        assert!(terminate_process(own_pid).unwrap_err().contains("AEGIRN"));
    }

    #[test]
    fn critical_list_covers_blue_screen_prone_processes() {
        for name in ["csrss.exe", "winlogon.exe", "services.exe", "lsass.exe"] {
            assert!(CRITICAL_SYSTEM_PROCESSES.contains(&name), "missing {name}");
        }
    }
}
