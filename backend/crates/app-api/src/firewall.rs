//! 响应处置：Windows 防火墙进程网络阻断。
//!
//! 服务已以 SYSTEM 权限运行，可直接通过 `INetFwPolicy2` COM 接口增删
//! Windows 防火墙规则，实现按进程路径的出站阻断（OUT Block）。
//! 阻断以独立命名规则落地（前缀 `AEGIRN`），解除阻断时按规则名移除，
//! 不触碰用户或其他软件创建的规则。

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

/// 阻断请求体。
#[derive(Debug, Deserialize)]
pub struct BlockRequest {
    /// 被阻断进程的可执行文件完整路径。
    pub process_path: String,
    /// 防火墙规则名；缺省时由进程文件名自动生成（前缀 AEGIRN）。
    #[serde(default)]
    pub rule_name: Option<String>,
}

/// 解除阻断请求体。
#[derive(Debug, Deserialize)]
pub struct UnblockRequest {
    /// 要移除的防火墙规则名。
    pub rule_name: String,
}

/// 处置动作结果。
#[derive(Debug, Serialize)]
pub struct ResponseActionResult {
    pub ok: bool,
    pub rule_name: String,
}

/// 规则名统一前缀，便于识别与批量清理。
pub const RULE_NAME_PREFIX: &str = "AEGIRN block";

/// 由进程路径派生默认规则名：`AEGIRN block <文件名>`。
fn default_rule_name(process_path: &str) -> String {
    let file_name = std::path::Path::new(process_path)
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "process".to_string());
    format!("{RULE_NAME_PREFIX} {file_name}")
}

/// 校验规则名是否为本模块自有的阻断规则。
///
/// 规则名 trim 后必须以 [`RULE_NAME_PREFIX`] 开头，且前缀之后必须还有
/// 非空的进程名部分（拒绝纯前缀），防止持有网络处置权限的调用方删除或
/// 覆盖第三方、系统创建的防火墙规则。
fn validate_rule_name(rule_name: &str) -> bool {
    let trimmed = rule_name.trim();
    match trimmed.strip_prefix(RULE_NAME_PREFIX) {
        Some(rest) => !rest.trim().is_empty(),
        None => false,
    }
}

/// POST /api/v1/response/block
///
/// 为指定进程添加出站 Block 规则。同名规则已存在时先移除再添加（幂等）。
pub async fn block_handler(
    State(state): State<crate::AppState>,
    Extension(request_id): Extension<crate::audit::RequestId>,
    Json(request): Json<BlockRequest>,
) -> Response {
    if request.process_path.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ResponseActionResult {
                ok: false,
                rule_name: String::new(),
            }),
        )
            .into_response();
    }
    let rule_name = request
        .rule_name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| default_rule_name(&request.process_path));
    if !validate_rule_name(&rule_name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ResponseActionResult {
                ok: false,
                rule_name: String::new(),
            }),
        )
            .into_response();
    }
    let target = format!("{}|{}", request.process_path.trim(), rule_name);
    let action = "firewall.block";
    if let Err(failure) = crate::audit::begin(&state, &request_id.0, action, &target).await {
        return failure.into_response();
    }
    match block_process_network(&request.process_path, &rule_name) {
        Ok(()) => {
            if let Err(failure) =
                crate::audit::finish(&state, &request_id.0, action, &target, "success").await
            {
                return failure.into_response();
            }
            (
                StatusCode::OK,
                Json(ResponseActionResult {
                    ok: true,
                    rule_name,
                }),
            )
                .into_response()
        }
        Err(error) => {
            tracing::warn!(rule = %rule_name, path = %request.process_path, %error, "firewall block failed");
            crate::audit::finish_failure(&state, &request_id.0, action, &target, "failed").await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ResponseActionResult {
                    ok: false,
                    rule_name,
                }),
            )
                .into_response()
        }
    }
}

/// POST /api/v1/response/unblock
///
/// 按规则名移除先前添加的防火墙阻断规则。
pub async fn unblock_handler(
    State(state): State<crate::AppState>,
    Extension(request_id): Extension<crate::audit::RequestId>,
    Json(request): Json<UnblockRequest>,
) -> Response {
    if !validate_rule_name(&request.rule_name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ResponseActionResult {
                ok: false,
                rule_name: String::new(),
            }),
        )
            .into_response();
    }
    let target = request.rule_name.clone();
    let action = "firewall.unblock";
    if let Err(failure) = crate::audit::begin(&state, &request_id.0, action, &target).await {
        return failure.into_response();
    }
    match unblock_process_network(&request.rule_name) {
        Ok(()) => {
            if let Err(failure) =
                crate::audit::finish(&state, &request_id.0, action, &target, "success").await
            {
                return failure.into_response();
            }
            (
                StatusCode::OK,
                Json(ResponseActionResult {
                    ok: true,
                    rule_name: request.rule_name,
                }),
            )
                .into_response()
        }
        Err(error) => {
            tracing::warn!(rule = %request.rule_name, %error, "firewall unblock failed");
            crate::audit::finish_failure(&state, &request_id.0, action, &target, "failed").await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ResponseActionResult {
                    ok: false,
                    rule_name: request.rule_name,
                }),
            )
                .into_response()
        }
    }
}

#[cfg(windows)]
mod imp {
    use windows::core::BSTR;
    use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, VARIANT_TRUE};
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION_BLOCK,
        NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_OUT,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
    };

    /// 确保当前线程 COM 已初始化。tokio 工作线程可能已按其他模式初始化
    /// COM（RPC_E_CHANGED_MODE），此时直接沿用现有模式即可。
    fn ensure_com() -> Result<(), String> {
        let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if result.is_ok() || result == RPC_E_CHANGED_MODE {
            Ok(())
        } else {
            Err(format!("CoInitializeEx failed: {result}"))
        }
    }

    fn firewall_policy() -> Result<INetFwPolicy2, String> {
        ensure_com()?;
        unsafe {
            CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
                .map_err(|error| format!("cannot create INetFwPolicy2: {error}"))
        }
    }

    /// 为进程添加出站 Block 规则。同名规则已存在时先移除再重建（幂等）。
    pub fn block_process_network(process_path: &str, rule_name: &str) -> Result<(), String> {
        if !super::validate_rule_name(rule_name) {
            return Err(format!("refusing invalid rule name '{rule_name}'"));
        }
        let firewall = firewall_policy()?;
        let rules = unsafe { firewall.Rules() }
            .map_err(|error| format!("cannot enumerate firewall rules: {error}"))?;

        let name = BSTR::from(rule_name);
        if unsafe { rules.Item(&name) }.is_ok() {
            unsafe { rules.Remove(&name) }
                .map_err(|error| format!("cannot replace existing rule '{rule_name}': {error}"))?;
        }

        let rule: INetFwRule = unsafe {
            CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)
                .map_err(|error| format!("cannot create INetFwRule: {error}"))
        }?;

        unsafe {
            rule.SetName(&name)
                .map_err(|error| format!("SetName failed: {error}"))?;
            rule.SetApplicationName(&BSTR::from(process_path))
                .map_err(|error| format!("SetApplicationName failed: {error}"))?;
            rule.SetDirection(NET_FW_RULE_DIR_OUT)
                .map_err(|error| format!("SetDirection failed: {error}"))?;
            rule.SetAction(NET_FW_ACTION_BLOCK)
                .map_err(|error| format!("SetAction failed: {error}"))?;
            rule.SetEnabled(VARIANT_TRUE)
                .map_err(|error| format!("SetEnabled failed: {error}"))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|error| format!("SetProfiles failed: {error}"))?;
            rules.Add(&rule)
                .map_err(|error| format!("firewall rules.Add failed: {error}"))?;
        }
        tracing::info!(rule = %rule_name, path = %process_path, "firewall outbound block rule added");
        Ok(())
    }

    /// 按规则名移除阻断规则。规则不存在时返回错误。
    pub fn unblock_process_network(rule_name: &str) -> Result<(), String> {
        if !super::validate_rule_name(rule_name) {
            return Err(format!("refusing invalid rule name '{rule_name}'"));
        }
        let firewall = firewall_policy()?;
        let rules = unsafe { firewall.Rules() }
            .map_err(|error| format!("cannot enumerate firewall rules: {error}"))?;
        let name = BSTR::from(rule_name);
        unsafe { rules.Remove(&name) }
            .map_err(|error| format!("cannot remove rule '{rule_name}': {error}"))?;
        tracing::info!(rule = %rule_name, "firewall block rule removed");
        Ok(())
    }
}

#[cfg(windows)]
pub use imp::{block_process_network, unblock_process_network};

#[cfg(not(windows))]
pub fn block_process_network(_process_path: &str, _rule_name: &str) -> Result<(), String> {
    Err("firewall blocking is only supported on Windows".to_string())
}

#[cfg(not(windows))]
pub fn unblock_process_network(_rule_name: &str) -> Result<(), String> {
    Err("firewall blocking is only supported on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rule_name_uses_file_name_and_prefix() {
        let name = default_rule_name(r"C:\Windows\System32\evil.exe");
        assert_eq!(name, "AEGIRN block evil.exe");
        assert!(name.starts_with(RULE_NAME_PREFIX));
    }

    #[test]
    fn validate_rule_name_accepts_default_name() {
        assert!(validate_rule_name(&default_rule_name(
            r"C:\Windows\System32\evil.exe"
        )));
    }

    #[test]
    fn validate_rule_name_accepts_custom_name() {
        assert!(validate_rule_name("AEGIRN block custom-tool.exe"));
        assert!(validate_rule_name("  AEGIRN block padded.exe  "));
    }

    #[test]
    fn validate_rule_name_rejects_third_party_name() {
        assert!(!validate_rule_name("ThirdParty Firewall Rule"));
        assert!(!validate_rule_name("Block inbound"));
        assert!(!validate_rule_name("AEGIRN-Allow evil.exe"));
    }

    #[test]
    fn validate_rule_name_rejects_empty_and_prefix_only() {
        assert!(!validate_rule_name(""));
        assert!(!validate_rule_name("   "));
        assert!(!validate_rule_name(RULE_NAME_PREFIX));
        assert!(!validate_rule_name("  AEGIRN block   "));
    }
}
