//! 服务引导环境文件。
//!
//! 背景（Windows 语义，决定本模块存在的原因）：
//! `LocalSystem` 服务从 `services.exe` 继承环境块，而 `services.exe` 只在系统
//! 启动时构建一次。用 `setx /M` 写入的系统级变量，对新启动的服务**可能不可见**，
//! 重启服务也不保证刷新（微软 KB821761）。开发脚本若只依赖机器级环境变量，
//! 服务会读不到配置路径/数据目录/令牌，任务要求的日志落盘路径就无从保证。
//!
//! 因此这里提供确定性的引导文件：
//! `%ProgramData%\AEGIRN Security\service.env`（UTF-8，`KEY=VALUE` 每行一条）。
//! 由安装器/开发脚本以管理员身份写入，服务启动时在进程入口最早读取。
//! 引导文件中的白名单键**覆盖**同名环境变量：SCM 的环境块可能是开机时的
//! 旧快照，而引导文件是管理员刚刚写入的最新配置。删除该文件即可回退到
//! 纯环境变量方式；`--console` 模式不读取引导文件，避免开发调试被服务配置干扰。
//!
//! 安全约束：
//! - 只接受白名单键，绝不把文件内容当作任意环境注入；
//! - 文件位于 `%ProgramData%`（普通用户可读、仅管理员可写），令牌对本地用户
//!   可见 —— 这与机器级环境变量（HKLM Environment 同样所有用户可读）等价，
//!   本机回环 API 的威胁模型是浏览器 CSRF，不是同一台机器上的多用户隔离；
//!   生产安装器应进一步收紧 ACL（SYSTEM + Administrators）。
//! - 令牌不写日志；本模块只在内存中设置环境变量。

use std::path::PathBuf;

/// 引导文件名。
pub const SERVICE_ENV_FILE: &str = "service.env";

/// 允许从引导文件注入的键。新增键必须在此显式登记。
const ALLOWED_KEYS: [&str; 5] = [
    "AEGIRN_CONFIG_PATH",
    "AEGIRN_DATA_DIR",
    "AEGIRN_API_TOKEN",
    "AEGIRN_DATABASE_URL",
    /// 仅开发脚本（dev-desktop.cmd）写入：release 后端放行 tauri dev 的
    /// localhost:1420 origin。生产安装器不写，默认收紧（见 routes.rs）。
    "AEGIRN_DEV_CORS",
];

/// 引导文件路径：`%ProgramData%\AEGIRN Security\service.env`。
pub fn bootstrap_env_path() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("AEGIRN Security").join(SERVICE_ENV_FILE)
}

/// 把引导文件中的白名单变量写入当前进程环境（覆盖同名变量）。
///
/// 必须在创建 Tokio 运行时/工作线程之前调用：`std::env::set_var` 只在单线程
/// 启动阶段是安全的。任何读取/解析错误都静默忽略（服务会走自己的默认路径，
/// 并在日志中记录实际生效的配置）。
pub fn apply_bootstrap_env() {
    let path = bootstrap_env_path();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return;
    };

    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // 允许 UTF-8 BOM 出现在首行键名前。
        let line = line.trim_start_matches('\u{feff}');
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !ALLOWED_KEYS.contains(&key) {
            continue;
        }
        let value = unquote(value.trim());
        if value.is_empty() {
            continue;
        }
        std::env::set_var(key, value);
    }
}

fn unquote(value: &str) -> &str {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_values_are_unwrapped() {
        assert_eq!(unquote("\"C:\\data\""), "C:\\data");
        assert_eq!(unquote("'x'"), "x");
        assert_eq!(unquote("plain"), "plain");
        assert_eq!(unquote("\""), "\"");
    }

    #[test]
    fn bootstrap_path_stays_under_program_data() {
        let path = bootstrap_env_path();
        assert!(path.ends_with(PathBuf::from("AEGIRN Security").join(SERVICE_ENV_FILE)));
    }

    #[test]
    fn allowlist_rejects_arbitrary_keys() {
        assert!(ALLOWED_KEYS.contains(&"AEGIRN_DATA_DIR"));
        assert!(ALLOWED_KEYS.contains(&"AEGIRN_DEV_CORS"));
        assert!(!ALLOWED_KEYS.contains(&"PATH"));
        assert!(!ALLOWED_KEYS.contains(&"RUST_LOG"));
    }
}
