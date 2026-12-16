//! 可执行文件路径解析。
//!
//! ETW 提供的映像名可能是 `\Device\HarddiskVolume3\...` 形式的 NT 路径，也可能只是文件名。
//! 优先用 `QueryFullProcessImageNameW` 取得真实 Win32 路径，并通过 `GetProcessTimes`
//! 校验创建时间，避免在 PID 复用窗口内把新进程的路径写到旧事件上。

use chrono::{DateTime, Utc};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::time::filetime_to_utc;

/// 创建时间允许的偏差。超过即认为 PID 已被复用。
const CREATE_TIME_TOLERANCE_SEC: i64 = 2;
/// 路径缓冲区（UTF-16 字符数）。
const PATH_BUFFER_CHARS: usize = 32_768;

/// 解析进程映像的 Win32 绝对路径。
///
/// `expected_create` 为 ETW 载荷给出的创建时间；给出时会做一致性校验，
/// 不一致直接返回 `None`（宁可缺失，不写错路径）。
pub fn resolve_image_path(pid: u32, expected_create: Option<DateTime<Utc>>) -> Option<String> {
    unsafe {
        let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let guard = HandleGuard(handle);

        if let Some(expected) = expected_create {
            let actual = process_creation_time(guard.0);
            if actual.is_some_and(|actual| {
                (actual - expected).num_seconds().abs() > CREATE_TIME_TOLERANCE_SEC
            }) {
                return None;
            }
        }

        let mut buffer = vec![0u16; PATH_BUFFER_CHARS];
        let mut size = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(guard.0, 0, buffer.as_mut_ptr(), &mut size);
        if ok == 0 || size == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buffer[..size as usize]);
        (!path.trim().is_empty()).then(|| path)
    }
}

/// 读取进程的**真实**创建时间与映像路径（用于未追踪进程的按需收养）。
///
/// 与 [`resolve_image_path`] 的区别：这里以创建时间为准，不从 ETW 载荷反推，
/// 因此可用于"服务启动前就已存在"或"start 事件尚未到达"的进程。
/// 打不开（受保护进程 / 已退出）时返回 `None`，调用方保持未归因，不做猜测。
pub fn process_identity(pid: u32) -> Option<(DateTime<Utc>, Option<String>)> {
    if pid == 0 || pid == u32::MAX {
        return None;
    }
    unsafe {
        let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let guard = HandleGuard(handle);
        let created_at = process_creation_time(guard.0)?;
        let mut buffer = vec![0u16; PATH_BUFFER_CHARS];
        let mut size = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(guard.0, 0, buffer.as_mut_ptr(), &mut size);
        let image_path = (ok != 0 && size > 0)
            .then(|| String::from_utf16_lossy(&buffer[..size as usize]))
            .filter(|path| !path.trim().is_empty());
        Some((created_at, image_path))
    }
}

/// 读取进程创建时间（UTC）。
pub fn process_creation_time(handle: HANDLE) -> Option<DateTime<Utc>> {
    unsafe {
        let mut creation = std::mem::zeroed::<windows_sys::Win32::Foundation::FILETIME>();
        let mut exit = std::mem::zeroed::<windows_sys::Win32::Foundation::FILETIME>();
        let mut kernel = std::mem::zeroed::<windows_sys::Win32::Foundation::FILETIME>();
        let mut user = std::mem::zeroed::<windows_sys::Win32::Foundation::FILETIME>();
        if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) == 0 {
            return None;
        }
        let ticks = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
        filetime_to_utc(ticks)
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// 把 NT 设备路径规范化为 Win32 路径。无法映射时返回 `None`。
pub fn normalize_nt_path(raw: &str) -> Option<String> {
    let path = raw.trim();
    if path.is_empty() {
        return None;
    }
    // 已经是 Win32 绝对路径：C:\... 或 \\server\share\...
    if path.len() >= 3 && path.as_bytes()[1] == b':' {
        return Some(path.to_string());
    }
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        // 扩展 UNC（`\\?\UNC\server\share\...`）保留 UNC 根，不能只剥掉前缀。
        if rest.len() >= 4 && rest.as_bytes()[..4].eq_ignore_ascii_case(b"unc\\") {
            let unc = &rest[4..];
            return (!unc.is_empty()).then(|| format!(r"\\{unc}"));
        }
        // 仅接受扩展盘符路径（`\\?\C:\...`）；`\\?\Volume{...}`、`\\?\GLOBALROOT\...`
        // 等未知命名空间不构造伪相对路径。
        return (rest.len() >= 3
            && rest.as_bytes()[0].is_ascii_alphabetic()
            && rest.as_bytes()[1] == b':'
            && rest.as_bytes()[2] == b'\\')
            .then(|| rest.to_string());
    }
    if let Some(rest) = path.strip_prefix(r"\??\") {
        return (rest.len() >= 3
            && rest.as_bytes()[0].is_ascii_alphabetic()
            && rest.as_bytes()[1] == b':'
            && rest.as_bytes()[2] == b'\\')
            .then(|| rest.to_string());
    }
    if let Some(rest) = path.strip_prefix(r"\SystemRoot\") {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        return Some(format!(r"{root}\{rest}"));
    }
    if path.starts_with(r"\Device\") {
        let mappings = dos_device_map();
        for (device, drive) in mappings.iter() {
            if let Some(rest) = path.strip_prefix(device.as_str()) {
                let rest = rest.trim_start_matches('\\');
                if rest.is_empty() {
                    continue;
                }
                return Some(format!(r"{drive}\{rest}"));
            }
        }
    }
    // 纯文件名或无法映射的设备路径：不构造伪路径。
    None
}

type DeviceMap = Vec<(String, String)>;

fn dos_device_map() -> &'static DeviceMap {
    static MAP: OnceLock<DeviceMap> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut map = DeviceMap::new();
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
            let mut buffer = vec![0u16; 1024];
            let len = unsafe { QueryDosDeviceW(wide.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
            if len == 0 || len as usize > buffer.len() {
                continue;
            }
            let target = String::from_utf16_lossy(&buffer[..len as usize]);
            let target = target.trim_end_matches('\0').to_string();
            if target.starts_with(r"\Device\") {
                map.push((target, drive));
            }
        }
        // 长前缀优先，避免 HarddiskVolume1 抢先匹配 HarddiskVolume10。
        map.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        map
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_paths_pass_through() {
        assert_eq!(
            normalize_nt_path(r"C:\Windows\System32\cmd.exe").as_deref(),
            Some(r"C:\Windows\System32\cmd.exe")
        );
        assert_eq!(
            normalize_nt_path(r"\\?\C:\Windows\notepad.exe").as_deref(),
            Some(r"C:\Windows\notepad.exe")
        );
        assert_eq!(
            normalize_nt_path(r"\??\C:\Windows\notepad.exe").as_deref(),
            Some(r"C:\Windows\notepad.exe")
        );
        // 扩展 UNC 保留 UNC 根；未知扩展命名空间不构造伪路径。
        assert_eq!(
            normalize_nt_path(r"\\?\UNC\server\share\dir\file.txt").as_deref(),
            Some(r"\\server\share\dir\file.txt")
        );
        assert_eq!(
            normalize_nt_path(r"\\?\unc\server\share\file.txt").as_deref(),
            Some(r"\\server\share\file.txt")
        );
        assert_eq!(
            normalize_nt_path(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Windows\a.dll"),
            None
        );
        assert_eq!(
            normalize_nt_path(r"\\?\GLOBALROOT\Device\HarddiskVolume1\Windows\a.dll"),
            None
        );
        assert_eq!(normalize_nt_path(r"\??\Volume{guid}\a.dll"), None);
    }

    #[test]
    fn system_root_is_expanded() {
        let normalized = normalize_nt_path(r"\SystemRoot\System32\services.exe").expect("path");
        assert!(normalized.ends_with(r"System32\services.exe"));
        assert!(normalized.contains(':'), "must be an absolute Win32 path");
    }

    #[test]
    fn bare_names_are_not_fabricated() {
        assert_eq!(normalize_nt_path("notepad.exe"), None);
        assert_eq!(normalize_nt_path(""), None);
    }

    #[test]
    fn device_paths_map_to_drive_letters() {
        // 使用本机真实映射构造输入：不存在盘符映射的环境直接跳过。
        let map = dos_device_map();
        let Some((device, drive)) = map.first() else {
            return;
        };
        let input = format!(r"{device}\Windows\System32\cmd.exe");
        assert_eq!(
            normalize_nt_path(&input).as_deref(),
            Some(format!(r"{drive}\Windows\System32\cmd.exe").as_str())
        );
    }
}
