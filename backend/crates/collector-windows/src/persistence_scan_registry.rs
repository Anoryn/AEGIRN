//! Run / RunOnce 注册表枚举（Win32，仅 Windows 编译）。
//!
//! 仅在 ETW 注册表提供程序不可用时启用：用 `RegOpenKeyExW` + `RegEnumValueW`
//! 读取 HKCU / HKLM 的 Run、RunOnce、RunOnceEx（同时覆盖 64/32 位视图），
//! 由 [`crate::persistence_scan::PersistenceScanner`] 做基线差异。
//!
//! 约束：只读、不写、不删；打开失败按缺失处理；单个键读取失败的**错误码**上报健康，
//! 但不阻塞其他键。

use std::ffi::c_void;

use aegirn_collector_core::decode_registry_value;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND,
    ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_SAM_FLAGS,
};

use crate::persistence_scan::{ScanKind, ScannedItem};

/// 关注的自启动子键（相对 HKCU / HKLM）。
const RUN_SUBKEYS: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx",
];

/// 单个值名称缓冲区（UTF-16 字符数）。注册表值名上限 16383 字符。
const NAME_BUFFER_CHARS: usize = 16_384;
/// 值数据初始缓冲区（字节）。超出时按 `ERROR_MORE_DATA` 返回的实际大小重试一次。
const DATA_BUFFER_BYTES: usize = 64 * 1024;

struct KeyGuard(HKEY);

impl Drop for KeyGuard {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 读取一个自启动键下的全部值。`Err(code)` 表示键不存在以外的打开失败。
unsafe fn read_values(
    hive: HKEY,
    subkey: &str,
    view: REG_SAM_FLAGS,
) -> Result<Vec<(String, Option<String>)>, u32> {
    let subkey = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    let code = RegOpenKeyExW(hive, subkey.as_ptr(), 0, KEY_READ | view, &mut handle);
    if code != ERROR_SUCCESS {
        return Err(code);
    }
    let _guard = KeyGuard(handle);

    let mut values = Vec::new();
    let mut index = 0u32;
    loop {
        let mut name = vec![0u16; NAME_BUFFER_CHARS];
        let mut name_len = name.len() as u32;
        let mut data = vec![0u8; DATA_BUFFER_BYTES];
        let mut data_len = data.len() as u32;
        let mut value_type = 0u32;

        let code = RegEnumValueW(
            handle,
            index,
            name.as_mut_ptr(),
            &mut name_len,
            std::ptr::null(),
            &mut value_type,
            data.as_mut_ptr() as *mut c_void as *mut u8,
            &mut data_len,
        );
        match code {
            ERROR_SUCCESS => {}
            ERROR_NO_MORE_ITEMS => break,
            ERROR_MORE_DATA => {
                // 超大值：按系统返回的所需大小重试一次；仍失败则跳过。
                let mut retry = vec![0u8; data_len as usize];
                let mut retry_len = data_len;
                let mut retry_type = 0u32;
                let mut retry_name = vec![0u16; NAME_BUFFER_CHARS];
                let mut retry_name_len = retry_name.len() as u32;
                let code = RegEnumValueW(
                    handle,
                    index,
                    retry_name.as_mut_ptr(),
                    &mut retry_name_len,
                    std::ptr::null(),
                    &mut retry_type,
                    retry.as_mut_ptr(),
                    &mut retry_len,
                );
                if code != ERROR_SUCCESS {
                    index += 1;
                    continue;
                }
                let value_name = String::from_utf16_lossy(&retry_name[..retry_name_len as usize]);
                let value = decode_registry_value(Some(retry_type), &retry[..retry_len as usize]);
                values.push((value_name, value));
                index += 1;
                continue;
            }
            _ => {
                index += 1;
                continue;
            }
        }
        let value_name = String::from_utf16_lossy(&name[..name_len as usize]);
        let value = decode_registry_value(Some(value_type), &data[..data_len as usize]);
        values.push((value_name, value));
        index += 1;
    }
    Ok(values)
}

/// 扫描 Run / RunOnce。返回值与 `Scanner::scan` 的约定一致：
/// `(条目, 错误)`；条目为 `None` 时表示该键读取失败，错误文本用于健康消息。
pub fn scan_run_values() -> Vec<(Option<ScannedItem>, Option<String>)> {
    let mut out = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (hive, hive_label) in [
        (HKEY_CURRENT_USER, "HKCU"),
        (HKEY_LOCAL_MACHINE, "HKLM"),
    ] {
        for subkey in RUN_SUBKEYS {
            let key_path = format!("{hive_label}\\{subkey}");
            let mut opened = false;
            for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
                match unsafe { read_values(hive, subkey, view) } {
                    Ok(values) => {
                        opened = true;
                        for (value_name, value_data) in values {
                            let id = format!(
                                "run:{}|{}",
                                key_path.to_ascii_lowercase(),
                                value_name.to_ascii_lowercase()
                            );
                            if seen.contains(&id) {
                                continue;
                            }
                            seen.push(id.clone());
                            out.push((
                                Some(ScannedItem {
                                    id,
                                    kind: ScanKind::Run,
                                    detail: value_data.clone().unwrap_or_default(),
                                    registry_key_path: Some(key_path.clone()),
                                    registry_value_name: Some(value_name),
                                    registry_value_data: value_data,
                                    file_path: None,
                                    task_name: None,
                                }),
                                None,
                            ));
                        }
                    }
                    Err(ERROR_FILE_NOT_FOUND) | Err(ERROR_PATH_NOT_FOUND) => {}
                    Err(code) => {
                        if !opened {
                            out.push((
                                None,
                                Some(format!("{key_path} read failed: error {code}")),
                            ));
                        }
                    }
                }
            }
        }
    }
    out
}

/// 事件后回读注册表值（ETW 不回传 `CapturedData` 时的补充）。
///
/// 背景：Windows 11（实测 26100）的 `Microsoft-Windows-Kernel-Registry` 会给出
/// `Type`/`DataSize`，但 `CapturedDataSize=0`，即 **不从内核事件里携带值内容**。
/// 为满足"告警含命令值"的要求，在告警投递前按 `键路径 + 值名` 回读一次。
///
/// 规则（宁缺勿错）：
/// - 绝对路径（`\REGISTRY\MACHINE|USER\...`）直接映射到对应配置单元；
/// - 相对路径（实测 `RelativeName` 常为此形态）同时尝试 HKCU / HKLM，
///   只有**恰好一个**候选键存在同名值时才回填；多个候选命中视为有歧义，返回 `None`；
/// - 只读，不写、不删；最多 6 个候选，单值 64KB 上限。
pub fn read_registry_value(key_path: &str, value_name: Option<&str>) -> Option<String> {
    let key_path = key_path.trim().trim_end_matches('\\');
    if key_path.is_empty() {
        return None;
    }
    let value_name = value_name.unwrap_or("");
    let lower = key_path.to_ascii_lowercase();

    // (hive, subkey) 候选。
    let mut candidates: Vec<(HKEY, String)> = Vec::new();
    for prefix in [
        r"\registry\machine",
        r"hklm",
        r"hkey_local_machine",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let offset = key_path.len() - rest.len();
            push_candidate(&mut candidates, HKEY_LOCAL_MACHINE, &key_path[offset..]);
            break;
        }
    }
    if candidates.is_empty() {
        for prefix in [r"\registry\users", r"\registry\user", r"hku", r"hkey_users"] {
            if let Some(rest) = lower.strip_prefix(prefix) {
                let offset = key_path.len() - rest.len();
                push_candidate(&mut candidates, HKEY_USERS, &key_path[offset..]);
                break;
            }
        }
    }
    if candidates.is_empty() {
        for prefix in [r"hkcu", r"hkey_current_user"] {
            if let Some(rest) = lower.strip_prefix(prefix) {
                let offset = key_path.len() - rest.len();
                push_candidate(&mut candidates, HKEY_CURRENT_USER, &key_path[offset..]);
                break;
            }
        }
    }
    if candidates.is_empty() {
        // 相对路径：无法从事件判断配置单元，两处都试。
        push_candidate(&mut candidates, HKEY_CURRENT_USER, key_path);
        push_candidate(&mut candidates, HKEY_LOCAL_MACHINE, key_path);
    }
    candidates.truncate(6);

    let mut found: Vec<String> = Vec::new();
    for (hive, subkey) in candidates {
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            if let Some(data) = unsafe { query_value(hive, &subkey, value_name, view) } {
                if !found.contains(&data) {
                    found.push(data);
                }
            }
        }
    }
    (found.len() == 1).then(|| found.remove(0))
}

fn push_candidate(candidates: &mut Vec<(HKEY, String)>, hive: HKEY, subkey: &str) {
    let subkey = subkey.trim_matches('\\');
    if !subkey.is_empty() {
        candidates.push((hive, subkey.to_string()));
    }
}

unsafe fn query_value(
    hive: HKEY,
    subkey: &str,
    value_name: &str,
    view: REG_SAM_FLAGS,
) -> Option<String> {
    let subkey = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    if RegOpenKeyExW(hive, subkey.as_ptr(), 0, KEY_READ | view, &mut handle) != ERROR_SUCCESS {
        return None;
    }
    let _guard = KeyGuard(handle);
    let name = wide(value_name);
    let mut value_type = 0u32;
    let mut size = 0u32;
    // 第一次只取大小；缺失/无权限直接放弃。
    if RegQueryValueExW(
        handle,
        name.as_ptr(),
        std::ptr::null(),
        &mut value_type,
        std::ptr::null_mut(),
        &mut size,
    ) != ERROR_SUCCESS
        || size == 0
        || size as usize > DATA_BUFFER_BYTES
    {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    if RegQueryValueExW(
        handle,
        name.as_ptr(),
        std::ptr::null(),
        &mut value_type,
        data.as_mut_ptr(),
        &mut size,
    ) != ERROR_SUCCESS
    {
        return None;
    }
    decode_registry_value(Some(value_type), &data[..size as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只读冒烟：真实调用 RegOpenKeyExW / RegEnumValueW，验证 FFI 参数与解码不 panic。
    /// 不写入、不删除任何注册表项；键不存在时返回空列表同样通过。
    #[test]
    fn enumerates_run_keys_read_only() {
        let items = scan_run_values();
        for (item, error) in &items {
            match item {
                Some(item) => {
                    assert!(!item.id.is_empty());
                    assert!(item
                        .registry_key_path
                        .as_deref()
                        .is_some_and(|path| path.contains(r"\CurrentVersion\")));
                    assert!(item.registry_value_name.as_deref().is_some_and(|name| !name.is_empty()));
                }
                None => assert!(error.as_deref().is_some_and(|text| !text.is_empty())),
            }
        }
    }
}
