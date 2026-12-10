//! 令牌权限检查与 SID → 账户名解析。

use std::ffi::c_void;
use std::ptr;

use chrono::{DateTime, Utc};

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, TokenElevation, TokenUser, PSID, SID_NAME_USE,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};


/// 当前进程是否具备提升权限（管理员/`LocalSystem`）。
///
/// ETW 内核提供程序要求提升权限；本函数只做诊断，不作为放行依据——
/// 真正的判定以 `StartTraceW`/`EnableTraceEx2` 的返回码为准。
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = std::mem::zeroed::<TOKEN_ELEVATION>();
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// SID 字节（已按 4 字节对齐存放）→ 字符串形式（`S-1-5-18`）。
pub fn sid_to_string(sid_bytes: &[u32]) -> Option<String> {
    if sid_bytes.is_empty() {
        return None;
    }
    unsafe {
        let sid = sid_bytes.as_ptr() as PSID;
        let mut raw: *mut u16 = ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut raw) == 0 || raw.is_null() {
            return None;
        }
        let text = read_wide_string(raw);
        LocalFree(raw as *mut c_void);
        text
    }
}

/// SID 字节 → `DOMAIN\账户名`。解析失败返回 `None`（账户名不可用时不得伪造）。
pub fn sid_to_account_name(sid_bytes: &[u32]) -> Option<String> {
    if sid_bytes.is_empty() {
        return None;
    }
    unsafe {
        let sid = sid_bytes.as_ptr() as PSID;
        let mut name_len = 0u32;
        let mut domain_len = 0u32;
        let mut usage: SID_NAME_USE = 0;
        // 第一次调用只取所需长度。
        LookupAccountSidW(
            ptr::null(),
            sid,
            ptr::null_mut(),
            &mut name_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut usage,
        );
        if name_len == 0 {
            return None;
        }
        let mut name = vec![0u16; name_len as usize];
        let mut domain = vec![0u16; domain_len.max(1) as usize];
        let ok = LookupAccountSidW(
            ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut usage,
        );
        if ok == 0 {
            return None;
        }
        let name = String::from_utf16_lossy(&name[..name_len as usize]);
        let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
        Some(if domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        })
    }
}

/// 查询进程令牌的用户主体（只读）。
///
/// 这是标准的权限查询：`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` +
/// `OpenProcessToken(TOKEN_QUERY)`，不读写目标进程内存，不做注入。
/// `expected_create` 用于规避 PID 复用窗口。
pub fn resolve_process_user(
    pid: u32,
    expected_create: Option<DateTime<Utc>>,
) -> Option<(String, Option<String>)> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        if let Some(expected) = expected_create {
            match super::paths::process_creation_time(process) {
                Some(actual) if (actual - expected).num_seconds().abs() > 2 => {
                    CloseHandle(process);
                    return None;
                }
                _ => {}
            }
        }
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            CloseHandle(process);
            return None;
        }
        let user = token_user(token);
        CloseHandle(token);
        CloseHandle(process);
        user
    }
}

unsafe fn token_user(token: HANDLE) -> Option<(String, Option<String>)> {
    let mut size = 0u32;
    GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut size);
    if size < std::mem::size_of::<TOKEN_USER>() as u32 {
        return None;
    }
    let words = (size as usize).div_ceil(8);
    let mut buffer = vec![0u64; words];
    if GetTokenInformation(
        token,
        TokenUser,
        buffer.as_mut_ptr() as *mut c_void,
        size,
        &mut size,
    ) == 0
    {
        return None;
    }
    let token_user = buffer.as_ptr() as *const TOKEN_USER;
    let sid = (*token_user).User.Sid;
    if sid.is_null() {
        return None;
    }
    // SID 长度：8 字节头部 + 4 字节 × 子授权数量。
    let raw = sid as *const u8;
    let sub_authorities = *raw.add(1) as usize;
    let total = 8 + 4 * sub_authorities;
    let mut aligned = vec![0u32; total.div_ceil(4)];
    std::ptr::copy_nonoverlapping(raw, aligned.as_mut_ptr() as *mut u8, total);
    let text = sid_to_string(&aligned)?;
    let account = sid_to_account_name(&aligned);
    Some((text, account))
}

unsafe fn read_wide_string(raw: *const u16) -> Option<String> {
    if raw.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < 512 && *raw.add(len) != 0 {
        len += 1;
    }
    (len > 0).then(|| String::from_utf16_lossy(std::slice::from_raw_parts(raw, len)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_system_sid_maps_to_account() {
        // S-1-5-18：NT AUTHORITY\SYSTEM，本地化名称可能不同，但 SID 字符串必须稳定。
        let bytes: Vec<u32> = vec![0x0000_0101, 0x0500_0000, 0x0000_0012];
        let sid = sid_to_string(&bytes).expect("sid string");
        assert_eq!(sid, "S-1-5-18");
        let account = sid_to_account_name(&bytes);
        assert!(account.is_some(), "builtin SYSTEM SID must resolve");
    }

    #[test]
    fn process_user_resolution_is_read_only_and_bounded() {
        // 当前进程自身一定可查询；PID 复用校验使用真实创建时间。
        let pid = std::process::id();
        let user = resolve_process_user(pid, None);
        assert!(user.is_some(), "current process token must be queryable");
        let (sid, _) = user.unwrap();
        assert!(sid.starts_with("S-1-"), "unexpected sid: {sid}");
        // 明显错误的创建时间必须拒绝解析（防止 PID 复用串味）。
        let bogus = Utc::now() - chrono::Duration::days(1);
        assert!(resolve_process_user(pid, Some(bogus)).is_none());
    }

    #[test]
    fn empty_sid_is_rejected() {
        assert!(sid_to_string(&[]).is_none());
        assert!(sid_to_account_name(&[]).is_none());
    }
}
