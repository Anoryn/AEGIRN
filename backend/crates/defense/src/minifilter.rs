//! 用户态 Minifilter 通信客户端：探测驱动端口并发送心跳消息。
//!
//! 与 `drivers/aegirn-minifilter` 共享通信协议（端口名 `\\AegirnFilterPort`）。
//! 只有驱动已加载且通信端口可连接时才报告 `loaded = true`，绝不伪造驱动状态。

use serde::{Deserialize, Serialize};

/// 端口名（与驱动 `AEGIRN_PORT_NAME` 一致）。
pub const PORT_NAME: &str = r"\AegirnFilterPort";
pub const PROTOCOL_MAGIC: u32 = 0x4145_4749;
pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_PATH_CHARS: usize = 520;

/// 驱动/端口探测结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinifilterStatus {
    /// 是否已成功连接通信端口（等价于驱动已加载且端口注册成功）。
    pub loaded: bool,
    /// 是否成功完成一次心跳往返（FilterSendMessage）。
    pub heartbeat_ok: bool,
    pub detail: Option<String>,
}

/// 共享消息结构（`#[repr(C, packed)]` 对应 C 侧 `#pragma pack(1)`）。
#[repr(C, packed)]
struct AegirnMessage {
    magic: u32,
    version: u32,
    message_type: u32,
    process_id: u32,
    desired_access: u32,
    create_disposition: u32,
    file_size: u64,
    path_length: u16,
    reserved: u16,
    path: [u16; MAX_PATH_CHARS],
}

impl AegirnMessage {
    fn heartbeat() -> Self {
        Self {
            magic: PROTOCOL_MAGIC,
            version: PROTOCOL_VERSION,
            message_type: 0, // 心跳/能力探测
            process_id: 0,
            desired_access: 0,
            create_disposition: 0,
            file_size: 0,
            path_length: 0,
            reserved: 0,
            path: [0u16; MAX_PATH_CHARS],
        }
    }
}

/// 探测 Minifilter 驱动：连接通信端口并执行一次心跳往返。
pub fn probe_minifilter() -> MinifilterStatus {
    #[cfg(windows)]
    {
        windows_impl::probe()
    }
    #[cfg(not(windows))]
    {
        MinifilterStatus {
            loaded: false,
            heartbeat_ok: false,
            detail: Some("minifilter driver is only supported on Windows".to_string()),
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::{AegirnMessage, MinifilterStatus, PORT_NAME, PROTOCOL_MAGIC, PROTOCOL_VERSION};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::InstallableFileSystems::{
        FilterConnectCommunicationPort, FilterSendMessage,
    };

    pub fn probe() -> MinifilterStatus {
        let wide: Vec<u16> = PORT_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let handle = match unsafe {
            FilterConnectCommunicationPort(PCWSTR(wide.as_ptr()), 0, None, 0, None)
        } {
            Ok(handle) => handle,
            Err(error) => {
                return MinifilterStatus {
                    loaded: false,
                    heartbeat_ok: false,
                    detail: Some(format!("communication port unavailable: {error}")),
                };
            }
        };
        let loaded = handle != HANDLE(std::ptr::null_mut());
        let message = AegirnMessage::heartbeat();
        let mut reply = [0u8; 32];
        let mut returned: u32 = 0;
        let send_result = unsafe {
            FilterSendMessage(
                handle,
                &message as *const AegirnMessage as *const std::ffi::c_void,
                std::mem::size_of::<AegirnMessage>() as u32,
                Some(reply.as_mut_ptr() as *mut std::ffi::c_void),
                reply.len() as u32,
                &mut returned,
            )
        };
        unsafe {
            let _ = CloseHandle(handle);
        }
        match send_result {
            Ok(()) => {
                // 回复缓冲区含 FILTER_REPLY_HEADER（NTSTATUS + 8 字节对齐）后接 AEGIRN_REPLY。
                let header_len = std::mem::size_of::<usize>() * 2;
                let ok = returned as usize >= header_len + 12
                    && reply[header_len..header_len + 12]
                        .windows(4)
                        .step_by(4)
                        .any(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) == PROTOCOL_MAGIC)
                    && returned >= 16;
                MinifilterStatus {
                    loaded: true,
                    heartbeat_ok: ok,
                    detail: if ok {
                        Some(format!("protocol version {}", PROTOCOL_VERSION))
                    } else {
                        Some("heartbeat reply format mismatch".to_string())
                    },
                }
            }
            Err(error) => MinifilterStatus {
                loaded: true,
                heartbeat_ok: false,
                detail: Some(format!("heartbeat failed: {error}")),
            },
        }
    }
}
