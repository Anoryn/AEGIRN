//! Windows Filtering Platform (WFP) 网络防护。
//!
//! 使用受支持的 WFP 用户态管理 API：
//! - `FwpmEngineOpen0` 建立动态会话（进程退出后内核自动清理本会话过滤器，避免残留）；
//! - `FwpmFilterAdd0` 在 `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` 添加阻断过滤器，
//!   支持按远程 IP、远程端口、协议、发起进程（ALE_APP_ID）组合匹配；
//! - `FwpmFilterDeleteById0` 解除阻断；
//! - `FwpmEngineSetOption0(FWPM_ENGINE_COLLECT_NET_EVENTS)` 开启内核网络事件采集
//!   （实时连接观测由既有 ETW 采集器提供，本模块负责主动阻断）。
//!
//! 非 Windows 平台返回 [`WfpError::Unsupported`]，绝不伪造阻断成功。

use serde::{Deserialize, Serialize};

/// WFP 阻断请求。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpBlockRequest {
    /// 远程 IPv4 / IPv6 地址（可选）。
    pub remote_ip: Option<String>,
    /// 远程端口（可选）。
    pub remote_port: Option<u16>,
    /// 协议：tcp | udp（可选；缺省为全部协议）。
    pub protocol: Option<String>,
    /// 发起进程完整路径（可选；缺省为该规则对所有进程生效）。
    pub process_path: Option<String>,
}

impl WfpBlockRequest {
    /// 至少需要一个限定条件，拒绝无边界的全量阻断请求。
    pub fn validate(&self) -> Result<(), WfpError> {
        if self.remote_ip.is_none()
            && self.remote_port.is_none()
            && self.protocol.is_none()
            && self.process_path.is_none()
        {
            return Err(WfpError::Invalid("block request requires at least one condition".into()));
        }
        if let Some(ip) = &self.remote_ip {
            ip.trim()
                .parse::<std::net::IpAddr>()
                .map_err(|_| WfpError::Invalid(format!("invalid remote ip: {ip}")))?;
        }
        if let Some(protocol) = &self.protocol {
            if !matches!(protocol.to_ascii_lowercase().as_str(), "tcp" | "udp") {
                return Err(WfpError::Invalid(format!("unsupported protocol: {protocol}")));
            }
        }
        if let Some(path) = &self.process_path {
            if path.trim().is_empty() {
                return Err(WfpError::Invalid("process path must not be empty".into()));
            }
        }
        Ok(())
    }
}

/// 已创建的 WFP 过滤器信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpFilterInfo {
    pub id: u64,
    pub name: String,
    pub request: WfpBlockRequest,
    pub layer: String,
}

/// WFP 错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WfpError {
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("WFP not supported on this platform")]
    Unsupported,
    #[error("WFP access denied (administrator/SYSTEM required)")]
    AccessDenied,
    #[error("WFP operation failed: {0}")]
    Windows(String),
}

/// WFP 阻断引擎（真实调用 `fwpuclnt.dll`）。
#[cfg(windows)]
pub struct WfpEngine {
    handle: windows::Win32::Foundation::HANDLE,
    filters: std::sync::Mutex<Vec<WfpFilterInfo>>,
    net_events_enabled: std::sync::atomic::AtomicBool,
}

// WFP 引擎句柄可跨线程调用 Fwpm* API（API 自身线程安全），由框架保证。
#[cfg(windows)]
unsafe impl Send for WfpEngine {}
#[cfg(windows)]
unsafe impl Sync for WfpEngine {}

#[cfg(windows)]
impl WfpEngine {
    /// 打开动态 WFP 会话。需要管理员或 SYSTEM 权限。
    pub fn open() -> Result<Self, WfpError> {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmEngineOpen0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
        };
        use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut handle: HANDLE = HANDLE(std::ptr::null_mut());
        let status = unsafe {
            FwpmEngineOpen0(
                None,
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut handle,
            )
        };
        if status != 0 {
            return Err(map_wfp_error(status, "FwpmEngineOpen0"));
        }
        Ok(Self {
            handle,
            filters: std::sync::Mutex::new(Vec::new()),
            net_events_enabled: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// 开启/关闭内核 WFP 网络事件采集（配合 ETW/监控使用）。
    pub fn set_net_events(&self, enabled: bool) -> Result<(), WfpError> {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmEngineSetOption0, FWPM_ENGINE_COLLECT_NET_EVENTS, FWP_UINT8,
        };
        let value = windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0 {
                uint8: u8::from(enabled),
            },
        };
        let status = unsafe {
            FwpmEngineSetOption0(self.handle, FWPM_ENGINE_COLLECT_NET_EVENTS, &value)
        };
        if status != 0 {
            return Err(map_wfp_error(status, "FwpmEngineSetOption0"));
        }
        self.net_events_enabled
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    pub fn net_events_enabled(&self) -> bool {
        self.net_events_enabled.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// 添加阻断过滤器。返回真实过滤器 ID（来自 `FwpmFilterAdd0`）。
    pub fn block(&self, request: &WfpBlockRequest) -> Result<WfpFilterInfo, WfpError> {
        request.validate()?;
        use windows::core::GUID;
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
        use std::os::windows::ffi::OsStrExt;

        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        // 需要在过滤器添加完成前保持存活的内存（WFP 在调用期间复制条件数据）。
        let mut keep_data: Vec<Vec<u8>> = Vec::new();
        let mut keep_blobs: Vec<Box<FWP_BYTE_BLOB>> = Vec::new();
        #[repr(align(8))]
        struct Aligned16([u8; 16]);
        let mut keep_aligned: Vec<Box<Aligned16>> = Vec::new();
        let mut layer = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        let mut layer_name = "ALE_AUTH_CONNECT_V4".to_string();

        if let Some(ip_text) = &request.remote_ip {
            let ip: std::net::IpAddr = ip_text
                .parse()
                .map_err(|_| WfpError::Invalid("invalid remote ip".into()))?;
            match ip {
                std::net::IpAddr::V4(v4) => {
                    // IPv4 以主机字节序 FWP_UINT32 表示。
                    conditions.push(FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint32: u32::from_ne_bytes(v4.octets()),
                            },
                        },
                    });
                }
                std::net::IpAddr::V6(v6) => {
                    // IPv6 以 16 字节数组表示。
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&v6.octets());
                    keep_aligned.push(Box::new(Aligned16(bytes)));
                    let ptr = keep_aligned.last().unwrap().0.as_ptr() as *mut FWP_BYTE_ARRAY16;
                    conditions.push(FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_BYTE_ARRAY16_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 { byteArray16: ptr },
                        },
                    });
                    layer = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
                    layer_name = "ALE_AUTH_CONNECT_V6".to_string();
                }
            }
        }
        if let Some(port) = request.remote_port {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                },
            });
        }
        if let Some(protocol) = &request.protocol {
            let number: u8 = match protocol.to_ascii_lowercase().as_str() {
                "tcp" => 6,
                "udp" => 17,
                _ => return Err(WfpError::Invalid("unsupported protocol".into())),
            };
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: number },
                },
            });
        }
        if let Some(path) = &request.process_path {
            let mut wide: Vec<u16> = std::ffi::OsStr::new(path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            let status = unsafe {
                FwpmGetAppIdFromFileName0(
                    windows::core::PCWSTR(wide.as_mut_ptr()),
                    &mut app_id,
                )
            };
            if status != 0 {
                return Err(map_wfp_error(status, "FwpmGetAppIdFromFileName0"));
            }
            // 复制 blob 到自有内存并释放 API 分配的内存。
            let blob = unsafe { &*app_id };
            let data = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) }.to_vec();
            unsafe {
                let mut raw = app_id as *mut std::ffi::c_void;
                FwpmFreeMemory0(&mut raw);
            }
            keep_data.push(data);
            let last_data = keep_data.last_mut().unwrap();
            keep_blobs.push(Box::new(FWP_BYTE_BLOB {
                size: last_data.len() as u32,
                data: last_data.as_mut_ptr(),
            }));
            let blob_ptr: *const FWP_BYTE_BLOB = &**keep_blobs.last().unwrap();
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: blob_ptr as *mut FWP_BYTE_BLOB,
                    },
                },
            });
        }

        let name = format!("AEGIRN WFP block #{:x}", uuid::Uuid::new_v4().simple());
        let mut name_wide: Vec<u16> = std::ffi::OsStr::new(&name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let description = format!("AEGIRN dynamic block filter ({layer_name})");
        let mut desc_wide: Vec<u16> = std::ffi::OsStr::new(&description)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let uuid = uuid::Uuid::new_v4();
        let filter_key = GUID::from_u128(uuid.as_u128());
        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.filterKey = filter_key;
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: windows::core::PWSTR(name_wide.as_mut_ptr()),
            description: windows::core::PWSTR(desc_wide.as_mut_ptr()),
        };
        filter.flags = FWPM_FILTER_FLAGS(0); // 动态会话：进程退出自动清理，不持久化
        filter.layerKey = layer;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_EMPTY,
            Anonymous: FWP_VALUE0_0 { uint64: std::ptr::null_mut() },
        };
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = conditions.as_mut_ptr();
        filter.action = FWPM_ACTION0 {
            r#type: FWP_ACTION_BLOCK,
            Anonymous: unsafe { std::mem::zeroed() },
        };
        let mut filter_id: u64 = 0;
        let status = unsafe { FwpmFilterAdd0(self.handle, &filter, None, Some(&mut filter_id)) };
        if status != 0 {
            return Err(map_wfp_error(status, "FwpmFilterAdd0"));
        }
        let info = WfpFilterInfo {
            id: filter_id,
            name,
            request: request.clone(),
            layer: layer_name,
        };
        self.filters.lock().unwrap().push(info.clone());
        Ok(info)
    }

    /// 按过滤器 ID 删除阻断规则。
    pub fn unblock(&self, filter_id: u64) -> Result<(), WfpError> {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmFilterDeleteById0;
        let status = unsafe { FwpmFilterDeleteById0(self.handle, filter_id) };
        if status != 0 {
            return Err(map_wfp_error(status, "FwpmFilterDeleteById0"));
        }
        self.filters.lock().unwrap().retain(|f| f.id != filter_id);
        Ok(())
    }

    pub fn list(&self) -> Vec<WfpFilterInfo> {
        self.filters.lock().unwrap().clone()
    }
}

#[cfg(windows)]
impl Drop for WfpEngine {
    fn drop(&mut self) {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineClose0;
        // 动态会话关闭时未显式删除的过滤器由 WFP 自动清理。
        unsafe {
            FwpmEngineClose0(self.handle);
        }
    }
}

#[cfg(windows)]
fn map_wfp_error(status: u32, op: &str) -> WfpError {
    const ERROR_ACCESS_DENIED: u32 = 5;
    const FWP_E_ALREADY_EXISTS: u32 = 0x80320009;
    const FWP_E_NOT_FOUND: u32 = 0x80320008;
    if status == ERROR_ACCESS_DENIED {
        WfpError::AccessDenied
    } else if status == FWP_E_ALREADY_EXISTS || status == FWP_E_NOT_FOUND {
        WfpError::Windows(format!("{op} failed: 0x{status:08x}"))
    } else {
        WfpError::Windows(format!("{op} failed: 0x{status:08x}"))
    }
}

#[cfg(not(windows))]
pub struct WfpEngine;

#[cfg(not(windows))]
impl WfpEngine {
    pub fn open() -> Result<Self, WfpError> {
        Err(WfpError::Unsupported)
    }
    pub fn set_net_events(&self, _enabled: bool) -> Result<(), WfpError> {
        Err(WfpError::Unsupported)
    }
    pub fn net_events_enabled(&self) -> bool {
        false
    }
    pub fn block(&self, request: &WfpBlockRequest) -> Result<WfpFilterInfo, WfpError> {
        request.validate()?;
        Err(WfpError::Unsupported)
    }
    pub fn unblock(&self, _id: u64) -> Result<(), WfpError> {
        Err(WfpError::Unsupported)
    }
    pub fn list(&self) -> Vec<WfpFilterInfo> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_validation_rejects_empty_or_invalid() {
        assert!(WfpBlockRequest::default().validate().is_err());
        assert!(WfpBlockRequest {
            remote_ip: Some("not-an-ip".into()),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(WfpBlockRequest {
            protocol: Some("icmp".into()),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(WfpBlockRequest {
            remote_ip: Some("203.0.113.9".into()),
            remote_port: Some(443),
            protocol: Some("tcp".into()),
            process_path: None,
        }
        .validate()
        .is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn wfp_block_and_unblock_real_api_or_access_denied() {
        match WfpEngine::open() {
            Ok(engine) => {
                let request = WfpBlockRequest {
                    remote_ip: Some("203.0.113.250".into()),
                    remote_port: Some(65000),
                    protocol: Some("tcp".into()),
                    process_path: None,
                };
                let info = engine.block(&request).expect("FwpmFilterAdd0 should succeed");
                assert!(info.id != 0);
                assert_eq!(engine.list().len(), 1);
                engine.unblock(info.id).expect("filter delete should succeed");
                assert!(engine.list().is_empty());
            }
            Err(WfpError::AccessDenied) => {
                // 非管理员测试环境：真实 API 返回拒绝，必须如实体现在错误中。
            }
            Err(other) => panic!("unexpected WFP open error: {other}"),
        }
    }
}
