//! TDH（Trace Data Helper）解码。
//!
//! 不使用固定二进制偏移解析载荷：不同 Windows 版本的 `Microsoft-Windows-Kernel-Process`
//! 事件模板会增删字段。这里先用 `TdhGetEventInformation` 取得事件属性表（名称 + 类型），
//! 再用 `TdhGetProperty` 按属性名取值，布局变化由 TDH 负责兼容。
//!
//! 类型不匹配、尺寸异常或取值失败一律返回 `None`，由上层记录为字段缺失，绝不猜测。

use std::collections::HashMap;
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize, EVENT_RECORD,
    PROPERTY_DATA_DESCRIPTOR, TRACE_EVENT_INFO,
};

use super::identity;

// TDH 输入类型（`EVENT_PROPERTY_INFO.InType`，对应 tdh.h 的 TDH_INTYPE_*）。
//
// 注意：这套编码与 windows-sys 导出的 `ETW_*_TYPE_VALUE`（OutType，100+ 偏移）不同。
// 例如 IN 类型 1 是 UnicodeString、17 是 FILETIME、19 是 SID。
// 早期把它当成 OutType 会导致字符串被按错误编码解释（实测出现过乱码），此处以实测为准。
const TDH_INTYPE_UNICODESTRING: u16 = 1;
const TDH_INTYPE_ANSISTRING: u16 = 2;
const TDH_INTYPE_UINT16: u16 = 6;
const TDH_INTYPE_INT32: u16 = 7;
const TDH_INTYPE_UINT32: u16 = 8;
const TDH_INTYPE_INT64: u16 = 9;
const TDH_INTYPE_UINT64: u16 = 10;
const TDH_INTYPE_POINTER: u16 = 16;
const TDH_INTYPE_FILETIME: u16 = 17;
const TDH_INTYPE_SYSTEMTIME: u16 = 18;
const TDH_INTYPE_SID: u16 = 19;
const TDH_INTYPE_HEXINT32: u16 = 20;
const TDH_INTYPE_HEXINT64: u16 = 21;

/// 属性上限。防御异常事件导致的超大分配。
const MAX_PROPERTIES: usize = 512;
/// 单属性取值上限（字节）。
const MAX_PROPERTY_BYTES: u32 = 64 * 1024;

/// 事件 schema 缓存键：`(provider GUID 字节, event_id, version)`。
type SchemaKey = ([u8; 16], u16, u8);

/// 全局事件 schema 缓存。
///
/// `TdhGetEventInformation` 的解析结果只依赖 (provider, event_id, version)，
/// 与单条事件载荷无关，可安全跨事件复用，避免每条 ETW 事件都重新解析并分配
/// 属性名表。`OnceLock` 负责静态初始化，`Mutex<HashMap>` 做键值缓存；
/// 解析（慢路径）在锁外执行，缓存锁只保护短暂的读写。
fn schema_cache() -> &'static Mutex<HashMap<SchemaKey, Arc<EventSchema>>> {
    static CACHE: OnceLock<Mutex<HashMap<SchemaKey, Arc<EventSchema>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 缓存条目上限：防御异常提供程序产生大量唯一 schema 导致内存无界增长。
const SCHEMA_CACHE_MAX: usize = 512;

/// 从事件记录提取缓存键。
fn schema_key(record: &EVENT_RECORD) -> SchemaKey {
    let header = &record.EventHeader;
    let guid = &header.ProviderId;
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&guid.data1.to_le_bytes());
    bytes[4..6].copy_from_slice(&guid.data2.to_le_bytes());
    bytes[6..8].copy_from_slice(&guid.data3.to_le_bytes());
    bytes[8..16].copy_from_slice(&guid.data4);
    (
        bytes,
        header.EventDescriptor.Id,
        header.EventDescriptor.Version,
    )
}

/// 已解析的事件属性表。
///
/// 属性名与类型在解析阶段即复制出来，因此不需要继续持有 `TRACE_EVENT_INFO` 缓冲区；
/// 取值阶段由 `TdhGetProperty` 直接基于事件记录解析。
pub struct EventSchema {
    names: Vec<(String, u16)>,
}

impl EventSchema {
    /// 解析事件属性表（带 `(provider, event_id, version)` 缓存）。
    /// 返回 `None` 表示无法解码该事件。
    ///
    /// # Safety
    /// `record` 必须是 ETW 回调给出的有效事件记录指针。
    pub unsafe fn resolve(record: *const EVENT_RECORD) -> Option<Arc<EventSchema>> {
        if record.is_null() {
            return None;
        }
        let key = schema_key(&*record);
        // 快路径：命中缓存时直接复用已解析 schema，无 FFI 调用与内存分配。
        if let Some(hit) = schema_cache()
            .lock()
            .ok()
            .and_then(|cache| cache.get(&key).cloned())
        {
            return Some(hit);
        }
        // 慢路径：锁外执行 FFI 解析，避免缓存锁被 TdhGetEventInformation 阻塞。
        let parsed = Arc::new(Self::parse(record)?);
        if let Ok(mut cache) = schema_cache().lock() {
            if cache.len() >= SCHEMA_CACHE_MAX {
                cache.clear();
            }
            cache.insert(key, parsed.clone());
        }
        Some(parsed)
    }

    /// 实际执行 `TdhGetEventInformation` 构建属性表（仅缓存未命中时调用）。
    ///
    /// # Safety
    /// `record` 必须是 ETW 回调给出的有效事件记录指针。
    unsafe fn parse(record: *const EVENT_RECORD) -> Option<Self> {
        if record.is_null() {
            return None;
        }
        let mut size = 0u32;
        let code = TdhGetEventInformation(record, 0, ptr::null(), ptr::null_mut(), &mut size);
        if code != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            // 事件无 schema 信息（或提供程序未注册），无法安全解码。
            return None;
        }
        let words = (size as usize).div_ceil(8).max(1);
        let mut buffer = vec![0u64; words];
        let mut size = (words * 8) as u32;
        let info = buffer.as_mut_ptr() as *mut TRACE_EVENT_INFO;
        let code = TdhGetEventInformation(record, 0, ptr::null(), info, &mut size);
        if code != ERROR_SUCCESS {
            return None;
        }

        let count = (*info).PropertyCount as usize;
        if count == 0 || count > MAX_PROPERTIES {
            return None;
        }
        let base = buffer.as_ptr() as *const u8;
        let array = (*info).EventPropertyInfoArray.as_ptr();
        let mut names = Vec::with_capacity(count);
        for index in 0..count {
            let property = &*array.add(index);
            let offset = property.NameOffset as usize;
            if offset == 0 {
                continue;
            }
            let Some(name) = read_utf16_at(base, offset) else {
                continue;
            };
            let in_type = property.Anonymous1.nonStructType.InType;
            names.push((name, in_type));
        }
        if names.is_empty() {
            return None;
        }
        Some(Self { names })
    }

    pub fn contains(&self, name: &str) -> bool {
        self.names.iter().any(|(candidate, _)| candidate == name)
    }

    /// 返回第一个存在的属性名对应的输入类型。
    fn in_type(&self, name: &str) -> Option<u16> {
        self.names
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, in_type)| *in_type)
    }

    /// 按候选名依次尝试，返回首个存在且类型匹配的 u32 值。
    pub unsafe fn first_u32(
        &self,
        record: *const EVENT_RECORD,
        candidates: &[&str],
    ) -> Option<u32> {
        for name in candidates {
            match self.in_type(name) {
                Some(TDH_INTYPE_UINT32)
                | Some(TDH_INTYPE_INT32)
                | Some(TDH_INTYPE_HEXINT32) => {
                    if let Some(value) = self.property_bytes(record, name) {
                        if value.len() >= 4 {
                            return Some(u32::from_le_bytes([
                                value[0], value[1], value[2], value[3],
                            ]));
                        }
                    }
                }
                Some(TDH_INTYPE_UINT16) => {
                    if let Some(value) = self.property_bytes(record, name) {
                        if value.len() >= 2 {
                            return Some(u16::from_le_bytes([value[0], value[1]]) as u32);
                        }
                    }
                }
                _ => continue,
            }
        }
        None
    }

    pub unsafe fn first_u64(
        &self,
        record: *const EVENT_RECORD,
        candidates: &[&str],
    ) -> Option<u64> {
        for name in candidates {
            match self.in_type(name) {
                Some(TDH_INTYPE_UINT64)
                | Some(TDH_INTYPE_INT64)
                | Some(TDH_INTYPE_HEXINT64)
                | Some(TDH_INTYPE_FILETIME)
                | Some(TDH_INTYPE_SYSTEMTIME)
                | Some(TDH_INTYPE_POINTER) => {
                    if let Some(value) = self.property_bytes(record, name) {
                        if value.len() >= 8 {
                            let mut bytes = [0u8; 8];
                            bytes.copy_from_slice(&value[..8]);
                            return Some(u64::from_le_bytes(bytes));
                        }
                    }
                }
                Some(TDH_INTYPE_UINT32)
                | Some(TDH_INTYPE_INT32)
                | Some(TDH_INTYPE_HEXINT32) => {
                    if let Some(value) = self.property_bytes(record, name) {
                        if value.len() >= 4 {
                            return Some(u32::from_le_bytes([
                                value[0], value[1], value[2], value[3],
                            ]) as u64);
                        }
                    }
                }
                _ => continue,
            }
        }
        None
    }

    /// 退出码按 32 位解释（`ExitStatus` 通常是 NTSTATUS 的 u32 视图）。
    pub unsafe fn first_i32(
        &self,
        record: *const EVENT_RECORD,
        candidates: &[&str],
    ) -> Option<i32> {
        for name in candidates {
            match self.in_type(name) {
                Some(TDH_INTYPE_UINT32)
                | Some(TDH_INTYPE_INT32)
                | Some(TDH_INTYPE_HEXINT32) => {
                    return self.first_u32(record, &[*name]).map(|value| value as i32);
                }
                _ => continue,
            }
        }
        None
    }

    /// 取字符串属性（Unicode 或 ANSI）。空串视为缺失。
    pub unsafe fn first_string(
        &self,
        record: *const EVENT_RECORD,
        candidates: &[&str],
    ) -> Option<String> {
        for name in candidates {
            let in_type = self.in_type(name);
            if !matches!(in_type, Some(TDH_INTYPE_UNICODESTRING) | Some(TDH_INTYPE_ANSISTRING)) {
                continue;
            }
            let Some(bytes) = self.property_bytes(record, name) else {
                continue;
            };
            let text = if in_type == Some(TDH_INTYPE_ANSISTRING) {
                ansi_to_string(&bytes)
            } else {
                utf16_to_string(&bytes)
            };
            let Some(text) = text else { continue };
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        None
    }

    /// 取任意属性的原始字节（不校验输入类型）。
    ///
    /// 注册表事件的值数据是 `win:Binary`（`CapturedData`），类型表里没有对应的
    /// 字符串/整数解释，必须原样取出后按 `Type` 自行解码；解码策略在
    /// `aegirn_collector_core::decode_registry_value`，本层不做文本猜测。
    ///
    /// # Safety
    /// `record` 必须是 ETW 回调给出的有效事件记录指针。
    pub unsafe fn raw_property(
        &self,
        record: *const EVENT_RECORD,
        name: &str,
    ) -> Option<Vec<u8>> {
        if !self.contains(name) {
            return None;
        }
        self.property_bytes(record, name)
    }

    /// 取 SID 属性，返回字符串形式与对齐后的字节（供账户名解析）。
    pub unsafe fn first_sid(
        &self,
        record: *const EVENT_RECORD,
        candidates: &[&str],
    ) -> Option<(String, Vec<u32>)> {
        for name in candidates {
            if self.in_type(name) != Some(TDH_INTYPE_SID) {
                continue;
            }
            let Some(words) = self.property_aligned(record, name) else {
                continue;
            };
            let Some(text) = identity::sid_to_string(&words) else {
                continue;
            };
            return Some((text, words));
        }
        None
    }

    /// 按属性名取值（原始字节）。
    unsafe fn property_bytes(&self, record: *const EVENT_RECORD, name: &str) -> Option<Vec<u8>> {
        let (words, size) = self.property_aligned_with_len(record, name)?;
        let raw = words.as_ptr() as *const u8;
        Some(std::slice::from_raw_parts(raw, size).to_vec())
    }

    unsafe fn property_aligned(
        &self,
        record: *const EVENT_RECORD,
        name: &str,
    ) -> Option<Vec<u32>> {
        self.property_aligned_with_len(record, name)
            .map(|(words, _)| words)
    }

    /// 返回 4 字节对齐的缓冲区与实际字节长度。
    unsafe fn property_aligned_with_len(
        &self,
        record: *const EVENT_RECORD,
        name: &str,
    ) -> Option<(Vec<u32>, usize)> {
        debug_assert!(self.contains(name));
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let descriptor = PROPERTY_DATA_DESCRIPTOR {
            PropertyName: wide.as_ptr() as u64,
            ArrayIndex: 0,
            Reserved: 0,
        };
        let mut size = 0u32;
        let code = TdhGetPropertySize(record, 0, ptr::null(), 1, &descriptor, &mut size);
        if code != ERROR_SUCCESS || size == 0 || size > MAX_PROPERTY_BYTES {
            return None;
        }
        let words = (size as usize).div_ceil(4).max(1);
        let mut buffer = vec![0u32; words];
        let code = TdhGetProperty(
            record,
            0,
            ptr::null(),
            1,
            &descriptor,
            size,
            buffer.as_mut_ptr() as *mut u8,
        );
        if code != ERROR_SUCCESS {
            return None;
        }
        Some((buffer, size as usize))
    }
}

/// UTF-16LE 字节 → 字符串（截断到首个 NUL）。
fn utf16_to_string(bytes: &[u8]) -> Option<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
}

/// ANSI（系统代码页）字节 → 字符串。使用 `MultiByteToWideChar`，
/// 避免把非 ASCII 路径按 UTF-8 解释成乱码（那会构成伪造数据）。
fn ansi_to_string(bytes: &[u8]) -> Option<String> {
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
    if bytes.is_empty() {
        return None;
    }
    let len = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    if len == 0 {
        return None;
    }
    unsafe {
        let needed = MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len as i32, std::ptr::null_mut(), 0);
        if needed <= 0 {
            return None;
        }
        let mut buffer = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(
            CP_ACP,
            0,
            bytes.as_ptr(),
            len as i32,
            buffer.as_mut_ptr(),
            needed,
        );
        if written <= 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buffer[..written as usize]))
    }
}

/// 从 `TRACE_EVENT_INFO` 缓冲区按字节偏移读取 UTF-16 字符串。
unsafe fn read_utf16_at(base: *const u8, offset: usize) -> Option<String> {
    let raw = base.add(offset) as *const u16;
    let mut len = 0usize;
    while len < 512 && *raw.add(len) != 0 {
        len += 1;
    }
    (len > 0).then(|| String::from_utf16_lossy(std::slice::from_raw_parts(raw, len)))
}

/// 事件属性清单（名称 + ETW 输入类型），用于诊断与文档取证。
impl EventSchema {
    pub fn property_descriptors(&self) -> Vec<String> {
        self.names
            .iter()
            .map(|(name, in_type)| format!("{name}:{in_type}"))
            .collect()
    }
}
