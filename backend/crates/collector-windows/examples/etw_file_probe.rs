//! 阶段 3 / M2 可行性探针：`Microsoft-Windows-Kernel-File` ETW 提供程序实测。
//!
//! 目的：在写任何生产代码之前，用本机真实事件确定
//! 提供程序 GUID、关键字、事件 ID、属性名与类型，以及路径/文件对象字段是否可得。
//!
//! 运行：`cargo run -p aegirn-collector-windows --example etw_file_probe`
//! 前置：管理员或 LocalSystem（ETW 内核提供程序）。

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize, CONTROLTRACE_HANDLE,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, PROPERTY_DATA_DESCRIPTOR,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, TRACE_EVENT_INFO,
    WNODE_FLAG_TRACED_GUID,
};

/// `Microsoft-Windows-Kernel-File` 提供程序 GUID。
const KERNEL_FILE_PROVIDER: u128 = 0xEDD0_8927_9CC4_4E65_B970_C256_0FB5_C289;

// 关键字（`wevtutil gp Microsoft-Windows-Kernel-File` 实测清单口径）。
const KW_FILENAME: u64 = 0x10;
const KW_FILEIO: u64 = 0x20;
/// `OP_END` 有意不订阅：每次 I/O 一条且不含路径/文件对象，量最大、价值最低。
#[allow(dead_code)]
const KW_OP_END: u64 = 0x40;
const KW_CREATE: u64 = 0x80;
const KW_READ: u64 = 0x100;
const KW_WRITE: u64 = 0x200;
const KW_DELETE_PATH: u64 = 0x400;
const KW_RENAME_SETLINK_PATH: u64 = 0x800;
const KW_CREATE_NEW_FILE: u64 = 0x1000;

// TDH 输入类型。
const IN_UNICODESTRING: u16 = 1;
const IN_ANSISTRING: u16 = 2;
const IN_UINT16: u16 = 6;
const IN_INT32: u16 = 7;
const IN_UINT32: u16 = 8;
const IN_INT64: u16 = 9;
const IN_UINT64: u16 = 10;
const IN_POINTER: u16 = 16;
const IN_FILETIME: u16 = 17;
const IN_SID: u16 = 19;
const IN_HEXINT32: u16 = 20;
const IN_HEXINT64: u16 = 21;

struct Ctx {
    /// 每个事件 ID 的计数。
    counts: Vec<AtomicU32>,
    /// 每个事件 ID 是否已打印过样例。
    printed: Vec<AtomicBool>,
    /// 只打印该 PID 发出的事件（0 表示全部）。
    focus_pid: u32,
    /// 已打印的事件条数上限（防止刷屏）。
    printed_total: AtomicU32,
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let ctx = (*record).UserContext as *const Ctx;
    if ctx.is_null() {
        return;
    }
    let ctx = &*ctx;
    let record = &*record;
    let id = record.EventHeader.EventDescriptor.Id as usize;
    let focus = ctx.focus_pid == 0 || record.EventHeader.ProcessId == ctx.focus_pid;
    if !focus {
        return;
    }
    if id < ctx.counts.len() {
        ctx.counts[id].fetch_add(1, Ordering::Relaxed);
    }
    let already = id < ctx.printed.len() && ctx.printed[id].swap(true, Ordering::Relaxed);
    let budget = ctx.printed_total.fetch_add(1, Ordering::Relaxed) < 600;
    if budget && (!already || std::env::var("AEGIRN_PROBE_ALL").is_ok()) {
        if std::env::var("AEGIRN_PROBE_VERBOSE").is_ok() {
            print_event(record);
        } else {
            print_compact(record);
        }
    }
}

/// 紧凑单行输出：用于逐条还原一次文件操作的完整事件序列。
unsafe fn print_compact(record: &EVENT_RECORD) {
    let mut name = String::new();
    let mut file_object = String::new();
    let mut file_key = String::new();
    let mut info_class = String::new();
    let mut size = 0u32;
    if TdhGetEventInformation(record, 0, ptr::null(), ptr::null_mut(), &mut size)
        != ERROR_INSUFFICIENT_BUFFER
        || size == 0
    {
        println!("compact: <no schema>");
        return;
    }
    let words = (size as usize).div_ceil(8).max(1);
    let mut buffer = vec![0u64; words];
    let mut size = (words * 8) as u32;
    let info = buffer.as_mut_ptr() as *mut TRACE_EVENT_INFO;
    if TdhGetEventInformation(record, 0, ptr::null(), info, &mut size) != ERROR_SUCCESS {
        return;
    }
    let count = (*info).PropertyCount as usize;
    let base = buffer.as_ptr() as *const u8;
    let array = (*info).EventPropertyInfoArray.as_ptr();
    for index in 0..count {
        let property = &*array.add(index);
        let offset = property.NameOffset as usize;
        if offset == 0 {
            continue;
        }
        let property_name = read_utf16_at(base, offset).unwrap_or_default();
        let in_type = property.Anonymous1.nonStructType.InType;
        let value = property_value(record, &property_name, in_type);
        match property_name.as_str() {
            "FileName" | "FilePath" => name = value,
            "FileObject" => file_object = value,
            "FileKey" => file_key = value,
            "InfoClass" | "ExtraInformation" => {
                info_class.push_str(&format!("{property_name}={value} "))
            }
            _ => {}
        }
    }
    println!(
        "#{} tid={} obj={} key={} {}name={}",
        record.EventHeader.EventDescriptor.Id,
        record.EventHeader.ThreadId,
        file_object.split('(').next().unwrap_or(""),
        file_key.split('(').next().unwrap_or(""),
        info_class,
        name
    );
}

unsafe fn print_event(record: &EVENT_RECORD) {
    let provider = GUID::from_u128(KERNEL_FILE_PROVIDER);
    let header = &record.EventHeader;
    println!(
        "\n=== event_id={} version={} opcode={} level={} task={} keyword=0x{:x} pid={} tid={} ===",
        header.EventDescriptor.Id,
        header.EventDescriptor.Version,
        header.EventDescriptor.Opcode,
        header.EventDescriptor.Level,
        header.EventDescriptor.Task,
        header.EventDescriptor.Keyword,
        header.ProcessId,
        header.ThreadId
    );
    if !(header.ProviderId.data1 == provider.data1
        && header.ProviderId.data2 == provider.data2
        && header.ProviderId.data3 == provider.data3
        && header.ProviderId.data4 == provider.data4)
    {
        println!(
            "  provider={{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}} (not Kernel-File)",
            header.ProviderId.data1,
            header.ProviderId.data2,
            header.ProviderId.data3,
            header.ProviderId.data4[0],
            header.ProviderId.data4[1],
            header.ProviderId.data4[2],
            header.ProviderId.data4[3],
            header.ProviderId.data4[4],
            header.ProviderId.data4[5],
            header.ProviderId.data4[6],
            header.ProviderId.data4[7]
        );
        return;
    }
    let mut size = 0u32;
    let code = TdhGetEventInformation(record, 0, ptr::null(), ptr::null_mut(), &mut size);
    if code != ERROR_INSUFFICIENT_BUFFER || size == 0 {
        println!("  <no TDH schema> code={code}");
        return;
    }
    let words = (size as usize).div_ceil(8).max(1);
    let mut buffer = vec![0u64; words];
    let mut size = (words * 8) as u32;
    let info = buffer.as_mut_ptr() as *mut TRACE_EVENT_INFO;
    if TdhGetEventInformation(record, 0, ptr::null(), info, &mut size) != ERROR_SUCCESS {
        println!("  <TDH information failed>");
        return;
    }
    let count = (*info).PropertyCount as usize;
    let base = buffer.as_ptr() as *const u8;
    let array = (*info).EventPropertyInfoArray.as_ptr();
    for index in 0..count {
        let property = &*array.add(index);
        let offset = property.NameOffset as usize;
        if offset == 0 {
            continue;
        }
        let name = read_utf16_at(base, offset).unwrap_or_else(|| "<unnamed>".to_string());
        let in_type = property.Anonymous1.nonStructType.InType;
        let value = property_value(record, &name, in_type);
        println!("  {name}:{in_type} = {value}");
    }
}

unsafe fn property_value(record: &EVENT_RECORD, name: &str, in_type: u16) -> String {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let descriptor = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wide.as_ptr() as u64,
        ArrayIndex: 0,
        Reserved: 0,
    };
    let mut size = 0u32;
    if TdhGetPropertySize(record, 0, ptr::null(), 1, &descriptor, &mut size) != ERROR_SUCCESS
        || size == 0
    {
        return "<size failed>".to_string();
    }
    let words = (size as usize).div_ceil(4).max(1);
    let mut buffer = vec![0u32; words];
    if TdhGetProperty(
        record,
        0,
        ptr::null(),
        1,
        &descriptor,
        size,
        buffer.as_mut_ptr() as *mut u8,
    ) != ERROR_SUCCESS
    {
        return "<read failed>".to_string();
    }
    let bytes: &[u8] = std::slice::from_raw_parts(buffer.as_ptr() as *const u8, size as usize);
    match in_type {
        IN_UNICODESTRING => utf16(bytes),
        IN_ANSISTRING => format!("ansi({})", net_ansi(bytes)),
        IN_UINT16 if bytes.len() >= 2 => format!("{}", u16::from_le_bytes([bytes[0], bytes[1]])),
        IN_UINT32 | IN_HEXINT32 if bytes.len() >= 4 => format!(
            "{}(0x{:x})",
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        ),
        IN_INT32 if bytes.len() >= 4 => {
            format!("{}", i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        IN_UINT64 | IN_POINTER | IN_HEXINT64 if bytes.len() >= 8 => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            let value = u64::from_le_bytes(raw);
            format!("{value}(0x{value:x})")
        }
        IN_INT64 if bytes.len() >= 8 => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            format!("{}", i64::from_le_bytes(raw))
        }
        IN_FILETIME if bytes.len() >= 8 => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            format!("filetime={}", u64::from_le_bytes(raw))
        }
        IN_SID => format!("sid({} bytes)", bytes.len()),
        _ => format!("<type {in_type}, {} bytes>", bytes.len()),
    }
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn net_ansi(bytes: &[u8]) -> String {
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
    let len = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    if len == 0 {
        return String::new();
    }
    unsafe {
        let needed =
            MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len as i32, ptr::null_mut(), 0);
        if needed <= 0 {
            return String::new();
        }
        let mut out = vec![0u16; needed as usize];
        let written =
            MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len as i32, out.as_mut_ptr(), needed);
        String::from_utf16_lossy(&out[..written.max(0) as usize])
    }
}

unsafe fn read_utf16_at(base: *const u8, offset: usize) -> Option<String> {
    let raw = base.add(offset) as *const u16;
    let mut len = 0usize;
    while len < 512 && *raw.add(len) != 0 {
        len += 1;
    }
    (len > 0).then(|| String::from_utf16_lossy(std::slice::from_raw_parts(raw, len)))
}

struct Properties {
    buffer: Vec<u64>,
}

impl Properties {
    fn new(name: &[u16]) -> Self {
        let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let total = size + name.len() * 2;
        let words = total.div_ceil(8).max(1);
        let mut buffer = vec![0u64; words];
        unsafe {
            let properties = buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            (*properties).Wnode.BufferSize = total as u32;
            (*properties).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*properties).Wnode.ClientContext = 2;
            (*properties).BufferSize = 64;
            (*properties).MinimumBuffers = 32;
            (*properties).MaximumBuffers = 128;
            (*properties).FlushTimer = 1;
            (*properties).LogFileMode =
                windows_sys::Win32::System::Diagnostics::Etw::EVENT_TRACE_REAL_TIME_MODE;
            (*properties).LoggerNameOffset = size as u32;
            let destination = (buffer.as_mut_ptr() as *mut u8).add(size) as *mut u16;
            for (index, unit) in name.iter().enumerate() {
                *destination.add(index) = *unit;
            }
        }
        Self { buffer }
    }

    fn as_mut(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        self.buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn main() {
    let session_name = format!("AEGIRN-FileProbe-{}", std::process::id());
    let name = wide(&session_name);

    let mut counts: Vec<AtomicU32> = (0..64).map(|_| AtomicU32::new(0)).collect();
    let mut printed: Vec<AtomicBool> = (0..64).map(|_| AtomicBool::new(false)).collect();
    let context = Arc::new(Ctx {
        counts: std::mem::take(&mut counts),
        printed: std::mem::take(&mut printed),
        focus_pid: std::process::id(),
        printed_total: AtomicU32::new(0),
    });

    unsafe {
        let mut properties = Properties::new(&name);
        let mut session = CONTROLTRACE_HANDLE { Value: 0 };
        let mut code = StartTraceW(&mut session, name.as_ptr(), properties.as_mut());
        if code == ERROR_ALREADY_EXISTS {
            let mut stop = Properties::new(&name);
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                name.as_ptr(),
                stop.as_mut(),
                EVENT_TRACE_CONTROL_STOP,
            );
            let mut retry = Properties::new(&name);
            code = StartTraceW(&mut session, name.as_ptr(), retry.as_mut());
        }
        if code != ERROR_SUCCESS {
            eprintln!("StartTraceW failed: code {code} (需要管理员并启用 SeSystemProfilePrivilege)");
            std::process::exit(2);
        }

        let provider = GUID::from_u128(KERNEL_FILE_PROVIDER);
        let keywords = KW_FILENAME
            | KW_FILEIO
            | KW_CREATE
            | KW_READ
            | KW_WRITE
            | KW_DELETE_PATH
            | KW_RENAME_SETLINK_PATH
            | KW_CREATE_NEW_FILE;
        let code = EnableTraceEx2(
            session,
            &provider,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            5, // TRACE_LEVEL_VERBOSE
            keywords,
            0,
            0,
            ptr::null(),
        );
        println!("session={session_name} keywords=0x{keywords:x} enable_code={code}");
        if code != ERROR_SUCCESS {
            eprintln!("EnableTraceEx2(Kernel-File) failed: code {code}");
        }

        let mut logfile = Box::new(std::mem::zeroed::<EVENT_TRACE_LOGFILEW>());
        logfile.LoggerName = name.as_ptr() as *mut u16;
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Context = Arc::as_ptr(&context) as *mut c_void;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);
        let trace = OpenTraceW(&mut *logfile);
        if trace.Value == u64::MAX {
            eprintln!("OpenTraceW failed");
            std::process::exit(3);
        }

        let consumer = std::thread::spawn(move || {
            let handles = [trace];
            ProcessTrace(handles.as_ptr(), 1, ptr::null(), ptr::null())
        });

        std::thread::sleep(std::time::Duration::from_millis(500));
        perform_file_operations();
        std::thread::sleep(std::time::Duration::from_millis(2500));

        CloseTrace(trace);
        let mut stop = Properties::new(&name);
        let stop_code = ControlTraceW(
            session,
            name.as_ptr(),
            stop.as_mut(),
            EVENT_TRACE_CONTROL_STOP,
        );
        let _ = consumer.join();
        println!("\nstop_code={stop_code}");

        println!("\n--- event id histogram (Kernel-File) ---");
        for (id, count) in context.counts.iter().enumerate() {
            let value = count.load(Ordering::Relaxed);
            if value > 0 {
                println!("  id={id} count={value}");
            }
        }

        // 顺带报告 Kernel-Process 的 FileObject 关联可能性。
        let _ = CloseHandle;
        let _ = IN_SID;
    }
}

fn perform_file_operations() {
    let dir = std::env::temp_dir().join(format!("aegirn-file-probe-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("probe.txt");
    println!("\n--- file operations in {} ---", dir.display());

    println!(">>> MARK create");
    let _ = std::fs::write(&path, b"hello-aegirn");
    println!(">>> MARK read");
    let _ = std::fs::read(&path);
    println!(">>> MARK wait");
    std::thread::sleep(std::time::Duration::from_millis(500));
    println!(">>> MARK rename");
    let renamed = dir.join("probe-renamed.txt");
    let _ = std::fs::rename(&path, &renamed);
    println!(">>> MARK wait2");
    std::thread::sleep(std::time::Duration::from_millis(300));
    println!(">>> MARK delete");
    let _ = std::fs::remove_file(&renamed);
    println!(">>> MARK wait3");
    std::thread::sleep(std::time::Duration::from_millis(300));
    println!(">>> MARK cleanup");
    let _ = std::fs::remove_dir_all(&dir);
}
