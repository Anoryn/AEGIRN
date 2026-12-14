//! 阶段 3 / M3 可行性探针：`Microsoft-Windows-DNS-Client` ETW 提供程序实测。
//!
//! 目的：在写任何生产代码之前，用本机真实事件确定
//! 提供程序 GUID、关键字、事件 ID、属性名与 TDH IN 类型，
//! 以及查询名、查询类型、状态、结果地址字段是否可得。
//!
//! 受控触发：仅查询 localhost（系统自带 Resolve-DnsName / nslookup / ping），不抓包、不解密、不阻断。
//!
//! 运行：`cargo run -p aegirn-collector-windows --example m3_dns_probe`
//! 前置：管理员或 LocalSystem（实时 ETW 会话）。

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize, CONTROLTRACE_HANDLE,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR,
    TRACE_EVENT_INFO, WNODE_FLAG_TRACED_GUID,
};

/// `Microsoft-Windows-DNS-Client` 提供程序 GUID（wevtutil gp 实测）。
const DNS_CLIENT_PROVIDER: u128 = 0x1C95_126E_7EEA_49A9_A3FE_A378B03DDB4D;

// TDH 输入类型（TDH_IN_TYPE）。
const IN_UNICODESTRING: u16 = 1;
const IN_ANSISTRING: u16 = 2;
const IN_INT8: u16 = 3;
const IN_UINT8: u16 = 4;
const IN_INT16: u16 = 5;
const IN_UINT16: u16 = 6;
const IN_INT32: u16 = 7;
const IN_UINT32: u16 = 8;
const IN_INT64: u16 = 9;
const IN_UINT64: u16 = 10;
const IN_REAL32: u16 = 11;
const IN_REAL64: u16 = 12;
const IN_BOOL: u16 = 13;
const IN_BINARY: u16 = 14;
const IN_GUID: u16 = 15;
const IN_POINTER: u16 = 16;
const IN_FILETIME: u16 = 17;
const IN_SYSTEMTIME: u16 = 18;
const IN_SID: u16 = 19;
const IN_HEXINT32: u16 = 20;
const IN_HEXINT64: u16 = 21;

const EVENT_ID_SLOTS: usize = 100000;

struct Ctx {
    counts: Vec<AtomicU32>,
    schema_printed: Vec<AtomicBool>,
    sample_counts: Vec<AtomicU32>,
    /// 0 表示采集全部进程的 DNS 事件（DNSAPI 事件由发起查询的进程写出）。
    focus_pid: AtomicU32,
    total: AtomicU64,
    printed: AtomicU32,
}

impl Ctx {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            counts: (0..EVENT_ID_SLOTS).map(|_| AtomicU32::new(0)).collect(),
            schema_printed: (0..EVENT_ID_SLOTS).map(|_| AtomicBool::new(false)).collect(),
            sample_counts: (0..EVENT_ID_SLOTS).map(|_| AtomicU32::new(0)).collect(),
            focus_pid: AtomicU32::new(0),
            total: AtomicU64::new(0),
            printed: AtomicU32::new(0),
        })
    }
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
    if id >= EVENT_ID_SLOTS {
        return;
    }
    ctx.total.fetch_add(1, Ordering::Relaxed);
    ctx.counts[id].fetch_add(1, Ordering::Relaxed);

    let focus = {
        let pid = ctx.focus_pid.load(Ordering::Relaxed);
        pid == 0 || record.EventHeader.ProcessId == pid
    };
    if !focus {
        return;
    }
    let first_schema = !ctx.schema_printed[id].swap(true, Ordering::Relaxed);
    let sample = ctx.sample_counts[id].fetch_add(1, Ordering::Relaxed) < 3;
    let budget = ctx.printed.fetch_add(1, Ordering::Relaxed) < 350;
    if budget && (first_schema || sample) {
        print_event(record, first_schema);
    }
}

unsafe fn print_event(record: &EVENT_RECORD, schema_only: bool) {
    let header = &record.EventHeader;
    println!(
        "\n=== id={} version={} opcode={} level={} task={} keyword=0x{:016x} pid={} tid={} provider={} ===",
        header.EventDescriptor.Id,
        header.EventDescriptor.Version,
        header.EventDescriptor.Opcode,
        header.EventDescriptor.Level,
        header.EventDescriptor.Task,
        header.EventDescriptor.Keyword,
        header.ProcessId,
        header.ThreadId,
        format_guid(&header.ProviderId),
    );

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
        if schema_only {
            println!("  [{index}] {name}:T{in_type}");
        } else {
            let value = property_value(record, &name, in_type);
            println!("  [{index}] {name}:T{in_type} = {value}");
        }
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
        IN_ANSISTRING => {
            use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
            let n = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
            if n == 0 {
                return String::new();
            }
            let needed = MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), n as i32, ptr::null_mut(), 0);
            if needed <= 0 {
                return String::new();
            }
            let mut out = vec![0u16; needed as usize];
            let written = MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), n as i32, out.as_mut_ptr(), needed);
            String::from_utf16_lossy(&out[..written.max(0) as usize])
        }
        IN_UINT16 | IN_HEXINT32 if bytes.len() >= 2 && in_type == IN_UINT16 => {
            let v = u16::from_le_bytes([bytes[0], bytes[1]]);
            format!("{v} (0x{v:x})")
        }
        IN_INT16 if bytes.len() >= 2 => {
            format!("{}", i16::from_le_bytes([bytes[0], bytes[1]]))
        }
        IN_UINT8 | IN_INT8 if !bytes.is_empty() => format!("{}", bytes[0]),
        IN_UINT32 | IN_HEXINT32 if bytes.len() >= 4 => {
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if name.contains("addr") || name.contains("Addr") {
                format!("{v} ({})", ipv4(v))
            } else {
                format!("{v} (0x{v:x})")
            }
        }
        IN_INT32 if bytes.len() >= 4 => {
            format!("{}", i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        IN_UINT64 | IN_POINTER | IN_HEXINT64 if bytes.len() >= 8 => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            let v = u64::from_le_bytes(raw);
            format!("{v} (0x{v:x})")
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
        IN_BOOL if !bytes.is_empty() => format!("{}", bytes[0] != 0),
        IN_REAL32 if bytes.len() >= 4 => {
            format!("{}", f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        IN_REAL64 if bytes.len() >= 8 => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            format!("{}", f64::from_le_bytes(raw))
        }
        IN_BINARY | IN_SID | IN_GUID | IN_SYSTEMTIME => {
            let mut text = String::new();
            for b in bytes.iter().take(32) {
                text.push_str(&format!("{b:02x}"));
            }
            format!("hex[{size}]={text}")
        }
        _ => format!("<type {in_type}, {} bytes>", bytes.len()),
    }
}

fn ipv4(v: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        v & 0xff,
        (v >> 8) & 0xff,
        (v >> 16) & 0xff,
        (v >> 24) & 0xff
    )
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

unsafe fn read_utf16_at(base: *const u8, offset: usize) -> Option<String> {
    let raw = base.add(offset) as *const u16;
    let mut len = 0usize;
    while len < 512 && *raw.add(len) != 0 {
        len += 1;
    }
    (len > 0).then(|| String::from_utf16_lossy(std::slice::from_raw_parts(raw, len)))
}

fn format_guid(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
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
            (*properties).BufferSize = 128;
            (*properties).MinimumBuffers = 64;
            (*properties).MaximumBuffers = 256;
            (*properties).FlushTimer = 1;
            (*properties).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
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
    let session_name = format!("AEGIRN-M3DnsProbe-{}", std::process::id());
    let name = wide(&session_name);
    let context = Ctx::new();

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

        let provider = GUID::from_u128(DNS_CLIENT_PROVIDER);
        // 默认全掩码订阅，记录中实际 keyword 会被打印；
        // 可用 AEGIRN_M3_KEYWORDS=<hex> 覆盖以实测关键字过滤行为。
        let keywords = match std::env::var("AEGIRN_M3_KEYWORDS") {
            Ok(text) => u64::from_str_radix(text.trim_start_matches("0x"), 16)
                .unwrap_or_else(|_| panic!("invalid AEGIRN_M3_KEYWORDS: {text}")),
            Err(_) => u64::MAX,
        };
        let enable_code = EnableTraceEx2(
            session,
            &provider,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            5, // TRACE_LEVEL_VERBOSE
            keywords,
            0,
            0,
            ptr::null(),
        );
        println!("session={session_name} provider={} keywords=0x{keywords:x} enable_code={enable_code}", format_guid(&provider));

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
        println!("\n>>> MARK controlled-dns-start");
        trigger_dns();
        println!(">>> MARK controlled-dns-end");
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
        let stats = &*stop.as_mut();
        println!("\nstop_code={stop_code} events_total={} events_lost={} rt_buffers_lost={}",
            context.total.load(Ordering::Relaxed),
            stats.EventsLost,
            stats.RealTimeBuffersLost,
        );

        println!("\n--- event id histogram (DNS-Client) ---");
        let mut top: Vec<(usize, u32)> = context
            .counts
            .iter()
            .enumerate()
            .filter_map(|(id, c)| {
                let v = c.load(Ordering::Relaxed);
                (v > 0).then_some((id, v))
            })
            .collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        for (id, count) in top.iter().take(60) {
            println!("  id={id} count={count}");
        }
        println!("  distinct_ids={}", top.len());
    }
}

/// 受控 DNS 查询：仅 localhost，使用系统自带工具，不访问外部主机名。
fn trigger_dns() {
    let commands: [(&str, Vec<&str>); 3] = [
        (
            "powershell.exe",
            vec![
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Resolve-DnsName -Name localhost -Type A | Out-Null; Resolve-DnsName -Name localhost -Type AAAA | Out-Null",
            ],
        ),
        ("nslookup.exe", vec!["-type=A", "localhost"]),
        ("ping.exe", vec!["-n", "1", "localhost"]),
    ];
    for (program, args) in commands {
        match std::process::Command::new(program).args(&args).spawn() {
            Ok(mut child) => {
                println!(">>> MARK spawn {program} pid={}", child.id());
                let _ = child.wait();
                println!(">>> MARK exit  {program} pid={}", child.id());
            }
            Err(e) => eprintln!(">>> MARK spawn {program} failed: {e}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}
