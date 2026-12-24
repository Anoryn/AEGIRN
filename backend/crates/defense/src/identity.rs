//! 文件身份识别：SHA-256、PE 结构解析、Authenticode 数字签名验证。
//!
//! 所有字段均来自真实文件内容或 Windows 受支持的校验 API，不使用占位值。

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Authenticode 校验结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// 签名有效且证书链受信任。
    Valid,
    /// 签名完整但证书链不受信任（如自签名或未知根）。
    ValidUntrusted,
    /// 文件没有内嵌签名。
    NotSigned,
    /// 签名存在但与文件内容摘要不匹配（被篡改）。
    HashMismatch,
    /// 签名存在但被吊销 / 过期 / 显式不信任。
    Untrusted,
    /// 当前平台不支持 Authenticode 验证。
    Unsupported,
    /// 校验 API 返回了未分类错误。
    Error,
}

impl SignatureStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::ValidUntrusted => "valid_untrusted",
            Self::NotSigned => "not_signed",
            Self::HashMismatch => "hash_mismatch",
            Self::Untrusted => "untrusted",
            Self::Unsupported => "unsupported",
            Self::Error => "error",
        }
    }

    /// 是否可作为信誉加分项（仅完全可信签名）。
    pub fn is_trusted(self) -> bool {
        matches!(self, Self::Valid)
    }
}

/// 数字签名信息。`status` 由真实校验得出；非 Windows 平台为 `unsupported`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    /// 签名证书主题（简单显示名，通常是公司名）。
    pub signer: Option<String>,
    /// 签名证书签发者显示名。
    pub issuer: Option<String>,
    /// 校验 API 的原始错误说明（仅诊断用，不含敏感数据）。
    pub detail: Option<String>,
}

impl SignatureInfo {
    pub fn unsupported() -> Self {
        Self {
            status: SignatureStatus::Unsupported,
            signer: None,
            issuer: None,
            detail: Some("Authenticode verification requires Windows".to_string()),
        }
    }
}

/// PE 可执行文件基本结构信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeInfo {
    /// 机器类型（如 `x86` / `x64` / `arm64` / `unknown(0x....)`）。
    pub machine: String,
    /// 子系统（如 `windows_gui` / `windows_console` / `native`）。
    pub subsystem: String,
    pub is_dll: bool,
    pub is_driver: bool,
    /// COFF 头时间戳（Unix 秒）。
    pub timestamp: u32,
    pub timestamp_utc: Option<DateTime<Utc>>,
    pub section_count: u16,
    pub characteristics: u16,
    pub entry_point: u32,
    pub image_base: u64,
    pub section_names: Vec<String>,
}

/// 文件身份。所有字段在识别时实际采集。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub created_at: Option<DateTime<Utc>>,
    pub modified_at: Option<DateTime<Utc>>,
    pub pe: Option<PeInfo>,
    pub pe_error: Option<String>,
    pub signature: SignatureInfo,
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("cannot read file: {0}")]
    Io(String),
    #[error("file is too large for identification: {0} bytes")]
    TooLarge(u64),
    #[error("path is not a regular file")]
    NotAFile,
}

/// 计算文件 SHA-256。流式读取，避免大文件占用内存。
pub fn sha256_file(path: &Path) -> Result<String, IdentityError> {
    let mut file = File::open(path).map_err(|e| IdentityError::Io(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|e| IdentityError::Io(e.to_string()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex(&hasher.finalize()))
}

/// 计算内存缓冲区 SHA-256。
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex(&hasher.finalize())
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn to_unix(value: Option<SystemTime>) -> Option<DateTime<Utc>> {
    value.map(DateTime::<Utc>::from)
}

/// 文件大小上限（用于读取分析），默认 256 MiB，防止内存放大。
pub const MAX_IDENTIFY_BYTES: u64 = 256 * 1024 * 1024;

/// 采集完整文件身份。`pe` 解析失败不影响其他字段，但错误会如实记录。
pub fn identify_file(path: &Path) -> Result<FileIdentity, IdentityError> {
    let meta = std::fs::metadata(path).map_err(|e| IdentityError::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(IdentityError::NotAFile);
    }
    if meta.len() > MAX_IDENTIFY_BYTES {
        return Err(IdentityError::TooLarge(meta.len()));
    }
    let sha256 = sha256_file(path)?;
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| IdentityError::Io(e.to_string()))?
        .take(MAX_IDENTIFY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| IdentityError::Io(e.to_string()))?;

    let (pe, pe_error) = match parse_pe(&bytes) {
        Ok(info) => (Some(info), None),
        Err(error) => (None, Some(error)),
    };

    let signature = verify_authenticode(path);

    Ok(FileIdentity {
        path: path.to_string_lossy().to_string(),
        sha256,
        size: meta.len(),
        created_at: to_unix(meta.created().ok()),
        modified_at: to_unix(meta.modified().ok()),
        pe,
        pe_error,
        signature,
    })
}

/// 从字节解析 PE 基本结构（仅读取头部与节表，不映射整个镜像）。
pub fn parse_pe(bytes: &[u8]) -> Result<PeInfo, String> {
    if bytes.len() < 64 {
        return Err("file too small to contain DOS header".to_string());
    }
    if &bytes[0..2] != b"MZ" {
        return Err("missing MZ DOS signature".to_string());
    }
    let e_lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    if e_lfanew.checked_add(24).is_none_or(|end| end > bytes.len()) {
        return Err("PE header offset out of bounds".to_string());
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err("missing PE signature".to_string());
    }
    let coff = e_lfanew + 4;
    let machine = u16::from_le_bytes(bytes[coff..coff + 2].try_into().unwrap());
    let section_count = u16::from_le_bytes(bytes[coff + 2..coff + 4].try_into().unwrap());
    let timestamp = u32::from_le_bytes(bytes[coff + 4..coff + 8].try_into().unwrap());
    let size_of_optional = u16::from_le_bytes(bytes[coff + 16..coff + 18].try_into().unwrap());
    let characteristics = u16::from_le_bytes(bytes[coff + 18..coff + 20].try_into().unwrap());

    let opt = coff + 20;
    let opt_end = opt
        .checked_add(size_of_optional as usize)
        .ok_or_else(|| "optional header size overflow".to_string())?;
    if opt_end > bytes.len() || size_of_optional < 70 || opt + 70 > bytes.len() {
        return Err("optional header truncated".to_string());
    }
    let magic = u16::from_le_bytes(bytes[opt..opt + 2].try_into().unwrap());
    let is_pe64 = match magic {
        0x10b => false,
        0x20b => true,
        other => return Err(format!("unknown optional header magic 0x{other:04x}")),
    };
    let entry_point = u32::from_le_bytes(bytes[opt + 16..opt + 20].try_into().unwrap());
    let image_base = if is_pe64 {
        if opt + 32 > opt_end {
            return Err("PE32+ optional header truncated".to_string());
        }
        u64::from_le_bytes(bytes[opt + 24..opt + 32].try_into().unwrap())
    } else {
        u32::from_le_bytes(bytes[opt + 28..opt + 32].try_into().unwrap()) as u64
    };
    let subsystem_code = u16::from_le_bytes(bytes[opt + 68..opt + 70].try_into().unwrap());

    let sections_start = opt_end;
    let mut section_names = Vec::new();
    for index in 0..section_count as usize {
        let start = sections_start
            .checked_add(index * 40)
            .ok_or_else(|| "section table overflow".to_string())?;
        if start + 40 > bytes.len() {
            return Err("section table truncated".to_string());
        }
        let raw_name = &bytes[start..start + 8];
        let end = raw_name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(raw_name.len());
        section_names.push(String::from_utf8_lossy(&raw_name[..end]).to_string());
    }

    let machine_name = match machine {
        0x14c => "x86".to_string(),
        0x8664 => "x64".to_string(),
        0xaa64 => "arm64".to_string(),
        0x1c0 => "arm".to_string(),
        0x200 => "ia64".to_string(),
        other => format!("unknown(0x{other:04x})"),
    };
    let subsystem = match subsystem_code {
        1 => "native".to_string(),
        2 => "windows_gui".to_string(),
        3 => "windows_console".to_string(),
        9 => "windows_ce".to_string(),
        10 => "efi_application".to_string(),
        11 => "efi_boot_service_driver".to_string(),
        12 => "efi_runtime_driver".to_string(),
        16 => "windows_boot_application".to_string(),
        17 => "xbox".to_string(),
        other => format!("unknown({other})"),
    };
    let is_dll = characteristics & 0x2000 != 0;
    // 驱动特征：native 子系统 + 含 .sys 扩展或 IMAGE_FILE_SYSTEM（0x1000）。
    let is_driver = (subsystem_code == 1 && !is_dll) || characteristics & 0x1000 != 0;

    Ok(PeInfo {
        machine: machine_name,
        subsystem,
        is_dll,
        is_driver,
        timestamp,
        timestamp_utc: (timestamp > 0).then(|| DateTime::<Utc>::from_timestamp(timestamp as i64, 0)).flatten(),
        section_count,
        characteristics,
        entry_point,
        image_base,
        section_names,
    })
}

/// 验证 Authenticode 签名。非 Windows 平台如实返回 `Unsupported`。
pub fn verify_authenticode(path: &Path) -> SignatureInfo {
    #[cfg(windows)]
    {
        windows_impl::verify(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        SignatureInfo::unsupported()
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::{SignatureInfo, SignatureStatus};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::slice;

    use windows_sys::Win32::Foundation::{
        CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT, TRUST_E_BAD_DIGEST,
        TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN,
        TRUST_E_SUBJECT_NOT_TRUSTED,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertGetNameStringW, CryptMsgClose,
        CryptMsgGetParam, CryptQueryObject, CERT_FIND_ANY, CERT_NAME_ISSUER_FLAG,
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO,
        CMSG_SIGNER_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    pub fn verify(path: &Path) -> SignatureInfo {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wide.as_ptr(),
            hFile: null_mut(),
            pgKnownSubject: null_mut(),
        };
        let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file_info;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        // 本地校验为主：不走在线吊销查询，避免网络阻塞扫描。
        data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe {
            WinVerifyTrust(
                null_mut(),
                &mut action,
                &mut data as *mut WINTRUST_DATA as *mut c_void,
            )
        };

        // 无论结论如何，释放 WinVerifyTrust 状态数据。
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            WinVerifyTrust(
                null_mut(),
                &mut action,
                &mut data as *mut WINTRUST_DATA as *mut c_void,
            );
        }

        let (sig_status, detail) = classify(status);
        if matches!(
            sig_status,
            SignatureStatus::NotSigned | SignatureStatus::Error
        ) {
            return SignatureInfo {
                status: sig_status,
                signer: None,
                issuer: None,
                detail,
            };
        }

        let (signer, issuer) = extract_signer_names(&wide);
        SignatureInfo {
            status: sig_status,
            signer,
            issuer,
            detail,
        }
    }

    fn classify(status: i32) -> (SignatureStatus, Option<String>) {
        if status == 0 {
            return (SignatureStatus::Valid, None);
        }
        let code = status as u32;
        let mapped = if code == TRUST_E_NOSIGNATURE as u32
            || code == TRUST_E_PROVIDER_UNKNOWN as u32
            || code == 0x800B0003 // TRUST_E_SUBJECT_FORM_NOT_SUPPORTED
            || code == 0x80092003 // CRYPT_E_NOT_FOUND (no signature in non-PE file)
        {
            SignatureStatus::NotSigned
        } else if code == TRUST_E_BAD_DIGEST as u32 {
            SignatureStatus::HashMismatch
        } else if code == CERT_E_UNTRUSTEDROOT as u32 {
            SignatureStatus::ValidUntrusted
        } else if code == CERT_E_EXPIRED as u32
            || code == CERT_E_REVOKED as u32
            || code == CERT_E_CHAINING as u32
            || code == TRUST_E_EXPLICIT_DISTRUST as u32
            || code == TRUST_E_SUBJECT_NOT_TRUSTED as u32
        {
            SignatureStatus::Untrusted
        } else {
            SignatureStatus::Error
        };
        (mapped, Some(format!("WinVerifyTrust=0x{code:08x}")))
    }

    fn extract_signer_names(wide: &[u16]) -> (Option<String>, Option<String>) {
        let mut encoding = 0u32;
        let mut content = 0u32;
        let mut format = 0u32;
        let mut store: HCERTSTORE = null_mut();
        let mut msg: *mut c_void = null_mut();
        let mut ctx: *mut c_void = null_mut();
        let ok = unsafe {
            CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                wide.as_ptr() as *const c_void,
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &mut encoding,
                &mut content,
                &mut format,
                &mut store,
                &mut msg,
                &mut ctx,
            )
        };
        if ok == 0 || msg.is_null() || store.is_null() {
            return (None, None);
        }

        let mut size = 0u32;
        let mut signer_serial: Option<Vec<u8>> = None;
        unsafe {
            if CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, null_mut(), &mut size) != 0
                && size as usize >= std::mem::size_of::<CMSG_SIGNER_INFO>()
            {
                let mut buffer = vec![0u8; size as usize];
                if CryptMsgGetParam(
                    msg,
                    CMSG_SIGNER_INFO_PARAM,
                    0,
                    buffer.as_mut_ptr() as *mut c_void,
                    &mut size,
                ) != 0
                {
                    let info = &*(buffer.as_ptr() as *const CMSG_SIGNER_INFO);
                    let serial = &info.SerialNumber;
                    if !serial.pbData.is_null() && serial.cbData > 0 {
                        signer_serial = Some(
                            slice::from_raw_parts(serial.pbData, serial.cbData as usize).to_vec(),
                        );
                    }
                }
            }
        }

        let mut signer = None;
        let mut issuer = None;
        let encoding_type = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        unsafe {
            let mut cert = CertFindCertificateInStore(
                store,
                encoding_type,
                0,
                CERT_FIND_ANY,
                null(),
                null(),
            );
            let mut visited = 0usize;
            while !cert.is_null() && visited < 32 {
                visited += 1;
                let cert_info = &*(*cert).pCertInfo;
                let serial = &cert_info.SerialNumber;
                let matches = signer_serial.as_ref().is_none_or(|want| {
                    serial.cbData as usize == want.len()
                        && !serial.pbData.is_null()
                        && slice::from_raw_parts(serial.pbData, serial.cbData as usize) == want.as_slice()
                });
                if matches {
                    signer = cert_name(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0);
                    issuer =
                        cert_name(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG);
                    break;
                }
                cert = CertFindCertificateInStore(
                    store,
                    encoding_type,
                    0,
                    CERT_FIND_ANY,
                    null(),
                    cert,
                );
            }
        }

        unsafe {
            CryptMsgClose(msg);
            CertCloseStore(store, 0);
        }
        (signer, issuer)
    }

    unsafe fn cert_name(
        cert: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT,
        name_type: u32,
        flags: u32,
    ) -> Option<String> {
        let needed = CertGetNameStringW(cert, name_type, flags, null(), null_mut(), 0);
        if needed <= 1 {
            return None;
        }
        let mut buffer = vec![0u16; needed as usize];
        let written = CertGetNameStringW(
            cert,
            name_type,
            flags,
            null(),
            buffer.as_mut_ptr(),
            needed,
        );
        if written <= 1 {
            return None;
        }
        let text = String::from_utf16_lossy(&buffer[..written as usize - 1]);
        (!text.trim().is_empty()).then_some(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn identifies_real_file_without_placeholders() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"aegirn-test-sample").unwrap();
        let identity = identify_file(file.path()).unwrap();
        assert_eq!(identity.sha256, sha256_bytes(b"aegirn-test-sample"));
        assert_eq!(identity.size, 18);
        assert!(identity.pe.is_none());
        assert!(identity.pe_error.is_some());
        assert!(identity.created_at.is_some());
        #[cfg(windows)]
        assert_eq!(
            identity.signature.status,
            SignatureStatus::NotSigned,
            "unexpected signature info: {:?}",
            identity.signature
        );
    }

    #[test]
    fn parses_minimal_pe64_header() {
        let mut bytes = vec![0u8; 512];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[coff + 4..coff + 8].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        bytes[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());
        let opt = coff + 20;
        bytes[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[opt + 24..opt + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
        bytes[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        let section = opt + 240;
        bytes[section..section + 5].copy_from_slice(b".text");
        let pe = parse_pe(&bytes).unwrap();
        assert_eq!(pe.machine, "x64");
        assert_eq!(pe.subsystem, "windows_console");
        assert!(!pe.is_dll);
        assert!(!pe.is_driver);
        assert_eq!(pe.section_count, 1);
        assert_eq!(pe.section_names, vec![".text"]);
        assert_eq!(pe.entry_point, 0x1000);
        assert_eq!(pe.image_base, 0x1_4000_0000);
        assert_eq!(pe.timestamp, 1_700_000_000);
        assert!(pe.timestamp_utc.is_some());
    }

    #[test]
    fn rejects_non_pe_input() {
        assert!(parse_pe(b"not a pe").is_err());
        let mut garbage = vec![0u8; 128];
        garbage[0..2].copy_from_slice(b"MZ");
        assert!(parse_pe(&garbage).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn verifies_real_windows_signature() {
        // 选取系统自带、内嵌 Authenticode 签名的可执行文件进行真实校验。
        let candidates = [
            r"C:\Windows\System32\appverifUI.dll",
            r"C:\Windows\System32\atl100.dll",
            r"C:\Windows\System32\concrt140.dll",
        ];
        let mut checked = 0usize;
        for candidate in candidates {
            let path = Path::new(candidate);
            if !path.exists() {
                continue;
            }
            let signature = verify_authenticode(path);
            assert!(
                matches!(
                    signature.status,
                    SignatureStatus::Valid | SignatureStatus::ValidUntrusted
                ),
                "unexpected signature status for {candidate}: {:?}",
                signature
            );
            assert!(signature.signer.as_deref().is_some_and(|s| !s.is_empty()));
            assert!(signature.issuer.as_deref().is_some_and(|s| !s.is_empty()));
            checked += 1;
        }
        assert!(checked > 0, "no signed Windows system binary available for verification test");
    }
}
