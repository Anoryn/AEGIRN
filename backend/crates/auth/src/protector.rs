//! Windows DPAPI 令牌保护（ADR D1）。
//!
//! 令牌在写入磁盘或跨进程传递前使用 `CryptProtectData` 加密，
//! 解密使用 `CryptUnprotectData`。加密结果绑定到当前用户/机器上下文。

use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
};

/// 令牌保护抽象，便于测试与非 Windows 平台替换实现。
pub trait TokenProtector: Send + Sync {
    fn protect(&self, plaintext: &[u8]) -> AEGIRNResult<Vec<u8>>;
    fn unprotect(&self, protected: &[u8]) -> AEGIRNResult<Vec<u8>>;
}

/// 基于 Windows DPAPI 的实现。
pub struct WindowsDpapiProtector;

impl WindowsDpapiProtector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsDpapiProtector {
    fn default() -> Self {
        Self::new()
    }
}

fn input_blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

unsafe fn take_blob(blob: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let value = if blob.pbData.is_null() || blob.cbData == 0 {
        Vec::new()
    } else {
        std::slice::from_raw_parts(blob.pbData, blob.cbData as usize).to_vec()
    };
    if !blob.pbData.is_null() {
        LocalFree(blob.pbData as *mut std::ffi::c_void);
    }
    value
}

impl TokenProtector for WindowsDpapiProtector {
    fn protect(&self, plaintext: &[u8]) -> AEGIRNResult<Vec<u8>> {
        if plaintext.is_empty() {
            return Err(AEGIRNError::InvalidInput("plaintext must not be empty".to_string()));
        }

        let input = input_blob(plaintext);
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                &mut output,
            )
        };

        if ok == 0 {
            return Err(AEGIRNError::Windows(format!(
                "CryptProtectData failed with code {}",
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            )));
        }

        Ok(unsafe { take_blob(output) })
    }

    fn unprotect(&self, protected: &[u8]) -> AEGIRNResult<Vec<u8>> {
        if protected.is_empty() {
            return Err(AEGIRNError::InvalidInput("protected data must not be empty".to_string()));
        }

        let input = input_blob(protected);
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                &mut output,
            )
        };

        if ok == 0 {
            return Err(AEGIRNError::Windows(
                "CryptUnprotectData failed or data was modified".to_string(),
            ));
        }

        Ok(unsafe { take_blob(output) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let protector = WindowsDpapiProtector::new();
        let secret = b"aegirn-api-token-test-value";
        let protected = protector.protect(secret).unwrap();
        assert_ne!(protected.as_slice(), secret.as_slice());
        let restored = protector.unprotect(&protected).unwrap();
        assert_eq!(restored.as_slice(), secret.as_slice());
    }

    #[test]
    fn empty_input_is_rejected() {
        let protector = WindowsDpapiProtector::new();
        assert!(protector.protect(b"").is_err());
        assert!(protector.unprotect(b"").is_err());
    }
}
