use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 令牌字节长度：32 字节 = 256 bit 熵，满足 ADR D1。
pub const TOKEN_BYTES: usize = 32;

/// 生成高熵 API 令牌，使用 URL-safe Base64 编码，便于配置文件与环境变量传输。
pub fn generate_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// 计算令牌指纹（SHA-256）。服务端只保存指纹，不保存明文令牌。
pub fn token_fingerprint(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

/// 常数时间比较令牌与已保存指纹。
pub fn token_matches(token: &str, expected_fingerprint: &[u8; 32]) -> bool {
    let actual = token_fingerprint(token);
    constant_time_eq::constant_time_eq(&actual, expected_fingerprint)
}

/// 令牌校验器。持有明文令牌的指纹，不持有令牌本身。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenVerifier {
    fingerprint_hex: String,
}

impl TokenVerifier {
    pub fn from_token(token: &str) -> Self {
        Self {
            fingerprint_hex: hex_encode(&token_fingerprint(token)),
        }
    }

    pub fn from_fingerprint(fingerprint: [u8; 32]) -> Self {
        Self {
            fingerprint_hex: hex_encode(&fingerprint),
        }
    }

    pub fn verify(&self, token: &str) -> bool {
        match hex_decode(&self.fingerprint_hex) {
            Some(expected) => token_matches(token, &expected),
            None => false,
        }
    }

    /// 仅用于测试与审计展示，输出前缀而非完整指纹。
    pub fn fingerprint_prefix(&self) -> &str {
        &self.fingerprint_hex[..8.min(self.fingerprint_hex.len())]
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = text.as_bytes();
    for i in 0..32 {
        let high = (bytes[i * 2] as char).to_digit(16)? as u8;
        let low = (bytes[i * 2 + 1] as char).to_digit(16)? as u8;
        out[i] = (high << 4) | low;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_high_entropy_and_unique() {
        let a = generate_token();
        let b = generate_token();
        assert_ne!(a, b);
        assert!(a.len() >= 43);
    }

    #[test]
    fn verifier_accepts_only_exact_token() {
        let token = generate_token();
        let verifier = TokenVerifier::from_token(&token);
        assert!(verifier.verify(&token));
        assert!(!verifier.verify("wrong-token"));
        assert_eq!(verifier.fingerprint_prefix().len(), 8);
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let token = "fixed-test-token";
        assert_eq!(token_fingerprint(token), token_fingerprint(token));
        assert_ne!(token_fingerprint(token), token_fingerprint("other"));
    }

    #[test]
    fn corrupted_fingerprint_is_rejected() {
        let verifier = TokenVerifier {
            fingerprint_hex: "zzzz".to_string(),
        };
        assert!(!verifier.verify("anything"));
    }
}
