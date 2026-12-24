//! 自保护与抗篡改：文件完整性清单、Ed25519 签名更新包校验、安全回滚。
//!
//! 边界说明：用户态完整性校验可发现程序/配置/规则/驱动的离线篡改与替换，
//! 但无法阻止获得管理员/SYSTEM 权限的攻击者终止进程或卸载服务；生产环境需配合
//! 代码签名、服务保护与驱动签名形成纵深防御。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::identity::hex;

/// 受保护文件相对路径 → SHA-256 清单。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityManifest {
    pub version: String,
    pub generated_at: DateTime<Utc>,
    /// 相对路径（统一 `/`）→ SHA-256。
    pub files: BTreeMap<String, String>,
}

/// 单条完整性问题。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityIssue {
    pub path: String,
    /// missing | modified | unreadable
    pub kind: String,
    pub expected: String,
    pub actual: Option<String>,
}

/// 完整性校验报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub ok: bool,
    pub checked: usize,
    pub issues: Vec<IntegrityIssue>,
}

fn relative_key(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// 为给定根目录与文件列表生成清单。任何文件不可读均直接失败。
pub fn build_manifest(
    root: &Path,
    relative_files: &[String],
    version: impl Into<String>,
) -> Result<IntegrityManifest, String> {
    let mut files = BTreeMap::new();
    for relative in relative_files {
        let path = root.join(relative);
        let sha = crate::identity::sha256_file(&path)
            .map_err(|e| format!("cannot hash {}: {e}", path.display()))?;
        files.insert(relative.replace('\\', "/"), sha);
    }
    Ok(IntegrityManifest {
        version: version.into(),
        generated_at: Utc::now(),
        files,
    })
}

/// 自动扫描根目录下指定扩展名的文件并生成清单（用于配置/规则目录）。
pub fn build_manifest_for_extensions(
    root: &Path,
    extensions: &[&str],
    version: impl Into<String>,
) -> Result<IntegrityManifest, String> {
    let mut files = BTreeMap::new();
    collect_files(root, root, extensions, &mut files)?;
    Ok(IntegrityManifest {
        version: version.into(),
        generated_at: Utc::now(),
        files,
    })
}

fn collect_files(
    root: &Path,
    dir: &Path,
    extensions: &[&str],
    out: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, extensions, out)?;
        } else if path.is_file() {
            let matches = path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| extensions.iter().any(|wanted| wanted.eq_ignore_ascii_case(ext)));
            if matches {
                let sha = crate::identity::sha256_file(&path)
                    .map_err(|e| format!("cannot hash {}: {e}", path.display()))?;
                out.insert(relative_key(root, &path), sha);
            }
        }
    }
    Ok(())
}

/// 校验根目录下文件是否与清单一致。
pub fn verify_manifest(root: &Path, manifest: &IntegrityManifest) -> IntegrityReport {
    let mut issues = Vec::new();
    for (relative, expected) in &manifest.files {
        let path = root.join(relative);
        match crate::identity::sha256_file(&path) {
            Ok(actual) if actual.eq_ignore_ascii_case(expected) => {}
            Ok(actual) => issues.push(IntegrityIssue {
                path: relative.clone(),
                kind: "modified".to_string(),
                expected: expected.clone(),
                actual: Some(actual),
            }),
            Err(_) => issues.push(IntegrityIssue {
                path: relative.clone(),
                kind: if path.exists() { "unreadable".to_string() } else { "missing".to_string() },
                expected: expected.clone(),
                actual: None,
            }),
        }
    }
    IntegrityReport {
        ok: issues.is_empty(),
        checked: manifest.files.len(),
        issues,
    }
}

/// 生成 Ed25519 签名密钥（32 字节种子）。
pub fn generate_signing_key() -> SigningKey {
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

pub fn signing_key_from_hex(seed_hex: &str) -> Result<SigningKey, String> {
    let bytes = decode_hex(seed_hex)?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key must be 32 bytes hex".to_string())?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn verifying_key_hex(key: &SigningKey) -> String {
    hex(key.verifying_key().as_bytes())
}

pub fn verifying_key_from_hex(public_hex: &str) -> Result<VerifyingKey, String> {
    let bytes = decode_hex(public_hex)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "verifying key must be 32 bytes hex".to_string())?;
    VerifyingKey::from_bytes(&array).map_err(|e| format!("invalid verifying key: {e}"))
}

pub fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return Err("hex string has odd length".to_string());
    }
    // 仅接受 ASCII：避免按字节切片时在多字节 UTF-8 字符中间切断导致 panic。
    if !text.is_ascii() {
        return Err("hex string must be ascii".to_string());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| "invalid hex".to_string()))
        .collect()
}

/// 更新包元数据（文件相对路径 → SHA-256）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    /// intel | yara | behavior | software
    pub kind: String,
    pub created_at: DateTime<Utc>,
    pub files: BTreeMap<String, String>,
}

/// 序列化清单为规范化 JSON（BTreeMap 保证字段顺序稳定）。
pub fn manifest_bytes(manifest: &UpdateManifest) -> Result<Vec<u8>, String> {
    serde_json::to_vec(manifest).map_err(|e| e.to_string())
}

/// 对更新清单签名，返回 64 字节签名的十六进制字符串。
pub fn sign_manifest(manifest: &UpdateManifest, key: &SigningKey) -> Result<String, String> {
    let bytes = manifest_bytes(manifest)?;
    Ok(hex(&key.sign(&bytes).to_bytes()))
}

/// 验证清单签名。
pub fn verify_manifest_signature(
    manifest: &UpdateManifest,
    signature_hex: &str,
    public_key: &VerifyingKey,
) -> Result<(), String> {
    let sig_bytes = decode_hex(signature_hex)?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_array);
    let bytes = manifest_bytes(manifest)?;
    public_key
        .verify(&bytes, &signature)
        .map_err(|_| "update manifest signature verification failed".to_string())
}

/// 经验证的更新包。
#[derive(Debug, Clone)]
pub struct VerifiedPackage {
    pub manifest: UpdateManifest,
    pub root: PathBuf,
    /// 已通过 SHA-256 校验的文件绝对路径。
    pub verified_files: Vec<PathBuf>,
}

/// 校验更新包目录：`manifest.json` + `manifest.sig`，签名与逐文件摘要均须通过。
pub fn verify_update_package(
    package_dir: &Path,
    public_key: &VerifyingKey,
) -> Result<VerifiedPackage, String> {
    let manifest_text = std::fs::read_to_string(package_dir.join("manifest.json"))
        .map_err(|e| format!("manifest.json unreadable: {e}"))?;
    let manifest: UpdateManifest =
        serde_json::from_str(&manifest_text).map_err(|e| format!("manifest.json invalid: {e}"))?;
    let signature = std::fs::read_to_string(package_dir.join("manifest.sig"))
        .map_err(|e| format!("manifest.sig unreadable: {e}"))?;
    verify_manifest_signature(&manifest, signature.trim(), public_key)?;

    // 防止路径穿越与绝对路径注入（同时覆盖 `/` 与 Windows 的 `\` 分隔符）。
    for relative in manifest.files.keys() {
        if relative.starts_with('/')
            || relative.starts_with('\\')
            || relative.contains(':')
            || relative.split(['/', '\\']).any(|part| part == "..")
        {
            return Err(format!("unsafe path in manifest: {relative}"));
        }
    }

    let mut verified_files = Vec::new();
    for (relative, expected) in &manifest.files {
        let path = package_dir.join(relative);
        let actual = crate::identity::sha256_file(&path)
            .map_err(|e| format!("package file {relative} unreadable: {e}"))?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(format!("package file {relative} digest mismatch"));
        }
        verified_files.push(path);
    }
    Ok(VerifiedPackage {
        manifest,
        root: package_dir.to_path_buf(),
        verified_files,
    })
}

/// 原子安装已验证的文件（先写临时再替换）。失败时调用方应使用返回的备份回滚。
pub fn install_verified_files(
    package: &VerifiedPackage,
    target_root: &Path,
) -> Result<Vec<(PathBuf, Option<PathBuf>)>, String> {
    std::fs::create_dir_all(target_root).map_err(|e| e.to_string())?;
    let mut installed: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let backup_dir = target_root.join(".rollback");
    std::fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    for relative in package.manifest.files.keys() {
        let source = package.root.join(relative);
        let destination = target_root.join(relative);
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let existing_backup = if destination.exists() {
            let backup = backup_dir.join(relative.replace('/', "_"));
            std::fs::copy(&destination, &backup).map_err(|e| e.to_string())?;
            Some(backup)
        } else {
            None
        };
        let tmp = destination.with_extension("aegirn-new");
        std::fs::copy(&source, &tmp).map_err(|e| e.to_string())?;
        if std::fs::rename(&tmp, &destination).is_err() {
            let _ = std::fs::remove_file(&tmp);
            rollback_installed(&installed, &backup_dir)?;
            return Err(format!("failed to install {relative}"));
        }
        installed.push((destination, existing_backup));
    }
    Ok(installed)
}

/// 回滚已安装文件：有旧版本的恢复，新文件删除。
pub fn rollback_installed(
    installed: &[(PathBuf, Option<PathBuf>)],
    backup_dir: &Path,
) -> Result<(), String> {
    for (destination, backup) in installed.iter().rev() {
        match backup {
            Some(backup) => {
                if backup.exists() {
                    std::fs::copy(backup, destination).map_err(|e| e.to_string())?;
                }
            }
            None => {
                let _ = std::fs::remove_file(destination);
            }
        }
    }
    let _ = std::fs::remove_dir_all(backup_dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_detects_modification_and_deletion() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"alpha").unwrap();
        std::fs::write(dir.path().join("b.txt"), b"beta").unwrap();
        let manifest = build_manifest(dir.path(), &["a.txt".into(), "b.txt".into()], "1.0").unwrap();
        assert!(verify_manifest(dir.path(), &manifest).ok);

        std::fs::write(dir.path().join("a.txt"), b"changed").unwrap();
        let report = verify_manifest(dir.path(), &manifest);
        assert!(!report.ok);
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].kind, "modified");

        std::fs::remove_file(dir.path().join("b.txt")).unwrap();
        let report = verify_manifest(dir.path(), &manifest);
        assert_eq!(report.issues.iter().filter(|i| i.kind == "missing").count(), 1);
    }

    #[test]
    fn signature_roundtrip_and_tamper_rejection() {
        let key = generate_signing_key();
        let public = verifying_key_from_hex(&verifying_key_hex(&key)).unwrap();
        let mut files = BTreeMap::new();
        files.insert("rules.rules".to_string(), "a".repeat(64));
        let mut manifest = UpdateManifest {
            version: "2026.12.24".into(),
            kind: "yara".into(),
            created_at: Utc::now(),
            files,
        };
        let sig = sign_manifest(&manifest, &key).unwrap();
        verify_manifest_signature(&manifest, &sig, &public).unwrap();

        manifest.version = "tampered".into();
        assert!(verify_manifest_signature(&manifest, &sig, &public).is_err());
        let other = generate_signing_key();
        let other_public = verifying_key_from_hex(&verifying_key_hex(&other)).unwrap();
        assert!(verify_manifest_signature(&manifest, &sig, &other_public).is_err());
    }

    #[test]
    fn update_package_verification_and_rollback() {
        let key = generate_signing_key();
        let public = verifying_key_from_hex(&verifying_key_hex(&key)).unwrap();
        let pkg = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::fs::write(pkg.path().join("rules.yar"), b"rule A { condition: true }").unwrap();
        let mut files = BTreeMap::new();
        files.insert(
            "rules.yar".to_string(),
            crate::identity::sha256_bytes(b"rule A { condition: true }"),
        );
        let manifest = UpdateManifest {
            version: "2".into(),
            kind: "yara".into(),
            created_at: Utc::now(),
            files,
        };
        std::fs::write(pkg.path().join("manifest.json"), manifest_bytes(&manifest).unwrap()).unwrap();
        std::fs::write(pkg.path().join("manifest.sig"), sign_manifest(&manifest, &key).unwrap()).unwrap();

        let verified = verify_update_package(pkg.path(), &public).unwrap();
        assert_eq!(verified.verified_files.len(), 1);

        // 目标已有旧版本文件。
        std::fs::write(target.path().join("rules.yar"), b"old rules").unwrap();
        let installed = install_verified_files(&verified, target.path()).unwrap();
        assert_eq!(std::fs::read(target.path().join("rules.yar")).unwrap(), b"rule A { condition: true }");
        rollback_installed(&installed, &target.path().join(".rollback")).unwrap();
        assert_eq!(std::fs::read(target.path().join("rules.yar")).unwrap(), b"old rules");

        // 篡改包内容必须被拒绝。
        std::fs::write(pkg.path().join("rules.yar"), b"tampered").unwrap();
        assert!(verify_update_package(pkg.path(), &public).is_err());
    }

    #[test]
    fn update_package_rejects_backslash_path_traversal() {
        let key = generate_signing_key();
        let public = verifying_key_from_hex(&verifying_key_hex(&key)).unwrap();
        let base = tempfile::tempdir().unwrap();
        let pkg = base.path().join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(base.path().join("evil.dll"), b"outside package").unwrap();
        let mut files = BTreeMap::new();
        files.insert(
            r"..\evil.dll".to_string(),
            crate::identity::sha256_bytes(b"outside package"),
        );
        let manifest = UpdateManifest {
            version: "1".into(),
            kind: "software".into(),
            created_at: Utc::now(),
            files,
        };
        std::fs::write(pkg.join("manifest.json"), manifest_bytes(&manifest).unwrap()).unwrap();
        std::fs::write(pkg.join("manifest.sig"), sign_manifest(&manifest, &key).unwrap()).unwrap();
        assert!(verify_update_package(&pkg, &public).is_err());
    }

    #[test]
    fn decode_hex_rejects_non_ascii_without_panicking() {
        assert!(decode_hex("€a").is_err());
        assert!(decode_hex("zz").is_err());
        assert_eq!(decode_hex("0aFF").unwrap(), vec![0x0a, 0xff]);
    }

    #[test]
    fn update_package_rejects_path_traversal() {
        let key = generate_signing_key();
        let public = verifying_key_from_hex(&verifying_key_hex(&key)).unwrap();
        let pkg = tempfile::tempdir().unwrap();
        let mut files = BTreeMap::new();
        files.insert("../evil.dll".to_string(), "b".repeat(64));
        let manifest = UpdateManifest {
            version: "1".into(),
            kind: "software".into(),
            created_at: Utc::now(),
            files,
        };
        std::fs::write(pkg.path().join("manifest.json"), manifest_bytes(&manifest).unwrap()).unwrap();
        std::fs::write(pkg.path().join("manifest.sig"), sign_manifest(&manifest, &key).unwrap()).unwrap();
        assert!(verify_update_package(pkg.path(), &public).is_err());
    }
}
