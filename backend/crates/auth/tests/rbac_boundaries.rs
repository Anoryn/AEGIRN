//! 阶段 4 / M5-H-C：认证与授权边界（纯内存，无数据库、无 I/O）。
//!
//! 覆盖两类契约：
//! 1. 角色能力矩阵与序列化向后兼容（新增 `Auditor` 不得改变既有角色的能力集）；
//! 2. 令牌机制的边界：只保存指纹、常数时间比较、**没有过期时间语义**（如实断言当前结构）。

use aegirn_auth::{Permission, Role, TokenVerifier};

/// 超时限制说明：纯内存断言，远小于 15 秒。
#[test]
fn legacy_role_payloads_still_deserialize() {
    // 既有持久化数据只可能包含这两个字符串值。
    let administrator: Role = serde_json::from_str("\"administrator\"").unwrap();
    let observer: Role = serde_json::from_str("\"observer\"").unwrap();
    assert_eq!(administrator, Role::Administrator);
    assert_eq!(observer, Role::Observer);

    // 新增变体按 snake_case 序列化，且可往返。
    let auditor = serde_json::to_string(&Role::Auditor).unwrap();
    assert_eq!(auditor, "\"auditor\"");
    assert_eq!(serde_json::from_str::<Role>(&auditor).unwrap(), Role::Auditor);

    // 未知角色必须直接失败，不能静默降级为某个更宽松的角色。
    assert!(serde_json::from_str::<Role>("\"superuser\"").is_err());
}

/// 超时限制说明：纯内存断言，远小于 15 秒。
#[test]
fn deny_by_default_matrix() {
    // 管理员：全部能力。
    for permission in Role::Administrator.permissions() {
        assert!(Role::Administrator.authorize(*permission).is_ok());
    }
    // 观察者：读能力齐备，写/高危能力全部拒绝。
    for permission in [
        Permission::ReadHealth,
        Permission::ReadEvents,
        Permission::ReadProcesses,
        Permission::ReadFiles,
        Permission::ReadNetwork,
        Permission::ReadAlerts,
    ] {
        assert!(Role::Observer.authorize(permission).is_ok(), "{permission:?}");
    }
    for permission in [
        Permission::ManageAlerts,
        Permission::ManagePolicies,
        Permission::KillProcess,
        Permission::QuarantineFile,
        Permission::ExportEvidence,
        Permission::DeleteData,
    ] {
        assert!(Role::Observer.authorize(permission).is_err(), "{permission:?}");
    }
    // 受限审计角色：连 ReadAlerts 都没有。
    assert!(Role::Auditor.authorize(Permission::ReadAlerts).is_err());
    assert!(Role::Auditor.authorize(Permission::KillProcess).is_err());
}

/// `ModifyNetworkAccess` 只授予管理员（V1 无阻断路由，故无实际暴露面）。
/// 注意：`Role::authorize` 的注释声称该能力"不授予任何角色"，与实现不符——
/// 已作为文档不一致记录在 M5-H-C 验证报告中，本用例按**实现现状**断言。
/// 超时限制说明：纯内存断言，远小于 15 秒。
#[test]
fn network_modification_is_administrator_only() {
    assert!(Role::Administrator.has(Permission::ModifyNetworkAccess));
    for role in [Role::Observer, Role::Auditor] {
        assert!(!role.has(Permission::ModifyNetworkAccess), "{role:?}");
    }
    assert!(Permission::ModifyNetworkAccess.is_high_risk());
}

/// 令牌只持久化指纹：不存明文、不存过期时间戳。
/// 这说明**当前没有令牌过期语义**（属已知设计限制，见验证报告）。
/// 超时限制说明：纯内存断言，远小于 15 秒。
#[test]
fn token_verifier_stores_only_a_fingerprint_and_has_no_expiry() {
    let verbose = TokenVerifier::from_token("expiry-probe-token");
    let value = serde_json::to_value(&verbose).unwrap();
    let object = value.as_object().unwrap();

    assert_eq!(object.len(), 1, "verifier must hold exactly one field");
    let fingerprint = object["fingerprint_hex"].as_str().unwrap();
    assert_eq!(fingerprint.len(), 64, "sha-256 hex");
    // 结构里不存在任何时间/过期相关字段。
    for key in object.keys() {
        assert_eq!(key, "fingerprint_hex");
    }
    let text = value.to_string();
    assert!(!text.contains("expiry"));
    assert!(!text.contains("not_after"));
    assert!(!text.contains("expires_at"));
    // 明文令牌绝不进入持久化结构。
    assert!(!text.contains("expiry-probe-token"));
}

/// 指纹比较是精确匹配：错误、截断、超长令牌一律拒绝。
/// 超时限制说明：纯内存断言，远小于 15 秒。
#[test]
fn verifier_rejects_any_non_exact_token() {
    let token = "boundary-token";
    let verifier = TokenVerifier::from_token(token);
    assert!(verifier.verify(token));
    for bad in [
        "",
        " ",
        "boundary-token ",
        "boundary-toke",
        "boundary-tokenx",
        "Boundary-Token",
    ] {
        assert!(!verifier.verify(bad), "{bad:?} must be rejected");
    }

    // 同一令牌的指纹可重建校验器（模拟从配置读回指纹的场景）。
    let rebuilt = TokenVerifier::from_fingerprint(aegirn_auth::token_fingerprint(token));
    assert!(rebuilt.verify(token));
    assert!(!rebuilt.verify("other-token"));
    // 指纹前缀只用于审计展示，不能当作校验依据。
    assert_eq!(rebuilt.fingerprint_prefix().len(), 8);
}
