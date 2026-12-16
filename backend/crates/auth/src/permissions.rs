use serde::{Deserialize, Serialize};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

/// 本地 API 能力集合。遵循默认拒绝原则：未显式授予的能力一律拒绝。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    ReadHealth,
    ReadEvents,
    ReadProcesses,
    ReadFiles,
    ReadNetwork,
    ReadAlerts,
    /// 只读关联调查（M6）。可读取跨实体关联视图，不含任何写或高风险能力。
    ReadCorrelation,
    ManageAlerts,
    ManagePolicies,
    KillProcess,
    QuarantineFile,
    ModifyNetworkAccess,
    ExportEvidence,
    DeleteData,
}

impl Permission {
    /// 高风险能力需要显式确认（对应需求十一）。
    pub fn is_high_risk(&self) -> bool {
        matches!(
            self,
            Self::KillProcess
                | Self::QuarantineFile
                | Self::ModifyNetworkAccess
                | Self::ExportEvidence
                | Self::DeleteData
        )
    }
}

/// 本地角色。
///
/// - [`Role::Administrator`]：全部能力；
/// - [`Role::Observer`]：只读观察者，含告警读取能力；
/// - [`Role::Auditor`]：审计受限只读角色，**故意不含 `ReadAlerts`**，
///   用于验证"已认证但缺少路由能力 → 403"的最小权限边界。
///
/// 变体只增不改：序列化为 snake_case 字符串（`administrator` / `observer` /
/// `auditor`），新增变体不影响既有持久化数据的反序列化。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Administrator,
    /// 桌面壳专用受限操作员：可读取与执行处置，但不具备证据导出等全权能力。
    DesktopOperator,
    Observer,
    Auditor,
}

impl Role {
    pub fn permissions(&self) -> &'static [Permission] {
        match self {
            Self::Administrator => &[
                Permission::ReadHealth,
                Permission::ReadEvents,
                Permission::ReadProcesses,
                Permission::ReadFiles,
                Permission::ReadNetwork,
                Permission::ReadAlerts,
                Permission::ReadCorrelation,
                Permission::ManageAlerts,
                Permission::ManagePolicies,
                Permission::KillProcess,
                Permission::QuarantineFile,
                Permission::ModifyNetworkAccess,
                Permission::ExportEvidence,
                Permission::DeleteData,
            ],
            Self::DesktopOperator => &[
                Permission::ReadHealth,
                Permission::ReadEvents,
                Permission::ReadProcesses,
                Permission::ReadFiles,
                Permission::ReadNetwork,
                Permission::ReadAlerts,
                Permission::ReadCorrelation,
                Permission::ManageAlerts,
                Permission::ManagePolicies,
                Permission::KillProcess,
                Permission::QuarantineFile,
                Permission::ModifyNetworkAccess,
                Permission::DeleteData,
            ],
            Self::Observer => &[
                Permission::ReadHealth,
                Permission::ReadEvents,
                Permission::ReadProcesses,
                Permission::ReadFiles,
                Permission::ReadNetwork,
                Permission::ReadAlerts,
                Permission::ReadCorrelation,
            ],
            // 最小权限只读角色：不含 ReadAlerts，也不含任何写/高风险能力。
            Self::Auditor => &[Permission::ReadHealth, Permission::ReadEvents],
        }
    }

    pub fn has(&self, permission: Permission) -> bool {
        self.permissions().contains(&permission)
    }

    /// 授权检查。
    ///
    /// V1 不实现网络阻断（ADR R3）：`ModifyNetworkAccess` 作为高风险能力保留在枚举中，
    /// 仅授予 `Administrator` 且当前**没有任何路由暴露**它，故无实际阻断面；
    /// 未授予 `Observer`/`Auditor`。
    pub fn authorize(&self, permission: Permission) -> AEGIRNResult<()> {
        if !self.has(permission) {
            return Err(AEGIRNError::PermissionDenied(format!(
                "role {:?} lacks {:?}",
                self, permission
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observer_cannot_manage() {
        assert!(!Role::Observer.has(Permission::ManageAlerts));
        assert!(Role::Observer.authorize(Permission::ManageAlerts).is_err());
    }

    #[test]
    fn administrator_has_read_access() {
        assert!(Role::Administrator.has(Permission::ReadEvents));
    }

    #[test]
    fn high_risk_permissions_are_marked() {
        assert!(Permission::KillProcess.is_high_risk());
        assert!(Permission::DeleteData.is_high_risk());
        assert!(!Permission::ReadEvents.is_high_risk());
    }

    #[test]
    fn network_modification_is_high_risk() {
        // ADR R3：V1 不实现阻断，接口保留但必须由高风险流程显式授权。
        assert!(Permission::ModifyNetworkAccess.is_high_risk());
    }

    /// 受限只读角色用于证明"已认证但无 ReadAlerts → 403"这条边界。
    #[test]
    fn auditor_is_readonly_without_alert_access() {
        assert!(Role::Auditor.has(Permission::ReadHealth));
        assert!(Role::Auditor.has(Permission::ReadEvents));
        assert!(!Role::Auditor.has(Permission::ReadAlerts));
        assert!(!Role::Auditor.has(Permission::ReadProcesses));
        assert!(Role::Auditor
            .authorize(Permission::ReadAlerts)
            .is_err());
        // 任何写能力都必须被拒绝。
        for permission in [
            Permission::ManageAlerts,
            Permission::ManagePolicies,
            Permission::KillProcess,
            Permission::QuarantineFile,
            Permission::ModifyNetworkAccess,
            Permission::ExportEvidence,
            Permission::DeleteData,
        ] {
            assert!(!Role::Auditor.has(permission), "{permission:?}");
            assert!(Role::Auditor.authorize(permission).is_err(), "{permission:?}");
        }
    }

    /// 现有两个角色的能力集不得因新增变体而改变。
    ///
    /// M6 新增只读能力 [`Permission::ReadCorrelation`] 后，两个只读以上角色各 +1；
    /// 除此之外不得有任何变化（新增能力必须显式登记在此，禁止静默扩张）。
    #[test]
    fn existing_roles_keep_their_capabilities() {
        assert_eq!(Role::Administrator.permissions().len(), 14);
        assert_eq!(Role::Observer.permissions().len(), 7);
        assert!(Role::Observer.has(Permission::ReadAlerts));
        assert!(Role::Administrator.has(Permission::ReadAlerts));
        assert!(Role::Administrator.has(Permission::DeleteData));
        // M6：关联调查为只读能力，授予可读告警的角色，不授予受限审计角色。
        assert!(Role::Administrator.has(Permission::ReadCorrelation));
        assert!(Role::Observer.has(Permission::ReadCorrelation));
        assert!(!Role::Auditor.has(Permission::ReadCorrelation));
        assert!(!Permission::ReadCorrelation.is_high_risk());
    }

    #[test]
    fn desktop_operator_is_scoped_and_not_full_admin() {
        let desktop = Role::DesktopOperator;
        assert!(desktop.has(Permission::ReadHealth));
        assert!(desktop.has(Permission::QuarantineFile));
        assert!(desktop.has(Permission::KillProcess));
        assert!(!desktop.has(Permission::ExportEvidence), "桌面令牌不得具备全权导出能力");
        assert!(Role::Administrator.has(Permission::ExportEvidence));
    }
}
