use serde::{Deserialize, Serialize};
use usp_app_common::{USPError, USPResult};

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

/// 本地角色。第一版只有管理员与只读观察者。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Administrator,
    Observer,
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
                Permission::ManageAlerts,
                Permission::ManagePolicies,
                Permission::KillProcess,
                Permission::QuarantineFile,
                Permission::ModifyNetworkAccess,
                Permission::ExportEvidence,
                Permission::DeleteData,
            ],
            Self::Observer => &[
                Permission::ReadHealth,
                Permission::ReadEvents,
                Permission::ReadProcesses,
                Permission::ReadFiles,
                Permission::ReadNetwork,
                Permission::ReadAlerts,
            ],
        }
    }

    pub fn has(&self, permission: Permission) -> bool {
        self.permissions().contains(&permission)
    }

    /// 授权检查。V1 中网络阻断能力虽在枚举中，但不授予任何角色（ADR R3）。
    pub fn authorize(&self, permission: Permission) -> USPResult<()> {
        if !self.has(permission) {
            return Err(USPError::PermissionDenied(format!(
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
}
