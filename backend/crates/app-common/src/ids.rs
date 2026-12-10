use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! define_id {
    ($name:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            /// 生成新的随机标识。
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            /// 从已有 UUID 构造标识。
            pub fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }

            /// 返回内部 UUID。
            pub fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(f)
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl TryFrom<&str> for $name {
            type Error = uuid::Error;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Ok(Self(Uuid::parse_str(value)?))
            }
        }
    };
}

define_id!(DeviceId, "设备唯一标识。第一版为本机生成并持久化的 UUID。");
define_id!(
    InstanceId,
    "进程实例标识。每次进程创建生成新值，PID 仅作辅助属性，禁止用于跨事件关联。"
);
define_id!(
    CorrelationId,
    "事件关联标识。用于把进程、文件、网络、告警等事件归入同一调查链。"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_are_unique() {
        let a = InstanceId::new();
        let b = InstanceId::new();
        assert_ne!(a, b);
    }

    #[test]
    fn string_roundtrip() {
        let id = DeviceId::new();
        let parsed = DeviceId::try_from(id.to_string().as_str()).unwrap();
        assert_eq!(id, parsed);
        assert!(DeviceId::try_from("not-a-uuid").is_err());
    }

    #[test]
    fn serde_transparent_roundtrip() {
        let id = CorrelationId::new();
        let json = serde_json::to_string(&id).unwrap();
        let decoded: CorrelationId = serde_json::from_str(&json).unwrap();
        assert_eq!(id, decoded);
    }
}
