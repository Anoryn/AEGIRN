//! 文件采集器与下游的分界。
//!
//! 采集层只负责把"已解析的文件事件"交给下游；下游负责标准化、流水线投递与持久化。
//! 该边界让 M2-B（采集 + 路径关联）与 M2-C（标准化接入）可以分别验证，
//! 也避免采集层直接依赖存储。

use async_trait::async_trait;
use usp_app_common::USPResult;

use crate::file_normalize::ResolvedFileEvent;
use crate::sink::SubmitOutcome;

/// 下游接收器。由 M2-C 提供的流水线实现负责构造 `UnifiedEvent`。
#[async_trait]
pub trait ResolvedFileEventSink: Send + Sync {
    async fn submit(&self, event: ResolvedFileEvent) -> USPResult<SubmitOutcome>;

    fn name(&self) -> &'static str;
}
