//! 存储层：整个工作区唯一持有 SQLx 连接池的 crate（ADR D2）。
//!
//! 其他模块只能通过 [`repositories`] 中定义的仓储接口访问数据。
//! 本模块不解释业务语义，不主动采集，不做检测判断。

pub mod alert_evidence;
pub mod alert_evidence_store;
pub mod alert_legacy;
pub mod alert_version;
pub mod batch_writer;
pub mod database;
pub mod dialect;
pub mod dead_letter;
pub mod evidence_integrity;
pub mod evidence_pins;
pub mod llm_history;
pub mod measurement;
pub mod migrate;
pub mod repositories;
pub mod retention;
pub mod trust;
pub mod wal;

pub use alert_evidence_store::{
    alert_evidence_ids, alerts_for_evidence, evidence_is_referenced,
    gc_unreferenced_pins, reconcile_evidence_integrity, reconcile_pin_states,
    EvidenceReconcileReport,
};
pub use alert_version::{delete_alert, tombstone_alert, AlertDeleteOutcome};
pub use batch_writer::{record_drop, BatchMetrics, BatchWriteResult, BatchWriter, BatchWriterConfig};
pub use database::{Database, DatabaseMetrics, SchemaSize};
pub use dead_letter::DeadLetter;
pub use evidence_integrity::{
    check_alerts, classify, references_of, sample_recent, EvidenceStatus, EvidenceVerdict,
};
pub use evidence_pins::{
    hydrate_from_database, hydrate_with, pin_alert_evidence, EvidencePinMetrics, EvidencePinSet,
    HydrationReport,
};
pub use llm_history::{insert_analysis, list_recent, LlmAnalysisEntry, LlmAnalysisRecord};
pub use migrate::run_migrations;
pub use measurement::{
    measure_app_wal, measure_database, measure_pool, migration_phase_measurement,
    sqlite_wal_bytes, AppWalFootprint, LogicalPageBytes, MigrationPhaseMeasurement,
    SqliteFileBytes, SqliteRuntimeConfig, StorageMeasurement, APP_WAL_BYTE_BASIS,
    JOURNAL_SIZE_LIMIT_BASIS, LOGICAL_BYTE_BASIS, PHYSICAL_BYTE_BASIS,
};
pub use trust::{filter_trusted_alerts, TrustEntry, TrustKind};
pub use repositories::{EventRepository, IngestStatRepository, ProcessRepository, ProcessTreeNode};
pub use retention::{
    evaluate_capacity, is_protected, next_capacity_state, observe_capacity,
    observe_capacity_and_respond, run_cycle_with_control, run_manual_retention,
    run_manual_retention_with_control, CapacityGuard, CapacityObservation, CapacityState,
    CycleReport, FailureCounters, ManualRetentionReport, PressureCleanupOutcome,
    RetentionControl, RetentionControlSnapshot, RetentionParams, DELETE_BATCH_YIELD_MS,
    MANUAL_RETENTION_MAX_ROUNDS, MAX_DELETE_TX_ROWS, MAX_ROWS_PER_CYCLE, DEFAULT_CRITICAL_RESERVE_PCT,
    DEFAULT_PRESSURE_PCT, DEFAULT_RECOVERY_PCT, DEFAULT_STRICT_PCT,
};
pub use wal::{FlushPolicy, WalConfig, WalError, WalStatus};

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::Path;

    use crate::Database;

    pub(crate) async fn connect_sqlite(path: &Path) -> Database {
        let db = Database::connect_sqlite(path, 5_000)
            .await
            .expect("test database connection");
        crate::run_migrations(&db).await.expect("test schema migrations");
        db
    }
}
