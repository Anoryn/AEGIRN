-- 0012: 隔离操作「先记待办、再改文件」的崩溃安全状态机（只增结构，不改动既有数据）。
--
-- quarantine_record.status 允许取值：
--   pending_quarantine  已登记待办，源文件尚未移入隔离区；
--   pending_delete      已登记待办，隔离文件尚未物理删除；
--   pending_restore     已登记待办，隔离文件尚未移回原路径；
--   quarantined         终态：文件在隔离区；
--   restored            终态：文件已回到原路径；
--   deleted             终态：文件已物理删除；
--   orphaned            终态：崩溃后两侧均缺失，记录保留供审计，不再作为可处置项展示。
--
-- 待办记录在任何文件系统改动之前写入 SQLite；启动时 reconcile 按文件两侧的
-- 实际存在性完成、回滚或归档，重复执行幂等。本迁移只补一个按状态扫描的索引，
-- 不回写、不删除任何既有记录。
CREATE INDEX IF NOT EXISTS idx_quarantine_record_status
    ON quarantine_record(status);
