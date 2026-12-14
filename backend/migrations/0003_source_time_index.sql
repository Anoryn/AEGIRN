-- 0003: 为 security_event 补充 source 维度索引。
--
-- 现有索引覆盖 (event_type, event_time)、(severity, event_time) 等，
-- 但监控聚合（GROUP BY source）、测试数据审计（WHERE source = ...）
-- 与 source 过滤均无索引可用，在百万行级表上触发全分区扫描。
--
-- idx_source_time 覆盖 WHERE source = ? AND event_time BETWEEN ? AND ?
-- 以及 GROUP BY source 的松散索引扫描（index-only）。
ALTER TABLE security_event
    ADD INDEX idx_source_time (source, event_time),
    ALGORITHM=INPLACE, LOCK=NONE;
