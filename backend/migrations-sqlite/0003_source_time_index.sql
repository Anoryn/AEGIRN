-- 0003: source 维度索引（SQLite 版本）。
CREATE INDEX idx_source_time ON security_event (source, event_time);
