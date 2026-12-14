-- 0002: 事件分页 keyset 索引（SQLite 版本，无 ALGORITHM/LOCK 子句）。
CREATE INDEX idx_event_time_id ON security_event (event_time, event_id);
CREATE INDEX idx_device_event_time ON security_event (device_id, event_time, event_id);
