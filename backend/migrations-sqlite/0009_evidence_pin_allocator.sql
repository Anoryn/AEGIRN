-- 0009: 证据 pin_id 持久化分配器（高水位 + 范围耗尽）。
--
-- 背景：0007 的 evidence_id_map.pin_id 依赖 SQLite 隐式 rowid 分配；当最大
-- pin 被 GC 回收或表清空后，隐式分配会复用旧 pin_id，可能让新证据继承旧证据
-- 的引用/安全窗语义。本表以单行高水位永久递增，保证 pin_id 不复用且原子分配。
--
-- 兼容性：只新增表并做初始化，不修改既有表/数据；已有库以当前 MAX(pin_id)
-- 作为已用高水位起点，后续分配从 max+1 继续。回滚：应用回退到旧代码时旧代码
-- 仍按隐式 rowid 分配（与既有行为一致），可保留本表不删；若删除本表不影响
-- 现有证据数据。

CREATE TABLE IF NOT EXISTS evidence_pin_allocator (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    next_pin_id INTEGER NOT NULL CHECK (next_pin_id >= 1),
    high_water_pin_id INTEGER NOT NULL DEFAULT 0 CHECK (high_water_pin_id >= 0),
    exhausted INTEGER NOT NULL DEFAULT 0 CHECK (exhausted IN (0, 1)),
    updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO evidence_pin_allocator(
    singleton, next_pin_id, high_water_pin_id, exhausted, updated_at
)
VALUES (
    1,
    COALESCE((SELECT MAX(pin_id) FROM evidence_id_map), 0) + 1,
    COALESCE((SELECT MAX(pin_id) FROM evidence_id_map), 0),
    0,
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
);

-- 防御：若本表行存在但落后于 evidence_id_map（例如手工恢复/旧代码写入），
-- 启动迁移时把高水位推进到已用最大值之后，避免后续分配撞主键。
UPDATE evidence_pin_allocator
SET high_water_pin_id = COALESCE((SELECT MAX(pin_id) FROM evidence_id_map), 0),
    next_pin_id = COALESCE((SELECT MAX(pin_id) FROM evidence_id_map), 0) + 1,
    exhausted = 0
WHERE singleton = 1
  AND next_pin_id <= COALESCE((SELECT MAX(pin_id) FROM evidence_id_map), 0);
