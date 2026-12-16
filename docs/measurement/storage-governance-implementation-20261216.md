# AEGIRN 存储生命周期与容量治理实施记录（2026-12-16）

## 1. 实施模块与提交

| 模块 | Commit | 内容 |
|---|---|---|
| 治理核心 | `d414d64` | 四级水位状态机 Normal→Warning(70% 代码默认，生产 config 显式 80%)→Pressure(85%)→Strict(95%)→Protect(100%)+Recovery 滞回 90%；高危预留 `db_critical_reserve_pct=5`（普通硬限=`capacity*(1-reserve)`，`dropped_reserve⊆dropped_ordinary`）；加压边沿有界清理 `observe_capacity_and_respond`（开关 `auto_cleanup_on_pressure`，默认 false）；低价值摘要抑制（`suppress_low_value_on_pressure`，triggers≤1 或 digest_seq≥1，检测侧不受影响）；清理顺序 统计→过期普通→重要→进程→证据 GC；保护表清单（identity_user/device_registry/audit_log/system_setting/trust_list/quarantine_record/_sqlx_migrations）不变。文件：`config/src/model.rs`（+5 字段，只增）、`storage/src/{retention.rs,lib.rs,batch_writer.rs}` |
| 生产库占比分析 | `f58978f` | `docs/measurement/storage-composition-20261216.md`：只读副本实测（见 §3） |
| 可观测性 | `c4ac379` | CapacityMetrics 新字段（四级水位/预留/普通硬限/`protect_no_auto_recovery`/`auto_cleanup_enabled`，全部真实快照）；`auto_cleanup_on_pressure` 接线；RunLedger 新增 `CapacityGuardDroppedReserve`（子集口径）；服务模式日志按 `log_retention_days`（默认 7）有界清理 |

## 2. 测试覆盖（全部提交于上述 commit，主代理复跑全绿）

- config 28、storage lib 170、event-pipeline 107、app 13、app-api monitoring 14、app-common metrics 11——覆盖：水位转换边界与滞回防抖、预留不被普通事件挤占、95% 分级准入（sev≥High/告警/audit/security/pinned）、85% 边沿清理、清理顺序与引用完整性、低价值抑制、RunLedger 分级计数防重复、`protect_no_auto_recovery` 语义、真实链路（CapacityGuard::admit/observe + BatchWriter + retention cycle）。

## 3. 治理数据依据（生产库只读副本实测，`storage-composition-20261216.md`）

- security_event 占全库 94.34%（923,349 行 / 约 18h 数据）：file payload 67.9%、network 27.5%、alert 12.5MB；**severity=0 普通事件占 99.35% 行**，severity≥1 全部为 alert 型（6,021 行）。
- 非 pinned 普通事件清理上界 ≈1.39GB（86.7 万行 × ~1,601 B/行，派生估算）；pinned 证据保护范围 20.4MB（6.14%）——保护开销小。
- `freelist_count=0`：**当前 VACUUM 可回收 0 字节**；空间释放依赖"删除 + auto_vacuum incremental"路径（库已启用 auto_vacuum）。
- 对账闭合：dbstat 1,567,277,056 + ptrmap 1,921,024 与文件大小闭合，无双算遗漏。
- 索引候选：`idx_dedup` 43.9MB、99.47% 行 dedup_key=NULL——删除前需确认无消费者（**本轮未删**）。

## 4. 容量语义与 2GiB 建议（沿承 N8 盘点 `n8-capacity-inventory.md`）

- `db_capacity_bytes` 实为**存储总预算**口径（主库+SQLite 侧车+应用 WAL 段+日志/隔离区，四目录去重）。
- 推荐调整为 **2GiB（2,147,483,648）**：主库余量约 390MiB，按现场增速 1–3MB/min 预计满负荷 2–6.5h；配套 `critical_reserve_pct=5`、`pressure_pct=85`、`strict_pct=95` 为代码默认。**生产 config.json 未修改**，调整需用户授权。

## 5. 如实记录：端到端实证按用户指令跳过

按规模（50 万行真实链路灌入 + 逐级驱动）的端到端验证 harness 已编写（1,322 行）但**未运行**——用户明确要求不进行长时间构建和测试，harness 与临时产物已删除。治理行为验证以已提交的单元/集成测试套件为准；以下留作部署后现场验证：

- 服务重启部署新二进制后：监控 API 观察 `capacity_state` 四级流转、95% Strict 级准入（**语义收紧：默认将在 95% 拒绝普通事件**）、`dropped_reserve>0` 实证、`protect_no_auto_recovery` 标注。
- `auto_cleanup_on_pressure=true` 下加压边沿清理的真实轮次/删除量/释放字节。
- 现网 `maintenance.enabled=false` 下 Protect 无自动回落为**既知事实**（指标已标注），恢复自动调度需用户决策（恢复 maintenance 或启用 auto_cleanup）。

## 6. 未修改项

生产 config.json（容量仍 1.5GiB）、生产数据库（零变更）、服务（未启停）、既有索引（未删）、全局保留期限（未缩短）。
