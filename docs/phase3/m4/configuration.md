# 阶段 3 / M4-E：配置与兼容性

日期：2026-12-11
代码：`backend/crates/config/src/model.rs`（`AppConfig.isolation`）、
`backend/crates/event-pipeline/src/isolation.rs`（`IsolationConfig` 校验）、
`backend/crates/app/src/{monitoring,bootstrap}.rs`（接线）
要求对应：任务书第九节 1–9 条

---

## 1. 配置位置与形状

隔离配置是 `AppConfig` 的一个新字段 `isolation`，随现有 `config.json` 一起加载。

```json
{
  "isolation": {
    "process": { "capacity": 16384, "weight": 3 },
    "file":    { "capacity": 32768, "weight": 2 },
    "network": { "capacity": 16384, "weight": 3 },
    "dns":     { "capacity":  8192, "weight": 2 },
    "scheduler": {
      "batch_size": 500,
      "max_wait_ms": 100,
      "quantum": 64,
      "retry_backoff_ms": 200,
      "max_retry_backoff_ms": 5000,
      "shutdown_timeout_ms": 10000
    }
  }
}
```

`serde(default)` + `deny_unknown_fields`：字段可省略（用默认值），但拼错字段名会直接报错，
不会被静默忽略。

---

## 2. 默认容量与理由

| lane | capacity（事件数） | weight | 理由 |
| --- | --- | --- | --- |
| process | 16 384 | 3 | 事件量小、单条价值最高，优先调度 |
| file | 32 768 | 2 | 实测整机读写在 9 000 事件/秒量级，需要最大缓冲 |
| network | 16 384 | 3 | SEND/RECV 开启时数千条/秒 |
| dns | 8 192 | 2 | 量最小，但查询事实不可丢 |
| 合计 | 73 728 | — | **低于**原共享队列 100 000，内存不增反降 |

默认 `batch_size=500` 与 `BatchWriterConfig::batch_size` 一致，因此调度器产出的批次
必然能被 `write_batch` 接受（写入器拒绝超过自身 batch_size 的批次）。

---

## 3. 校验规则（不合法配置启动即失败）

| 字段 | 合法范围 | 失败信息（前缀） |
| --- | --- | --- |
| `<lane>.capacity` | 64 – 8 388 608 | `isolation.<lane>.capacity must be in 64..=8388608` |
| `<lane>.weight` | 1 – 100 | `isolation.<lane>.weight must be in 1..=100` |
| 四 lane 容量合计 | ≤ 10 000 000 | `isolation total capacity must be <= 10000000 events` |
| `scheduler.batch_size` | 1 – 10 000 | `isolation.scheduler.batch_size must be in 1..=10000` |
| `scheduler.max_wait_ms` | 10 – 10 000 | `isolation.scheduler.max_wait_ms must be in 10..=10000` |
| `scheduler.quantum` | 1 – 4 096 | `isolation.scheduler.quantum must be in 1..=4096` |
| `scheduler.retry_backoff_ms` / `max_retry_backoff_ms` | ≥10 且后者 ≥ 前者 | `isolation.scheduler retry backoff must satisfy ...` |
| `scheduler.shutdown_timeout_ms` | 100 – 120 000 | `isolation.scheduler.shutdown_timeout_ms must be in 100..=120000` |

校验入口：`AppConfig::validate()`（由 `load_from_path` 在启动时调用），错误码统一为
`E_CONFIG`。**不存在"越界就自动改成默认值"的路径**：非法配置直接失败，避免静默行为变化。

校验覆盖的测试（`cargo test -p usp-config`，26 通过）：

- `isolation_defaults_are_part_of_the_app_config`
- `invalid_isolation_config_fails_app_validation`（容量过小、batch_size=0）
- `legacy_config_without_isolation_keeps_working`（旧文件只写 `{"server":{"port":9090}}`）
- `config_validation_rejects_out_of_range_values`（权重 0、总容量超限、退避倒置）

---

## 4. 向后兼容

| 关注点 | 处理 |
| --- | --- |
| 旧配置文件没有 `isolation` | `serde(default)` 按默认值加载，其余字段原样保留（有测试） |
| 是否静默覆盖用户配置 | 否。只有 `write_default_template` 在文件**不存在**时写模板，且从不改写已有文件（既有行为，未改） |
| `collector.required` | 未改动，默认仍为 `false`（采集失败降级，不阻断服务） |
| `collector/file/network/dns.bridge_capacity` | 未改动：它们仍是**回调到分发任务**的桥接容量，与 lane 容量是两层不同的边界 |
| `collection.queue_capacity` / `collection.batch_size` | 保留字段与原值（旧配置可继续加载）；在线路径已不再使用共享队列，`isolation` 为准。文档在此明示，避免误解为"两个批次参数同时生效" |
| Windows 服务账户 | 未改动（本模块不涉及服务安装与权限） |
| 数据库迁移 | 未执行、未新增：`isolation` 是纯内存队列参数 |

---

## 5. 接线方式（谁用哪个 lane）

| 采集器 | 配置来源 | 出站句柄 |
| --- | --- | --- |
| 进程 | `collector.*` | `Intake::Lane(process)` |
| 文件 | `file_collector.*` | `Intake::Lane(file)` |
| 网络 | `network_collector.*` | `Intake::Lane(network)` |
| DNS | `dns_collector.*` | `Intake::Lane(dns)` |

`RuntimeMonitor::intake(lane)` 返回 `None` 表示流水线未启动（WAL 不可用）：
此时采集器按既有逻辑不启动、服务以降级状态继续，与阶段 2/3 的行为一致。

---

## 6. 未做的事（明确列出）

- 未新增配置文件格式、未引入第二份配置源（仍是单一 `config.json`）。
- 未做热重载：修改 `isolation` 需要重启服务，与现有配置行为一致。
- 未把 `collector.required` 默认值改为 `true`（任务书明确禁止）。
- 未调整 `metrics` 与 `logging` 配置；采样周期沿用既有值。
