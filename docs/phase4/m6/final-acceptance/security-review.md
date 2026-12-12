# 安全审查

日期：2026-12-12　｜　范围：本轮（安全核查 + 修复）与 M6 最终验收

---

## 1. 核查/修复期间的安全约束执行

| 约束 | 执行情况 |
| --- | --- |
| 第一阶段只读（禁改业务代码/DB 结构/正式配置/用户文件） | ✅ 全程 SELECT/只读命令；修改均在第二阶段确认范围后进行 |
| 未经批准不执行 DELETE/TRUNCATE/DROP/迁移 | ✅ 数据库删除仅限**本轮自建测试标记行**（`event_id` 精确匹配 + 标记限定），并复核归零；无 DDL |
| 不终止 PID 7632 或身份不明进程 | ✅ 全程未对该 PID 发信号；启动器三重身份校验拒绝误杀 |
| 不执行 `git reset --hard` / `git clean -fd` / `git push` | ✅ 零执行 |
| 不覆盖用户修改、不删用户备份/记忆 | ✅ SHA-256 证明用户文件与备份一致 |

---

## 2. M6 功能安全（沿用并复核）

| 要求 | 状态 | 证据 |
| --- | --- | --- |
| 认证 | ✅ | 隔离实例实测无 token → 401 |
| RBAC | ✅ | 新增 `ReadCorrelation` 最小权限；`Auditor` 角色不含（上轮 auth 测试 17 项全过） |
| SQL 参数绑定 | ✅ | `correlation_repo.rs` 全部 `QueryBuilder::push_bind` / `sqlx::query().bind()`；无字符串拼接用户输入 |
| 时间窗上限 | ✅ | >7 天 → 400（实测） |
| 参数校验 | ✅ | `pid=0` → 400；非法 entity → 400；`process_instance` 与 `without_instance` 互斥校验 |
| 错误码统一 | ✅ | `EventNotFound`→404 等，实测 |
| 分页稳定 | ✅ | keyset `(event_time, event_id)`，两页实测无重复无遗漏 |
| 证据等级不被 API/UI 抬升 | ✅ | 服务端 `conclusive/speculative` 只读；`new_capped` 只降不升 |
| 不伪造数据 | ✅ | 缺数据走 `gaps`；前端无 mock 数据；关系图仅画 API 返回的边 |
| 不破坏采集热路径 | ✅ | 关联为独立只读查询，零写入路径改动 |
| 无未批准迁移 | ✅ | 零 DDL |

---

## 3. 新增脚本的安全性（本轮）

### `scripts/isolated-instance.ps1`

| 风险 | 控制 |
| --- | --- |
| 误杀正式服务 | 停止前校验 pid + 可执行路径 + 启动时间，任一不符拒绝操作（exit 5） |
| PID 复用 | 同上；路径/启动时间必然不同，无法命中 |
| 路径遍历/任意目录删除 | 只删除**记录文件中登记的** `work_dir`，且路径由脚本自身 `$PSScriptRoot` 推导的根下 `var/test-instances/` 生成 |
| Token 泄漏 | API token 仅写入隔离实例配置文件（`var/test-instances/<id>/`），随工作目录删除；不出现在命令行历史以外的持久位置 |
| JSON BOM 陷阱 | `Write-TextNoBom` 固定 UTF-8 无 BOM，避免解析差异导致的错误状态 |

### `scripts/lib/outcome-classifier.ps1`

纯函数、零 IO、零进程操作——无攻击面。

---

## 4. 记录的遗留风险（非本轮引入，转入专项审计）

| 风险 | 级别 | 说明 |
| --- | --- | --- |
| `payload.pid` / `remote_addr` / `query_name` 无索引 | 中 | >24h 窗口反查 18–21 s；功能索引需用户批准 |
| 网络/DNS 采集侧无进程归因 | 中 | M6-C 证据上限 Strong/Weak；需采集侧结构化落列才能达 Exact |
| 告警孤儿引用（11 条） | 低 | `detection.engine` 历史产生，9 条早于本会话；引用了不存在的事件 ID，仅影响告警溯源完整性，不影响数据安全 |
| 前端全量套件 3 项隔离性失败 | 低 | 与本轮无关（基线 A/B 已证） |
| `conn_id` 无 boot id 隔离 | 低 | 重启后连接 ID 可能撞车，影响精确连接级关联 |

---

## 5. 结论

本轮所有操作在授权范围内，无越权数据删除、无用户文件损坏、无正式服务中断、
无未批准的架构变更。M6 的认证、授权、注入防护、证据完整性约束经复核仍然成立。
