# 阶段 2 验收报告（M1–M9，修复后复评）

初版：2026-12-10（判定不通过）
复评：2026-12-10（F1–F4 修复后）
基线提交：`5c404d1`
关联文档：`docs/phase2-design.md`、`phase2-m7-design.md`、`phase2-m8-design.md`、`phase2-m8-verification.md`、`phase2-m9-design.md`、`phase2-m9-implementation.md`、`phase2-pipeline-architecture.md`、`phase2-audit-m8-m9.md`、`phase2-m9-remediation.md`

## 1. 结论摘要

| 判定 | 结果 |
| --- | --- |
| M8 指标与健康 | **完成**（未验证项已披露：掉电、设备写缓存、`sync_binlog`） |
| M9 查询与页面 | **完成**：F1 修复后前端构建通过，接口、页面与联调均验证 |
| 阶段 2 整体 | **达到验收条件**（F5–F9、F11 为改进项，不阻断） |
| 数据可靠性 | 未发现静默丢数据；毒事件阻塞风险已由 F4 死信机制解除；掉电边界仍未验证 |
| 阶段 3 进入 | 可以进入，前提是先决定 M9 接口的部署方式（已安装服务仍是 `phase1-m4` 旧构建） |

## 2. 模块状态

| 模块 | 状态 | 依据 |
| --- | --- | --- |
| M1 流水线核心 | 完成 | 全量回归通过；未逐行复审 |
| M2 事件过滤 | 完成 | 过滤计数与规则测试 |
| M3 事件标准化 | 完成 | 标准化测试 |
| M4 事件去重 | 完成 | 去重计数接入指标 |
| M5 批量持久化 | 完成 | `INSERT IGNORE` 幂等 + 事务 + 退避，隔离库实测 |
| M6 背压与丢弃 | 完成 | 滞回水位、丢弃分布、保护失败明确上报 |
| M7 WAL 与可靠性 | 完成（含未验证边界） | 连续前缀确认、幂等重放、恢复顺序确定；掉电未验证 |
| M8 指标与健康 | 完成 | 指标模型、健康快照、两接口、Criterion 实测产物 |
| M9 查询与页面 | 完成 | 四接口 + 两页面 + 联调通过；F1–F4 已修复 |

## 3. 验收项对照（复评）

| 验收项 | 结果 | 证据 |
| --- | --- | --- |
| 后端工作区编译 | 通过 | `cargo check --workspace --all-targets` |
| 前端构建 | **通过**（原失败） | `npm run build`（`tsc --noEmit` + vite） |
| 后端测试 | 通过 | 全新空库 `cargo test --workspace`：**166 通过 / 0 失败** |
| 前端测试 | 通过 | 28 通过 / 2 跳过（联调用例按环境跳过） |
| 真实 MySQL | 通过 | 临时 MySQL 8.4.11，迁移 0001/0002 从零成功，12 表 |
| 前后端联调 | 通过 | 隔离实例 8793 + 隔离库：2 通过 |
| 服务不可用展示 | 通过 | 对已关闭端口 8799 实测：两页面均显示明确错误态（2 通过，临时用例未入库） |
| 指标来自真实运行 | 通过 | `consumers 4/4`、`healthy`、`event_quarantined` 字段存在 |
| 权限与超时 | 通过 | 无令牌 401；`page_size=1000` 400；10 s 超时 + 2 s 查询截止 |
| 提交粒度 | 通过 | F1–F4 各自独立提交，无跨模块混装 |
| 数据不丢失 | 有条件通过 | 未发现静默丢失；内存队列与掉电窗口仍未验证 |
| 文档完备 | 通过 | 审计、架构、修复记录、验收报告齐备 |

## 4. 本轮修复与验证

| 缺陷 | 修复要点 | 提交 |
| --- | --- | --- |
| F1 前端构建失败 | 引入 `@types/node` 并在 `tsconfig.types` 中启用，保持 strict | `be64f33` |
| F2 测试对空库不封闭 | 测试侧 `OnceCell` 单次迁移 + 运行时监控用例显式迁移 | `5e4406c` |
| F3 换行混合 | 新增 `.gitattributes`，12 个文件归一为 LF | `796c53c` |
| F4 毒事件阻塞确认/重放 | 死信 JSONL 隔离 + 确认序号；重放逐条降级 | `5c404d1` |
| 遗留 MySQL 实例 | 正常 shutdown，删除 `backend/target/m9-verification` | 无仓库变更（记录于修复文档） |

## 5. 性能基线（沿用 M8 实测，未重测）

- WAL 单条同步追加 ≈ 1.2 ms，缓冲追加 ≈ 620 µs；确认 ≈ 495 µs；
- MySQL 幂等重放 500 条/批 ≈ 4.45 ms；队列往返 ≈ 2.03 µs；
- 产物在 `backend/target/criterion`（66 个采样文件），抽样数值与报告一致；
- 跨机器阈值、掉电与设备缓存未验证，不能作为容量承诺。

## 5.1 收尾修复（F5/F6/F7）与 F11 设计

| 项目 | 结果 | 提交 |
| --- | --- | --- |
| F5 `database_ok` 依赖监控快照 | 已修复：改为真实 `SELECT 1` 探测，新增真实 MySQL 用例 | `9b4fc0b` |
| F7 遗留非幂等 `insert_batch` | 已修复：删除 `insert_batch/list/count`、`EventQuery`、`EventRow` 及导出 | `028733f` |
| F6 错误码不统一 | 已修复：统一 `ErrorCode` 表、`E_UNAUTHORIZED`/`E_FORBIDDEN`、`x-request-id`、408 与 `/metrics` 统一结构 | `a7c59d4` |
| F11 死信清理与补写 | 仅设计：状态机、数据模型、API、权限、幂等与清理策略、风险矩阵、实施计划 | `e501a41` |
| M9 服务部署 | **未执行**：会话无管理员权限；二进制、备份/回滚与验收矩阵已就绪 | `48dde25` |

回归（修复后）：后端 `cargo test --workspace` 全新空库 **167 通过 / 0 失败**（MySQL 8.4.11）；前端构建通过、`npm test` **29 通过 / 2 跳过**；隔离实例联调 2 项通过；服务关闭态错误展示 2 项通过。

## 6. 遗留风险登记

| 编号 | 风险 | 级别 | 状态 |
| --- | --- | --- | --- |
| F1–F4 | 见上表 | — | 已修复并有回归测试 |
| F5 | `database_ok` 依赖监控快照 | 低 | 已修复（`9b4fc0b`） |
| F6 | 错误码与文档不一致 | 低 | 已修复（`a7c59d4`） |
| F7 | 未使用的非幂等 `insert_batch` | 低 | 已修复（`028733f`） |
| F8 | 数据库测试在缺少环境变量时静默跳过 | 提示 | 未改 `#[ignore]` |
| F9 | 掉电、设备写缓存、`sync_binlog` 未验证 | 未知 | 未验证 |
| F11 | 死信文件含明文载荷，无自动清理 | 中低 | 已设计（`e501a41`），未开发；明文载荷与无操作者身份为待决项 |

## 7. 阶段 3 进入条件

必须：

1. ~~F1 修复后前端与后端同时构建通过~~（已满足）；
2. ~~空库首次 `cargo test --workspace` 全绿~~（已满足，166/0）；
3. **确定 M9 接口部署方式**：重新安装或重启 Windows 服务，否则桌面端仍连 `phase1-m4` 旧构建。

建议：

1. 死信保留策略与清理任务（F11），以及“跳过指定序号/补写”运维命令；
2. 掉电与设备缓存实验，明确可宣称的持久化边界；
3. 统一错误码结构与 `/metrics` 错误体（F6），清理死代码（F7）。

## 8. 安全评估

未发现 SQL 注入、越权访问、载荷越界暴露：

- 查询全部参数化；未知参数直接 400；
- 列表不返回载荷，详情按类型白名单重建；
- 审计日志只记路由与状态码；
- CORS 仅放行桌面 webview 与本地开发来源，仅允许 GET 与 `Authorization`/`Accept`。

改进项：令牌为静态共享密钥（无主体、无轮换）；两角色均具备读权限，403 路径缺少真实用例；`/api/v1/metrics` 的 503 结构不统一。

注：F4 死信文件含明文载荷（含可能的命令行），属于本地运维可见数据，需按保留策略清理。

## 9. 待用户决策

1. **M9 服务部署**：需要在管理员会话执行（当前会话 `IsAdmin=False`）；方案与命令见 `docs/phase2-m9-deployment.md`，已接受 1–2 分钟停机窗口。
2. **F11 进入开发的前置批准**：`0003_dead_letter` 迁移、三项新能力（`ReadDeadLetters`/`ReplayDeadLetters`/`PurgeDeadLetters`）、保留期（建议 90 天）与容量上限（100 万行 / 2 GiB）。
3. **操作者身份**：共享令牌无法归属到人，F11 审计只能到“关联 ID”级别；是否在后续阶段引入主体令牌。

## 10. Git 记录（本轮）

| Commit | Message |
| --- | --- |
| `be64f33` | fix(ui): resolve M9 frontend build failure |
| `5e4406c` | fix(m9): resolve F2 audit finding |
| `796c53c` | fix(m9): resolve F3 audit finding |
| `5c404d1` | fix(m9): resolve F4 audit finding |
| `2f27b6d` | docs(acceptance): re-evaluate phase 2 acceptance after remediation |
| `9b4fc0b` | fix(m9): resolve F5 audit finding |
| `028733f` | fix(m9): resolve F7 audit finding |
| `a7c59d4` | fix(api): unify F6 error codes |
| `48dde25` | docs(m9): document deployment and rollback |
| `e501a41` | docs(pipeline): design dead-letter recovery workflow |
| 本次文档提交 | docs(acceptance): close F5/F6/F7 and record deployment state |

未执行 `git push`。修复前的历史提交未被改写；`5e4406c` 中混入的换行转换已在 `796c53c` 归一，历史保持不变。
