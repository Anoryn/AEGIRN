# M6 最终验收报告

日期：2026-12-12　｜　结论：**验收通过（带 5 项已声明限制）**

---

## 1. 验收范围

M6「统一关联分析」的实现、测试与文档，加上本轮的测试隔离环境安全核查与问题修复。
本轮**未做**全项目深度审计（44.2 GB 磁盘、测试体系精简、DB 访问层优化、文档整合，
按任务书留待专项）。

---

## 2. 任务书 12 项验收点

| # | 验收点 | 结论 | 证据 |
| --- | --- | --- | --- |
| 1 | 进程关联以 InstanceId 为核心，非仅 PID | ✅ | `InstanceFacts` 以 `process_instance_id` 归集；PID 仅作属性（实测单 PID 48h 对应 26 实例） |
| 2 | 父子关联须有真实证据 | ✅ | 唯一候选才 `Resolved`；多候选 `Ambiguous`+Weak，不选定；缺创建时间 `Unresolved` |
| 3 | 网络-进程关联具明确证据等级 | ✅ | Exact/Attributed/Ambiguous/Unattributable 四态；因采集侧 0.07% 实例标识，实测上限 Strong/Weak（**已声明限制**） |
| 4 | DNS 四态完整保留 | ✅ | `query_status` 原样透传：success / no_records / timeout / error，不合并 |
| 5 | 域名/IP 关联考虑 CDN、共享 IP、缓存、TTL | ✅ | `link_dns_to_connection` 等级封顶 Strong；无 TTL 字段（**采集侧缺失，已声明限制**）；共享 IP 不作归属依据 |
| 6 | 相同 IP 不直接解释为确定进程归属 | ✅ | `SharedRemoteAddr` 依据在类型层面封顶 Weak |
| 7 | 证据等级贯穿 API 与 UI | ✅ | `EvidenceLevel` + `conclusive/speculative` 只由服务端判定；UI 不得改写（28 项前端测试） |
| 8 | API 认证、RBAC、SQL 参数绑定 | ✅ | 401 实测；`ReadCorrelation` 最小权限；全 `push_bind`，安全审查通过 |
| 9 | 分页不漏行不重复 | ✅ | keyset `(event_time, event_id)`；两页实测无重复无遗漏 |
| 10 | 前端只用真实后端数据 | ✅ | 无 mock；关系图仅画 API 返回的边；canvas 不可用时显式降级而非伪造 |
| 11 | 不破坏采集热路径/WAL/Pipeline | ✅ | 关联层零写入；正式服务全程运行未中断；零迁移 |
| 12 | 无未批准迁移/表/索引 | ✅ | 零 DDL；`docs/phase4/m6/data-model-audit.md` 结论即"无需迁移" |

**未实现功能的显式标记**（不隐藏、不冒充）：
- 网络事件的进程精确归因 → 受采集侧数据限制，页面显示"推测/弱关联"标注；
- DNS TTL 感知 → 采集侧未落 TTL 字段，关联时间窗按固定策略；
- `conn_id` 跨启动隔离 → 采集侧无 boot id，已记入遗留风险；
- 多设备强制 `device_id` → 当前默认跨设备放宽，多设备部署需用户决策。

---

## 3. 本轮安全核查结论

| 面 | 结论 |
| --- | --- |
| 进程与端口 | 18787 无残留；8787 正常（PID 7632，启动 17:15:09 早于本轮）；无 `usp-app.exe`/多余实例/服务注册残留 |
| 临时文件 | 全部归零（详见 `temporary-artifact-audit.md`、`test-artifact-cleanup.md`） |
| 数据库 | 测试标记全 0；未提交事务 0；无正式数据误删 |
| Git | 用户文件 SHA-256 与备份一致；4+1 笔提交均带测试证据；无 Push/重置/历史改写 |

## 4. 本轮修复的确定问题

| 问题 | 修复 | 验证 |
| --- | --- | --- |
| 无受控启动程序（`usp-app.exe` 误用根源） | 新增 `isolated-instance.ps1` 6 动作启动器 | 缺二进制 → exit 2 fail-fast |
| PS 5.1 UTF-8 BOM 导致服务拒启 | `Write-TextNoBom` | 实测启动成功 |
| Exit code 127 语义混淆 | 纯函数分类器 + 9 用例回归 | 260 ms 全过；两条不变量成立 |
| 生命周期无身份校验（误杀风险） | pid+路径+启动时间三重校验 | 构造不符场景拒绝终止 |
| 集成测试不清理（累积 88 行） | 按 `event_id` 自清理 | 连跑复核 0 |
| 告警统计被线上告警污染（随机失败） | 固定 6h 前确定性窗口 + 预检 | 连跑两次稳定 |

---

## 5. 测试与合规

- **266 项通过 / 0 失败**（后端 227 + 前端 28 + 自检 11）；
- 编译：cargo ✅、tsc ✅；
- 真实 MySQL ✅；WAL/热路径未扰动 ✅；ETW 未新建 ✅；前后端集成 7 项断言 ✅；
- **15 秒合规**：panel 单文件冷启动 15.97s 超限 → 已拆两批（8.5s / 9.5s），零删减；
  其余命令均 ≤7s；未用延长 timeout 绕过。

---

## 6. 隔离实例与临时资源

**全部清理完毕并复核**：6 个实例工作目录、6 份记录、1 个钩子文件、2 个上轮目录、
2 个代码片段文件全部删除；18787 释放；DB 测试行归零；正式服务未受影响。

---

## 7. 本轮 Git 提交（均未 Push，无远端）

| Commit | Message |
| --- | --- |
| `de9f32d` | `fix(test): add verified isolated-instance launcher` |
| `7e6fb60` | `test(storage): clean up batch writer integration fixtures` |
| `99e7c27` | `test(api): anchor alert statistics test to a deterministic window` |
| `5e1bb23` | `test(storage): add read-only environment audit probes` |
| （随后） | `docs(correlation): add M6 final acceptance reports` |

上一轮 11 笔（`7fbad33`→`3a30e38`）保持完整。

---

## 8. 遗留问题（≤5）

1. 网络/DNS 采集侧无进程归因（M6-C 上限 Strong/Weak）；
2. `payload.pid/remote_addr/query_name` 无索引，>24h 反查 18–21s；
3. DNS 无 TTL；`conn_id` 无 boot id 隔离；
4. 11 条告警孤儿引用（`detection.engine` 历史产生）；
5. 前端全量套件 3 项既有隔离性失败（基线 A/B 证明与本轮无关）。

## 9. 需要用户决策

1. 是否批准功能性索引或采集侧结构化落列（解决 #1/#2 的前置）；
2. 是否推进采集侧归因增强（唯一能让网络关联达 Exact 的路径）；
3. 多设备部署是否强制 `device_id`。

## 10. 下一步建议

按任务书要求**到此暂停**，不自动开始全项目深度审计。建议下一轮优先做
「采集侧归因增强」或「44.2 GB 磁盘专项」，由用户指定。

---

## 11. 文档索引

| 文件 | 内容 |
| --- | --- |
| `environment-audit.md` | 环境总览与核查方法 |
| `process-and-port-audit.md` | 进程/端口/身份核查 |
| `temporary-artifact-audit.md` | 临时文件残留审计 |
| `git-integrity-audit.md` | Git 与用户文件保护 |
| `test-launcher-fix.md` | 启动程序修正 |
| `isolated-instance-lifecycle.md` | 实例生命周期管理 |
| `exit-code-analysis.md` | 退出码语义分析 |
| `testing-report.md` | 测试与 15s 合规 |
| `security-review.md` | 安全审查 |
| `test-artifact-cleanup.md` | 产物清理记录 |
| `final-acceptance-report.md` | 本文件 |
