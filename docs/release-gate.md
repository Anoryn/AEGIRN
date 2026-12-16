# R1/R7/R6 联合发布门禁说明（G7）

对应整改项：G7「R1/R7/R6 联合发布、依赖顺序与回滚不变量」。

- 模块语义：R1 = `file_collector`（collector 侧，文件事件过滤与路径白名单）；
  R7 = `isolation.detection`（detection 侧，检测规则）；
  R6 = `isolation.behavior`（detection 侧，文件行为规则）。
- 脚本：`scripts/release-gate.ps1`（入口）、`scripts/lib/release-gate-core.ps1`（纯函数核心）、
  `scripts/release-gate.selftest.ps1`（自测）。
- 门禁脚本只做**只读探测与本地构建检查**；不部署、不停启 Windows 服务、不执行回滚、不执行 VACUUM。

## 用法

```powershell
# 仅跑检查阶段（-WhatIf 为等价别名），无任何写入
powershell -ExecutionPolicy Bypass -File scripts\release-gate.ps1 -DryRun

# 检查通过后：备份当前可运行版本并生成回滚计划（不执行部署）
powershell -ExecutionPolicy Bypass -File scripts\release-gate.ps1

# 自测（假数据 + 临时目录，不触真实仓库与服务）
powershell -ExecutionPolicy Bypass -File scripts\release-gate.selftest.ps1
```

可选参数：`-GateRoot <仓库根>`（默认为 scripts 上级目录）、`-BackupDir <目录>`
（默认 `<仓库根>\var\release-gate\<时间戳>`，`var/` 已在 .gitignore 中）。

退出码：`0` 放行；`1` 门禁阻断（第二阶段不可达）；`2` 发布准备阶段备份/校验失败；`3` 用法错误。

## 两阶段结构（FAIL 真正阻断）

1. **检查阶段（Phase A）**：全部只读。任一 critical 项 FAIL → 输出阻断信息，
   以退出码 1 终止；代码结构上发布阶段位于该分支之后，**不可达**。
2. **发布准备阶段（Phase B）**：仅当 Phase A 零 critical FAIL 时执行：
   - 将当前运行版本的 release 二进制复制到备份目录并做复制后哈希校验；
   - 快照 `config.json` 与 `config/default.json`；
   - 生成迁移文件清单（文件名 + SHA256），证明迁移集未被就地修改；
   - 写出 `manifest.json`（二进制哈希、schema 版本、告警计数、回滚计划全文）；
   - 打印人工部署步骤（`scripts/install-service.ps1`），脚本本身不部署。
   备份发生在任何发布动作之前，失败（退出码 2）时当前可运行版本不受影响。

## 门禁清单

| ID | 目标 | 级别 | 内容 |
|----|------|------|------|
| GATE-01 | release 二进制 | critical | `backend/target/release/aegirn-service.exe` 存在 |
| GATE-02 | 二进制哈希 | critical | 计算 SHA256 并记录 |
| GATE-03 | 构建新鲜度 | advisory | backend/crates 源码 mtime 晚于二进制则 WARN |
| GATE-04/05 | 配置可解析 | critical | `config.json`、`config/default.json` 均为合法 JSON |
| GATE-06 | 配置回滚兼容 | advisory | config.json 中 default.json 没有的键（回退旧二进制需确认容忍未知键） |
| GATE-07 | R1 | critical | `file_collector.enabled` 与 `excluded_paths` 存在且可读 |
| GATE-08 | R7 | critical | `isolation.detection.enabled` 存在 |
| GATE-09 | R6 | critical | `isolation.behavior.enabled` 存在 |
| GATE-10 | 依赖顺序 | critical | R1 关闭而 R7/R6 仍开启 → FAIL（必须先撤 R7/R6 对 R1 的依赖，再关 R1）；R1 开而 R7/R6 全关 → WARN 提示放量意图 |
| GATE-11 | 迁移只增不改 | critical | 迁移文件名 `\d{4}_*.sql`、编号严格 1..N 无重复无断档 |
| GATE-12 | 证据引用 | critical | evidence 相关迁移存在且经只增迁移加入（当前为 0006/0007/0008/0009） |
| GATE-13 | 服务状态 | advisory | 只读探测 `AegirnService` 状态与 8787 端口（仅部署机存在该服务） |
| GATE-14 | schema 版本 | critical | 最大迁移号作为 schema 版本记录进备份 manifest |

## 回滚不变量

1. **配置回滚**：GATE-04/05 保证两份配置可解析；GATE-06 列出 config.json 相对 default.json
   的未知键，回退旧二进制前须确认其容忍（serde 默认忽略未知字段，除非 `deny_unknown_fields`）。
2. **数据库迁移回滚**：GATE-11 保证迁移只增不改、编号单调；回滚时**不回滚迁移文件**，
   旧二进制直接兼容新 schema（新表只增，旧代码不读新表）。
3. **证据引用回滚**：GATE-12 保证 evidence 新表经只增迁移加入；旧读者兼容。
4. **版本兼容性**：备份 manifest 记录二进制 SHA256 与 schema 版本的对应关系；
   回滚使用备份目录内的二进制并复核哈希。

## 失败处置

- **检查阶段 FAIL（退出码 1）**：按 FAIL 行 Detail 修复（缺 release 构建 →
  `cargo build -p aegirn-app --release`；依赖顺序违规 → 先关 R7/R6 再关 R1；迁移编号问题 →
  禁止修改历史迁移文件，只允许追加新迁移）。当前运行版本与配置完全未被触碰。
- **发布准备阶段失败（退出码 2）**：备份或复制后哈希校验失败即中止，未发生任何发布动作。
- **发布后失败**：按 `manifest.json` 中 `rollback_plan` **人工执行**（停服务 → 还原二进制并核对
  SHA256 → 还原配置快照 → 不动迁移 → 起服务 → 探活 `/api/v1/version`）。脚本永不自动回滚。

## 自测

`scripts/release-gate.selftest.ps1` 在 `%TEMP%` 构造假仓库（假二进制、假配置、假迁移），
覆盖：全 PASS 放行、非法配置阻断、依赖顺序违规阻断、迁移重复号阻断、缺二进制阻断、
DryRun 零写入、完整运行产生哈希一致的备份与 manifest、坏仓库发布阶段不可达（无备份目录产生）。
运行后自动清理临时目录，结果以 `RESULT:` 行与退出码呈现。
