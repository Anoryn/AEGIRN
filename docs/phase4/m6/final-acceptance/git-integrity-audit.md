# Git 工作区完整性核查

日期：2026-12-12　｜　性质：只读核查　｜　范围：`D:/Unified Security Platform`

---

## 1. 分支与 HEAD

| 项 | 值 |
| --- | --- |
| 分支 | `master` |
| HEAD（核查时） | `5e1bb2309ac6b2b41f8ec4bf80655c7cbdf362c9` |
| HEAD 简述 | `test(storage): add read-only environment audit probes` |
| 远端 | **无**（本地仓库，无 `origin`） |
| Push 状态 | **未 Push**（不存在可推送的远端，且全程未执行 `git push`） |

任务书要求「最近 Commit 是否为 `3a30e38`」——**已过时**：`3a30e38` 是上一轮 M6 文档提交，
本轮（安全核查 + 修复）在其之后新增 4 笔提交（见 §3）。`3a30e38` 仍完整存在于历史中
（`git log --oneline` 可见），未被改写。

---

## 2. 未提交修改（区分「用户自有」与「本轮产生」）

### 2.1 跟踪文件的未提交修改

| 文件 | 归属 | 处置 |
| --- | --- | --- |
| `backend/crates/collector-windows/src/network_collector.rs` | **用户自有**，本轮开始前已存在 | **全程未修改、未提交、未覆盖** |

### 2.2 未跟踪文件

| 路径 | 归属 | 说明 |
| --- | --- | --- |
| `.workbuddy/backup/network_collector.rs.user-uncommitted-20261212-172437` | 本轮保护性备份 | 任务开始时对用户未提交文件的快照 |
| `.workbuddy/memory/2026-12-12.md` | 项目记忆 | 工作记录，明确不清理 |
| `docs/phase4/m6/final-acceptance/` | 本轮文档 | 本次交付物，随后提交 |

**本轮产生的代码/脚本修改均已按模块单独提交**，未混入用户文件。

### 2.3 用户文件完整性证明

```bash
$ sha256sum backend/crates/collector-windows/src/network_collector.rs \
            .workbuddy/backup/network_collector.rs.user-uncommitted-20261212-172437
8868c9b9e2b2b6ed7c895532ec2ebc7a43a1226eeceffb664601d386d4512c65  (前者)
8868c9b9e2b2b6ed7c895532ec2ebc7a43a1226eeceffb664601d386d4512c65  (备份)
```

两者 SHA-256 **完全一致** → 用户的未提交修改自备份时刻起**一字未动**。

`git diff --stat` 仅显示该文件 1 个文件的改动（用户的原始改动量），与本轮工作开始时一致。

---

## 3. 本轮（安全核查 + 修复）提交清单

| Commit | Message | 模块 |
| --- | --- | --- |
| `de9f32d` | `fix(test): add verified isolated-instance launcher` | 隔离实例启动器 + 退出码分类器 + 回归测试 |
| `7e6fb60` | `test(storage): clean up batch writer integration fixtures` | 集成测试自清理 |
| `99e7c27` | `test(api): anchor alert statistics test to a deterministic window` | 告警统计用例确定性窗口 |
| `5e1bb23` | `test(storage): add read-only environment audit probes` | 只读环境审计探针 |
| （随后） | `docs(...): M6 final acceptance` | 本文档集 |

全部使用 Conventional Commits；每笔提交前均执行对应编译与测试（详见 `testing-report.md`）。

上一轮 M6 的 11 笔提交（`7fbad33` → `3a30e38`）保持完整，历史未改写。

---

## 4. 误修改检查

| 检查项 | 结果 |
| --- | --- |
| 本轮提交是否包含 `network_collector.rs` | 否（逐笔 `git log --name-only` 复核） |
| 本轮提交是否包含正式配置 | 否（`backend/config/default.json` 未变） |
| 是否执行 `git reset --hard` / `git clean -fd` / `git checkout --` | **否**，全程零执行 |
| 是否执行 `git push` | **否** |
| 是否 `git init` 过新仓库 | 否（沿用既有仓库） |
| `git stash` 使用 | 本轮未使用（上一轮 2 次 A/B 对比均已 pop 恢复并复核） |
| 是否删除用户备份/记忆文件 | 否，均保留 |

---

## 5. 结论

Git 工作区**完整、可追溯、无越界改动**：

1. 用户未提交修改被哈希证明保护完好；
2. 本轮每个独立修复模块各有单独提交，附编译与测试证据；
3. 无 Push、无重置、无历史改写、无用户文件覆盖。
