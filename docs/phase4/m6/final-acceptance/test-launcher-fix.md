# 测试启动程序修正报告

日期：2026-12-12　｜　对应问题：`usp-app.exe` 误用 / 缺少启动前检查

---

## 1. 问题定性

上一轮 E2E 验证中，任务 `LWsPpx` 以 **exit code 127** 失败，根因是启动命令写用了
不存在的二进制名 `usp-app.exe`（真实构建产物为 `usp-service.exe`）。

当时仅在对话中口头更正，**未留下可复用的启动程序**——后续任何人重跑仍可能犯同样的错。
本轮将其固化为脚本。

### 1.1 仓库内引用扫描

| 扫描项 | 结果 |
| --- | --- |
| `grep -r "usp-app.exe"`（排除 `backend/target/`） | **0 处**——不存在残留的错误引用 |
| `grep -r "usp-service.exe"`（scripts/docs/config） | `scripts/install-service.ps1`、`README-service.md` 等既有正确引用 |
| E2E/测试启动脚本 | **本轮之前不存在**（此前是手工敲命令，这正是出错的根源） |

结论：需要修正的不是"改掉某行写错的代码"，而是**补上一个此前缺失的、带校验的启动程序**。

---

## 2. 修正内容：`scripts/isolated-instance.ps1`

新增 6 动作启动器（`start` / `status` / `stop` / `verify` / `clean` / `record`），解决任务书
第五章第 1 节的全部 5 点要求：

| 要求 | 实现 |
| --- | --- |
| 统一使用实际构建产物 | 仅接受 `backend/target/debug/usp-service.exe`（可用 `-BinaryOverride` 覆盖，用于测试）；名称写死在一处常量 |
| 不硬编码过时路径 | 仓库根目录由脚本自身位置推导（`$PSScriptRoot\..`），可用 `-RepoRoot` 覆盖 |
| 启动前检查二进制是否存在 | `Test-Path` 校验；缺失时 **exit 2** 并打印实际查找过的完整路径，**不进入任何测试步骤** |
| 启动失败返回明确错误 | 分级退出码（见下表），失败信息带日志文件路径与退出码语义 |
| 启动失败不得继续执行测试 | `Fail` 函数立即终止；且向 stdout 输出 `[isolated][record]` 行前绝不声称启动成功 |

### 2.1 退出码约定

| Code | 含义 |
| --- | --- |
| 0 | 成功 |
| 2 | 二进制不存在（**启动前置检查失败，测试不得继续**） |
| 3 | 实例启动后未监听端口即退出（启动失败，附原始退出码） |
| 4 | 参数/记录文件错误 |
| 5 | 清理验证失败（进程/端口/目录未释放） |

### 2.2 实测记录

| 场景 | 结果 |
| --- | --- |
| 二进制存在，正常启动 | `[isolated] instance i20261212-... listening on 18787 (pid ...)`，exit 0 |
| 模拟二进制缺失（`-BinaryOverride` 指向不存在路径） | exit 2，输出实际查找路径，**未启动任何进程** |
| 配置含 BOM 导致服务拒绝启动（PS 5.1 `-Encoding utf8` 陷阱） | exit 3，`classified: startup-failure`，stderr.log 路径明确 |

BOM 问题是**实际运行启动器时发现的真缺陷**（非静态检查发现）：PowerShell 5.1 的
`-Encoding utf8` 会写 UTF-8 BOM，服务端 serde_json 报
`expected value at line 1 column 1`。已修复为 `Write-TextNoBom`（`UTF8Encoding($false)`）。

---

## 3. 回归测试

`scripts/isolated-instance.selftest.ps1` —— **9 个分类用例 + 2 条不变量，全部通过，260 ms**：

```
[PASS] startup failure (127) -> startup-failure          (进程未开端口，退出码不得解释为成功)
[PASS] startup failure (0)   -> startup-failure          (退出码 0 但未开端口，仍是启动失败)
[PASS] intentional kill 127  -> killed-intentional       (被测试框架终止，退出码是终止产物)
[PASS] intentional kill 127 + pass -> killed-intentional / failure=False
[PASS] timeout kill 137      -> killed-timeout           (超预算被终止，按失败处理)
[PASS] clean shutdown (0)    -> clean-shutdown
[PASS] clean shutdown + fail -> clean-shutdown / failure=True
[PASS] app error (3)         -> app-error                (开端口后非零退出，原始码保留)
[PASS] unknown (no code)     -> unknown
[PASS] raw exit code preserved for killed processes
[PASS] killed process is not reported as startup-failure
RESULT: all 9 cases passed
```

**关键不变量**：「被强杀的进程不得报为启动失败」与「真正的启动失败不得因退出码恰为 127
而被掩盖」同时成立（见 `exit-code-analysis.md`）。

---

## 4. 结论

- 仓库内**不存在** `usp-app.exe` 残留引用；
- E2E 启动路径已固化为带前置检查的 `isolated-instance.ps1`，缺失二进制时 fail-fast；
- 退出码语义由纯函数分类器 + 回归测试保证，127 不再被误读。
