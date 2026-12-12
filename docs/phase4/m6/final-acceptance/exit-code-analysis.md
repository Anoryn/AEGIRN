# Exit Code 语义分析

日期：2026-12-12　｜　实现：`scripts/lib/outcome-classifier.ps1`（纯函数，无 IO）

---

## 1. 问题回顾

上一轮 8 个隔离实例任务均以 **exit code 127** 上报"失败"，但其中 7 个是
**被 `Stop-Process` 强制终止**的正常结束，只有 1 个（`LWsPpx`）是真正的启动失败
（误用 `usp-app.exe`，二进制不存在）。两者被同一个退出码混淆，说明退出码解释规则缺失。

---

## 2. 分类模型

分类器输入四要素，输出 8 种结果之一：

| 输入 | 说明 |
| --- | --- |
| `StopMode` | `none` / `graceful` / `forced` / `timeout` |
| `ExitCode` | 进程退出码（可为 null） |
| `PortEverOpened` | 进程是否曾监听端口（区分"启动失败"与"运行错误"） |
| `AssertionsPassed` | 测试断言结果（决定"干净退出"是否算成功） |

| Outcome | 判定条件 | failure | 语义 |
| --- | --- | --- | --- |
| `startup-failure` | 未开端口即退出（无论退出码是多少） | **True** | 应用根本没起来 |
| `app-error` | 开过端口后非零退出 | **True** | 运行期错误，**保留原始退出码** |
| `clean-shutdown` | 开过端口、退出码 0 | 由断言决定 | 正常退出 |
| `killed-intentional` | 测试框架主动终止 | 由断言决定 | 退出码是终止产物，**不解释为应用错误** |
| `killed-timeout` | 超预算被终止 | **True** | 超时即失败 |
| `killed-external` | 被外部终止 | **True** | 无法归因，保守按失败 |
| `unknown` | 无退出码可用 | **True** | 信息不足，不伪装成功 |

---

## 3. 两条核心不变量（回归测试强制）

1. **被强杀的进程不得报为 `startup-failure`** —— 强杀发生在端口打开之后，
   127/137 是 `SIGKILL` 的产物，与应用能否启动无关。
2. **真正的启动失败不得因退出码恰为 127 而被掩盖** —— 只要端口从未打开，
   无论退出码是 127、0 还是其它，一律 `startup-failure`、`failure=True`。
   （本轮实测过 0 和 127 两种"假成功"退出码。）

注意不变量 2 的必要性：如果仅按"127 = 被杀"规则排除，`LWsPpx` 那类
"二进制不存在导致的 127"就会被误归为"被杀、可忽略"，真正的缺陷被掩盖。

---

## 4. 回归测试证据

`scripts/isolated-instance.selftest.ps1`，**9 用例 + 2 不变量，260 ms 全部通过**：

```
[PASS] startup failure (127) -> startup-failure failure=True raw=127
[PASS] startup failure (0)   -> startup-failure failure=True raw=0
[PASS] intentional kill 127  -> killed-intentional failure=True raw=127
[PASS] intentional kill 127 + pass -> killed-intentional failure=False raw=127
[PASS] timeout kill 137      -> killed-timeout failure=True raw=137
[PASS] clean shutdown        -> clean-shutdown failure=False raw=0
[PASS] clean shutdown + fail -> clean-shutdown failure=True raw=0
[PASS] app error (3)         -> app-error failure=True raw=3
[PASS] unknown (no code)     -> unknown failure=True raw=null
[PASS] raw exit code preserved for killed processes
[PASS] killed process is not reported as startup-failure
```

运行耗时 260 ms，**远低于 15 秒上限**，符合永久测试规则。

---

## 5. 与启动器的集成

`isolated-instance.ps1` 的 `verify` 动作在清理验证通过后输出：

```
[lifecycle] outcome=killed-intentional failure=False raw_exit_code=127
            (terminated by the test harness after identity check; ...)
```

调用方（测试脚本/人）看到的是**分类结论 + 原始退出码 + 终止原因**三者并列，
不再是裸 127。`record -TestResult pass|fail` 先于 `stop` 执行，
保证"杀死的是通过的运行"还是"杀死的是失败的运行"可区分。

---

## 6. 对上一轮 8 个 127 通知的重新定性

| 任务 | 真实结局 | 按新模型归类 |
| --- | --- | --- |
| `LWsPpx` | 二进制 `usp-app.exe` 不存在，从未启动 | `startup-failure`（**真失败**） |
| 其余 7 个 | 成功提供服务后被 `Stop-Process` 终止 | `killed-intentional`（**非失败**） |

若当时有本分类器，8 条通知会呈现为「1 次启动失败 + 7 次正常终止」，
而不是 8 条无法区分的 127。
