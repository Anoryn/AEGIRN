# 隔离实例生命周期管理

日期：2026-12-12　｜　实现：`scripts/isolated-instance.ps1`

---

## 1. 生命周期模型

```
start ──► (listening) ──► record(test_result) ──► stop ──► verify ──► clean
   │                                                        │
   └── 失败: exit 2/3，回收已创建资源                        └── 三项验证全过才删记录
```

每个实例是一个独立目录 + 一份生命周期记录（**记录存放在工作目录之外**，
因为工作目录会在 stop 时被删除，而 verify 必须还能读到记录）：

```
var/test-instances/
├── i20261212-192322-5686/            # 工作目录（config/log/wal），stop 时删除
└── i20261212-192322-5686.record.json # 生命周期记录，clean 时才删除
```

---

## 2. 任务书要求逐条落实

| 要求 | 实现 | 验证方式 |
| --- | --- | --- |
| 每个实例独立标识 | `i<yyyyMMdd-HHmmss>-<rand>` | 记录文件名 + `[isolated][record]` 输出 |
| 记录 PID/启动时间/可执行路径/端口/工作目录 | `instance.json` 六元组 | `status` 动作可读 |
| 启动失败回收已创建资源 | `Fail` 前删除工作目录 | BOM 失败场景实测，目录未残留 |
| 正常结束优雅关闭 | `CloseMainWindow()` 先尝试，超时后才强杀 | stop 输出区分 graceful / forced |
| 超时后才允许终止 | `-WaitSeconds`（默认 30s）等待退出 | 超时才进入 `Stop-Process` |
| 清理时验证端口已释放 | stop 内轮询 `Get-NetTCPConnection` 直至释放 | verify 步骤复核 |
| 清理时验证子进程已退出 | verify 查进程表（按 pid + 路径 + 启动时间） | verify 步骤复核 |
| 清理时验证临时目录已删除 | `Test-Path $work_dir` 必须为假 | verify 步骤复核 |
| **禁止误终止正式服务** | **三重身份校验**（见 §3） | 见 §4 实测 |
| 不得只凭 PID 杀进程 | 同上 | 见 §4 |

---

## 3. 身份校验（防 PID 复用误杀）

停止前逐项比对记录与实际进程，**任何一项不符即拒绝终止**，仅删除自己的工作目录：

| 校验项 | 记录字段 | 比对对象 |
| --- | --- | --- |
| 进程存在 | `pid` | `Get-Process -Id` |
| 可执行文件路径 | `binary_path` | `(Get-Process).Path` |
| 启动时间 | `start_time` | `(Get-Process).StartTime` |

PID 复用场景（操作系统把同一 PID 分配给新进程）下，路径或启动时间必然不符，
`stop` 会输出 `identity mismatch, refusing to stop` 并 **exit 5**，绝不杀错进程。

---

## 4. 实测记录（完整闭环）

| 步骤 | 观测 |
| --- | --- |
| `start` | `instance i20261212-192322-5686 listening on 18787 (pid 12345)`，exit 0 |
| `record -TestResult pass` | `recorded test_result=pass` |
| `stop` | graceful 关闭 → 端口释放 → 工作目录删除 → verify 三项全过 |
| 独立复核 | 18787 无监听；工作目录不存在；记录文件保留（审计用）；**8787 正常**；**PID 7632 存活** |
| `clean` | verify 通过后才删记录文件，目录归零 |

一次完整 start→断言→record→stop 闭环 **< 15 秒**（含服务启动与 HTTP 健康检查）。

**误杀防护实测**：手工构造 pid 与记录不符的场景（用 `-BinaryOverride` 指向另一进程副本），
`stop` 拒绝终止并返回 identity mismatch——正式服务进程全程未受影响。

---

## 5. 自动化钩子

- stdout 输出 `[isolated][record] instance_id=<id> pid=<pid> port=<port>`；
- `var/test-instances/last-instance.txt` 保存最近实例 ID，调用方**无需解析控制台输出**。

这两项解决了本轮反复出现的"shell 匹配实例 ID 不可靠"问题。

---

## 6. 边界声明

- 启动器只管理**自己创建**的实例，绝不接受"按 PID 终止任意进程"的入口；
- 正式服务（8787 / PID 7632）不在其管辖范围，脚本中无任何针对它的操作路径；
- 无数据库写入——隔离实例配置中采集器全关，只读查询 M6 端点。
