# M5-H-D 前端与 usp-app 测试性能优化

日期：2026-12-12
状态：**完成**（前端与 usp-app 均达每条命令 <15 秒；原先两个超时问题已解决）。

---

## 1. 问题分析

### 1.1 前端 Vitest + antd collect 超时

原 `vite.config.ts` 未做依赖预打包：`antd` / `@ant-design/icons` / `dayjs` 的上千个 ESM 小文件每次冷启动都要重新 resolve + transform，`collect` 固定吃 5–7 秒，叠加多次测试文件的 jsdom 初始化，命令级 54.7–65.5 秒。各测试文件还重复实现 `matchMedia`/`ResizeObserver`/`getComputedStyle` 等 jsdom 补丁。

### 1.2 usp-app 单命令 32.67 秒

`usp-app` 是 bin crate（`[[bin]] name="usp-service"`），11 个测试内嵌在 `src/bootstrap.rs`（2）与 `src/monitoring.rs`（9）的 `#[cfg(test)] mod tests`。一个 `cargo test -p usp-app` 命令顺序跑全部 11 个，其中 9 个真实 ETW/MySQL 用例各需数秒，累积 32.67 秒。

---

## 2. 前端优化方案与实际结果

### 2.1 依赖预打包（核心）

`frontend/vite.config.ts`：

```ts
deps: {
  interopDefault: false,
  optimizer: { web: { enabled: true, include: ['antd', '@ant-design/icons', 'dayjs'] } },
},
```

- `collect` 从 ~18 秒降到 **~0.4 秒**。
- `interopDefault: false` 是必需的：否则 `vi.mock('antd', importOriginal)` 会因预打包产物无 default 导出而报错（该仓库 antd 组件测试若需 mock 必须如此）。

### 2.2 jsdom 补丁集中到 setup

`frontend/src/test/setup.ts` 统一补齐 `matchMedia` / `ResizeObserver` / `IntersectionObserver` / `getComputedStyle(伪元素)` / `scrollTo` / `scrollIntoView`。`getComputedStyle` 伪元素分支是 rc-util 测量滚动条时的最大单点开销（每次抛错都要构造 Error+堆栈），补丁后消除。**只补平台缺失能力，不改变被测行为**。

### 2.3 纯函数测试独立配置

新增 `frontend/vitest.unit.config.ts`（`environment: 'node'`，不加载 jsdom/antd），只纳入不 import React/不读 DOM 的用例（`query.test.ts`、`http.test.ts` 等）。单文件命令 **1–2 秒**。

### 2.4 分命令脚本

`frontend/package.json` 增加 `test:unit`、`test:component:risk-page/drawer/detail/events/pipeline`、`test:live`、`test:budget`。

### 2.5 实测（主会话复核，编译后执行，均 <15 秒）

| 命令 | 结果 | 命令级耗时 |
| --- | --- | --- |
| `test:unit`（vitest.unit.config） | 14 passed | 2.45s |
| `test:component:risk-page` | 5 passed | 8.7s |
| `test:component:risk-drawer` | 1 passed | 8.6s |
| `test:component:risk-detail` | 6 passed | 4.6s |
| `test:component:events` | 16 passed | 11.6s |
| `test:component:pipeline` | 通过 | 5.4s |
| `RiskEventLink.test.tsx` 单文件 | 通过 | 13.0s |

`RiskEventLink` 与 `events` 接近 15 秒上界（9.8s / 7.0s 为测试执行，其余为启动），在慢机上存在超标风险，已记录为限制。

---

## 3. usp-app 拆分方案与实际结果

### 3.1 结构改造

1. 新增 `backend/crates/app/src/lib.rs`，导出 `pub mod bootstrap; pub mod monitoring; #[cfg(windows)] pub mod service;`。
2. `src/main.rs` 改为 `use usp_app::bootstrap;`，`main()` 复用库实现（`usp_app::service::run_service()`），不再 `mod` 内联。
3. 从 `src/bootstrap.rs`、`src/monitoring.rs` 删除内嵌 `#[cfg(test)] mod tests`（monitoring 371 行生产代码、bootstrap 632 行生产代码保留），测试迁至 `tests/`。

### 3.2 测试拆分（每个文件 = 一个测试二进制）

| 测试文件 | 用例数 | 内容 |
| --- | --- | --- |
| `tests/unit_lifecycle.rs` | 2 | 缺配置 fail、关闭通道有界（纯逻辑、毫秒级） |
| `tests/real_pipeline_wal.rs` | 2 | 真实 WAL/MySQL 提交、WAL-only 发布停止 |
| `tests/real_process_events.rs` | 1 | 真实进程 ETW→WAL→MySQL→重启恢复 |
| `tests/real_file_events.rs` | 1 | 真实文件 ETW→路径关联→重启恢复 |
| `tests/real_file_paths.rs` | 1 | 真实文件读写路径关联与去重 |
| `tests/real_network_events.rs` | 3 | 真实网络连接 ETW/解码/默认配置 |
| `tests/real_dns_events.rs` | 1 | 真实 DNS ETW→WAL→MySQL→重启恢复 |

真实 ETW 用例串行闸门 `HOT_PATH_TEST_GATE` 随各文件独立持有（跨进程不共享，天然串行）。

### 3.3 实测（真实 MySQL/ETW 实际执行，非 SKIP；均 <15 秒）

| 命令 | 结果 | 命令级耗时 |
| --- | --- | --- |
| `cargo test -p usp-app --test unit_lifecycle` | 2 passed | 0.9s |
| `--test real_process_events` | 1 passed | 7.2s |
| `--test real_file_paths` | 1 passed | 9.5s |
| `--test real_pipeline_wal` | 2 passed | 1.3s |
| `--test real_dns_events` | 1 passed | 7.7s |
| `--test real_file_events` | 1 passed | 10.3s |
| `--test real_network_events` | 3 passed | 8.5s |

原 32.67 秒单命令 → 拆为 7 条均 <15 秒命令，11 个测试全部保留并真实执行。

---

## 4. 保留与合规声明

- **未删除任何断言**：测试逻辑原样迁移，仅调整所在文件与模块可见性。
- **未把组件测试改为纯函数**：组件测试仍在 jsdom；仅纯逻辑用例进 node 配置。
- **未把超时测试改 skipped**：所有真实 ETW/MySQL 用例真实运行（`USP_DATABASE_URL` 已设置）。
- **未延长 timeout**：每条命令以 `timeout 15s` 自证。
- **保留真实环境验证能力**：`real_*.rs` 仍是真实 ETW/WAL/MySQL 端到端用例。

## 5. 限制（如实）

- `test:component:events`（11.6s）与 `RiskEventLink`（13.0s）接近 15 秒上界，慢机可能超标；建议进一步拆分文件或按用例名分批。
- app 测试依赖 `usp-service.exe` 未被运行态占用；若该服务正在运行，重链接 bin 会失败（`os error 5`）。本次验证使用独立 `CARGO_TARGET_DIR=target-m5h` 规避（临时构建目录，验证后删除）。
- 拆分后 `tests/` 各文件独立持有 `HOT_PATH_TEST_GATE`，跨文件不再共享串行闸门；同一文件内仍串行。若并行运行多个真实采集测试文件（`cargo test` 默认并行不同二进制），会同时开启多个 ETW 会话；建议按本文表格逐条执行。
