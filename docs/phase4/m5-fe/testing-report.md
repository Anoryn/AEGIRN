# M5-FE 测试报告

## 测试环境
- OS: Windows (win32)，MySQL 8.4 LTS @ 127.0.0.1:3306（`USP_DATABASE_URL` 已设置，真实可用）。
- Rust workspace 默认 `target/` 复用既有编译缓存；编译与测试分离以满足 15 秒命令级限制。
- 前端 node_modules 与 vitest `deps.optimizer` 预打包（antd/icons/dayjs）沿用 M5-H 成果。

## 硬限制执行方式
所有测试命令均以 `timeout 15s` 运行；含编译的命令先 `--no-run` 预编译二进制，再执行
纯运行测试，避免把依赖编译计入 15 秒。前端组件测试按模块/批次拆分，单命令 <15 秒。

## 后端

| 命令 | 结果 | 耗时 |
|---|---|---|
| `cargo check --workspace` | 通过，无 error / 无 unused 警告 | 5.01s |
| `cargo test -p usp-storage --lib` | 75 passed / 0 failed / 1 ignored | 0.19s |
| `cargo test -p usp-storage --lib monitor_repo` | 5 passed | 0.00s |
| `cargo test -p usp-app-api --lib` | 41 passed | 0.01s |
| `cargo test -p usp-app-api --lib monitoring_queries` | 5 passed | 0.00s |
| `cargo test -p usp-app-api --test m5fe_monitoring_api` | **7 passed**（含真实 MySQL 4 例） | 0.08s |
| `cargo test -p usp-app-api --test rbac_security` | 11 passed | 0.00s |
| `cargo test -p usp-app-api --test m9_pipeline_query` | 1 passed | 0.00s |
| `cargo test -p usp-app-api --test risk_events_api` | 5 passed | 0.00s |
| `cargo test -p usp-app-api --test risk_events_filter` | 2 passed | 0.00s |

### 真实 MySQL 验证（m5fe_monitoring_api）
- `mysql_risk_stats_aggregate_by_level`：4 条 alert（low1/high2/critical1），by_level 精确匹配，
  `unhandled=null`、`unhandled_source=not_implemented`。
- `mysql_processes_aggregate_by_instance`：同 instance 的 start+exit 聚合为 1 行、status=exited、
  `command_line_available=false`、响应不含命令行明文；详情 timeline 2 条。
- `mysql_network_events_use_real_payload`：协议/IP/端口/PID 真实投影，响应不含 bytes_sent/recv。
- `mysql_dns_events_preserve_query_status`：timeout 与 success 两事件四态透传，
  timeout 的 has_response=false、answer_ips=[]。
- 全部 fixture 按 `TEST_SOURCE` + `event_id` 精确清理，测试后无残留。

## 前端

| 命令 | 结果 | 耗时 |
|---|---|---|
| `npx tsc --noEmit` | 通过，0 error | — |
| `npm run build` | 成功（3581 modules） | 8.77s |
| `vitest -c vitest.unit.config.ts`（纯函数全量） | 82 passed | 1.38s |
| `vitest src/features/dashboard` | 11 passed | 9.78s |
| `vitest src/features/events/EventExplorer.test.tsx`（批A 4例） | 4 passed | 9.73s |
| `vitest ...EventExplorer.test.tsx`（批B 5例） | 5 passed | 10.17s |
| `vitest src/features/health` | 21 passed | 8.17s |
| `vitest src/features/processes` | 19 passed | 7.59s |
| `vitest src/features/network/NetworkMonitor.test.tsx` | 2 passed | 9.14s |
| `vitest src/features/dns/DnsMonitor.test.tsx` | 2 passed | 6.41s |

- 事件模块全文件 9 用例合并 >15s，按批次拆分为 2 条命令（各 <15s），符合拆批要求。
- 纯函数全量与各模块组件测试均通过。

## 汇总
- 后端：workspace 编译通过；单位/集成测试全绿（含真实 MySQL）。
- 前端：类型检查与生产构建通过；纯函数 82 + 组件（11+4+5+21+19+2+2）全部通过。
- 15 秒限制：全部命令级 <15s（最大事件批B 10.17s）；无命令超限。
