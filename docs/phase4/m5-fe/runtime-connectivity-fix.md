# M5-FE 运行时连接与稳定性修复

## 现象
Tauri 桌面端显示"无法连接核心服务：健康状态/系统状态/版本信息（Failed to fetch）"。

## 根因（按发现顺序）

1. **核心服务未运行**：`127.0.0.1:8787` 无监听、无 `usp-service` 进程，前端 `fetch` 必然失败。
2. **运行的是旧二进制**：启动的 `usp-service.exe`（16:27 构建）早于 M5-FE 后端提交，
   新端点 `/processes`、`/network/*`、`/dns/*` 返回 404，`/risk-events/stats` 被旧路由
   当作 `{event_id}="stats"` 判定为 400。
3. **processes 查询被 750ms 中断**：SQL `MAX_EXECUTION_TIME(750)` 在真实库上触发
   MySQL 错误 3024（"maximum statement execution time exceeded"）→ 503 E_DATABASE。
   实测约 752ms 即被中断。
4. **network/stats 串行超时**：三个 `GROUP BY JSON 路径`（协议/远端 IP/远端端口）在 24h
   真实库（约 2.7 万条 network 事件）各约 5 秒，串行执行超过事件列表的 2 秒 deadline → 504。
5. **日志爆炸**：`file_collector` 对**每个**背压丢弃事件打一条 WARN，高负载下约 23 秒写出
   16MB、数分钟达 313MB，拖慢磁盘与整机，导致前端组件测试超时。

## 修复

- **apps-api**：`events.rs` 新增 `event_query_with_deadline`（与 `event_query` 相同的闸门/
  错误映射，deadline 可调）；`monitoring_queries.rs` 用 `monitor_deadline`
  （`request_timeout-0.5s`，至少 3s）执行监控聚合，并把统计内多个子查询用 `tokio::join!`
  并发，墙钟降为最慢单项。
- **storage**：`monitor_repo` 的 `MAX_EXECUTION_TIME(750)` → `8000`（仍 < 9s deadline）。
- **collector-windows**：`file_collector` 的背压丢弃 WARN 改为节流——首条立即、之后每 10 秒
  汇总一次累计计数（`total_dropped`），保留可观测性、杜绝日志爆炸。
- **前端**：`NetworkMonitor` 默认时间窗从 1 天改为 1 小时（实时监控合理默认，可手动扩展到
  7 天）。1h 窗口 network/stats 实测 524ms（24h 为 5.3s）。

## 验证（真实库，控制台模式运行）
- 12 个端点全部 HTTP 200：health/version/system/status/pipeline(status,metrics)/
  risk-events(+stats)/processes/network(events,stats)/dns(events,stats)。
- 耗时：多数 <300ms；processes ~1.1s；network/stats 24h ~5.3s、1h ~0.52s。
- 日志：启动后数 10 秒仅 ~64K（修复前 23 秒 16MB），节流生效。
- 测试：storage 75、collector-windows 53、app-api lib、m5fe 集成 7、network 组件 2 全通过。

## 运行方式（开发）
```
cd backend
USP_CONFIG_PATH="D:/Unified Security Platform/backend/config/default.json" \
  USP_CONSOLE_MODE=1 ./target/debug/usp-service.exe
```
环境需 `USP_API_TOKEN`（系统级已持久化）与 `USP_DATABASE_URL`。前端 Tauri 通过
`get_api_token` 读取同一 `USP_API_TOKEN`，令牌一致（sha256 已核对相同）。

## 已知限制
- `network/stats` 在 24h 窗口仍约 5s：JSON 分组无索引是真实成本，需后续加 JSON 函数索引
  （需迁移审批）或保持短默认窗口。
- 服务日志节流只针对背压丢弃；其余告警仍按事件记录，若后续出现其他高频告警需同样节流。
