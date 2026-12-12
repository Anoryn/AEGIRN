# M5-FE-05 网络活动监控

## 功能
- 统计卡（`GET /api/v1/network/stats`）：网络事件总量、协议分布、远程 IP 排名、
  端口分布、网络活动趋势（ECharts 折线）。
- 连接列表（`GET /api/v1/network/events`）：本地 IP/端口、远程 IP/端口、协议、
  连接状态、事件时间、进程 PID、InstanceId。
- 筛选：远程/本地 IP 搜索、端口筛选、TCP/UDP 协议筛选、≤7 天时窗；keyset 分页。
- 详情抽屉 + 跳原始事件详情。

## 数据来源
- 全部来自真实 `NetworkPayload`（`security_event` `event_type='network'`，SQL JSON 投影）。
- 后端不返回 `bytes_sent/bytes_recv`（V1 无真实流量计量语义）。

## 能力边界（必须明示，已实现）
- 仅元数据，不含负载；不展示流量字节数、上传下载速度、虚构地理位置、TLS 内容识别。
- UDP 数据报事件按事件计数，**不解释为完整连接生命周期**。
- IP 地址仅为采集到的地址，**不解释为真实设备或攻击者身份**。

## 修改文件
- `frontend/src/features/network/NetworkMonitor.tsx`
- `frontend/src/features/network/query.ts`、`query.test.ts`、`NetworkMonitor.test.tsx`

## 测试
- 纯函数：`npx vitest run -c vitest.unit.config.ts src/features/network` 7 passed / 0.01s
- 组件：`npx vitest run src/features/network/NetworkMonitor.test.tsx` 2 passed / 9.14s（<15s）
- 覆盖：统计/能力边界/真实字段渲染、after 游标翻页、空数据、错误不冒充空数据。

## 已知限制
- 列表/统计/详情各自独立 AbortController 与 in-flight 防重叠。
- 无 geolocation / TLS / 流量速度（采集能力外的字段一律不展示）。
