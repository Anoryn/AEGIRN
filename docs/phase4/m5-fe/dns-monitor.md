# M5-FE-06 DNS 查询监控

## 功能
- 统计卡（`GET /api/v1/dns/stats`）：总量、查询类型分布、查询状态分布、高频域名、
  域名查询趋势（ECharts 折线）。
- 查询列表（`GET /api/v1/dns/events`）：查询时间、域名、查询类型、查询状态、
  响应结果（`answer_ips`，仅真实采集）、关联 PID、查询延迟（`duration_ms`，真实）、InstanceId。
- 筛选：域名搜索（等值/后缀）、查询类型、查询状态、≤7 天时窗；keyset 分页。
- 详情抽屉 + 跳原始事件详情。

## 数据来源与四态
- 全部来自真实 `DnsPayload`（`security_event` `event_type='dns'`）。
- `query_status` 四态严格透传：`success` / `no_records` / `failure` / `timeout`。
  - **timeout 不得显示为 NXDOMAIN**（超时≠域名不存在）。
  - **no_records 不得显示为解析成功**。
- `has_response = answer_ips 非空`；空数组显示"未采集到应答"，**不解释为空串=无风险**。
- 不伪造 DNS 响应 IP。

## 能力边界（已明示）
- 仅采集可见的明文 DNS 查询；**DoH/DoT 等加密查询对 V1 不可见**，界面不展示也不推断。

## 修改文件
- `frontend/src/features/dns/DnsMonitor.tsx`
- `frontend/src/features/dns/query.ts`、`query.test.ts`、`DnsMonitor.test.tsx`

## 测试
- 纯函数：`npx vitest run -c vitest.unit.config.ts src/features/dns` 8 passed / 0.01s
- 组件：`npx vitest run src/features/dns/DnsMonitor.test.tsx` 2 passed / 6.41s（<15s）
- 覆盖：四态渲染、真实应答、空应答=未采集、能力边界、after 游标、空/错误态。

## 已知限制
- 关联进程名称后端未返回时标注"不可用"。
- 无 DoH/DoT 解密（超出 V1 范围）。
