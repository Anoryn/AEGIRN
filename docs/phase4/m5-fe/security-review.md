# M5-FE 安全审查

## 认证与授权
- 所有新增端点经 `build_router` 的 `authenticate` 中间件，loopback 绑定，Bearer Token 校验。
- RBAC 映射：
  - `/api/v1/risk-events/stats` → `ReadAlerts`
  - `/api/v1/processes`、`/api/v1/processes/{id}` → `ReadProcesses`
  - `/api/v1/network/events|stats` → `ReadNetwork`
  - `/api/v1/dns/events|stats` → `ReadEvents`
- 端到端验证（`endpoints_require_authentication_and_deny_auditor_for_processes`）：
  - 无令牌 → 401；`Auditor` 访问 `/processes`、`/risk-events/stats` → 403。
  - `Auditor` 故意不含 `ReadAlerts`/`ReadProcesses`，边界成立。

## SQL 安全
- 所有用户输入经 `QueryBuilder::push_bind` / `.bind()` 绑定，绝不拼接进 SQL 文本。
- `LIKE` / 子串搜索对 `%`/`_`/`\` 做转义（`escape_like`），域名/IP 过滤有长度与字符集校验。
- 单测 `sql_templates_are_parameterized` 断言 SQL 模板不含未绑定字面量输入。
- 聚合查询有界：`MAX_EXECUTION_TIME(750)`、Top-N `LIMIT 10`、趋势 `LIMIT 168`、分页 1..100。

## 敏感信息
- **命令行**：接口任何情况下不返回明文，仅 `command_line_available: bool`；
  集成测试断言响应序列化后不含命令行内容（`secret-token` 检查）。
- **流量字节**：网络端点不投影 `bytes_sent/bytes_recv`。
- **Token/密码/配置**：错误响应仅 `{code,message}`，细节进日志；前端无 `console` 输出、
  无 token 处理（集中 `services/http.ts`）。
- **DNS 响应**：仅返回真实采集的 `answer_ips`，空数组不解释为无风险。

## 数据真实性
- 未处理告警 `null` + `not_implemented`；CPU/内存/磁盘"未接入"；无固定数字、无 Mock 数据、
  无静态 JSON 冒充 API、无浏览器性能 API 冒充主机资源。

## 只读与最小权限
- 所有新增端点 `GET` 只读；无写操作、无阻断、无删除。
- 不新增数据库迁移/表/索引；只读既有 `security_event`。

## 结论
未发现安全失效。认证、RBAC、参数化查询、敏感字段脱敏、只读约束均满足。
