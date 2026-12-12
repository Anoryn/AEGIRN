# 阶段 4 / M5-C 第一批检测规则

日期：2026-12-12
实现：`backend/crates/detection/src/rules.rs`；阈值常量：`src/thresholds.rs`
依据：`docs/phase4/m5/data-model-audit.md`、`module-contract.md`

> 通用口径：所有规则只基于**可观测元数据事实**产出线索，不证明恶意、不触发阻断、不代表网络内容检测。
> 时间窗口默认 60 秒（`DetectorConfig.window_secs`，可调）；触发条件统一为"计数 >= 阈值"。
> 缺失必需字段、`completeness` 标记相关字段缺失、`pid=None`、`process_instance_id=None`、`attribution=unmatched/mismatch` 时**跳过该事件**，不得反向推断。
> DNS 域名比较用内部归一化副本（trim、小写、去末尾点），入库原值不变。
> 低置信度规则 `confidence < 0.7`，`reason` 显式标注"低置信度，需人工研判"。

---

## 1. `net.high_conn_rate` — 单进程短时高频连接

- **检测目的**：发现同一进程实例在短时间内连接次数显著高于典型终端峰值的线索。
- **所需字段**：`process_instance_id`、`event_time`、`NetworkPayload.remote_addr`、`remote_port`、`completeness`、`collector.attribution`。
- **触发条件**：同一主体窗口内网络连接事件数 >= 100。
- **时间窗口**：60 秒（默认）。
- **阈值与依据**：100 次 / 60 秒。典型办公终端网络连接峰值 < 50 次/分钟，100 约为峰值 2 倍；**初始默认值，可调**。
- **风险等级 / 置信度**：Medium / 0.65（低置信度，需人工研判）。
- **证据**：`window_secs`、`connection_count`、`threshold`、`sample_remote_addrs`（最多 32 个去重 IP 样本）；`source_event_ids` 为窗口内网络事件。
- **可能误报**：批量下载/P2P/构建任务/代理服务、端口keepalive 重连、NAT 后端集中连接。
- **无法检测**：无 `process_instance_id` 的连接；DoH/加密流量中的真实目标；连接内容与意图；被 collector lane 背压丢弃的事件。

## 2. `net.many_unique_ips` — 单进程短时大量不同目标 IP

- **检测目的**：发现同一进程短时间内接触大量不同远端主机的聚集特征（扫描/枚举线索）。
- **所需字段**：同上，核心为归一化后的 `remote_addr`。
- **触发条件**：窗口内不同远端 IP 数 >= 50（按 SHA256 前 64 位去重，碰撞可忽略）。
- **时间窗口**：60 秒。
- **阈值与依据**：50 个 / 60 秒。常规应用同分钟接触的不同主机通常 < 20，50 表示明显偏离；**初始默认值，可调**。
- **风险等级 / 置信度**：Low / 0.60（低置信度，需人工研判）。
- **证据**：`unique_ip_count`、`threshold`、`sample_remote_addrs`；`source_event_ids` 为窗口内网络事件。
- **可能误报**：DNS 轮询/CDN 多 IP、爬虫/同步工具、安全扫描器授权测试、服务发现。
- **无法检测**：IP 本身的恶意性（无情报输入）；未归因进程；加密 DNS 隐藏的域名；内容层扫描载荷。

## 3. `dns.many_unique_domains` — 单进程短时查询大量不同域名

- **检测目的**：发现同一进程短时间查询大量不同域名的枚举线索。
- **所需字段**：`process_instance_id`、`event_time`、`DnsPayload.query_name`、`completeness`、`collector.attribution`。
- **触发条件**：窗口内不同（归一化）域名数 >= 80。
- **时间窗口**：60 秒。
- **阈值与依据**：80 个 / 60 秒。正常浏览/应用同分钟查询域名通常 < 40，80 约为 2 倍；**初始默认值，可调**。
- **风险等级 / 置信度**：Low / 0.62（低置信度，需人工研判）。
- **证据**：`unique_domain_count`、`threshold`、`sample_domains`；`source_event_ids` 为窗口内 DNS 事件。
- **可能误报**：浏览器预取、广告/遥测域名、安全产品批量解析、CDN/邮件网关。
- **无法检测**：域名恶意性（无情报/分类基线）；DoH/DoT 查询（不在本 DNS 事件中）；高熵 DGA 的权威判定；未归因查询。

## 4. `dns.high_failure_ratio` — DNS 查询失败率异常升高

- **检测目的**：发现同一进程 DNS 失败占比异常的线索；**失败本身不单独定罪**。
- **所需字段**：`query_name`、`query_status`、`completeness`、`collector.attribution`、`event_time`。
- **触发条件**：窗口内 DNS 查询总数 >= 20（最小样本数），且 `query_status == "failure"` 的占比 >= 0.6。
- **时间窗口**：60 秒。
- **阈值与依据**：最小样本 20：小样本下 1~2 次失败即可造成高占比，统计不稳；失败率 0.6：明显偏离常见成功为主的查询分布；**初始默认值，可调**。
  - 仅 `failure` 计入失败；`timeout` 可能是配对超时产物，`no_records` 合并 NXDOMAIN/无记录/状态 0 空应答，两者**只写入证据、不计入失败**。
- **风险等级 / 置信度**：Low / 0.55（低置信度，需人工研判）。
- **证据**：`total_queries`、`failure_count`、`no_records_count`、`timeout_count`、`failure_ratio`、`ratio_threshold`、`min_samples`。
- **可能误报**：DNS 服务器临时故障、断网重连、访问不存在域名、adblock/策略拦截、配对超时噪声。
- **无法检测**：NXDOMAIN 细分（需 `collector.status_code`，本规则不据此定罪）；DNS 服务真实健康度；加密 DNS 失败；恶意意图。

## 5. `dns.high_query_rate` — 单进程异常高频 DNS 查询

- **检测目的**：发现同一进程 DNS 查询次数显著偏高的线索。
- **所需字段**：`query_name`、`event_time`、`completeness`、`collector.attribution`。
- **触发条件**：窗口内 DNS 查询事件数 >= 120。
- **时间窗口**：60 秒。
- **阈值与依据**：120 次 / 60 秒。常见终端每分钟 DNS 查询 < 60（浏览器+后台服务），120 约为 2 倍；**初始默认值，可调**。
- **风险等级 / 置信度**：Low / 0.64（低置信度，需人工研判）。
- **证据**：`query_count`、`threshold`、`sample_domains`。
- **可能误报**：浏览器批量预取、软件更新、缓存失效后的重解析、DNS 探针。
- **无法检测**：DoH/DoT 查询与本地缓存命中（不产生事件）；查询内容为恶意与否；未归因查询。

## 6. `dns.query_then_connect` — DNS 应答 IP 与连接目标可关联

- **检测目的**：把 DNS 应答地址与随后连接的目标 IP 做事实关联，产出低置信度线索。
- **所需字段**：DNS `answer_ips` 与 `event_time`；网络 `remote_addr` 与 `event_time`；两者必须有**同一** `process_instance_id` 且归因成功。
- **触发条件**：DNS 查询应答 IP（前 2 个）哈希等于窗口内网络连接目标 IP 哈希，且连接时间在查询之后、滞后 <= 30 秒。
- **时间窗口**：60 秒（关联滞后窗口 30 秒）。
- **阈值与依据**：滞后 30 秒。正常解析后连接多在数秒内完成，30 秒覆盖重试/排队，过长则噪声大；**初始默认值，可调**。
- **风险等级 / 置信度**：Low / 0.58（低置信度，需人工研判）。
- **证据**：`domain`、`answer_ip`、`lag_seconds`、`max_lag_seconds`、`query_event_id`、`connect_event_id`；`source_event_ids` 含 DNS 与网络两条事件。
- **可能误报**：任何正常"解析后连接"（绝大多数互联网访问都符合）、CDN/负载均衡共享 IP、公共 DNS 缓存。
- **无法检测**：DoH/加密 DNS 无应答事件；仅 2 个应答地址之外的关联；跨进程关联（键要求同一实例）；IP 是否为恶意。
- **强制口径**：命中仅说明"解析结果被使用"，**不得**据此认定恶意或作为阻断依据。

## 7. `net.suspicious_combo` — 单进程异常连接行为组合

- **检测目的**：用多条弱信号共振降低单点误报，给出中等风险线索。
- **所需字段**：`process_instance_id`、`event_time`、`remote_addr`、`remote_port`、`completeness`、`collector.attribution`。
- **触发条件**：窗口内同时满足以下至少 2 项：
  1. 连接数 >= 80（主规则阈值 100 的 80%）；
  2. 不同远端 IP 数 >= 40（主规则阈值 50 的 80%）；
  3. 不同远端端口数 >= 20。
- **时间窗口**：60 秒。
- **阈值与依据**：80% 系数用于在"已要求多信号共振"时适度提高召回；端口多样性 20（普通客户端同分钟接触端口通常 < 10）；最少 2 项（单点信号误报率高）；**初始默认值，可调**。
- **风险等级 / 置信度**：Medium / 0.72（仍标注需人工研判）。
- **证据**：`connection_count`、`unique_ip_count`、`unique_port_count`、三项信号阈值、`signals_met`、`signals_required`。
- **可能误报**：服务发现、批量 API 调用、开发/测试扫描、CDN 多端口探测；合法自动化任务。
- **无法检测**：无进程归因的事件；被拆到多个进程实例的行为；端口/IP 恶意性；连接内容与数据外传事实。

---

## 全局误报治理与红线

1. **不以单点定罪**：IP、域名、失败、频次任一单独信号只作线索；组合规则也只到"需研判"。
2. **缺失即跳过**：`completeness` 非空（相关字段）、`pid=None`、归因失败一律跳过或降置信度，绝不推断为恶意。
3. **DoH 不可见不是异常**：没有 DNS 事件不代表没有 DNS 查询，不产生任何"缺失型"告警。
4. **非内容检测**：网络载荷仅元数据；规则不检查 HTTP URL、TLS SNI、正文或文件哈希，文档中不得表述为完整内容检测。
5. **无处置动作**：引擎只读、不阻断、不写库；命中通过 `UnifiedEvent::Alert` 走既有流水线，由上层决定是否告警。
6. **版本可追踪**：每条规则 `RuleMeta.version = "1.0.0"`，命中写入 `RiskEventPayload.rule_version` 并参与 `dedup_key`，规则升级不会吞掉旧版本命中。
