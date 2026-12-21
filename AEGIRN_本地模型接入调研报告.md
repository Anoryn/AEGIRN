# AEGIRN 本地大模型接入调研报告

> 调研日期：2026-12-21
> 调研范围：`E:\AIModels` 本地模型资产、`D:\AEGIRN` 项目架构、推理运行环境
> 核心结论：**推荐接入 Gemma-4-12B-it（QAT Q4_0）**，以本地 OpenAI 兼容 API 方式，由后端 Rust 服务在隔离层调用；前端"AI 分析研判"占位区承接展示。

---

## 一、执行摘要

本地共发现 **8 个可直接复用的模型资产**（3 个 LLM、2 个检索模型、3 个图像/视频模型），硬件为 **RTX 5070 Ti Laptop 12GB**，Python 侧已具备 `ollama / openai / transformers / torch(CUDA)` 完整工具链。

综合**指令遵循能力、量化质量、显存适配、安全对齐、技术成熟度**五项标准，建议在安全研判场景中接入 **Gemma-4-12B-it-QAT-Q4_0**；明确排除 Uncensored 版本。接入应采用**后端新增独立 crate + 默认关闭的 opt-in 配置 + 强制回环端点 + 数据脱敏**的架构，避免敏感安全事件外发或模型输出直接驱动处置动作。

---

## 二、本地模型资产盘点（`E:\AIModels`）

### 2.1 大语言模型（LLM）

| 模型 | 权重文件 | 大小 | 量化 | 上下文 | 多模态 | 说明 |
|---|---|---|---|---|---|---|
| **Gemma-4-12B-it** | `Gemma-4-12B/gemma-4-12b-it-qat-q4_0.gguf` | 6.5 GB | QAT Q4_0 | 32768 | 是（mmproj 0.16 GB） | Google 官方指令微调模型，量化感知训练，质量损失小 |
| Inkling-2-Mini | `Inkling-2-Mini/Inkling-2-Mini-UD-IQ2_XXS.gguf` | 7.9 GB | IQ2_XXS（2-bit） | 32768 | 是（mmproj 0.6 GB） | 激进 2-bit 量化，体积换质量，社区 unsloth 导出 |
| Inkling-2-Mini-Uncensored | `Inkling-2-Mini-Uncensored/Inkling-2-Mini-Uncensored-AD-IQ2_M.gguf` | 8.07 GB | IQ2_M（2-bit） | 32768 | 是（mmproj 0.6 GB） | 无安全对齐版本，**不建议用于安全软件** |

### 2.2 检索增强资产（RAG 辅助）

| 模型 | 文件 | 大小 | 用途 |
|---|---|---|---|
| bge-m3 | `bge-m3/bge-m3-Q8_0.gguf` | 0.59 GB | 多语言向量化，1024 维，可将历史告警/事件编码为向量 |
| bge-reranker-v2-m3 | `bge-reranker-v2-m3/bge-reranker-v2-m3-Q8_0.gguf` | 0.59 GB | 检索结果重排序，提升上下文相关性 |

### 2.3 非相关资产（本次排除）

`Wan2.2-TI2V-5B`（图生视频）、`Z-Image-Turbo`（图像生成）、`upscale_models`（超分）——均为扩散/视觉生成模型，与文本研判无关。

### 2.4 既有配置线索

`E:\AIModels\models.user.ini.bak` 显示，三个 LLM 此前已按 `ctx-size = 32768` 注册于某 OpenAI 兼容加载器，并显式指定了 `mmproj` 路径。这意味着**加载参数可直接复用**，无需重新探测模型元数据。`cordis.patch.backup.yml` 则表明用户此前通过云端 API（DeepSeek/GLM/Kimi 等）使用 AI 客户端，本地模型尚未被 AEGIRN 使用。

---

## 三、运行环境评估

| 维度 | 现状 | 对接入的影响 |
|---|---|---|
| GPU | RTX 5070 Ti Laptop，**12227 MiB 显存**，当前占用约 738 MiB | 可用约 11.5 GB，足以承载 6.5 GB 权重 + 32K KV Cache |
| Python | 3.11.9；`ollama 0.6.3`、`openai 2.29.0`、`transformers 5.5.4`、`torch 2.6.0+cu124`、`sentence-transformers 5.5.1` | 工具链齐备，Python 侧客户端无需额外安装 |
| `ollama.exe` | **未安装**（PATH 与常见路径均无） | 需补装推理服务端，或改用 llama.cpp server |
| 模型服务端口 | 11434 / 1234 / 8080 / 8000 均无监听 | 当前没有任何本地模型服务在运行 |
| HuggingFace 缓存 | 约 152 MB，仅存模型索引，无完整权重 | 实际权重集中在 `E:\AIModels`，与缓存无冲突 |

**结论**：硬件不是瓶颈；缺口在"推理服务端未部署"，这是实施阶段第一步要解决的事项。

---

## 四、候选模型选型分析

### 4.1 评估标准与打分

| 标准 | Gemma-4-12B-it | Inkling-2-Mini | Inkling-2-Mini-Uncensored |
|---|---|---|---|
| 指令遵循（it 微调） | 优（原生 instruct） | 中 | 中 |
| 量化质量 | 优（QAT 训练感知量化） | 差（2-bit 激进） | 差（2-bit 激进） |
| 显存余量（12GB） | 充足（余约 3–4 GB 给 KV Cache） | 紧张 | 紧张 |
| 安全对齐 | 有（Google 官方对齐） | 有 | **无（明确排除）** |
| 生态与文档成熟度 | 高 | 低（社区模型） | 低 |
| **综合** | **★★★★★ 推荐** | ★★★ 备选 | ★ 不推荐 |

### 4.2 选型结论：Gemma-4-12B-it-QAT-Q4_0

**推荐理由：**

1. **场景匹配**：`it`（instruction-tuned）版本针对指令遵循优化，适合"给出一段告警证据 → 输出结构化研判结论"这类任务，而安全研判高度依赖输出格式的可控性。
2. **量化质量**：QAT（Quantization-Aware Training，量化感知训练）在训练阶段即引入量化误差，相比普通 PTQ 的 Q4_0 显著减少质量损失；另外两个候选使用 2-bit 的 IQ2 系列，在 12GB 显存并非瓶颈的前提下，牺牲质量换取体积并无收益。
3. **显存适配**：6.5 GB 权重 + 32K 上下文的 KV Cache（Gemma 采用 GQA，约 1–2 GB）合计约 8–9 GB，留有安全余量，避免 OOM 和频繁换页导致的延迟抖动。
4. **安全对齐**：安全软件处理的是攻击数据（恶意命令行、可疑路径、外联域名），无对齐模型（Uncensored）存在被诱导产生不当输出的风险，且不符合企业级软件的合规预期。**明确排除该版本。**
5. **可验证性**：Google 官方模型，行为可预期、资料可查，便于建立输出质量基线与回归测试。

**备选方案**：若后续需要更快的首 token 延迟或更低资源占用，可将 Inkling-2-Mini 作为"快速初筛"模型，但需通过提示词工程与人工复核弥补 2-bit 量化带来的质量损失。

**RAG 增强（可选）**：bge-m3 + bge-reranker-v2-m3 可对历史告警库做向量检索，把相似历史案例注入 prompt，提升研判准确度。此项建议作为第二阶段增强，不阻塞首期接入。

---

## 五、AEGIRN 项目接入点分析

### 5.1 现有 AI 能力状态

| 模块 | 现状 | 证据 |
|---|---|---|
| `frontend/src/features/smart/SmartSecurity.tsx` | **唯一明确的接入目标位**："AI 分析历史" Tab 为空占位，标注"服务未接入"，文案写明"当前没有可用的 AI 模型、分析结论或分析历史"（`:45-48`） | 前端已有 UI 容器，缺后端服务 |
| `backend/crates/detection` | 纯阈值规则引擎，10 条规则，置信度为常量，**无模型推理**（`lib.rs:1-11`, `rules.rs:65-135`） | 规则层不宜混入高延迟 I/O |
| `backend/crates/correlation` | 纯关联逻辑，不访问数据库、不缓存状态（`lib.rs:1-12`） | 可作为 LLM 上下文的"证据组装器"复用 |
| `frontend/src/features/threatboard/graph.ts` | 明确原则"不推断、不补全、不伪造关系"（`:10-12`） | 模型输出必须与真实数据严格区分 |

### 5.2 架构约束

- **进程模型**：backend 编译为 Windows 服务 `AegirnService`，以 LocalSystem 常驻，提供回环 HTTP API `127.0.0.1:8787`（`service.rs:3-5,33`）；Tauri 壳仅做 UI，通过 IPC 取令牌后由 WebView 直连后端（`src-tauri/src/lib.rs:50-70`）。
- **API 规范**：app-api 使用 axum，路径→权限映射**默认拒绝**（`routes.rs:48-101`），仅放行 Tauri origin 的 CORS（`:234-251`），统一 10s `TimeoutLayer`（`:205-212`）。
- **配置机制**：config crate 采用 serde + `deny_unknown_fields`（`model.rs:10-12`），`ServerConfig` 已有强制 loopback 校验（`:354`）——**可直接复用该模式约束模型端点**。
- **数据敏感性**：后端持有的事件含进程路径、命令行、网络连接、DNS 查询、文件哈希、用户 SID，属高敏感数据，**禁止前端直连模型服务或在 WebView 暴露密钥**。

### 5.3 最佳接入层判定

**结论：在 backend 新增独立 crate `aegirn-llm`，由 app-api 暴露编排接口，前端 SmartSecurity 承接展示。**

理由：
1. 证据聚合在 storage 层，后端组装上下文最自然；
2. 前端直连会造成敏感事件外泄与密钥暴露；
3. detection/correlation/event-pipeline 均为单一职责且位于采集热路径，LLM 属高延迟异步 I/O，不应污染；
4. 采用"按需分析"而非"逐事件调用"——由 API 拉取证据 → 调本地模型 → 异步返回结论，避免阻塞采集。

---

## 六、推荐接入架构与数据流

```
[ETW 采集] → [归一化/去重] → [规则检测 Detection] → [Alert 事件] → [SQLite storage]
                                                                          │
                                          ┌───────────────────────────────┘
                                          ▼
                              [app-api: POST /api/v1/llm/analyze]
                                          │
                            [aegirn-llm: 证据脱敏 + prompt 组装]
                                          │
                            [本地推理服务 127.0.0.1:11434 / 8080]
                                          │  (Gemma-4-12B-it Q4_0)
                                          ▼
                              [结构化研判结论 → 分析历史]
                                          │
                              [SmartSecurity "AI 研判" Tab 展示]
```

**入模内容**：告警 evidence、`source_event_ids`、关联 bundle、用户画像（environment/focus/notes）——经脱敏裁剪后构造 prompt。
**出模内容**：结构化结论（风险等级、依据、建议动作），写入"分析历史"，并在 `NodeDrawer` / `InvestigationPage` 增加"AI 研判"区块。

---

## 七、实施路线

### 阶段 0：部署推理服务（前置条件）

- **路径 A（推荐）**：安装 Ollama，用 Modelfile 从 GGUF 导入，暴露 `127.0.0.1:11434` 的 OpenAI 兼容端点。
  ```
  FROM E:\AIModels\Gemma-4-12B\gemma-4-12b-it-qat-q4_0.gguf
  PARAMETER num_ctx 32768
  ```
- **路径 B**：使用 llama.cpp `llama-server` 直接加载 GGUF，暴露 `127.0.0.1:8080/v1`，免去安装步骤，但与现有 Python `ollama` SDK 不兼容，需改用 `openai` SDK。
- 两者均须绑定**回环地址**，禁止 `0.0.0.0`。

### 阶段 1：后端接入

- 新增 `backend/crates/llm/`：`Cargo.toml`、`src/lib.rs`（客户端）、`src/model.rs`（配置/错误处理）、`src/prompt.rs`（组装/脱敏）。
- 修改 `backend/Cargo.toml`（members + workspace deps）。
- 修改 `backend/crates/config/src/model.rs`：新增 `LlmConfig`，字段 `enabled`（默认 false）、`endpoint`、`model`、`timeout`；复用 loopback 校验。
- 修改 `backend/crates/app-api/src/`：新增 `llm` 路由模块，`POST /api/v1/llm/analyze`、`GET /api/v1/llm/status`；补权限映射与 `AppState` 注入。
- 修改 `backend/crates/app/src/bootstrap.rs:224-231`：构造并注入客户端。

### 阶段 2：前端展示

- 新增 `frontend/src/services/llm.ts`；修改 `SmartSecurity.tsx:44-49` 接入占位 Tab。
- 更新 `types/api.ts`、`services/queries.ts` / `mutations.ts`；可选扩展 `NodeDrawer.tsx`、`InvestigationPage.tsx`。

### 阶段 3（可选）：RAG 增强

- 引入 bge-m3 向量化 + bge-reranker-v2-m3 重排，从历史告警中检索相似案例注入 prompt。

---

## 八、风险与约束

| 风险 | 约束措施 |
|---|---|
| 敏感事件外发 | `enabled` 默认 false（opt-in）；强制 endpoint 为 loopback，禁止公网地址；初始化时校验失败即禁用 |
| 隐私泄露 | 入模前对文件路径、命令行、用户名/SID、域名、画像 notes 做脱敏裁剪；令牌不写日志、不返回前端 |
| 输出误用 | 模型输出仅作"低置信线索、需人工研判"，**不得直接驱动隔离/阻断等响应动作**，不写入 `evidence_integrity` 证据体系 |
| 服务不可用 | 本地服务缺失或超时时优雅降级，UI 保持"服务未接入"状态，不影响采集主链路 |
| 审计 | 复用 `audit` crate 记录"谁在何时分析哪条告警"；LLM 调用异步任务化 + 超时熔断，避免阻塞后端 10s 超时预算 |
| 合规 | Uncensored 模型禁止接入；模型输出与真实事件在图关系中严格区分（遵循 `graph.ts:10-12` 原则） |

---

## 九、结论与建议

1. **选型**：接入 **Gemma-4-12B-it-QAT-Q4_0**，排除两个 Inkling 版本（一个质量不足、一个无安全对齐）。
2. **架构**：后端新增 `aegirn-llm` crate，采用"按需分析 + 异步返回"，前端 SmartSecurity 占位区承接展示。
3. **前置条件**：需先部署本地推理服务（Ollama 或 llama.cpp server），当前 12GB 显存与 Python 工具链已满足运行要求。
4. **边界**：默认关闭、强制回环、数据脱敏、输出仅供参考——这四条是不可妥协的底线。

如确认采纳，可进入阶段 0 与阶段 1 的实施；建议按"后端服务 → API → 前端"顺序推进，每个模块完成后单独验证并提交 git。
