# 临时文件与目录核查

核查时间：2026-12-12 19:14 ~ 19:34（GMT+8）
方法：先按已知路径逐项存在性检查，再按"本轮工作窗口（17:20 之后被修改）"全量扫描，
避免只查清单内路径而漏掉清单外写入。

---

## 1. 已知路径

| 路径 | 状态 | 判定 |
| --- | --- | --- |
| `D:\Unified Security Platform\var\m6-e2e\` | 不存在 | ✅ 已删除（含 config.json、run.log） |
| `%LOCALAPPDATA%\USP\var\m6-e2e\` | 不存在 | ✅ 已删除（含 log/、wal/） |
| `D:\Unified Security Platform\var\` | 存在但为空 | ✅ 无文件 |
| `%LOCALAPPDATA%\USP\var\` | 存在：`log/`、`wal/`、`device.id` | ✅ 正式服务数据，未触碰 |
| `D:\Unified Security Platform\var\test-instances\` | 不存在 | ✅ 本轮启动器产物已清理 |

---

## 2. 按时间窗扫描（17:20 之后被修改的文件）

| 目录树 | 本轮窗口内的写入 |
| --- | --- |
| `D:\Unified Security Platform\var\` | **无** |
| `%LOCALAPPDATA%\USP\` | **无** |

说明：隔离实例的日志/WAL 全部被重定向到 `var\m6-e2e\` 子目录（经 `USP_CONFIG_PATH`
指向的临时配置），因此未污染正式服务的 `log/` 与 `wal/` 目录。

---

## 3. `D:\tmp` 清单（本轮 Write 工具曾在此生成代码片段）

| 文件 | 大小 | 创建时间 | 归属判定 | 处理 |
| --- | --- | --- | --- | --- |
| `new_process_bundle.rs` | 16,672 B | 12-12 18:14:25 | **本轮**（用于分块编辑 `correlation.rs`） | 已删除 |
| `two_phase.rs` | 4,934 B | 12-12 18:22:56 | **本轮**（用于重构仓储查询） | 已删除 |
| `ai-desktop-miniprogram-packages` | 1 B | 10-22 20:25 | 非本轮 | 保留（身份不明） |
| `prof` | 1 B | 12-12 15:49 | 非本轮（早于会话开始） | 保留（身份不明） |
| `latexParser.mjs` | 28,771 B | 12-02 11:19 | 非本轮 | 保留 |
| `wb-ext-debug.log` | 1,266,064 B | 11-23 19:25（末次 12-12 16:29） | 非本轮 | 保留 |

删除前已确认这两个 `.rs` 片段的内容已完整并入
`backend/crates/app-api/src/correlation.rs` 与
`backend/crates/storage/src/repositories/correlation_repo.rs`，
且仓库内无任何引用（非构建输入）。

---

## 4. 数据库文件 / WAL / Segment

- 本轮未创建独立数据库或数据目录；所有测试均连接受环境变量 `USP_DATABASE_URL`
  指向的既有库 `usp`。
- 本轮未写入正式 WAL：隔离实例的 `wal_dir` 被重定向到临时目录并已删除。
- 未生成备份文件、导出文件、安装包。

---

## 5. 构建产物

| 产物 | 说明 | 处理 |
| --- | --- | --- |
| `backend\target\debug\*` | 编译产物（含被覆盖的 `usp-service.exe`） | 保留（属正常构建输出，`target/` 已在 .gitignore） |
| `backend\target\debug\deps\usp_storage-*.exe` | 测试二进制 | 保留 |
| `frontend\node_modules\.vite` 等 | 前端测试缓存 | 保留 |

---

## 6. 结论

- 本轮创建的临时文件与目录：**全部删除**，并有独立复核证据。
- 身份不明的历史文件：**只记录未删除**（§3 后四项）。
- 未触碰正式日志、正式 WAL、正式数据目录。

清理结果同时记录于 `docs/testing/test-artifact-cleanup.md`。
