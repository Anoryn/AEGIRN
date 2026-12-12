# M5-FE 测试临时资源清理记录

## 本次临时资源清单
| 资源 | 路径/标识 | 说明 |
|---|---|---|
| 独立编译目录 | `backend/target-m5fe/`（928M） | 为避免占用默认 target 而建，验收后删除 |
| 临时诊断探针 | `backend/crates/storage/examples/m5fe_probe.rs` | 打印 SQL 解码错误，定位后删除 |
| 临时构建产物 | `frontend/dist/` | `npm run build` 产物，已被 .gitignore 忽略 |

## 清理范围与结果
- `backend/target-m5fe/`：已 `rm -rf` 删除（`git status` 确认不再出现）。
- `m5fe_probe.rs`：已删除（`cargo test ... --no-run` 重编不引用该文件）。
- `frontend/dist/`：生产构建产物，被 `.gitignore` 的 `frontend/dist/` 忽略，保留为本地构建缓存（不纳入版本库）。
- MySQL fixture：集成测试的 `security_event` 行按 `TEST_SOURCE` + `event_id` 精确删除，
  测试后无残留（清理函数在每个真实 MySQL 用例末尾 `cleanup(&db_url, &ids)`）。

## 验证
- `git status` 无 `target-m5fe`、无 `m5fe_probe.rs`。
- 未创建任何临时数据库/表/迁移；未触碰正式业务数据。
- 无残留进程、无 WAL/ETW Session、无临时服务（本阶段仅只读查询，未启动采集）。

## 保护与保留
- 用户未提交修改 `backend/crates/collector-windows/src/network_collector.rs`
  SHA-256 `8868c9b9e2b2b6ed7c895532ec2ebc7a43a1226eeceffb664601d386d4512c65` 全程未变，未纳入提交。
- 记忆文件 `.workbuddy/memory/2026-12-12.md` SHA-256 `a21e7478…` 未变，未提交。
- 保留全部正式测试源代码（`monitor_repo` 单测、`m5fe_monitoring_api` 集成测试、
  前端 `*.test.ts(x)`）。

## 未能清理 / 说明
- `frontend/dist/` 为本地构建缓存，按 .gitignore 不纳入版本库，保留不构成污染。
