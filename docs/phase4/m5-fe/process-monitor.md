# M5-FE-04 进程监控

## 功能
- 进程实例列表：PID、进程名称、InstanceId、父进程 PID、创建/退出时间、运行状态、
  最近事件时间、相关事件数量。
- PID 搜索、进程名称搜索（不区分大小写子串）、≤7 天时窗、运行状态筛选、keyset 分页。
- 进程详情：基础字段 + 创建/退出事件时间线；时间线可跳真实原始事件详情。

## 关键约束（ADR D3）
- **InstanceId 是实例唯一标识**：列表按 `process_instance_id` 聚合，`rowKey=instance_id`。
- **PID 复用不合并**：同一 PID 的不同实例是不同行。
- **退出口径**：`status` 来自后端（`exit_time` 非空 = exited），不以缓存或 PID 推断。
- **命令行不可获取**：`command_line_available` 为 false 或 `completeness` 含 `command_line`
  时显示"命令行不可用"；接口任何情况下都不返回命令行明文，前端不尝试非授权获取。
- 父进程名称 / device_id 后端未返回时显示"不可用"，不伪造。

## 数据来源
- `GET /api/v1/processes`（按 instance_id 聚合 security_event 的 process 事件）
- `GET /api/v1/processes/{instance_id}?start=&end=`（聚合 + timeline）
- 原始事件：`GET /api/v1/events/{id}?event_time=`（复用既有端点）

## 修改文件
- `frontend/src/features/processes/ProcessesPage.tsx`
- `frontend/src/features/processes/RawEventView.tsx`
- `frontend/src/features/processes/query.ts`（PID 解析、查询构造、instance 详情路径、
  命令行可得性、父进程名不伪造、游标推进）
- `frontend/src/features/processes/fixtures.ts`、`query.test.ts`、`ProcessesPage.test.tsx`、
  `ProcessesDetail.test.tsx`

## 测试
- 纯函数：`npx vitest run -c vitest.unit.config.ts src/features/processes` 12 passed / 0.9s
- 组件：`npx vitest run src/features/processes` 19 passed / 7.59s（<15s）
- 覆盖：instance 聚合、PID 复用不合并、命令行不可用、详情时间线、分页、卸载中断。

## 已知限制
- 状态筛选的 URL 构造由纯函数测试覆盖；Select 的 UI 交互未做专门用例。
- 无 M6 跨进程/父子链关联（仅单实例与其自身事件时间线）。
