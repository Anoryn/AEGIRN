# USP 审计后第一阶段整改

2026-12-12（北京时间）。本阶段部分完成。已核实正式部署风险并形成切换方案，R01、R02 已修改源码并通过隔离验证，R03 已加强故障报告，完整关停策略待批。正式服务仍运行原版本。

基线为 `main` 的 `3bd24babedb403ec809518b120fdc571fab2bbeb`。已复核 [项目审计](PROJECT_AUDIT.md)、[M6 测试](phase4/m6/final-acceptance/testing-report.md)、[运行环境](phase4/m6/final-acceptance/environment-audit.md) 和 [M9 部署](phase2-m9-deployment.md)。`PROJECT.md` 尚未建立。开工前已有的网络采集器修改、用户备份、记忆、审计报告和扫描 CSV 均已保留。部署与 WAL 由子代理并行核查，主代理复查代码、集成并验收。

## P0/P1 核实清单

| 编号 | 证据、影响与触发条件 | 状态与依赖 |
|---|---|---|
| S01 / P0 | SCM 和 Windows AccessCheck 证实普通交互令牌对特权 EXE 和关键配置有修改权限，影响后续服务加载 | 现场确认。部署和标准用户复验等待维护窗口与回滚批准 |
| R01 / P0 | `monitoring.rs:151–210` 并行启动实时管道与重放。历史批未完成而实时批先确认时，原实现可能跨过未提交前缀 | 已修复已知跨缺口路径。依赖 WAL 管理器和批写 sink，全链并发验证待隔离 MySQL |
| R02 / P0 | `dead_letter.rs` 原文件 flush 与同步 Ack 的耐久性不同，断电可能使已经确认的隔离记录缺失 | 已加同步和失败回归。依赖文件系统和实际服务权限，断电验证待做 |
| R03 / P0 | `persistence.rs:542–639,698` 在 DB 重试堵塞或 WAL 不可用时若耗尽关停期限，内存 lane 和批次仍可能遗失 | 已报告已知未落盘批次并等待可取消任务退出。改变正式关停处理策略待批 |
| R04 / P1 | `wal/recovery.rs:55–150` 扫描在内存累积记录，忽略单个枚举错误，跨段验证不足。积压和异常文件会影响恢复 | 源码确认，既有截断与 CRC 测试通过。跨段校验和流式恢复在后续范围 |
| R05 / P1 | `collector-core/src/instance.rs:301` 先删除 live PID 再匹配创建时间。PID 复用和迟到退出可能清掉新实例 | 静态风险。本轮保留用户采集器改动，后续需乱序样本 |
| R06 / P1 | `collector-windows/src/network_collector.rs:156` 超时可分离 dispatcher，ETW 停止 join 缺少独立期限 | 静态风险。依赖独立 ETW 会话和停止验证 |
| R08 / P1 | `app/src/monitoring.rs:121–169` 现有接线未见 DetectionContext，API 暴露规则目录。连续采集场景依赖实际检测接线 | 源码确认，部署版本和回放生成告警待核对 |
| R09 / P1 | M6 记录 11 条，项目审计库查询发现 12 条缺少源事件的告警引用，调查证据不完整 | 采用既有只读证据，本阶段未重查。追溯依赖保留和采集记录 |
| S02 / P1 | `bootstrap.rs:89–106,140–146` 机器环境令牌与固定管理员角色，影响本机身份隔离 | 保留既有证据，待独立凭据与权限设计 |
| S03 / P1 | ProgramData 的 WAL 与日志 ACL 允许普通用户读取，影响事件隐私 | 现行目录与历史 ACL 已核对。读取角色变更需明确授权 |
| DB-01 / P1 | `batch_writer.rs:35,224` 批上限 10,000 行可超过 MySQL 绑定上限，极端配置可能堵塞 WAL | 静态风险，默认批量有余量。调整需参数和包大小验证 |
| DB-02 / P1 | `app-common/src/error.rs:61` 和 persistence 提交重试缺少细分，持续错误可阻塞 lane | 静态风险，依赖错误分类与隔离库故障验收 |
| DB-03 / P1 | `batch_writer.rs:224` 以剩余行计重复，`INSERT IGNORE` 某些 warning 可能被当作成功 | 静态风险，依赖严格模式与真实库核查 |
| DB-04 / P1 | 上轮 MySQL 只读核查发现运行账号有 DDL/DELETE 权限，机器环境设置数据库 URL | 历史验证。运行与部署授权分离待设计 |
| DB-05 / P1 | 审计历史宽窗 JSON 查询耗时约 18–21 秒，共享池可能争用 | 历史实测。依赖读写负载、锁等待和执行计划复验 |
| T01 / P1 | M6 曾因测试超时遗留测试行，导致告警统计偏差 | 历史实测。真实库测试需独立实例或已确认专用测试库 |


## LocalSystem 服务部署隔离（S01 / P0）

2026-12-12 约 20:05（北京时间）只读复核。SCM 注册为 LocalSystem、自动启动，服务正在运行，PID 7632 于 17:15:09 启动，监听 `127.0.0.1:8787`。注册路径为 `D:\Unified Security Platform\backend\target\debug\usp-service.exe`，带正确引号。磁盘文件 15,785,472 B，签名状态为 NotSigned，SHA-256 为 `758E7B6A10829F4EA9E639DC45476101A18BC248F9827B73F8CCF5CCDF5AD625`。它与 `backend/target/debug/deps/usp_service.exe` 为同一 NTFS 文件的两个硬链接。M6 记录同一注册路径曾被普通开发构建更新而正式 PID 未退出，运行镜像和下一次启动的磁盘镜像可能不同。该哈希是现场基线，不能证明回滚包可信。服务 DACL 当前仅向普通交互和服务登录主体授予查询类权限。当前 SCM 恢复查询返回 reset=0 且动作未列出，与安装脚本声明的三次重启有差异，切换前须再次核对。 [安装脚本](../scripts/install-service.ps1#L9) · [M6 镜像差异](phase4/m6/final-acceptance/environment-audit.md#L24) · [M9 部署记录](phase2-m9-deployment.md)

`D:\`、仓库根、`backend`、`target` 和 `debug` 的 ACL 给 Authenticated Users Modify。机器级 `USP_CONFIG_PATH` 指向也继承 Modify 的 `backend/config/default.json`，配置引用相对 WAL 和日志子路径。当前读取到的 data_root 为空且机器级 USP_DATA_DIR 未设置，源码按服务模式解析到 ProgramData，实际存在 `C:\ProgramData\Unified Security Platform\var\wal`、`var\log` 和设备 ID。安装、卸载及环境配置脚本同样位于可写仓库。现有安装脚本会停止并删除已有服务，创建成功后再设自动启动，缺少阶段性回滚，匿名端点 401 只能证明 HTTP 已响应。卸载脚本按固定延时删除服务，无法证明此前优雅停机完成。服务 debug 根仅见 EXE 与 PDB，未见并列 DLL。权限限制令进程模块列表不可核实，后续应以发布清单和管理员读取的实际加载记录检查全部 DLL、依赖、配置、维护脚本、更新器与插件路径。源码中的插件运行时目前是骨架，未发现服务更新器注册。 [配置加载](../backend/crates/config/src/loader.rs#L8) · [数据根解析](../backend/crates/config/src/paths.rs#L38) · [配置脚本](../scripts/configure-service-env.ps1#L24) · [卸载脚本](../scripts/uninstall-service.ps1)

使用实际中完整性进程令牌调用 Windows AccessCheck。该令牌的 Authenticated Users 和 Users 组已启用。内核访问检查对正式 EXE 和配置的 WRITE_DATA、APPEND_DATA、DELETE 均返回允许，对 debug 及各 D 盘父目录的 ADD_FILE 返回允许。Program Files 和现有 ProgramData 数据父目录的新增、删除及改 ACL 请求返回拒绝。EXE 本体 DELETE 权限与父目录 ADD_FILE 是路径替换和重命名风险的有效权限证据。打开现役 EXE 请求写权限的工具调用被自动审批拒绝且未执行。本轮未操作正式文件，运行中的文件共享模式和新部署中的普通用户实操仍待验收。触发条件为不可信本机主体取得相关文件修改能力且 LocalSystem 随后加载受影响的发布产物或关键配置。

### 部署方案与批准边界

1. 在获批窗口前准备版本化发布目录候选，例如 `%ProgramFiles%\Unified Security Platform\releases\<version>`。由可信打包流程生成签名发布产物及 SHA-256 清单，核对来源、签名、哈希、文件 ID、父路径和重解析点。SYSTEM 和管理员可维护发布目录及关键配置，普通用户只有必要读权限且无维护权限。关键配置使用受保护绝对路径，当前 ProgramData 数据根和 MySQL 实例纳入发布前后比对。安装媒体与维护脚本从可信发布渠道执行。
2. 预演升级、修复、卸载和服务恢复。以已存在且不属于 Administrators 的标准账户，在与真实发布 ACL 一致、无正式数据的隔离副本上验证 EXE、DLL、配置、安装/更新脚本及父级目录的写入、替换、重命名和删除均被拒绝。管理员维护正例须通过。核查版本目录的所有者及继承规则。服务恢复后仍应使用签名清单中的同一路径，卸载应确认服务退出并保留运行数据。
3. 取得部署布局、停机窗口和回滚方案批准后，再捕获 SCM 配置、服务 DACL、恢复设置、监听端口、状态基线和 WAL 指标。优雅停止并等到 SCM 确认已结束，使用现有服务注册向经过验证的目录切换，避免用删除重建覆盖恢复设置。保留 LocalSystem 身份与原运行数据位置。新服务启动后核对签名哈希、PID、侦听范围、认证前后返回码、桌面主要页面、MySQL 健康、WAL 重放与确认水位及 SCM 恢复行为。环境变量和发布切换需在预演验证传播时机。发现 WAL 恢复异常即停止切换验证，保全现有文件并报告。
4. 回滚目标为经过相同签名、ACL 和安全检查的上一可用版本，事前核对 WAL/配置兼容性、服务恢复选项与数据库结构一致性。若不存在可信兼容回滚包，批准前先解决回滚阻断。后续每次安装、升级、修复都应重新检查父目录、文件可写性、全量发布清单、普通账户的拒绝项及管理员维护正例。正式切换与替换均待明确批准。

## 构建缓存治理候选

按审计快照复核两套默认 Cargo 目标 `backend/target`、`src-tauri/target` 以及嵌套的 `backend/target/m8-verification`。前端仓库有一套 `node_modules`、一个 `dist` 和依赖内 `.vite` 缓存。初始两次进程清单未发现 Cargo、rustc、Tauri 构建或 USP 测试进程，存在正式 USP 服务。当前账户无法完整枚举其他身份的文件句柄，因此正式清理前需管理员重新查验目录使用和文件身份，当前快照过程并未授权清理。脚本 `install-service.ps1` 和 `isolated-instance.ps1` 都直接引用默认 debug 产物。WAL 修复及正式服务部署隔离是提交清理批准的前置条件。 [空间快照](audit-evidence/disk-directories.csv) · [隔离启动器](../scripts/isolated-instance.ps1#L67)

| 路径 | 逻辑大小 / 目录内 NTFS 分配量（十进制 GB） | 判定、风险及恢复 |
|---|---:|---|
| `backend/target/m8-verification/debug` | 2.018 / 1.715 | 仅构建子树为首批候选。先检查其他硬链接、脚本、活跃句柄，保留同层 M8 配置、指标和 WAL/日志证据。需要时按 M8 工具链、锁文件和原构建参数重建 |
| `backend/target/debug/incremental` | 22.860 / 18.488 | 其中仅在本子树持有链接的审计上限为 18.164 GB。保留活跃 profile 热缓存，按具体过期 fingerprint 立清单，重建成本为较长下次编译 |
| `backend/target/debug/deps` | 16.918 / 16.926 | 含正式 EXE 另一硬链接以及可复用依赖。候选限完成部署脱钩后证实过期的测试二进制/调试符号。依赖用锁文件与统一目录重建，正式硬链接组保持保护 |
| `backend/target/release` | 0.944 / 0.890 | 核实发布符号和回滚依赖后才筛选缓存。通过锁定工具链和发布清单重建 |
| `src-tauri/target` | 3.807 / 2.937 | 保留常用 profile，核实安装包与签名产物归属。批准的过期缓存由桌面构建重新生成 |
| `frontend/node_modules/.vite` | 0.131 / 0.131 | 构建/开发进程均退出时的可再生预打包缓存，恢复方式为原命令自动再生成 |
| `frontend/dist` | 0.0023 / 0.0023 | 桌面构建输入，活动构建期间保留。获批且无引用时可由锁定 npm 构建重建 |
| `backend/target/backup`、`staging-m9`、`m3-probe` | 0.0321 / 0.0321 | 备份、发布包与探针证据，保留并核查归属 |

分配量为目录内去重，跨目录有链接时不得直接相加估算。正式清理前记录逻辑和实际分配、文件 ID 与外部硬链接、部署/回滚清单、正在使用的句柄和构建进程。批准后以逐目录清单实施，逐批比较实际 NTFS 分配、构建恢复与服务健康。正式程序、用户文件、数据、历史发布与用途未决文件列入保护清单。本任务实际释放 0 B。

## WAL 调用链、改动与故障验证

生产路径以既有 EveryRecord 配置写入。目录独占锁保护打开和恢复，批量 append 在锁内分配单调 sequence、检查配额、必要时轮转并刷盘。写入或同步失败会阻断后续写入以保留恢复机会。SQLx 提交批事务后，调用方进入 Ack，Ack 记录同步成功后更新确认水位。回收仅处理最大 sequence 已确认且非当前段的 Segment。恢复扫描校验格式和 CRC，尾部截断测试与非尾部损坏保全测试均通过。跨段缺失、伪造或重复仍属于 R04。当前修改保留 WAL 记录格式、sequence 分配和正常 flush 配置。 [WAL 管理器](../backend/crates/storage/src/wal/manager.rs#L215) · [恢复扫描](../backend/crates/storage/src/wal/recovery.rs#L55) · [批写](../backend/crates/storage/src/batch_writer.rs#L184)

- **R01。** 实时批只标记自身提交区间，较早缺口不随实时批末序号确认。恢复任务按快照顺序逐批提交。实时和重放仍可并行，前缀只越过已经标记的条目。确定性测试先确认较晚两条，保持水位为零，验证回收为零，关闭重开仍按顺序得到三条，填补缺口后二次重开无待恢复事件。MySQL 已提交、Ack 尚未持久化时，依赖现有 `(event_id,event_time)` 复合主键吸收重放重复，数据库实测及非重复 warning 另待核对。 [批次确认](../backend/crates/storage/src/wal/manager.rs#L453) · [实时提交](../backend/crates/storage/src/wal/wal_sink.rs#L405) · [重放](../backend/crates/storage/src/wal/wal_sink.rs#L207)
- **R02。** 原实现可先同步 Ack，再因掉电失去死信页缓存。现在 append 在记录、死信目录和父目录均完成同步后才返回，错误会上送，批次保留重放机会。Windows 实际同步测试及写后同步报错注入各通过一项。重试可能留下重复隔离记录，按原事件 ID 和 WAL sequence 调查。真实断电、轮转边界和正式服务身份下的耐久验收待做。 [死信写入](../backend/crates/storage/src/dead_letter.rs#L38)
- **R03。** 已知 stage 最终失败时返回不完整排空错误，超时取消后等待调度任务退出。确定性测试注入持续 stage 失败，验证错误、未入 WAL 批次计数、无 DB commit 和调度退出。持久 DB 故障仍可能堵塞后续 stage，Tokio 已运行的阻塞 IO 仍需最终结果验证。建议获批后停止接收新事件，把尚可写入的队列优先 stage 到 WAL，延后失败批的 DB 提交，维持无提交无 Ack，并记录未持久化和状态不确定的事件数。如果 WAL 本身不可写，应由批准的期限及故障处置决定等待或退出。此项需隔离复验数据库长时故障、WAL 空间耗尽、在途 stage 和强制停止。 [关闭路径](../backend/crates/event-pipeline/src/persistence.rs#L698) · [故障注入](../backend/crates/event-pipeline/src/persistence.rs#L1264)

## 编译、15 秒记录与测试资源

| 命令或批次 | 显式时限 | 实测与结果 |
|---|---:|---|
| 首次 `cargo test -p usp-event-pipeline --lib … --exact` | 缺失 | 25.037 秒，超限且过滤器匹配 0 项。计为不合规 |
| R02 首轮定向编译及测试 | 14.5 秒 | 编译阶段超时，已终止。相同时限复跑通过 2 项 |
| 单独预编译 `cargo build --tests` | 未设置 | Pipeline 9.28 秒、Storage 37.07 秒。仅生成测试二进制。按含编译的测试准备口径，Storage 批不满足 15 秒 |
| Pipeline `cargo check --tests` | 13 秒 | 13.031 秒返回终止结果，未完成 |
| 热构建 `cargo test --offline --lib --no-run` | 每个包 13.5 秒 | Pipeline 0.906 秒、Storage 1.016 秒，均成功 |
| Pipeline `persistence::tests::` | 13 秒 | 10 项通过，0.188 秒 |
| Storage `wal::manager::tests::` | 13 秒 | 13 项通过，0.844 秒 |
| Storage `wal::recovery::tests::` | 13 秒 | 7 项通过，0.109 秒 |
| Storage `dead_letter::tests::` | 13 秒 | 2 项通过，0.016 秒 |
| `m4_batch_crash_recovery` | 13 秒 | 4 项通过，0.110 秒。使用隔离 WAL 与进程内重开 |

最后五个测试批次共 36 项通过。每批在已编译二进制上使用独立临时目录，运行环境屏蔽 USP 数据库 URL，进程退出后确认目录为空且已移除。未连接正式 MySQL，也未启用真实 MySQL 写入专项。未找到已确认的隔离 MySQL 测试目标。继续使用 MySQL 8.4 与 SQLx。正式 WAL 文件未作为测试输入，未发现生产丢失证据。

本轮独立编译输出为 `D:/USP-phase1-test-target`，清理前 3,847 文件、逻辑大小 1,787,055,464 B。自动审批拒绝了对此目录的递归删除，返回 blocked by policy，因此目录待清理。仓库内缓存实际释放 0 B。已核对无相关 Cargo、rustc 或回归进程残留，正式服务仍为 PID 7632，服务二进制与用户网络采集器 SHA-256 均与复核基线一致。

## Git 提交与待批事项

| 改动 | Commit | Message |
|---|---|---|
| R02 | `1abf3900fc5a131aff85d0f0b78b7e26cd9aebf0` | `fix(storage): durably sync dead-letter records` |
| R01 | `e31ca9dc7d112b1b5de456985bf045ade8a2be4c` | `fix(storage): preserve WAL gaps during live batch acknowledgements` |
| R03 | `1d39e3ee2873778cb344ec87bfa64eee68dc965c` | `fix(pipeline): report incomplete WAL drain on shutdown` |

三个代码提交均保留本地。正式服务停机、受保护部署路径、签名来源、可信回滚包，以及 R03 的排空优先级与不可落盘时的去留，需要明确批准。先在隔离环境验收签名包、标准账户权限和真实 MySQL/WAL 故障，再批准正式切换。缓存清理安排在 WAL 修复及服务脱钩完成后，审批使用更新后的候选清单。
