/** 安全洞察的子视图标识（与 Insights 页签 key 一致）。 */
export type InsightsView = 'activity' | 'apps' | 'network' | 'dns' | 'files' | 'investigation';

/**
 * 跨页面跳转到安全洞察时携带的定位条件。
 * 只描述“打开哪个视图 + 预填哪个筛选值”，不携带业务数据本身。
 */
export interface InsightsContext {
  view: InsightsView;
  /** 进程实例唯一标识：进入关联调查（ProcessesPage 以 PID 检索，无法按实例 ID 定位）。 */
  processInstanceId?: string;
  /** 网络地址：进入网络连接页并按来源方向预填本地 / 远端地址。 */
  ip?: string;
  ipDirection?: 'source' | 'target';
  /** 域名：进入 DNS 查询页并预填查询名。 */
  domain?: string;
}
