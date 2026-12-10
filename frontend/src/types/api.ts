export type OverallStatus = 'healthy' | 'degraded' | 'unhealthy';

export interface ModuleHealth {
  name: string;
  status: string;
  message: string | null;
}

export interface HealthResponse {
  status: OverallStatus;
  generated_at: string;
  modules: ModuleHealth[];
  database_ok: boolean;
}

export interface SystemStatusResponse {
  uptime_seconds: number;
  server_time: string;
  database_connected: boolean;
  capture_enabled: boolean;
  network_block_enabled: boolean;
}

export interface VersionResponse {
  product: string;
  version: string;
  build: string;
  schema_version: number;
}
