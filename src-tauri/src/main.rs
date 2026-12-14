#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // 桌面端以当前登录用户的普通权限运行，不请求 UAC 提权。
    // ETW 内核采集由 Windows 服务 `AegirnService`（LocalSystem）承担，
    // 通过 127.0.0.1:8787 向前端提供数据；提权与否不影响 UI 启动。
    aegirn_desktop::run();
}
