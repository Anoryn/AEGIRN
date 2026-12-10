use tauri::Manager;

/// 由 Tauri Shell 向前端提供核心服务令牌。
///
/// 安全说明：此处从进程环境读取。生产版本将由安装程序把 DPAPI 保护的令牌文件
/// 解密后注入，且仅在桌面进程内可见，不写入前端代码或本地存储。
#[tauri::command]
fn get_api_token() -> Result<String, String> {
    std::env::var("USP_API_TOKEN").map_err(|_| "USP_API_TOKEN is not configured".to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_api_token])
        .setup(|app| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title("Unified Security Platform");
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running USP desktop console");
}
