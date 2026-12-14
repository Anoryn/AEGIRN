fn main() {
    // asInvoker 清单：桌面端是普通用户权限的 UI 壳，不请求 UAC 提权。
    // Tauri v2 的 tauri.conf.json 没有提权级别配置项，可执行文件的提权行为
    // 由嵌入的 Windows 应用清单决定，因此在这里显式固定。
    // 注意：app.manifest 必须保持纯 ASCII（SxS 解析对编码/声明敏感，
    // 带 XML 声明或非 ASCII 注释会导致进程启动报 14001）。
    tauri_build::try_build(
        tauri_build::Attributes::new().windows_attributes(
            tauri_build::WindowsAttributes::new().app_manifest(include_str!("app.manifest")),
        ),
    )
    .expect("failed to run tauri-build");
}
