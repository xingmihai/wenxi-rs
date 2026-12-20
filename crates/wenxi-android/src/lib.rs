//! 文析助手 Android 入口：由 `android-activity` 的 NativeActivity 胶水调用
//! `android_main`，随后启动 eframe/egui 界面。
//!
//! 与桌面版 `wenxi-gui` 共用同一套 Rust 业务代码（解析、搜索、网盘、下载、
//! 局域网互传、播放代理、状态与备份）。

#![cfg(target_os = "android")]

use std::sync::OnceLock;

/// NativeActivity 会在独立线程调用该入口；Activity 重建时可能再次调用。
#[no_mangle]
pub fn android_main(app: winit::platform::android::activity::AndroidApp) {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        android_logger::init_once(
            android_logger::Config::default()
                .with_max_level(log::LevelFilter::Info)
                .with_tag("wenxi"),
        );
        log::info!("wenxi-android starting");
    });

    // 把应用私有目录暴露给共用界面代码：状态与下载都放在应用沙盒内，
    // 无需存储权限，卸载应用时一并清理。
    let data_dir = app
        .internal_data_path()
        .or_else(|| app.external_data_path())
        .unwrap_or_else(|| std::path::PathBuf::from("/data/local/tmp/wenxi"));
    let state_dir = data_dir.join("state");
    let download_dir = app
        .external_data_path()
        .unwrap_or_else(|| data_dir.clone())
        .join("downloads");
    std::env::set_var("WENXI_STATE_DIR", &state_dir);
    std::env::set_var("WENXI_DOWNLOAD_DIR", &download_dir);
    // 手机系统字体（NotoSansCJK）由界面层自动探测；这里给出显式回退。
    if std::path::Path::new("/system/fonts/NotoSansCJK-Regular.ttc").exists() {
        std::env::set_var("WENXI_FONT", "/system/fonts/NotoSansCJK-Regular.ttc");
    }
    let _ = std::fs::create_dir_all(&state_dir);
    let _ = std::fs::create_dir_all(&download_dir);

    let mut options = wenxi_gui::default_options();
    options.android_app = Some(app);
    if let Err(error) = wenxi_gui::run_with_options(options) {
        log::error!("wenxi-android exited with error: {error}");
    }
}
