//! 文析助手 Rust 桌面界面（egui）。
//!
//! 这是 Flutter UI 的 Rust 重写起点：解析、公开搜索、统一下载、播放代理、
//! 设备互联与设置。网盘账号浏览通过 `wenxi-providers` 注册表接入。

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

use eframe::egui;
use serde_json::Value;

use wenxi_core::appearance::{AppPalette, GlassStyle};
use wenxi_core::links::LinkParser;
use wenxi_core::models::{BrowseSession, CloudFile, CloudPlatform, Credential, DownloadSpec, ParsedLink};
use wenxi_core::settings::AppSettings;
use wenxi_core::json::JsonExt;
use wenxi_lan::{LanConfig, LanService};
use wenxi_search::{HttpResourceSearchApi, ResourceSearchHit};
use wenxi_transfer::download::{DownloadEvent, DownloadManager};
use wenxi_core::downloads::DownloadStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Parse,
    Search,
    Clouds,
    Transfer,
    Play,
    Lan,
    Settings,
}

enum AppMessage {
    SearchDone(Result<(Vec<ResourceSearchHit>, String), String>),
    Tasks(Vec<wenxi_core::downloads::DownloadTask>),
    Status(String),
    LanStarted(Result<(u16, String), String>),
    LanPeers(Vec<String>),
    CloudFiles(Result<(BrowseSession, Vec<CloudFile>), String>),
    CloudStatus(String),
}

struct WenxiApp {
    tab: Tab,
    runtime: tokio::runtime::Runtime,
    tx: Sender<AppMessage>,
    rx: Receiver<AppMessage>,

    // Parse tab
    parse_input: String,
    parsed_links: Vec<ParsedLink>,

    // Search tab
    search_keyword: String,
    search_results: Vec<ResourceSearchHit>,
    search_status: String,

    // Transfer tab
    manager: DownloadManager,
    tasks: Vec<wenxi_core::downloads::DownloadTask>,
    download_url: String,
    download_name: String,
    download_dir: String,

    // Play tab
    proxy: wenxi_playback::StreamProxy,
    proxy_input: String,
    proxy_output: String,

    // LAN tab
    lan: Option<LanService>,
    lan_status: String,
    lan_port: u16,
    lan_code: String,
    lan_peers: Vec<String>,
    lan_share_path: String,

    // Clouds tab
    repo: std::sync::Arc<wenxi_app::CloudRepository>,
    vault: std::sync::Arc<wenxi_app::Vault>,
    cloud_platform: CloudPlatform,
    cloud_cookie: String,
    cloud_link_input: String,
    cloud_files: Vec<CloudFile>,
    cloud_session: Option<BrowseSession>,
    cloud_status: String,

    // Settings
    settings: AppSettings,
    status: String,
}

impl WenxiApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_cjk_font(&cc.egui_ctx);
        // 手机屏幕按点计通常只有 400 点左右宽，桌面布局按 980 点设计；
        // 在 Android 上整体缩放，让各标签页在一屏内可用。
        if cfg!(target_os = "android") {
            cc.egui_ctx.set_zoom_factor(0.70);
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (tx, rx) = channel();
        let download_dir = default_download_dir();
        let settings = load_settings();
        let manager = DownloadManager::new(&download_dir, settings.clone());
        let proxy = wenxi_playback::StreamProxy::new();
        let state_dir = default_state_dir();
        let store = std::sync::Arc::new(
            wenxi_app::StateStore::open(&state_dir).unwrap_or_else(|_| {
                wenxi_app::StateStore::memory(wenxi_app::state_store::default_state())
            }),
        );
        let vault = std::sync::Arc::new(wenxi_app::Vault::with_store(store));
        let repo = std::sync::Arc::new(wenxi_app::CloudRepository::new(
            wenxi_providers::default_connectors(&wenxi_http::JsonHttp::new()),
            vault.clone(),
        ));

        // Poll transfer tasks while the window is open.
        let poll_manager = manager.clone();
        let poll_tx = tx.clone();
        runtime.spawn(async move {
            loop {
                let tasks = poll_manager.snapshot().await;
                let _ = poll_tx.send(AppMessage::Tasks(tasks));
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });

        // Subscribe to completion events so a download failure is visible.
        let mut events = manager.subscribe();
        let event_tx = tx.clone();
        runtime.spawn(async move {
            while let Ok(event) = events.recv().await {
                match event {
                    DownloadEvent::Completed(task) => {
                        let _ = event_tx.send(AppMessage::Status(format!(
                            "下载完成：{}",
                            task.saved_path.unwrap_or_default()
                        )));
                    }
                    DownloadEvent::Failed { error, .. } => {
                        let _ = event_tx.send(AppMessage::Status(format!("下载失败：{error}")));
                    }
                    _ => {}
                }
            }
        });

        Self {
            tab: Tab::Parse,
            runtime,
            tx,
            rx,
            parse_input: String::new(),
            parsed_links: Vec::new(),
            search_keyword: String::new(),
            search_results: Vec::new(),
            search_status: String::new(),
            manager,
            tasks: Vec::new(),
            download_url: String::new(),
            download_name: String::new(),
            download_dir: download_dir.to_string_lossy().to_string(),
            proxy,
            proxy_input: String::new(),
            proxy_output: String::new(),
            lan: None,
            lan_status: String::new(),
            lan_port: 0,
            lan_code: String::new(),
            lan_peers: Vec::new(),
            lan_share_path: String::new(),
            repo,
            vault,
            cloud_platform: CloudPlatform::Quark,
            cloud_cookie: String::new(),
            cloud_link_input: String::new(),
            cloud_files: Vec::new(),
            cloud_session: None,
            cloud_status: String::new(),
            settings,
            status: String::new(),
        }
    }

    fn poll_messages(&mut self) {
        while let Ok(message) = self.rx.try_recv() {
            match message {
                AppMessage::SearchDone(Ok((hits, status))) => {
                    self.search_results = hits;
                    self.search_status = status;
                }
                AppMessage::SearchDone(Err(error)) => {
                    self.search_status = format!("搜索失败：{error}");
                }
                AppMessage::Tasks(tasks) => {
                    self.tasks = tasks;
                }
                AppMessage::Status(text) => {
                    self.status = text;
                }
                AppMessage::LanStarted(Ok((port, code))) => {
                    self.lan_port = port;
                    self.lan_code = code.clone();
                    self.lan_status = format!("已启动，端口 {port}，连接码 {code}");
                }
                AppMessage::LanStarted(Err(error)) => {
                    self.lan_status = format!("启动失败：{error}");
                }
                AppMessage::LanPeers(peers) => {
                    self.lan_peers = peers;
                }
                AppMessage::CloudFiles(Ok((session, files))) => {
                    self.cloud_status = format!(
                        "{} · {} 项",
                        session.title,
                        files.len()
                    );
                    self.cloud_session = Some(session);
                    self.cloud_files = files;
                }
                AppMessage::CloudFiles(Err(error)) => {
                    self.cloud_status = format!("打开失败：{error}");
                }
                AppMessage::CloudStatus(text) => {
                    self.cloud_status = text;
                }
            }
        }
    }

    fn parse_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("链接与口令解析");
        ui.add(
            egui::TextEdit::multiline(&mut self.parse_input)
                .desired_rows(4)
                .desired_width(f32::INFINITY)
                .hint_text("粘贴分享链接、提取码或网盘口令……"),
        );
        ui.horizontal(|ui| {
            if ui.button("解析").clicked() {
                self.parsed_links = LinkParser::parse(&self.parse_input);
                if self.parsed_links.is_empty() {
                    self.status = "未识别到链接".into();
                }
            }
            if ui.button("清空").clicked() {
                self.parse_input.clear();
                self.parsed_links.clear();
            }
        });
        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for link in &self.parsed_links {
                ui.group(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(link.cloud_label().unwrap_or("未知来源"));
                        ui.label(format!("· {}", link.kind.as_str()));
                        if let Some(code) = &link.passcode {
                            ui.label(format!("· 提取码 {code}"));
                        }
                    });
                    ui.selectable_label(false, &link.url);
                    ui.horizontal(|ui| {
                        if ui.button("复制文本").clicked() {
                            ui.ctx().copy_text(link.text_for_copy());
                        }
                        if ui.button("加入下载").clicked() {
                            let name = format!("share_{}.bin", link.share_id.clone().unwrap_or_default());
                            let spec = DownloadSpec::new(&link.url, name);
                            let manager = self.manager.clone();
                            let tx = self.tx.clone();
                            self.runtime.spawn(async move {
                                let task = manager.enqueue(spec).await;
                                if let Err(error) = manager.start(&task.id).await {
                                    let _ = tx.send(AppMessage::Status(error.message));
                                }
                            });
                        }
                    });
                });
            }
        });
    }

    fn search_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("公开资源搜索");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.search_keyword)
                    .desired_width(360.0)
                    .hint_text("输入关键词……"),
            );
            if ui.button("搜索").clicked() && !self.search_keyword.trim().is_empty() {
                self.search_status = "搜索中……".into();
                let keyword = self.search_keyword.trim().to_string();
                let tx = self.tx.clone();
                let endpoint = std::env::var("WENXI_SEARCH_URL").ok();
                self.runtime.spawn(async move {
                    let api = HttpResourceSearchApi::new(
                        wenxi_http::JsonHttp::new(),
                        endpoint.as_deref(),
                    );
                    let result = api
                        .search_stream(&keyword, None)
                        .await
                        .map(|batches| {
                            let mut hits = Vec::new();
                            let mut complete = false;
                            for batch in batches {
                                complete |= batch.complete;
                                hits.extend(batch.items);
                            }
                            (hits, if complete { "搜索完成".to_string() } else { "部分结果".to_string() })
                        })
                        .map_err(|e| e.message);
                    let _ = tx.send(AppMessage::SearchDone(result));
                });
            }
        });
        if !self.search_status.is_empty() {
            ui.label(&self.search_status);
        }
        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for hit in &self.search_results {
                ui.group(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(&hit.title);
                        ui.label(format!("· {}", hit.cloud_name));
                        ui.label(format!("· {}", hit.source_name));
                    });
                    ui.label(&hit.share_text());
                    ui.horizontal(|ui| {
                        if ui.button("复制").clicked() {
                            ui.ctx().copy_text(hit.copy_text());
                        }
                        if ui.button("加入下载").clicked() {
                            let spec = DownloadSpec::new(&hit.url, format!("resource_{}.bin", hit.identity().replace(':', "_")));
                            let manager = self.manager.clone();
                            let tx = self.tx.clone();
                            self.runtime.spawn(async move {
                                let task = manager.enqueue(spec).await;
                                if let Err(error) = manager.start(&task.id).await {
                                    let _ = tx.send(AppMessage::Status(error.message));
                                }
                            });
                        }
                    });
                });
            }
        });
    }

    fn transfer_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("传输管理");
        ui.horizontal(|ui| {
            ui.label("保存目录");
            ui.add(egui::TextEdit::singleline(&mut self.download_dir).desired_width(320.0));
            if ui.button("应用").clicked() {
                let dir = PathBuf::from(&self.download_dir);
                let manager = self.manager.clone();
                self.runtime.spawn(async move {
                    manager.set_output_dir(dir).await;
                });
            }
        });
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.download_url)
                    .desired_width(360.0)
                    .hint_text("HTTP / HTTPS / 磁力 / 种子链接……"),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.download_name)
                    .desired_width(120.0)
                    .hint_text("文件名（可留空）"),
            );
            if ui.button("添加下载").clicked() && !self.download_url.trim().is_empty() {
                let url = self.download_url.trim().to_string();
                let name = if self.download_name.trim().is_empty() {
                    url::Url::parse(&url)
                        .ok()
                        .and_then(|u| u.path_segments().and_then(|mut s| s.next_back().map(str::to_string)))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "download.bin".to_string())
                } else {
                    self.download_name.trim().to_string()
                };
                let spec = DownloadSpec::new(url, name);
                let manager = self.manager.clone();
                let tx = self.tx.clone();
                self.runtime.spawn(async move {
                    let task = manager.enqueue(spec).await;
                    if let Err(error) = manager.start(&task.id).await {
                        let _ = tx.send(AppMessage::Status(error.message));
                    }
                });
                self.download_url.clear();
                self.download_name.clear();
            }
        });
        if !self.status.is_empty() {
            ui.label(&self.status);
        }
        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            let tasks = self.tasks.clone();
            for task in &tasks {
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.strong(&task.spec.file_name);
                        ui.label(format!("· {}", task.status.label()));
                        if task.total > 0 {
                            ui.label(format!(
                                "· {:.1}%",
                                task.progress() * 100.0
                            ));
                        }
                        if task.speed > 0 {
                            ui.label(format!("· {}/s", human_bytes(task.speed)));
                        }
                    });
                    if task.total > 0 {
                        ui.add(
                            egui::ProgressBar::new(task.progress() as f32)
                                .desired_width(ui.available_width()),
                        );
                    }
                    if !task.error.is_empty() {
                        ui.colored_label(egui::Color32::RED, &task.error);
                    }
                    ui.horizontal(|ui| {
                        if task.status == DownloadStatus::Running {
                            if ui.button("暂停").clicked() {
                                let manager = self.manager.clone();
                                let id = task.id.clone();
                                self.runtime.spawn(async move {
                                    let _ = manager.pause(&id).await;
                                });
                            }
                        } else if matches!(task.status, DownloadStatus::Paused | DownloadStatus::Failed) {
                            if ui.button("继续").clicked() {
                                let manager = self.manager.clone();
                                let id = task.id.clone();
                                self.runtime.spawn(async move {
                                    let _ = manager.resume(&id).await;
                                });
                            }
                        }
                        if task.status != DownloadStatus::Completed
                            && task.status != DownloadStatus::Cancelled
                        {
                            if ui.button("取消").clicked() {
                                let manager = self.manager.clone();
                                let id = task.id.clone();
                                self.runtime.spawn(async move {
                                    let _ = manager.cancel(&id).await;
                                });
                            }
                        }
                        if ui.button("删除").clicked() {
                            let manager = self.manager.clone();
                            let id = task.id.clone();
                            self.runtime.spawn(async move {
                                let _ = manager.remove(&id).await;
                            });
                        }
                    });
                });
            }
        });
    }

    fn clouds_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("网盘");
        ui.horizontal(|ui| {
            ui.label("平台");
            egui::ComboBox::from_id_salt("cloud-platform")
                .selected_text(self.cloud_platform.label())
                .show_ui(ui, |ui| {
                    for platform in CloudPlatform::ALL {
                        ui.selectable_value(
                            &mut self.cloud_platform,
                            platform,
                            platform.label(),
                        );
                    }
                });
            ui.label("Cookie / 凭据");
            ui.add(
                egui::TextEdit::singleline(&mut self.cloud_cookie)
                    .desired_width(300.0)
                    .password(true)
                    .hint_text("粘贴登录 Cookie 或 token"),
            );
            if ui.button("保存凭据").clicked() && !self.cloud_cookie.trim().is_empty() {
                let credential = Credential::new(
                    self.cloud_platform.short_name(),
                    std::collections::HashMap::from([(
                        "primary".to_string(),
                        self.cloud_cookie.trim().to_string(),
                    )]),
                );
                self.vault.set_credential(self.cloud_platform, credential);
                self.cloud_status = "凭据已保存（写入状态时持久化）".into();
            }
        });
        ui.horizontal(|ui| {
            if ui.button("打开个人网盘").clicked() {
                let repo = self.repo.clone();
                let platform = self.cloud_platform;
                let tx = self.tx.clone();
                self.cloud_status = "正在打开个人网盘……".into();
                self.runtime.spawn(async move {
                    let result = async {
                        let session = repo.open_personal(platform).await.map_err(|e| e.message)?;
                        let files = repo
                            .list(&session, &session.root_id)
                            .await
                            .map_err(|e| e.message)?;
                        Ok((session, files))
                    }
                    .await;
                    let _ = tx.send(AppMessage::CloudFiles(result));
                });
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.cloud_link_input)
                    .desired_width(340.0)
                    .hint_text("粘贴分享链接……"),
            );
            if ui.button("解析并打开分享").clicked() && !self.cloud_link_input.trim().is_empty() {
                let repo = self.repo.clone();
                let text = self.cloud_link_input.trim().to_string();
                let tx = self.tx.clone();
                self.cloud_status = "正在解析分享……".into();
                self.runtime.spawn(async move {
                    let result = async {
                        let links = LinkParser::parse(&text);
                        let link = links
                            .into_iter()
                            .next()
                            .ok_or_else(|| "未识别到分享链接".to_string())?;
                        let platform = link
                            .platform
                            .ok_or_else(|| "不支持的网盘平台".to_string())?;
                        let session = repo.open_share(platform, &link).await.map_err(|e| e.message)?;
                        let files = repo
                            .list(&session, &session.root_id)
                            .await
                            .map_err(|e| e.message)?;
                        Ok((session, files))
                    }
                    .await;
                    let _ = tx.send(AppMessage::CloudFiles(result));
                });
            }
        });
        if !self.cloud_status.is_empty() {
            ui.label(&self.cloud_status);
        }
        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            let session = self.cloud_session.clone();
            let files = self.cloud_files.clone();
            for file in &files {
                ui.horizontal(|ui| {
                    ui.strong(&file.display_name);
                    ui.label(if file.is_directory {
                        "文件夹".to_string()
                    } else {
                        human_bytes(file.size)
                    });
                    if !file.is_directory {
                        if ui.button("下载").clicked() {
                            if let Some(session) = &session {
                                let repo = self.repo.clone();
                                let session = session.clone();
                                let file = file.clone();
                                let manager = self.manager.clone();
                                let tx = self.tx.clone();
                                self.runtime.spawn(async move {
                                    match repo.download(&session, &file).await {
                                        Ok(spec) => {
                                            let task = manager.enqueue(spec).await;
                                            if let Err(error) = manager.start(&task.id).await {
                                                let _ = tx.send(AppMessage::Status(error.message));
                                            }
                                        }
                                        Err(error) => {
                                            let _ = tx.send(AppMessage::Status(error.message));
                                        }
                                    }
                                });
                            }
                        }
                    }
                });
            }
        });
    }

    fn play_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("播放代理");
        ui.label("把网盘直链交给本机代理，外部播放器即可带请求头播放与拖动进度。");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.proxy_input)
                    .desired_width(420.0)
                    .hint_text("视频直链……"),
            );
            if ui.button("生成代理地址").clicked() && !self.proxy_input.trim().is_empty() {
                let proxy = self.proxy.clone();
                let url = self.proxy_input.trim().to_string();
                let tx = self.tx.clone();
                self.runtime.spawn(async move {
                    let result: Result<String, String> = async {
                        proxy.start().await.map_err(|e| e.message)?;
                        let token = proxy
                            .add_source(wenxi_playback::StreamSource::new(url, Default::default()))
                            .await;
                        Ok(proxy.proxy_url(&token))
                    }
                    .await;
                    match result {
                        Ok(url) => {
                            let _ = tx.send(AppMessage::Status(format!("代理地址：{url}")));
                        }
                        Err(error) => {
                            let _ = tx.send(AppMessage::Status(format!("代理启动失败：{error}")));
                        }
                    }
                });
            }
        });
        if !self.status.is_empty() {
            ui.label(&self.status);
            if self.status.contains("代理地址：") {
                if let Some(url) = self.status.split("代理地址：").nth(1) {
                    self.proxy_output = url.to_string();
                }
            }
        }
        if !self.proxy_output.is_empty() {
            ui.horizontal(|ui| {
                ui.monospace(&self.proxy_output);
                if ui.button("复制").clicked() {
                    ui.ctx().copy_text(self.proxy_output.clone());
                }
            });
        }
    }

    fn lan_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("设备互联");
        ui.horizontal(|ui| {
            if self.lan.is_none() {
                if ui.button("启动互联").clicked() {
                    let service = LanService::new(LanConfig {
                        name: hostname(),
                        ..Default::default()
                    });
                    let tx = self.tx.clone();
                    self.lan = Some(service.clone());
                    self.runtime.spawn(async move {
                        match service.start().await {
                            Ok(()) => {
                                let port = service.port().await;
                                let code = service.connection_code().await;
                                let _ = tx.send(AppMessage::LanStarted(Ok((port, code))));
                            }
                            Err(error) => {
                                let _ = tx.send(AppMessage::LanStarted(Err(error.message)));
                            }
                        }
                    });
                }
            } else if ui.button("停止互联").clicked() {
                if let Some(service) = self.lan.take() {
                    self.runtime.spawn(async move { service.stop().await });
                }
                self.lan_status = "已停止".into();
            }
            if ui.button("刷新设备").clicked() {
                if let Some(service) = self.lan.clone() {
                    let tx = self.tx.clone();
                    self.runtime.spawn(async move {
                        let peers = service
                            .peers()
                            .await
                            .into_iter()
                            .map(|p| format!("{} · {}:{}", p.name, p.address, p.port))
                            .collect();
                        let _ = tx.send(AppMessage::LanPeers(peers));
                    });
                }
            }
        });
        if !self.lan_status.is_empty() {
            ui.label(&self.lan_status);
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.lan_share_path)
                    .desired_width(360.0)
                    .hint_text("要分享的本地文件路径……"),
            );
            if ui.button("创建分享").clicked() && !self.lan_share_path.trim().is_empty() {
                if let Some(service) = self.lan.clone() {
                    let path = PathBuf::from(self.lan_share_path.trim());
                    let name = path
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| "file".to_string());
                    let tx = self.tx.clone();
                    self.runtime.spawn(async move {
                        match service
                            .create_share("分享", vec![(name, path)], Vec::new(), None)
                            .await
                        {
                            Ok(manifest) => {
                                let _ = tx.send(AppMessage::Status(format!(
                                    "已创建分享：{}（{} 个文件）",
                                    manifest.name,
                                    manifest.files.len()
                                )));
                            }
                            Err(error) => {
                                let _ = tx.send(AppMessage::Status(error.message));
                            }
                        }
                    });
                }
            }
        });
        if !self.lan_peers.is_empty() {
            ui.separator();
            ui.label("已发现设备");
            for peer in &self.lan_peers {
                ui.label(peer);
            }
        }
    }

    fn settings_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("设置");
        egui::Grid::new("settings-grid")
            .num_columns(2)
            .spacing([16.0, 8.0])
            .show(ui, |ui| {
                ui.label("主题");
                egui::ComboBox::from_id_salt("theme")
                    .selected_text(&self.settings.theme)
                    .show_ui(ui, |ui| {
                        for value in ["System", "Light", "Dark"] {
                            ui.selectable_value(&mut self.settings.theme, value.to_string(), value);
                        }
                    });
                ui.end_row();

                ui.label("配色");
                egui::ComboBox::from_id_salt("palette")
                    .selected_text(self.settings.theme_palette.label())
                    .show_ui(ui, |ui| {
                        for palette in [
                            AppPalette::Blue,
                            AppPalette::Mint,
                            AppPalette::Violet,
                            AppPalette::Rose,
                            AppPalette::Amber,
                        ] {
                            ui.selectable_value(&mut self.settings.theme_palette, palette, palette.label());
                        }
                    });
                ui.end_row();

                ui.label("外观效果");
                egui::ComboBox::from_id_salt("glass")
                    .selected_text(self.settings.glass_style.label())
                    .show_ui(ui, |ui| {
                        for style in [GlassStyle::Clear, GlassStyle::Frosted, GlassStyle::Solid] {
                            ui.selectable_value(&mut self.settings.glass_style, style, style.label());
                        }
                    });
                ui.end_row();

                ui.label("下载线程");
                ui.add(egui::Slider::new(&mut self.settings.threads, 1..=512));
                ui.end_row();

                ui.label("并发任务");
                ui.add(egui::Slider::new(&mut self.settings.concurrent, 1..=32));
                ui.end_row();

                ui.label("重试次数");
                ui.add(egui::Slider::new(&mut self.settings.retries, 0..=64));
                ui.end_row();

                ui.label("下载限速 (字节/秒, 0 不限)");
                ui.add(egui::DragValue::new(&mut self.settings.speed_limit).range(0..=1_000_000_000));
                ui.end_row();
            });
        if ui.button("保存设置").clicked() {
            let settings = self.settings.clone();
            let manager = self.manager.clone();
            self.runtime.spawn(async move {
                manager.set_settings(settings).await;
            });
            self.status = "设置已应用".into();
        }
        ui.separator();
        ui.label("文析助手 Rust 重写版 · 对应 Flutter 2.4.5");
        ui.label(format!("工作区: {}", std::env::current_dir().unwrap_or_default().display()));
    }
}

impl eframe::App for WenxiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_messages();
        ctx.request_repaint_after(Duration::from_millis(500));
        egui::TopBottomPanel::top("tabs").show(ctx, |ui| {
            // Android 边到边显示：顶部留出状态栏/挖孔区域。
            if cfg!(target_os = "android") {
                ui.add_space(58.0);
            }
            ui.horizontal_wrapped(|ui| {
                ui.heading("文析助手");
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Parse, "解析");
                ui.selectable_value(&mut self.tab, Tab::Search, "资源搜索");
                ui.selectable_value(&mut self.tab, Tab::Clouds, "网盘");
                ui.selectable_value(&mut self.tab, Tab::Transfer, "传输");
                ui.selectable_value(&mut self.tab, Tab::Play, "播放");
                ui.selectable_value(&mut self.tab, Tab::Lan, "设备互联");
                ui.selectable_value(&mut self.tab, Tab::Settings, "设置");
            });
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            match self.tab {
                Tab::Parse => self.parse_tab(ui),
                Tab::Search => self.search_tab(ui),
                Tab::Clouds => self.clouds_tab(ui),
                Tab::Transfer => self.transfer_tab(ui),
                Tab::Play => self.play_tab(ui),
                Tab::Lan => self.lan_tab(ui),
                Tab::Settings => self.settings_tab(ui),
            }
            // Android 底部手势条区域留白。
            if cfg!(target_os = "android") {
                ui.add_space(28.0);
            }
        });
    }
}

fn install_cjk_font(ctx: &egui::Context) {
    let candidates = [
        std::env::var("WENXI_FONT").unwrap_or_default(),
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc".to_string(),
        "/system/fonts/SysSans-Hans-Regular.ttf".to_string(),
        "/system/fonts/FZZWXBTOT_Uni.ttf".to_string(),
        "/system/fonts/NotoSansCJK-Regular.ttc".to_string(),
        "/system/fonts/DroidSansFallbackFull.ttf".to_string(),
        "/system/fonts/OPPOSans3.0.ttf".to_string(),
    ];
    for path in candidates {
        if path.is_empty() {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert(
            "cjk".to_string(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            family.insert(0, "cjk".to_string());
        }
        if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            family.push("cjk".to_string());
        }
        ctx.set_fonts(fonts);
        return;
    }
}

fn default_state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("WENXI_STATE_DIR") {
        return PathBuf::from(dir);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".local/share/wenxi")
}

fn default_download_dir() -> PathBuf {
    if let Ok(value) = std::env::var("WENXI_DOWNLOAD_DIR") {
        return PathBuf::from(value);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join("Downloads").join("wenxi")
}

fn load_settings() -> AppSettings {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let dir = PathBuf::from(home).join(".local/share/wenxi");
    match wenxi_app::StateStore::open(&dir) {
        Ok(store) => {
            let data = store.data();
            AppSettings::from_json(&data.obj("settings"))
        }
        Err(_) => AppSettings::default(),
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "AsterLink".to_string())
}

fn human_bytes(bytes: i64) -> String {
    let mut value = bytes as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if value < 1024.0 {
            return format!("{value:.1} {unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.1} PB")
}

#[allow(dead_code)]
fn _value_marker(_: Value) {}

/// Default desktop window options (Android callers fill `android_app`).
pub fn default_options() -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([980.0, 720.0]),
        ..Default::default()
    }
}

/// Run the AsterLink GUI with the given native options.
pub fn run_with_options(options: eframe::NativeOptions) -> eframe::Result<()> {
    eframe::run_native(
        "文析助手 · AsterLink (Rust)",
        options,
        Box::new(|cc| Ok(Box::new(WenxiApp::new(cc)))),
    )
}
