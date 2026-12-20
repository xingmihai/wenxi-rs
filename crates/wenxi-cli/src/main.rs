//! `wenxi` CLI: command-line access to the Rust AsterLink rewrite.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use serde_json::json;

use wenxi_core::downloads::DownloadStatus;
use wenxi_core::links::LinkParser;
use wenxi_core::models::{DownloadSpec, CloudPlatform};
use wenxi_core::settings::AppSettings;
use wenxi_search::{HttpResourceSearchApi, check_link, ResourceSearchFileSelection};
use wenxi_transfer::download::{DownloadEvent, DownloadManager};
use wenxi_transfer::hls::HlsPlaylist;

#[derive(Parser)]
#[command(name = "wenxi", version, about = "文析助手 Rust 重写版 CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 解析分享链接 / 磁力 / ED2K / 种子链接
    Parse { text: String },
    /// 公开资源搜索
    Search {
        keyword: String,
        #[arg(long, default_value = wenxi_search::DEFAULT_SEARCH_ENDPOINT)]
        endpoint: String,
    },
    /// 检查分享链接有效性
    Probe { url: String },
    /// 列出支持的网盘平台
    Providers,
    /// 用已保存凭据打开分享链接并列出文件
    ShareList {
        url: String,
        #[arg(long)]
        state: Option<PathBuf>,
    },
    /// 用已保存凭据打开个人网盘并列出根目录
    CloudList {
        platform: String,
        #[arg(long)]
        state: Option<PathBuf>,
    },
    /// 下载 HTTP(S) 或 HLS 资源
    Download {
        url: String,
        #[arg(long, short)]
        output: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = 64)]
        connections: i64,
        #[arg(long, default_value_t = 0)]
        speed_limit: i64,
    },
    /// 解析 HLS 播放列表
    Hls { url: String },
    /// 局域网设备互联
    Lan {
        #[command(subcommand)]
        command: LanCommand,
    },
    /// 解析字幕文件（SRT / VTT / ASS）
    Subtitle { file: PathBuf },
    /// 查看/管理本地状态与备份
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// DLNA 投屏
    Cast {
        #[command(subcommand)]
        command: CastCommand,
    },
}

#[derive(Subcommand)]
enum LanCommand {
    /// 启动局域网服务并分享文件
    Share {
        #[arg(long, default_value = "AsterLink")]
        name: String,
        files: Vec<PathBuf>,
    },
    /// 发现局域网内的设备
    Discover {
        #[arg(long, default_value_t = 3)]
        seconds: u64,
    },
}

#[derive(Subcommand)]
enum BackupCommand {
    /// 从 state-v2.json 生成备份文件
    Export {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "")]
        password: String,
    },
    /// 解密/读取备份文件并打印 JSON
    Inspect {
        file: PathBuf,
        #[arg(long, default_value = "")]
        password: String,
    },
}

#[derive(Subcommand)]
enum CastCommand {
    /// 发现 DLNA 设备
    Discover {
        #[arg(long, default_value_t = 3)]
        seconds: u64,
    },
    /// 向设备投屏一个 URL
    Play {
        #[arg(long)]
        location: String,
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "video/mp4")]
        mime: String,
    },
}

fn default_state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("WENXI_STATE_DIR") {
        return PathBuf::from(dir);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".local/share/wenxi")
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli).await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let result: Result<(), String> = match cli.command {
        Commands::Parse { text } => {
            let links = LinkParser::parse(&text);
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &links.iter().map(|l| l.to_json()).collect::<Vec<_>>()
                )
                .unwrap_or_default()
            );
            Ok(())
        }
        Commands::Search { keyword, endpoint } => {
            let api = HttpResourceSearchApi::new(wenxi_http::JsonHttp::new(), Some(&endpoint));
            match api.search_stream(&keyword, None).await {
                Ok(batches) => {
                    let mut count = 0usize;
                    for batch in batches {
                        for hit in batch.items {
                            count += 1;
                            println!(
                                "{}\t{}\t{}\t{}",
                                hit.title, hit.cloud_name, hit.share_text(), hit.source_name
                            );
                        }
                    }
                    eprintln!("共 {count} 条结果");
                    Ok(())
                }
                Err(error) => Err(error.message),
            }
        }
        Commands::Probe { url } => {
            let links = LinkParser::parse(&url);
            let Some(link) = links.into_iter().next() else {
                return Err("未识别到链接".to_string());
            };
            let raw = json!({
                "title": "",
                "url": link.url,
                "password": link.passcode.clone().unwrap_or_default(),
            });
            let hit = match wenxi_search::ResourceSearchHit::from_raw(&raw) {
                Ok(hit) => hit,
                Err(error) => return Err(error.message),
            };
            let health = check_link(&wenxi_http::JsonHttp::new(), &hit, Duration::from_secs(16)).await;
            println!("{}", serde_json::to_string_pretty(&health.to_json()).unwrap_or_default());
            Ok(())
        }
        Commands::Providers => {
            let http = wenxi_http::JsonHttp::new();
            let connectors = wenxi_providers::default_connectors(&http);
            for platform in CloudPlatform::ALL {
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    platform.key(),
                    platform.label(),
                    platform.short_name(),
                    platform.hosts().join(","),
                    if connectors.contains_key(&platform) { "connector" } else { "missing" }
                );
            }
            Ok(())
        }
        Commands::ShareList { url, state } => {
            let store = std::sync::Arc::new(
                wenxi_app::StateStore::open(state.unwrap_or_else(default_state_dir))
                    .map_err(|e| e.message)?,
            );
            let vault = std::sync::Arc::new(wenxi_app::Vault::with_store(store));
            let http = wenxi_http::JsonHttp::new();
            let repo = wenxi_app::CloudRepository::new(
                wenxi_providers::default_connectors(&http),
                vault,
            );
            let links = LinkParser::parse(&url);
            let link = links
                .into_iter()
                .next()
                .ok_or_else(|| "未识别到分享链接".to_string())?;
            let platform = link
                .platform
                .ok_or_else(|| "不支持的网盘平台".to_string())?;
            let session = repo
                .open_share(platform, &link)
                .await
                .map_err(|e| e.message)?;
            let files = repo
                .list(&session, &session.root_id)
                .await
                .map_err(|e| e.message)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "session": session.to_json(),
                    "files": files.iter().map(|f| f.to_json()).collect::<Vec<_>>(),
                }))
                .unwrap_or_default()
            );
            Ok(())
        }
        Commands::CloudList { platform, state } => {
            let platform = CloudPlatform::from_key(&platform)
                .or_else(|| {
                    CloudPlatform::ALL
                        .iter()
                        .copied()
                        .find(|p| p.name().eq_ignore_ascii_case(&platform))
                })
                .ok_or_else(|| "未知网盘平台".to_string())?;
            let store = std::sync::Arc::new(
                wenxi_app::StateStore::open(state.unwrap_or_else(default_state_dir))
                    .map_err(|e| e.message)?,
            );
            let vault = std::sync::Arc::new(wenxi_app::Vault::with_store(store));
            let http = wenxi_http::JsonHttp::new();
            let repo = wenxi_app::CloudRepository::new(
                wenxi_providers::default_connectors(&http),
                vault,
            );
            let session = repo
                .open_personal(platform)
                .await
                .map_err(|e| e.message)?;
            let files = repo
                .list(&session, &session.root_id)
                .await
                .map_err(|e| e.message)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "session": session.to_json(),
                    "files": files.iter().map(|f| f.to_json()).collect::<Vec<_>>(),
                }))
                .unwrap_or_default()
            );
            Ok(())
        }
        Commands::Download {
            url,
            output,
            name,
            connections,
            speed_limit,
        } => {
            let file_name = name.unwrap_or_else(|| {
                url::Url::parse(&url)
                    .ok()
                    .and_then(|u| {
                        u.path_segments()
                            .and_then(|mut s| s.next_back().map(str::to_string))
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "download.bin".to_string())
            });
            let mut settings = AppSettings::default();
            settings.speed_limit = speed_limit;
            let manager = DownloadManager::new(&output, settings);
            let mut spec = DownloadSpec::new(&url, &file_name);
            spec.max_playback_connections = None;
            let task = manager.enqueue(spec).await;
            let _ = connections;
            let mut events = manager.subscribe();
            if let Err(error) = manager.start(&task.id).await {
                return Err(error.message);
            }
            loop {
                match events.recv().await {
                    Ok(DownloadEvent::Completed(done)) => {
                        println!("下载完成: {}", done.saved_path.unwrap_or_default());
                        break;
                    }
                    Ok(DownloadEvent::Failed { error, .. }) => {
                        return Err(format!("下载失败: {error}"));
                    }
                    Ok(DownloadEvent::Changed(changed)) => {
                        if let Some(current) = manager.task(&changed.id).await {
                            if current.status == DownloadStatus::Failed {
                                return Err(format!("下载失败: {}", current.error));
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            Ok(())
        }
        Commands::Hls { url } => {
            let (text, base) = match wenxi_transfer::http::text_download(
                &wenxi_transfer::http::download_client(),
                &url,
                &Default::default(),
            )
            .await
            {
                Ok(value) => value,
                Err(error) => return Err(error.message),
            };
            if text.contains("#EXT-X-STREAM-INF") {
                match HlsPlaylist::choose(&base, &text) {
                    Ok(chosen) => println!("{chosen}"),
                    Err(error) => return Err(error.message),
                }
            } else {
                match HlsPlaylist::media(&base, &text) {
                    Ok(media) => println!(
                        "{} 个分片，fragmentedMp4={}",
                        media.urls.len(),
                        media.fragmented_mp4
                    ),
                    Err(error) => return Err(error.message),
                }
            }
            Ok(())
        }
        Commands::Lan { command } => match command {
            LanCommand::Share { name, files } => {
                let service = wenxi_lan::LanService::new(wenxi_lan::LanConfig {
                    name,
                    ..Default::default()
                });
                if let Err(error) = service.start().await {
                    return Err(error.message);
                }
                let mut entries = Vec::new();
                for file in files {
                    let file_name = file
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| "file".to_string());
                    entries.push((file_name, file));
                }
                match service.create_share("分享", entries, Vec::new(), None).await {
                    Ok(manifest) => {
                        println!("连接码: {}", service.connection_code().await);
                        println!("端口: {}", service.port().await);
                        println!("分享: {}", serde_json::to_string(&manifest.to_json()).unwrap_or_default());
                        eprintln!("按 Ctrl+C 结束");
                        let _ = tokio::signal::ctrl_c().await;
                        service.stop().await;
                    }
                    Err(error) => eprintln!("{}", error.message),
                }
                Ok(())
            }
            LanCommand::Discover { seconds } => {
                let service = wenxi_lan::LanService::new(wenxi_lan::LanConfig {
                    discovery_enabled: true,
                    ..Default::default()
                });
                if let Err(error) = service.start().await {
                    return Err(error.message);
                }
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                for peer in service.peers().await {
                    println!("{}\t{}:{}\t{}", peer.name, peer.address, peer.port, peer.id);
                }
                service.stop().await;
                Ok(())
            }
        },
        Commands::Subtitle { file } => {
            let text = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
            let cues = wenxi_playback::parse_subtitles(&text);
            println!("{}", serde_json::to_string_pretty(&cues).unwrap_or_default());
            Ok(())
        }
        Commands::Backup { command } => match command {
            BackupCommand::Export { state, output, password } => {
                let store = wenxi_app::StateStore::open(state.parent().unwrap_or_else(|| std::path::Path::new(".")))
                    .map_err(|e| e.message)?;
                let payload = wenxi_app::build_backup_payload(
                    &store.data(),
                    chrono::Utc::now().timestamp_millis(),
                );
                let bytes = if password.is_empty() {
                    wenxi_app::encode_plain_backup(&payload)
                } else {
                    wenxi_app::encrypt_backup(&payload, &password).map_err(|e| e.message)?
                };
                std::fs::write(&output, bytes).map_err(|e| e.to_string())?;
                println!("已导出 {}", output.display());
                Ok(())
            }
            BackupCommand::Inspect { file, password } => {
                let bytes = std::fs::read(&file).map_err(|e| e.to_string())?;
                let payload = wenxi_app::decrypt_backup(&bytes, &password).map_err(|e| e.message)?;
                println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_default());
                Ok(())
            }
        },
        Commands::Cast { command } => match command {
            CastCommand::Discover { seconds } => {
                let renderers = wenxi_playback::cast::discover_dlna(Duration::from_secs(seconds)).await;
                for renderer in renderers {
                    println!(
                        "{}\t{}\t{}",
                        renderer.name, renderer.udn, renderer.location
                    );
                }
                Ok(())
            }
            CastCommand::Play { location, url, mime } => {
                let client = reqwest::Client::new();
                let _ = &client;
                // Build a minimal renderer pointing at the given description.
                let response = match reqwest::get(&location).await {
                    Ok(r) => r,
                    Err(error) => return Err(error.to_string()),
                };
                let xml = response.text().await.unwrap_or_default();
                let name = regex::Regex::new(r"(?is)<friendlyName>(.*?)</friendlyName>")
                    .ok()
                    .and_then(|re| re.captures(&xml).map(|c| c[1].to_string()))
                    .unwrap_or_else(|| "DLNA 设备".to_string());
                let control = regex::Regex::new(
                    r"(?is)<serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>.*?<controlURL>(.*?)</controlURL>",
                )
                .ok()
                .and_then(|re| re.captures(&xml).map(|c| c[1].trim().to_string()));
                let Some(control) = control else {
                    return Err("设备不支持 AVTransport".to_string());
                };
                let base = url::Url::parse(&location).ok();
                let control_url = base
                    .and_then(|b| b.join(&control).ok())
                    .map(|u| u.to_string())
                    .unwrap_or(control);
                let renderer = wenxi_playback::cast::DlnaRenderer {
                    name,
                    location,
                    control_url,
                    volume_url: None,
                    udn: String::new(),
                };
                match wenxi_playback::cast::cast_media(&renderer, &url, "AsterLink", &mime).await {
                    Ok(()) => println!("已投屏"),
                    Err(error) => eprintln!("{}", error.message),
                }
                Ok(())
            }
        },
    };
    result
}
