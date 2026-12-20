# 文析助手 · AsterLink — Rust 重写版

[原项目 z7786/wenxi](https://github.com/z7786/wenxi) 的 Rust 重写。
原项目是 Flutter 客户端（Android / Windows / iOS / macOS）加 Go 下载内核
（gopeed）。本仓库把领域模型、链接解析、网盘协议、下载/上传、局域网互传、
播放、资源搜索、状态存储、备份与界面全部改用 Rust 实现。

- 许可：AGPL-3.0-or-later（沿用上游 `LICENSE`）
- 版本：2.4.5（对应上游 `pubspec.yaml` 2.4.5+245）

## 工作区结构

| crate | 职责 | 对应 Dart / Go 模块 |
| --- | --- | --- |
| `wenxi-core` | 领域模型、链接识别、设置、ED2K、种子信息、播放/搜索/远程控制领域类型、加密工具 | `lib/core/`、`lib/domain/` |
| `wenxi-http` | 基于 reqwest 的 `JsonHttp`、重试、UA 池、诊断日志 | `lib/data/http.dart`、`http_retry.dart`、`*_browser_ua.dart`、`lib/diagnostics/` |
| `wenxi-provider-quark` | 夸克网盘、UC 网盘（含 CookieCloud 会话、移动转存、UC TV 授权） | `lib/data/providers/{quark,uc,cookie_cloud,quark_uc,quark_login,quark_playback,quark_mobile_transfer,uc_tv,uc_tv_protocol}.dart` |
| `wenxi-provider-baidu` | 百度网盘（App 客户端签名、本机取链、播放、公益解析、密码缓存、上传） | `lib/data/providers/baidu*.dart` |
| `wenxi-provider-aliyun` | 阿里云盘（secp256k1 签名、开放平台播放、快传）、123 网盘（签名、S3 上传、秒传） | `lib/data/providers/{aliyun*,pan123}.dart` |
| `wenxi-provider-tianyi` | 天翼云盘、中国移动云盘、联通云盘、光鸭云盘 | `lib/data/providers/{tianyi*,c139*,wopan*,guangya*}.dart` |
| `wenxi-provider-storage` | 蓝奏云 / 蓝奏云优享版、城通网盘、小飞机网盘、PikPak、腾讯微云 | `lib/data/providers/{lanzou*,ilanzou,ctfile*,feijipan,pikpak,weiyun*}.dart` |
| `wenxi-provider-misc` | 115 网盘、迅雷网盘、GitHub、WebDAV | `lib/data/providers/{pan115*,xunlei*,github*,webdav*}.dart` |
| `wenxi-providers` | 连接器注册表（按平台取 `Arc<dyn CloudConnector>`） | `lib/data/cloud_repository.dart` 的构造部分 |
| `wenxi-search` | 公开资源搜索 API、SSE 结果流、链接健康检测、解析规则引擎 | `lib/domain/resource_search.dart`、`lib/data/resource_search*.dart`、`lib/data/parser_rules/` |
| `wenxi-transfer` | 下载管理器（HTTP 多连接/断点续传/限速/重试/校验/清理）、HLS、上传队列、BT（librqbit） | `lib/download/`、`lib/upload/`、`lib/transfer/`、`native/gopeed/` |
| `wenxi-lan` | `wenxi-lan-1` 设备互联：UDP 发现、配对连接码、HTTP 文件/收件箱/分享、Range | `lib/lan/` |
| `wenxi-playback` | 播放状态机、本地流代理、字幕匹配与解析、播放列表排序、DLNA 投屏 | `lib/playback/` |
| `wenxi-app` | 状态存储（`asterlink-state-v2`）、备份（v1 加密/v2 明文）、收藏、云仓库、各类数据服务 | `lib/data/state_store.dart`、`backup.dart`、`cloud_favorites.dart` 等 |
| `wenxi-cli` | 命令行：解析、搜索、探测、下载、HLS、设备互联、字幕、备份、投屏、网盘浏览 | 新增 |
| `wenxi-gui` | egui 桌面界面（lib + 二进制）：解析、资源搜索、网盘、传输、播放代理、设备互联、设置 | `lib/ui/`（Flutter 界面的 Rust 重写） |
| `wenxi-android` | Android 外壳（cdylib，NativeActivity + android-activity）：复用 `wenxi-gui` 界面与全部 Rust 业务代码 | `android/`、`MainActivity` |

## 快速开始

```bash
cd wenxi-rs
cargo check --workspace
cargo test --workspace
cargo build --release -p wenxi-cli -p wenxi-gui
```

命令行示例：

```bash
# 识别分享链接 / 磁力 / ED2K
cargo run -p wenxi-cli -- parse "https://pan.quark.cn/s/abcdef123456 提取码：abcd"

# 公开资源搜索（SSE 流式，自动回退普通 JSON）
cargo run -p wenxi-cli -- search "流浪地球"

# 检查分享链接是否有效
cargo run -p wenxi-cli -- probe "https://pan.baidu.com/s/1xxxx"

# 下载 HTTP(S) 或 HLS
cargo run -p wenxi-cli -- download "https://example.com/file.iso" --output ./downloads

# 使用已保存的账号凭据浏览分享 / 个人网盘
WENXI_STATE_DIR=~/.local/share/wenxi cargo run -p wenxi-cli -- share-list "https://pan.quark.cn/s/abcdef123456"
WENXI_STATE_DIR=~/.local/share/wenxi cargo run -p wenxi-cli -- cloud-list quark

# 局域网互联：分享文件并显示 6 位连接码
cargo run -p wenxi-cli -- lan share --name 我的电脑 ./video.mp4

# 解析字幕、导出/读取备份、发现 DLNA 设备
cargo run -p wenxi-cli -- subtitle movie.srt
cargo run -p wenxi-cli -- backup export --state ~/.local/share/wenxi --output backup.json
cargo run -p wenxi-cli -- cast discover
```

桌面界面（需要图形环境）：

```bash
cargo run -p wenxi-gui
```

### Android APK（纯 Rust 界面）

`wenxi-android` 把同一套 egui 界面编译成 Android 原生库（`cdylib`），由
`android-activity` 的 NativeActivity 启动（无 Java/Kotlin 代码，`hasCode=false`）。

构建（需要 Rust 目标 `aarch64-linux-android`、Android NDK、SDK build-tools、JDK）：

```bash
rustup target add aarch64-linux-android
# 本机（aarch64 Linux）环境下的路径，按实际修改 ANDROID_NDK_HOME / ANDROID_SDK_ROOT
ANDROID_NDK_HOME=/opt/android-ndk-r27c ANDROID_SDK_ROOT=/opt/android-sdk \
    android/build-apk.sh target/wenxi-android.apk
```

脚本做的事：
1. `cargo build --release --target aarch64-linux-android -p wenxi-android`
   （链接器用 Rust 自带的 `rust-lld` + NDK sysroot；C 依赖如 ring/aws-lc-sys
   通过 `android/ndk-clang` 包装器在 qemu 下运行 NDK clang，汇编交给主机的
   aarch64-linux-gnu-gcc）。
2. `aapt2 link` 生成带 `android.app.NativeActivity` 与 `android.app.lib_name=wenxi_android` 的 APK。
3. 打包 `lib/arm64-v8a/libwenxi_android.so`，`zipalign` 对齐，`apksigner` 用
   `android/debug.keystore` 调试签名。

安装：

```bash
adb install -r target/wenxi-android.apk
# 或：adb push target/wenxi-android.apk /data/local/tmp/ && adb shell pm install -r /data/local/tmp/wenxi-android.apk
```

应用信息：包名 `com.asterlink.rust`，版本 2.4.5（versionCode 245），minSdk 24，
targetSdk 33，arm64-v8a；状态保存在应用私有目录 `files/state`，下载目录为
`Android/data/com.asterlink.rust/files/downloads`（无需存储权限）。
已在本机实测：安装、启动、解析分享链接（夸克链接 → 结果卡片）均正常。

凭据以 `{"primary": "<cookie/token>"}` 形式保存在状态文件的
`credentials.<CloudPlatform.key>` 中（与 Flutter 版本兼容），可在 GUI 的
「网盘」页填写，或直接编辑 `state-v2.json`（需重新计算 SHA-256 封装）。

## 数据兼容

- 本地状态沿用 `asterlink-state-v2` 信封：`{"format","sha256","data"}`，
  `sha256` 为 `data` 紧凑 JSON 的 SHA-256；打开时会依次尝试
  `state-v2.json`、`.tmp`、`.bak`。
- 备份沿用 `asterlink-backup-v2`（明文 + 校验）与 `asterlink-backup-v1`
  （PBKDF2-HMAC-SHA1 210000 轮 + AES-256-GCM）格式，可互相读取。
- 网盘 JSON 字段、请求 URL/参数/请求头、签名算法与中文错误文案尽量保持原样。

## Android 版已知差异

- 目前只有 arm64-v8a（`aarch64-linux-android`）；x86_64/armv7 需另加 Rust 目标并调整打包脚本。
- 界面仍是桌面 egui 布局按 0.70 缩放 + 顶部状态栏留白，未做手机专属导航/触摸手势（如返回键）。
- 没有 Android 前台服务/通知栏下载、画中画、系统分享接收；下载在应用进程内进行，切后台可能被系统暂停。
- 使用调试签名（`android/debug.keystore`），发布需换正式签名。

## 已知差异与后续工作

Rust 版已覆盖上游全部 19 个平台连接器、链接识别、资源搜索、HTTP/HLS/BT
下载、上传队列、局域网互传、播放状态/流代理/字幕/DLNA、状态/备份/收藏与
CLI/egui 界面。与原 Flutter/Go 版本相比仍有以下差异：

1. **平台外壳**：原项目使用 Flutter + Kotlin/Swift/Win32 原生桥（通知栏、
   悬浮窗、画中画、系统播放器、文件选择器、WebView 登录、Android 服务）。
   Rust 版目前提供桌面 egui 界面与 CLI，移动端外壳和系统级能力尚未移植。
2. **媒体内核**：原项目使用 media_kit；Rust 版提供播放状态机、流代理、
   字幕解析与 DLNA 投屏，但不内置视频解码/渲染，可交给外部播放器。
3. **ED2K**：ED2K 链接识别/规范化已移植；ED2K 下载内核尚未实现（原版由
   gopeed 提供）。BT 已接入 `librqbit`。
4. **网页登录**：账号登录流程（扫码、短信、验证码、WebView 脚本）未全部
   移植，连接器接受已登录的 Cookie/token；部分平台的自动续期只在连接器
   内存中缓存。
5. **浏览器互传**：`wenxi-lan` 提供 `/v1` 客户端协议与只读落地页，原版
   `/web` 分块上传、流式 ZIP 与网页二维码尚未移植。
6. **解析规则引擎**：`wenxi-search::rules` 提供规则模型、表达式、workflow
   引擎、bundle 验签、hub/server 任务协议与密码共享；依赖 WebView 的密码页面
   流程通过 `password_web_flow` 抽象注入，没有 runner 时返回明确错误。
7. **上传并发/重试**：部分平台的分段上传为顺序发送，未移植 Dart 的并发池
   与 `WriteRequestScope` 细粒度重试。
8. **真实账号联调**：所有连接器均通过离线单元测试，尚未使用真实账号验证。

## 测试与构建

各 crate 自带单元测试（`cargo test --workspace`）。当前共 373 个测试全部通过，
覆盖链接识别（含上游 `domain_test` / `link_parser_test` 的 11 个一致性用例）、
设置迁移、备份加解密、HLS/字幕解析、播放列表排序、LAN 协议、搜索 SSE 解码、
解析规则签名与工作流、签名/加密向量、各网盘响应解析与错误文案等。

已实测冒烟：本地 HTTP 下载（500 KB 文件逐字节一致）、备份导出/读取、
`wenxi-cli` 的 `providers` / `parse` / `--help`；release 构建产出
`target/release/wenxi-cli`（约 32 MB）与 `target/release/wenxi-gui`（约 41 MB）。

---

[![](https://img.shields.io/badge/powered_by-dsh-4D6BFE?style=flat-square&logo=deepseek&logoColor=white)](https://github.com/deepseek-ai/deepseek-harness)
