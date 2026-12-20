# Rust 重写约定（wenxi-rs）

本仓库是 z7786/wenxi（AsterLink / 文析助手）的 Rust 重写。
Dart 源码在 `/root/workspace/wenxi`，本仓库在 `/root/workspace/wenxi-rs`。

## 分层

- `crates/wenxi-core`：纯领域逻辑（`lib/core/` + `lib/domain/`）。
- `crates/wenxi-http`：HTTP 客户端 / 重试 / UA（`lib/data/http.dart` 等）。
- `crates/wenxi-provider-*`：各网盘连接器（`lib/data/providers/*`）。每个 crate 独立实现 `wenxi_core::CloudConnector`。
- `crates/wenxi-providers`：连接器注册表（按平台拿到 `Arc<dyn CloudConnector>`）。
- `crates/wenxi-search`：资源搜索 / 解析规则（`lib/data/resource_search.dart` 等）。
- `crates/wenxi-transfer`：下载 / 上传 / 跨盘传输。
- `crates/wenxi-lan`：局域网设备互联（`lib/lan/`）。
- `crates/wenxi-playback`：播放状态、流代理、字幕、投屏。
- `crates/wenxi-app`：状态存储、备份、收藏、应用服务。
- `crates/wenxi-cli`：命令行入口。
- `crates/wenxi-gui`：egui 桌面界面。

## 约定

1. 错误：用 `wenxi_core::AppError` / `AppResult<T>`；消息保持中文原文。
   特殊错误用 `AppError::login_required`、`uc_authorization_required`、`ErrorKind::*`。
2. JSON：`serde_json::Value` + `wenxi_core::json::JsonExt`（`str/integer/boolean/obj/list`）。
   请求体构造用 `serde_json::json!` 或 `Json`。
3. HTTP：连接器持有 `wenxi_http::JsonHttp`（Clone），用 `get/post_json/post_form/peek` 等。
   出错后直接 `?` 传播 `AppResult`。
4. 连接器实现 `wenxi_core::CloudConnector` trait（async_trait）。
   构造函数至少接受 `http: JsonHttp`；可选依赖用 `Option<Arc<dyn ...>>` 或 builder。
5. 保持原协议细节（URL/参数/请求头/加密/状态字段），不要编造接口。
6. 如果原实现过于庞大（如游客直链重试编排），可以保留主流程并返回
   `AppError::new("...")` 说明未实现分支，但不得静默改变成功路径的行为。
7. 每个 crate 完成后运行 `cargo check -p <crate>` 与 `cargo test -p <crate>`（如有测试）。
8. 不要修改其他 crate 的公共 API；如确需在 core/http 增补类型，先说明并在自己的 crate 内加扩展。
9. 不创建 git commit / push。
