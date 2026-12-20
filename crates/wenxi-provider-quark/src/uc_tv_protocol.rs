//! Port of `lib/data/providers/uc_tv_protocol.dart`.

use std::collections::HashMap;
use std::sync::OnceLock;

use base64::Engine;
use md5::{Digest, Md5};
use regex::Regex;
use serde_json::{json, Value};
use sha2::Sha256;
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{Json, JsonExt};
use wenxi_core::models::{CloudFile, CloudPlatform, DownloadSpec};
use wenxi_http::{HttpResult, JsonHttp, RequestBody};

use crate::cloud::NowFn;
use crate::util::{has_control, normalize_credential, parse_i64_opt, Params};

pub const API: &str = "https://open-api-drive.uc.cn";
pub const TOKEN_API: &str = "https://api.extscreen.com/ucdrive/token";
pub const CLIENT_ID: &str = "5acf882d27b74502b7040b0c65519aa7";
const SIGN_KEY: &str = "l3srvtd7p42l0d0x1u8d7yc8ye9kki4d";
pub const USER_AGENT: &str = "Mozilla/5.0 (Linux; U; Android 13; zh-cn; M2004J7AC Build/UKQ1.231108.001) AppleWebKit/533.1 (KHTML, like Gecko) Mobile Safari/533.1";

#[derive(Debug, Clone)]
pub struct UcTvQrCode {
    pub query_token: String,
    pub image: Vec<u8>,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct UcTvTokens {
    pub access: String,
    pub refresh: String,
    pub expires_at: i64,
}

/// UC's TV protocol is separate from the Cookie-based web connector.
/// Only the token exchange uses Extscreen, over HTTPS without redirects.
#[derive(Clone)]
pub struct UcTvProtocol {
    pub http: JsonHttp,
    pub now: NowFn,
}

fn range_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^bytes 0-(\d+)/(\d+)$").unwrap())
}

fn data_uri_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^data:image/(?:png|jpe?g);base64,").unwrap())
}

impl UcTvProtocol {
    pub fn new(http: JsonHttp, now: NowFn) -> Self {
        Self { http, now }
    }

    fn now_ms(&self) -> i64 {
        (self.now)()
    }

    pub fn valid_secret(value: &str) -> bool {
        !value.is_empty() && value.len() <= 16384 && !has_control(value, true) && !value.chars().any(|c| c.is_whitespace())
    }

    pub fn valid_device(value: &str) -> bool {
        let re = Regex::new(r"^[a-fA-F0-9]{32}$").unwrap();
        re.is_match(value)
    }

    fn device_parameters(device: &str, timestamp: i64) -> AppResult<Params> {
        require(
            Self::valid_device(device),
            "UC TV 设备信息无效，请重新扫码",
        )?;
        let mut params = Params::new();
        let req_id = hex::encode(Md5::digest(format!("{}{}", device, timestamp).as_bytes()));
        params.set("req_id", req_id);
        params.set("app_ver", "1.7.2.2");
        params.set("device_id", device);
        params.set("device_brand", "Xiaomi");
        params.set("platform", "tv");
        params.set("device_name", "M2004J7AC");
        params.set("device_model", "M2004J7AC");
        params.set("build_device", "M2004J7AC");
        params.set("build_product", "M2004J7AC");
        params.set("device_gpu", "Adreno (TM) 550");
        params.set("activity_rect", "{}");
        params.set("channel", "UCTVOFFICIALWEB");
        Ok(params)
    }

    async fn get(
        &self,
        path: &str,
        device: &str,
        extra: &[(&str, String)],
        access: Option<&str>,
    ) -> AppResult<HttpResult> {
        self.http.checkpoint()?;
        let timestamp = self.now_ms();
        let mut params = Self::device_parameters(device, timestamp)?;
        if let Some(access) = access.filter(|value| !value.is_empty()) {
            params.set("access_token", access);
        }
        params.extend(extra);
        let url = params.url(&format!("{}{}", API, path));
        let mut headers = HashMap::new();
        headers.insert(
            "Accept".to_string(),
            "application/json, text/plain, */*".to_string(),
        );
        headers.insert("User-Agent".to_string(), USER_AGENT.to_string());
        headers.insert("x-pan-tm".to_string(), timestamp.to_string());
        let sign = format!("GET&{}&{}&{}", path, timestamp, SIGN_KEY);
        headers.insert(
            "x-pan-token".to_string(),
            hex::encode(Sha256::digest(sign.as_bytes())),
        );
        headers.insert("x-pan-client-id".to_string(), CLIENT_ID.to_string());
        let result = self
            .http
            .request("GET", &url, None, &headers, false, None)
            .await?;
        self.http.checkpoint()?;
        Ok(result)
    }

    fn success(response: &HttpResult, data: &Json) -> bool {
        response.successful()
            && data.contains_key("status")
            && matches!(data.integer_or("status", -1), 0 | 200)
            && data.integer("errno") == 0
    }

    fn expired(response: &HttpResult, data: &Json) -> bool {
        response.status == 401 || matches!(data.integer("errno"), 10001 | 11001)
    }

    fn data(response: &HttpResult, message: &str) -> AppResult<Json> {
        let json = response.json()?;
        if Self::expired(response, &json) {
            return Err(AppError::uc_authorization_required(
                "UC TV 播放授权已失效，请重新扫码",
            ));
        }
        require(Self::success(response, &json), message)?;
        Ok(json)
    }

    pub async fn authorize(&self, device: &str) -> AppResult<UcTvQrCode> {
        let response = self
            .get(
                "/oauth/authorize",
                device,
                &[
                    ("auth_type", "code".to_string()),
                    ("client_id", CLIENT_ID.to_string()),
                    ("scope", "netdisk".to_string()),
                    ("qrcode", "1".to_string()),
                    ("qr_width", "460".to_string()),
                    ("qr_height", "460".to_string()),
                ],
                None,
            )
            .await?;
        let data = Self::data(&response, "获取 UC TV 授权二维码失败，请重试")?;
        let token = data.str("query_token");
        require(
            Self::valid_secret(&token),
            "UC 未返回有效授权凭据，请重新获取二维码",
        )?;
        let mut raw = data.str("qr_data");
        require(raw.len() <= 512 * 1024, "UC 返回的二维码数据过大，请重试")?;
        if raw.starts_with("data:") {
            require(
                data_uri_regex().is_match(&raw),
                "UC 返回的二维码格式无效，请重试",
            )?;
            if let Some(comma) = raw.find(',') {
                raw = raw[comma + 1..].to_string();
            }
        }
        let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        let image = base64::engine::general_purpose::STANDARD
            .decode(cleaned.as_bytes())
            .map_err(|_| AppError::new("UC 返回的二维码数据无效，请重试"))?;
        let png = image.len() > 24
            && image[..8] == [137, 80, 78, 71, 13, 10, 26, 10];
        let jpeg = image.len() > 4 && image[0] == 0xff && image[1] == 0xd8 && image[2] == 0xff;
        require(png || jpeg, "UC 返回的二维码图片无效，请重试")?;
        let lifetime = data.integer_or("expires_in", 300).clamp(1, 600);
        Ok(UcTvQrCode {
            query_token: token,
            image,
            expires_at: self.now_ms() + lifetime * 1000,
        })
    }

    /// Null means UC has not received the user's confirmation yet.
    pub async fn poll_code(&self, device: &str, query_token: &str) -> AppResult<Option<String>> {
        require(
            Self::valid_secret(query_token),
            "二维码已失效，请重新获取",
        )?;
        let response = self
            .get(
                "/oauth/code",
                device,
                &[
                    ("client_id", CLIENT_ID.to_string()),
                    ("scope", "netdisk".to_string()),
                    ("query_token", query_token.to_string()),
                ],
                None,
            )
            .await?;
        let data = response.json()?;
        if data.integer("errno") == 11003 {
            return Ok(None);
        }
        require(
            Self::success(&response, &data),
            "二维码已失效或授权未完成，请重新获取",
        )?;
        let code = data.str("code");
        if code.is_empty() {
            return Ok(None);
        }
        require(
            Self::valid_secret(&code),
            "UC 返回的授权码无效，请重新扫码",
        )?;
        Ok(Some(code))
    }

    pub async fn exchange(
        &self,
        device: &str,
        code: &str,
        refresh: &str,
    ) -> AppResult<UcTvTokens> {
        let has_code = !code.is_empty();
        let has_refresh = !refresh.is_empty();
        require(
            has_code != has_refresh
                && Self::valid_secret(if has_code { code } else { refresh }),
            "UC TV 授权信息不完整，请重新扫码",
        )?;
        self.http.checkpoint()?;
        let mut body = Json::new();
        for (key, value) in Self::device_parameters(device, self.now_ms())?.pairs() {
            body.insert(key.clone(), json!(value));
        }
        if has_code {
            body.insert("code".to_string(), json!(code));
        }
        if has_refresh {
            body.insert("refresh_token".to_string(), json!(refresh));
        }
        let mut headers = HashMap::new();
        headers.insert("Accept".to_string(), "application/json".to_string());
        headers.insert("User-Agent".to_string(), USER_AGENT.to_string());
        let response = self
            .http
            .request(
                "POST",
                TOKEN_API,
                Some(RequestBody::Text(
                    serde_json::to_string(&Value::Object(body))?,
                )),
                &headers,
                false,
                Some("application/json; charset=utf-8"),
            )
            .await?;
        self.http.checkpoint()?;
        let outer = response.json()?;
        let data = outer.obj("data");
        if has_refresh
            && (Self::expired(&response, &data)
                || data.integer("errno") == 11000
                || outer.integer("code") == 401)
        {
            return Err(AppError::uc_authorization_required(
                "UC TV 播放授权已失效，请重新扫码",
            ));
        }
        require(
            response.successful()
                && outer.integer("code") == 200
                && matches!(data.integer_or("status", -1), 0 | 200)
                && data.integer("errno") == 0,
            if !has_refresh {
                "UC TV 授权交换失败，请重新扫码；若持续失败，请稍后重试"
            } else {
                "UC TV 授权续期失败，请稍后重试或重新扫码"
            },
        )?;
        let access = data.str("access_token");
        let renewed_raw = data.str("refresh_token");
        let renewed = if renewed_raw.is_empty() {
            refresh.to_string()
        } else {
            renewed_raw
        };
        let lifetime = data.integer("expires_in");
        require(
            Self::valid_secret(&access)
                && Self::valid_secret(&renewed)
                && lifetime > 0
                && lifetime <= 366 * 24 * 60 * 60,
            "UC TV 返回的授权信息不完整，请重新扫码",
        )?;
        Ok(UcTvTokens {
            access,
            refresh: renewed,
            expires_at: self.now_ms() + lifetime * 1000,
        })
    }

    pub async fn user_info(&self, device: &str, access: &str) -> AppResult<Json> {
        require(Self::valid_secret(access), "UC TV 授权信息无效")?;
        let response = self
            .get(
                "/user",
                device,
                &[("method", "user_info".to_string())],
                Some(access),
            )
            .await?;
        let data = Self::data(&response, "UC TV 账号验证失败，请重新扫码")?;
        Ok(data.obj("data"))
    }

    pub async fn streaming(
        &self,
        device: &str,
        access: &str,
        fid: &str,
        name: &str,
    ) -> AppResult<DownloadSpec> {
        require(
            Self::valid_secret(access) && !fid.is_empty(),
            "UC TV 播放信息不完整",
        )?;
        let response = self
            .get(
                "/file",
                device,
                &[
                    ("method", "streaming".to_string()),
                    ("group_by", "source".to_string()),
                    ("fid", fid.to_string()),
                    ("resolution", "low,normal,high,super,2k,4k".to_string()),
                    ("support", "dolby_vision".to_string()),
                ],
                Some(access),
            )
            .await?;
        let json = Self::data(
            &response,
            "UC TV 无法读取此视频，请确认扫码账号与网页登录一致，并在 UC 中检查视频是否可播放",
        )?;
        let data = json.obj("data");
        require(
            data.str("fid").is_empty() || data.str("fid") == fid,
            "UC TV 返回的视频与所选文件不一致，请刷新列表",
        )?;
        require(
            matches!(data.get("video_info"), Some(Value::Array(_))),
            "UC TV 尚未返回视频画质，请稍后重试",
        )?;
        let mut available: Vec<Json> = data
            .list("video_info")
            .into_iter()
            .filter(|item| {
                let url = item.str("url");
                let parsed = url::Url::parse(&url).ok();
                let valid_url = parsed
                    .as_ref()
                    .map(|u| {
                        matches!(u.scheme(), "http" | "https")
                            && u.host_str().map(|h| !h.is_empty()).unwrap_or(false)
                            && u.username().is_empty()
                            && u.password().is_none()
                    })
                    .unwrap_or(false);
                let accessible = !item.contains_key("accessable") || item.integer("accessable") == 1;
                let same_fid = item.str("fid").is_empty() || item.str("fid") == fid;
                valid_url && accessible && same_fid
            })
            .collect();
        require(
            !available.is_empty(),
            "UC TV 暂无可播放画质，请在 UC 中确认转码进度和播放权限",
        )?;
        let rank = |resolution: &str| -> i64 {
            match resolution {
                "low" => 1,
                "normal" => 2,
                "high" => 3,
                "super" => 4,
                "2k" => 5,
                "4k" => 6,
                _ => 0,
            }
        };
        available.sort_by(|a, b| {
            let rank_order = rank(&b.str("resolution")).cmp(&rank(&a.str("resolution")));
            if rank_order != std::cmp::Ordering::Equal {
                return rank_order;
            }
            let b_pixels = b.integer("width") * b.integer("height");
            let a_pixels = a.integer("width") * a.integer("height");
            let pixels = b_pixels.cmp(&a_pixels);
            if pixels != std::cmp::Ordering::Equal {
                return pixels;
            }
            b.number("bitrate")
                .partial_cmp(&a.number("bitrate"))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let selected = &available[0];
        let size = selected.integer("size");
        Ok(DownloadSpec {
            url: selected.str("url"),
            file_name: name.to_string(),
            expected_size: if size > 0 { size } else { 0 },
            ..Default::default()
        })
    }

    pub async fn download(
        &self,
        device: &str,
        access: &str,
        fid: &str,
        file: &CloudFile,
        current_cookie: Option<&str>,
    ) -> AppResult<DownloadSpec> {
        require(
            Self::valid_secret(access) && !fid.is_empty(),
            "UC 原文件下载授权信息不完整",
        )?;
        let response = self
            .get(
                "/file",
                device,
                &[
                    ("method", "download".to_string()),
                    ("group_by", "source".to_string()),
                    ("fid", fid.to_string()),
                    ("resolution", "low,normal,high,super,2k,4k".to_string()),
                    ("support", "dolby_vision".to_string()),
                ],
                Some(access),
            )
            .await?;
        let json = Self::data(
            &response,
            "UC 无法取得原文件，请确认授权账号与网页登录一致，并检查该文件的下载权限",
        )?;
        let data = json.obj("data");
        require(
            data.str("fid") == fid,
            "UC 返回的下载文件与所选文件不一致，请刷新列表",
        )?;
        let size = parse_i64_opt(&data.str("size"));
        require(
            matches!(size, Some(value) if value >= 0 && (file.size <= 0 || value == file.size)),
            "UC 返回的原文件大小与列表不一致，请刷新列表后重试",
        )?;
        let url = data.str("download_url");
        let parsed = url::Url::parse(&url).ok();
        let host = parsed
            .as_ref()
            .and_then(|u| u.host_str())
            .unwrap_or("")
            .to_string();
        let valid_url = parsed
            .as_ref()
            .map(|u| {
                matches!(u.scheme(), "http" | "https")
                    && !u.host_str().map(|h| h.is_empty()).unwrap_or(true)
                    && u.username().is_empty()
                    && u.password().is_none()
            })
            .unwrap_or(false);
        require(valid_url, "UC 未返回有效的原文件下载地址")?;
        let mut headers: HashMap<String, String> = HashMap::new();
        if host == "uc.cn" || host.ends_with(".uc.cn") {
            if let Some(cookie) = current_cookie.filter(|value| !value.is_empty()) {
                headers.insert(
                    "Cookie".to_string(),
                    normalize_credential(CloudPlatform::Uc, cookie)?,
                );
            }
        }
        let mut probe_headers = headers.clone();
        probe_headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        let probe = self.http.peek(&url, &probe_headers, 2, true).await?;
        self.http.checkpoint()?;
        let encoding = probe.header("content-encoding").to_lowercase();
        let length = parse_i64_opt(&probe.header("content-length"));
        let content_range = probe.header("content-range");
        let mut total: Option<i64> = None;
        if probe.status == 206 {
            if let Some(caps) = range_regex().captures(&content_range) {
                let end = parse_i64_opt(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
                let remote = parse_i64_opt(caps.get(2).map(|m| m.as_str()).unwrap_or(""));
                if let (Some(end), Some(remote)) = (end, remote) {
                    let expected_end = if remote == 1 { 0 } else { 1 };
                    if remote > 0
                        && end == expected_end
                        && (length.is_none() || length == Some(end + 1))
                    {
                        total = Some(remote);
                    }
                }
            }
        } else if probe.status == 200 {
            if let Some(length) = length {
                if length >= 0 {
                    total = Some(length);
                }
            }
        } else if probe.status == 416 && content_range == "bytes */0" {
            total = Some(0);
        }
        let valid_response = (encoding.is_empty() || encoding == "identity") && total.is_some();
        require(
            valid_response,
            format!("UC 原文件长度检查失败（HTTP {}），请重试", probe.status),
        )?;
        let total = total.unwrap();
        let size = size.unwrap();
        require(
            total == size,
            "UC 授权下载返回的内容与原文件大小不一致，可能受到原站下载限制；可在文件菜单选择「下载可播放版本」，或使用 UC 官方客户端",
        )?;
        Ok(DownloadSpec {
            url,
            file_name: file.name.clone(),
            expected_size: total,
            checksum_type: file.hash_type.clone(),
            checksum_value: file.hash_value.clone(),
            headers,
            ..Default::default()
        })
    }
}
