//! Port of `lib/data/providers/baidu_playback.dart`.
//!
//! Built-in Baidu App/DLNA video requests. API credentials and media headers
//! are separate; no account or signed URL is cached across playback requests.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Instant;

use regex::Regex;
use serde_json::json;

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{now_millis, BrowseSession, CloudFile, DownloadSpec};
use wenxi_http::{HttpResult, JsonHttp};

use crate::auth::cookie_value;
use crate::crypto::sha1_hex;
use crate::http_helpers::query_from_json;

pub const APP_USER_AGENT: &str =
    "netdisk;13.35.7;24031PN0DC;android-android;12;JSbridge4.4.0;jointBridge;1.1.0;";
pub const MEDIA_USER_AGENT: &str =
    "com.android.chrome/131.0.6778.200 (Linux;Android 10) AndroidXMedia3/1.5.1";
pub const WEB_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
pub const DLNA_USER_AGENT: &str = "netdisk;P2SP;2.2.91.136;android-android;";
const DLNA_DEVICE: &str = "73CED981D0F186D12BC18CAE1684FFD5|VSRCQTF6W";
const DLNA_VERSION: &str = "11.30.2";

/// Internal error split: `Unavailable` can be retried on the alternate route,
/// `Fatal` is a login/validation failure that must propagate unchanged.
#[derive(Debug)]
enum PErr {
    Unavailable(AppError),
    Fatal(AppError),
}

impl From<AppError> for PErr {
    fn from(value: AppError) -> Self {
        PErr::Fatal(value)
    }
}

impl PErr {
    fn into_app(self) -> AppError {
        match self {
            PErr::Unavailable(error) | PErr::Fatal(error) => error,
        }
    }
}

fn unavailable(message: impl Into<String>) -> PErr {
    PErr::Unavailable(AppError::new(message))
}

fn fatal(message: impl Into<String>) -> PErr {
    PErr::Fatal(AppError::new(message))
}

fn redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn has_control(value: &str) -> bool {
    value.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}')
}

/// Built-in Baidu App/DLNA video client.
pub struct BaiduPlaybackClient {
    http: JsonHttp,
}

impl BaiduPlaybackClient {
    pub fn new(http: JsonHttp) -> Self {
        Self { http }
    }

    /// Personal video: DLNA `mediainfo` first, then `VideoURL` fallback.
    pub async fn personal(&self, file: &CloudFile, cookie: &str) -> AppResult<DownloadSpec> {
        let path = if !file.token.is_empty() {
            file.token.clone()
        } else if file.id.starts_with('/') {
            file.id.clone()
        } else {
            String::new()
        };
        if !path.starts_with('/') {
            return Err(AppError::new("百度视频缺少文件路径，请刷新文件列表"));
        }
        let mut failure: Option<AppError> = None;
        for alternate in [false, true] {
            let parameters = if alternate {
                as_json(&json!({
                    "type": "VideoURL",
                    "path": path,
                    "fs_id": file.id,
                    "devuid": "0%1",
                    "clienttype": 1,
                    "channel": "android_15_25010PN30C_bd-netdisk_1523a",
                    "nom3u8": 1,
                    "dlink": 1,
                    "media": 1,
                    "origin": "dlna",
                }))
            } else {
                as_json(&json!({
                    "type": "M3U8_FLV_264_480",
                    "path": path,
                    "origin": "dlna",
                    "check_blue": 1,
                    "app_id": 250528,
                    "devuid": format!(
                        "{}|{}",
                        wenxi_core::models::new_id().replace('-', "").to_uppercase(),
                        wenxi_core::models::new_id().replace('-', "").chars().take(9).collect::<String>().to_uppercase()
                    ),
                    "clienttype": 80,
                    "channel": "android_12_V2238A_bd-netdisk_1024266g",
                    "network_type": "wifi",
                    "version": "12.11.9",
                }))
            };
            let route = if alternate { "mediainfo_video_url" } else { "mediainfo_dlna" };
            match self
                .personal_attempt(file, cookie, &parameters, alternate, route)
                .await
            {
                Ok(spec) => return Ok(spec),
                Err(PErr::Unavailable(error)) => failure = Some(error),
                Err(PErr::Fatal(error)) => return Err(error),
            }
        }
        Err(failure.unwrap_or_else(|| AppError::new("百度视频播放接口暂不可用，请稍后重试")))
    }

    async fn personal_attempt(
        &self,
        file: &CloudFile,
        cookie: &str,
        parameters: &Json,
        alternate: bool,
        route: &str,
    ) -> Result<DownloadSpec, PErr> {
        let mut headers = HashMap::new();
        headers.insert("Cookie".to_string(), cookie.to_string());
        headers.insert(
            "User-Agent".to_string(),
            if alternate { WEB_USER_AGENT } else { APP_USER_AGENT }.to_string(),
        );
        headers.insert(
            "Referer".to_string(),
            "https://pan.baidu.com/disk/main".to_string(),
        );
        headers.insert(
            "Accept".to_string(),
            "application/json, text/plain, */*".to_string(),
        );
        let url = query_from_json("https://pan.baidu.com/api/mediainfo", parameters);
        let elapsed = Instant::now();
        let response = self
            .http
            .request("GET", &url, None, &headers, false, None)
            .await
            .map_err(|error| {
                if error.retryable {
                    PErr::Unavailable(error)
                } else {
                    PErr::Fatal(error)
                }
            })?;
        let data = self.data(&response)?;
        let dlink = self.dlink(&data, &file.id).map_err(PErr::into_app)?;
        let mut media_headers = HashMap::new();
        media_headers.insert(
            "User-Agent".to_string(),
            if alternate { "netdisk" } else { MEDIA_USER_AGENT }.to_string(),
        );
        media_headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        self.media(
            &dlink,
            file,
            &media_headers,
            route,
            &response,
            &data,
            elapsed,
        )
        .await
    }

    /// Share video via the DLNA share/list signature flow.
    pub async fn share(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        cookie: &str,
        sekey: &str,
    ) -> AppResult<DownloadSpec> {
        let bduss = cookie_value(cookie, "BDUSS");
        if bduss.is_empty() {
            return Err(AppError::login_required("百度视频播放需要登录账号"));
        }
        let numeric = Regex::new(r"^[1-9]\d*$").unwrap();
        if !numeric.is_match(&session.meta("shareId"))
            || !numeric.is_match(&session.meta("uk"))
            || !numeric.is_match(&file.id)
        {
            return Err(AppError::new("百度分享视频信息不完整，请重新解析分享"));
        }
        let elapsed = Instant::now();
        let user_query = as_json(&json!({
            "appname": "baiduboxapp",
            "fields": serde_json::to_string(&vec!["uid"]).unwrap_or_default(),
            "client": "",
            "clientfrom": "",
            "lang": "zh-cn",
            "tpl": "",
            "ttt": "",
        }));
        let mut user_headers = HashMap::new();
        user_headers.insert("Cookie".to_string(), cookie.to_string());
        user_headers.insert("User-Agent".to_string(), WEB_USER_AGENT.to_string());
        user_headers.insert(
            "Accept".to_string(),
            "application/json, text/plain, */*".to_string(),
        );
        let user_response = self
            .http
            .request(
                "GET",
                &query_from_json("https://mbd.baidu.com/userx/v1/info/get", &user_query),
                None,
                &user_headers,
                false,
                None,
            )
            .await?;
        let user = self.data(&user_response).map_err(PErr::into_app)?;
        let uid = user.obj("data").obj("fields").str("uid");
        if !numeric.is_match(&uid) {
            return Err(AppError::new("百度未返回账号 UID，请重新网页登录"));
        }
        let time = now_millis().to_string();
        let hash = sha1_hex(bduss.as_bytes());
        let rand = sha1_hex(
            format!(
                "{hash}{uid}ebrcUYiuxaZv2XGu7KIYKxUrqfnOfpDF{time}{DLNA_DEVICE}{DLNA_VERSION}ae5821440fab5e1a61a025f014bd8972"
            )
            .as_bytes(),
        );
        let list_query = as_json(&json!({
            "shareid": session.meta("shareId"),
            "uk": session.meta("uk"),
            "fid": file.id,
            "sekey": sekey,
            "origin": "dlna",
            "devuid": DLNA_DEVICE,
            "clienttype": 1,
            "channel": "android_12_zhao_bd-netdisk_1024266h",
            "version": DLNA_VERSION,
            "time": time,
            "rand": rand,
        }));
        let mut list_headers = HashMap::new();
        list_headers.insert("Cookie".to_string(), cookie.to_string());
        list_headers.insert("User-Agent".to_string(), DLNA_USER_AGENT.to_string());
        list_headers.insert("Referer".to_string(), "https://pan.baidu.com/".to_string());
        list_headers.insert(
            "Accept".to_string(),
            "application/json, text/plain, */*".to_string(),
        );
        let response = self
            .http
            .request(
                "GET",
                &query_from_json("https://pan.baidu.com/share/list", &list_query),
                None,
                &list_headers,
                false,
                None,
            )
            .await?;
        let data = self.data(&response).map_err(PErr::into_app)?;
        let code = data.integer_or("errno", data.integer("error_code"));
        if code != 0 {
            return Err(AppError::new("百度分享视频取链失败，请重新解析分享或稍后重试"));
        }
        let dlink = self.dlink(&data, &file.id).map_err(PErr::into_app)?;
        let mut media_headers = HashMap::new();
        media_headers.insert("User-Agent".to_string(), DLNA_USER_AGENT.to_string());
        media_headers.insert("Referer".to_string(), "https://pan.baidu.com/".to_string());
        media_headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        self.media(
            &dlink,
            file,
            &media_headers,
            "share_dlna",
            &response,
            &data,
            elapsed,
        )
        .await
        .map_err(PErr::into_app)
    }

    fn data(&self, result: &HttpResult) -> Result<Json, PErr> {
        if result.status == 401 {
            return Err(PErr::Fatal(AppError::login_required(
                "百度登录已失效，请重新网页登录",
            )));
        }
        if result.body.chars().count() > 512 * 1024 {
            return Err(fatal("百度视频接口响应过大"));
        }
        let data = match result.json() {
            Ok(data) => data,
            Err(_) => {
                return Err(unavailable(format!(
                    "百度视频接口响应异常（HTTP {}）",
                    result.status
                )))
            }
        };
        let code = data.integer_or("errno", data.integer("error_code"));
        if code == -6 {
            return Err(PErr::Fatal(AppError::login_required(
                "百度登录已失效，请重新网页登录",
            )));
        }
        if code == -9 || code == 31066 {
            return Err(PErr::Fatal(AppError::new(
                "百度视频文件或分享已失效，请刷新列表",
            )));
        }
        if !result.successful() && result.status != 400 {
            return Err(unavailable(format!(
                "百度视频接口暂不可用（HTTP {}）",
                result.status
            )));
        }
        Ok(data)
    }

    fn dlink(&self, data: &Json, file_id: &str) -> Result<String, PErr> {
        let mut entries: Vec<Json> = Vec::new();
        if let Some(serde_json::Value::Object(_)) = data.get("info") {
            entries.push(data.obj("info"));
        }
        entries.extend(data.list("info"));
        entries.extend(data.list("list"));
        if let Some(serde_json::Value::String(_)) = data.get("dlink") {
            entries.push(data.clone());
        }
        fn id_of(item: &Json) -> String {
            let first = item.str("fs_id");
            if first.is_empty() {
                item.str("fid")
            } else {
                first
            }
        }
        let identified: Vec<Json> = entries
            .iter()
            .filter(|entry| !id_of(entry).is_empty())
            .cloned()
            .collect();
        if !identified.is_empty() && !identified.iter().any(|entry| id_of(entry) == file_id) {
            return Err(fatal("百度返回的视频标识不一致，请刷新列表"));
        }
        let candidates: Vec<Json> = if identified.is_empty() {
            entries
        } else {
            identified
                .into_iter()
                .filter(|entry| id_of(entry) == file_id)
                .collect()
        };
        for entry in candidates {
            let url = entry.str("dlink").trim().to_string();
            if !url.is_empty() {
                return Ok(self.url(&url)?.to_string());
            }
        }
        Err(unavailable("百度没有返回视频播放链接，请稍后重试"))
    }

    fn url(&self, value: &str) -> Result<url::Url, PErr> {
        let parsed = url::Url::parse(value).ok();
        let host = parsed
            .as_ref()
            .and_then(|uri| uri.host_str())
            .unwrap_or("")
            .to_lowercase();
        let allowed = ["baidu.com", "baidupcs.com", "baidubce.com"]
            .iter()
            .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")));
        let valid = parsed.is_some()
            && matches!(parsed.as_ref().unwrap().scheme(), "http" | "https")
            && parsed.as_ref().unwrap().username().is_empty()
            && parsed.as_ref().unwrap().password().is_none()
            && !has_control(value)
            && allowed;
        if !valid {
            return Err(fatal("百度返回的视频地址无效"));
        }
        Ok(parsed.unwrap())
    }

    #[allow(clippy::too_many_arguments)]
    async fn media(
        &self,
        address: &str,
        file: &CloudFile,
        headers: &HashMap<String, String>,
        route: &str,
        response: &HttpResult,
        data: &Json,
        _elapsed: Instant,
    ) -> Result<DownloadSpec, PErr> {
        let mut uri = self.url(address)?;
        for redirects in 0..=5 {
            let probe = self
                .http
                .peek(&uri.to_string(), headers, 1024, false)
                .await
                .map_err(|error| {
                    if error.retryable {
                        PErr::Unavailable(error)
                    } else {
                        PErr::Fatal(error)
                    }
                })?;
            if redirect_status(probe.status) {
                let location = probe.header("location");
                if location.is_empty() || redirects >= 5 {
                    return Err(fatal("百度视频地址跳转失败"));
                }
                let joined = uri
                    .join(&location)
                    .map_err(|_| fatal("百度返回的视频地址无效"))?;
                let next = self.url(joined.as_str())?;
                if uri.scheme() == "https" && next.scheme() != "https" {
                    return Err(fatal("百度视频地址跳转无效"));
                }
                uri = next;
                continue;
            }
            if !matches!(probe.status, 200 | 206) || probe.body.is_empty() {
                return Err(unavailable(format!(
                    "百度视频地址暂不可用（HTTP {}）",
                    probe.status
                )));
            }
            let encoding = probe.header("content-encoding").trim().to_lowercase();
            if !encoding.is_empty() && encoding != "identity" {
                return Err(unavailable("百度视频地址未返回原始字节，请稍后重试"));
            }
            let content_type = probe.header("content-type").to_lowercase();
            let text = probe.body.trim_start();
            static ERROR_PAGE: OnceLock<Regex> = OnceLock::new();
            let error_page = ERROR_PAGE
                .get_or_init(|| Regex::new(r"(?i)^(?:<!doctype\s+html|<html\b|\{)").unwrap());
            if content_type.contains("text/html")
                || content_type.contains("json")
                || error_page.is_match(text)
            {
                return Err(unavailable("百度视频地址返回了错误页面，请稍后重试"));
            }
            let playlist =
                content_type.contains("mpegurl") || text.starts_with("#EXTM3U");
            let mut size: i64 = 0;
            if !playlist {
                if probe.status == 206 {
                    static RANGE: OnceLock<Regex> = OnceLock::new();
                    let range_re =
                        RANGE.get_or_init(|| Regex::new(r"(?i)^bytes 0-(\d+)/(\d+)$").unwrap());
                    let content_range = probe.header("content-range");
                    let Some(caps) = range_re.captures(&content_range) else {
                        return Err(fatal("百度视频分段响应无效"));
                    };
                    let end: i64 = caps[1].parse().unwrap_or(-1);
                    size = caps[2].parse().unwrap_or(0);
                    let expected_end = (size - 1).clamp(0, 1023);
                    if size <= 0 || end != expected_end {
                        return Err(fatal("百度视频分段响应无效"));
                    }
                } else {
                    size = probe
                        .header("content-length")
                        .trim()
                        .parse::<i64>()
                        .unwrap_or(0);
                }
                if file.size > 0 && size > 0 && size != file.size {
                    return Err(fatal("百度视频大小已变化，请刷新文件列表"));
                }
            }
            let _ = (route, response, data);
            let expected_size = if playlist {
                0
            } else if size > 0 {
                size
            } else {
                file.size
            };
            let mut spec = DownloadSpec::new(address.to_string(), file.name.clone());
            spec.headers = headers.clone();
            spec.expected_size = expected_size;
            spec.checksum_type = if playlist { None } else { file.hash_type.clone() };
            spec.checksum_value = if playlist {
                None
            } else {
                file.hash_value.clone()
            };
            spec.profile = Some("baidu".to_string());
            return Ok(spec);
        }
        Err(fatal("百度视频地址跳转过多"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_url_validation_rejects_foreign_hosts() {
        let client = BaiduPlaybackClient::new(JsonHttp::new());
        assert!(client.url("https://d.pcs.baidu.com/file/abc").is_ok());
        assert!(client.url("https://pan.baidu.com/share/x").is_ok());
        assert!(client.url("https://evil.example/x").is_err());
        assert!(client.url("https://pan.baidu.com/x#frag").is_ok());
        assert!(client.url("javascript:alert(1)").is_err());
    }

    #[test]
    fn dlink_matches_file_id_and_rejects_mismatch() {
        let client = BaiduPlaybackClient::new(JsonHttp::new());
        let data = as_json(&json!({
            "list": [
                {"fs_id": "1", "dlink": "https://d.pcs.baidu.com/a"},
                {"fs_id": "2", "dlink": "https://d.pcs.baidu.com/b"}
            ]
        }));
        assert_eq!(
            client.dlink(&data, "2").unwrap(),
            "https://d.pcs.baidu.com/b"
        );
        assert!(client.dlink(&data, "3").is_err());
        let direct = as_json(&json!({"dlink": "https://d.pcs.baidu.com/direct"}));
        assert_eq!(
            client.dlink(&direct, "9").unwrap(),
            "https://d.pcs.baidu.com/direct"
        );
    }
}
