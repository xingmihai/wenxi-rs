//! Port of `lib/data/providers/quark_mobile_transfer.dart` and
//! `lib/platform/quark_transfer_device.dart`.

use std::collections::HashMap;
use std::time::Duration;

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes128;
use base64::Engine;
use md5::{Digest, Md5};
use regex::Regex;
use serde_json::{json, Value};
use wenxi_core::error::{require, AppError};
use wenxi_core::json::{objects, Json, JsonExt};
use wenxi_core::models::{BrowseSession, CloudFile};
use wenxi_http::JsonHttp;

use crate::cloud::{NowFn, Session};
use crate::util::{has_control, percent_decode, Params};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

const CLIENT_VERSION: &str = "7.4.5.680";
const PRODUCT: &str = "ucpro";
/// `35656533663237333437343566373337` hex-decoded.
const KEY_BYTES: [u8; 16] = [
    0x35, 0x65, 0x65, 0x33, 0x66, 0x32, 0x37, 0x33, 0x34, 0x37, 0x34, 0x35, 0x66, 0x37, 0x33,
    0x37,
];

pub(crate) fn aes_cbc(encrypt: bool, data: &[u8], key: &[u8], iv: &[u8]) -> Vec<u8> {
    if encrypt {
        let mut buffer = vec![0u8; data.len() + 16];
        buffer[..data.len()].copy_from_slice(data);
        let encrypted = Aes128CbcEnc::new_from_slices(key, iv)
            .expect("valid key/iv")
            .encrypt_padded_mut::<Pkcs7>(&mut buffer, data.len())
            .expect("valid padding buffer");
        encrypted.to_vec()
    } else {
        let mut buffer = data.to_vec();
        let decrypted = Aes128CbcDec::new_from_slices(key, iv)
            .expect("valid key/iv")
            .decrypt_padded_mut::<Pkcs7>(&mut buffer)
            .expect("valid padded ciphertext");
        decrypted.to_vec()
    }
}

pub(crate) fn encrypt_plain(plain: &str) -> String {
    let mut wire = vec![0u8, 4u8];
    if !plain.is_empty() {
        wire.extend_from_slice(&aes_cbc(true, plain.as_bytes(), &KEY_BYTES, &KEY_BYTES));
    }
    base64::engine::general_purpose::STANDARD.encode(wire)
}

/// Key4 wire format verified against the supplied native/Python vectors.
/// Account credentials are decoded in memory and never written to the vault.
#[derive(Debug, Clone)]
pub(crate) struct QuarkMobileAuth {
    ticket: String,
    uid: String,
    nickname: String,
}

impl QuarkMobileAuth {
    pub(crate) fn from_kps(value: &str) -> Result<Self, MobileError> {
        let inner = || -> Option<Self> {
            // Decoding exactly once also supports an escaped official response.
            let decoded = percent_decode(value)?;
            let wire = base64::engine::general_purpose::STANDARD
                .decode(decoded.as_bytes())
                .ok()?;
            if wire.len() < 18 || wire[0] != 0 || wire[1] != 4 || (wire.len() - 2) % 16 != 0 {
                return None;
            }
            let plain_bytes = aes_cbc(false, &wire[2..], &KEY_BYTES, &KEY_BYTES);
            let plain = String::from_utf8(plain_bytes).ok()?;
            if !plain.starts_with("token=") {
                return None;
            }
            let uid_at = plain[6..].find("&uid=").map(|offset| offset + 6)?;
            let nickname_at = plain[uid_at + 5..]
                .find("&nickname=")
                .map(|offset| offset + uid_at + 5)?;
            if uid_at <= 6 || nickname_at <= uid_at + 5 {
                return None;
            }
            Some(Self {
                ticket: plain[6..uid_at].to_string(),
                uid: plain[uid_at + 5..nickname_at].to_string(),
                nickname: plain[nickname_at + 10..].to_string(),
            })
        };
        inner().ok_or_else(|| MobileError::unavailable("mobilekps"))
    }

    pub(crate) fn sign(&self, milliseconds: i64) -> Result<HashMap<String, String>, MobileError> {
        let stamp = milliseconds.to_string();
        let stamp_re = Regex::new(r"^[0-9]{6,}$").unwrap();
        if !stamp_re.is_match(&stamp) {
            return Err(MobileError::unavailable("timestamp"));
        }
        let first = &stamp[..5];
        let last = stamp[stamp.len() - 1..].to_string();
        let material = format!("{}{}{}{}{}", first, self.ticket, self.uid, self.nickname, last);
        let digest = hex::encode(Md5::digest(material.as_bytes())).to_uppercase();
        let mut out = HashMap::new();
        out.insert(
            "kps".to_string(),
            encrypt_plain(&format!(
                "token={}&uid={}&nickname={}",
                self.ticket, self.uid, self.nickname
            )),
        );
        out.insert("sign".to_string(), encrypt_plain(&digest));
        out.insert("vcode".to_string(), stamp);
        Ok(out)
    }
}

/// A confirmed failure permits the existing web route to take over.
#[derive(Debug, Clone)]
pub(crate) enum MobileError {
    Unavailable {
        stage: String,
        code: Option<i64>,
        status: Option<i64>,
    },
    Pending,
    App(AppError),
}

impl MobileError {
    pub fn unavailable(stage: &str) -> Self {
        MobileError::Unavailable {
            stage: stage.to_string(),
            code: None,
            status: None,
        }
    }

    pub fn unavailable_with(
        stage: &str,
        code: Option<i64>,
        status: Option<i64>,
    ) -> Self {
        MobileError::Unavailable {
            stage: stage.to_string(),
            code,
            status,
        }
    }

    pub fn into_app(self) -> AppError {
        match self {
            MobileError::Unavailable { .. } => AppError::new("夸克移动转存暂不可用"),
            MobileError::Pending => AppError::new(
                "夸克已提交转存，结果暂未确认，请稍后刷新目标目录；未重复提交",
            ),
            MobileError::App(error) => error,
        }
    }
}

const URI_COMPONENT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'!')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b'*');

/// Only the verified Android signing/profile protocol is implemented.
#[derive(Debug, Clone)]
pub struct QuarkTransferDeviceInfo {
    pub model: String,
    pub os_version: String,
    pub screen_width: i64,
    pub screen_height: i64,
    pub locale: String,
    pub network_transport: String,
    pub cellular_subtype: i64,
}

impl QuarkTransferDeviceInfo {
    pub(crate) fn language(&self) -> String {
        if self.locale.is_empty() {
            String::new()
        } else {
            self.locale
                .split('-')
                .next()
                .unwrap_or("")
                .to_lowercase()
        }
    }

    fn network_parameters(&self) -> Vec<(String, String)> {
        match self.network_transport.as_str() {
            "wifi" => vec![
                ("nt".to_string(), "5".to_string()),
                ("nw".to_string(), "0".to_string()),
            ],
            "cellular" if self.cellular_subtype == 13 => vec![
                ("nt".to_string(), "6".to_string()),
                ("nw".to_string(), "4G".to_string()),
            ],
            "cellular" if self.cellular_subtype == 20 => vec![
                ("nt".to_string(), "7".to_string()),
                ("nw".to_string(), "5G".to_string()),
            ],
            _ => Vec::new(),
        }
    }

    pub(crate) fn parameters(&self) -> Params {
        let mut params = Params::new();
        params.set("device_model", self.model.clone());
        params.set("mi", self.model.clone());
        params.set(
            "ss",
            format!("{}x{}", self.screen_width, self.screen_height),
        );
        let language = self.language();
        if !language.is_empty() {
            params.set("la", language);
        }
        for (key, value) in self.network_parameters() {
            params.set(&key, value);
        }
        params
    }

    pub fn user_agent(&self) -> String {
        let model = percent_encoding::utf8_percent_encode(&self.model, URI_COMPONENT);
        format!(
            "Mozilla/5.0 (Linux; Android {}; {}) AppleWebKit/537.36 (KHTML, like Gecko) Quark/{} Mobile Safari/537.36",
            self.os_version, model, CLIENT_VERSION
        )
    }

    fn valid(&self) -> bool {
        let model = self.model.trim();
        let release = self.os_version.trim();
        let width = self.screen_width;
        let height = self.screen_height;
        let model_bad = model.is_empty()
            || model.len() > 128
            || has_control(model, false)
            || model.chars().any(|c| matches!(c, ';' | '(' | ')'));
        let release_re = Regex::new(r"^[0-9A-Za-z._-]{1,32}$").unwrap();
        let locale_re = Regex::new(r"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$").unwrap();
        let locale = self.locale.trim();
        !model_bad
            && release_re.is_match(release)
            && width > 0
            && height > 0
            && width <= 10000
            && height <= 10000
            && (locale.is_empty() || locale_re.is_match(locale))
    }
}

/// Read a fresh phone environment for each transfer; never persist the values.
/// In this port the environment is supplied by the caller (the Flutter app
/// used a platform channel), so the default device is unsupported on desktop.
#[derive(Debug, Clone, Default)]
pub struct QuarkTransferDevice {
    pub platform: String,
    supported: bool,
    info: Option<QuarkTransferDeviceInfo>,
}

impl QuarkTransferDevice {
    pub fn unsupported() -> Self {
        Self {
            platform: String::new(),
            supported: false,
            info: None,
        }
    }

    /// Validate and build an Android device descriptor from native data.
    pub fn android(mut info: QuarkTransferDeviceInfo) -> Option<Self> {
        info.model = info.model.trim().to_string();
        info.os_version = info.os_version.trim().to_string();
        info.locale = info.locale.trim().to_string();
        info.network_transport = info.network_transport.trim().to_lowercase();
        if !info.valid() {
            return None;
        }
        Some(Self {
            platform: "android".to_string(),
            supported: true,
            info: Some(info),
        })
    }

    pub fn supported(&self) -> bool {
        self.supported
    }

    pub async fn read(&self) -> Option<QuarkTransferDeviceInfo> {
        if !self.supported {
            None
        } else {
            self.info.clone()
        }
    }
}

/// Only share token/detail/save/task use the mobile host. Personal directories
/// and cleanup retain their existing PC interfaces and cookie refresh policy.
#[derive(Clone)]
pub(crate) struct QuarkMobileTransfer {
    pub transport: JsonHttp,
    pub device: QuarkTransferDevice,
    pub now: NowFn,
    pub task_delay: Duration,
}

impl QuarkMobileTransfer {
    pub(crate) fn new(
        transport: JsonHttp,
        device: QuarkTransferDevice,
        now: NowFn,
        task_delay: Duration,
    ) -> Self {
        Self {
            transport,
            device,
            now,
            task_delay,
        }
    }

    fn profile() -> Params {
        let mut params = Params::new();
        params.set("entry", "default_clouddrive");
        params.set("_t_group", "0:_s_vp:1");
        params.set("fr", "android");
        params.set("pf", "3300");
        params.set("bi", "35937");
        params.set("ve", CLIENT_VERSION);
        params.set("kt", "4");
        params.set("pr", PRODUCT);
        params.set("sv", "release");
        params.set("dt", "phone");
        params.set("data_from", "ucapi");
        params.set("app", "clouddrive");
        params.set("kkkk", "1");
        params
    }

    async fn call(
        &self,
        ctx: &mut Session,
        auth: &QuarkMobileAuth,
        device: &QuarkTransferDeviceInfo,
        path: &str,
        stage: &str,
        body: Option<&Value>,
        extra: &[(&str, String)],
        mutation: bool,
    ) -> Result<Json, MobileError> {
        ctx.checkpoint().await.map_err(MobileError::App)?;
        let mut params = Self::profile();
        for (key, value) in device.parameters().pairs() {
            params.set(key, value.clone());
        }
        params.extend(extra);
        let sign = auth.sign((self.now)())?;
        let mut sign_entries: Vec<(String, String)> = sign.into_iter().collect();
        sign_entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, value) in sign_entries {
            params.set(&key, value);
        }
        let base = format!("https://drive-m.quark.cn/1/clouddrive/{}", path);
        let url = params.url(&base);
        let mut headers = HashMap::new();
        headers.insert("Accept".to_string(), "application/json".to_string());
        headers.insert("User-Agent".to_string(), device.user_agent());
        headers.insert(
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        );
        let method = if body.is_some() { "POST" } else { "GET" };
        let body_text = body.map(|value| serde_json::to_string(value).unwrap_or_default());
        let response = self
            .transport
            .request(
                method,
                &url,
                body_text.clone().map(wenxi_http::RequestBody::Text),
                &headers,
                false,
                if body.is_some() {
                    Some("application/json; charset=utf-8")
                } else {
                    None
                },
            )
            .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                ctx.checkpoint().await.map_err(MobileError::App)?;
                // `request_not_sent` is approximated: connection failures never
                // reached the server, so the web fallback can safely take over.
                let request_not_sent = error.request_not_sent
                    || (error.kind == wenxi_core::error::ErrorKind::HttpConnection
                        && error.message.contains("网络连接失败"));
                if mutation && !request_not_sent {
                    return Err(MobileError::Pending);
                }
                return Err(MobileError::unavailable(stage));
            }
        };
        ctx.checkpoint().await.map_err(MobileError::App)?;
        let object = match response.json() {
            Ok(object) => object,
            Err(_) => {
                if mutation {
                    return Err(MobileError::Pending);
                }
                return Err(MobileError::unavailable_with(
                    stage,
                    None,
                    Some(response.status as i64),
                ));
            }
        };
        let code = object.integer_or("code", -1);
        if !response.successful() || object.integer("status") != 200 || code != 0 {
            if mutation && (code <= 0 || response.status >= 500) {
                return Err(MobileError::Pending);
            }
            return Err(MobileError::unavailable_with(
                stage,
                Some(code),
                Some(object.integer_or("status", response.status as i64)),
            ));
        }
        match object.get("data") {
            Some(Value::Object(_)) => Ok(object.obj("data")),
            _ => {
                if mutation {
                    Err(MobileError::Pending)
                } else {
                    Err(MobileError::unavailable(stage))
                }
            }
        }
    }

    async fn auth(&self, ctx: &mut Session) -> Result<QuarkMobileAuth, MobileError> {
        ctx.checkpoint().await.map_err(MobileError::App)?;
        let result: Result<QuarkMobileAuth, MobileError> = async {
            let headers = ctx.headers("", false);
            let response = ctx
                .get_request(
                    "https://pan.quark.cn/account/info?fr=pc&platform=pc",
                    &headers,
                )
                .await
                .map_err(|_| MobileError::unavailable("account"))?;
            ctx.checkpoint().await.map_err(MobileError::App)?;
            let info = response
                .json()
                .map_err(|_| MobileError::unavailable("account"))?;
            if !response.successful() || !info.boolean("success") {
                return Err(MobileError::unavailable("account"));
            }
            let mobilekps = info.obj("data").str("mobilekps");
            if mobilekps.is_empty() || mobilekps.len() > 32768 {
                return Err(MobileError::unavailable("mobilekps"));
            }
            QuarkMobileAuth::from_kps(&mobilekps)
        }
        .await;
        match result {
            Ok(auth) => Ok(auth),
            Err(error) => {
                ctx.checkpoint().await.map_err(MobileError::App)?;
                match error {
                    MobileError::Unavailable { .. } => Err(error),
                    _ => Err(MobileError::unavailable("account")),
                }
            }
        }
    }

    pub(crate) async fn save(
        &self,
        ctx: &mut Session,
        session: &BrowseSession,
        files: &[CloudFile],
        destination: &str,
    ) -> Result<Vec<String>, MobileError> {
        require(files.len() > 0, "请选择要转存的文件").map_err(MobileError::App)?;
        require(
            !session.meta("shareId").is_empty() && !destination.is_empty(),
            "分享或目标目录信息缺失，请重新打开文件列表",
        )
        .map_err(MobileError::App)?;
        ctx.checkpoint().await.map_err(MobileError::App)?;
        let device_info = self.device.read().await;
        ctx.checkpoint().await.map_err(MobileError::App)?;
        let device = device_info.ok_or_else(|| MobileError::unavailable("device"))?;
        let auth = self.auth(ctx).await?;
        let token_body = json!({
            "pwd_id": session.meta("shareId"),
            "passcode": session.meta("passcode"),
        });
        let token_data = self
            .call(
                ctx,
                &auth,
                &device,
                "share/sharepage/token",
                "token",
                Some(&token_body),
                &[],
                false,
            )
            .await?;
        let stoken = token_data.str("stoken");
        if stoken.is_empty() {
            return Err(MobileError::unavailable("token"));
        }
        let mut parents: Vec<String> = Vec::new();
        for file in files {
            let parent = if file.parent_id.is_empty() || file.parent_id == session.root_id {
                "0".to_string()
            } else {
                file.parent_id.clone()
            };
            if !parents.contains(&parent) {
                parents.push(parent);
            }
        }
        if parents.len() != 1 {
            return Err(MobileError::unavailable("selection"));
        }
        let parent = parents[0].clone();
        let mut entries: HashMap<String, Json> = HashMap::new();
        for page in 1..=100i64 {
            let detail_extra: Vec<(&str, String)> = vec![
                ("pwd_id", session.meta("shareId")),
                ("stoken", stoken.clone()),
                ("pdir_fid", parent.clone()),
                ("_page", page.to_string()),
                ("_size", "100".to_string()),
                ("_fetch_total", "1".to_string()),
                ("_sort", "file_type:asc,file_name:asc".to_string()),
            ];
            let data = self
                .call(
                    ctx,
                    &auth,
                    &device,
                    "share/sharepage/detail",
                    "detail",
                    None,
                    &detail_extra,
                    false,
                )
                .await?;
            let batch = match data.get("list") {
                Some(Value::Array(_)) => objects(data.get("list").unwrap()),
                _ => return Err(MobileError::unavailable("detail")),
            };
            let previous = entries.len();
            for item in &batch {
                let fid = item.str("fid");
                if !fid.is_empty() {
                    entries.insert(fid, item.clone());
                }
            }
            if files.iter().all(|file| entries.contains_key(&file.id)) {
                break;
            }
            if batch.len() < 100 || entries.len() == previous || page == 100 {
                return Err(MobileError::unavailable("selection"));
            }
        }
        let mut fresh: Vec<Json> = Vec::new();
        for file in files {
            let entry = entries
                .get(&file.id)
                .ok_or_else(|| MobileError::unavailable("selection"))?;
            let token_ok = !entry.str("share_fid_token").is_empty();
            let dir_ok = entry.boolean("dir") == file.is_directory;
            let size_ok = file.size <= 0 || entry.integer("size") == file.size;
            if !token_ok || !dir_ok || !size_ok {
                return Err(MobileError::unavailable("selection"));
            }
            fresh.push(entry.clone());
        }
        let save_body = json!({
            "scene": "link",
            "pwd_id": session.meta("shareId"),
            "stoken": stoken,
            "pdir_fid": if parent == "0" { String::new() } else { parent.clone() },
            "to_pdir_fid": destination,
            "save_all": false,
            "fid_list": fresh.iter().map(|item| item.str("fid")).collect::<Vec<_>>(),
            "fid_token_list": fresh.iter().map(|item| item.str("share_fid_token")).collect::<Vec<_>>(),
        });
        let saved = self
            .call(
                ctx,
                &auth,
                &device,
                "share/sharepage/save",
                "save",
                Some(&save_body),
                &[],
                true,
            )
            .await?;
        let task = saved.str("task_id");
        if task.is_empty() {
            return Err(MobileError::Pending);
        }
        for attempt in 0..20 {
            let task_extra: Vec<(&str, String)> = vec![
                ("task_id", task.clone()),
                ("retry_index", attempt.to_string()),
            ];
            let data = match self
                .call(
                    ctx,
                    &auth,
                    &device,
                    "task",
                    "task",
                    None,
                    &task_extra,
                    false,
                )
                .await
            {
                Ok(data) => data,
                Err(MobileError::Unavailable {
                    stage,
                    code,
                    status,
                }) => {
                    if code == Some(32003) {
                        return Err(MobileError::Unavailable {
                            stage,
                            code,
                            status,
                        });
                    }
                    if attempt == 19 {
                        return Err(MobileError::Pending);
                    }
                    tokio::time::sleep(self.task_delay).await;
                    continue;
                }
                Err(other) => return Err(other),
            };
            let status = data.integer("status");
            let task_status = data.integer("task_status");
            if matches!(status, 3 | 4) || matches!(task_status, 3 | 4) {
                return Err(MobileError::unavailable_with(
                    "task",
                    Some(data.integer("code")),
                    None,
                ));
            }
            if status == 2 || task_status == 2 || data.integer("finished_at") > 0 {
                let saved_as = data.obj("save_as");
                let ids = match saved_as
                    .get("save_as_top_fids")
                    .filter(|value| !value.is_null())
                {
                    Some(value) => Some(value.clone()),
                    None => saved_as.get("save_as_select_top_fids").cloned(),
                };
                let ids = match ids {
                    Some(Value::Array(items)) if !items.is_empty() => items,
                    _ => return Err(MobileError::Pending),
                };
                let mut result: Vec<String> = Vec::new();
                for id in ids {
                    let value = match &id {
                        Value::String(text) => text.clone(),
                        Value::Number(number) => match number.as_i64() {
                            Some(v) => v.to_string(),
                            None => return Err(MobileError::Pending),
                        },
                        _ => return Err(MobileError::Pending),
                    };
                    let bad = value.is_empty()
                        || value == "0"
                        || value.eq_ignore_ascii_case("null")
                        || value.len() > 512
                        || value.chars().any(|c| {
                            c.is_whitespace() || (c as u32) <= 0x1f || c as u32 == 0x7f
                        });
                    if bad {
                        return Err(MobileError::Pending);
                    }
                    if result.contains(&value) {
                        return Err(MobileError::Pending);
                    }
                    result.push(value);
                }
                return Ok(result);
            }
            tokio::time::sleep(self.task_delay).await;
        }
        Err(MobileError::Pending)
    }
}
