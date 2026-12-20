//! Port of `lib/data/providers/quark_playback.dart`.

use rand::Rng;
use serde_json::{json, Value};
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};

use crate::cloud::Session;
use crate::util::{interpolate, parse_i64_opt};

const PC_CONVERSATION: &str = "3000008641494773";
const SOCIAL: &str = "https://drive-social-api.quark.cn/1/clouddrive/chat/conv";
const SOCIAL_QUERY: &str = "?pr=ucpro&fr=pc&sys=win32&ve=3.19.0";
const DOWNLOAD: &str = "https://drive-pc.quark.cn/1/clouddrive/file/download?pr=ucpro&fr=pc&sys=win32&ve=3.23.2";

enum PlaybackError {
    Response(String),
    App(AppError),
}

impl PlaybackError {
    fn into_app(self) -> AppError {
        match self {
            PlaybackError::Response(message) => AppError::new(message),
            PlaybackError::App(error) => error,
        }
    }
}

fn is_identifier_char_bad(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_whitespace() || (c as u32) <= 0x1f || c as u32 == 0x7f)
}

fn identifier(value: Option<&Value>) -> String {
    let text = match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(v) => v.to_string(),
            None => return String::new(),
        },
        _ => return String::new(),
    };
    if text.is_empty()
        || text.encode_utf16().count() > 512
        || text == "0"
        || text.eq_ignore_ascii_case("null")
        || is_identifier_char_bad(&text)
    {
        return String::new();
    }
    text
}

fn object_of_value(value: &Value) -> Json {
    let mut current = value.clone();
    for _ in 0..2 {
        match &current {
            Value::String(text) => {
                if text.len() > 128 * 1024 {
                    return Json::new();
                }
                match serde_json::from_str::<Value>(text) {
                    Ok(parsed) => current = parsed,
                    Err(_) => return Json::new(),
                }
            }
            _ => break,
        }
    }
    as_json(&current)
}

fn identities(item: &Json) -> Vec<String> {
    let extra = item.obj("extra");
    let custom = extra.obj("custom_extra");
    let mut out: Vec<String> = Vec::new();
    let nodes = [item.clone(), item.obj("file"), custom.obj("file")];
    for node in &nodes {
        if let Some(value) = node.get("fid") {
            if !value.is_null() {
                let id = identifier(Some(value));
                if !out.contains(&id) {
                    out.push(id);
                }
            }
        }
    }
    out
}

fn select_item(items: &[Json], fid: &str, label: &str) -> Result<Json, PlaybackError> {
    let matches: Vec<&Json> = items
        .iter()
        .filter(|item| {
            let ids = identities(item);
            ids.len() == 1 && ids[0] == fid
        })
        .collect();
    if matches.len() == 1 {
        return Ok(matches[0].clone());
    }
    if matches.is_empty() && items.len() == 1 && identities(&items[0]).is_empty() {
        return Ok(items[0].clone());
    }
    Err(PlaybackError::Response(format!(
        "夸克{}与所选文件不匹配，请刷新列表后重试",
        label
    )))
}

struct Message {
    id: String,
    conversation: String,
}

fn parse_message(data: &Value, fid: &str) -> Result<Message, PlaybackError> {
    let root = object_of_value(data);
    let messages: Vec<Json> = match root.get("send_msg_list") {
        Some(Value::Array(items)) => items.iter().map(object_of_value).collect(),
        Some(other) if !other.is_null() => vec![object_of_value(other)],
        _ => vec![object_of_value(&Value::Object(root.clone()))],
    };
    let item = select_item(&messages, fid, "快传消息")?;
    let mut id = identifier(item.get("store_msg_id"));
    if id.is_empty() {
        id = identifier(item.get("msg_id"));
    }
    if id.is_empty() {
        id = identifier(item.get("id"));
    }
    if id.is_empty() {
        return Err(PlaybackError::Response(
            "夸克快传准备未返回消息标识，请稍后重试".to_string(),
        ));
    }
    let conversation_type = match item.get("conversation_type") {
        Some(value) if !value.is_null() => Some(value),
        _ => root.get("conversation_type").filter(|value| !value.is_null()),
    };
    if let Some(value) = conversation_type {
        if !value.is_null() && interpolate(Some(value)) != "3" {
            return Err(PlaybackError::Response(
                "夸克快传会话类型不匹配，请稍后重试".to_string(),
            ));
        }
    }
    let mut conversation = identifier(item.get("conversation_id"));
    if conversation.is_empty() {
        conversation = identifier(root.get("conversation_id"));
    }
    if conversation.is_empty() {
        conversation = PC_CONVERSATION.to_string();
    }
    Ok(Message { id, conversation })
}

fn parse_download_item(data: &Value, fid: &str) -> Result<Json, PlaybackError> {
    let root = object_of_value(data);
    let raw: Value = match data {
        Value::Array(_) => data.clone(),
        _ => match root.get("data") {
            Some(value) if !value.is_null() => value.clone(),
            _ => Value::Object(root.clone()),
        },
    };
    let items: Vec<Json> = match &raw {
        Value::Array(_) => match &raw {
            Value::Array(list) => list.iter().map(object_of_value).collect(),
            _ => Vec::new(),
        },
        _ => vec![object_of_value(&raw)],
    };
    let mut item = select_item(&items, fid, "播放地址")?;
    let mut url = item.str("download_url");
    if url.is_empty() {
        url = item.str("url");
    }
    let parsed = url::Url::parse(&url).ok();
    let bad_chars = url
        .chars()
        .any(|c| c as u32 <= 0x20 || c as u32 == 0x7f);
    let valid = parsed
        .as_ref()
        .map(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.host_str().map(|h| !h.is_empty()).unwrap_or(false)
                && u.username().is_empty()
                && u.password().is_none()
        })
        .unwrap_or(false)
        && !bad_chars;
    if !valid {
        return Err(PlaybackError::Response(
            "夸克快传未返回有效播放地址，请稍后重试".to_string(),
        ));
    }
    if item.contains_key("size") && parse_i64_opt(&item.str("size")).unwrap_or(-1) < 0 {
        return Err(PlaybackError::Response(
            "夸克播放文件大小无效，请刷新文件列表".to_string(),
        ));
    }
    item.insert("download_url".to_string(), json!(url));
    Ok(item)
}

/// Playback authorization recovered from MoePal 4.3.0's ARM64 call sites.
/// Only protocol fields are reused; cookies and tokens belong to this session.
#[derive(Default, Clone)]
pub(crate) struct QuarkPlaybackSource;

impl QuarkPlaybackSource {
    pub(crate) fn new() -> Self {
        Self
    }

    fn local_id() -> String {
        let millis = chrono::Utc::now().timestamp_millis();
        let suffix: u32 = rand::thread_rng().gen_range(0..1_000_000);
        format!("{}{:06}", millis, suffix)
    }

    pub(crate) async fn resolve(
        &self,
        ctx: &mut Session,
        fid: &str,
        name: &str,
    ) -> AppResult<Json> {
        require(!identifier(Some(&Value::String(fid.to_string()))).is_empty(), "夸克播放文件标识缺失，请刷新文件列表")?;
        let message_body = json!({
            "conversations": [{
                "merge_file": 0,
                "conversation_id": PC_CONVERSATION,
                "conversation_type": 3,
                "file_list": [{
                    "fid": fid,
                    "content": name,
                    "client_extra": {
                        "group_id": Self::local_id(),
                        "device_model": "Administrator",
                        "local_msg_id": Self::local_id(),
                    },
                }],
            }],
            "return_msg_as_list": 1,
        });
        let message_data = self
            .post(
                ctx,
                "batch_send",
                "快传准备",
                &format!("{}{}", format!("{}/msg/batch_send", SOCIAL), SOCIAL_QUERY),
                &message_body,
                1,
                |data| parse_message(data.unwrap_or(&Value::Null), fid),
            )
            .await
            .map_err(PlaybackError::into_app)?;
        let token = match self
            .token(ctx, &message_data.conversation, &message_data.id, 1)
            .await
        {
            Ok(token) => token,
            Err(PlaybackError::Response(message)) => {
                if message_data.conversation == PC_CONVERSATION {
                    return Err(PlaybackError::Response(message).into_app());
                }
                ctx.shared.transport.checkpoint()?;
                self.token(ctx, PC_CONVERSATION, &message_data.id, 2)
                    .await
                    .map_err(PlaybackError::into_app)?
            }
            Err(other) => return Err(other.into_app()),
        };
        let body = json!({
            "fids": [fid],
            "speedup_session": "",
            "token": token,
        });
        let item = self
            .post(
                ctx,
                "file_download",
                "播放取址",
                DOWNLOAD,
                &body,
                1,
                |data| parse_download_item(data.unwrap_or(&Value::Null), fid),
            )
            .await
            .map_err(PlaybackError::into_app)?;
        Ok(item)
    }

    async fn token(
        &self,
        ctx: &mut Session,
        conversation: &str,
        message: &str,
        attempt: i64,
    ) -> Result<String, PlaybackError> {
        let body = json!({
            "conversation_id": conversation,
            "conversation_type": 3,
            "msg_id": message,
        });
        self.post(
            ctx,
            "acquire_dl_token",
            "快传授权",
            &format!(
                "{}{}",
                format!("{}/file/acquire_dl_token", SOCIAL),
                SOCIAL_QUERY
            ),
            &body,
            attempt,
            |data| {
                let root = object_of_value(data.unwrap_or(&Value::Null));
                match root.get("token") {
                    Some(Value::String(token)) => {
                        if token.is_empty()
                            || token.len() > 32768
                            || token.eq_ignore_ascii_case("null")
                            || is_identifier_char_bad(token)
                        {
                            Err(PlaybackError::Response(
                                "夸克快传授权未返回有效令牌，请稍后重试".to_string(),
                            ))
                        } else {
                            Ok(token.clone())
                        }
                    }
                    _ => Err(PlaybackError::Response(
                        "夸克快传授权未返回有效令牌，请稍后重试".to_string(),
                    )),
                }
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn post<T, F>(
        &self,
        ctx: &mut Session,
        stage: &str,
        label: &str,
        endpoint: &str,
        body: &Value,
        _attempt: i64,
        parse: F,
    ) -> Result<T, PlaybackError>
    where
        F: FnOnce(Option<&Value>) -> Result<T, PlaybackError>,
    {
        let _ = stage;
        let headers = ctx.headers("", false);
        let response = ctx
            .post_json_request(endpoint, body, &headers)
            .await
            .map_err(PlaybackError::App)?;
        if response.status == 401 {
            return Err(PlaybackError::App(AppError::login_required(
                "夸克 登录已失效，请重新网页登录",
            )));
        }
        let status = response.status;
        let json = match response.json() {
            Ok(json) => json,
            Err(_) => {
                return Err(PlaybackError::Response(format!(
                    "夸克{}响应格式无效（HTTP {}）",
                    label, status
                )))
            }
        };
        let code = parse_i64_opt(&json.str("code"));
        let business_status = parse_i64_opt(&json.str("status"));
        if status == 401 || business_status == Some(401) || code == Some(31001) {
            return Err(PlaybackError::App(AppError::login_required(
                "夸克 登录已失效，请重新网页登录",
            )));
        }
        if !response.successful()
            || code != Some(0)
            || (json.contains_key("status") && business_status != Some(200))
        {
            return Err(PlaybackError::Response(format!(
                "夸克{}失败（HTTP {}{}），请稍后重试",
                label,
                status,
                match code {
                    Some(code) => format!("，服务码 {}", code),
                    None => String::new(),
                }
            )));
        }
        parse(json.get("data"))
    }
}
