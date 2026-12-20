//! Port of `lib/data/parser_rules/hub.dart`: signed rule bundles, the remote
//! hub API, cached manifests, site lookup, shared/local password grants and
//! the parsing entry point.
//!
//! Simplifications relative to the Flutter implementation:
//! * No `ChangeNotifier` listener list and no 15-minute periodic timer; the
//!   caller drives [`ParserRuleHub::refresh`] (the 15-minute throttle is kept).
//! * No global `RequestScope` cancellation registry; an endpoint change still
//!   invalidates in-flight hub requests through the endpoint version counter.
//! * Background password-sharing is best-effort and synchronous with the call.
//! * The WebView-only password page flow is exposed through the existing
//!   `password_web_flow` abstraction; without a runner the hub returns the
//!   explicit WebView-required error.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::backend_endpoints::BackendEndpoints;
use wenxi_core::error::ErrorKind;
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::CloudPlatform;
use wenxi_core::remote_control::parser_hub_uri;
use wenxi_core::CredentialStore;
use wenxi_http::{JsonHttp, RequestBody};

use super::crypto;
use super::error::{ParserRuleError, RuleResult};
use super::password_web_flow::{ParserPasswordWebFlow, ParserPasswordWebResult};
use super::rule::{num_equals, strict_int, ParserRule, ENGINE};
use super::server::{ParserHubTransport, ParserServerClient};

/// Clock abstraction used by cache/expiry checks.
pub type HubClock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Dart `ParserPasswordRequired(siteId, message)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserPasswordRequired {
    pub site_id: String,
    pub message: String,
}

impl ParserPasswordRequired {
    pub const DEFAULT_MESSAGE: &'static str = "当前通道需要补充解析密码";

    pub fn new(site_id: impl Into<String>) -> Self {
        Self {
            site_id: site_id.into(),
            message: Self::DEFAULT_MESSAGE.to_string(),
        }
    }

    pub fn with_message(site_id: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            site_id: site_id.into(),
            message: message.into(),
        }
    }

    pub fn into_rule_error(self) -> ParserRuleError {
        ParserRuleError::new("PASSWORD_REQUIRED", self.message)
    }
}

impl From<ParserPasswordRequired> for ParserRuleError {
    fn from(value: ParserPasswordRequired) -> Self {
        value.into_rule_error()
    }
}

impl std::fmt::Display for ParserPasswordRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ParserPasswordRequired {}

/// Dart `ParserSharedPassword`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserSharedPassword {
    pub value: String,
    pub version: i64,
    pub expires_at: DateTime<Utc>,
}

/// Dart `ParserPasswordPrompt`.
#[derive(Debug, Clone)]
pub struct ParserPasswordPrompt {
    pub title: String,
    pub message: String,
    pub button_text: String,
    pub button_enabled: bool,
    pub format: String,
    pub auto_fill: bool,
    pub web_flow: Option<ParserPasswordWebFlow>,
}

impl Default for ParserPasswordPrompt {
    fn default() -> Self {
        Self {
            title: String::new(),
            message: Self::DEFAULT_MESSAGE.to_string(),
            button_text: Self::DEFAULT_BUTTON_TEXT.to_string(),
            button_enabled: true,
            format: "text".to_string(),
            auto_fill: true,
            web_flow: None,
        }
    }
}

impl ParserPasswordPrompt {
    pub const DEFAULT_MESSAGE: &'static str =
        "当前没有可用的解析密码，请获取当前密码后填写。验证通过后，其他用户也能直接使用。";
    pub const DEFAULT_BUTTON_TEXT: &'static str = "获取密码";

    pub fn from_json(raw: Option<&Value>) -> RuleResult<Self> {
        let Some(raw) = raw else {
            return Ok(Self::default());
        };
        let Value::Object(map) = raw else {
            return Err(ParserRuleError::format("密码提示格式无效"));
        };
        let text = |key: &str, limit: usize, fallback: &str| -> RuleResult<String> {
            let Some(value) = map.get(key) else {
                return Ok(fallback.to_string());
            };
            let Value::String(text) = value else {
                return Err(ParserRuleError::format("密码提示格式无效"));
            };
            if text.chars().count() > limit || prompt_control_regex().is_match(text) {
                return Err(ParserRuleError::format("密码提示格式无效"));
            }
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Ok(fallback.to_string())
            } else {
                Ok(trimmed.to_string())
            }
        };
        if let Some(value) = map.get("buttonEnabled") {
            if !matches!(value, Value::Bool(_)) {
                return Err(ParserRuleError::format("密码提示格式无效"));
            }
        }
        if let Some(value) = map.get("autoFill") {
            if !matches!(value, Value::Bool(_)) {
                return Err(ParserRuleError::format("密码提示格式无效"));
            }
        }
        let format = match map.get("format") {
            None => "text".to_string(),
            Some(Value::String(value)) if matches!(value.as_str(), "text" | "markdown") => {
                value.clone()
            }
            Some(_) => return Err(ParserRuleError::format("密码提示格式无效")),
        };
        let web_flow = match map.get("webFlow") {
            None | Some(Value::Null) => None,
            Some(value) => Some(ParserPasswordWebFlow::from_json(value)?),
        };
        Ok(Self {
            title: text("title", 120, "")?,
            message: text("message", 4000, Self::DEFAULT_MESSAGE)?,
            button_text: text("buttonText", 32, Self::DEFAULT_BUTTON_TEXT)?,
            button_enabled: map
                .get("buttonEnabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            format,
            auto_fill: map
                .get("autoFill")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            web_flow,
        })
    }
}

/// Dart `ParserSite`.
#[derive(Debug, Clone)]
pub struct ParserSite {
    pub bundle_id: String,
    pub version: i64,
    pub rule: ParserRule,
    pub guide: String,
    pub obtain_url: String,
    pub guide_images: Vec<String>,
    pub password_prompt: ParserPasswordPrompt,
}

impl ParserSite {
    pub fn id(&self) -> String {
        self.rule.site_id()
    }

    pub fn name(&self) -> String {
        self.rule.name()
    }
}

/// Dart `ParserBundle`: a signed snapshot of the parser rule manifest.
#[derive(Debug, Clone)]
pub struct ParserBundle {
    pub id: String,
    pub revision: i64,
    pub sites: Vec<ParserSite>,
    pub envelope: Json,
    pub public_parsing: HashMap<CloudPlatform, bool>,
}

impl ParserBundle {
    pub const BACKUP_KIND: &'static str = "wenxi-parser-rules-backup";
    pub const CLIENT_REVISION: i64 = 2;
    pub const MAX_PAYLOAD_LENGTH: usize = 720_000;

    fn verified_payload(
        envelope: &Json,
        pinned_public_key: &str,
        max_payload_length: usize,
    ) -> Option<Vec<u8>> {
        if envelope.get("algorithm").and_then(|v| v.as_str()) != Some("RSA-SHA256") {
            return None;
        }
        let payload_text = envelope.get("payload").and_then(|v| v.as_str())?;
        let signature_text = envelope.get("signature").and_then(|v| v.as_str())?;
        if payload_text.chars().count() > max_payload_length
            || signature_text.chars().count() > 1024
            || pinned_public_key.chars().count() > 12000
        {
            return None;
        }
        let pem_bytes = base64::engine::general_purpose::STANDARD
            .decode(pinned_public_key.as_bytes())
            .ok()?;
        let pem = String::from_utf8(pem_bytes).ok()?;
        let key_id = crypto::sha256_hex_str(&pem);
        let key_id: String = key_id.chars().take(16).collect();
        if envelope.get("keyId").and_then(|v| v.as_str()) != Some(key_id.as_str()) {
            return None;
        }
        let key = crypto::parse_rsa_public_key_pem(&pem)?;
        if key.n.bit_length() < 2048 {
            return None;
        }
        let payload = base64::engine::general_purpose::STANDARD
            .decode(payload_text.as_bytes())
            .ok()?;
        let signature = base64::engine::general_purpose::STANDARD
            .decode(signature_text.as_bytes())
            .ok()?;
        if !crypto::rsa_verify_sha256_pkcs1v15(&key, &payload, &signature) {
            return None;
        }
        Some(payload)
    }

    fn verify_inner(
        envelope: &Json,
        pinned_public_key: &str,
        now: DateTime<Utc>,
        archived: bool,
    ) -> RuleResult<Self> {
        let payload = Self::verified_payload(envelope, pinned_public_key, Self::MAX_PAYLOAD_LENGTH)
            .ok_or_else(|| ParserRuleError::format("签名校验失败"))?;
        let text =
            String::from_utf8(payload.clone()).map_err(|_| ParserRuleError::format("编码无效"))?;
        let value: Value =
            serde_json::from_str(&text).map_err(|_| ParserRuleError::format("格式无效"))?;
        let Value::Object(raw) = value else {
            return Err(ParserRuleError::format("格式无效"));
        };
        if !num_equals(raw.get("schema"), 1) {
            return Err(ParserRuleError::format("schema 无效"));
        }
        let engine_value = raw.get("engine");
        if !(1..=4).any(|engine| num_equals(engine_value, engine)) {
            return Err(ParserRuleError::format("engine 无效"));
        }
        let engine = strict_int(engine_value).ok_or_else(|| ParserRuleError::format("engine 无效"))?;
        if raw.contains_key("clientRevision") {
            let client_revision = strict_int(raw.get("clientRevision"))
                .ok_or_else(|| ParserRuleError::format("clientRevision 无效"))?;
            if !(1..=Self::CLIENT_REVISION).contains(&client_revision) {
                return Err(ParserRuleError::format("clientRevision 无效"));
            }
        }
        let revision = strict_int(raw.get("revision"))
            .filter(|revision| *revision >= 1)
            .ok_or_else(|| ParserRuleError::format("revision 无效"))?;
        let issued = strict_int(raw.get("issuedAt"))
            .ok_or_else(|| ParserRuleError::format("issuedAt 无效"))?;
        let expiry = strict_int(raw.get("expiresAt"))
            .ok_or_else(|| ParserRuleError::format("expiresAt 无效"))?;
        let Some(Value::Array(rules)) = raw.get("rules") else {
            return Err(ParserRuleError::format("rules 无效"));
        };
        if rules.len() > 100 {
            return Err(ParserRuleError::format("rules 过多"));
        }
        let seconds = now.timestamp();
        if expiry <= issued
            || expiry - issued > 7 * 86400
            || (!archived && (issued > seconds + 300 || expiry < seconds))
        {
            return Err(ParserRuleError::format("有效期无效"));
        }
        let bundle_id = crypto::sha256_hex(&payload);
        let mut public_parsing = HashMap::new();
        if let Some(flags) = raw.get("publicParsing") {
            if !flags.is_null() {
                let Value::Object(flags) = flags else {
                    return Err(ParserRuleError::format("publicParsing 无效"));
                };
                if flags.len() > 32
                    || flags.values().any(|value| !matches!(value, Value::Bool(_)))
                {
                    return Err(ParserRuleError::format("publicParsing 无效"));
                }
                for platform in CloudPlatform::ALL {
                    if let Some(Value::Bool(value)) = flags.get(platform.name()) {
                        public_parsing.insert(platform, *value);
                    }
                }
            }
        }
        let mut sites = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for entry in rules {
            let Value::Object(entry) = entry else {
                return Err(ParserRuleError::format("规则条目无效"));
            };
            let rule_json = entry.get("rule").map(as_json).unwrap_or_default();
            let rule = ParserRule::from_json(&rule_json)
                .map_err(|_| ParserRuleError::format("规则格式无效"))?;
            let rule_text =
                serde_json::to_string(&Value::Object(rule.json().clone())).unwrap_or_default();
            let hash = crypto::sha256_hex_str(&rule_text);
            if entry.str("siteId") != rule.site_id()
                || rule.engine_version() > engine
                || !seen.insert(rule.site_id())
                || entry.integer("version") < 1
                || entry.str("ruleHash") != hash
                || entry.str("guide").chars().count() > 12000
                || entry.str("obtainUrl").chars().count() > 2048
            {
                return Err(ParserRuleError::format("规则条目无效"));
            }
            let images = entry
                .get("guideImages")
                .ok_or_else(|| ParserRuleError::format("guideImages 无效"))?;
            let Value::Array(images) = images else {
                return Err(ParserRuleError::format("guideImages 无效"));
            };
            if images.len() > 6 || images.iter().any(|value| !matches!(value, Value::String(_))) {
                return Err(ParserRuleError::format("guideImages 无效"));
            }
            let guide_images: Vec<String> = images
                .iter()
                .filter_map(|value| value.as_str().map(str::to_string))
                .collect();
            let password_prompt = ParserPasswordPrompt::from_json(entry.get("passwordPrompt"))?;
            sites.push(ParserSite {
                bundle_id: bundle_id.clone(),
                version: entry.integer("version"),
                rule,
                guide: entry.str("guide"),
                obtain_url: entry.str("obtainUrl"),
                guide_images,
                password_prompt,
            });
        }
        Ok(Self {
            id: bundle_id,
            revision,
            sites,
            envelope: envelope.clone(),
            public_parsing,
        })
    }

    /// Dart `ParserBundle.verify(envelope, pinnedPublicKey, now, archived)`.
    pub fn verify(
        envelope: &Json,
        pinned_public_key: &str,
        now: DateTime<Utc>,
        archived: bool,
    ) -> RuleResult<Self> {
        Self::verify_inner(envelope, pinned_public_key, now, archived).map_err(|_| {
            ParserRuleError::new("RULE_SIGNATURE", "远程规则校验失败，继续使用上次可用规则")
        })
    }

    fn verify_backup_inner(
        document: &Json,
        pinned_public_key: &str,
        now: DateTime<Utc>,
    ) -> RuleResult<Self> {
        let mut document = document.clone();
        if let Some(client) = document.obj("clients").get("2") {
            if !client.is_null() {
                document = as_json(client);
            }
        }
        for engine in (3..=ENGINE).rev() {
            let wrapped = document.obj("engines").get(&engine.to_string()).cloned();
            if let Some(value) = wrapped {
                if !value.is_null() {
                    document = as_json(&value);
                }
            }
        }
        if !num_equals(document.get("schema"), 1)
            || document.get("kind").and_then(|v| v.as_str()) != Some(Self::BACKUP_KIND)
        {
            return Err(ParserRuleError::format("备用规则格式无效"));
        }
        let attestation = document.obj("attestation");
        let payload = Self::verified_payload(&attestation, pinned_public_key, 4096)
            .ok_or_else(|| ParserRuleError::format("备用证明签名无效"))?;
        let text =
            String::from_utf8(payload).map_err(|_| ParserRuleError::format("编码无效"))?;
        let value: Value =
            serde_json::from_str(&text).map_err(|_| ParserRuleError::format("格式无效"))?;
        let Value::Object(proof) = value else {
            return Err(ParserRuleError::format("证明格式无效"));
        };
        if !num_equals(proof.get("schema"), 1)
            || proof.get("purpose").and_then(|v| v.as_str()) != Some(Self::BACKUP_KIND)
        {
            return Err(ParserRuleError::format("证明格式无效"));
        }
        let issued = strict_int(proof.get("issuedAt"))
            .ok_or_else(|| ParserRuleError::format("issuedAt 无效"))?;
        let expiry = strict_int(proof.get("expiresAt"))
            .ok_or_else(|| ParserRuleError::format("expiresAt 无效"))?;
        let seconds = now.timestamp();
        if issued < 1
            || expiry <= issued
            || expiry - issued > 365 * 86400
            || issued > seconds + 300
            || expiry < seconds
        {
            return Err(ParserRuleError::format("证明有效期无效"));
        }
        let bundle = Self::verify(&document.obj("bundle"), pinned_public_key, now, true)?;
        if proof.get("bundleId").and_then(|v| v.as_str()) != Some(bundle.id.as_str()) {
            return Err(ParserRuleError::format("bundleId 不匹配"));
        }
        Ok(bundle)
    }

    /// Dart `ParserBundle.verifyBackup(document, pinnedPublicKey, now)`.
    pub fn verify_backup(
        document: &Json,
        pinned_public_key: &str,
        now: DateTime<Utc>,
    ) -> RuleResult<Self> {
        Self::verify_backup_inner(document, pinned_public_key, now).map_err(|_| {
            ParserRuleError::new(
                "RULE_BACKUP_SIGNATURE",
                "备用规则校验失败，继续使用上次可用规则",
            )
        })
    }
}

fn prompt_control_regex() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]").unwrap())
}

fn control_chars_regex() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\x00-\x1f\x7f]").unwrap())
}

fn site_id_regex() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_-]{1,63}$").unwrap())
}

fn grant_token_regex() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-f0-9]{48}$").unwrap())
}

fn cache_id_regex() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-f0-9]{64}$").unwrap())
}

fn cache_namespace_regex() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-f0-9]{24}$").unwrap())
}

fn device_regex() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^wenxi_[a-f0-9]{32}$").unwrap())
}

fn api_path_regex() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^/v1/[a-z0-9_/-]+$").unwrap())
}

/// Construction options mirroring the Dart `ParserRuleHub` named parameters.
#[derive(Clone)]
pub struct ParserHubOptions {
    pub url: String,
    pub api_key: String,
    pub public_key: String,
    pub backup_url: String,
    pub http: Option<JsonHttp>,
    pub site_http: Option<JsonHttp>,
    pub password_document_http: Option<JsonHttp>,
    pub clock: Option<HubClock>,
}

impl Default for ParserHubOptions {
    fn default() -> Self {
        Self {
            url: BackendEndpoints::PARSER.to_string(),
            api_key: String::new(),
            public_key: String::new(),
            backup_url: String::new(),
            http: None,
            site_http: None,
            password_document_http: None,
            clock: None,
        }
    }
}

#[derive(Default)]
struct HubState {
    current: Option<ParserBundle>,
    highest_revision: i64,
    bundles: HashMap<String, ParserBundle>,
    metadata: HashMap<String, Json>,
    last_attempt: Option<DateTime<Utc>>,
    last_forced_refresh: Option<DateTime<Utc>>,
    last_success: Option<DateTime<Utc>>,
    last_error: Option<String>,
    loaded: bool,
    closed: bool,
}

/// Dart `ParserRuleHub`.
pub struct ParserRuleHub {
    store: Arc<dyn CredentialStore>,
    root: PathBuf,
    http: JsonHttp,
    password_document_http: Option<JsonHttp>,
    api_key: String,
    public_key: String,
    backup_url: String,
    url: Mutex<String>,
    clock: HubClock,
    namespace: String,
    legacy_namespaces: Mutex<Vec<String>>,
    engine: super::engine::ParserRuleEngine,
    state: Mutex<HubState>,
    load_gate: tokio::sync::Mutex<()>,
    refresh_gate: tokio::sync::Mutex<()>,
    endpoint_version: AtomicU64,
}

impl ParserRuleHub {
    fn cache_id(value: &str) -> String {
        crypto::sha256_hex_str(value).chars().take(24).collect()
    }

    pub fn new(
        store: Arc<dyn CredentialStore>,
        directory: impl Into<PathBuf>,
        options: ParserHubOptions,
    ) -> Self {
        let directory = directory.into();
        let root = directory.join("parser-rules");
        let http = options.http.clone().unwrap_or_default();
        let engine_http = options.site_http.clone().unwrap_or_else(|| http.clone());
        let engine = super::engine::ParserRuleEngine::new(engine_http);
        let url = BackendEndpoints::parser_url(&options.url);
        let namespace = Self::cache_id(&format!("identity-v2|{}", options.public_key));
        let mut legacy_namespaces = Vec::new();
        for legacy in [
            options.url.as_str(),
            BackendEndpoints::PARSER,
            BackendEndpoints::LEGACY_PARSER,
        ] {
            if legacy.is_empty() {
                continue;
            }
            let id = Self::cache_id(&format!("{legacy}|{}", options.public_key));
            if !legacy_namespaces.contains(&id) {
                legacy_namespaces.push(id);
            }
        }
        let clock = options
            .clock
            .unwrap_or_else(|| Arc::new(|| Utc::now()));
        Self {
            store,
            root,
            http,
            password_document_http: options.password_document_http,
            api_key: options.api_key,
            public_key: options.public_key,
            backup_url: options.backup_url,
            url: Mutex::new(url),
            clock,
            namespace,
            legacy_namespaces: Mutex::new(legacy_namespaces),
            engine,
            state: Mutex::new(HubState::default()),
            load_gate: tokio::sync::Mutex::new(()),
            refresh_gate: tokio::sync::Mutex::new(()),
            endpoint_version: AtomicU64::new(0),
        }
    }

    fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    pub fn url(&self) -> String {
        self.url.lock().unwrap().clone()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    pub fn api_key(&self) -> &str {
        &self.api_key
    }

    pub fn backup_url(&self) -> &str {
        &self.backup_url
    }

    pub fn password_document_http(&self) -> Option<&JsonHttp> {
        self.password_document_http.as_ref()
    }

    pub fn engine(&self) -> &super::engine::ParserRuleEngine {
        &self.engine
    }

    pub fn configured(&self) -> bool {
        if self.api_key.is_empty() || self.public_key.is_empty() {
            return false;
        }
        parser_hub_uri(&self.url()).is_ok()
    }

    fn prefix(&self) -> String {
        format!("parserHub.{}", self.namespace)
    }

    fn secret(&self, suffix: &str) -> Option<String> {
        let key = format!("{}.{}", self.prefix(), suffix);
        if let Some(value) = self.store.secret(&key) {
            return Some(value);
        }
        let legacy = self.legacy_namespaces.lock().unwrap().clone();
        for namespace in legacy {
            if let Some(value) = self.store.secret(&format!("parserHub.{namespace}.{suffix}")) {
                return Some(value);
            }
        }
        None
    }

    async fn put_secret(&self, suffix: &str, value: &str) -> RuleResult<()> {
        let key = format!("{}.{}", self.prefix(), suffix);
        self.store
            .put_secret(&key, value)
            .await
            .map_err(|error| ParserRuleError::new("HUB_STORAGE", error.message))
    }

    fn is_closed(&self) -> bool {
        self.state.lock().unwrap().closed
    }

    pub fn close(&self) {
        self.state.lock().unwrap().closed = true;
    }

    fn current_bundle(&self) -> Option<ParserBundle> {
        self.state.lock().unwrap().current.clone()
    }

    fn current_version(&self) -> u64 {
        self.endpoint_version.load(Ordering::SeqCst)
    }

    /// Dart `updateEndpoint(Uri? endpoint)`.
    pub fn update_endpoint(&self, endpoint: Option<&str>) -> bool {
        if self.is_closed() {
            return false;
        }
        let Some(endpoint) = endpoint else {
            return false;
        };
        let Ok(next) = parser_hub_uri(&BackendEndpoints::parser_url(endpoint)) else {
            return false;
        };
        let next = next.to_string();
        {
            let current = self.url.lock().unwrap().clone();
            if next.trim_end_matches('/') == current.trim_end_matches('/') {
                return false;
            }
            *self.url.lock().unwrap() = next;
        }
        self.endpoint_version.fetch_add(1, Ordering::SeqCst);
        {
            let mut state = self.state.lock().unwrap();
            state.metadata.clear();
            state.last_attempt = None;
            state.last_forced_refresh = None;
            state.last_success = None;
            state.last_error = None;
        }
        true
    }

    pub fn selected_id(&self) -> String {
        let raw = self.secret("selected").unwrap_or_default();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            "mf_dg22".to_string()
        } else {
            trimmed.to_string()
        }
    }

    pub fn selected_for(&self, platform: CloudPlatform) -> String {
        if platform == CloudPlatform::Baidu {
            self.selected_id()
        } else {
            self.secret(&format!("selected.{}", platform.key()))
                .unwrap_or_default()
        }
    }

    fn public_parsing_allowed_in(bundle: &ParserBundle, platform: CloudPlatform) -> bool {
        bundle
            .public_parsing
            .get(&platform)
            .copied()
            .unwrap_or(true)
    }

    pub fn public_parsing_allowed(&self, platform: CloudPlatform) -> bool {
        match self.current_bundle() {
            Some(bundle) => Self::public_parsing_allowed_in(&bundle, platform),
            None => true,
        }
    }

    pub fn check_public_parsing(&self, platform: CloudPlatform) -> RuleResult<()> {
        if !self.public_parsing_allowed(platform) {
            return Err(ParserRuleError::new(
                "PUBLIC_PARSING_CLOSED",
                format!("{}公益解析暂未开放，请使用常规解析", platform.short_name()),
            ));
        }
        Ok(())
    }

    pub async fn ensure_public_parsing(&self, platform: CloudPlatform) -> RuleResult<()> {
        if self.configured() {
            self.load().await;
        }
        self.check_public_parsing(platform)
    }

    pub fn public_preferred(&self, platform: CloudPlatform) -> bool {
        self.secret(&format!("public.{}", platform.key())).as_deref() == Some("true")
    }

    pub async fn prefer_public(
        &self,
        platform: CloudPlatform,
        value: bool,
    ) -> RuleResult<()> {
        self.put_secret(
            &format!("public.{}", platform.key()),
            if value { "true" } else { "false" },
        )
        .await
    }

    pub fn sites(&self) -> Vec<ParserSite> {
        match self.current_bundle() {
            Some(bundle) => bundle
                .sites
                .iter()
                .filter(|site| {
                    Self::public_parsing_allowed_in(&bundle, site.rule.platform())
                })
                .cloned()
                .collect(),
            None => Vec::new(),
        }
    }

    pub fn sites_for(&self, platform: CloudPlatform) -> Vec<ParserSite> {
        self.sites()
            .into_iter()
            .filter(|site| site.rule.platform() == platform)
            .collect()
    }

    pub fn has_manifest(&self) -> bool {
        self.state.lock().unwrap().current.is_some()
    }

    pub fn last_error(&self) -> Option<String> {
        self.state.lock().unwrap().last_error.clone()
    }

    pub fn current_site(&self, id: &str) -> Option<ParserSite> {
        self.sites().into_iter().find(|site| site.id() == id)
    }

    pub async fn select(&self, id: &str) -> RuleResult<()> {
        let site = self
            .current_site(id)
            .ok_or_else(|| ParserRuleError::new("RULE_UNAVAILABLE", "解析通道尚未发布或已停用"))?;
        let suffix = if site.rule.platform() == CloudPlatform::Baidu {
            String::new()
        } else {
            format!(".{}", site.rule.platform().key())
        };
        self.put_secret(&format!("selected{suffix}"), id).await
    }

    /// Dart `_load()`.
    pub async fn load(&self) {
        if self.state.lock().unwrap().loaded {
            return;
        }
        let _guard = self.load_gate.lock().await;
        if self.state.lock().unwrap().loaded {
            return;
        }
        self.restore_cache().await;
        self.state.lock().unwrap().loaded = true;
    }

    async fn restore_cache(&self) {
        if self.public_key.is_empty() {
            return;
        }
        let mut namespaces = vec![self.namespace.clone()];
        for legacy in self.legacy_namespaces.lock().unwrap().clone() {
            if !namespaces.contains(&legacy) {
                namespaces.push(legacy);
            }
        }
        if let Ok(mut entries) = tokio::fs::read_dir(&self.root).await {
            loop {
                if namespaces.len() >= 64 {
                    break;
                }
                match entries.next_entry().await {
                    Ok(Some(entry)) => {
                        let is_dir = entry
                            .file_type()
                            .await
                            .map(|kind| kind.is_dir())
                            .unwrap_or(false);
                        if !is_dir {
                            continue;
                        }
                        let name = entry.file_name().to_string_lossy().to_string();
                        if cache_namespace_regex().is_match(&name)
                            && !namespaces.contains(&name)
                        {
                            namespaces.push(name);
                        }
                    }
                    _ => break,
                }
            }
        }
        let mut invalid_cache = false;
        for namespace in namespaces {
            if self.is_closed() {
                return;
            }
            let Some(raw) = self
                .store
                .secret(&format!("parserHub.{namespace}.current"))
            else {
                continue;
            };
            if raw.is_empty() {
                continue;
            }
            let result: RuleResult<ParserBundle> = async {
                let value: Value = serde_json::from_str(&raw)
                    .map_err(|_| ParserRuleError::format("缓存索引无效"))?;
                let index = as_json(&value);
                let id = index.str("id");
                let revision = index.integer("revision");
                let bundle = self.read_archive_file(&id, &namespace).await?;
                if bundle.revision != revision {
                    return Err(ParserRuleError::format("缓存版本不一致"));
                }
                Ok(bundle)
            }
            .await;
            match result {
                Ok(bundle) => {
                    if namespace != self.namespace {
                        let mut legacy = self.legacy_namespaces.lock().unwrap();
                        if !legacy.contains(&namespace) {
                            legacy.push(namespace.clone());
                        }
                    }
                    let mut state = self.state.lock().unwrap();
                    if state.current.is_none() || bundle.revision > state.highest_revision {
                        state.current = Some(bundle.clone());
                        state.highest_revision = bundle.revision;
                    }
                }
                Err(_) => {
                    let known = namespace == self.namespace
                        || self.legacy_namespaces.lock().unwrap().contains(&namespace);
                    if known {
                        invalid_cache = true;
                    }
                }
            }
        }
        if self.is_closed() {
            return;
        }
        if let Some(current) = self.current_bundle() {
            self.remember_bundle(current);
        } else if invalid_cache {
            self.state.lock().unwrap().last_error = Some("cache_unavailable".to_string());
        }
    }

    fn cache_path(&self, id: &str, namespace: &str) -> RuleResult<PathBuf> {
        if !cache_id_regex().is_match(id) {
            return Err(ParserRuleError::new("RULE_CACHE", "解析规则缓存编号无效"));
        }
        Ok(self.root.join(namespace).join(format!("{id}.json")))
    }

    async fn read_archive_file(&self, id: &str, namespace: &str) -> RuleResult<ParserBundle> {
        let path = self.cache_path(id, namespace)?;
        let metadata = tokio::fs::metadata(&path)
            .await
            .map_err(|_| ParserRuleError::new("RULE_CACHE", "解析规则缓存缺失或校验失败"))?;
        if metadata.len() > 1_048_576 {
            return Err(ParserRuleError::new("RULE_CACHE", "解析规则缓存过大"));
        }
        let text = tokio::fs::read_to_string(&path)
            .await
            .map_err(|_| ParserRuleError::new("RULE_CACHE", "解析规则缓存缺失或校验失败"))?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|_| ParserRuleError::new("RULE_CACHE", "解析规则缓存校验失败"))?;
        let envelope = as_json(&value);
        let bundle = ParserBundle::verify(&envelope, &self.public_key, self.now(), true)?;
        if bundle.id != id {
            return Err(ParserRuleError::new("RULE_CACHE", "解析规则缓存校验失败"));
        }
        Ok(bundle)
    }

    fn remember_bundle(&self, bundle: ParserBundle) {
        let mut state = self.state.lock().unwrap();
        state.bundles.insert(bundle.id.clone(), bundle.clone());
        while state.bundles.len() > 12 {
            let candidate = {
                let current_id = state.current.as_ref().map(|current| current.id.clone());
                state
                    .bundles
                    .keys()
                    .find(|key| {
                        current_id.as_deref() != Some(key.as_str())
                            && key.as_str() != bundle.id
                    })
                    .cloned()
            };
            match candidate {
                Some(key) => {
                    state.bundles.remove(&key);
                }
                None => break,
            }
        }
    }

    async fn read_archive(&self, id: &str, verify_disk: bool) -> RuleResult<ParserBundle> {
        if !verify_disk {
            if let Some(bundle) = self.state.lock().unwrap().bundles.get(id).cloned() {
                return Ok(bundle);
            }
        }
        let mut namespaces = vec![self.namespace.clone()];
        if !verify_disk {
            namespaces.extend(self.legacy_namespaces.lock().unwrap().clone());
        }
        for namespace in namespaces {
            if let Ok(bundle) = self.read_archive_file(id, &namespace).await {
                self.remember_bundle(bundle.clone());
                return Ok(bundle);
            }
        }
        Err(ParserRuleError::new("RULE_CACHE", "解析规则缓存缺失或校验失败"))
    }

    async fn persist_bundle(&self, bundle: &ParserBundle) -> RuleResult<()> {
        if self.read_archive(&bundle.id, true).await.is_ok() {
            return Ok(());
        }
        let path = self.cache_path(&bundle.id, &self.namespace)?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|_| {
                ParserRuleError::new("RULE_CACHE", "解析规则缓存写入失败")
            })?;
        }
        let temporary = PathBuf::from(format!(
            "{}.{}.pending",
            path.display(),
            crypto::random_hex(8)
        ));
        let text = serde_json::to_string(&Value::Object(bundle.envelope.clone()))
            .map_err(|_| ParserRuleError::new("RULE_CACHE", "解析规则缓存写入失败"))?;
        let result: RuleResult<()> = async {
            use tokio::io::AsyncWriteExt;
            let mut file = tokio::fs::File::create(&temporary)
                .await
                .map_err(|_| ParserRuleError::new("RULE_CACHE", "解析规则缓存写入失败"))?;
            file.write_all(text.as_bytes())
                .await
                .map_err(|_| ParserRuleError::new("RULE_CACHE", "解析规则缓存写入失败"))?;
            file.sync_all()
                .await
                .map_err(|_| ParserRuleError::new("RULE_CACHE", "解析规则缓存写入失败"))?;
            drop(file);
            tokio::fs::rename(&temporary, &path)
                .await
                .map_err(|_| ParserRuleError::new("RULE_CACHE", "解析规则缓存写入失败"))?;
            Ok(())
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&temporary).await;
        }
        result
    }

    fn check_revision(&self, bundle: &ParserBundle) -> RuleResult<()> {
        let state = self.state.lock().unwrap();
        if bundle.revision < state.highest_revision
            || (bundle.revision == state.highest_revision
                && state.current.is_some()
                && Some(bundle.id.as_str())
                    != state.current.as_ref().map(|current| current.id.as_str()))
        {
            return Err(ParserRuleError::new(
                "RULE_ROLLBACK",
                "远程规则版本异常，沿用当前规则",
            ));
        }
        Ok(())
    }

    async fn fetch_bundle(&self) -> RuleResult<ParserBundle> {
        let primary: RuleResult<ParserBundle> = async {
            let envelope = self.api("/v1/rules", None, HashMap::new()).await?;
            let bundle =
                ParserBundle::verify(&envelope, &self.public_key, self.now(), false)?;
            self.check_revision(&bundle)?;
            Ok(bundle)
        }
        .await;
        match primary {
            Ok(bundle) => Ok(bundle),
            Err(error) => {
                if self.is_closed() || self.backup_url.trim().is_empty() {
                    return Err(error);
                }
                let bundle = self.fetch_backup().await?;
                self.check_revision(&bundle)?;
                Ok(bundle)
            }
        }
    }

    async fn fetch_backup(&self) -> RuleResult<ParserBundle> {
        fn checked_uri(value: &str) -> RuleResult<url::Url> {
            let invalid =
                || ParserRuleError::new("RULE_BACKUP_URL", "备用规则地址无效");
            if value.len() > 4096
                || value
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
            {
                return Err(invalid());
            }
            let uri = url::Url::parse(value).map_err(|_| invalid())?;
            if uri.scheme() != "https"
                || uri.host_str().map(|host| host.is_empty()).unwrap_or(true)
                || !uri.username().is_empty()
                || uri.password().is_some()
                || uri.fragment().is_some()
            {
                return Err(invalid());
            }
            Ok(uri)
        }

        let mut uri = checked_uri(self.backup_url.trim())?;
        let segments: Vec<String> = uri
            .path_segments()
            .map(|segments| segments.map(str::to_string).collect())
            .unwrap_or_default();
        if uri.host_str() == Some("gitee.com")
            && segments.len() >= 5
            && segments[2] == "blob"
        {
            let mut rewritten = segments;
            rewritten[2] = "raw".to_string();
            if let Ok(mut target) = uri.path_segments_mut() {
                target.clear();
                for segment in &rewritten {
                    target.push(segment);
                }
            }
        }
        let original_host = uri.host_str().unwrap_or("").to_string();
        let mut visited = std::collections::HashSet::new();
        let mut redirects = 0;
        loop {
            if self.is_closed() {
                return Err(ParserRuleError::new("RULE_CLOSED", "解析服务已关闭"));
            }
            if !visited.insert(uri.to_string()) {
                return Err(ParserRuleError::new(
                    "RULE_BACKUP_URL",
                    "备用规则地址循环跳转",
                ));
            }
            let headers = HashMap::from([
                (
                    "Accept".to_string(),
                    "application/json, text/plain;q=0.9".to_string(),
                ),
                ("Cache-Control".to_string(), "no-cache".to_string()),
                ("User-Agent".to_string(), "Wenxi-Parser/2".to_string()),
            ]);
            let response = self
                .http
                .mutation_request("GET", uri.as_str(), None, &headers, false, None)
                .await
                .map_err(|error| ParserRuleError::new("RULE_NETWORK", error.message))?;
            if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                let location = response.header("location");
                if redirects >= 3 || location.is_empty() {
                    return Err(ParserRuleError::new(
                        "RULE_BACKUP_URL",
                        "备用规则地址跳转异常",
                    ));
                }
                let resolved = uri.join(&location).map_err(|_| {
                    ParserRuleError::new("RULE_BACKUP_URL", "备用规则地址无效")
                })?;
                let next = checked_uri(resolved.as_str())?;
                let next_host = next.host_str().unwrap_or("").to_string();
                let allowed = next_host == original_host
                    || (original_host == "gitee.com"
                        && (next_host == "giteeusercontent.com"
                            || next_host.ends_with(".giteeusercontent.com")));
                if !allowed {
                    return Err(ParserRuleError::new(
                        "RULE_BACKUP_URL",
                        "备用规则地址跳转异常",
                    ));
                }
                uri = next;
                redirects += 1;
                continue;
            }
            if response.status != 200 || response.body.as_bytes().len() > 1_048_576 {
                return Err(ParserRuleError::new(
                    "RULE_BACKUP_RESPONSE",
                    "备用规则暂不可用",
                ));
            }
            let body = response
                .body
                .strip_prefix('\u{feff}')
                .unwrap_or(&response.body);
            let value: Value = serde_json::from_str(body).map_err(|_| {
                ParserRuleError::new("RULE_BACKUP_RESPONSE", "备用规则文件格式不正确")
            })?;
            let document = as_json(&value);
            if document.get("kind").and_then(|v| v.as_str())
                == Some(ParserBundle::BACKUP_KIND)
            {
                return ParserBundle::verify_backup(&document, &self.public_key, self.now());
            }
            let envelope = if document.get("ok") == Some(&Value::Bool(true)) {
                document.obj("data")
            } else {
                document
            };
            return ParserBundle::verify(&envelope, &self.public_key, self.now(), false);
        }
    }

    /// Dart `_api`.
    async fn api(
        &self,
        path: &str,
        body: Option<Json>,
        headers: HashMap<String, String>,
    ) -> RuleResult<Json> {
        if !self.configured() || self.is_closed() {
            return Err(ParserRuleError::new(
                "HUB_UNAVAILABLE",
                "共享密码服务尚未连接",
            ));
        }
        if !api_path_regex().is_match(path) {
            return Err(ParserRuleError::new("HUB_PATH", "共享接口路径无效"));
        }
        let version = self.current_version();
        let url = format!("{}{}", self.url().trim_end_matches('/'), path);
        let method = if body.is_some() { "POST" } else { "GET" };
        let body_text = body
            .as_ref()
            .map(|value| serde_json::to_string(&Value::Object(value.clone())).unwrap_or_default());
        let mut request_headers = HashMap::from([
            (
                "Authorization".to_string(),
                format!("Bearer {}", self.api_key),
            ),
            ("User-Agent".to_string(), "Wenxi-Parser/2".to_string()),
            ("X-Parser-Engine".to_string(), ENGINE.to_string()),
            (
                "X-Parser-Client-Revision".to_string(),
                ParserBundle::CLIENT_REVISION.to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ]);
        request_headers.extend(headers);
        let response = self
            .http
            .mutation_request(
                method,
                &url,
                body_text.map(RequestBody::Text),
                &request_headers,
                false,
                Some("application/json"),
            )
            .await
            .map_err(|error| {
                let retryable = error.retryable
                    || matches!(
                        error.kind,
                        ErrorKind::HttpConnection
                            | ErrorKind::HttpTimeout
                            | ErrorKind::HttpCancelled
                    );
                ParserRuleError::new(
                    if retryable {
                        "RULE_NETWORK"
                    } else {
                        "HUB_UNAVAILABLE"
                    },
                    error.message,
                )
            })?;
        if self.is_closed() || version != self.current_version() {
            return Err(ParserRuleError::new(
                "HUB_CHANGED",
                "解析服务地址已更新，请重试",
            ));
        }
        if response.body.as_bytes().len() > 1_048_576 {
            return Err(ParserRuleError::new("HUB_RESPONSE", "共享服务响应过大"));
        }
        let parsed = response.json().map_err(|_| {
            ParserRuleError::new("HUB_UNAVAILABLE", "共享密码服务暂时无法访问")
        })?;
        if !response.successful() || parsed.get("ok") != Some(&Value::Bool(true)) {
            let code = parsed.obj("error").str("code");
            let message = match code.as_str() {
                "UNAUTHORIZED" => "共享服务接入配置已变化，请联系管理员".to_string(),
                "SITE_DISABLED" | "SITE_NOT_FOUND" => {
                    "此解析通道已停用，请切换通道".to_string()
                }
                "RATE_LIMITED" => "操作较频繁，请稍后重试".to_string(),
                "PASSWORD_CHANGED" | "VERSION_CHANGED" => {
                    "共享密码已有更新，请重新获取".to_string()
                }
                "UPSTREAM_DISABLED"
                | "interaction_required"
                | "quota_exhausted"
                | "share_rejected"
                | "WORKER_OFFLINE"
                | "JOB_BUSY"
                | "JOB_TIMEOUT"
                | "JOB_CANCELLED"
                | "JOB_EXPIRED"
                | "JOB_NOT_FOUND"
                | "JOB_NOT_READY"
                | "RULE_CHANGED"
                | "RULE_FILE_MISMATCH"
                | "RULE_DOWNLOAD_URL"
                | "RULE_RESPONSE"
                | "SESSION_REJECTED" => ParserServerClient::message(&code),
                _ => "共享密码服务暂时不可用，请稍后重试".to_string(),
            };
            return Err(ParserRuleError::new(
                if code.is_empty() {
                    "HUB_UNAVAILABLE".to_string()
                } else {
                    code
                },
                message,
            ));
        }
        Ok(parsed.obj("data"))
    }

    /// Dart `refresh({force})`; returns whether the active bundle changed.
    pub async fn refresh(&self, force: bool) -> RuleResult<bool> {
        if !self.configured() || self.is_closed() {
            return Ok(false);
        }
        let _gate = self.refresh_gate.lock().await;
        if !self.configured() || self.is_closed() {
            return Ok(false);
        }
        if !force {
            let state = self.state.lock().unwrap();
            if let Some(attempt) = state.last_attempt {
                let now = self.now();
                if now >= attempt && now - attempt < ChronoDuration::minutes(15) {
                    return Ok(false);
                }
            }
        }
        let version = self.current_version();
        self.load().await;
        if self.is_closed() || version != self.current_version() {
            return Ok(false);
        }
        self.state.lock().unwrap().last_attempt = Some(self.now());
        let outcome: RuleResult<Option<bool>> = async {
            let bundle = self.fetch_bundle().await?;
            if self.is_closed() || version != self.current_version() {
                return Ok(None);
            }
            self.persist_bundle(&bundle).await?;
            if self.is_closed() || version != self.current_version() {
                return Ok(None);
            }
            let same = self
                .state
                .lock()
                .unwrap()
                .current
                .as_ref()
                .map(|current| current.id == bundle.id)
                .unwrap_or(false);
            if same {
                let mut state = self.state.lock().unwrap();
                state.last_error = None;
                state.last_success = Some(self.now());
                return Ok(Some(false));
            }
            let index = serde_json::to_string(&json!({
                "id": bundle.id,
                "revision": bundle.revision,
            }))
            .unwrap_or_default();
            self.put_secret("current", &index).await?;
            if self.is_closed() || version != self.current_version() {
                return Ok(None);
            }
            {
                let mut state = self.state.lock().unwrap();
                state.current = Some(bundle.clone());
                state.bundles.insert(bundle.id.clone(), bundle.clone());
                state.highest_revision = bundle.revision;
                state.last_error = None;
                state.last_success = Some(self.now());
            }
            Ok(Some(true))
        }
        .await;
        match outcome {
            Ok(Some(changed)) => Ok(changed),
            Ok(None) => Ok(false),
            Err(error) => {
                if self.is_closed() || version != self.current_version() {
                    return Ok(false);
                }
                self.state.lock().unwrap().last_error = Some(error.code);
                Ok(false)
            }
        }
    }

    pub async fn refresh_after_failure(&self) -> RuleResult<bool> {
        let now = self.now();
        {
            let state = self.state.lock().unwrap();
            if let Some(last) = state.last_forced_refresh {
                if now >= last && now - last < ChronoDuration::minutes(1) {
                    return Ok(false);
                }
            }
        }
        self.state.lock().unwrap().last_forced_refresh = Some(now);
        self.refresh(true).await
    }

    fn next_beijing_midnight(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        let beijing = now + ChronoDuration::hours(8);
        let next_day = beijing
            .date_naive()
            .succ_opt()
            .unwrap_or_else(|| beijing.date_naive());
        let naive = next_day.and_hms_opt(0, 0, 0).unwrap_or_default();
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
            - ChronoDuration::hours(8)
    }

    pub async fn grant_password(&self, id: &str) -> RuleResult<String> {
        let password = self.cached_password(id).ok_or_else(|| {
            ParserRuleError::new("PASSWORD_REQUIRED", "请先验证当前解析密码")
        })?;
        let now = self.now();
        let until = self.next_beijing_midnight(now);
        self.save_password_grant(id, &password, until, None).await
    }

    pub async fn grant_local_password(
        &self,
        id: &str,
        value: &str,
        flow_fingerprint: &str,
    ) -> RuleResult<String> {
        if self.is_closed() {
            return Err(ParserRuleError::new("RULE_CLOSED", "解析服务已关闭"));
        }
        let flow = self
            .current_site(id)
            .and_then(|site| site.password_prompt.web_flow);
        let Some(flow) = flow else {
            return Err(ParserRuleError::new(
                "INVALID_WEB_FLOW",
                "取密规则已更新，请重新获取密码",
            ));
        };
        if flow.fingerprint != flow_fingerprint {
            return Err(ParserRuleError::new(
                "INVALID_WEB_FLOW",
                "取密规则已更新，请重新获取密码",
            ));
        }
        if !ParserPasswordWebResult::valid_password(value) {
            return Err(ParserRuleError::new(
                "PASSWORD_REQUIRED",
                "请填写完整的当前解析密码",
            ));
        }
        let now = self.now();
        let expires = now + ChronoDuration::milliseconds(flow.cache_duration_ms());
        let midnight = self.next_beijing_midnight(now);
        let until = if expires < midnight { expires } else { midnight };
        let password = ParserSharedPassword {
            value: value.to_string(),
            version: -1,
            expires_at: until,
        };
        self.save_password_grant(id, &password, until, Some(flow_fingerprint.to_string()))
            .await
    }

    async fn save_password_grant(
        &self,
        id: &str,
        password: &ParserSharedPassword,
        until: DateTime<Utc>,
        flow_fingerprint: Option<String>,
    ) -> RuleResult<String> {
        let now_ms = self.now().timestamp_millis();
        let mut grants = self.password_grants();
        grants.retain(|_, value| as_json(value).integer("until") > now_ms);
        while grants.len() >= 128 {
            let first = grants.keys().next().cloned();
            match first {
                Some(key) => {
                    grants.remove(&key);
                }
                None => break,
            }
        }
        let token = crypto::random_hex(24);
        let mut grant = Json::new();
        grant.insert("siteId".into(), json!(id));
        grant.insert("value".into(), json!(password.value));
        grant.insert("version".into(), json!(password.version));
        grant.insert("until".into(), json!(until.timestamp_millis()));
        if let Some(fingerprint) = flow_fingerprint {
            grant.insert("webFlow".into(), json!(fingerprint));
        }
        grants.insert(token.clone(), Value::Object(grant));
        let text = serde_json::to_string(&Value::Object(grants))
            .unwrap_or_else(|_| "{}".to_string());
        self.put_secret("passwordGrants", &text).await?;
        Ok(token)
    }

    fn password_grants(&self) -> Json {
        self.secret("passwordGrants")
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .map(|value| as_json(&value))
            .unwrap_or_default()
    }

    pub fn granted_password(
        &self,
        id: &str,
        token: Option<&str>,
    ) -> Option<ParserSharedPassword> {
        let token = token?;
        if !grant_token_regex().is_match(token) {
            return None;
        }
        let grants = self.password_grants();
        let data = grants.get(token).map(as_json).unwrap_or_default();
        if data.str("siteId") != id
            || data.str("value").is_empty()
            || data.integer("until") <= self.now().timestamp_millis()
        {
            return None;
        }
        if data.contains_key("webFlow") {
            let stored = data.str("webFlow");
            let current = self
                .current_site(id)
                .and_then(|site| site.password_prompt.web_flow)
                .map(|flow| flow.fingerprint);
            if data.integer("version") != -1
                || current.as_deref() != Some(stored.as_str())
            {
                return None;
            }
        }
        let expires = DateTime::<Utc>::from_timestamp_millis(data.integer("until"))?;
        let password = ParserSharedPassword {
            value: data.str("value"),
            version: data.integer("version"),
            expires_at: expires,
        };
        if self.is_rejected(id, &password) {
            None
        } else {
            Some(password)
        }
    }

    pub async fn revoke_password_grant(&self, token: Option<&str>) -> RuleResult<()> {
        let Some(token) = token else {
            return Ok(());
        };
        if token.is_empty() {
            return Ok(());
        }
        let mut grants = self.password_grants();
        if grants.remove(token).is_some() {
            let text = serde_json::to_string(&Value::Object(grants))
                .unwrap_or_else(|_| "{}".to_string());
            self.put_secret("passwordGrants", &text).await?;
        }
        Ok(())
    }

    /// Best-effort share of a locally verified password with the hub service.
    pub async fn share_granted_password(
        &self,
        id: &str,
        token: Option<&str>,
    ) -> RuleResult<()> {
        let approved = self.granted_password(id, token);
        let flow = self
            .current_site(id)
            .and_then(|site| site.password_prompt.web_flow);
        let (Some(approved), Some(flow)) = (approved, flow) else {
            return Ok(());
        };
        if self.is_closed()
            || !self.configured()
            || approved.version != -1
            || !flow.share_password
        {
            return Ok(());
        }
        let fingerprint = flow.fingerprint.clone();
        if self.password_metadata(id).await.is_err() {
            return Ok(());
        }
        let current_fingerprint = self
            .current_site(id)
            .and_then(|site| site.password_prompt.web_flow)
            .map(|flow| flow.fingerprint);
        if current_fingerprint.as_deref() != Some(fingerprint.as_str()) {
            return Ok(());
        }
        if self.granted_password(id, token).map(|value| value.value).as_deref()
            != Some(approved.value.as_str())
        {
            return Ok(());
        }
        let _ = self.submit_password(id, &approved.value).await;
        Ok(())
    }

    pub async fn password_metadata(&self, id: &str) -> RuleResult<()> {
        let response = self.api("/v1/sites", None, HashMap::new()).await?;
        let site = response
            .list("sites")
            .into_iter()
            .find(|site| site.str("id") == id);
        let Some(site) = site else {
            return Err(ParserRuleError::new(
                "RULE_UNAVAILABLE",
                "解析通道已停用或暂不可用，请切换通道",
            ));
        };
        self.state.lock().unwrap().metadata.insert(id.to_string(), site);
        Ok(())
    }

    fn cached_password(&self, id: &str) -> Option<ParserSharedPassword> {
        let raw = self.secret(&format!("password.{id}"))?;
        let value: Value = serde_json::from_str(&raw).ok()?;
        let data = as_json(&value);
        let value = data.str("value");
        if value.is_empty() || value.as_bytes().len() > 512 {
            return None;
        }
        let expires = DateTime::<Utc>::from_timestamp_millis(data.integer("expiresAt"))?;
        let result = ParserSharedPassword {
            value,
            version: data.integer("version"),
            expires_at: expires,
        };
        if self.is_rejected(id, &result) {
            None
        } else {
            Some(result)
        }
    }

    fn rejection(&self, id: &str) -> Json {
        self.secret(&format!("rejected.{id}"))
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .map(|value| as_json(&value))
            .unwrap_or_default()
    }

    fn password_hash(value: &str) -> String {
        crypto::sha256_hex_str(value)
    }

    fn is_rejected(&self, id: &str, password: &ParserSharedPassword) -> bool {
        let marker = self.rejection(id);
        marker.integer("version") == password.version
            && marker.str("hash") == Self::password_hash(&password.value)
    }

    /// Dart `password(id, force: ...)`.
    pub async fn password(&self, id: &str, force: bool) -> RuleResult<ParserSharedPassword> {
        if !site_id_regex().is_match(id) {
            return Err(ParserRuleError::new("HUB_SITE", "解析通道编号无效"));
        }
        if self.is_closed() {
            return Err(ParserRuleError::new(
                "HUB_UNAVAILABLE",
                "共享密码服务已关闭",
            ));
        }
        self.load().await;
        let cached = self.cached_password(id);
        let now = self.now();
        if !force {
            if let Some(cached) = &cached {
                if cached.expires_at > now {
                    return Ok(cached.clone());
                }
            }
        }
        let data = match self
            .api(&format!("/v1/sites/{id}/password"), None, HashMap::new())
            .await
        {
            Ok(data) => data,
            Err(error) => {
                if let Some(cached) = cached {
                    if !self.is_rejected(id, &cached)
                        && matches!(error.code.as_str(), "RULE_NETWORK" | "HUB_UNAVAILABLE")
                        && self.now() - cached.expires_at < ChronoDuration::hours(24)
                    {
                        return Ok(cached);
                    }
                }
                return Err(error);
            }
        };
        self.state
            .lock()
            .unwrap()
            .metadata
            .insert(id.to_string(), data.clone());
        let value = match data.get("password").and_then(|value| value.as_str()) {
            Some(value) if !value.is_empty() && value.as_bytes().len() <= 512 => {
                value.to_string()
            }
            _ => {
                self.put_secret(&format!("password.{id}"), "").await?;
                return Err(ParserPasswordRequired::new(id).into());
            }
        };
        let cache_for = data.integer("cacheFor").clamp(0, 300);
        let result = ParserSharedPassword {
            value,
            version: data.integer("version"),
            expires_at: self.now() + ChronoDuration::seconds(cache_for),
        };
        if self.is_rejected(id, &result) {
            return Err(ParserPasswordRequired::new(id).into());
        }
        let stored = serde_json::to_string(&json!({
            "value": result.value,
            "version": result.version,
            "expiresAt": result.expires_at.timestamp_millis(),
        }))
        .unwrap_or_default();
        self.put_secret(&format!("password.{id}"), &stored).await?;
        Ok(result)
    }

    pub async fn report_rejected(
        &self,
        id: &str,
        rejected: &ParserSharedPassword,
    ) -> RuleResult<()> {
        let cached = self.cached_password(id);
        if self.rejection(id).integer("version") <= rejected.version {
            let marker = serde_json::to_string(&json!({
                "version": rejected.version,
                "hash": Self::password_hash(&rejected.value),
            }))
            .unwrap_or_default();
            self.put_secret(&format!("rejected.{id}"), &marker).await?;
        }
        if let Some(cached) = cached {
            if cached.version == rejected.version && cached.value == rejected.value {
                self.put_secret(&format!("password.{id}"), "").await?;
            }
        }
        let mut body = Json::new();
        body.insert("version".into(), json!(rejected.version));
        body.insert("reason".into(), json!("password_rejected"));
        let _ = self
            .api(&format!("/v1/sites/{id}/report"), Some(body), HashMap::new())
            .await;
        Ok(())
    }

    pub async fn submit_password(&self, id: &str, value: &str) -> RuleResult<Json> {
        if value.trim().is_empty()
            || value.as_bytes().len() > 512
            || control_chars_regex().is_match(value)
        {
            return Err(ParserRuleError::new(
                "PASSWORD_REQUIRED",
                "请填写完整的当前解析密码",
            ));
        }
        if !self.state.lock().unwrap().metadata.contains_key(id) {
            self.password_metadata(id).await?;
        }
        let metadata_version = self
            .state
            .lock()
            .unwrap()
            .metadata
            .get(id)
            .map(|metadata| metadata.integer("version"));
        let base_version = metadata_version
            .or_else(|| self.cached_password(id).map(|password| password.version))
            .unwrap_or(0);
        let mut body = Json::new();
        body.insert("password".into(), json!(value));
        body.insert("baseVersion".into(), json!(base_version));
        let headers =
            HashMap::from([("Idempotency-Key".to_string(), crypto::random_hex(16))]);
        let result = self
            .api(&format!("/v1/sites/{id}/submissions"), Some(body), headers)
            .await?;
        if result.str("status") == "accepted" {
            self.password(id, true).await?;
        }
        Ok(result)
    }

    pub async fn submission(&self, id: &str) -> RuleResult<Json> {
        self.api(&format!("/v1/submissions/{id}"), None, HashMap::new())
            .await
    }

    pub async fn for_new_share(
        &self,
        site_id: Option<&str>,
        platform: CloudPlatform,
    ) -> RuleResult<Option<ParserSite>> {
        if !self.configured() {
            return Ok(None);
        }
        self.load().await;
        let missing = self.state.lock().unwrap().current.is_none();
        if missing {
            let _ = self.refresh(true).await;
        }
        self.check_public_parsing(platform)?;
        if self.state.lock().unwrap().current.is_none()
            && platform == CloudPlatform::Baidu
            && (site_id.is_none() || site_id == Some("mf_dg22"))
        {
            return Ok(None);
        }
        let desired = match site_id {
            Some(id) => id.to_string(),
            None => self.selected_for(platform),
        };
        let available = self.sites_for(platform);
        if let Some(site) = available.iter().find(|site| site.id() == desired) {
            return Ok(Some(site.clone()));
        }
        if site_id.is_none() && !available.is_empty() {
            return Ok(Some(available[0].clone()));
        }
        Err(ParserRuleError::new(
            "RULE_UNAVAILABLE",
            "该解析通道尚未发布或已停用，请切换通道或使用账号下载",
        ))
    }

    pub async fn snapshot(&self, bundle_id: &str, site_id: &str) -> RuleResult<ParserSite> {
        self.load().await;
        let result: RuleResult<ParserSite> = async {
            let bundle = self.read_archive(bundle_id, false).await?;
            bundle
                .sites
                .into_iter()
                .find(|site| site.id() == site_id)
                .ok_or_else(|| ParserRuleError::format("站点不存在"))
        }
        .await;
        result.map_err(|_| {
            ParserRuleError::new("RULE_CACHE", "此任务的原解析规则缺失，请重新解析分享后下载")
        })
    }

    pub async fn device(&self, site_id: &str) -> RuleResult<String> {
        self.load().await;
        if let Some(old) = self.secret(&format!("device.{site_id}")) {
            if device_regex().is_match(&old) {
                return Ok(old);
            }
        }
        let value = format!("wenxi_{}", crypto::random_hex(16));
        self.put_secret(&format!("device.{site_id}"), &value)
            .await?;
        Ok(value)
    }

    /// Parsing entry point: server rules go through the hub job protocol,
    /// client rules run in the local engine with the site device id.
    pub async fn execute_rule(
        &self,
        rule: &ParserRule,
        version: i64,
        operation: &str,
        input: Json,
        password: &str,
    ) -> RuleResult<Json> {
        self.ensure_public_parsing(rule.platform()).await?;
        if rule.runs_on_server() {
            return self.execute_server(rule, version, operation, input).await;
        }
        let device = self.device(&rule.device_group()).await?;
        self.engine
            .execute(rule, operation, input, password, &device)
            .await
    }

    pub async fn execute_server(
        &self,
        rule: &ParserRule,
        version: i64,
        operation: &str,
        input: Json,
    ) -> RuleResult<Json> {
        ParserServerClient::new()
            .execute(self, rule, version, operation, &input)
            .await
    }

    pub fn diagnostics(&self) -> Json {
        let state = self.state.lock().unwrap();
        let mut map = Json::new();
        map.insert("configured".into(), json!(self.configured()));
        map.insert(
            "revision".into(),
            state
                .current
                .as_ref()
                .map(|bundle| json!(bundle.revision))
                .unwrap_or(Value::Null),
        );
        let sites: Vec<Value> = state
            .current
            .as_ref()
            .map(|bundle| {
                bundle
                    .sites
                    .iter()
                    .filter(|site| {
                        Self::public_parsing_allowed_in(bundle, site.rule.platform())
                    })
                    .map(|site| json!({"id": site.id(), "version": site.version}))
                    .collect()
            })
            .unwrap_or_default();
        map.insert("sites".into(), Value::Array(sites));
        map.insert(
            "lastSuccess".into(),
            state
                .last_success
                .map(|value| json!(value.to_rfc3339()))
                .unwrap_or(Value::Null),
        );
        map.insert(
            "lastError".into(),
            state
                .last_error
                .as_ref()
                .map(|value| json!(value))
                .unwrap_or(Value::Null),
        );
        map
    }
}

#[async_trait]
impl ParserHubTransport for ParserRuleHub {
    async fn request(
        &self,
        path: &str,
        body: Option<Json>,
        headers: HashMap<String, String>,
    ) -> RuleResult<Json> {
        self.api(path, body, headers).await
    }

    async fn device(&self, site_id: &str) -> RuleResult<String> {
        ParserRuleHub::device(self, site_id).await
    }

    async fn pause(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    use wenxi_core::error::AppResult;
    use wenxi_core::json::JsonExt;
    use wenxi_core::models::Credential;

    use crate::rules::bigint::BigInt;

    const RSA_N_HEX: &str = "a11b9b5a5aec3f15b8aedffb2a754a348bcde46787bb8e8326e692c9b1250453d9f3b91f73b5ac66fa33f431a62f24eeb93cd116a12ac0dcebeeb05e0c6f86a0d755128671b86f17955fdbf61e9fe53e8936896004080addf6622f941190e8c7117c6940de930ed6308c02a135c02ffe97ca32d582ad7526c75b73e900f8aa425936897a349e169b5463ebfd682e5f9a0587f9429e2a96a2dd344c882474da8f04c8afcc60992637f8824de54ade59318f90f700178196b1de3622a2c7ca664cd9e1f1aeb1ecb871c1012b9950e2d5244c087d87e457d6ec237a6cbdbfd0306e6885a48de8b6a05043972bd35e28e9cfdc06c11a35ce618ccfe54a1aafaa3909";
    const RSA_D_HEX: &str = "033cf810269c317f690520ccde5359b0b92fa3fbddbb4c17c04029aaa2a41d146760d1f37b22a76ab1743a60061853fc755e2ed0aee01a5cc6643788c864b476c6a537d85a704bd15448073688f28b4bc8bbbf229e2a2037ca643a5316504c9175bd43ab515df0d226cb25a1626070c683fc052e0bf09b1672b2d89f520ced751c4362db73fc074cddefeb83ef298f68e60fe5ad05751172811ad270f332f6363ccd8edb318daa35884d671bb7b8ddb5e09b2236e208f3f3a1dc5fc7cc25b2e7552b0616979898c0edb608078324322c77191528de6bd243a7826581c2a19eea430d86b67d8c266cf76c338d274aa172b65bf3ad4d230ad593659a529feaad55";
    const PEM_B64: &str = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0FRRUFvUnViV2xyc1B4VzRydC83S25WSwpOSXZONUdlSHU0NkRKdWFTeWJFbEJGUFo4N2tmYzdXc1p2b3o5REdtTHlUdXVUelJGcUVxd056cjdyQmVERytHCm9OZFZFb1p4dUc4WGxWL2I5aDZmNVQ2Sk5vbGdCQWdLM2ZaaUw1UVJrT2pIRVh4cFFONlREdFl3akFLaE5jQXYKL3BmS010V0NyWFVteDF0ejZRRDRxa0paTm9sNk5KNFdtMVJqNi8xb0xsK2FCWWY1UXA0cWxxTGRORXlJSkhUYQpqd1RJcjh4Z21TWTMrSUpONVVyZVdUR1BrUGNBRjRHV3NkNDJJcUxIeW1aTTJlSHhyckhzdUhIQkFTdVpVT0xWCkpFd0lmWWZrVjlic0kzcHN2Yi9RTUc1b2hhU042TGFnVUVPWEs5TmVLT25QM0FiQkdqWE9ZWXpQNVVvYXI2bzUKQ1FJREFRQUIKLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg==";

    fn rsa_sign(message: &[u8]) -> Vec<u8> {
        let n = BigInt::from_bytes_be(&hex::decode(RSA_N_HEX).unwrap());
        let d = BigInt::from_bytes_be(&hex::decode(RSA_D_HEX).unwrap());
        let size = (n.bit_length() + 7) / 8;
        let digest = crypto::sha256(message);
        const PREFIX: [u8; 19] = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let ps_len = size - 3 - PREFIX.len() - digest.len();
        let mut encoded = vec![0u8; size];
        encoded[0] = 0x00;
        encoded[1] = 0x01;
        for byte in encoded.iter_mut().skip(2).take(ps_len) {
            *byte = 0xff;
        }
        encoded[2 + ps_len] = 0x00;
        encoded[3 + ps_len..3 + ps_len + PREFIX.len()].copy_from_slice(&PREFIX);
        encoded[3 + ps_len + PREFIX.len()..].copy_from_slice(&digest);
        let value = BigInt::from_bytes_be(&encoded);
        value.pow_mod(&d, &n).to_bytes_be(size)
    }

    fn sign_envelope(payload_text: &str) -> Json {
        let signature = rsa_sign(payload_text.as_bytes());
        let key_id: String = crypto::sha256_hex_str(
            &String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(PEM_B64)
                    .unwrap(),
            )
            .unwrap(),
        )
        .chars()
        .take(16)
        .collect();
        as_json(&json!({
            "algorithm": "RSA-SHA256",
            "keyId": key_id,
            "payload": base64::engine::general_purpose::STANDARD.encode(payload_text.as_bytes()),
            "signature": base64::engine::general_purpose::STANDARD.encode(signature),
        }))
    }

    fn rule_json() -> Json {
        as_json(&json!({
            "schema": 1,
            "engine": 4,
            "siteId": "workflow_test",
            "platform": "baidu",
            "name": "测试",
            "authMode": "none",
            "allowedHosts": ["api.example.com"],
            "downloadHosts": ["files.example.com"],
            "operations": {
                "list": {
                    "steps": [
                        {"id": "load", "method": "GET", "url": "https://api.example.com/list"}
                    ],
                    "result": {"list": {"$ref": "last.files"}}
                },
                "download": {
                    "steps": [
                        {"id": "link", "method": "GET", "url": "https://api.example.com/link"}
                    ],
                    "result": {
                        "fs_id": {"$ref": "input.file.fs_id"},
                        "urls": [{"$ref": "last.url"}]
                    }
                }
            }
        }))
    }

    fn web_flow_json() -> Value {
        json!({
            "schema": 1,
            "url": "https://mmhq.dg22.top/",
            "allowedHosts": ["mmhq.dg22.top"],
            "firstPassword": "",
            "sharePassword": true,
            "userAgent": "default",
            "script": "return {status: 'waiting'};",
            "pollIntervalMs": 800,
            "timeoutSeconds": 300,
            "cacheSeconds": 86400
        })
    }

    fn build_bundle(now: DateTime<Utc>) -> (Json, ParserBundle) {
        let rule = rule_json();
        let parsed = ParserRule::from_json(&rule).unwrap();
        let rule_text = serde_json::to_string(&Value::Object(parsed.json().clone())).unwrap();
        let rule_hash = crypto::sha256_hex_str(&rule_text);
        let payload = as_json(&json!({
            "schema": 1,
            "engine": 4,
            "revision": 3,
            "issuedAt": now.timestamp() - 60,
            "expiresAt": now.timestamp() + 3600,
            "rules": [{
                "siteId": "workflow_test",
                "version": 2,
                "ruleHash": rule_hash,
                "rule": Value::Object(rule),
                "guide": "使用说明",
                "obtainUrl": "https://mmhq.dg22.top/",
                "guideImages": [],
                "passwordPrompt": {
                    "title": "测试通道",
                    "message": "请获取密码",
                    "webFlow": web_flow_json()
                }
            }],
            "publicParsing": {"baidu": true}
        }));
        let payload_text =
            serde_json::to_string(&Value::Object(payload.clone())).unwrap();
        let envelope = sign_envelope(&payload_text);
        let bundle =
            ParserBundle::verify(&envelope, PEM_B64, now.clone(), false).unwrap();
        (envelope, bundle)
    }

    fn fixed_now() -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap()
    }

    /// RSA signing in the pure-Rust BigInt is slow in debug builds; all tests
    /// share the same deterministic fixed bundle so sign it once.
    fn fixed_bundle() -> (Json, ParserBundle) {
        static CACHE: std::sync::OnceLock<(Json, ParserBundle)> =
            std::sync::OnceLock::new();
        CACHE.get_or_init(|| build_bundle(fixed_now())).clone()
    }

    #[derive(Default)]
    struct MemoryStore {
        secrets: StdMutex<HashMap<String, String>>,
    }

    #[async_trait]
    impl CredentialStore for MemoryStore {
        fn credential(&self, _platform: CloudPlatform) -> Option<Credential> {
            None
        }

        async fn put_credential(
            &self,
            _platform: CloudPlatform,
            _credential: Credential,
        ) -> AppResult<()> {
            Ok(())
        }

        fn secret(&self, key: &str) -> Option<String> {
            self.secrets.lock().unwrap().get(key).cloned()
        }

        async fn put_secret(&self, key: &str, value: &str) -> AppResult<()> {
            self.secrets
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
            Ok(())
        }
    }

    #[test]
    fn password_prompt_parses_and_validates() {
        let default = ParserPasswordPrompt::from_json(None).unwrap();
        assert_eq!(default.title, "");
        assert_eq!(default.message, ParserPasswordPrompt::DEFAULT_MESSAGE);
        assert_eq!(default.button_text, ParserPasswordPrompt::DEFAULT_BUTTON_TEXT);
        assert!(default.button_enabled);
        assert_eq!(default.format, "text");
        assert!(default.auto_fill);
        assert!(default.web_flow.is_none());

        let prompt = ParserPasswordPrompt::from_json(Some(&json!({
            "title": "  标题  ",
            "message": "   ",
            "buttonText": "去获取",
            "buttonEnabled": false,
            "format": "markdown",
            "autoFill": false
        })))
        .unwrap();
        assert_eq!(prompt.title, "标题");
        assert_eq!(prompt.message, ParserPasswordPrompt::DEFAULT_MESSAGE);
        assert_eq!(prompt.button_text, "去获取");
        assert!(!prompt.button_enabled);
        assert_eq!(prompt.format, "markdown");
        assert!(!prompt.auto_fill);

        for bad in [
            json!({"format": "html"}),
            json!({"buttonEnabled": "yes"}),
            json!({"autoFill": 1}),
            json!({"title": "x".repeat(121)}),
            json!({"message": "bad\u{0001}"}),
            json!("not-an-object"),
        ] {
            assert!(ParserPasswordPrompt::from_json(Some(&bad)).is_err());
        }
    }

    #[test]
    fn verifies_signed_bundle_and_rejects_tampering() {
        let now = fixed_now();
        let (envelope, bundle) = fixed_bundle();
        assert_eq!(bundle.revision, 3);
        assert_eq!(bundle.sites.len(), 1);
        assert_eq!(bundle.sites[0].id(), "workflow_test");
        assert_eq!(bundle.sites[0].version, 2);
        assert_eq!(bundle.sites[0].password_prompt.title, "测试通道");
        assert!(bundle.sites[0].password_prompt.web_flow.is_some());
        assert_eq!(bundle.public_parsing.get(&CloudPlatform::Baidu), Some(&true));
        assert_eq!(bundle.public_parsing.get(&CloudPlatform::Quark), None);

        let mut tampered = envelope.clone();
        tampered.insert(
            "payload".into(),
            json!(base64::engine::general_purpose::STANDARD.encode("{}")),
        );
        let error =
            ParserBundle::verify(&tampered, PEM_B64, now.clone(), false).unwrap_err();
        assert_eq!(error.code, "RULE_SIGNATURE");

        // Archived bundles may be verified after expiry, live ones may not.
        let future = now + ChronoDuration::days(10);
        assert!(ParserBundle::verify(&envelope, PEM_B64, future.clone(), true).is_ok());
        assert_eq!(
            ParserBundle::verify(&envelope, PEM_B64, future, false)
                .unwrap_err()
                .code,
            "RULE_SIGNATURE"
        );
    }

    #[test]
    fn verifies_backup_attestation_and_wrappers() {
        let now = fixed_now();
        let (envelope, bundle) = fixed_bundle();
        let proof_text = serde_json::to_string(&json!({
            "schema": 1,
            "purpose": ParserBundle::BACKUP_KIND,
            "issuedAt": now.timestamp() - 10,
            "expiresAt": now.timestamp() + 3600,
            "bundleId": bundle.id,
        }))
        .unwrap();
        let attestation = sign_envelope(&proof_text);
        let document = as_json(&json!({
            "schema": 1,
            "kind": ParserBundle::BACKUP_KIND,
            "attestation": Value::Object(attestation.clone()),
            "bundle": Value::Object(envelope.clone()),
        }));
        let verified =
            ParserBundle::verify_backup(&document, PEM_B64, now.clone()).unwrap();
        assert_eq!(verified.id, bundle.id);

        let wrapped = as_json(&json!({
            "clients": {"2": {
                "engines": {"4": {
                    "schema": 1,
                    "kind": ParserBundle::BACKUP_KIND,
                    "attestation": Value::Object(attestation),
                    "bundle": Value::Object(envelope),
                }}
            }}
        }));
        let verified = ParserBundle::verify_backup(&wrapped, PEM_B64, now.clone()).unwrap();
        assert_eq!(verified.revision, 3);

        let mut bad = document;
        bad.insert("kind".into(), json!("other"));
        assert_eq!(
            ParserBundle::verify_backup(&bad, PEM_B64, now).unwrap_err().code,
            "RULE_BACKUP_SIGNATURE"
        );
    }

    #[tokio::test]
    async fn hub_restores_cache_and_handles_grants() {
        let now = fixed_now();
        let directory =
            std::env::temp_dir().join(format!("wenxi-hub-test-{}", crypto::random_hex(8)));
        let (envelope, bundle) = fixed_bundle();
        let namespace: String = crypto::sha256_hex_str(&format!("identity-v2|{PEM_B64}"))
            .chars()
            .take(24)
            .collect();
        let root = directory.join("parser-rules");
        let cache_dir = root.join(&namespace);
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(
            cache_dir.join(format!("{}.json", bundle.id)),
            serde_json::to_string(&Value::Object(envelope)).unwrap(),
        )
        .unwrap();

        let store = Arc::new(MemoryStore::default());
        store
            .put_secret(
                &format!("parserHub.{namespace}.current"),
                &serde_json::to_string(&json!({"id": bundle.id, "revision": 3}))
                    .unwrap(),
            )
            .await
            .unwrap();
        let clock_now = now.clone();
        let hub = ParserRuleHub::new(
            store.clone(),
            &directory,
            ParserHubOptions {
                url: BackendEndpoints::PARSER.to_string(),
                api_key: "test-key".to_string(),
                public_key: PEM_B64.to_string(),
                backup_url: String::new(),
                http: None,
                site_http: None,
                password_document_http: None,
                clock: Some(Arc::new(move || clock_now.clone())),
            },
        );
        assert!(hub.configured());

        hub.load().await;
        assert!(hub.has_manifest());
        assert_eq!(hub.sites_for(CloudPlatform::Baidu).len(), 1);
        assert!(hub.current_site("workflow_test").is_some());
        assert_eq!(hub.selected_id(), "mf_dg22");
        assert_eq!(hub.selected_for(CloudPlatform::Baidu), "mf_dg22");
        assert_eq!(hub.selected_for(CloudPlatform::Quark), "");
        assert!(hub.check_public_parsing(CloudPlatform::Baidu).is_ok());
        assert!(hub.public_parsing_allowed(CloudPlatform::Quark));

        let site = hub
            .for_new_share(None, CloudPlatform::Baidu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(site.id(), "workflow_test");
        hub.select("workflow_test").await.unwrap();
        assert_eq!(hub.selected_id(), "workflow_test");
        let snapshot = hub.snapshot(&bundle.id, "workflow_test").await.unwrap();
        assert_eq!(snapshot.id(), "workflow_test");

        let diagnostics = hub.diagnostics();
        assert_eq!(diagnostics.boolean("configured"), true);
        assert_eq!(diagnostics.integer("revision"), 3);
        assert_eq!(diagnostics.list("sites").len(), 1);

        let device = hub.device("workflow_test").await.unwrap();
        assert!(device_regex().is_match(&device));
        assert_eq!(hub.device("workflow_test").await.unwrap(), device);

        // Shared password grant.
        assert_eq!(
            hub.grant_password("workflow_test").await.unwrap_err().code,
            "PASSWORD_REQUIRED"
        );
        store
            .put_secret(
                &format!("parserHub.{namespace}.password.workflow_test"),
                &serde_json::to_string(&json!({
                    "value": "abc123",
                    "version": 2,
                    "expiresAt": now.timestamp_millis() + 3_600_000,
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let token = hub.grant_password("workflow_test").await.unwrap();
        assert!(grant_token_regex().is_match(&token));
        let approved = hub.granted_password("workflow_test", Some(&token)).unwrap();
        assert_eq!(approved.value, "abc123");
        assert_eq!(approved.version, 2);
        assert!(hub.granted_password("other_site", Some(&token)).is_none());
        hub.revoke_password_grant(Some(&token)).await.unwrap();
        assert!(hub.granted_password("workflow_test", Some(&token)).is_none());

        // Local web-flow password grant.
        let flow = hub
            .current_site("workflow_test")
            .unwrap()
            .password_prompt
            .web_flow
            .unwrap();
        let local_token = hub
            .grant_local_password("workflow_test", "localpass", &flow.fingerprint)
            .await
            .unwrap();
        let local = hub
            .granted_password("workflow_test", Some(&local_token))
            .unwrap();
        assert_eq!(local.value, "localpass");
        assert_eq!(local.version, -1);
        assert!(hub
            .grant_local_password("workflow_test", "localpass", "wrong")
            .await
            .is_err());
        assert!(hub
            .grant_local_password("workflow_test", "\u{2022}\u{2022}\u{2022}", &flow.fingerprint)
            .await
            .is_err());
        hub.revoke_password_grant(Some(&local_token)).await.unwrap();

        // Endpoint update normalizes trailing slashes and rewrites legacy URLs.
        assert!(hub.update_endpoint(Some("https://example.com/parser/")));
        assert_eq!(hub.url(), "https://example.com/parser");
        assert!(!hub.update_endpoint(Some("https://example.com/parser")));

        hub.close();
        let _ = std::fs::remove_dir_all(&directory);
    }
}
