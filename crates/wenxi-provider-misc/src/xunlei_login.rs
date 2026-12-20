//! Xunlei account/password/SMS login helpers. Port of `xunlei_login.dart`.
//!
//! The connector itself only consumes stored tokens; this service keeps the
//! original login protocol (device signing, captcha initialisation, token
//! exchange) available for callers that perform a fresh login.

use std::fmt;
use std::sync::Arc;

use rand::Rng;
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::json::{Json, JsonExt};
use wenxi_core::models::{CloudAccount, Credential};
use wenxi_http::{headers as http_headers, HttpResult, JsonHttp};

use crate::helpers::StringExt;
use crate::xunlei_protocol::{XunleiDevice, XunleiDevices, XunleiProtocol};

/// Dart `SmsChallenge`.
#[derive(Debug, Clone)]
pub struct SmsChallenge {
    pub mobile: String,
    pub credit_key: String,
    pub token: String,
    pub device_id: String,
}

/// Dart `XunleiVerificationRequired`.
#[derive(Debug, Clone)]
pub struct XunleiVerificationRequired {
    pub url: String,
    pub credit_key: String,
    pub token: String,
    pub message: String,
    pub device_id: String,
}

impl fmt::Display for XunleiVerificationRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for XunleiVerificationRequired {}

/// Result error of the login service: either a plain `AppError` or a security
/// verification challenge that the UI has to complete.
#[derive(Debug)]
pub enum XunleiLoginError {
    App(AppError),
    Verification(XunleiVerificationRequired),
}

impl From<AppError> for XunleiLoginError {
    fn from(value: AppError) -> Self {
        Self::App(value)
    }
}

impl fmt::Display for XunleiLoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::App(error) => f.write_str(&error.message),
            Self::Verification(error) => f.write_str(&error.message),
        }
    }
}

impl std::error::Error for XunleiLoginError {}

impl XunleiLoginError {
    /// Convert to the shared `AppError` used by `CloudConnector`.
    pub fn into_app_error(self) -> AppError {
        match self {
            Self::App(error) => error,
            Self::Verification(error) => AppError::new(error.message),
        }
    }
}

/// `XunleiLoginService`.
pub struct XunleiLoginService {
    http: JsonHttp,
    devices: Arc<XunleiDevices>,
    auth_base: String,
}

impl XunleiLoginService {
    pub fn new(http: JsonHttp, devices: Arc<XunleiDevices>) -> Self {
        Self {
            http,
            devices,
            auth_base: XunleiProtocol::AUTH_BASE.to_string(),
        }
    }

    pub fn with_auth_base(http: JsonHttp, devices: Arc<XunleiDevices>, auth_base: &str) -> Self {
        Self {
            http,
            devices,
            auth_base: auth_base.to_string(),
        }
    }

    pub fn is_mobile(value: &str) -> bool {
        Regex::new(r"^\+?[0-9]{7,15}$")
            .unwrap()
            .is_match(value.trim())
    }

    pub fn message(j: &Json, fallback: &str) -> String {
        j.str("errorDesc")
            .if_empty(j.str("error_description"))
            .if_empty(j.str("message"))
            .if_empty(fallback)
    }

    pub fn base(
        &self,
        device: &XunleiDevice,
        version: &str,
        sdk: &str,
        credit_key: &str,
    ) -> Json {
        let mut sequence = rand::thread_rng();
        let sequence_no = 10_000_000 + sequence.gen_range(0..89_999_999u32);
        let mut map = Json::new();
        map.insert("protocolVersion".into(), json!("301"));
        map.insert("sequenceNo".into(), json!(sequence_no.to_string()));
        map.insert("platformVersion".into(), json!("10"));
        map.insert("isCompressed".into(), json!("0"));
        map.insert("appid".into(), json!("40"));
        map.insert("clientVersion".into(), json!(version));
        map.insert("peerID".into(), json!(device.peer));
        map.insert(
            "appName".into(),
            json!(format!("ANDROID-{}", XunleiProtocol::PACKAGE_NAME)),
        );
        map.insert("sdkVersion".into(), json!(sdk));
        map.insert("devicesign".into(), json!(device.sign()));
        map.insert("netWorkType".into(), json!("WIFI"));
        map.insert("providerName".into(), json!("NONE"));
        map.insert("deviceModel".into(), json!("M2004J7AC"));
        map.insert("deviceName".into(), json!("Xiaomi_M2004j7ac"));
        map.insert("OSVersion".into(), json!("12"));
        map.insert("creditkey".into(), json!(credit_key));
        map.insert("hl".into(), json!("zh-CN"));
        map
    }

    async fn post(&self, path: &str, body: &Json, agent: &str) -> AppResult<Json> {
        self.http.checkpoint()?;
        let url = format!("{}{path}", self.auth_base);
        let headers = http_headers(&[
            ("User-Agent", agent),
            ("Content-Type", "application/json"),
        ]);
        let response = self
            .http
            .post_json(&url, &Value::Object(body.clone()), &headers)
            .await?;
        self.http.checkpoint()?;
        Self::check_available(&response)?;
        let j = response.json()?;
        require(
            response.successful()
                || !j.str("errorCode").is_empty()
                || !j.str("error").is_empty(),
            format!("迅雷登录请求失败（HTTP {}）", response.status),
        )?;
        Ok(j)
    }

    pub fn check_available(response: &HttpResult) -> AppResult<()> {
        if response.status == 408 || response.status == 429 || response.status >= 500 {
            let mut error = AppError::new("迅雷登录服务暂不可用，请稍后重试")
                .kind(ErrorKind::HttpStatus)
                .status(response.status)
                .retryable(true);
            error.retry_after = response.header("retry-after");
            return Err(error);
        }
        Ok(())
    }

    pub async fn password(
        &self,
        username: &str,
        password: &str,
        remember_password: bool,
    ) -> Result<(Credential, CloudAccount), XunleiLoginError> {
        let account = username.trim();
        require(
            !account.is_empty() && !password.is_empty(),
            "请输入账号和密码",
        )?;
        require(
            account.chars().count() <= 254 && password.chars().count() <= 256,
            "账号或密码过长",
        )?;
        let device = self.devices.get().await?;
        let mut body = self.base(&device, "25.0.5.25", "513006", "");
        body.insert("userName".into(), json!(account));
        body.insert("passWord".into(), json!(password));
        body.insert("verifyKey".into(), json!(""));
        body.insert("verifyCode".into(), json!(""));
        body.insert("isMd5Pwd".into(), json!("0"));
        let login = self
            .post(
                "/xluser.core.login/v3/login",
                &body,
                "android-ok-http-client/xl-acc-sdk/version-5.1.3.513006",
            )
            .await?;
        let (credential, cloud_account) = self.finish(&login, &device, account).await?;
        if !remember_password {
            return Ok((credential, cloud_account));
        }
        let mut fields = std::collections::HashMap::new();
        fields.insert("authType".to_string(), "passwordToken".to_string());
        fields.insert("username".to_string(), account.to_string());
        fields.insert("password".to_string(), password.to_string());
        Ok((credential.with_fields_preserve(fields), cloud_account))
    }

    pub async fn send_sms(&self, mobile: &str) -> Result<SmsChallenge, XunleiLoginError> {
        require(Self::is_mobile(mobile), "请输入接收验证码的手机号")?;
        let device = self.devices.get().await?;
        let mut body = self.base(&device, XunleiProtocol::VERSION, "231500", "");
        body.insert("mobile".into(), json!(mobile.trim()));
        body.insert("register".into(), json!("0"));
        let j = self
            .post(
                "/xluser.core.login/v3/sendsms",
                &body,
                "android-ok-http-client/xl-acc-sdk/version-5.0.12.512000",
            )
            .await?;
        let error_code = j.str("errorCode");
        let error = j.str("error");
        let credit_key = j.str("creditkey");
        require(
            (error_code.is_empty() || error_code == "0")
                && (error.is_empty() || error == "success")
                && !credit_key.is_empty(),
            Self::message(&j, "短信发送失败，可重试或使用网页验证"),
        )?;
        Ok(SmsChallenge {
            mobile: mobile.trim().to_string(),
            credit_key,
            token: j.str("token"),
            device_id: device.id,
        })
    }

    pub async fn verify_sms(
        &self,
        challenge: &SmsChallenge,
        code: &str,
    ) -> Result<(Credential, CloudAccount), XunleiLoginError> {
        let trimmed = code.trim();
        require(
            Regex::new(r"^[0-9]{4,8}$").unwrap().is_match(trimmed),
            "请输入正确的短信验证码",
        )?;
        let device = self.devices.get().await?;
        require(
            device.id == challenge.device_id && !challenge.credit_key.is_empty(),
            "验证已失效，请重新发送验证码",
        )?;
        let mut body = self.base(
            &device,
            XunleiProtocol::VERSION,
            "231500",
            &challenge.credit_key,
        );
        body.insert("mobile".into(), json!(challenge.mobile));
        body.insert("smsCode".into(), json!(trimmed));
        body.insert("token".into(), json!(challenge.token));
        body.insert("register".into(), json!("0"));
        let j = self
            .post(
                "/xluser.core.login/v3/smslogin",
                &body,
                "android-ok-http-client/xl-acc-sdk/version-5.0.12.512000",
            )
            .await?;
        self.finish(&j, &device, &challenge.mobile).await
    }

    pub async fn app_post(
        &self,
        path: &str,
        body: &Json,
        device: &XunleiDevice,
        captcha: &str,
    ) -> AppResult<HttpResult> {
        self.http.checkpoint()?;
        let url = format!("{}{path}", self.auth_base);
        let mut headers = http_headers(&[
            ("User-Agent", XunleiProtocol::APP_UA),
            ("Accept", "application/json;charset=UTF-8"),
            ("X-Client-Id", XunleiProtocol::CLIENT_ID),
            ("X-Device-Id", device.id.as_str()),
            ("X-Client-Version", XunleiProtocol::VERSION),
        ]);
        if !captcha.is_empty() {
            headers.insert("X-Captcha-Token".to_string(), captcha.to_string());
        }
        let response = self
            .http
            .post_json(&url, &Value::Object(body.clone()), &headers)
            .await?;
        self.http.checkpoint()?;
        Self::check_available(&response)?;
        Ok(response)
    }

    pub async fn finish(
        &self,
        login: &Json,
        device: &XunleiDevice,
        username: &str,
    ) -> Result<(Credential, CloudAccount), XunleiLoginError> {
        let code = login.str("errorCode");
        let error = login.str("error");
        if !(code == "0" || error == "success") || login.str("sessionID").is_empty() {
            if error == "review_panel" || code == "1007" || !login.str("verifyType").is_empty() {
                let review_url = login.str("reviewurl");
                let url = if XunleiProtocol::trusted_page(Some(&review_url)) {
                    review_url
                } else {
                    String::new()
                };
                let (credit_key, token) = url::Url::parse(&url)
                    .ok()
                    .map(|parsed| {
                        let mut credit = String::new();
                        let mut token = String::new();
                        for (key, value) in parsed.query_pairs() {
                            if key == "creditkey" {
                                credit = value.into_owned();
                            } else if key == "token" {
                                token = value.into_owned();
                            }
                        }
                        (credit, token)
                    })
                    .unwrap_or_default();
                return Err(XunleiLoginError::Verification(
                    XunleiVerificationRequired {
                        url,
                        credit_key,
                        token,
                        message: Self::message(login, "请完成安全验证后继续登录"),
                        device_id: device.id.clone(),
                    },
                ));
            }
            return Err(XunleiLoginError::App(AppError::new(Self::message(
                login,
                "登录失败，请检查账号密码或验证码",
            ))));
        }
        let timestamp = chrono::Utc::now().timestamp_millis().to_string();
        let mut meta = Json::new();
        meta.insert("username".into(), json!(username));
        meta.insert(
            "client_version".into(),
            json!(XunleiProtocol::VERSION),
        );
        meta.insert(
            "package_name".into(),
            json!(XunleiProtocol::PACKAGE_NAME),
        );
        meta.insert("timestamp".into(), json!(timestamp));
        meta.insert(
            "captcha_sign".into(),
            json!(XunleiProtocol::captcha_sign(&device.id, &timestamp)),
        );
        meta.insert("user_id".into(), json!(login.str("userID")));
        let mut captcha_body = Json::new();
        captcha_body.insert("action".into(), json!("POST:/auth/signin/token"));
        captcha_body.insert("captcha_token".into(), json!(""));
        captcha_body.insert("client_id".into(), json!(XunleiProtocol::CLIENT_ID));
        captcha_body.insert("device_id".into(), json!(device.id));
        captcha_body.insert("meta".into(), Value::Object(meta));
        captcha_body.insert(
            "redirect_uri".into(),
            json!("xlaccsdk01://xunlei.com/callback?state=harbor"),
        );
        let captcha_response = self
            .app_post("/v1/shield/captcha/init", &captcha_body, device, "")
            .await?;
        let captcha_json = captcha_response.json()?;
        let captcha = captcha_json.str("captcha_token");
        require(
            captcha_response.successful() && !captcha.is_empty(),
            Self::message(&captcha_json, "安全验证初始化失败，请重试"),
        )?;
        let mut token_body = Json::new();
        token_body.insert("client_id".into(), json!(XunleiProtocol::CLIENT_ID));
        token_body.insert(
            "client_secret".into(),
            json!(XunleiProtocol::CLIENT_SECRET),
        );
        token_body.insert(
            "provider".into(),
            json!("access_end_point_token"),
        );
        token_body.insert("signin_token".into(), json!(login.str("sessionID")));
        let response = self
            .app_post("/v1/auth/signin/token", &token_body, device, &captcha)
            .await?;
        let j = response.json()?;
        let access = j.str("access_token").if_empty(j.str("accessToken"));
        require(
            response.successful() && !access.is_empty(),
            Self::message(&j, "登录凭证获取失败，请重新登录"),
        )?;
        let refresh = j.str("refresh_token").if_empty(j.str("refreshToken"));
        let nickname = login.str("nickName").if_empty("迅雷用户");
        let mut fields = std::collections::HashMap::new();
        fields.insert("primary".to_string(), access.clone());
        fields.insert("secondary".to_string(), refresh.clone());
        fields.insert("accessToken".to_string(), access);
        fields.insert("refreshToken".to_string(), refresh);
        fields.insert("captchaToken".to_string(), captcha);
        fields.insert("deviceId".to_string(), device.id.clone());
        fields.insert("peerId".to_string(), device.peer.clone());
        fields.insert("deviceSign".to_string(), device.sign());
        fields.insert("clientId".to_string(), XunleiProtocol::CLIENT_ID.to_string());
        fields.insert(
            "clientSecret".to_string(),
            XunleiProtocol::CLIENT_SECRET.to_string(),
        );
        fields.insert(
            "clientVersion".to_string(),
            XunleiProtocol::VERSION.to_string(),
        );
        fields.insert(
            "packageName".to_string(),
            XunleiProtocol::PACKAGE_NAME.to_string(),
        );
        fields.insert("userId".to_string(), login.str("userID"));
        fields.insert("nickname".to_string(), nickname.clone());
        let credential = Credential::new("迅雷云盘", fields);
        Ok((credential, CloudAccount::new(nickname, 0, 0)))
    }
}
