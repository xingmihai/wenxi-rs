use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use wenxi_core::error::ErrorKind;
use wenxi_core::file_types::{file_kind, FileKind};
use wenxi_core::json::JsonExt;
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudConnector, CloudFile, CloudPlatform, Credential, ParsedLink,
};
use wenxi_http::{HttpResult, JsonHttp};

use crate::cloud::{
    cloud_session, cloud_success, login_required_response, parse_set_cookie_updates,
    CloudShared,
};
use crate::hls::HlsPlaylist;
use crate::quark::QuarkConnector;
use crate::quark_mobile_transfer::{
    encrypt_plain, QuarkMobileAuth, QuarkTransferDevice, QuarkTransferDeviceInfo,
};
use crate::quark_uc::{base_success, md5_digest, no_md5};
use crate::uc::UcConnector;
use crate::uc_tv_protocol::UcTvProtocol;
use crate::uc_video_download::UcVideoDownload;
use crate::util::{
    cookie_pairs, has_control, merge_cookies, normalize_credential, parse_i64_opt, plausible,
    unescape_display_name,
};

fn shared(platform: CloudPlatform) -> Arc<CloudShared> {
    Arc::new(CloudShared {
        platform,
        transport: JsonHttp::new(),
        store: None,
        web_ua: "web-ua".to_string(),
        api_ua: "api-ua".to_string(),
        now: Arc::new(|| 1_700_000_000_000),
        task_delay: Duration::from_millis(0),
        stage_cleanup: None,
        direct_share_download_enabled: None,
        temp_root_gate: tokio::sync::Mutex::new(()),
        refresh_gate: tokio::sync::Mutex::new(()),
    })
}

fn result(status: u16, body: serde_json::Value) -> HttpResult {
    HttpResult::new(status, body.to_string())
}

#[test]
fn md5_digest_accepts_plain_labelled_and_base64_forms() {
    let plain = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        md5_digest(Some(&json!(plain))),
        "0123456789abcdef0123456789abcdef"
    );
    assert_eq!(
        md5_digest(Some(&json!("MD5:0123456789ABCDEF0123456789ABCDEF;"))),
        "0123456789abcdef0123456789abcdef"
    );
    assert_eq!(
        md5_digest(Some(&json!("md5=0123456789abcdef0123456789abcdef"))),
        "0123456789abcdef0123456789abcdef"
    );
    for empty in ["", "0", "null", "NULL", "none", "undefined"] {
        assert_eq!(md5_digest(Some(&json!(empty))), "", "value {empty}");
    }
    assert_eq!(md5_digest(None), "");
    assert_eq!(md5_digest(Some(&json!(null))), "");
    // 16 raw bytes encoded as Base64 normalize to the hex digest.
    let raw = [
        0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef,
    ];
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw);
    assert_eq!(
        md5_digest(Some(&json!(b64))),
        "0123456789abcdef0123456789abcdef"
    );
    assert_eq!(md5_digest(Some(&json!("not-a-digest"))), "");
}

#[test]
fn no_md5_recognizes_provider_markers() {
    for marker in ["", "0", "null", "none", "undefined", "-", "n/a", "NA", " None "] {
        assert!(no_md5(Some(&json!(marker))), "marker {marker:?}");
    }
    assert!(!no_md5(Some(&json!("0123456789abcdef0123456789abcdef"))));
}

#[test]
fn cloud_success_handles_status_code_data_and_capacity() {
    let quark = shared(CloudPlatform::Quark);
    let uc = shared(CloudPlatform::Uc);

    let ok = cloud_success(
        &quark,
        &result(200, json!({"status": 200, "code": 0, "data": {"fid": "abc"}})),
    )
    .unwrap();
    assert_eq!(ok.str("fid"), "abc");

    let list = cloud_success(
        &uc,
        &result(200, json!({"status": 200, "code": 0, "data": [{"fid": "1"}]})),
    )
    .unwrap();
    assert_eq!(list.get("data").unwrap().as_array().unwrap().len(), 1);

    let no_status = cloud_success(&quark, &result(200, json!({"code": 0, "data": {}}))).unwrap();
    assert!(no_status.is_empty());

    let missing = cloud_success(&quark, &result(200, json!({"status": 200, "code": 0})))
        .unwrap_err();
    assert_eq!(missing.message, "夸克 响应缺少有效数据，请重试");

    let message = cloud_success(
        &uc,
        &result(200, json!({"status": 200, "code": 5, "message": "文件不存在"})),
    )
    .unwrap_err();
    assert_eq!(message.message, "文件不存在");

    let fallback = cloud_success(
        &quark,
        &result(500, json!({"status": 500, "code": 1, "message": ""})),
    )
    .unwrap_err();
    assert_eq!(fallback.message, "夸克 请求失败（HTTP 500）");

    let capacity = cloud_success(
        &quark,
        &result(200, json!({"status": 200, "code": 32003, "message": "quota"})),
    )
    .unwrap_err();
    assert_eq!(
        capacity.message,
        "网盘空间不足，可尝试打开实用性功能的突破文件大小限制再试"
    );

    let capacity_message = cloud_success(
        &uc,
        &result(
            200,
            json!({"status": 200, "code": 1, "message": "capacity limit reached"}),
        ),
    )
    .unwrap_err();
    assert_eq!(
        capacity_message.message,
        "网盘空间不足，可尝试打开实用性功能的突破文件大小限制再试"
    );

    let not_capacity = cloud_success(
        &uc,
        &result(
            200,
            json!({"status": 200, "code": 1, "message": "capacitylimit reached"}),
        ),
    )
    .unwrap_err();
    assert_eq!(not_capacity.message, "capacitylimit reached");

    let login = cloud_success(
        &uc,
        &result(200, json!({"status": 200, "code": 31001, "message": "x"})),
    )
    .unwrap_err();
    assert_eq!(login.message, "UC 登录已失效，请重新网页登录");
    assert_eq!(login.kind, ErrorKind::AccountLoginRequired);

    let unauthorized = cloud_success(&quark, &HttpResult::new(401, "")).unwrap_err();
    assert_eq!(unauthorized.kind, ErrorKind::AccountLoginRequired);
}

#[test]
fn base_success_uses_quark_uc_fallback_message_without_space() {
    let ok = base_success(
        CloudPlatform::Quark,
        &result(200, json!({"code": 0, "data": {"a": 1}})),
    )
    .unwrap();
    assert_eq!(ok.integer("a"), 1);

    let failed = base_success(
        CloudPlatform::Quark,
        &result(500, json!({"code": 9, "message": ""})),
    )
    .unwrap_err();
    assert_eq!(failed.message, "夸克请求失败（HTTP 500）");

    let bad_status = base_success(
        CloudPlatform::Uc,
        &result(200, json!({"code": 0, "status": 201, "data": {}})),
    )
    .unwrap_err();
    assert_eq!(bad_status.message, "UC请求失败（HTTP 200）");
}

#[test]
fn cookie_helpers_match_login_credentials() {
    let pairs = cookie_pairs("Cookie: __pus=aaa; __puus=bbb; __pus=ccc; empty=; =x");
    assert_eq!(
        pairs,
        vec![
            ("__pus".to_string(), "aaa".to_string()),
            ("__puus".to_string(), "bbb".to_string())
        ]
    );
    let merged = merge_cookies(&[
        "__pus=aaa; __puus=bbb".to_string(),
        "__puus=new; other=1".to_string(),
    ]);
    assert_eq!(merged, "__pus=aaa; __puus=bbb; other=1");

    assert!(plausible(CloudPlatform::Quark, "__pus=a; __puus=b"));
    assert!(!plausible(CloudPlatform::Quark, "__pus=a"));
    assert!(!plausible(CloudPlatform::Uc, "__pus=a; __puus=b\x01"));
    assert!(has_control("a\u{7f}", false));
    assert!(has_control("a\u{85}", true));
    assert!(!has_control("a\u{85}", false));

    assert_eq!(
        normalize_credential(CloudPlatform::Quark, " Cookie: __pus=a; __puus=b ").unwrap(),
        "__pus=a; __puus=b"
    );
    let error = normalize_credential(CloudPlatform::Uc, "__pus=a").unwrap_err();
    assert_eq!(error.message, "Cookie 需同时包含非空的 __pus 和 __puus");
    assert_eq!(parse_i64_opt("200"), Some(200));
    assert_eq!(parse_i64_opt(" 200"), None);
}

#[test]
fn set_cookie_updates_and_login_detection() {
    let mut response = HttpResult::new(200, "{}");
    response.headers.insert(
        "set-cookie".to_string(),
        vec![
            "__pus=one; Path=/; Domain=.quark.cn".to_string(),
            "__puus=two; HttpOnly".to_string(),
            "__pugs=three; Secure".to_string(),
            "other=ignore; Path=/".to_string(),
            "__pus=; Path=/".to_string(),
            "__pus=bad\u{01}; Path=/".to_string(),
        ],
    );
    let updates = parse_set_cookie_updates(&response);
    assert_eq!(
        updates,
        vec![
            ("__pus".to_string(), "one".to_string()),
            ("__puus".to_string(), "two".to_string()),
            ("__pugs".to_string(), "three".to_string())
        ]
    );
    assert!(login_required_response(&HttpResult::new(401, "")));
    assert!(login_required_response(&result(
        200,
        json!({"status": 401})
    )));
    assert!(login_required_response(&result(
        200,
        json!({"code": 31001})
    )));
    assert!(!login_required_response(&result(
        200,
        json!({"status": 200, "code": 0})
    )));
    assert!(!login_required_response(&HttpResult::new(200, "not json")));
}

#[test]
fn url_building_preserves_protocol_query_parameters() {
    let quark = shared(CloudPlatform::Quark);
    let session = cloud_session(&quark, None, "").unwrap();
    let url = session.url("file/sort", &[("pdir_fid", "0".to_string())]);
    assert_eq!(
        url,
        "https://drive-pc.quark.cn/1/clouddrive/file/sort?pr=ucpro&fr=pc&_fetch_sub_dirs=0&uc_param_str=&fetch_all_file=1&fetch_risk_file_name=1&pdir_fid=0"
    );
    let detail = session.url("share/sharepage/detail", &[]);
    assert!(detail.contains("force=0"));
    assert!(detail.contains("_fetch_banner=0"));
    assert!(detail.contains("_fetch_share=0"));
    assert!(detail.contains("fetch_relate_conversation=0"));
    let delete = session.url("file/delete", &[("uc_param_str", String::new())]);
    assert_eq!(
        delete,
        "https://drive-pc.quark.cn/1/clouddrive/file/delete?pr=ucpro&fr=pc&uc_param_str="
    );

    let uc = shared(CloudPlatform::Uc);
    let uc_session = cloud_session(&uc, None, "").unwrap();
    let uc_delete = uc_session.url("file/delete", &[("uc_param_str", String::new())]);
    assert_eq!(
        uc_delete,
        "https://pc-api.uc.cn/1/clouddrive/file/delete?pr=UCBrowser&fr=pc&uc_param_str="
    );
    let uc_sort = uc_session.url("file/sort", &[]);
    assert_eq!(
        uc_sort,
        "https://pc-api.uc.cn/1/clouddrive/file/sort?pr=UCBrowser&fr=pc&_fetch_sub_dirs=0"
    );
}

#[test]
fn html_entities_decode_display_names_once() {
    assert_eq!(
        unescape_display_name("a &amp; b &lt;c&gt; &#x4e2d;&#25991; &unknown; &amp"),
        "a & b <c> 中文 &unknown; &amp"
    );
}

#[test]
fn uc_video_download_names_and_validation() {
    let quality = UcVideoDownload {
        resolution: "super".to_string(),
        format: "mp4".to_string(),
        width: 1920,
        height: 1080,
        size: 1000,
    };
    assert_eq!(quality.file_name("movie.mp4"), "movie（超清 1920×1080）.mp4");
    let hls = UcVideoDownload {
        format: "hls_ts".to_string(),
        ..quality.clone()
    };
    assert!(hls.segmented());
    assert_eq!(hls.file_name("archive"), "archive（超清 1920×1080）.ts");
    let json = quality.to_json();
    assert!(!json.contains_key("format"));
    let parsed = UcVideoDownload::from_json(&json).unwrap();
    assert_eq!(parsed, quality);
    let invalid_json = wenxi_core::json::as_json(&json!({
        "resolution": "8k", "width": 1, "height": 1, "size": 1
    }));
    let invalid = UcVideoDownload::from_json(&invalid_json).unwrap_err();
    assert_eq!(
        invalid.message,
        "UC 可播放版本的画质或大小信息不完整，请重新打开文件列表"
    );
}

#[test]
fn hls_media_lists_segments_and_rejects_encryption() {
    let playlist = "#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:1,\nseg1.m4s\n#EXTINF:1,\nhttps://cdn.example.com/seg2.m4s\n#EXT-X-ENDLIST\n";
    let media = HlsPlaylist::media("https://media.uc.cn/video/index.m3u8", playlist).unwrap();
    assert!(media.fragmented_mp4);
    assert_eq!(
        media.urls,
        vec![
            "https://media.uc.cn/video/init.mp4".to_string(),
            "https://media.uc.cn/video/seg1.m4s".to_string(),
            "https://cdn.example.com/seg2.m4s".to_string()
        ]
    );
    let encrypted = "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"key\"\nseg.ts\n#EXT-X-ENDLIST\n";
    let error = HlsPlaylist::media("https://media.uc.cn/video/index.m3u8", encrypted)
        .err()
        .unwrap();
    assert_eq!(error.message, "暂不支持下载加密 HLS 视频");
}

#[test]
fn quark_mobile_auth_roundtrip_and_signature() {
    // Known vector generated with OpenSSL AES-128-CBC (PKCS7), key/iv =
    // hex 35656533663237333437343566373337.
    let kps = "AASspr7Mj+24zBD23NDBgnz4y4lSv/2JqXMWJqcnXtNcfd3wEr7BAemZCMi3YX03QYE=";
    assert_eq!(kps, encrypt_plain("token=TICKET123&uid=UID456&nickname=Tester"));
    let auth = QuarkMobileAuth::from_kps(kps).unwrap();
    let signed = auth.sign(1_700_000_000_000).unwrap();
    assert_eq!(signed.get("vcode").map(String::as_str), Some("1700000000000"));
    assert_eq!(
        signed.get("sign").map(String::as_str),
        Some("AATY2kihb0Kb7CaIcYT13ROPsOK2IozY77hHzMU+xr+DOCYkJFeDh7iNMXl0N8Jx8oQ=")
    );
    assert_eq!(signed.get("kps").map(String::as_str), Some(kps));

    let escaped: String = percent_encoding::utf8_percent_encode(
        &kps,
        percent_encoding::NON_ALPHANUMERIC,
    )
    .to_string();
    let auth2 = QuarkMobileAuth::from_kps(&escaped).unwrap();
    assert_eq!(
        auth2.sign(1_700_000_000_000).unwrap().get("vcode"),
        signed.get("vcode")
    );
    assert!(QuarkMobileAuth::from_kps("not-base64").is_err());
}

#[tokio::test]
async fn transfer_device_validates_and_builds_parameters() {
    let info = QuarkTransferDeviceInfo {
        model: "M2004J7AC".to_string(),
        os_version: "13".to_string(),
        screen_width: 1080,
        screen_height: 2400,
        locale: "zh-CN".to_string(),
        network_transport: "WiFi".to_string(),
        cellular_subtype: 0,
    };
    let device = QuarkTransferDevice::android(info).unwrap();
    assert!(device.supported());
    assert!(device.read().await.is_some());
    let bad = QuarkTransferDevice::android(QuarkTransferDeviceInfo {
        model: "bad;model".to_string(),
        ..QuarkTransferDeviceInfo {
            model: String::new(),
            os_version: "13".to_string(),
            screen_width: 1,
            screen_height: 1,
            locale: String::new(),
            network_transport: String::new(),
            cellular_subtype: 0,
        }
    });
    assert!(bad.is_none());
}

#[test]
fn uc_tv_protocol_validators() {
    assert!(UcTvProtocol::valid_device(&"a".repeat(32)));
    assert!(!UcTvProtocol::valid_device(&"g".repeat(32)));
    assert!(UcTvProtocol::valid_secret("abc123"));
    assert!(!UcTvProtocol::valid_secret("abc 123"));
    assert!(!UcTvProtocol::valid_secret(""));
    assert!(!UcTvProtocol::valid_secret(&"a".repeat(16385)));
}

#[tokio::test]
async fn connectors_expose_platform_and_validate_personal_cookie() {
    let quark = QuarkConnector::new(JsonHttp::new());
    assert_eq!(quark.platform(), CloudPlatform::Quark);
    let credential = Credential::new(
        "夸克网盘",
        HashMap::from([("primary".to_string(), "Cookie: __pus=a; __puus=b".to_string())]),
    );
    let session = quark.open_personal(&credential).await.unwrap();
    assert_eq!(session.mode, BrowseMode::Personal);
    assert_eq!(session.title, "我的夸克网盘");
    assert_eq!(session.root_id, "0");
    assert_eq!(session.meta("cookie"), "__pus=a; __puus=b");

    let invalid = Credential::new(
        "夸克网盘",
        HashMap::from([("primary".to_string(), "__pus=a".to_string())]),
    );
    let error = quark.open_personal(&invalid).await.unwrap_err();
    assert_eq!(error.message, "Cookie 需同时包含非空的 __pus 和 __puus");

    let uc = UcConnector::new(JsonHttp::new());
    assert_eq!(uc.platform(), CloudPlatform::Uc);
    let uc_session = uc.open_personal(&credential).await.unwrap();
    assert_eq!(uc_session.title, "我的UC网盘");
}

#[tokio::test]
async fn try_share_download_skips_non_share_sessions() {
    let quark = QuarkConnector::new(JsonHttp::new());
    let session = BrowseSession::new(CloudPlatform::Quark, BrowseMode::Personal, "t", "0");
    let file = CloudFile::new("fid", "file.bin");
    let mut fresh_session = session.clone();
    let mut fresh_file = file.clone();
    let direct = crate::cloud::try_share_download(
        &quark,
        &mut fresh_session,
        &mut fresh_file,
        None,
        true,
        false,
        None,
    )
    .await
    .unwrap();
    assert!(direct.is_none());
    assert_eq!(file_kind(&file.name, false), FileKind::Other);
    // A share link without a share id is rejected before any request.
    let mut link = ParsedLink::new("test", "https://pan.quark.cn/s/abc", wenxi_core::models::LinkKind::CloudShare);
    link.share_id = None;
    let error = quark.open_share(&link, None).await.unwrap_err();
    assert_eq!(error.message, "分享链接缺少分享 ID");
}

#[tokio::test]
async fn session_accept_merges_cookie_updates_and_tracks_refresh_stamp() {
    let quark = shared(CloudPlatform::Quark);
    let mut session = cloud_session(&quark, None, "__pus=old; keep=1").unwrap();
    let mut response = HttpResult::new(200, "{}");
    response.headers.insert(
        "set-cookie".to_string(),
        vec![
            "__puus=new; Path=/; Domain=.quark.cn".to_string(),
            "__pugs=pugs; Path=/".to_string(),
        ],
    );
    assert!(session.accept(&response, None).await.unwrap());
    assert_eq!(session.cookie, "__pus=old; keep=1; __puus=new; __pugs=pugs");
    assert_eq!(session.refreshed_at, 1_700_000_000_000);

    // A response without __puus keeps the previous renewal stamp.
    let mut response = HttpResult::new(200, "{}");
    response.headers.insert(
        "set-cookie".to_string(),
        vec!["__pus=next; Path=/".to_string()],
    );
    assert!(!session.accept(&response, None).await.unwrap());
    assert_eq!(session.cookie, "__pus=next; keep=1; __puus=new; __pugs=pugs");
    assert_eq!(session.refreshed_at, 1_700_000_000_000);

    // Failed / login-required responses never merge cookies.
    let mut failed = HttpResult::new(401, "{}");
    failed.headers.insert(
        "set-cookie".to_string(),
        vec!["__pus=bad; Path=/".to_string()],
    );
    assert!(!session.accept(&failed, None).await.unwrap());
    assert_eq!(session.cookie, "__pus=next; keep=1; __puus=new; __pugs=pugs");
}
