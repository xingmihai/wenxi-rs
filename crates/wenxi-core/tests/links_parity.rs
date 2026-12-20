//! Ported parity cases from the Flutter `test/domain_test.dart` and
//! `test/link_parser_test.dart` suites.

use wenxi_core::models::{CloudPlatform, LinkKind, ParsedLink};
use wenxi_core::links::LinkParser;

#[test]
fn all_supported_share_formats_recognize_their_own_codes() {
    let text = r#"
https://pan.baidu.com/s/1Baidu_Test?pwd=a1b2
https://pan.quark.cn/s/Quark123 提取码：q123
https://drive.uc.cn/s/Uc123456 访问码：u123
https://pan.xunlei.com/s/Xunlei_123 密码：x123
https://www.123pan.com/s/2785Vv-T4Ded?pwd=p123
https://yun.139.com/shareweb/#/w/i/C139_ID 提取码：m139
https://cloud.189.cn/web/share?code=TianyiExample 访问码：t189
https://example.lanzouu.com/iExample123 提取码：l123
https://www.alipan.com/s/Ali123 提取码：a123
https://115cdn.com/s/swfixture?password=k115
https://pan.wo.cn/s/1F1t6r76400?password=w123
https://www.guangyapan.com/s/Guangya123 提取码：g123
https://url69.ctfile.com/f/66485969-17569901563698-90650b?p=1664
https://share.feijipan.com/s/Share123?code=f123
https://mypikpak.com/s/Pikpak_123?pwd=k123
https://github.com/example/files
"#;
    let links = LinkParser::parse(text);
    assert_eq!(links.len(), 16, "links: {links:#?}");
    let expected_platforms = [
        CloudPlatform::Baidu,
        CloudPlatform::Quark,
        CloudPlatform::Uc,
        CloudPlatform::Xunlei,
        CloudPlatform::Pan123,
        CloudPlatform::C139,
        CloudPlatform::Tianyi,
        CloudPlatform::Lanzou,
        CloudPlatform::Aliyun,
        CloudPlatform::Pan115,
        CloudPlatform::Wopan,
        CloudPlatform::Guangya,
        CloudPlatform::Ctfile,
        CloudPlatform::Feijipan,
        CloudPlatform::Pikpak,
        CloudPlatform::Github,
    ];
    for (link, expected) in links.iter().zip(expected_platforms.iter()) {
        assert_eq!(link.platform, Some(*expected), "url: {}", link.url);
        assert_eq!(link.kind, LinkKind::CloudShare, "url: {}", link.url);
    }
    let codes: Vec<Option<&str>> = links.iter().map(|l| l.passcode.as_deref()).collect();
    assert_eq!(
        codes,
        vec![
            Some("a1b2"),
            Some("q123"),
            Some("u123"),
            Some("x123"),
            Some("p123"),
            Some("m139"),
            Some("t189"),
            Some("l123"),
            Some("a123"),
            Some("k115"),
            Some("w123"),
            Some("g123"),
            Some("1664"),
            Some("f123"),
            Some("k123"),
            None,
        ]
    );
}

#[test]
fn signed_urls_retain_escape_case_repeated_keys_and_order() {
    assert_eq!(
        LinkParser::normalize("HTTPS://Example.COM/X%2fY%2Fz?b=2&a=%2b+%20&a=3").unwrap(),
        "https://example.com/X%2fY%2Fz?b=2&a=%2b+%20&a=3"
    );
    assert!(LinkParser::normalize("https://user:pass@example.com/file").is_err());
    assert!(LinkParser::normalize("https://example.com/%oops").is_err());
}

#[test]
fn punctuation_and_duplicate_links_do_not_duplicate_tasks() {
    let links = LinkParser::parse(
        "https://example.com/file.zip。 https://example.com/file.zip magnet:?xt=urn:btih:ABC123",
    );
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].url, "https://example.com/file.zip");
    assert_eq!(links[1].kind, LinkKind::Magnet);
}

#[test]
fn passcodes_on_separate_shares_never_bleed() {
    let links = LinkParser::parse(
        "https://pan.quark.cn/s/First123 提取码：aaaa\nhttps://drive.uc.cn/s/Second456",
    );
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].passcode.as_deref(), Some("aaaa"));
    assert_eq!(links[1].passcode, None);
}

#[test]
fn recognizes_prose_omitted_scheme_and_adjacent_code() {
    let link = LinkParser::parse(
        "我分享了「旅行视频」：pan.quark.cn/s/Abc123提取码：a1B2，复制后打开。",
    )
    .into_iter()
    .next()
    .unwrap();
    assert_eq!(link.url, "https://pan.quark.cn/s/Abc123");
    assert_eq!(link.platform, Some(CloudPlatform::Quark));
    assert_eq!(link.passcode.as_deref(), Some("a1B2"));
    assert!(link.source.contains("旅行视频"));
}

#[test]
fn reads_embedded_query_codes_and_fragments() {
    for (url, code) in [
        ("https://pan.baidu.com/s/1AbCd?pwd=%61%31B2", "a1B2"),
        ("https://www.123pan.com/s/Abc-Def#q123", "q123"),
        ("https://drive.uc.cn/s/Abcd#pwd=u321", "u321"),
        ("https://pan.quark.cn/s/Abcd?code=q123", "q123"),
        ("https://yun.139.com/shareweb/#/w/i/Abc_ID?passcode=m123", "m123"),
    ] {
        let links = LinkParser::parse(&format!("{url} 提取码：wrong"));
        assert_eq!(links.len(), 1, "url {url}");
        assert_eq!(links[0].passcode.as_deref(), Some(code), "url {url}");
    }
}

#[test]
fn tianyi_share_code_is_not_an_embedded_password() {
    let share = LinkParser::parse("https://cloud.189.cn/web/share?code=Ab1234")
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(share.platform, Some(CloudPlatform::Tianyi));
    assert_eq!(share.share_id.as_deref(), Some("Ab1234"));
    assert_eq!(share.passcode, None);

    let protected =
        LinkParser::parse("https://cloud.189.cn/web/share?code=Ab1234&accessCode=aB12")
            .into_iter()
            .next()
            .unwrap();
    assert_eq!(protected.passcode.as_deref(), Some("aB12"));
}

#[test]
fn tianyi_copied_links_separate_encoded_access_code_labels() {
    let prefix = "https://h5.cloud.189.cn/share.html#/t/jy6R3u3YvQB3";
    let suffix = "%EF%BC%88%E8%AE%BF%E9%97%AE%E7%A0%81%EF%BC%9Am6h5%EF%BC%89";
    let links = LinkParser::parse(&format!("{prefix}{suffix}"));
    assert_eq!(links.len(), 1);
    let link = &links[0];
    assert_eq!(link.kind, LinkKind::CloudShare);
    assert_eq!(link.platform, Some(CloudPlatform::Tianyi));
    assert_eq!(link.share_id.as_deref(), Some("jy6R3u3YvQB3"));
    assert_eq!(link.passcode.as_deref(), Some("m6h5"));
    assert_eq!(link.url, prefix);
    assert_eq!(
        LinkParser::share_id(CloudPlatform::Tianyi, &format!("{prefix}{suffix}")).as_deref(),
        Some("jy6R3u3YvQB3")
    );
    assert_eq!(link.source, format!("{prefix}{suffix}"));

    let corrected = LinkParser::parse(&link.with_passcode_trimmed("new1").text_for_copy());
    assert_eq!(corrected.len(), 1);
    assert_eq!(corrected[0].share_id.as_deref(), Some("jy6R3u3YvQB3"));
    assert_eq!(corrected[0].passcode.as_deref(), Some("new1"));
    assert_eq!(corrected[0].url, prefix);
}

#[test]
fn tianyi_encoded_labels_work_across_official_routes() {
    let suffixes = [
        "（访问码：m6h5）".to_string(),
        "%EF%BC%88%E8%AE%BF%E9%97%AE%E7%A0%81%EF%BC%9Am6h5%EF%BC%89".to_string(),
        "(%E8%AE%BF%E9%97%AE%E7%A0%81%3A%20m6h5)".to_string(),
    ];
    for prefix in [
        "https://h5.cloud.189.cn/share.html#/t/jy6R3u3YvQB3",
        "https://cloud.189.cn/t/jy6R3u3YvQB3",
        "https://cloud.189.cn/web/share?code=jy6R3u3YvQB3",
    ] {
        for suffix in &suffixes {
            let links = LinkParser::parse(&format!("{prefix}{suffix}"));
            assert_eq!(links.len(), 1, "{prefix}{suffix}");
            assert_eq!(links[0].share_id.as_deref(), Some("jy6R3u3YvQB3"));
            assert_eq!(links[0].passcode.as_deref(), Some("m6h5"), "{prefix}{suffix}");
            assert_eq!(links[0].url, prefix);
        }
    }
}

#[test]
fn parsed_link_history_upgrade_from_unsupported_cloud() {
    let link = LinkParser::parse("https://www.alipan.com/s/Ali123 提取码：a123")
        .into_iter()
        .next()
        .unwrap();
    let mut json = link.to_json();
    json.insert("platform".into(), serde_json::Value::Null);
    json.insert("kind".into(), serde_json::json!("unsupportedCloud"));
    json.insert("unsupportedPlatform".into(), serde_json::json!("aliyun"));
    let restored = ParsedLink::from_json(&json);
    assert_eq!(restored.kind, LinkKind::CloudShare);
    assert_eq!(restored.platform, Some(CloudPlatform::Aliyun));
    assert_eq!(restored.passcode.as_deref(), Some("a123"));
    assert_eq!(restored.id, link.id);
}

#[test]
fn tianyi_copied_labels_keep_markdown_and_code_ownership() {
    let first = "https://h5.cloud.189.cn/share.html#/t/First123";
    let second = "https://cloud.189.cn/t/Second456";
    let suffix = "%EF%BC%88%E8%AE%BF%E9%97%AE%E7%A0%81%EF%BC%9Am6h5%EF%BC%89";
    let markdown = LinkParser::parse(&format!("[{first}{suffix}]({first}{suffix})"));
    assert_eq!(markdown.len(), 1);
    assert_eq!(markdown[0].share_id.as_deref(), Some("First123"));
    assert_eq!(markdown[0].passcode.as_deref(), Some("m6h5"));

    let links = LinkParser::parse(&format!(
        "{first}{suffix}\n{second}%EF%BC%88%E8%AE%BF%E9%97%AE%E7%A0%81%EF%BC%9As456%EF%BC%89"
    ));
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].passcode.as_deref(), Some("m6h5"));
    assert_eq!(links[1].passcode.as_deref(), Some("s456"));

    let query = LinkParser::parse(&format!("{first}?accessCode=aB12{suffix} 提取码：c789"));
    assert_eq!(query.len(), 1);
    assert_eq!(query[0].url, format!("{first}?accessCode=aB12"));
    assert_eq!(query[0].passcode.as_deref(), Some("aB12"));
}
