//! Port of the parts of `lib/data/uploads/upload_io.dart` used by these four
//! providers: hashing, streaming a part, OSS multipart and receipt/listing
//! confirmation.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use futures::StreamExt;
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::models::CloudFile;
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgressCallback};
use wenxi_http::{HttpResult, HttpUpload, JsonHttp, RequestBody, UploadOpen};

use crate::util::{checked_cloud_url, complete_xml, http_date_now, upload_progress, xml_error, xml_value};
use crate::crypto::{hmac_sha1, md5_hex, sha256_hex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Md5,
    Sha256,
}

/// Stream the requested range through MD5/SHA-256 without buffering the file.
pub async fn hash_source(
    source: &UploadFile,
    start: i64,
    end: i64,
    alg: HashAlg,
    on_progress: &Option<UploadProgressCallback>,
) -> AppResult<String> {
    let mut stream = source.read_range(start, end)?;
    let mut md5 = md5::Md5::new();
    let mut sha = sha2::Sha256::new();
    let mut count: i64 = 0;
    use md5::Digest as _;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        match alg {
            HashAlg::Md5 => md5.update(&chunk),
            HashAlg::Sha256 => sha.update(&chunk),
        }
        count += chunk.len() as i64;
        upload_progress(on_progress, UploadPhase::Preparing, count, source.size);
    }
    Ok(match alg {
        HashAlg::Md5 => hex::encode(md5.finalize()),
        HashAlg::Sha256 => hex::encode(sha.finalize()),
    })
}

pub async fn send_part(
    http: &JsonHttp,
    source: &UploadFile,
    url: &str,
    method: &str,
    start: i64,
    end: i64,
    headers: &HashMap<String, String>,
    fields: Option<HashMap<String, String>>,
    field_name: &str,
    on_progress: &Option<UploadProgressCallback>,
) -> AppResult<HttpResult> {
    let url = checked_cloud_url(url, "网盘返回的上传地址无效")?;
    let open_source = source.clone();
    let open: UploadOpen = Arc::new(move || match open_source.read_range(start, end) {
        Ok(stream) => stream,
        Err(error) => Box::pin(futures::stream::once(async move { Err(error) })),
    });
    let callback = on_progress.clone();
    let total_size = source.size;
    let length = end - start;
    let progress: wenxi_http::UploadProgress = Arc::new(move |sent, total| {
        let absolute = if total > 0 {
            start + length * sent / total
        } else {
            start
        };
        upload_progress(&callback, UploadPhase::Uploading, absolute, total_size);
    });
    let multipart = fields.is_some();
    let upload = HttpUpload {
        open,
        length,
        fields,
        file_name: source.name.clone(),
        field_name: field_name.to_string(),
        on_progress: Some(progress),
        binary_response: false,
    };
    let content_type = if multipart {
        None
    } else {
        Some(source.mime_type.as_str())
    };
    let result = http
        .request(
            method,
            &url,
            Some(RequestBody::Upload(upload)),
            headers,
            false,
            content_type,
        )
        .await?;
    if !result.successful() {
        let code = upload_error_code(&result);
        return Err(AppError::new(format!(
            "文件上传失败（HTTP {}）",
            if code.is_empty() {
                result.status.to_string()
            } else {
                format!("{}，{}", result.status, code)
            }
        )));
    }
    Ok(result)
}

fn upload_error_code(response: &HttpResult) -> String {
    let body = if response.body.len() > 16_384 {
        &response.body[..16_384]
    } else {
        &response.body
    };
    let mut value = xml_value(body, "Code").trim().to_string();
    if value.is_empty() && body.trim_start().starts_with('{') {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(body) {
            let code = map
                .get("code")
                .or_else(|| map.get("Code"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            value = code;
        }
    }
    let re = regex::Regex::new(r"^[A-Za-z][A-Za-z0-9_-]{0,79}$").unwrap();
    if re.is_match(&value) {
        value
    } else {
        String::new()
    }
}

/// Confirm an upload either from a provider receipt or by polling the parent
/// directory listing (Dart `UploadIO.confirm`).
pub async fn confirm_upload<F, Fut>(
    mut list: F,
    id: &str,
    name: &str,
    size: i64,
    receipt: Option<CloudFile>,
    expected_hash: Option<(&str, &str)>,
    on_progress: &Option<UploadProgressCallback>,
) -> AppResult<CloudFile>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = AppResult<Vec<CloudFile>>> + Send,
{
    upload_progress(on_progress, UploadPhase::Finishing, size, size);
    if let Some(receipt) = receipt {
        require(
            !receipt.id.is_empty()
                && (id.is_empty() || receipt.id == id)
                && !receipt.is_directory
                && receipt.name == name,
            "上传回执与文件信息不一致，请刷新目录确认",
        )?;
        require(receipt.size == size, "上传后的文件大小不一致，请重新检查")?;
        if let Some(algorithm) = receipt.hash_type.as_deref() {
            if matches!(algorithm, "md5" | "sha1" | "sha256") {
                if let Some((expected_type, expected_value)) = expected_hash {
                    if expected_type == algorithm && !expected_value.is_empty() {
                        let actual = receipt.hash_value.clone().unwrap_or_default();
                        require(
                            actual.eq_ignore_ascii_case(expected_value),
                            "上传后的文件校验标识不一致，请重新检查",
                        )?;
                    }
                }
            }
        }
        return Ok(receipt);
    }
    for attempt in 0..8 {
        let files = match list().await {
            Ok(files) => files,
            Err(error) => {
                if error.retryable && attempt < 7 {
                    tokio::time::sleep(std::time::Duration::from_millis(750)).await;
                    continue;
                }
                return Err(error);
            }
        };
        let matches: Vec<CloudFile> = files
            .into_iter()
            .filter(|file| {
                !file.is_directory
                    && if id.is_empty() {
                        file.name == name
                    } else {
                        file.id == id
                    }
            })
            .collect();
        require(matches.len() <= 1, "上传目录中出现同名文件，请刷新后确认")?;
        if let Some(result) = matches.into_iter().next() {
            require(result.size == size, "上传后的文件大小不一致，请重新检查")?;
            return Ok(result);
        }
        tokio::time::sleep(std::time::Duration::from_millis(750)).await;
    }
    Err(AppError::new(
        "上传已提交，网盘仍在处理，请稍后刷新文件列表",
    ))
}

/// Port of `UploadIO.oss` (Alibaba OSS multipart upload) used by Guangya.
pub async fn oss_upload(
    http: &JsonHttp,
    source: &UploadFile,
    endpoint: &str,
    bucket: &str,
    object: &str,
    access: &str,
    secret: &str,
    token: &str,
    on_progress: &Option<UploadProgressCallback>,
) -> AppResult<()> {
    require(
        !endpoint.is_empty()
            && !bucket.is_empty()
            && !object.is_empty()
            && !access.is_empty()
            && !secret.is_empty(),
        "网盘未返回完整上传凭据",
    )?;
    let base_text = if endpoint.contains("://") {
        endpoint.to_string()
    } else {
        format!("https://{endpoint}")
    };
    let mut base = url::Url::parse(&base_text).map_err(|_| AppError::new("网盘返回的上传地址无效"))?;
    if !base.host_str().unwrap_or("").starts_with(&format!("{bucket}.")) {
        let host = format!("{bucket}.{}", base.host_str().unwrap_or(""));
        base.set_host(Some(&host))
            .map_err(|_| AppError::new("网盘返回的上传地址无效"))?;
    }
    let segments: Vec<&str> = object.split('/').collect();
    base.set_path(&format!("/{}", segments.join("/")));
    base.set_query(None);
    base.set_fragment(None);
    let uri = base.to_string();
    checked_cloud_url(&uri, "网盘返回的上传地址无效")?;

    async fn request(
        http: &JsonHttp,
        source: &UploadFile,
        base: &url::Url,
        bucket: &str,
        object: &str,
        access: &str,
        secret: &str,
        token: &str,
        method: &str,
        params: Vec<(&str, &str)>,
        body: Option<String>,
        range: Option<(i64, i64)>,
        on_progress: &Option<UploadProgressCallback>,
    ) -> AppResult<HttpResult> {
        let date = http_date_now();
        let content_type = if range.is_some() {
            source.mime_type.clone()
        } else {
            "application/xml".to_string()
        };
        let mut sorted = params.clone();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        let canonical = sorted
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    (*k).to_string()
                } else {
                    format!("{k}={v}")
                }
            })
            .collect::<Vec<_>>()
            .join("&");
        let resource = if canonical.is_empty() {
            format!("/{bucket}/{object}")
        } else {
            format!("/{bucket}/{object}?{canonical}")
        };
        let signed = format!(
            "{method}\n\n{content_type}\n{date}\n{}{resource}",
            if token.is_empty() {
                String::new()
            } else {
                format!("x-oss-security-token:{token}\n")
            }
        );
        let signature = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            hmac_sha1(secret.as_bytes(), signed.as_bytes()),
        );
        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), format!("OSS {access}:{signature}"));
        headers.insert("Date".to_string(), date);
        headers.insert("Content-Type".to_string(), content_type.clone());
        if !token.is_empty() {
            headers.insert("x-oss-security-token".to_string(), token.to_string());
        }
        let mut address = base.to_string();
        if !params.is_empty() {
            let query = params
                .iter()
                .map(|(k, v)| {
                    if v.is_empty() {
                        (*k).to_string()
                    } else {
                        format!("{k}={v}")
                    }
                })
                .collect::<Vec<_>>()
                .join("&");
            address.push(if address.contains('?') { '&' } else { '?' });
            address.push_str(&query);
        }
        if let Some((start, end)) = range {
            send_part(
                http,
                source,
                &address,
                method,
                start,
                end,
                &headers,
                None,
                "file",
                on_progress,
            )
            .await
        } else {
            let result = http
                .request(
                    method,
                    &address,
                    body.map(RequestBody::Text),
                    &headers,
                    false,
                    Some(&content_type),
                )
                .await?;
            require(
                result.successful() && !xml_error(&result.body),
                format!("网盘上传服务返回错误（HTTP {}）", result.status),
            )?;
            Ok(result)
        }
    }

    if source.size == 0 {
        request(
            http, source, &base, bucket, object, access, secret, token, "PUT", vec![], None,
            Some((0, 0)), on_progress,
        )
        .await?;
        return Ok(());
    }
    let initiated = request(
        http,
        source,
        &base,
        bucket,
        object,
        access,
        secret,
        token,
        "POST",
        vec![("uploads", "")],
        None,
        None,
        on_progress,
    )
    .await?;
    let upload_id = xml_value(&initiated.body, "UploadId");
    require(!upload_id.is_empty(), "网盘未创建分段上传任务")?;
    let part_size = std::cmp::max(8 * 1024 * 1024_i64, (source.size + 8999) / 9000);
    let count = (source.size + part_size - 1) / part_size;
    let mut etags = vec![String::new(); count as usize];
    for index in 0..count {
        let start = index * part_size;
        let end = std::cmp::min(source.size, start + part_size);
        let result = request(
            http,
            source,
            &base,
            bucket,
            object,
            access,
            secret,
            token,
            "PUT",
            vec![
                ("partNumber", &format!("{}", index + 1)),
                ("uploadId", &upload_id),
            ],
            None,
            Some((start, end)),
            on_progress,
        )
        .await?;
        let etag = result.header("etag");
        require(!etag.is_empty(), "网盘未确认上传分段")?;
        etags[index as usize] = etag;
    }
    upload_progress(on_progress, UploadPhase::Finishing, source.size, source.size);
    let result = request(
        http,
        source,
        &base,
        bucket,
        object,
        access,
        secret,
        token,
        "POST",
        vec![("uploadId", &upload_id)],
        Some(complete_xml(&etags)),
        None,
        on_progress,
    )
    .await?;
    require(!result.body.contains("<Error>"), "网盘未完成分段合并")?;
    Ok(())
}

pub fn md5_of_bytes(data: &[u8]) -> String {
    md5_hex(data)
}

pub fn sha256_of_bytes(data: &[u8]) -> String {
    sha256_hex(data)
}

// Keep the imported type visible for callers that store byte sources.
pub type ByteStream = Pin<Box<dyn futures::Stream<Item = AppResult<bytes::Bytes>> + Send>>;
