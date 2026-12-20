//! Port of the parts of `lib/data/uploads/upload_io.dart` and
//! `s3_upload.dart` that the Aliyun and 123 providers use.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use futures::StreamExt;
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::json::{as_json, JsonExt};
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgress, UploadProgressCallback};
use wenxi_http::{HttpResult, HttpUpload, JsonHttp, RequestBody};

use crate::util::checked_cloud_url;

type HmacSha256 = Hmac<Sha256>;

pub struct UploadIo {
    pub http: JsonHttp,
    pub file: UploadFile,
    pub on_progress: Option<UploadProgressCallback>,
    last_sent: Arc<AtomicI64>,
}

impl UploadIo {
    pub fn new(
        http: JsonHttp,
        file: UploadFile,
        on_progress: Option<UploadProgressCallback>,
    ) -> Self {
        Self {
            http,
            file,
            on_progress,
            last_sent: Arc::new(AtomicI64::new(0)),
        }
    }

    pub fn progress(&self, phase: UploadPhase, bytes: i64) {
        if let Some(callback) = &self.on_progress {
            let clamped = bytes.clamp(0, self.file.size.max(0));
            callback(UploadProgress::new(phase, clamped, self.file.size));
        }
    }

    fn report_part(&self, start: i64, end: i64, phase: UploadPhase) {
        let total = self.file.size.max(0);
        let clamped = end.clamp(0, total);
        let previous = self.last_sent.load(Ordering::SeqCst);
        let next = previous.max(clamped);
        self.last_sent.store(next, Ordering::SeqCst);
        if let Some(callback) = &self.on_progress {
            callback(UploadProgress::new(phase, next, total));
        }
        let _ = start;
    }

    async fn read_all(&self, start: i64, end: i64) -> AppResult<Vec<u8>> {
        let mut stream = self.file.read_range(start, end)?;
        let mut out = Vec::with_capacity((end - start).max(0) as usize);
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    pub async fn digest_md5(&self) -> AppResult<String> {
        if let Some(known) = self.file.verified_hashes.get("md5") {
            if let Some(validate) = &self.file.validate {
                validate()?;
            }
            self.http.checkpoint()?;
            return Ok(known.clone());
        }
        let data = self.read_all(0, self.file.size).await?;
        use md5::Digest as _;
        Ok(hex::encode(md5::Md5::digest(&data)))
    }

    pub async fn digest_sha256_range(&self, start: i64, end: i64) -> AppResult<String> {
        if start == 0 && end == self.file.size {
            if let Some(known) = self.file.verified_hashes.get("sha256") {
                if let Some(validate) = &self.file.validate {
                    validate()?;
                }
                self.http.checkpoint()?;
                return Ok(known.clone());
            }
        }
        let data = self.read_all(start, end).await?;
        let mut hasher = Sha256::new();
        hasher.update(&data);
        Ok(hex::encode(hasher.finalize()))
    }

    /// Streaming upload of one independent part. `fields` switches to
    /// multipart/form-data; otherwise the part is sent as the raw request body.
    #[allow(clippy::too_many_arguments)]
    pub async fn send(
        &self,
        url: &str,
        method: &str,
        start: i64,
        end: i64,
        headers: &HashMap<String, String>,
        fields: Option<HashMap<String, String>>,
        field_name: &str,
        retry: bool,
        commits_file: bool,
        include_content_type: bool,
        content_type: Option<&str>,
    ) -> AppResult<HttpResult> {
        checked_cloud_url(url, "网盘返回的上传地址无效")?;
        let stop = end;
        self.progress(UploadPhase::Uploading, start);
        let content_type_owned = if include_content_type {
            Some(content_type.unwrap_or(&self.file.mime_type).to_string())
        } else {
            None
        };
        let part_length = (stop - start).max(0);
        let mut attempt = 0usize;
        loop {
            self.http.checkpoint()?;
            let file = self.file.clone();
            let open: wenxi_http::UploadOpen = Arc::new(move || match file.read_range(start, stop) {
                Ok(stream) => stream,
                Err(error) => Box::pin(futures::stream::once(async move { Err(error) })),
            });
            let last = self.last_sent.clone();
            let callback = self.on_progress.clone();
            let file_size = self.file.size.max(0);
            let on_progress: Option<wenxi_http::UploadProgress> =
                Some(Arc::new(move |sent: i64, total: i64| {
                    let mapped = if total > 0 {
                        part_length * sent / total
                    } else {
                        0
                    };
                    let current = (start + mapped).clamp(0, file_size);
                    let mut previous = last.load(Ordering::SeqCst);
                    loop {
                        let next = previous.max(current);
                        match last.compare_exchange(
                            previous,
                            next,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(_) => {
                                previous = next;
                                break;
                            }
                            Err(found) => previous = found,
                        }
                    }
                    if let Some(callback) = &callback {
                        callback(UploadProgress::new(
                            UploadPhase::Uploading,
                            previous.min(file_size),
                            file_size,
                        ));
                    }
                }));
            let upload = HttpUpload {
                open,
                length: part_length,
                fields: fields.clone(),
                file_name: self.file.name.clone(),
                field_name: field_name.to_string(),
                on_progress,
                binary_response: false,
            };
            let result = self
                .http
                .request(
                    method,
                    url,
                    Some(RequestBody::Upload(upload)),
                    headers,
                    false,
                    if fields.is_some() {
                        None
                    } else {
                        content_type_owned.as_deref()
                    },
                )
                .await;
            match result {
                Ok(response) if response.successful() => {
                    self.report_part(start, stop, UploadPhase::Uploading);
                    return Ok(response);
                }
                Ok(response) => {
                    let transient = matches!(response.status, 408 | 429 | 500 | 502 | 503 | 504);
                    let error = upload_response_error(&response);
                    if retry
                        && attempt < 2
                        && transient
                        && method == "PUT"
                        && !commits_file
                    {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                        continue;
                    }
                    return Err(error);
                }
                Err(error) => {
                    if retry && attempt < 2 && method == "PUT" && error.retryable {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    }

    /// S3-compatible upload used by 123 for buckets that hand out temporary
    /// access keys. `path_style` puts the bucket in the path (123 requires it).
    #[allow(clippy::too_many_arguments)]
    pub async fn s3(
        &self,
        endpoint: &str,
        bucket: &str,
        object: &str,
        access: &str,
        secret: &str,
        token: &str,
        region: &str,
        path_style: bool,
    ) -> AppResult<()> {
        require(
            [endpoint, bucket, object, access, secret]
                .iter()
                .all(|value| !value.is_empty()),
            "网盘未返回完整上传凭据",
        )?;
        let raw = if endpoint.contains("://") {
            endpoint.to_string()
        } else {
            format!("https://{endpoint}")
        };
        let mut base = Url::parse(&raw).map_err(|_| AppError::new("网盘返回的上传地址无效"))?;
        let host = base.host_str().unwrap_or("").to_string();
        if !path_style && !host.starts_with(&format!("{bucket}.")) {
            base.set_host(Some(&format!("{bucket}.{host}")))
                .map_err(|_| AppError::new("网盘返回的上传地址无效"))?;
        }
        let escaped_object = object
            .split('/')
            .map(s3_escape)
            .collect::<Vec<_>>()
            .join("/");
        let path = if path_style {
            format!("/{}/{}", s3_escape(bucket), escaped_object)
        } else {
            format!("/{}", escaped_object)
        };
        let origin = format!("{}://{}", base.scheme(), base.authority());
        checked_cloud_url(&format!("{origin}{path}"), "网盘返回的上传地址无效")?;
        let context = S3Context {
            origin,
            authority: base.authority().to_string(),
            path,
            access: access.to_string(),
            secret: secret.to_string(),
            token: token.to_string(),
            region: region.to_string(),
        };

        let chunk_size = std::cmp::max(8 * 1024 * 1024i64, (self.file.size + 8999) / 9000);
        if self.file.size <= chunk_size {
            self.s3_request(&context, "PUT", &[], "", Some(0), Some(self.file.size))
                .await?;
            return Ok(());
        }
        let initiated = self
            .s3_request(&context, "POST", &[("uploads", "")], "", None, None)
            .await?;
        let upload_id = xml_value(&initiated.body, "UploadId");
        require(!upload_id.is_empty(), "网盘未创建分段上传任务")?;
        let count = (self.file.size + chunk_size - 1) / chunk_size;
        let mut etags = vec![String::new(); count.max(0) as usize];
        let mut complete = false;
        let result: AppResult<()> = async {
            for index in 0..count {
                let start = index * chunk_size;
                let end = std::cmp::min(self.file.size, start + chunk_size);
                let part_number = (index + 1).to_string();
                let params = [
                    ("uploadId", upload_id.as_str()),
                    ("partNumber", part_number.as_str()),
                ];
                let mut attempt = 0usize;
                loop {
                    match self
                        .s3_request(&context, "PUT", &params, "", Some(start), Some(end))
                        .await
                    {
                        Ok(response) => {
                            let etag = response.header("etag");
                            require(!etag.is_empty(), "网盘未确认上传分段")?;
                            etags[index as usize] = etag;
                            break;
                        }
                        Err(error) => {
                            if attempt >= 2 || !error.retryable {
                                return Err(error);
                            }
                            attempt += 1;
                            tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                        }
                    }
                }
            }
            self.progress(UploadPhase::Finishing, self.file.size);
            let completed = self
                .s3_request(
                    &context,
                    "POST",
                    &[("uploadId", upload_id.as_str())],
                    &complete_xml(&etags),
                    None,
                    None,
                )
                .await?;
            require(!completed.body.contains("<Error>"), "网盘未完成分段合并")?;
            complete = true;
            Ok(())
        }
        .await;
        if result.is_err() && !complete {
            let _ = self
                .s3_request(
                    &context,
                    "DELETE",
                    &[("uploadId", upload_id.as_str())],
                    "",
                    None,
                    None,
                )
                .await;
        }
        result
    }

    async fn s3_request(
        &self,
        context: &S3Context,
        method: &str,
        params: &[(&str, &str)],
        body: &str,
        start: Option<i64>,
        end: Option<i64>,
    ) -> AppResult<HttpResult> {
        let content_hash = if start.is_some() {
            self.digest_sha256_range(start.unwrap_or(0), end.unwrap_or(self.file.size))
                .await?
        } else {
            let mut hasher = Sha256::new();
            hasher.update(body.as_bytes());
            hex::encode(hasher.finalize())
        };
        let stamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let date = &stamp[..8];
        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert("host".to_string(), context.authority.clone());
        headers.insert("x-amz-content-sha256".to_string(), content_hash.clone());
        headers.insert("x-amz-date".to_string(), stamp.clone());
        if !context.token.is_empty() {
            headers.insert("x-amz-security-token".to_string(), context.token.clone());
        }
        let mut names: Vec<String> = headers.keys().cloned().collect();
        names.sort();
        let signed_headers = names.join(";");
        let mut sorted_params = params.to_vec();
        sorted_params.sort_by(|a, b| a.0.cmp(b.0));
        let canonical_query = sorted_params
            .iter()
            .map(|(key, value)| format!("{}={}", s3_escape(key), s3_escape(value)))
            .collect::<Vec<_>>()
            .join("&");
        let header_block: String = names
            .iter()
            .map(|name| {
                format!(
                    "{name}:{}\n",
                    headers.get(name).cloned().unwrap_or_default()
                )
            })
            .collect();
        let canonical = format!(
            "{method}\n{}\n{canonical_query}\n{header_block}\n{signed_headers}\n{content_hash}",
            context.path
        );
        let scope = format!("{date}/{}/s3/aws4_request", context.region);
        let sign = |key: &[u8], value: &str| -> Vec<u8> {
            let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key");
            mac.update(value.as_bytes());
            mac.finalize().into_bytes().to_vec()
        };
        let k_date = sign(format!("AWS4{}", context.secret).as_bytes(), date);
        let k_region = sign(&k_date, &context.region);
        let k_service = sign(&k_region, "s3");
        let k_signing = sign(&k_service, "aws4_request");
        let mut hasher = Sha256::new();
        hasher.update(canonical.as_bytes());
        let canonical_hash = hex::encode(hasher.finalize());
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{canonical_hash}"
        );
        let signature = hex::encode(sign(&k_signing, &string_to_sign));
        headers.insert(
            "Authorization".to_string(),
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
                context.access
            ),
        );
        let url = format!(
            "{}{}{}",
            context.origin,
            context.path,
            if canonical_query.is_empty() {
                String::new()
            } else {
                format!("?{canonical_query}")
            }
        );
        if let Some(start) = start {
            let end = end.unwrap_or(self.file.size);
            let is_upload_id = params.iter().any(|(key, _)| *key == "uploadId");
            return self
                .send(
                    &url,
                    method,
                    start,
                    end,
                    &headers,
                    None,
                    "file",
                    !is_upload_id,
                    !is_upload_id,
                    true,
                    None,
                )
                .await;
        }
        let response = self
            .http
            .request(
                method,
                &url,
                Some(RequestBody::Text(body.to_string())),
                &headers,
                false,
                Some("application/xml"),
            )
            .await?;
        require(
            response.successful() && !xml_error(&response.body),
            format!("网盘上传服务返回错误（HTTP {}）", response.status),
        )?;
        Ok(response)
    }
}

struct S3Context {
    origin: String,
    authority: String,
    path: String,
    access: String,
    secret: String,
    token: String,
    region: String,
}

fn s3_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn upload_error_code(body: &str) -> String {
    let mut code = xml_value(body, "Code").trim().to_string();
    if code.is_empty() && body.trim_start().starts_with('{') {
        if let Ok(value) = serde_json::from_str::<Value>(body) {
            let json = as_json(&value);
            code = json.str("code");
            if code.is_empty() {
                code = json.str("Code");
            }
        }
    }
    let code = code.trim().to_string();
    let re = Regex::new(r"^[A-Za-z][A-Za-z0-9_-]{0,79}$").unwrap();
    if re.is_match(&code) {
        code
    } else {
        String::new()
    }
}

pub fn upload_response_error(response: &HttpResult) -> AppError {
    let code = upload_error_code(&response.body);
    let message = if code.is_empty() {
        format!("文件上传失败（HTTP {}）", response.status)
    } else {
        format!("文件上传失败（HTTP {}，{}）", response.status, code)
    };
    AppError::new(message)
        .kind(ErrorKind::HttpStatus)
        .status(response.status)
        .retryable(matches!(response.status, 408 | 429 | 500 | 502 | 503 | 504))
}

pub fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn xml_error(body: &str) -> bool {
    let re = Regex::new(r"<(?:[\w-]+:)?Error(?:\s|>)").unwrap();
    re.is_match(body)
}

pub fn xml_value(text: &str, tag: &str) -> String {
    let pattern = format!(r"(?s)<{tag}>(.*?)</{tag}>");
    let value = Regex::new(&pattern)
        .ok()
        .and_then(|re| re.captures(text))
        .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        .unwrap_or_default();
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

pub fn complete_xml(etags: &[String]) -> String {
    let parts = etags
        .iter()
        .enumerate()
        .map(|(index, etag)| {
            format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
                index + 1,
                xml_escape(etag)
            )
        })
        .collect::<String>();
    format!("<CompleteMultipartUpload>{parts}</CompleteMultipartUpload>")
}
