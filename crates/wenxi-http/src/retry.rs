//! Port of `lib/data/http_retry.dart`.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;

use wenxi_core::error::{AppError, AppResult, ErrorKind};
use wenxi_core::settings::MAX_DOWNLOAD_RETRIES;

use crate::HttpResult;

pub const TRANSIENT_STATUSES: [u16; 7] = [408, 425, 429, 500, 502, 503, 504];

#[derive(Debug, Clone)]
pub struct ReadRetryAttempt {
    pub number: i64,
    pub delay: Duration,
    pub failure: AppError,
}

/// One bounded budget for all read requests in a single preparation operation.
pub struct ReadRetryScope {
    pub retries: i64,
    pub checkpoint: Arc<dyn Fn() -> AppResult<()> + Send + Sync>,
    pub on_retry: Option<Arc<dyn Fn(ReadRetryAttempt) + Send + Sync>>,
    pub wait: Option<Arc<dyn Fn(Duration) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>>,
    attempts: Mutex<i64>,
}

impl ReadRetryScope {
    pub fn new(
        retries: i64,
        checkpoint: Arc<dyn Fn() -> AppResult<()> + Send + Sync>,
    ) -> Self {
        Self {
            retries: retries.clamp(0, MAX_DOWNLOAD_RETRIES),
            checkpoint,
            on_retry: None,
            wait: None,
            attempts: Mutex::new(0),
        }
    }

    fn retry_after(value: &str) -> Option<Duration> {
        let trimmed = value.trim();
        if let Ok(seconds) = trimmed.parse::<u64>() {
            return Some(Duration::from_secs(seconds));
        }
        httpdate::parse_http_date(trimmed)
            .ok()
            .and_then(|date| date.duration_since(std::time::SystemTime::now()).ok())
    }

    /// Run a request closure with bounded retries.
    pub async fn execute<F, Fut>(&self, request: F) -> AppResult<HttpResult>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = AppResult<HttpResult>>,
    {
        loop {
            (self.checkpoint)()?;
            let failure: AppError;
            match request().await {
                Ok(response) => {
                    (self.checkpoint)()?;
                    if !TRANSIENT_STATUSES.contains(&response.status) {
                        return Ok(response);
                    }
                    let message = if response.status == 429 {
                        "服务器请求过于频繁，请稍后重试".to_string()
                    } else {
                        format!("服务暂时不可用（HTTP {}），请稍后重试", response.status)
                    };
                    let mut error = AppError::new(message)
                        .kind(ErrorKind::HttpStatus)
                        .retryable(true)
                        .status(response.status);
                    error.retry_after = response.header("retry-after");
                    failure = error;
                }
                Err(error) => {
                    if !error.retryable {
                        return Err(error);
                    }
                    failure = error;
                }
            }
            (self.checkpoint)()?;
            let mut attempts = self.attempts.lock().await;
            if *attempts >= self.retries {
                return Err(failure);
            }
            *attempts += 1;
            let attempt_number = *attempts;
            drop(attempts);
            let normal = Duration::from_secs(match attempt_number {
                1 => 2,
                2 => 5,
                _ => 10,
            });
            let server = Self::retry_after(&failure.retry_after);
            let delay = match server {
                Some(server) if server > normal => server,
                _ => normal,
            };
            if let Some(on_retry) = &self.on_retry {
                on_retry(ReadRetryAttempt {
                    number: attempt_number,
                    delay,
                    failure: failure.clone(),
                });
            }
            (self.checkpoint)()?;
            if let Some(wait) = &self.wait {
                wait(delay).await;
            } else {
                tokio::time::sleep(delay).await;
            }
            (self.checkpoint)()?;
        }
    }
}

/// Convenience helper to run a read with the standard retry policy.
pub async fn read_retry_scope<F, Fut>(
    retries: i64,
    checkpoint: impl Fn() -> AppResult<()> + Send + Sync + 'static,
    request: F,
) -> AppResult<HttpResult>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = AppResult<HttpResult>>,
{
    let scope = ReadRetryScope::new(retries, Arc::new(checkpoint));
    scope.execute(request).await
}
