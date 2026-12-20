//! Error types shared by every crate.
//!
//! The Dart implementation uses a single `AppException(message)` plus a handful
//! of typed subclasses.  We keep one error struct that carries the message and
//! a machine-readable kind so callers can still branch on login expiry, network
//! failures and the special download/UC conditions.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ErrorKind {
    #[default]
    General,
    /// A cloud login expired (Dart `AccountLoginRequired`).
    AccountLoginRequired,
    /// UC TV playback authorization is required (Dart `UcTvAuthorizationRequired`).
    UcTvAuthorizationRequired,
    /// A signed download URL escaped its declared network policy.
    DownloadNetworkPolicy,
    /// A rapid-transfer request may have been saved remotely.
    RapidTransferUnavailable,
    /// Connection failure (Dart `HttpRequestFailure(kind: http* / network)`).
    HttpConnection,
    /// Request timed out.
    HttpTimeout,
    /// Request was cancelled.
    HttpCancelled,
    /// Upstream returned a non-success HTTP status without a better error.
    HttpStatus,
    /// A write request may have reached the server.
    WriteUnknown,
    /// Local validation failure (bad user input).
    Validation,
}

#[derive(Debug, Clone)]
pub struct AppError {
    pub message: String,
    pub kind: ErrorKind,
    pub retryable: bool,
    pub request_not_sent: bool,
    pub status: Option<u16>,
    pub retry_after: String,
    pub may_have_saved: bool,
}

impl Default for AppError {
    fn default() -> Self {
        Self {
            message: String::new(),
            kind: ErrorKind::General,
            retryable: false,
            request_not_sent: false,
            status: None,
            retry_after: String::new(),
            may_have_saved: false,
        }
    }
}

impl AppError {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), ..Self::default() }
    }

    pub fn kind(mut self, kind: ErrorKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn retryable(mut self, value: bool) -> Self {
        self.retryable = value;
        self
    }

    pub fn status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }

    pub fn login_required(message: impl Into<String>) -> Self {
        Self::new(message).kind(ErrorKind::AccountLoginRequired)
    }

    pub fn uc_authorization_required(message: impl Into<String>) -> Self {
        Self::new(message).kind(ErrorKind::UcTvAuthorizationRequired)
    }

    pub fn cancelled() -> Self {
        Self::new("请求已取消").kind(ErrorKind::HttpCancelled)
    }

    pub fn is_login_required(&self) -> bool {
        self.kind == ErrorKind::AccountLoginRequired
    }

    pub fn is_cancelled(&self) -> bool {
        self.kind == ErrorKind::HttpCancelled
    }

    pub fn is_uc_authorization_required(&self) -> bool {
        self.kind == ErrorKind::UcTvAuthorizationRequired
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}

impl From<std::io::Error> for AppError {
    fn from(value: std::io::Error) -> Self {
        AppError::new(value.to_string())
    }
}

impl From<serde_json::Error> for AppError {
    fn from(value: serde_json::Error) -> Self {
        AppError::new(value.to_string())
    }
}

impl From<url::ParseError> for AppError {
    fn from(value: url::ParseError) -> Self {
        AppError::new(value.to_string())
    }
}

pub type AppResult<T> = Result<T, AppError>;

/// Dart `require(condition, message)`.
#[inline]
pub fn require(condition: bool, message: impl Into<String>) -> AppResult<()> {
    if condition {
        Ok(())
    } else {
        Err(AppError::new(message))
    }
}

#[macro_export]
macro_rules! app_err {
    ($($arg:tt)*) => {
        $crate::error::AppError::new(format!($($arg)*))
    };
}

/// `ensure!(condition, "message")` returns early with an `AppError`.
#[macro_export]
macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            return Err($crate::error::AppError::new(format!($($arg)*)));
        }
    };
}

/// `bail_app!("message")` returns early with an `AppError`.
#[macro_export]
macro_rules! bail_app {
    ($($arg:tt)*) => {
        return Err($crate::error::AppError::new(format!($($arg)*)));
    };
}
