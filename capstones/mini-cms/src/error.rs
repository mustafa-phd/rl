//! Unified typed error hierarchy for Mini-CMS and HTTP status mapping.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

/// Domain, storage, security, and HTTP errors for Mini-CMS.
#[derive(Debug, Error)]
pub enum CmsError {
    #[error("database error: {0}")]
    Database(#[from] libsql::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("resource not found")]
    NotFound,

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("precondition failed: expected version {expected}, found {actual}")]
    VersionConflict { expected: i64, actual: i64 },

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("unauthorized")]
    Unauthorized,

    #[error("forbidden")]
    Forbidden,

    #[error("too many requests")]
    RateLimited,

    #[error("payload too large ({actual} > {max} bytes)")]
    PayloadTooLarge { actual: usize, max: usize },

    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(String),

    #[error("extension hook rejected operation: {0}")]
    HookRejected(String),

    #[error("internal server error")]
    Internal(String),
}

#[derive(Debug, Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

impl CmsError {
    /// Maps the error to its public HTTP status code and safe client-facing message
    /// (never leaking raw SQL, stack traces, or secret material).
    pub fn status_and_message(&self) -> (StatusCode, String) {
        match self {
            Self::NotFound => (StatusCode::NOT_FOUND, "not found".to_string()),
            Self::Conflict(msg) => (StatusCode::CONFLICT, msg.clone()),
            Self::VersionConflict { .. } => (
                StatusCode::PRECONDITION_FAILED,
                "version conflict (ETag mismatch)".to_string(),
            ),
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg.clone()),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized".to_string()),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden".to_string()),
            Self::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate limit exceeded".to_string(),
            ),
            Self::PayloadTooLarge { .. } => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload too large".to_string(),
            ),
            Self::UnsupportedMediaType(msg) => (StatusCode::UNSUPPORTED_MEDIA_TYPE, msg.clone()),
            Self::HookRejected(msg) => (StatusCode::UNPROCESSABLE_ENTITY, msg.clone()),
            Self::Database(_) | Self::Io(_) | Self::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal server error".to_string(),
            ),
        }
    }
}

impl IntoResponse for CmsError {
    fn into_response(self) -> Response {
        let (status, message) = self.status_and_message();
        (status, Json(ErrorBody { error: &message })).into_response()
    }
}
