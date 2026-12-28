//! Unified typed error hierarchy for Mini-CMS and HTTP status mapping.

use std::borrow::Cow;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

/// Domain, storage, security, and HTTP errors for Mini-CMS.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum CmsError {
    #[error("database error: {0}")]
    Database(#[from] libsql::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("resource not found")]
    NotFound,

    #[error("conflict: {0}")]
    Conflict(Cow<'static, str>),

    #[error("precondition failed: expected version {expected}, found {actual}")]
    VersionConflict { expected: i64, actual: i64 },

    #[error("bad request: {0}")]
    BadRequest(Cow<'static, str>),

    #[error("unauthorized")]
    Unauthorized,

    #[error("forbidden")]
    Forbidden,

    #[error("too many requests")]
    RateLimited,

    #[error("service unavailable: {0}")]
    ServiceUnavailable(Cow<'static, str>),

    #[error("payload too large ({actual} > {max} bytes)")]
    PayloadTooLarge { actual: usize, max: usize },

    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(Cow<'static, str>),

    #[error("extension hook rejected operation: {0}")]
    HookRejected(Cow<'static, str>),

    #[error("internal server error")]
    Internal(Cow<'static, str>),
}

#[derive(Debug, Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

impl CmsError {
    /// Maps the error to its public HTTP status code and safe client-facing message
    /// (never leaking raw SQL, stack traces, or secret material) with zero heap allocations.
    pub fn status_and_message(&self) -> (StatusCode, &str) {
        match self {
            Self::NotFound => (StatusCode::NOT_FOUND, "not found"),
            Self::Conflict(msg) => (StatusCode::CONFLICT, msg.as_ref()),
            Self::VersionConflict { .. } => (
                StatusCode::PRECONDITION_FAILED,
                "version conflict (ETag mismatch)",
            ),
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg.as_ref()),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded"),
            Self::ServiceUnavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg.as_ref()),
            Self::PayloadTooLarge { .. } => (StatusCode::PAYLOAD_TOO_LARGE, "payload too large"),
            Self::UnsupportedMediaType(msg) => (StatusCode::UNSUPPORTED_MEDIA_TYPE, msg.as_ref()),
            Self::HookRejected(msg) => (StatusCode::UNPROCESSABLE_ENTITY, msg.as_ref()),
            Self::Database(_) | Self::Io(_) | Self::Internal(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
            }
        }
    }
}

impl IntoResponse for CmsError {
    fn into_response(self) -> Response {
        let (status, message) = self.status_and_message();
        (status, Json(ErrorBody { error: message })).into_response()
    }
}
