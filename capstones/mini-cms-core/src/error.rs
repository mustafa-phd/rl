//! Unified typed error hierarchy for Mini-CMS and HTTP status mapping.

use std::borrow::Cow;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use idempotency_primitives::IdempotencyError;
use media_primitives::{MediaFormat, MediaValidationError};
use serde::Serialize;
use session_primitives::SessionRegistryError;
use thiserror::Error;

/// Domain, storage, security, and HTTP errors for Mini-CMS.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum CmsError {
    #[error("database error: {0}")]
    Database(#[from] libsql::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("media validation error: {0}")]
    Media(#[from] MediaValidationError),

    #[error("idempotency error: {0}")]
    Idempotency(#[from] IdempotencyError),

    #[error("session registry error: {0}")]
    Session(#[from] SessionRegistryError),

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

    #[error("payload too large ({actual} > {max} bytes)")]
    PayloadTooLarge { actual: usize, max: usize },

    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(Cow<'static, str>),

    #[error("extension hook rejected operation: {0}")]
    HookRejected(Cow<'static, str>),

    #[error("service unavailable: {0}")]
    ServiceUnavailable(Cow<'static, str>),

    #[error("internal lock state poisoned")]
    StatePoisoned,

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
            Self::PayloadTooLarge { .. } => (StatusCode::PAYLOAD_TOO_LARGE, "payload too large"),
            Self::UnsupportedMediaType(msg) => (StatusCode::UNSUPPORTED_MEDIA_TYPE, msg.as_ref()),
            Self::HookRejected(msg) => (StatusCode::UNPROCESSABLE_ENTITY, msg.as_ref()),
            Self::ServiceUnavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg.as_ref()),
            Self::StatePoisoned => (
                StatusCode::SERVICE_UNAVAILABLE,
                "service temporarily unavailable",
            ),
            Self::Media(err) => media_error_status_and_message(err),
            Self::Idempotency(err) => idempotency_error_status_and_message(err),
            Self::Session(err) => session_error_status_and_message(err),
            Self::Database(_) | Self::Io(_) | Self::Internal(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
            }
        }
    }
}

fn media_error_status_and_message(err: &MediaValidationError) -> (StatusCode, &'static str) {
    match err {
        MediaValidationError::EmptyPayload => {
            (StatusCode::BAD_REQUEST, "uploaded file must not be empty")
        }
        MediaValidationError::PayloadTooLarge { .. } => {
            (StatusCode::PAYLOAD_TOO_LARGE, "payload too large")
        }
        MediaValidationError::InvalidFilename => {
            (StatusCode::BAD_REQUEST, "invalid or unsafe filename")
        }
        MediaValidationError::InvalidLimits => {
            (StatusCode::BAD_REQUEST, "invalid media validation limits")
        }
        MediaValidationError::UnsupportedFormat => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unrecognized or disallowed file format (magic bytes mismatch)",
        ),
        MediaValidationError::DisallowedFormat { detected } => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            match detected {
                MediaFormat::Png => "MIME type 'image/png' is not allowed",
                MediaFormat::Jpeg => "MIME type 'image/jpeg' is not allowed",
                MediaFormat::Webp => "MIME type 'image/webp' is not allowed",
                MediaFormat::Pdf => "MIME type 'application/pdf' is not allowed",
            },
        ),
        MediaValidationError::ContentTypeMismatch { detected } => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            match detected {
                MediaFormat::Png => "declared Content-Type does not match sniffed 'image/png'",
                MediaFormat::Jpeg => "declared Content-Type does not match sniffed 'image/jpeg'",
                MediaFormat::Webp => "declared Content-Type does not match sniffed 'image/webp'",
                MediaFormat::Pdf => {
                    "declared Content-Type does not match sniffed 'application/pdf'"
                }
            },
        ),
        MediaValidationError::MalformedPng => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "malformed PNG container framing",
        ),
        MediaValidationError::MalformedJpeg => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "malformed JPEG container framing",
        ),
        MediaValidationError::MalformedWebp => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "malformed WebP RIFF container framing",
        ),
        MediaValidationError::ImageDimensionsExceeded => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "image dimensions exceed maximum allowed pixel budget",
        ),
        MediaValidationError::PolyglotRejected => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "uploaded image contains disallowed HTML/SVG polyglot signature",
        ),
        _ => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported or malformed media",
        ),
    }
}

fn idempotency_error_status_and_message(err: &IdempotencyError) -> (StatusCode, &'static str) {
    match err {
        IdempotencyError::InFlightConflict => (
            StatusCode::CONFLICT,
            "request with this Idempotency-Key is already in progress",
        ),
        IdempotencyError::PayloadMismatch => (
            StatusCode::CONFLICT,
            "Idempotency-Key reused with a different request payload",
        ),
        IdempotencyError::CapacityExceeded => (
            StatusCode::SERVICE_UNAVAILABLE,
            "idempotency inflight capacity exceeded",
        ),
        IdempotencyError::InvalidConfig => {
            (StatusCode::BAD_REQUEST, "invalid idempotency configuration")
        }
        IdempotencyError::StaleLease => (StatusCode::CONFLICT, "stale idempotency lease"),
        IdempotencyError::StatePoisoned => (
            StatusCode::SERVICE_UNAVAILABLE,
            "service temporarily unavailable",
        ),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal server error"),
    }
}

fn session_error_status_and_message(err: &SessionRegistryError) -> (StatusCode, &'static str) {
    match err {
        SessionRegistryError::InvalidTtl => {
            (StatusCode::BAD_REQUEST, "session TTL must be positive")
        }
        SessionRegistryError::CapacityExceeded => {
            (StatusCode::SERVICE_UNAVAILABLE, "session capacity exceeded")
        }
        SessionRegistryError::EmptyToken
        | SessionRegistryError::DuplicateToken
        | SessionRegistryError::UnknownToken
        | SessionRegistryError::ExpiredToken => (StatusCode::UNAUTHORIZED, "unauthorized"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal server error"),
    }
}

impl IntoResponse for CmsError {
    fn into_response(self) -> Response {
        let (status, message) = self.status_and_message();
        (status, Json(ErrorBody { error: message })).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_typed_primitive_errors_without_leaking_internals() {
        let media_err = CmsError::from(MediaValidationError::PolyglotRejected);
        let (status, msg) = media_err.status_and_message();
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(msg.contains("polyglot"));

        let idem_err = CmsError::from(IdempotencyError::PayloadMismatch);
        let (status, _) = idem_err.status_and_message();
        assert_eq!(status, StatusCode::CONFLICT);

        let sess_err = CmsError::from(SessionRegistryError::ExpiredToken);
        let (status, _) = sess_err.status_and_message();
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let internal_err = CmsError::Internal(Cow::Borrowed("secret sql detail"));
        let (status, msg) = internal_err.status_and_message();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(msg, "internal server error");

        let (status, msg) = CmsError::StatePoisoned.status_and_message();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(msg, "service temporarily unavailable");

        let idem_poisoned = CmsError::from(IdempotencyError::StatePoisoned);
        let (status, msg) = idem_poisoned.status_and_message();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(msg, "service temporarily unavailable");
    }
}
