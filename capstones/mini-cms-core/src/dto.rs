//! Shared domain DTOs for Mini-CMS (`mini-cms` starter and `mini-cms-reference`).
//!
//! Consolidating these non-stage data types in `mini-cms-core` establishes a single source
//! of truth across starter and reference crates while keeping all five learner stage
//! implementations strictly isolated.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use axum::body::Bytes;
use axum::http::HeaderValue;
use media_primitives::MediaFormat;
use secret_primitives::SecretString;
use serde::Serialize;

use crate::error::CmsError;

/// User roles in ascending privilege order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Author,
    Editor,
    Admin,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Author => "author",
            Self::Editor => "editor",
            Self::Admin => "admin",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CmsError> {
        match raw {
            "viewer" => Ok(Self::Viewer),
            "author" => Ok(Self::Author),
            "editor" => Ok(Self::Editor),
            "admin" => Ok(Self::Admin),
            _ => Err(CmsError::Internal(Cow::Owned(format!(
                "unknown role: {raw}"
            )))),
        }
    }
}

/// Capabilities and resource-scoped actions checked by `can_perform`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'a> {
    ReadPublished,
    CreatePost,
    EditPost { author_id: &'a str },
    DeletePost { author_id: &'a str },
    PublishPost,
    UploadMedia,
    ManageTaxonomy,
    ManageUsers,
    ReadAuditLogs,
}

/// Verified server-side session record returned by `SessionManager::verify_session_cookie`.
///
/// Redacts `session_id` in `Debug` output and shares a zeroizing `Arc<SecretString>` handle
/// allocated once at session creation (zero heap allocations per verified request).
#[derive(Clone)]
pub struct SessionRecord {
    session_id: Arc<SecretString>,
    user_id: Arc<str>,
    expires_at: i64,
}

impl SessionRecord {
    /// Constructs a [`SessionRecord`] from a shared zeroizing session ID, user ID, and expiry.
    pub fn new(session_id: Arc<SecretString>, user_id: Arc<str>, expires_at: i64) -> Self {
        Self {
            session_id,
            user_id,
            expires_at,
        }
    }

    pub fn session_id(&self) -> &str {
        self.session_id.as_str()
    }

    /// Borrows the shared zeroizing session ID handle without cloning.
    pub fn session_id_arc(&self) -> &Arc<SecretString> {
        &self.session_id
    }

    /// Consumes the record and returns the shared zeroizing session ID handle without cloning.
    pub fn into_session_id(self) -> Arc<SecretString> {
        self.session_id
    }

    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub const fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRecord")
            .field("session_id", &"[REDACTED]")
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Validated, metadata-stripped media payload ready to persist under a random storage key.
///
/// All fields are private so callers construct values exclusively through the media pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedMedia {
    original_filename: String,
    storage_key: String,
    mime: MediaFormat,
    cleaned_bytes: Vec<u8>,
    sha256_hex: String,
}

impl PreparedMedia {
    /// Constructs a [`PreparedMedia`] from validated and metadata-stripped pipeline outputs.
    pub fn new(
        original_filename: String,
        storage_key: String,
        mime: MediaFormat,
        cleaned_bytes: Vec<u8>,
        sha256_hex: String,
    ) -> Self {
        Self {
            original_filename,
            storage_key,
            mime,
            cleaned_bytes,
            sha256_hex,
        }
    }

    pub fn original_filename(&self) -> &str {
        &self.original_filename
    }

    pub fn storage_key(&self) -> &str {
        &self.storage_key
    }

    pub const fn mime(&self) -> MediaFormat {
        self.mime
    }

    pub fn cleaned_bytes(&self) -> &[u8] {
        &self.cleaned_bytes
    }

    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }

    /// Consumes the prepared media and returns `(original_filename, storage_key, mime, size_bytes, sha256_hex)`
    /// so metadata persistence can move owned strings without reallocating.
    pub fn into_metadata_parts(self) -> (String, String, MediaFormat, usize, String) {
        let size_bytes = self.cleaned_bytes.len();
        (
            self.original_filename,
            self.storage_key,
            self.mime,
            size_bytes,
            self.sha256_hex,
        )
    }
}

/// Cached JSON response stored for an `Idempotency-Key` with zero-copy `Bytes` payload
/// and optional pre-validated `HeaderValue` `ETag` preserved on replay with zero heap allocations.
#[derive(Debug, Clone)]
pub struct CachedIdempotentResponse {
    pub status_code: u16,
    pub body_json: Bytes,
    pub etag: Option<HeaderValue>,
}

/// Summary row for the published posts index page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostSummaryItem {
    pub slug: String,
    pub title: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_round_trips_and_rejects_unknown() {
        for (raw, expected) in [
            ("viewer", Role::Viewer),
            ("author", Role::Author),
            ("editor", Role::Editor),
            ("admin", Role::Admin),
        ] {
            let parsed = Role::parse(raw).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_str(), raw);
        }
        assert!(Role::parse("superadmin").is_err());
    }

    #[test]
    fn session_record_clones_shared_arc_and_redacts_debug() {
        let sid = Arc::new(SecretString::new("top-secret-session-token"));
        let rec = SessionRecord::new(Arc::clone(&sid), Arc::from("usr_1"), 1_700_000_000);
        let cloned = rec.clone();

        assert_eq!(rec.session_id(), "top-secret-session-token");
        assert_eq!(rec.user_id(), "usr_1");
        assert_eq!(rec.expires_at(), 1_700_000_000);
        assert!(Arc::ptr_eq(rec.session_id_arc(), cloned.session_id_arc()));

        let dbg = format!("{rec:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("top-secret-session-token"));

        let moved_sid = cloned.into_session_id();
        assert!(Arc::ptr_eq(&sid, &moved_sid));
    }

    #[test]
    fn prepared_media_accessors_and_into_metadata_parts() {
        let media = PreparedMedia::new(
            "photo.png".to_string(),
            "abc123.png".to_string(),
            MediaFormat::Png,
            vec![1, 2, 3, 4],
            "deadbeef".to_string(),
        );
        assert_eq!(media.original_filename(), "photo.png");
        assert_eq!(media.storage_key(), "abc123.png");
        assert_eq!(media.mime(), MediaFormat::Png);
        assert_eq!(media.cleaned_bytes(), &[1, 2, 3, 4]);
        assert_eq!(media.sha256_hex(), "deadbeef");

        let (name, key, mime, len, sha) = media.into_metadata_parts();
        assert_eq!(name, "photo.png");
        assert_eq!(key, "abc123.png");
        assert_eq!(mime, MediaFormat::Png);
        assert_eq!(len, 4);
        assert_eq!(sha, "deadbeef");
    }
}
