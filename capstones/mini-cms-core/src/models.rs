//! Shared domain models for Mini-CMS storage with encapsulated invariants and redacted secret Debug output.

use std::borrow::Cow;
use std::fmt;

use secret_primitives::SecretString;
use serde::{Deserialize, Serialize};
use stack_buf_primitives::{BufFull, FixedStr};

use crate::error::CmsError;
pub use crate::query_limit::QueryLimit;

/// Stack buffer capacity for formatting strong HTTP `ETag` values (`"cms-{id}-v{version}"`).
pub const ETAG_STACK_CAPACITY: usize = 128;

/// Formats a strong HTTP `ETag` (`"cms-{content_id}-v{version}"`) into `out` without allocating.
pub fn write_etag(content_id: &str, version: i64, out: &mut impl fmt::Write) -> fmt::Result {
    write!(out, "\"cms-{content_id}-v{version}\"")
}

/// Stack-allocated strong HTTP `ETag` buffer backed by [`FixedStr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackEtag(FixedStr<ETAG_STACK_CAPACITY>);

impl StackEtag {
    /// Formats `"cms-{content_id}-v{version}"` into a stack buffer with zero heap allocations.
    pub fn try_new(content_id: &str, version: i64) -> Result<Self, BufFull> {
        let mut buf = FixedStr::new();
        write_etag(content_id, version, &mut buf).map_err(|_| BufFull)?;
        Ok(Self(buf))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// Content kind (`post` or `page`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContentKind {
    Post,
    Page,
}

impl ContentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Post => "post",
            Self::Page => "page",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CmsError> {
        match raw {
            "post" => Ok(Self::Post),
            "page" => Ok(Self::Page),
            _ => Err(CmsError::BadRequest(Cow::Borrowed("invalid content kind"))),
        }
    }
}

/// Content publication status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContentStatus {
    Draft,
    Published,
    Archived,
}

impl ContentStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Published => "published",
            Self::Archived => "archived",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CmsError> {
        match raw {
            "draft" => Ok(Self::Draft),
            "published" => Ok(Self::Published),
            "archived" => Ok(Self::Archived),
            _ => Err(CmsError::Internal(Cow::Owned(format!(
                "unknown status in db: {raw}"
            )))),
        }
    }
}

/// Validated URL slug newtype (lowercase ASCII letters, digits, single hyphens; `1..=120` chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct Slug(String);

impl Slug {
    /// Validates and constructs a [`Slug`].
    pub fn try_new(raw: impl Into<String>) -> Result<Self, CmsError> {
        let slug_text = raw.into();
        validate_slug_str(&slug_text)?;
        Ok(Self(slug_text))
    }

    /// Borrows the validated slug string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the slug and returns the underlying validated `String`.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for Slug {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Slug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for Slug {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Slug {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl<'de> Deserialize<'de> for Slug {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::try_new(raw).map_err(serde::de::Error::custom)
    }
}

/// Validates a URL slug (lowercase ASCII letters, digits, single hyphens; non-empty; `<= 120` chars).
pub fn validate_slug_str(slug: &str) -> Result<(), CmsError> {
    if slug.is_empty()
        || slug.len() > 120
        || slug.starts_with('-')
        || slug.ends_with('-')
        || slug.contains("--")
        || !slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(CmsError::BadRequest(Cow::Borrowed(
            "slug must contain only lowercase ASCII letters, digits, and single hyphens",
        )));
    }
    Ok(())
}

/// Persisted content entity with optimistic-locking `version` and private fields
/// enforcing validated construction through the store layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContentRecord {
    id: String,
    kind: ContentKind,
    slug: Slug,
    author_id: String,
    status: ContentStatus,
    published_revision_id: Option<String>,
    version: i64,
    created_at: i64,
    updated_at: i64,
}

/// Parameters for constructing a validated [`ContentRecord`] from storage rows.
#[derive(Debug, Clone)]
pub struct ContentRecordParts {
    pub id: String,
    pub kind: ContentKind,
    pub slug: Slug,
    pub author_id: String,
    pub status: ContentStatus,
    pub published_revision_id: Option<String>,
    pub version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ContentRecord {
    /// Constructs a [`ContentRecord`] from validated storage parts.
    pub fn from_parts(parts: ContentRecordParts) -> Self {
        Self {
            id: parts.id,
            kind: parts.kind,
            slug: parts.slug,
            author_id: parts.author_id,
            status: parts.status,
            published_revision_id: parts.published_revision_id,
            version: parts.version,
            created_at: parts.created_at,
            updated_at: parts.updated_at,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub const fn kind(&self) -> ContentKind {
        self.kind
    }

    pub fn slug(&self) -> &str {
        self.slug.as_str()
    }

    pub fn slug_ref(&self) -> &Slug {
        &self.slug
    }

    pub fn author_id(&self) -> &str {
        &self.author_id
    }

    pub const fn status(&self) -> ContentStatus {
        self.status
    }

    pub fn published_revision_id(&self) -> Option<&str> {
        self.published_revision_id.as_deref()
    }

    pub const fn version(&self) -> i64 {
        self.version
    }

    pub const fn created_at(&self) -> i64 {
        self.created_at
    }

    pub const fn updated_at(&self) -> i64 {
        self.updated_at
    }

    /// Formats a strong HTTP `ETag` derived from content identity and version.
    pub fn etag(&self) -> String {
        format!("\"cms-{}-v{}\"", self.id, self.version)
    }

    /// Writes the strong HTTP `ETag` (`"cms-{id}-v{version}"`) into `out` without allocating.
    pub fn write_etag(&self, out: &mut impl fmt::Write) -> fmt::Result {
        write_etag(&self.id, self.version, out)
    }

    /// Formats the strong HTTP `ETag` into a stack buffer with zero heap allocations.
    pub fn try_stack_etag(&self) -> Result<StackEtag, BufFull> {
        StackEtag::try_new(&self.id, self.version)
    }

    /// Consumes the record and returns `(id, slug)` without cloning.
    pub fn into_id_and_slug(self) -> (String, String) {
        (self.id, self.slug.into_inner())
    }

    /// Updates version and timestamp after a revision transaction commits.
    pub fn apply_revision_commit(&mut self, new_version: i64, updated_at: i64) {
        self.version = new_version;
        self.updated_at = updated_at;
    }

    /// Marks the record published after a publish transaction commits.
    pub fn apply_publish_commit(
        &mut self,
        published_revision_id: String,
        new_version: i64,
        updated_at: i64,
    ) {
        self.status = ContentStatus::Published;
        self.published_revision_id = Some(published_revision_id);
        self.version = new_version;
        self.updated_at = updated_at;
    }

    /// Updates slug, version, and timestamp after a slug-rename transaction commits.
    pub fn apply_slug_rename(&mut self, new_slug: Slug, new_version: i64, updated_at: i64) {
        self.slug = new_slug;
        self.version = new_version;
        self.updated_at = updated_at;
    }
}

/// Append-only content revision row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevisionRecord {
    pub id: String,
    pub content_id: String,
    pub title: String,
    pub body_md: String,
    pub editor_id: String,
    pub created_at: i64,
}

/// Result of looking up a public content item by slug.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlugLookup {
    /// Active published content and its published revision.
    Published {
        content: Box<ContentRecord>,
        revision: Box<RevisionRecord>,
    },
    /// Old slug that permanently redirects (`301`) to a new slug.
    Redirect { new_slug: String },
    /// Not found or not yet published (drafts never leak on public lookups).
    NotFound,
}

/// Narrow read projection for a published public HTML post view, populated in a single
/// `LEFT JOIN users` query without loading `users.password_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicPostView {
    content_id: String,
    slug: Slug,
    version: i64,
    title: String,
    body_md: String,
    author_username: String,
}

impl PublicPostView {
    /// Constructs a [`PublicPostView`] from validated storage projection fields.
    pub fn new(
        content_id: String,
        slug: Slug,
        version: i64,
        title: String,
        body_md: String,
        author_username: String,
    ) -> Self {
        Self {
            content_id,
            slug,
            version,
            title,
            body_md,
            author_username,
        }
    }

    pub fn content_id(&self) -> &str {
        &self.content_id
    }

    pub fn slug(&self) -> &str {
        self.slug.as_str()
    }

    pub const fn version(&self) -> i64 {
        self.version
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn body_md(&self) -> &str {
        &self.body_md
    }

    pub fn author_username(&self) -> &str {
        &self.author_username
    }

    /// Formats a strong HTTP `ETag` derived from content identity and version.
    pub fn etag(&self) -> String {
        format!("\"cms-{}-v{}\"", self.content_id, self.version)
    }

    /// Writes the strong HTTP `ETag` (`"cms-{content_id}-v{version}"`) into `out` without allocating.
    pub fn write_etag(&self, out: &mut impl fmt::Write) -> fmt::Result {
        write_etag(&self.content_id, self.version, out)
    }

    /// Formats the strong HTTP `ETag` into a stack buffer with zero heap allocations.
    pub fn try_stack_etag(&self) -> Result<StackEtag, BufFull> {
        StackEtag::try_new(&self.content_id, self.version)
    }
}

/// Result of looking up a public HTML post view by slug in a single joined query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicPostLookup {
    /// Active published post view with joined author username (`"unknown"` fallback on `NULL`).
    Published(Box<PublicPostView>),
    /// Old slug that permanently redirects (`301`) to a new slug.
    Redirect { new_slug: String },
    /// Not found or not yet published (drafts never leak on public lookups).
    NotFound,
}

/// Non-secret user identity projection (`id`, `username`, `role`, `created_at`)
/// used for authenticated session extraction and display without ever selecting `password_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdentity {
    id: String,
    username: String,
    role: String,
    created_at: i64,
}

impl UserIdentity {
    /// Constructs a [`UserIdentity`] from validated storage fields.
    pub fn new(id: String, username: String, role: String, created_at: i64) -> Self {
        Self {
            id,
            username,
            role,
            created_at,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    pub const fn created_at(&self) -> i64 {
        self.created_at
    }

    /// Consumes the identity into `(id, username, role)` without cloning.
    pub fn into_parts(self) -> (String, String, String) {
        (self.id, self.username, self.role)
    }
}

/// Credential-bearing user record restricted strictly to login password verification
/// and user creation, wrapping [`UserIdentity`] and a [`SecretString`] password hash
/// with redacted `Debug` output.
pub struct UserAuthRecord {
    identity: UserIdentity,
    password_hash: SecretString,
}

impl UserAuthRecord {
    /// Constructs a [`UserAuthRecord`] from a [`UserIdentity`] and a [`SecretString`] hash.
    pub fn new(identity: UserIdentity, password_hash: SecretString) -> Self {
        Self {
            identity,
            password_hash,
        }
    }

    pub fn identity(&self) -> &UserIdentity {
        &self.identity
    }

    pub fn id(&self) -> &str {
        self.identity.id()
    }

    pub fn username(&self) -> &str {
        self.identity.username()
    }

    pub fn password_hash(&self) -> &str {
        self.password_hash.as_str()
    }

    pub fn role(&self) -> &str {
        self.identity.role()
    }

    pub const fn created_at(&self) -> i64 {
        self.identity.created_at()
    }

    /// Consumes the auth record into `(id, username, role, password_hash)` without cloning.
    pub fn into_login_parts(self) -> (String, String, String, SecretString) {
        (
            self.identity.id,
            self.identity.username,
            self.identity.role,
            self.password_hash,
        )
    }
}

impl fmt::Debug for UserAuthRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserAuthRecord")
            .field("id", &self.identity.id)
            .field("username", &self.identity.username)
            .field("password_hash", &"[REDACTED]")
            .field("role", &self.identity.role)
            .field("created_at", &self.identity.created_at)
            .finish()
    }
}

/// Persisted media asset metadata row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MediaRecord {
    pub id: String,
    pub owner_id: String,
    pub storage_key: String,
    pub original_filename: String,
    pub mime_type: String,
    pub size_bytes: i64,
    pub sha256_hex: String,
    pub created_at: i64,
}

/// Append-only audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditLogRecord {
    pub id: String,
    pub actor_id: String,
    pub action: String,
    pub target_id: String,
    pub request_id: String,
    pub created_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_validation_enforces_ascii_and_hyphen_rules() {
        assert!(Slug::try_new("rust-2024-cms").is_ok());
        for invalid in [
            "",
            "-leading",
            "trailing-",
            "double--dash",
            "Upper",
            "bad/path",
        ] {
            assert!(
                Slug::try_new(invalid).is_err(),
                "expected error for {invalid:?}"
            );
        }
    }

    #[test]
    fn user_auth_record_redacts_password_hash_in_debug() {
        let rec = UserAuthRecord::new(
            UserIdentity::new("u1".into(), "alice".into(), "admin".into(), 100),
            SecretString::from("$argon2id$v=19$super-secret-hash"),
        );
        let dbg = format!("{rec:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-hash"));
    }

    #[test]
    fn stack_etag_matches_allocated_etag_and_reports_overflow() {
        let view = PublicPostView::new(
            "cnt_0123456789abcdef".into(),
            Slug::try_new("hello-world").unwrap(),
            7,
            "Hello".into(),
            "Body".into(),
            "alice".into(),
        );
        let stack = view.try_stack_etag().unwrap();
        assert_eq!(stack.as_str(), view.etag());
        assert_eq!(
            StackEtag::try_new(&"x".repeat(ETAG_STACK_CAPACITY), 1),
            Err(BufFull)
        );
    }
}
