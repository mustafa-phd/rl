//! Stage 1: Async `libsql` (Turso/SQLite) storage, idempotent SQL migrations,
//! append-only revisions, optimistic locking (`version` / `ETag`), `slug_redirects`,
//! users, media metadata, and append-only `audit_logs`.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use libsql::{Builder, Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::error::CmsError;

/// Embedded SQL migrations executed in ascending version order.
const MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1,
        "0001_initial_schema",
        include_str!("../migrations/0001_initial_schema.sql"),
    ),
    (
        2,
        "0002_users_media_audit",
        include_str!("../migrations/0002_users_media_audit.sql"),
    ),
];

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
            _ => Err(CmsError::BadRequest(format!("invalid content kind: {raw}"))),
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
            _ => Err(CmsError::Internal(format!("unknown status in db: {raw}"))),
        }
    }
}

/// Persisted content entity with optimistic-locking `version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContentRecord {
    pub id: String,
    pub kind: ContentKind,
    pub slug: String,
    pub author_id: String,
    pub status: ContentStatus,
    pub published_revision_id: Option<String>,
    pub version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ContentRecord {
    /// Formats a strong HTTP `ETag` derived from content identity and version.
    pub fn etag(&self) -> String {
        format!("\"cms-{}-v{}\"", self.id, self.version)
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

/// Persisted user account row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub created_at: i64,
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

/// Async `libsql` store for Mini-CMS.
pub struct CmsStore {
    conn: Mutex<Connection>,
}

impl CmsStore {
    /// Opens an in-memory `libsql` database, enables `PRAGMA foreign_keys = ON`,
    /// and runs all pending SQL migrations.
    pub async fn open_in_memory() -> Result<Self, CmsError> {
        let db = Builder::new_local(":memory:").build().await?;
        let conn = db.connect()?;
        Self::apply_pragmas(&conn, false).await?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.run_migrations().await?;
        Ok(store)
    }

    /// Opens an on-disk `libsql` database with `WAL`, `foreign_keys = ON`,
    /// `synchronous = NORMAL`, and `busy_timeout = 5000`, then runs migrations.
    pub async fn open_file(path: impl AsRef<Path>) -> Result<Self, CmsError> {
        let db = Builder::new_local(path.as_ref()).build().await?;
        let conn = db.connect()?;
        Self::apply_pragmas(&conn, true).await?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.run_migrations().await?;
        Ok(store)
    }

    async fn apply_pragmas(conn: &Connection, enable_wal: bool) -> Result<(), CmsError> {
        let mut timeout_rows = conn.query("PRAGMA busy_timeout = 5000", ()).await?;
        let _ = timeout_rows.next().await?;
        conn.execute("PRAGMA foreign_keys = ON", ()).await?;
        conn.execute("PRAGMA synchronous = NORMAL", ()).await?;
        if enable_wal {
            let mut wal_rows = conn.query("PRAGMA journal_mode = WAL", ()).await?;
            let _ = wal_rows.next().await?;
        }
        Ok(())
    }

    /// Applies all unapplied SQL migrations idempotently, recording them in `schema_migrations`.
    pub async fn run_migrations(&self) -> Result<Vec<i64>, CmsError> {
        let conn = self.conn.lock().await;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version    INTEGER PRIMARY KEY,
                name       TEXT NOT NULL,
                applied_at INTEGER NOT NULL
            )",
            (),
        )
        .await?;

        let mut newly_applied = Vec::new();
        for &(version, name, sql) in MIGRATIONS {
            let mut rows = conn
                .query(
                    "SELECT 1 FROM schema_migrations WHERE version = ?1",
                    params![version],
                )
                .await?;
            if rows.next().await?.is_some() {
                continue;
            }
            drop(rows);

            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .await?;
            if let Err(err) = tx.execute_batch(sql).await {
                let _ = tx.rollback().await;
                return Err(err.into());
            }
            let now = current_unix_secs();
            if let Err(err) = tx
                .execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                    params![version, name, now],
                )
                .await
            {
                let _ = tx.rollback().await;
                return Err(err.into());
            }
            tx.commit().await?;
            newly_applied.push(version);
        }
        Ok(newly_applied)
    }

    /// Returns the list of applied migration versions in ascending order.
    pub async fn applied_migrations(&self) -> Result<Vec<i64>, CmsError> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT version FROM schema_migrations ORDER BY version ASC",
                (),
            )
            .await?;
        let mut versions = Vec::new();
        while let Some(row) = rows.next().await? {
            versions.push(row.get::<i64>(0)?);
        }
        Ok(versions)
    }

    /// Returns `true` if `PRAGMA foreign_keys` is enabled on the connection.
    pub async fn foreign_keys_enabled(&self) -> Result<bool, CmsError> {
        let conn = self.conn.lock().await;
        let mut rows = conn.query("PRAGMA foreign_keys", ()).await?;
        match rows.next().await? {
            Some(row) => Ok(row.get::<i64>(0)? == 1),
            None => Ok(false),
        }
    }

    /// Lightweight readiness probe (`SELECT 1`).
    pub async fn ping(&self) -> Result<(), CmsError> {
        let conn = self.conn.lock().await;
        let mut rows = conn.query("SELECT 1", ()).await?;
        let _ = rows.next().await?;
        Ok(())
    }

    /// Validates a URL slug (lowercase ASCII letters, digits, hyphens; non-empty; <= 120 chars).
    pub fn validate_slug(slug: &str) -> Result<(), CmsError> {
        if slug.is_empty()
            || slug.len() > 120
            || slug.starts_with('-')
            || slug.ends_with('-')
            || slug.contains("--")
            || !slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CmsError::BadRequest(
                "slug must contain only lowercase ASCII letters, digits, and single hyphens"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Creates a new draft content item alongside its initial append-only revision.
    pub async fn create_draft(
        &self,
        kind: ContentKind,
        slug: &str,
        author_id: &str,
        title: &str,
        body_md: &str,
    ) -> Result<(ContentRecord, RevisionRecord), CmsError> {
        Self::validate_slug(slug)?;
        if title.trim().is_empty() {
            return Err(CmsError::BadRequest("title must not be empty".to_string()));
        }

        let content_id = generate_random_id("cnt")?;
        let revision_id = generate_random_id("rev")?;
        let now = current_unix_secs();

        let conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await?;

        if let Err(err) = tx
            .execute(
                "INSERT INTO contents (
                    id, kind, slug, author_id, status, published_revision_id,
                    version, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, 'draft', NULL, 1, ?5, ?6)",
                params![
                    content_id.as_str(),
                    kind.as_str(),
                    slug,
                    author_id,
                    now,
                    now
                ],
            )
            .await
        {
            let _ = tx.rollback().await;
            return Err(map_unique_error(err, "slug already exists"));
        }

        if let Err(err) = tx
            .execute(
                "INSERT INTO content_revisions (id, content_id, title, body_md, editor_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    revision_id.as_str(),
                    content_id.as_str(),
                    title,
                    body_md,
                    author_id,
                    now
                ],
            )
            .await
        {
            let _ = tx.rollback().await;
            return Err(err.into());
        }

        tx.commit().await?;

        let content = ContentRecord {
            id: content_id.clone(),
            kind,
            slug: slug.to_string(),
            author_id: author_id.to_string(),
            status: ContentStatus::Draft,
            published_revision_id: None,
            version: 1,
            created_at: now,
            updated_at: now,
        };
        let revision = RevisionRecord {
            id: revision_id,
            content_id,
            title: title.to_string(),
            body_md: body_md.to_string(),
            editor_id: author_id.to_string(),
            created_at: now,
        };
        Ok((content, revision))
    }

    /// Appends a new revision and increments `version` using optimistic locking (`expected_version`).
    ///
    /// If `require_author_id` is `Some(actor_id)`, the SQL `WHERE` clause enforces ownership
    /// (`AND author_id = ?`) and returns [`CmsError::NotFound`] on mismatch (IDOR/BOLA defense).
    pub async fn append_revision(
        &self,
        content_id: &str,
        editor_id: &str,
        title: &str,
        body_md: &str,
        expected_version: i64,
        require_author_id: Option<&str>,
    ) -> Result<(ContentRecord, RevisionRecord), CmsError> {
        if title.trim().is_empty() {
            return Err(CmsError::BadRequest("title must not be empty".to_string()));
        }

        let conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await?;

        let existing = match require_author_id {
            Some(owner_id) => {
                let mut rows = tx
                    .query(
                        "SELECT id, kind, slug, author_id, status, published_revision_id,
                                version, created_at, updated_at
                         FROM contents
                         WHERE id = ?1 AND author_id = ?2",
                        params![content_id, owner_id],
                    )
                    .await?;
                rows.next().await?.map(row_to_content).transpose()?
            }
            None => {
                let mut rows = tx
                    .query(
                        "SELECT id, kind, slug, author_id, status, published_revision_id,
                                version, created_at, updated_at
                         FROM contents
                         WHERE id = ?1",
                        params![content_id],
                    )
                    .await?;
                rows.next().await?.map(row_to_content).transpose()?
            }
        };

        let mut content = match existing {
            Some(c) => c,
            None => {
                let _ = tx.rollback().await;
                return Err(CmsError::NotFound);
            }
        };

        if content.version != expected_version {
            let _ = tx.rollback().await;
            return Err(CmsError::VersionConflict {
                expected: expected_version,
                actual: content.version,
            });
        }

        let revision_id = generate_random_id("rev")?;
        let now = current_unix_secs();
        let new_version = content.version + 1;

        let affected = tx
            .execute(
                "UPDATE contents
                 SET version = ?1, updated_at = ?2
                 WHERE id = ?3 AND version = ?4",
                params![new_version, now, content_id, expected_version],
            )
            .await?;
        if affected == 0 {
            let _ = tx.rollback().await;
            return Err(CmsError::VersionConflict {
                expected: expected_version,
                actual: content.version,
            });
        }

        tx.execute(
            "INSERT INTO content_revisions (id, content_id, title, body_md, editor_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                revision_id.as_str(),
                content_id,
                title,
                body_md,
                editor_id,
                now
            ],
        )
        .await?;

        tx.commit().await?;

        content.version = new_version;
        content.updated_at = now;
        let revision = RevisionRecord {
            id: revision_id,
            content_id: content_id.to_string(),
            title: title.to_string(),
            body_md: body_md.to_string(),
            editor_id: editor_id.to_string(),
            created_at: now,
        };
        Ok((content, revision))
    }

    /// Publishes a specific revision (or the latest revision if `revision_id` is `None`).
    pub async fn publish_content(
        &self,
        content_id: &str,
        revision_id: Option<&str>,
    ) -> Result<(ContentRecord, RevisionRecord), CmsError> {
        let conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await?;

        let mut content_rows = tx
            .query(
                "SELECT id, kind, slug, author_id, status, published_revision_id,
                        version, created_at, updated_at
                 FROM contents WHERE id = ?1",
                params![content_id],
            )
            .await?;
        let mut content = match content_rows.next().await? {
            Some(row) => row_to_content(row)?,
            None => {
                let _ = tx.rollback().await;
                return Err(CmsError::NotFound);
            }
        };
        drop(content_rows);

        let revision = match revision_id {
            Some(rev_id) => {
                let mut rows = tx
                    .query(
                        "SELECT id, content_id, title, body_md, editor_id, created_at
                         FROM content_revisions
                         WHERE id = ?1 AND content_id = ?2",
                        params![rev_id, content_id],
                    )
                    .await?;
                match rows.next().await? {
                    Some(row) => row_to_revision(row)?,
                    None => {
                        let _ = tx.rollback().await;
                        return Err(CmsError::NotFound);
                    }
                }
            }
            None => {
                let mut rows = tx
                    .query(
                        "SELECT id, content_id, title, body_md, editor_id, created_at
                         FROM content_revisions
                         WHERE content_id = ?1
                         ORDER BY rowid DESC
                         LIMIT 1",
                        params![content_id],
                    )
                    .await?;
                match rows.next().await? {
                    Some(row) => row_to_revision(row)?,
                    None => {
                        let _ = tx.rollback().await;
                        return Err(CmsError::NotFound);
                    }
                }
            }
        };

        let now = current_unix_secs();
        let new_version = content.version + 1;

        tx.execute(
            "UPDATE contents
             SET status = 'published', published_revision_id = ?1, version = ?2, updated_at = ?3
             WHERE id = ?4",
            params![revision.id.as_str(), new_version, now, content_id],
        )
        .await?;

        tx.commit().await?;

        content.status = ContentStatus::Published;
        content.published_revision_id = Some(revision.id.clone());
        content.version = new_version;
        content.updated_at = now;
        Ok((content, revision))
    }

    /// Renames a content item's slug and records the previous slug in `slug_redirects`
    /// so external links receive `301 Moved Permanently`.
    pub async fn rename_slug(
        &self,
        content_id: &str,
        new_slug: &str,
    ) -> Result<ContentRecord, CmsError> {
        Self::validate_slug(new_slug)?;
        let conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await?;

        let mut rows = tx
            .query(
                "SELECT id, kind, slug, author_id, status, published_revision_id,
                        version, created_at, updated_at
                 FROM contents WHERE id = ?1",
                params![content_id],
            )
            .await?;
        let mut content = match rows.next().await? {
            Some(row) => row_to_content(row)?,
            None => {
                let _ = tx.rollback().await;
                return Err(CmsError::NotFound);
            }
        };
        drop(rows);

        if content.slug == new_slug {
            tx.commit().await?;
            return Ok(content);
        }

        let old_slug = content.slug.clone();
        let now = current_unix_secs();
        let new_version = content.version + 1;

        if let Err(err) = tx
            .execute(
                "UPDATE contents SET slug = ?1, version = ?2, updated_at = ?3 WHERE id = ?4",
                params![new_slug, new_version, now, content_id],
            )
            .await
        {
            let _ = tx.rollback().await;
            return Err(map_unique_error(err, "slug already exists"));
        }

        // Remove any stale redirect that pointed away from `new_slug` to avoid redirect loops.
        tx.execute(
            "DELETE FROM slug_redirects WHERE old_slug = ?1",
            params![new_slug],
        )
        .await?;

        tx.execute(
            "INSERT OR REPLACE INTO slug_redirects (old_slug, content_id, created_at)
             VALUES (?1, ?2, ?3)",
            params![old_slug.as_str(), content_id, now],
        )
        .await?;

        tx.commit().await?;

        content.slug = new_slug.to_string();
        content.version = new_version;
        content.updated_at = now;
        Ok(content)
    }

    /// Fetches a content item by ID (admin/internal use).
    pub async fn get_content_by_id(
        &self,
        content_id: &str,
    ) -> Result<Option<ContentRecord>, CmsError> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, kind, slug, author_id, status, published_revision_id,
                        version, created_at, updated_at
                 FROM contents WHERE id = ?1",
                params![content_id],
            )
            .await?;
        rows.next().await?.map(row_to_content).transpose()
    }

    /// Lists all append-only revisions for a content item in chronological order.
    pub async fn list_revisions(&self, content_id: &str) -> Result<Vec<RevisionRecord>, CmsError> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, content_id, title, body_md, editor_id, created_at
                 FROM content_revisions
                 WHERE content_id = ?1
                 ORDER BY rowid ASC",
                params![content_id],
            )
            .await?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await? {
            out.push(row_to_revision(row)?);
        }
        Ok(out)
    }

    /// Returns the latest revision for a content item.
    pub async fn get_latest_revision(
        &self,
        content_id: &str,
    ) -> Result<Option<RevisionRecord>, CmsError> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, content_id, title, body_md, editor_id, created_at
                 FROM content_revisions
                 WHERE content_id = ?1
                 ORDER BY rowid DESC
                 LIMIT 1",
                params![content_id],
            )
            .await?;
        rows.next().await?.map(row_to_revision).transpose()
    }

    /// Public lookup by slug: returns only `published` content or a `301` redirect;
    /// drafts and archived items return [`SlugLookup::NotFound`].
    pub async fn lookup_public_by_slug(&self, slug: &str) -> Result<SlugLookup, CmsError> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT c.id, c.kind, c.slug, c.author_id, c.status, c.published_revision_id,
                        c.version, c.created_at, c.updated_at,
                        r.id, r.content_id, r.title, r.body_md, r.editor_id, r.created_at
                 FROM contents c
                 INNER JOIN content_revisions r ON r.id = c.published_revision_id
                 WHERE c.slug = ?1 AND c.status = 'published'",
                params![slug],
            )
            .await?;

        if let Some(row) = rows.next().await? {
            let content = ContentRecord {
                id: row.get(0)?,
                kind: ContentKind::parse(&row.get::<String>(1)?)?,
                slug: row.get(2)?,
                author_id: row.get(3)?,
                status: ContentStatus::parse(&row.get::<String>(4)?)?,
                published_revision_id: row.get(5)?,
                version: row.get(6)?,
                created_at: row.get(7)?,
                updated_at: row.get(8)?,
            };
            let revision = RevisionRecord {
                id: row.get(9)?,
                content_id: row.get(10)?,
                title: row.get(11)?,
                body_md: row.get(12)?,
                editor_id: row.get(13)?,
                created_at: row.get(14)?,
            };
            return Ok(SlugLookup::Published {
                content: Box::new(content),
                revision: Box::new(revision),
            });
        }
        drop(rows);

        let mut redirect_rows = conn
            .query(
                "SELECT c.slug
                 FROM slug_redirects sr
                 INNER JOIN contents c ON c.id = sr.content_id
                 WHERE sr.old_slug = ?1 AND c.status = 'published'",
                params![slug],
            )
            .await?;
        if let Some(row) = redirect_rows.next().await? {
            return Ok(SlugLookup::Redirect {
                new_slug: row.get(0)?,
            });
        }

        Ok(SlugLookup::NotFound)
    }

    /// Lists published contents with their published revisions (never leaks drafts).
    pub async fn list_published_contents(
        &self,
        limit: i64,
    ) -> Result<Vec<(ContentRecord, RevisionRecord)>, CmsError> {
        let clamped_limit = limit.clamp(1, 100);
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT c.id, c.kind, c.slug, c.author_id, c.status, c.published_revision_id,
                        c.version, c.created_at, c.updated_at,
                        r.id, r.content_id, r.title, r.body_md, r.editor_id, r.created_at
                 FROM contents c
                 INNER JOIN content_revisions r ON r.id = c.published_revision_id
                 WHERE c.status = 'published'
                 ORDER BY c.updated_at DESC, c.id DESC
                 LIMIT ?1",
                params![clamped_limit],
            )
            .await?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await? {
            let content = ContentRecord {
                id: row.get(0)?,
                kind: ContentKind::parse(&row.get::<String>(1)?)?,
                slug: row.get(2)?,
                author_id: row.get(3)?,
                status: ContentStatus::parse(&row.get::<String>(4)?)?,
                published_revision_id: row.get(5)?,
                version: row.get(6)?,
                created_at: row.get(7)?,
                updated_at: row.get(8)?,
            };
            let revision = RevisionRecord {
                id: row.get(9)?,
                content_id: row.get(10)?,
                title: row.get(11)?,
                body_md: row.get(12)?,
                editor_id: row.get(13)?,
                created_at: row.get(14)?,
            };
            out.push((content, revision));
        }
        Ok(out)
    }

    /// Inserts a user account with an already-hashed Argon2id password.
    pub async fn insert_user(
        &self,
        username: &str,
        password_hash: &str,
        role: &str,
    ) -> Result<UserRecord, CmsError> {
        if username.trim().is_empty() {
            return Err(CmsError::BadRequest(
                "username must not be empty".to_string(),
            ));
        }
        let id = generate_random_id("usr")?;
        let now = current_unix_secs();
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id.as_str(), username, password_hash, role, now],
        )
        .await
        .map_err(|err| map_unique_error(err, "username already exists"))?;

        Ok(UserRecord {
            id,
            username: username.to_string(),
            password_hash: password_hash.to_string(),
            role: role.to_string(),
            created_at: now,
        })
    }

    /// Looks up a user by username using a parameterized query.
    pub async fn find_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<UserRecord>, CmsError> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, username, password_hash, role, created_at
                 FROM users WHERE username = ?1",
                params![username],
            )
            .await?;
        rows.next().await?.map(row_to_user).transpose()
    }

    /// Looks up a user by ID.
    pub async fn find_user_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, CmsError> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, username, password_hash, role, created_at
                 FROM users WHERE id = ?1",
                params![user_id],
            )
            .await?;
        rows.next().await?.map(row_to_user).transpose()
    }

    /// Inserts media asset metadata.
    pub async fn insert_media_asset(
        &self,
        owner_id: &str,
        storage_key: &str,
        original_filename: &str,
        mime_type: &str,
        size_bytes: i64,
        sha256_hex: &str,
    ) -> Result<MediaRecord, CmsError> {
        let id = generate_random_id("med")?;
        let now = current_unix_secs();
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT INTO media_assets (
                id, owner_id, storage_key, original_filename, mime_type,
                size_bytes, sha256_hex, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id.as_str(),
                owner_id,
                storage_key,
                original_filename,
                mime_type,
                size_bytes,
                sha256_hex,
                now
            ],
        )
        .await?;

        Ok(MediaRecord {
            id,
            owner_id: owner_id.to_string(),
            storage_key: storage_key.to_string(),
            original_filename: original_filename.to_string(),
            mime_type: mime_type.to_string(),
            size_bytes,
            sha256_hex: sha256_hex.to_string(),
            created_at: now,
        })
    }

    /// Looks up media asset metadata by ID.
    pub async fn get_media_by_id(&self, media_id: &str) -> Result<Option<MediaRecord>, CmsError> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, owner_id, storage_key, original_filename, mime_type,
                        size_bytes, sha256_hex, created_at
                 FROM media_assets WHERE id = ?1",
                params![media_id],
            )
            .await?;
        match rows.next().await? {
            Some(row) => Ok(Some(MediaRecord {
                id: row.get(0)?,
                owner_id: row.get(1)?,
                storage_key: row.get(2)?,
                original_filename: row.get(3)?,
                mime_type: row.get(4)?,
                size_bytes: row.get(5)?,
                sha256_hex: row.get(6)?,
                created_at: row.get(7)?,
            })),
            None => Ok(None),
        }
    }

    /// Appends a security-relevant event to `audit_logs` (never logs secrets or session tokens).
    pub async fn append_audit_log(
        &self,
        actor_id: &str,
        action: &str,
        target_id: &str,
        request_id: &str,
    ) -> Result<AuditLogRecord, CmsError> {
        let id = generate_random_id("aud")?;
        let now = current_unix_secs();
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT INTO audit_logs (id, actor_id, action, target_id, request_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id.as_str(), actor_id, action, target_id, request_id, now],
        )
        .await?;

        Ok(AuditLogRecord {
            id,
            actor_id: actor_id.to_string(),
            action: action.to_string(),
            target_id: target_id.to_string(),
            request_id: request_id.to_string(),
            created_at: now,
        })
    }

    /// Lists recent audit log entries in reverse chronological order.
    pub async fn list_audit_logs(&self, limit: i64) -> Result<Vec<AuditLogRecord>, CmsError> {
        let clamped_limit = limit.clamp(1, 200);
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, actor_id, action, target_id, request_id, created_at
                 FROM audit_logs
                 ORDER BY rowid DESC
                 LIMIT ?1",
                params![clamped_limit],
            )
            .await?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await? {
            out.push(AuditLogRecord {
                id: row.get(0)?,
                actor_id: row.get(1)?,
                action: row.get(2)?,
                target_id: row.get(3)?,
                request_id: row.get(4)?,
                created_at: row.get(5)?,
            });
        }
        Ok(out)
    }
}

fn row_to_content(row: libsql::Row) -> Result<ContentRecord, CmsError> {
    Ok(ContentRecord {
        id: row.get(0)?,
        kind: ContentKind::parse(&row.get::<String>(1)?)?,
        slug: row.get(2)?,
        author_id: row.get(3)?,
        status: ContentStatus::parse(&row.get::<String>(4)?)?,
        published_revision_id: row.get(5)?,
        version: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn row_to_revision(row: libsql::Row) -> Result<RevisionRecord, CmsError> {
    Ok(RevisionRecord {
        id: row.get(0)?,
        content_id: row.get(1)?,
        title: row.get(2)?,
        body_md: row.get(3)?,
        editor_id: row.get(4)?,
        created_at: row.get(5)?,
    })
}

fn row_to_user(row: libsql::Row) -> Result<UserRecord, CmsError> {
    Ok(UserRecord {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        role: row.get(3)?,
        created_at: row.get(4)?,
    })
}

fn map_unique_error(err: libsql::Error, conflict_msg: &str) -> CmsError {
    let text = err.to_string();
    if text.contains("UNIQUE constraint failed") {
        CmsError::Conflict(conflict_msg.to_string())
    } else {
        CmsError::Database(err)
    }
}

/// Generates a prefixed CSPRNG hex identifier (128 bits of entropy).
pub fn generate_random_id(prefix: &str) -> Result<String, CmsError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| CmsError::Internal(format!("OS CSPRNG unavailable: {err}")))?;
    let mut hex = String::with_capacity(prefix.len() + 1 + 32);
    hex.push_str(prefix);
    hex.push('_');
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Returns current Unix timestamp in seconds.
pub fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
