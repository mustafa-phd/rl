//! Content, revision, optimistic publish, and slug redirect queries for [`CmsStore`].

use std::borrow::Cow;

use libsql::{TransactionBehavior, params};

use crate::db::models::{
    ContentKind, ContentRecord, ContentStatus, RevisionRecord, Slug, row_to_content,
    row_to_revision,
};
use crate::db::{CmsStore, current_unix_secs, generate_random_id, map_unique_error};
use crate::error::CmsError;

impl CmsStore {
    /// Creates a new draft content item alongside its initial append-only revision.
    pub async fn create_draft(
        &self,
        kind: ContentKind,
        slug: &str,
        author_id: &str,
        title: &str,
        body_md: &str,
    ) -> Result<(ContentRecord, RevisionRecord), CmsError> {
        let validated_slug = Slug::try_new(slug)?;
        if title.trim().is_empty() {
            return Err(CmsError::BadRequest(Cow::Borrowed(
                "title must not be empty",
            )));
        }

        let content_id = generate_random_id("cnt")?;
        let revision_id = generate_random_id("rev")?;
        let now = current_unix_secs()?;

        let conn = self.lock_writer().await;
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
                    validated_slug.as_str(),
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
            slug: validated_slug,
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
            return Err(CmsError::BadRequest(Cow::Borrowed(
                "title must not be empty",
            )));
        }

        let conn = self.lock_writer().await;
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
        let now = match current_unix_secs() {
            Ok(ts) => ts,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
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

    /// Publishes a specific revision (or the latest revision if `revision_id` is `None`)
    /// with optimistic locking (`WHERE id = ?4 AND version = ?5`).
    pub async fn publish_content(
        &self,
        content_id: &str,
        revision_id: Option<&str>,
        expected_version: i64,
    ) -> Result<(ContentRecord, RevisionRecord), CmsError> {
        let conn = self.lock_writer().await;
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

        if content.version != expected_version {
            let _ = tx.rollback().await;
            return Err(CmsError::VersionConflict {
                expected: expected_version,
                actual: content.version,
            });
        }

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

        let now = match current_unix_secs() {
            Ok(ts) => ts,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        let new_version = content.version + 1;

        let affected = tx
            .execute(
                "UPDATE contents
                 SET status = 'published', published_revision_id = ?1, version = ?2, updated_at = ?3
                 WHERE id = ?4 AND version = ?5",
                params![
                    revision.id.as_str(),
                    new_version,
                    now,
                    content_id,
                    expected_version
                ],
            )
            .await?;
        if affected == 0 {
            let _ = tx.rollback().await;
            return Err(CmsError::VersionConflict {
                expected: expected_version,
                actual: content.version,
            });
        }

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
        let validated_new_slug = Slug::try_new(new_slug)?;
        let conn = self.lock_writer().await;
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

        if content.slug == validated_new_slug {
            tx.commit().await?;
            return Ok(content);
        }

        let old_slug = content.slug.as_str().to_string();
        let now = match current_unix_secs() {
            Ok(ts) => ts,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        let new_version = content.version + 1;

        if let Err(err) = tx
            .execute(
                "UPDATE contents SET slug = ?1, version = ?2, updated_at = ?3 WHERE id = ?4",
                params![validated_new_slug.as_str(), new_version, now, content_id],
            )
            .await
        {
            let _ = tx.rollback().await;
            return Err(map_unique_error(err, "slug already exists"));
        }

        tx.execute(
            "DELETE FROM slug_redirects WHERE old_slug = ?1",
            params![validated_new_slug.as_str()],
        )
        .await?;

        tx.execute(
            "INSERT OR REPLACE INTO slug_redirects (old_slug, content_id, created_at)
             VALUES (?1, ?2, ?3)",
            params![old_slug.as_str(), content_id, now],
        )
        .await?;

        tx.commit().await?;

        content.slug = validated_new_slug;
        content.version = new_version;
        content.updated_at = now;
        Ok(content)
    }
}
