//! Read-only content, revision, publish-snapshot, and slug redirect queries for [`CmsStore`].

use libsql::{TransactionBehavior, params};

use crate::db::CmsStore;
use crate::db::models::{
    ContentRecord, PublicPostLookup, PublicPostView, RevisionRecord, Slug, SlugLookup,
    row_to_content, row_to_content_and_revision, row_to_revision,
};
use crate::error::CmsError;
use crate::templates::PostSummaryItem;

impl CmsStore {
    /// Atomically loads a content record and its latest revision inside a single read transaction
    /// so `on_before_publish` hooks inspect a consistent snapshot.
    pub async fn get_publish_snapshot(
        &self,
        content_id: &str,
    ) -> Result<Option<(ContentRecord, RevisionRecord)>, CmsError> {
        self.with_reader(async |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .await?;

            let mut content_rows = tx
                .query(
                    "SELECT id, kind, slug, author_id, status, published_revision_id,
                            version, created_at, updated_at
                     FROM contents WHERE id = ?1",
                    params![content_id],
                )
                .await?;
            let content = match content_rows.next().await? {
                Some(row) => row_to_content(row)?,
                None => {
                    let _ = tx.rollback().await;
                    return Ok(None);
                }
            };
            drop(content_rows);

            let mut rev_rows = tx
                .query(
                    "SELECT id, content_id, title, body_md, editor_id, created_at
                     FROM content_revisions
                     WHERE content_id = ?1
                     ORDER BY rowid DESC
                     LIMIT 1",
                    params![content_id],
                )
                .await?;
            let revision = match rev_rows.next().await? {
                Some(row) => row_to_revision(row)?,
                None => {
                    let _ = tx.rollback().await;
                    return Ok(None);
                }
            };
            drop(rev_rows);
            tx.commit().await?;
            Ok(Some((content, revision)))
        })
        .await
    }

    /// Fetches a content item by ID (admin/internal use).
    pub async fn get_content_by_id(
        &self,
        content_id: &str,
    ) -> Result<Option<ContentRecord>, CmsError> {
        self.with_reader(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT id, kind, slug, author_id, status, published_revision_id,
                            version, created_at, updated_at
                     FROM contents WHERE id = ?1",
                    params![content_id],
                )
                .await?;
            rows.next().await?.map(row_to_content).transpose()
        })
        .await
    }

    /// Lists all append-only revisions for a content item in chronological order.
    pub async fn list_revisions(&self, content_id: &str) -> Result<Vec<RevisionRecord>, CmsError> {
        self.with_reader(async |conn| {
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
        })
        .await
    }

    /// Returns the latest revision for a content item.
    pub async fn get_latest_revision(
        &self,
        content_id: &str,
    ) -> Result<Option<RevisionRecord>, CmsError> {
        self.with_reader(async |conn| {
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
        })
        .await
    }

    /// Public lookup by slug: returns only `published` content or a `301` redirect;
    /// drafts and archived items return [`SlugLookup::NotFound`].
    pub async fn lookup_public_by_slug(&self, slug: &str) -> Result<SlugLookup, CmsError> {
        self.with_reader(async |conn| {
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
                let (content, revision) = row_to_content_and_revision(row)?;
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
        })
        .await
    }

    /// Lists published contents with their published revisions (never leaks drafts).
    pub async fn list_published_contents(
        &self,
        limit: i64,
    ) -> Result<Vec<(ContentRecord, RevisionRecord)>, CmsError> {
        let clamped_limit = limit.clamp(1, 100);
        self.with_reader(async |conn| {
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
                out.push(row_to_content_and_revision(row)?);
            }
            Ok(out)
        })
        .await
    }

    /// Lists narrow `(slug, title)` summaries for published posts without transferring `r.body_md`.
    pub async fn list_published_post_summaries(
        &self,
        limit: i64,
    ) -> Result<Vec<PostSummaryItem>, CmsError> {
        let clamped_limit = limit.clamp(1, 100);
        self.with_reader(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT c.slug, r.title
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
                let slug = Slug::try_new(row.get::<String>(0)?)?.into_inner();
                let title = row.get::<String>(1)?;
                out.push(PostSummaryItem { slug, title });
            }
            Ok(out)
        })
        .await
    }

    /// Resolves a public HTML post view in a single `LEFT JOIN users` query returning
    /// `users.username` (`"unknown"` fallback when `NULL`) without ever loading `password_hash`.
    pub async fn lookup_public_post_view_by_slug(
        &self,
        slug: &str,
    ) -> Result<PublicPostLookup, CmsError> {
        self.with_reader(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT c.id, c.slug, c.version, r.title, r.body_md, u.username
                     FROM contents c
                     INNER JOIN content_revisions r ON r.id = c.published_revision_id
                     LEFT JOIN users u ON u.id = c.author_id
                     WHERE c.slug = ?1 AND c.status = 'published'",
                    params![slug],
                )
                .await?;

            if let Some(row) = rows.next().await? {
                let view = PublicPostView {
                    content_id: row.get(0)?,
                    slug: Slug::try_new(row.get::<String>(1)?)?,
                    version: row.get(2)?,
                    title: row.get(3)?,
                    body_md: row.get(4)?,
                    author_username: row
                        .get::<Option<String>>(5)?
                        .unwrap_or_else(|| "unknown".to_string()),
                };
                return Ok(PublicPostLookup::Published(Box::new(view)));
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
                return Ok(PublicPostLookup::Redirect {
                    new_slug: row.get(0)?,
                });
            }

            Ok(PublicPostLookup::NotFound)
        })
        .await
    }
}
