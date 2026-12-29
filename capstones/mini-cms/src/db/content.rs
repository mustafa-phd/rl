//! Content, revision, optimistic publish, and slug redirect stubs for [`CmsStore`] (Stage 1).

use crate::db::CmsStore;
use crate::db::models::{ContentKind, ContentRecord, PublicPostLookup, RevisionRecord, SlugLookup};
use crate::error::CmsError;
use crate::templates::PostSummaryItem;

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
        let _ = (kind, slug, author_id, title, body_md);
        todo!("Stage 1: validate slug/title and insert draft + initial revision transactionally")
    }

    /// Appends a new immutable revision using optimistic locking (`version = expected_version`).
    pub async fn append_revision(
        &self,
        content_id: &str,
        editor_id: &str,
        title: &str,
        body_md: &str,
        expected_version: i64,
        require_author_id: Option<&str>,
    ) -> Result<(ContentRecord, RevisionRecord), CmsError> {
        let _ = (
            content_id,
            editor_id,
            title,
            body_md,
            expected_version,
            require_author_id,
        );
        todo!("Stage 1: append immutable revision with optimistic version check and author scoping")
    }

    /// Atomically reads a content record and its latest revision on a single snapshot.
    pub async fn get_publish_snapshot(
        &self,
        content_id: &str,
    ) -> Result<Option<(ContentRecord, RevisionRecord)>, CmsError> {
        let _ = content_id;
        todo!("Stage 1: fetch content and latest revision atomically for publish hooks")
    }

    /// Publishes a content item pointing to `revision_id` (or latest if `None`) with optimistic `expected_version`.
    pub async fn publish_content(
        &self,
        content_id: &str,
        revision_id: Option<&str>,
        expected_version: i64,
    ) -> Result<(ContentRecord, RevisionRecord), CmsError> {
        let _ = (content_id, revision_id, expected_version);
        todo!("Stage 1: publish content with WHERE id = ? AND version = ? optimistic lock")
    }

    /// Renames a content item's slug and records a 301 redirect from the old slug.
    pub async fn rename_slug(
        &self,
        content_id: &str,
        new_slug: &str,
    ) -> Result<ContentRecord, CmsError> {
        let _ = (content_id, new_slug);
        todo!("Stage 1: validate new_slug, update contents.slug, and insert slug_redirects row")
    }

    /// Fetches a content record by ID.
    pub async fn get_content_by_id(
        &self,
        content_id: &str,
    ) -> Result<Option<ContentRecord>, CmsError> {
        let _ = content_id;
        todo!("Stage 1: select content row by id")
    }

    /// Lists all append-only revisions for a content item ordered oldest-first.
    pub async fn list_revisions(&self, content_id: &str) -> Result<Vec<RevisionRecord>, CmsError> {
        let _ = content_id;
        todo!("Stage 1: list revisions for content_id")
    }

    /// Fetches the most recent revision for a content item.
    pub async fn get_latest_revision(
        &self,
        content_id: &str,
    ) -> Result<Option<RevisionRecord>, CmsError> {
        let _ = content_id;
        todo!("Stage 1: select latest revision for content_id")
    }

    /// Resolves a public slug to either a published post, a 301 redirect, or not found.
    pub async fn lookup_public_by_slug(&self, slug: &str) -> Result<SlugLookup, CmsError> {
        let _ = slug;
        todo!("Stage 1: resolve published content or 301 slug redirect")
    }

    /// Lists published contents with their published revisions (never leaks drafts).
    pub async fn list_published_contents(
        &self,
        limit: i64,
    ) -> Result<Vec<(ContentRecord, RevisionRecord)>, CmsError> {
        let _ = limit;
        todo!("Stage 1: list published contents with limit clamped to 1..=100")
    }

    /// Lists narrow `(slug, title)` summaries for published posts without transferring `r.body_md`.
    pub async fn list_published_post_summaries(
        &self,
        limit: i64,
    ) -> Result<Vec<PostSummaryItem>, CmsError> {
        let _ = limit;
        todo!("Stage 1: select only c.slug and r.title for published posts into PostSummaryItem")
    }

    /// Resolves a public HTML post view in a single `LEFT JOIN users` query returning
    /// `users.username` (`"unknown"` fallback when `NULL`) without ever loading `password_hash`.
    pub async fn lookup_public_post_view_by_slug(
        &self,
        slug: &str,
    ) -> Result<PublicPostLookup, CmsError> {
        let _ = slug;
        todo!(
            "Stage 1: resolve published post + author username in one LEFT JOIN users query or 301 redirect"
        )
    }
}
