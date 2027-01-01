//! Shared domain models re-exported from [`mini_cms_core::models`] plus reference `libsql::Row` mappers.

pub use mini_cms_core::models::{
    AuditLogRecord, ContentKind, ContentRecord, ContentRecordParts, ContentStatus, MediaRecord,
    PublicPostLookup, PublicPostView, QueryLimit, RevisionRecord, Slug, SlugLookup, UserAuthRecord,
    UserIdentity, validate_slug_str,
};

use crate::error::CmsError;

pub(super) fn row_to_content(row: libsql::Row) -> Result<ContentRecord, CmsError> {
    Ok(ContentRecord::from_parts(ContentRecordParts {
        id: row.get(0)?,
        kind: ContentKind::parse(&row.get::<String>(1)?)?,
        slug: Slug::try_new(row.get::<String>(2)?)?,
        author_id: row.get(3)?,
        status: ContentStatus::parse(&row.get::<String>(4)?)?,
        published_revision_id: row.get(5)?,
        version: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    }))
}

pub(super) fn row_to_revision(row: libsql::Row) -> Result<RevisionRecord, CmsError> {
    Ok(RevisionRecord {
        id: row.get(0)?,
        content_id: row.get(1)?,
        title: row.get(2)?,
        body_md: row.get(3)?,
        editor_id: row.get(4)?,
        created_at: row.get(5)?,
    })
}

pub(super) fn row_to_content_and_revision(
    row: libsql::Row,
) -> Result<(ContentRecord, RevisionRecord), CmsError> {
    let content = ContentRecord::from_parts(ContentRecordParts {
        id: row.get(0)?,
        kind: ContentKind::parse(&row.get::<String>(1)?)?,
        slug: Slug::try_new(row.get::<String>(2)?)?,
        author_id: row.get(3)?,
        status: ContentStatus::parse(&row.get::<String>(4)?)?,
        published_revision_id: row.get(5)?,
        version: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    });
    let revision = RevisionRecord {
        id: row.get(9)?,
        content_id: row.get(10)?,
        title: row.get(11)?,
        body_md: row.get(12)?,
        editor_id: row.get(13)?,
        created_at: row.get(14)?,
    };
    Ok((content, revision))
}
