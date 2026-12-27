#![forbid(unsafe_code)]

//! Stage 1 Tests: `libsql` async store, idempotent SQL migrations, append-only revisions,
//! optimistic locking (`version` / `ETag`), `slug_redirects`, and SQL injection resistance.

use mini_cms::db::{CmsStore, ContentKind, ContentStatus, SlugLookup};
use mini_cms::error::CmsError;
use tempfile::tempdir;

#[tokio::test]
async fn migrations_are_idempotent_and_enable_foreign_keys() {
    let store = CmsStore::open_in_memory().await.unwrap();
    assert!(store.foreign_keys_enabled().await.unwrap());
    assert_eq!(store.applied_migrations().await.unwrap(), vec![1, 2]);

    // Running migrations a second time must be a no-op.
    let newly_applied = store.run_migrations().await.unwrap();
    assert!(newly_applied.is_empty());
    assert_eq!(store.applied_migrations().await.unwrap(), vec![1, 2]);
}

#[tokio::test]
async fn on_disk_wal_store_persists_migrations_and_data() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("mini_cms.db");

    let content_id = {
        let store = CmsStore::open_file(&db_path).await.unwrap();
        let (content, _rev) = store
            .create_draft(
                ContentKind::Post,
                "persistent-post",
                "author-1",
                "Persistent Title",
                "Body",
            )
            .await
            .unwrap();
        content.id
    };

    let reopened = CmsStore::open_file(&db_path).await.unwrap();
    let fetched = reopened
        .get_content_by_id(&content_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.slug, "persistent-post");
    assert_eq!(fetched.version, 1);
}

#[tokio::test]
async fn append_only_revisions_optimistic_locking_and_rollback() {
    let store = CmsStore::open_in_memory().await.unwrap();
    let (draft, rev1) = store
        .create_draft(
            ContentKind::Post,
            "rust-2024-cms",
            "author-1",
            "First Draft",
            "# Hello",
        )
        .await
        .unwrap();
    assert_eq!(draft.status, ContentStatus::Draft);
    assert_eq!(draft.version, 1);
    assert_eq!(draft.etag(), format!("\"cms-{}-v1\"", draft.id));

    // Draft must not leak on public lookup before publication.
    assert_eq!(
        store.lookup_public_by_slug("rust-2024-cms").await.unwrap(),
        SlugLookup::NotFound
    );

    // Valid optimistic update with expected_version = 1 succeeds and bumps version to 2.
    let (updated, rev2) = store
        .append_revision(&draft.id, "author-1", "Second Draft", "# Updated", 1, None)
        .await
        .unwrap();
    assert_eq!(updated.version, 2);

    // Stale expected_version = 1 must fail with VersionConflict (no silent overwrite).
    let conflict = store
        .append_revision(&draft.id, "author-2", "Stale Write", "Lost update", 1, None)
        .await;
    assert!(matches!(
        conflict,
        Err(CmsError::VersionConflict {
            expected: 1,
            actual: 2
        })
    ));

    // Append-only history keeps both revisions intact for rollback.
    let revisions = store.list_revisions(&draft.id).await.unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].id, rev1.id);
    assert_eq!(revisions[1].id, rev2.id);

    // Publishing rev2 makes it publicly visible; rolling back to rev1 switches published revision.
    let (pub2, _) = store
        .publish_content(&draft.id, Some(&rev2.id))
        .await
        .unwrap();
    assert_eq!(
        pub2.published_revision_id.as_deref(),
        Some(rev2.id.as_str())
    );

    let (rolled_back, _) = store
        .publish_content(&draft.id, Some(&rev1.id))
        .await
        .unwrap();
    assert_eq!(
        rolled_back.published_revision_id.as_deref(),
        Some(rev1.id.as_str())
    );
    match store.lookup_public_by_slug("rust-2024-cms").await.unwrap() {
        SlugLookup::Published { revision, .. } => assert_eq!(revision.title, "First Draft"),
        other => panic!("expected Published after rollback, got {other:?}"),
    }
}

#[tokio::test]
async fn slug_rename_records_301_redirect_and_rejects_sql_injection() {
    let store = CmsStore::open_in_memory().await.unwrap();
    let (draft, _) = store
        .create_draft(
            ContentKind::Page,
            "old-guide",
            "author-1",
            "Guide",
            "Content",
        )
        .await
        .unwrap();
    store.publish_content(&draft.id, None).await.unwrap();

    let renamed = store.rename_slug(&draft.id, "new-guide").await.unwrap();
    assert_eq!(renamed.slug, "new-guide");

    assert_eq!(
        store.lookup_public_by_slug("old-guide").await.unwrap(),
        SlugLookup::Redirect {
            new_slug: "new-guide".to_string()
        }
    );
    assert!(matches!(
        store.lookup_public_by_slug("new-guide").await.unwrap(),
        SlugLookup::Published { .. }
    ));

    // Parameterized queries treat SQL injection payloads as literal strings.
    assert_eq!(
        store.lookup_public_by_slug("' OR '1'='1").await.unwrap(),
        SlugLookup::NotFound
    );
    assert!(
        store
            .find_user_by_username("admin' OR '1'='1")
            .await
            .unwrap()
            .is_none()
    );
}
