#![forbid(unsafe_code)]
#![cfg(test)]

//! Stage 1 Tests: `libsql` async store, idempotent SQL migrations, WAL reader pool,
//! append-only revisions, optimistic locking (`version` / `ETag`), `slug_redirects`,
//! and SQL injection resistance.

use std::sync::Arc;

use mini_cms::db::{CmsStore, ContentKind, ContentStatus, QueryLimit, Slug, SlugLookup};
use mini_cms::error::CmsError;
use tempfile::tempdir;

#[tokio::test]
async fn migrations_are_idempotent_and_enable_foreign_keys() {
    let store = CmsStore::open_in_memory().await.unwrap();
    assert!(store.foreign_keys_enabled().await.unwrap());
    assert_eq!(store.applied_migrations().await.unwrap(), vec![1, 2]);

    let newly_applied = store.run_migrations().await.unwrap();
    assert!(newly_applied.is_empty());
    assert_eq!(store.applied_migrations().await.unwrap(), vec![1, 2]);
}

#[tokio::test]
async fn on_disk_wal_store_persists_migrations_and_serves_concurrent_reads() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("mini_cms.db");

    let content_id = {
        let store = CmsStore::open_file(&db_path).await.unwrap();
        assert!(store.reader_pool_size() >= 2);
        let (content, _rev) = store
            .create_draft(
                ContentKind::Post,
                Slug::try_new("persistent-post").unwrap(),
                "author-1",
                "Persistent Title",
                "Body",
            )
            .await
            .unwrap();
        store
            .publish_content(content.id(), None, content.version())
            .await
            .unwrap();
        content.id().to_string()
    };

    let reopened = Arc::new(CmsStore::open_file(&db_path).await.unwrap());
    let fetched = reopened
        .get_content_by_id(&content_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.slug(), "persistent-post");
    assert_eq!(fetched.version(), 2);

    // Concurrent reads fan out across the bounded WAL reader pool.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let s = Arc::clone(&reopened);
        handles.push(tokio::spawn(async move {
            let lookup = s.lookup_public_by_slug("persistent-post").await.unwrap();
            assert!(matches!(lookup, SlugLookup::Published { .. }));
            let list = s.list_published_contents(10).await.unwrap();
            assert_eq!(list.len(), 1);
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
}

#[tokio::test]
async fn wal_reader_pool_handles_parallel_reads_and_writes_without_stalling() {
    use std::time::Duration;

    use mini_cms::db::DEFAULT_WAL_READER_POOL_SIZE;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("mini_cms_wal_pool.db");
    let store = Arc::new(CmsStore::open_file(&db_path).await.unwrap());
    assert_eq!(store.reader_pool_size(), DEFAULT_WAL_READER_POOL_SIZE);

    let (post, _) = store
        .create_draft(
            ContentKind::Post,
            Slug::try_new("wal-concurrent-post").unwrap(),
            "author-1",
            "WAL Concurrency",
            "Initial body",
        )
        .await
        .unwrap();
    store
        .publish_content(post.id(), None, post.version())
        .await
        .unwrap();

    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    let mut handles = Vec::with_capacity(16);
    for idx in 0..16 {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let post_id = post.id().to_string();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            if idx % 4 == 0 {
                let slug = format!("wal-writer-post-{idx}");
                let (draft, _) = store
                    .create_draft(
                        ContentKind::Post,
                        Slug::try_new(&slug).unwrap(),
                        "author-1",
                        "Writer",
                        "Body",
                    )
                    .await
                    .unwrap();
                assert_eq!(draft.slug(), slug);
            } else {
                for _ in 0..8 {
                    store.ping().await.unwrap();
                    let lookup = store
                        .lookup_public_by_slug("wal-concurrent-post")
                        .await
                        .unwrap();
                    assert!(matches!(lookup, SlugLookup::Published { .. }));
                    let snap = store.get_publish_snapshot(&post_id).await.unwrap();
                    assert!(snap.is_some());
                }
            }
        }));
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        for handle in handles {
            handle.await.unwrap();
        }
    })
    .await
    .expect("WAL reader pool concurrent reads and writes must not stall");
    assert_eq!(store.reader_pool_size(), DEFAULT_WAL_READER_POOL_SIZE);
}

#[tokio::test]
async fn append_only_revisions_optimistic_locking_and_rollback() {
    let store = CmsStore::open_in_memory().await.unwrap();
    let (draft, rev1) = store
        .create_draft(
            ContentKind::Post,
            Slug::try_new("rust-2024-cms").unwrap(),
            "author-1",
            "First Draft",
            "# Hello",
        )
        .await
        .unwrap();
    assert_eq!(draft.status(), ContentStatus::Draft);
    assert_eq!(draft.version(), 1);
    assert_eq!(draft.etag(), format!("\"cms-{}-v1\"", draft.id()));

    assert_eq!(
        store.lookup_public_by_slug("rust-2024-cms").await.unwrap(),
        SlugLookup::NotFound
    );

    let (updated, rev2) = store
        .append_revision(draft.id(), "author-1", "Second Draft", "# Updated", 1, None)
        .await
        .unwrap();
    assert_eq!(updated.version(), 2);

    let conflict = store
        .append_revision(
            draft.id(),
            "author-2",
            "Stale Write",
            "Lost update",
            1,
            None,
        )
        .await;
    assert!(matches!(
        conflict,
        Err(CmsError::VersionConflict {
            expected: 1,
            actual: 2
        })
    ));

    let revisions = store
        .list_revisions(draft.id(), QueryLimit::try_new(200).unwrap(), None)
        .await
        .unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].id, rev1.id);
    assert_eq!(revisions[1].id, rev2.id);

    // Stale expected_version on publish_content must fail with VersionConflict.
    let stale_pub = store.publish_content(draft.id(), Some(&rev2.id), 1).await;
    assert!(matches!(
        stale_pub,
        Err(CmsError::VersionConflict {
            expected: 1,
            actual: 2
        })
    ));

    let (pub2, _) = store
        .publish_content(draft.id(), Some(&rev2.id), 2)
        .await
        .unwrap();
    assert_eq!(pub2.published_revision_id(), Some(rev2.id.as_str()));
    assert_eq!(pub2.version(), 3);

    let (rolled_back, _) = store
        .publish_content(draft.id(), Some(&rev1.id), pub2.version())
        .await
        .unwrap();
    assert_eq!(rolled_back.published_revision_id(), Some(rev1.id.as_str()));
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
            Slug::try_new("old-guide").unwrap(),
            "author-1",
            "Guide",
            "Content",
        )
        .await
        .unwrap();
    store
        .publish_content(draft.id(), None, draft.version())
        .await
        .unwrap();

    let renamed = store
        .rename_slug(draft.id(), Slug::try_new("new-guide").unwrap())
        .await
        .unwrap();
    assert_eq!(renamed.slug(), "new-guide");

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

#[tokio::test]
async fn list_revisions_enforces_query_limit_and_keyset_pagination() {
    assert!(matches!(
        QueryLimit::<200>::try_new(0),
        Err(CmsError::BadRequest(_))
    ));
    assert!(matches!(
        QueryLimit::<200>::try_new(201),
        Err(CmsError::BadRequest(_))
    ));

    let store = CmsStore::open_in_memory().await.unwrap();
    let (draft, rev1) = store
        .create_draft(
            ContentKind::Post,
            Slug::try_new("paginated-revisions").unwrap(),
            "author-1",
            "Rev 1",
            "Body 1",
        )
        .await
        .unwrap();
    let (v2, rev2) = store
        .append_revision(draft.id(), "author-1", "Rev 2", "Body 2", 1, None)
        .await
        .unwrap();
    let (_v3, rev3) = store
        .append_revision(
            draft.id(),
            "author-1",
            "Rev 3",
            "Body 3",
            v2.version(),
            None,
        )
        .await
        .unwrap();

    let page_size = QueryLimit::<200>::try_new(2).unwrap();
    let page1 = store
        .list_revisions(draft.id(), page_size, None)
        .await
        .unwrap();
    assert_eq!(page1.len(), 2);
    assert_eq!(page1[0].id, rev1.id);
    assert_eq!(page1[1].id, rev2.id);

    let page2 = store
        .list_revisions(draft.id(), page_size, Some(2))
        .await
        .unwrap();
    assert_eq!(page2.len(), 1);
    assert_eq!(page2[0].id, rev3.id);

    let empty = store
        .list_revisions(draft.id(), page_size, Some(3))
        .await
        .unwrap();
    assert!(empty.is_empty());
}

#[test]
fn slug_newtype_rejects_invalid_slugs() {
    assert!(Slug::try_new("valid-slug-123").is_ok());
    for bad in [
        "",
        "-leading",
        "trailing-",
        "double--hyphen",
        "Upper",
        "a b",
    ] {
        assert!(
            matches!(Slug::try_new(bad), Err(CmsError::BadRequest(_))),
            "expected BadRequest for slug '{bad}'"
        );
    }
}
