use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE};
use axum::http::{Method, Request, StatusCode};
use mini_cms::auth::{Role, hash_password};
use mini_cms::db::{CmsStore, ContentKind, PublicPostLookup, Slug};
use mini_cms::hooks::HookRegistry;
use mini_cms::routes::{CreateContentRequest, RenameSlugRequest};
use mini_cms::security::CSRF_HEADER_NAME;
use mini_cms::{CmsAppState, build_router};
use tempfile::tempdir;
use tower::ServiceExt;

use super::{TEST_PW, read_body_string};

#[tokio::test]
async fn user_identity_and_login_credentials_are_strictly_split() {
    let store = CmsStore::open_in_memory().await.unwrap();
    let phc = hash_password(TEST_PW).unwrap();
    let created = store
        .insert_user("editor_split", &phc, Role::Editor.as_str())
        .await
        .unwrap();

    let identity = store
        .find_user_identity_by_id(created.id())
        .await
        .unwrap()
        .expect("identity must exist");
    assert_eq!(identity.id(), created.id());
    assert_eq!(identity.username(), "editor_split");
    assert_eq!(identity.role(), "editor");
    assert_eq!(identity.created_at(), created.created_at());

    let by_name = store
        .find_user_by_username("editor_split")
        .await
        .unwrap()
        .expect("identity lookup by username must exist");
    assert_eq!(by_name, identity);

    let auth_record = store
        .find_user_for_login("editor_split")
        .await
        .unwrap()
        .expect("login record must exist");
    assert_eq!(auth_record.identity(), &identity);
    assert_eq!(auth_record.password_hash(), phc);
    let auth_dbg = format!("{auth_record:?}");
    assert!(auth_dbg.contains("[REDACTED]"));
    assert!(!auth_dbg.contains(&phc));
}

#[tokio::test]
async fn narrow_public_read_projections_render_summaries_and_left_join_author() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let phc = hash_password(TEST_PW).unwrap();
    let author = store
        .insert_user("nadia", &phc, Role::Author.as_str())
        .await
        .unwrap();

    let (known_draft, _) = store
        .create_draft(
            ContentKind::Post,
            Slug::try_new("known-author-post").unwrap(),
            author.id(),
            "Known Author Title",
            "Body with **Markdown**",
        )
        .await
        .unwrap();
    let (known_pub, _) = store
        .publish_content(known_draft.id(), None, known_draft.version())
        .await
        .unwrap();

    // Publish a post whose author_id has no row in `users` to verify LEFT JOIN "unknown" fallback.
    let (orphan_draft, _) = store
        .create_draft(
            ContentKind::Post,
            Slug::try_new("orphan-author-post").unwrap(),
            "usr_deleted_author",
            "Orphan Author Title",
            "Orphan body",
        )
        .await
        .unwrap();
    store
        .publish_content(orphan_draft.id(), None, orphan_draft.version())
        .await
        .unwrap();

    // Draft must never appear in narrow published summaries or public post lookups.
    store
        .create_draft(
            ContentKind::Post,
            Slug::try_new("unpublished-draft").unwrap(),
            author.id(),
            "Secret Draft",
            "Draft body",
        )
        .await
        .unwrap();

    let summaries = store.list_published_post_summaries(50).await.unwrap();
    assert_eq!(summaries.len(), 2);
    assert!(
        summaries
            .iter()
            .any(|s| s.slug == "known-author-post" && s.title == "Known Author Title")
    );
    assert!(
        summaries
            .iter()
            .any(|s| s.slug == "orphan-author-post" && s.title == "Orphan Author Title")
    );
    assert!(summaries.iter().all(|s| s.slug != "unpublished-draft"));

    match store
        .lookup_public_post_view_by_slug("known-author-post")
        .await
        .unwrap()
    {
        PublicPostLookup::Published(view) => {
            assert_eq!(view.content_id(), known_pub.id());
            assert_eq!(view.slug(), "known-author-post");
            assert_eq!(view.title(), "Known Author Title");
            assert_eq!(view.author_username(), "nadia");
            assert_eq!(view.etag(), known_pub.etag());
        }
        other => panic!("expected Published view, got {other:?}"),
    }

    match store
        .lookup_public_post_view_by_slug("orphan-author-post")
        .await
        .unwrap()
    {
        PublicPostLookup::Published(view) => {
            assert_eq!(view.author_username(), "unknown");
        }
        other => panic!("expected Published view with unknown fallback, got {other:?}"),
    }

    assert_eq!(
        store
            .lookup_public_post_view_by_slug("unpublished-draft")
            .await
            .unwrap(),
        PublicPostLookup::NotFound
    );

    // Verify HTTP route renders the joined author username and preserves ETag & unknown fallback.
    let state = CmsAppState::try_new(Arc::clone(&store), dir.path(), HookRegistry::new()).unwrap();
    let app = build_router(state);

    let known_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/posts/known-author-post")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(known_resp.status(), StatusCode::OK);
    assert_eq!(
        known_resp.headers().get("etag").unwrap().to_str().unwrap(),
        known_pub.etag()
    );
    let known_html = read_body_string(known_resp.into_body()).await;
    assert!(known_html.contains("nadia"));

    let orphan_resp = app
        .oneshot(
            Request::builder()
                .uri("/posts/orphan-author-post")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(orphan_resp.status(), StatusCode::OK);
    let orphan_html = read_body_string(orphan_resp.into_body()).await;
    assert!(orphan_html.contains("unknown"));
}

#[tokio::test]
async fn json_boundary_rejects_invalid_slugs_with_400_bad_request() {
    assert!(
        serde_json::from_str::<CreateContentRequest>(
            r#"{"kind":"post","slug":"INVALID_SLUG","title":"T","body_md":"B"}"#
        )
        .is_err()
    );
    assert!(serde_json::from_str::<RenameSlugRequest>(r#"{"new_slug":"--bad--"}"#).is_err());

    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let phc = hash_password(TEST_PW).unwrap();
    let editor = store
        .insert_user("ed_slug", &phc, Role::Editor.as_str())
        .await
        .unwrap();
    let (draft, _) = store
        .create_draft(
            ContentKind::Post,
            Slug::try_new("valid-slug").unwrap(),
            editor.id(),
            "Valid Title",
            "Body",
        )
        .await
        .unwrap();

    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new()).unwrap();
    let app = build_router(state);

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"username":"ed_slug","password":"{TEST_PW}"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let cookie = login_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let login_body = read_body_string(login_resp.into_body()).await;
    let login_json: serde_json::Value = serde_json::from_str(&login_body).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap();

    let create_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, csrf)
                .body(Body::from(
                    r#"{"kind":"post","slug":"INVALID_SLUG","title":"T","body_md":"B"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_bad.status(), StatusCode::BAD_REQUEST);

    let rename_bad = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/api/v1/contents/{}/rename-slug", draft.id()))
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, csrf)
                .body(Body::from(r#"{"new_slug":"../escape"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rename_bad.status(), StatusCode::BAD_REQUEST);
}
