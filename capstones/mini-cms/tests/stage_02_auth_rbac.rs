#![forbid(unsafe_code)]

//! Stage 2 Tests: Argon2id password hashing, signed server-side sessions,
//! session rotation/revocation, RBAC + ABAC policy matrix, and IDOR/BOLA defense.

use mini_cms::auth::{
    Action, Role, SESSION_COOKIE_NAME, SessionManager, can_perform, hash_password, verify_password,
};
use mini_cms::db::{CmsStore, ContentKind};
use mini_cms::error::CmsError;

#[test]
fn argon2id_hashing_and_verification_rejects_short_and_wrong_passwords() {
    assert!(matches!(
        hash_password("short"),
        Err(CmsError::BadRequest(_))
    ));

    let pw = "Correct-Horse-Battery-Staple-2026!";
    let hash1 = hash_password(pw).unwrap();
    let hash2 = hash_password(pw).unwrap();

    assert!(hash1.starts_with("$argon2id$"));
    // Fresh CSPRNG salt ensures identical passwords produce distinct PHC hashes.
    assert_ne!(hash1, hash2);

    assert!(verify_password(pw, &hash1).unwrap());
    assert!(verify_password(pw, &hash2).unwrap());
    assert!(!verify_password("Wrong-Password-2026!", &hash1).unwrap());
}

#[tokio::test]
async fn signed_session_cookies_detect_tampering_rotate_and_revoke() {
    let sessions = SessionManager::try_new(3600).unwrap();
    let (sid1, cookie1) = sessions.create_session("user-42").await.unwrap();

    let set_cookie = sessions.format_set_cookie(&cookie1);
    assert!(set_cookie.starts_with(&format!("{SESSION_COOKIE_NAME}=")));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Lax"));

    let verified = sessions.verify_session_cookie(&cookie1).await.unwrap();
    assert_eq!(verified.user_id, "user-42");
    assert_eq!(verified.session_id, sid1);

    // Tampering with either the MAC or session_id must fail with Unauthorized.
    let tampered_mac = format!("{cookie1}A");
    assert!(matches!(
        sessions.verify_session_cookie(&tampered_mac).await,
        Err(CmsError::Unauthorized)
    ));
    let (_, mac_part) = cookie1.split_once('.').unwrap();
    let forged = format!("forged-session-id.{mac_part}");
    assert!(matches!(
        sessions.verify_session_cookie(&forged).await,
        Err(CmsError::Unauthorized)
    ));

    // Session rotation invalidates the previous session ID (Session Fixation defense).
    let (sid2, cookie2) = sessions
        .rotate_session(Some(&cookie1), "user-42")
        .await
        .unwrap();
    assert_ne!(sid1, sid2);
    assert!(matches!(
        sessions.verify_session_cookie(&cookie1).await,
        Err(CmsError::Unauthorized)
    ));
    assert_eq!(
        sessions
            .verify_session_cookie(&cookie2)
            .await
            .unwrap()
            .user_id,
        "user-42"
    );

    // Revocation immediately invalidates the session.
    sessions.revoke_session(&sid2).await;
    assert!(matches!(
        sessions.verify_session_cookie(&cookie2).await,
        Err(CmsError::Unauthorized)
    ));
}

#[test]
fn rbac_and_abac_policy_matrix_enforces_least_privilege() {
    // Viewer: read published only.
    assert!(can_perform("v1", Role::Viewer, Action::ReadPublished));
    assert!(!can_perform("v1", Role::Viewer, Action::CreatePost));
    assert!(!can_perform(
        "v1",
        Role::Viewer,
        Action::EditPost { author_id: "v1" }
    ));
    assert!(!can_perform("v1", Role::Viewer, Action::PublishPost));

    // Author: create/upload and edit/delete OWN posts only (ABAC).
    assert!(can_perform("a1", Role::Author, Action::CreatePost));
    assert!(can_perform("a1", Role::Author, Action::UploadMedia));
    assert!(can_perform(
        "a1",
        Role::Author,
        Action::EditPost { author_id: "a1" }
    ));
    assert!(!can_perform(
        "a1",
        Role::Author,
        Action::EditPost { author_id: "a2" }
    ));
    assert!(!can_perform("a1", Role::Author, Action::PublishPost));
    assert!(!can_perform("a1", Role::Author, Action::ManageUsers));

    // Editor: edit any + publish + manage taxonomy, but cannot manage users or read audit logs.
    assert!(can_perform(
        "e1",
        Role::Editor,
        Action::EditPost { author_id: "a1" }
    ));
    assert!(can_perform("e1", Role::Editor, Action::PublishPost));
    assert!(can_perform("e1", Role::Editor, Action::ManageTaxonomy));
    assert!(!can_perform("e1", Role::Editor, Action::ManageUsers));
    assert!(!can_perform("e1", Role::Editor, Action::ReadAuditLogs));

    // Admin: all capabilities.
    assert!(can_perform("adm", Role::Admin, Action::ManageUsers));
    assert!(can_perform("adm", Role::Admin, Action::ReadAuditLogs));
}

#[tokio::test]
async fn idor_author_scoped_update_returns_not_found_for_other_authors_draft() {
    let store = CmsStore::open_in_memory().await.unwrap();
    let (draft, _) = store
        .create_draft(
            ContentKind::Post,
            "alice-secret-draft",
            "author-alice",
            "Alice Draft",
            "Private notes",
        )
        .await
        .unwrap();

    // Author Bob attempts to edit Alice's draft -> SQL WHERE author_id = ?2 returns NotFound (404).
    let idor = store
        .append_revision(
            &draft.id,
            "author-bob",
            "Hijacked",
            "Malicious",
            1,
            Some("author-bob"),
        )
        .await;
    assert!(matches!(idor, Err(CmsError::NotFound)));

    // Author Alice editing her own draft succeeds.
    let (updated, _) = store
        .append_revision(
            &draft.id,
            "author-alice",
            "Alice Updated",
            "Still mine",
            1,
            Some("author-alice"),
        )
        .await
        .unwrap();
    assert_eq!(updated.version, 2);
}
