#![forbid(unsafe_code)]
#![cfg(test)]

//! Stage 2 Tests: Argon2id password hashing, signed server-side sessions,
//! session rotation/revocation, RBAC + ABAC policy matrix, IDOR/BOLA defense,
//! and redacted `Debug` output for secret-bearing records.

use mini_cms::auth::{
    Action, Role, SESSION_COOKIE_NAME, SessionManager, can_perform, hash_password, verify_password,
};
use mini_cms::db::{CmsStore, ContentKind, Slug};
use mini_cms::error::CmsError;
use mini_cms::routes::{LoginRequest, LoginResponse};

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
    assert_ne!(hash1, hash2);

    assert!(verify_password(pw, &hash1).unwrap());
    assert!(verify_password(pw, &hash2).unwrap());
    assert!(!verify_password("Wrong-Password-2026!", &hash1).unwrap());
}

#[test]
fn signed_session_cookies_detect_tampering_rotate_and_revoke() {
    let sessions = SessionManager::try_new(3600).unwrap();
    let (sid1, cookie1) = sessions.create_session("user-42").unwrap();

    let set_cookie = sessions.format_set_cookie(cookie1.as_str()).unwrap();
    assert!(
        set_cookie
            .as_str()
            .starts_with(&format!("{SESSION_COOKIE_NAME}="))
    );
    assert!(set_cookie.as_str().contains("HttpOnly"));
    assert!(set_cookie.as_str().contains("Secure"));
    assert!(set_cookie.as_str().contains("SameSite=Lax"));
    let set_cookie_dbg = format!("{set_cookie:?}");
    assert!(set_cookie_dbg.contains("[REDACTED]"));
    assert!(!set_cookie_dbg.contains(cookie1.as_str()));

    for bad in [
        "",
        "tok\r\nSet-Cookie: evil=1",
        "tok\nX-Injected: 1",
        "tok\0null",
        "tok; Domain=evil.com",
        "tok with space",
        "tok\"quote",
        "tok\\backslash",
    ] {
        assert!(
            sessions.format_set_cookie(bad).is_err(),
            "format_set_cookie must reject injection payload {bad:?}"
        );
    }

    let verified = sessions.verify_session_cookie(cookie1.as_str()).unwrap();
    assert_eq!(verified.user_id(), "user-42");
    assert_eq!(verified.session_id(), sid1.as_str());

    let tampered_mac = format!("{}A", cookie1.as_str());
    assert!(matches!(
        sessions.verify_session_cookie(&tampered_mac),
        Err(CmsError::Unauthorized)
    ));
    let (_, mac_part) = cookie1.as_str().split_once('.').unwrap();
    let forged = format!("forged-session-id.{mac_part}");
    assert!(matches!(
        sessions.verify_session_cookie(&forged),
        Err(CmsError::Unauthorized)
    ));

    let (sid2, cookie2) = sessions
        .rotate_session(Some(cookie1.as_str()), "user-42")
        .unwrap();
    assert_ne!(sid1.as_str(), sid2.as_str());
    assert!(matches!(
        sessions.verify_session_cookie(cookie1.as_str()),
        Err(CmsError::Unauthorized)
    ));
    assert_eq!(
        sessions
            .verify_session_cookie(cookie2.as_str())
            .unwrap()
            .user_id(),
        "user-42"
    );

    sessions.revoke_session(sid2.as_str()).unwrap();
    assert!(matches!(
        sessions.verify_session_cookie(cookie2.as_str()),
        Err(CmsError::Unauthorized)
    ));
}

#[tokio::test]
async fn secret_records_redact_sensitive_fields_in_debug_output() {
    let store = CmsStore::open_in_memory().await.unwrap();
    let phc = hash_password("Top-Secret-Passphrase-999!").unwrap();
    let user = store
        .insert_user("debug_user", &phc, "author")
        .await
        .unwrap();
    let user_dbg = format!("{user:?}");
    assert!(user_dbg.contains("[REDACTED]"));
    assert!(!user_dbg.contains(&phc));

    let sessions = SessionManager::try_new(3600).unwrap();
    let (sid, cookie) = sessions.create_session(user.id()).unwrap();
    let record = sessions.verify_session_cookie(cookie.as_str()).unwrap();
    let rec_dbg = format!("{record:?}");
    assert!(rec_dbg.contains("[REDACTED]"));
    assert!(!rec_dbg.contains(sid.as_str()));

    let login_req = LoginRequest {
        username: "debug_user".to_string(),
        password: "SuperSecretPassword!".to_string(),
    };
    let req_dbg = format!("{login_req:?}");
    assert!(req_dbg.contains("[REDACTED]"));
    assert!(!req_dbg.contains("SuperSecretPassword!"));

    let login_resp = LoginResponse {
        user_id: user.id().to_string(),
        username: "debug_user".to_string(),
        role: "author".to_string(),
        csrf_token: "csrf-secret-token-xyz".to_string(),
    };
    let resp_dbg = format!("{login_resp:?}");
    assert!(resp_dbg.contains("[REDACTED]"));
    assert!(!resp_dbg.contains("csrf-secret-token-xyz"));
}

#[test]
fn rbac_and_abac_policy_matrix_enforces_least_privilege() {
    assert!(can_perform("v1", Role::Viewer, Action::ReadPublished));
    assert!(!can_perform("v1", Role::Viewer, Action::CreatePost));
    assert!(!can_perform(
        "v1",
        Role::Viewer,
        Action::EditPost { author_id: "v1" }
    ));
    assert!(!can_perform("v1", Role::Viewer, Action::PublishPost));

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

    assert!(can_perform(
        "e1",
        Role::Editor,
        Action::EditPost { author_id: "a1" }
    ));
    assert!(can_perform("e1", Role::Editor, Action::PublishPost));
    assert!(can_perform("e1", Role::Editor, Action::ManageTaxonomy));
    assert!(!can_perform("e1", Role::Editor, Action::ManageUsers));
    assert!(!can_perform("e1", Role::Editor, Action::ReadAuditLogs));

    assert!(can_perform("adm", Role::Admin, Action::ManageUsers));
    assert!(can_perform("adm", Role::Admin, Action::ReadAuditLogs));
}

#[tokio::test]
async fn idor_author_scoped_update_returns_not_found_for_other_authors_draft() {
    let store = CmsStore::open_in_memory().await.unwrap();
    let (draft, _) = store
        .create_draft(
            ContentKind::Post,
            Slug::try_new("alice-secret-draft").unwrap(),
            "author-alice",
            "Alice Draft",
            "Private notes",
        )
        .await
        .unwrap();

    let idor = store
        .append_revision(
            draft.id(),
            "author-bob",
            "Hijacked",
            "Malicious",
            1,
            Some("author-bob"),
        )
        .await;
    assert!(matches!(idor, Err(CmsError::NotFound)));

    let (updated, _) = store
        .append_revision(
            draft.id(),
            "author-alice",
            "Alice Updated",
            "Still mine",
            1,
            Some("author-alice"),
        )
        .await
        .unwrap();
    assert_eq!(updated.version(), 2);
}
