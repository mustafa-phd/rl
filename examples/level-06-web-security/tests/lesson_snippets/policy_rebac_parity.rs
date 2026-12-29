use super::*;
use axum::routing::delete;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

fn sign_ops_token(key: &[u8; 32], user_id: u64, role: &str) -> String {
    let payload = format!("{user_id}:{role}");
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("valid HMAC key");
    mac.update(l62b_delete_deployment_safe::TOKEN_DOMAIN);
    mac.update(payload.as_bytes());
    let tag = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(64);
    for byte in tag {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("{payload}:{hex}")
}

#[tokio::test]
async fn lesson_6_2b_delete_deployment_safe_verifies_principal_and_enforces_bfla() {
    let signing_key = *b"test-ops-hmac-signing-key-32byte";
    let state = Arc::new(l62b_delete_deployment_safe::AuthState { signing_key });
    let app = Router::new()
        .route(
            "/api/admin/deployments/{id}",
            delete(l62b_delete_deployment_safe::delete_deployment_safe),
        )
        .with_state(state);

    // Raw x-role header without cryptographic Bearer token must be rejected with 401.
    let raw_header_req = Request::builder()
        .method("DELETE")
        .uri("/api/admin/deployments/42")
        .header("x-role", "release-admin")
        .body(Body::empty())
        .unwrap();
    let raw_resp = app.clone().oneshot(raw_header_req).await.unwrap();
    assert_eq!(raw_resp.status(), StatusCode::UNAUTHORIZED);

    // Forged Bearer token must be rejected with 401.
    let forged_req = Request::builder()
        .method("DELETE")
        .uri("/api/admin/deployments/42")
        .header(
            header::AUTHORIZATION,
            format!("Bearer 7:release-admin:{}", "00".repeat(32)),
        )
        .body(Body::empty())
        .unwrap();
    let forged_resp = app.clone().oneshot(forged_req).await.unwrap();
    assert_eq!(forged_resp.status(), StatusCode::UNAUTHORIZED);

    // Validly signed token with zero user_id must be rejected with 401 Unauthorized.
    let zero_uid_tok = sign_ops_token(&signing_key, 0, "release-admin");
    let zero_uid_req = Request::builder()
        .method("DELETE")
        .uri("/api/admin/deployments/42")
        .header(header::AUTHORIZATION, format!("Bearer {zero_uid_tok}"))
        .body(Body::empty())
        .unwrap();
    let zero_uid_resp = app.clone().oneshot(zero_uid_req).await.unwrap();
    assert_eq!(zero_uid_resp.status(), StatusCode::UNAUTHORIZED);

    // Validly signed analyst token must be denied with 403 Forbidden (BFLA closed).
    let analyst_tok = sign_ops_token(&signing_key, 11, "analyst");
    let analyst_req = Request::builder()
        .method("DELETE")
        .uri("/api/admin/deployments/42")
        .header(header::AUTHORIZATION, format!("Bearer {analyst_tok}"))
        .body(Body::empty())
        .unwrap();
    let analyst_resp = app.clone().oneshot(analyst_req).await.unwrap();
    assert_eq!(analyst_resp.status(), StatusCode::FORBIDDEN);

    // Validly signed release-admin token succeeds with 200 OK.
    let admin_tok = sign_ops_token(&signing_key, 99, "release-admin");
    let admin_req = Request::builder()
        .method("DELETE")
        .uri("/api/admin/deployments/42")
        .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
        .body(Body::empty())
        .unwrap();
    let admin_resp = app.oneshot(admin_req).await.unwrap();
    assert_eq!(admin_resp.status(), StatusCode::OK);
}

#[test]
fn lesson_6_2b_rebac_two_phase_and_typed_export_snippets_compile_and_pass() {
    let md = read_l06_lesson("02b-rbac-abac-rebac-and-policy-engines.md");

    let rebac_snippet = extract_l06_rust_block(&md, "fn can_view_object");
    compile_and_run_l06_std_snippet(
        "l62b_can_view_object",
        &rebac_snippet,
        r#"
        let group_cycle = [
            RelationTuple { subject: "user:a", relation: Relation::Member, object: "g:1" },
            RelationTuple { subject: "g:1", relation: Relation::Member, object: "g:2" },
            RelationTuple { subject: "g:2", relation: Relation::Member, object: "g:1" },
        ];
        assert_eq!(can_view_object(&group_cycle, "user:a", "doc:x", 2, 16), Ok(false));
        assert_eq!(
            can_view_object(&group_cycle, "user:a", "doc:x", 2, 1),
            Err(RebacError::NodeBudgetExceeded)
        );
        "#,
    );

    let export_snippet = extract_l06_rust_block(&md, "fn authorize_export");
    compile_and_run_l06_std_snippet("l62b_authorize_export", &export_snippet, "");
}
