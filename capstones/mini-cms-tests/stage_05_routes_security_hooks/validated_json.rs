use super::*;

async fn assert_json_error_response(resp: axum::response::Response, expected_status: StatusCode) {
    assert_eq!(resp.status(), expected_status);
    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.starts_with("application/json"),
        "expected structured JSON error response, got Content-Type: {content_type:?}"
    );
    let body = read_body_string(resp.into_body()).await;
    let parsed: Value = serde_json::from_str(&body)
        .unwrap_or_else(|err| panic!("expected JSON CmsError body, got {body:?}: {err}"));
    assert!(
        parsed
            .get("error")
            .and_then(Value::as_str)
            .is_some_and(|msg| !msg.is_empty()),
        "expected non-empty JSON error message, got {parsed}"
    );
}

#[tokio::test]
async fn login_and_admin_update_return_structured_json_errors_for_invalid_payloads() {
    let ctx = setup_app().await;

    // POST /auth/login with malformed JSON syntax -> 400 structured CmsError JSON.
    let login_bad_syntax = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{invalid json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_json_error_response(login_bad_syntax, StatusCode::BAD_REQUEST).await;

    // POST /auth/login with wrong Content-Type -> 415 structured CmsError JSON.
    let login_wrong_ct = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(r#"{"username":"alice","password":"pw"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_json_error_response(login_wrong_ct, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;

    // POST /auth/login with unknown field -> 400 structured CmsError JSON.
    let login_unknown_field = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"username":"alice","password":"pw","extra":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_json_error_response(login_unknown_field, StatusCode::BAD_REQUEST).await;

    // Authenticate and create a post to exercise PUT /admin/api/v1/contents/{id}.
    let (alice_cookie, alice_login) = login(&ctx.app, "alice", TEST_PW).await;
    let (_, etag, created) = create_post(
        &ctx.app,
        &alice_cookie,
        &alice_login.csrf_token,
        "validated-json-update",
        None,
    )
    .await;
    let content_id = created["content"]["id"].as_str().unwrap();
    let etag = etag.unwrap();

    // PUT /admin/api/v1/contents/{id} with malformed JSON syntax -> 400 structured CmsError JSON.
    let update_bad_syntax = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/admin/api/v1/contents/{content_id}"))
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header(IF_MATCH, &etag)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{broken"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_json_error_response(update_bad_syntax, StatusCode::BAD_REQUEST).await;

    // PUT /admin/api/v1/contents/{id} with wrong Content-Type -> 415 structured CmsError JSON.
    let update_wrong_ct = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/admin/api/v1/contents/{content_id}"))
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header(IF_MATCH, &etag)
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(r#"{"title":"T","body_md":"B"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_json_error_response(update_wrong_ct, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;

    // PUT /admin/api/v1/contents/{id} with unknown field -> 400 structured CmsError JSON.
    let update_unknown_field = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/admin/api/v1/contents/{content_id}"))
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header(IF_MATCH, &etag)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"title":"T","body_md":"B","extra":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_json_error_response(update_unknown_field, StatusCode::BAD_REQUEST).await;
}
