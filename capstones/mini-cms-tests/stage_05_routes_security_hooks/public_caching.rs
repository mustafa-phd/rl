use super::*;

fn extract_csp_nonce(csp_header: &str) -> &str {
    let after = csp_header
        .split("script-src 'nonce-")
        .nth(1)
        .expect("CSP header must contain script-src 'nonce-...'");
    after
        .split('\'')
        .next()
        .expect("CSP nonce directive must be single-quoted")
}

#[tokio::test]
async fn public_html_routes_set_no_store_with_distinct_nonces_while_json_and_media_cache() {
    let ctx = setup_app().await;
    let (alice_cookie, alice_login) = login(&ctx.app, "alice", TEST_PW).await;
    let (eddie_cookie, eddie_login) = login(&ctx.app, "eddie", TEST_PW).await;

    let (_, _, created) = create_post(
        &ctx.app,
        &alice_cookie,
        &alice_login.csrf_token,
        "csp-cache-post",
        None,
    )
    .await;
    let content_id = created["content"]["id"].as_str().unwrap();

    let pub_resp = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/api/v1/contents/{content_id}/publish"))
                .header(COOKIE, &eddie_cookie)
                .header(CSRF_HEADER_NAME, &eddie_login.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), StatusCode::OK);

    let upload_resp = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header("x-filename", "cache-test.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(minimal_png()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::CREATED);
    let media: Value =
        serde_json::from_str(&read_body_string(upload_resp.into_body()).await).unwrap();
    let media_id = media["id"].as_str().unwrap();

    // Both nonce-bearing public HTML routes must emit Cache-Control: no-store and
    // distinct 128-bit Base64url nonces matching both CSP header and <script nonce="...">.
    for html_path in ["/posts", "/posts/csp-cache-post"] {
        let mut nonces = Vec::with_capacity(2);
        for _ in 0..2 {
            let resp = ctx
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(html_path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers().get(CACHE_CONTROL).unwrap(),
                "no-store",
                "{html_path} must set Cache-Control: no-store to prevent CSP nonce caching"
            );
            let csp = resp
                .headers()
                .get(CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let nonce = extract_csp_nonce(&csp).to_string();
            assert_eq!(
                nonce.len(),
                22,
                "128-bit Base64url CSP nonce must be 22 characters"
            );
            let body = read_body_string(resp.into_body()).await;
            let expected_script = format!("<script nonce=\"{nonce}\">");
            assert!(
                body.contains(&expected_script),
                "{html_path} body must contain matching {expected_script}"
            );
            nonces.push(nonce);
        }
        assert_ne!(
            nonces[0], nonces[1],
            "{html_path} must emit distinct CSP nonces on consecutive requests"
        );
    }

    // Public JSON routes retain Cache-Control: public, max-age=60.
    for json_path in ["/api/v1/contents", "/api/v1/contents/csp-cache-post"] {
        let resp = ctx
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(json_path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            "public, max-age=60",
            "{json_path} must retain public, max-age=60"
        );
    }

    // Media serving retains Cache-Control: public, max-age=31536000, immutable.
    let media_resp = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/media/{media_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(media_resp.status(), StatusCode::OK);
    assert_eq!(
        media_resp.headers().get(CACHE_CONTROL).unwrap(),
        "public, max-age=31536000, immutable"
    );
}
