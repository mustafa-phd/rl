#![cfg(test)]
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    body::Body,
    extract::FromRequestParts as _,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt as _;
use level_05_web_db::{
    auth::{Audience, Hs256Key, JwtClaims, RevocationList, sign_jwt_hs256},
    libsql_store::LibsqlStore,
    web::{AppState, AuthenticatedUser, DEFAULT_AUTH_NOW_UNIX, MeResponse, build_router},
};
use tower::ServiceExt as _;

#[tokio::test]
async fn public_app_state_new_uses_system_clock_with_health_and_me() {
    let signing_key = Hs256Key::new([0x3C; 32]);
    let state = Arc::new(AppState::new(
        LibsqlStore::open_in_memory().await.unwrap(),
        Hs256Key::new([0x3C; 32]),
        "https://issuer.public.test",
        "public-api",
        RevocationList::try_new().unwrap(),
    ));
    let app = build_router(Arc::clone(&state));

    // التحقق من عمل مسار /health عبر الواجهة العامة.
    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_bytes = health_resp.into_body().collect().await.unwrap().to_bytes();
    let health_body: serde_json::Value = serde_json::from_slice(&health_bytes).unwrap();
    assert_eq!(health_body, serde_json::json!({ "status": "ok" }));

    // التحقق من قراءة ساعة النظام الحقيقية وعدم تأثرها بـ set_now_unix.
    let system_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let observed_now = state.now_unix();
    assert!(observed_now >= system_now.saturating_sub(5));
    state.set_now_unix(1);
    assert!(state.now_unix() >= observed_now);

    // رمز JWT صالح نسبةً لساعة النظام الحقيقية -> 200 OK.
    let valid_claims = JwtClaims {
        sub: "external-user-1".to_string(),
        iss: state.auth_issuer().to_string(),
        aud: Audience::Single(state.auth_audience().to_string()),
        jti: Some("jti-public-valid".to_string()),
        iat: Some(observed_now.saturating_sub(30)),
        exp: observed_now.saturating_add(300),
        nbf: Some(observed_now.saturating_sub(30)),
    };
    let valid_token = sign_jwt_hs256(&signing_key, &valid_claims).unwrap();

    let me_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", valid_token.as_str()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_ok.status(), StatusCode::OK);
    let me_bytes = me_ok.into_body().collect().await.unwrap().to_bytes();
    let me_body: MeResponse = serde_json::from_slice(&me_bytes).unwrap();
    assert_eq!(
        me_body,
        MeResponse {
            sub: "external-user-1".to_string(),
            iss: "https://issuer.public.test".to_string(),
            aud: "public-api".to_string(),
            jti: "jti-public-valid".to_string(),
        }
    );

    // رمز JWT منتهي الصلاحية نسبةً لساعة النظام الحقيقية -> 401 Unauthorized.
    let expired_claims = JwtClaims {
        jti: Some("jti-public-expired".to_string()),
        iat: Some(observed_now.saturating_sub(600)),
        exp: observed_now.saturating_sub(10),
        nbf: Some(observed_now.saturating_sub(600)),
        ..valid_claims
    };
    let expired_token = sign_jwt_hs256(&signing_key, &expired_claims).unwrap();

    let me_expired = app
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", expired_token.as_str()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_expired.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn public_app_state_with_fixed_clock_enforces_deterministic_jwt_expiry() {
    let signing_key = Hs256Key::new([0x4D; 32]);
    let state = Arc::new(AppState::with_fixed_clock(
        LibsqlStore::open_in_memory().await.unwrap(),
        Hs256Key::new([0x4D; 32]),
        "https://issuer.fixed.test",
        "fixed-api",
        RevocationList::try_new().unwrap(),
        DEFAULT_AUTH_NOW_UNIX,
    ));
    let app = build_router(Arc::clone(&state));

    // التحقق من عمل /health مع الساعة الثابتة.
    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    let claims = JwtClaims {
        sub: "fixed-user-7".to_string(),
        iss: state.auth_issuer().to_string(),
        aud: Audience::Single(state.auth_audience().to_string()),
        jti: Some("jti-fixed-1".to_string()),
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 20),
        exp: DEFAULT_AUTH_NOW_UNIX + 120,
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 20),
    };
    let token = sign_jwt_hs256(&signing_key, &claims).unwrap();

    // مقبول قبل انتهاء الصلاحية -> 200 OK.
    let valid_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(valid_resp.status(), StatusCode::OK);
    let me_bytes = valid_resp.into_body().collect().await.unwrap().to_bytes();
    let me_body: MeResponse = serde_json::from_slice(&me_bytes).unwrap();
    assert_eq!(
        me_body,
        MeResponse {
            sub: "fixed-user-7".to_string(),
            iss: "https://issuer.fixed.test".to_string(),
            aud: "fixed-api".to_string(),
            jti: "jti-fixed-1".to_string(),
        }
    );

    // تقديم الساعة الحتمية إلى حدّ الانتهاء الدقيق (now == exp) -> 401 Unauthorized.
    state.set_now_unix(claims.exp);
    assert_eq!(state.now_unix(), claims.exp);

    let expired_resp = app
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authenticated_user_exposes_claims_and_into_claims_after_from_request_parts() {
    let signing_key = Hs256Key::new([0x6E; 32]);
    let state = Arc::new(AppState::with_fixed_clock(
        LibsqlStore::open_in_memory().await.unwrap(),
        Hs256Key::new([0x6E; 32]),
        "https://issuer.extractor.test",
        "extractor-api",
        RevocationList::try_new().unwrap(),
        DEFAULT_AUTH_NOW_UNIX,
    ));

    let expected_claims = JwtClaims {
        sub: "extractor-user-42".to_string(),
        iss: state.auth_issuer().to_string(),
        aud: Audience::Single(state.auth_audience().to_string()),
        jti: Some("jti-extractor-42".to_string()),
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 10),
        exp: DEFAULT_AUTH_NOW_UNIX + 300,
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 10),
    };
    let token = sign_jwt_hs256(&signing_key, &expected_claims).unwrap();

    let (mut parts, _body) = Request::builder()
        .uri("/me")
        .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
        .body(())
        .unwrap()
        .into_parts();

    let user = AuthenticatedUser::from_request_parts(&mut parts, &state)
        .await
        .expect("يجب أن ينجح مستخرج AuthenticatedUser لرمز Bearer صالح");

    assert_eq!(user.claims(), &expected_claims);
    assert_eq!(user.into_claims(), expected_claims);
}

#[tokio::test]
async fn public_post_items_enforces_bearer_auth_and_persists_verified_subject() {
    let signing_key = Hs256Key::new([0x7F; 32]);
    let state = Arc::new(AppState::with_fixed_clock(
        LibsqlStore::open_in_memory().await.unwrap(),
        Hs256Key::new([0x7F; 32]),
        "https://issuer.items.test",
        "items-api",
        RevocationList::try_new().unwrap(),
        DEFAULT_AUTH_NOW_UNIX,
    ));
    let app = build_router(Arc::clone(&state));

    // 1. غياب رمز المصادقة -> 401 Unauthorized
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/items")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"doc-1"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. رمز غير صالح -> 401 Unauthorized
    let bad_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/items")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer invalid.jwt.token")
                .body(Body::from(r#"{"name":"doc-1"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

    let claims = JwtClaims {
        sub: "verified-principal-9".to_string(),
        iss: state.auth_issuer().to_string(),
        aud: Audience::Single(state.auth_audience().to_string()),
        jti: Some("jti-items-public-1".to_string()),
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 10),
        exp: DEFAULT_AUTH_NOW_UNIX + 300,
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 10),
    };
    let token = sign_jwt_hs256(&signing_key, &claims).unwrap();

    // 3. محاولة تمرير حقل role من العميل -> 422 Unprocessable Entity
    let forged_role = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/items")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .body(Body::from(r#"{"name":"doc-1","role":"superadmin"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forged_role.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 4. طلب موثَّق سليم -> 201 Created مع حفظ الهوية الموثَّقة من ادعاءات الرمز فقط
    let created_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/items")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .body(Body::from(r#"{"name":"doc-1"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created_resp.status(), StatusCode::CREATED);
    let created_bytes = created_resp.into_body().collect().await.unwrap().to_bytes();
    let created: level_05_web_db::libsql_store::Item =
        serde_json::from_slice(&created_bytes).unwrap();
    assert_eq!(created.name, "doc-1");
    assert_eq!(created.role, "verified-principal-9");
    assert_eq!(state.db().count_items().await.unwrap(), 1);
    assert_eq!(
        state
            .revocations()
            .is_revoked_at("jti-items-public-1", DEFAULT_AUTH_NOW_UNIX),
        Ok(false)
    );
}
