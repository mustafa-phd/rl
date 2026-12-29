use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use super::*;
use crate::auth::{
    Audience, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtClaims, JwtValidationPolicy,
    verify_jwt_hs256_with_revocation,
};
use crate::bearer_auth::{extract_bearer_token, system_time_to_unix_fail_closed};
use axum::body::Body;
use axum::http::{Request, header};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

fn get_req(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

fn get_with_auth(uri: &str, auth: impl AsRef<str>) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header(header::AUTHORIZATION, auth.as_ref())
        .body(Body::empty())
        .unwrap()
}

fn get_bearer(uri: &str, token: &str) -> Request<Body> {
    get_with_auth(uri, format!("Bearer {token}"))
}

fn post_json_req(uri: &str, body: impl Into<Body>) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.into())
        .unwrap()
}

fn post_json_with_auth(uri: &str, auth: impl AsRef<str>, body: impl Into<Body>) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, auth.as_ref())
        .body(body.into())
        .unwrap()
}

fn post_json_bearer(uri: &str, token: &str, body: impl Into<Body>) -> Request<Body> {
    post_json_with_auth(uri, format!("Bearer {token}"), body)
}

fn signed_bearer_for(state: &AppState, sub: &str, jti: &str) -> String {
    let claims = state_claims(state, sub, jti);
    crate::auth::sign_jwt_hs256(state.auth.auth_key_for_tests(), &claims)
        .unwrap()
        .as_str()
        .to_string()
}

async fn send(app: &Router, req: Request<Body>) -> axum::response::Response {
    app.clone().oneshot(req).await.unwrap()
}

async fn send_status(app: &Router, req: Request<Body>) -> StatusCode {
    send(app, req).await.status()
}

fn sign_claims(state: &AppState, claims: &JwtClaims) -> String {
    crate::auth::sign_jwt_hs256(state.auth.auth_key_for_tests(), claims)
        .unwrap()
        .as_str()
        .to_string()
}

fn expired_bearer_for(state: &AppState, sub: &str, jti: &str) -> String {
    let claims = JwtClaims {
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
        exp: DEFAULT_AUTH_NOW_UNIX - 1,
        ..state_claims(state, sub, jti)
    };
    sign_claims(state, &claims)
}

fn gated_route(path: &str) -> (Router, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let router = Router::new().route(
        path,
        get({
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            move || {
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                async move {
                    entered.notify_one();
                    release.notified().await;
                    StatusCode::OK
                }
            }
        }),
    );
    (router, entered, release)
}

fn bearer_from_parts(parts: &Parts) -> Result<&str, StatusCode> {
    parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(extract_bearer_token)
        .ok_or(StatusCode::UNAUTHORIZED)
}

struct TestJwksState<P: crate::auth::JwksProvider> {
    verifier: crate::auth::JwksVerifier<P>,
    revocations: RevocationList,
    now_unix: AtomicU64,
}

struct TestJwksUser(crate::auth::AuthToken<crate::auth::Verified>);

impl<P: crate::auth::JwksProvider + Send + Sync + 'static> FromRequestParts<Arc<TestJwksState<P>>>
    for TestJwksUser
{
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<TestJwksState<P>>,
    ) -> Result<Self, Self::Rejection> {
        let raw = bearer_from_parts(parts)?;
        let policy = JwtValidationPolicy::try_strict(
            "https://auth.example.test",
            "level-05-api",
            Some("JWT"),
            state.now_unix.load(Ordering::Relaxed),
            0,
            DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let verified = crate::auth::AuthToken::from_raw(raw)
            .verify_with_jwks(&state.verifier, &policy, Some(&state.revocations))
            .await
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        Ok(Self(verified))
    }
}

fn build_jwks_router<P: crate::auth::JwksProvider + Send + Sync + 'static>(
    state: Arc<TestJwksState<P>>,
) -> Router {
    Router::new()
        .route(
            "/secure",
            get(|TestJwksUser(tok): TestJwksUser| async move { tok.claims().sub.to_owned() }),
        )
        .with_state(state)
}

fn test_jwks_state<P: crate::auth::JwksProvider>(
    initial_key: &crate::auth::Ed25519SigningKey,
    provider: P,
) -> Arc<TestJwksState<P>> {
    Arc::new(TestJwksState {
        verifier: crate::auth::JwksVerifier::new(
            vec![crate::auth::JwkEntry::try_ed25519("k1", initial_key.verifying_key()).unwrap()],
            60,
            provider,
        )
        .unwrap(),
        revocations: RevocationList::try_new().unwrap(),
        now_unix: AtomicU64::new(DEFAULT_AUTH_NOW_UNIX),
    })
}

fn jwks_claims(sub: &str, jti: &str) -> JwtClaims {
    JwtClaims {
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 10),
        exp: DEFAULT_AUTH_NOW_UNIX + 600,
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 10),
        ..test_claims(sub, "https://auth.example.test", "level-05-api", jti)
    }
}

fn spawn_get_status(
    app: &Router,
    uri: &'static str,
    auth: Option<String>,
) -> tokio::task::JoinHandle<StatusCode> {
    let app = app.clone();
    tokio::spawn(async move {
        let req = match auth {
            Some(header_val) => get_with_auth(uri, header_val),
            None => get_req(uri),
        };
        app.oneshot(req).await.unwrap().status()
    })
}

async fn read_json<T: serde::de::DeserializeOwned>(resp: axum::response::Response) -> T {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn test_claims(sub: &str, iss: &str, aud: &str, jti: &str) -> JwtClaims {
    JwtClaims {
        sub: sub.to_string(),
        iss: iss.to_string(),
        aud: Audience::Single(aud.to_string()),
        jti: Some(jti.to_string()),
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 30),
        exp: DEFAULT_AUTH_NOW_UNIX + 300,
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 30),
    }
}

fn state_claims(state: &AppState, sub: &str, jti: &str) -> JwtClaims {
    test_claims(sub, state.auth_issuer(), state.auth_audience(), jti)
}

mod tests_auth;
mod tests_layers;
mod tests_router;
