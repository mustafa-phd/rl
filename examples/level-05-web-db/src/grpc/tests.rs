use std::time::Duration;

use tokio::sync::Notify;
use tonic::Code;
use tower::{
    ServiceBuilder, limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer, timeout::TimeoutLayer,
};

use super::*;
use crate::auth::{Audience, Hs256Key, JwtClaims, sign_jwt_hs256};
use crate::bearer_auth::DEFAULT_AUTH_NOW_UNIX;
use tonic::metadata::MetadataValue;

fn test_claims(auth: &BearerAuthenticator, sub: &str, jti: &str) -> JwtClaims {
    JwtClaims {
        sub: sub.to_string(),
        iss: auth.auth_issuer().to_string(),
        aud: Audience::Single(auth.auth_audience().to_string()),
        jti: Some(jti.to_string()),
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 30),
        exp: DEFAULT_AUTH_NOW_UNIX + 300,
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 30),
    }
}

fn signed_bearer_for(auth: &BearerAuthenticator, sub: &str, jti: &str) -> String {
    let claims = test_claims(auth, sub, jti);
    sign_jwt_hs256(auth.auth_key_for_tests(), &claims)
        .unwrap()
        .as_str()
        .to_string()
}

fn request_with_auth(id: i64, auth_value: &str) -> Request<GetItemRequest> {
    let mut req = Request::new(GetItemRequest { id });
    req.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(auth_value).unwrap(),
    );
    req
}

fn request_with_bearer(id: i64, token: &str) -> Request<GetItemRequest> {
    request_with_auth(id, &format!("Bearer {token}"))
}

async fn assert_unauthenticated<T>(
    client: &mut ItemsClient<T>,
    req: impl IntoRequest<GetItemRequest>,
) where
    T: tonic::client::GrpcService<BoxBody>,
    T::Error: Into<BoxError>,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<BoxError> + Send,
{
    let err = client.get_item(req).await.unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert_eq!(err.message(), "unauthenticated");
}

mod tests_hardening;
mod tests_service;
