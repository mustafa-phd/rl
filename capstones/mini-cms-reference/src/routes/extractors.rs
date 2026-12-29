//! Typestate Axum extractors enforcing session-bound CSRF verification and RBAC capabilities
//! at compile time (`CsrfActor`, `AuthorizedActor<C>`, `CsrfAuthorizedActor<C>`), plus
//! [`ClientSourceIp`] for zero-allocation per-IP rate limiting.

use std::borrow::Cow;
use std::convert::Infallible;
use std::fmt;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, FromRef, FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use serde::de::DeserializeOwned;

use crate::auth::{Action, AuthContext, AuthenticatedActor, Role};
use crate::error::CmsError;
use crate::security::{CSRF_HEADER_NAME, CsrfProtector, RateLimiter};

/// Best-effort peer IP extracted from `ConnectInfo<SocketAddr>` when available.
///
/// Normalizes IPv4-mapped IPv6 addresses (e.g. `::ffff:127.0.0.1`) to IPv4 so dual-stack
/// clients cannot double their quota, and never trusts spoofable `X-Forwarded-For` headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientSourceIp(Option<IpAddr>);

impl ClientSourceIp {
    /// Creates a normalized [`ClientSourceIp`] from an optional peer IP address.
    pub fn new(ip: Option<IpAddr>) -> Self {
        Self(ip.map(Self::normalize_ip))
    }

    /// Returns the normalized peer IP address, or `None` when `ConnectInfo<SocketAddr>` is absent.
    pub fn ip(self) -> Option<IpAddr> {
        self.0
    }

    /// Enforces a per-IP rate limit on `limiter` scoped by `(namespace, scope)` using
    /// [`RateLimiter::check_parts`] with zero heap allocations.
    pub fn check_rate_limit(
        self,
        limiter: &RateLimiter,
        namespace: &str,
        scope: &str,
    ) -> Result<(), CmsError> {
        match self.0 {
            Some(IpAddr::V4(v4)) => {
                let octets = v4.octets();
                limiter.check_parts(&[namespace.as_bytes(), scope.as_bytes(), b"v4", &octets])
            }
            Some(IpAddr::V6(v6)) => {
                let octets = v6.octets();
                limiter.check_parts(&[namespace.as_bytes(), scope.as_bytes(), b"v6", &octets])
            }
            None => limiter.check_parts(&[namespace.as_bytes(), scope.as_bytes(), b"unknown"]),
        }
    }

    /// Enforces a per-IP rate limit on `limiter` for a public route label (e.g. `"posts"`,
    /// `"post"`, `"api:list"`, `"api:get"`, `"media"`) with zero heap allocations.
    pub fn check_public_rate_limit(
        self,
        limiter: &RateLimiter,
        route: &str,
    ) -> Result<(), CmsError> {
        self.check_rate_limit(limiter, "public", route)
    }

    fn normalize_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 @ IpAddr::V4(_) => v4,
        }
    }
}

impl<S> FromRequestParts<S> for ClientSourceIp
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        Ok(Self::new(ip))
    }
}

/// Axum extractor proving the caller has a valid session cookie AND a matching
/// session-bound `x-csrf-token` header.
#[derive(Debug)]
pub struct CsrfActor {
    actor: AuthenticatedActor,
}

impl CsrfActor {
    pub fn actor(&self) -> &AuthenticatedActor {
        &self.actor
    }

    pub(super) fn into_actor(self) -> AuthenticatedActor {
        self.actor
    }
}

impl<S> FromRequestParts<S> for CsrfActor
where
    AuthContext: FromRef<S>,
    Arc<CsrfProtector>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = CmsError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let actor = AuthenticatedActor::from_request_parts(parts, state).await?;
        let csrf = Arc::<CsrfProtector>::from_ref(state);
        let token = parts
            .headers
            .get(CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .ok_or(CmsError::Forbidden)?;
        csrf.verify_for_session(actor.session_id(), token)?;
        Ok(Self { actor })
    }
}

mod typestate {
    use super::*;

    pub(super) mod sealed {
        pub trait Sealed {}
    }

    /// Compile-time authorization scope projected from a [`CanEditPost`] capability check.
    ///
    /// Eliminates unreachable role arms (such as `Role::Viewer`) inside edit handlers because
    /// the extractor only constructs [`EditScope`] for roles authorized to edit.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum EditScope {
        /// `Admin` and `Editor` may edit any content item.
        Any,
        /// `Author` is scoped to content owned by `author_id` (enforced in SQL `WHERE`).
        OwnOnly { author_id: String },
    }

    /// Sealed compile-time capability marker evaluated against an [`AuthenticatedActor`].
    pub trait Capability: sealed::Sealed + Send + Sync + 'static {
        /// Capability-specific authorization proof projected at extraction time.
        type Projection: Send + Sync + fmt::Debug;

        /// Projects the capability proof for `actor`, returning `None` if unauthorized.
        fn project(actor: &AuthenticatedActor) -> Option<Self::Projection>;

        /// Returns `true` if `actor` holds this capability.
        fn is_allowed(actor: &AuthenticatedActor) -> bool {
            Self::project(actor).is_some()
        }
    }

    /// Capability: create new content drafts (`Author`, `Editor`, `Admin`).
    pub struct CanCreatePost(());
    impl sealed::Sealed for CanCreatePost {}
    impl Capability for CanCreatePost {
        type Projection = ();

        fn project(actor: &AuthenticatedActor) -> Option<Self::Projection> {
            actor.can(Action::CreatePost).then_some(())
        }
    }

    /// Capability: edit posts (`Author` for own posts via SQL ABAC, `Editor`/`Admin` for any).
    pub struct CanEditPost(());
    impl sealed::Sealed for CanEditPost {}
    impl Capability for CanEditPost {
        type Projection = EditScope;

        fn project(actor: &AuthenticatedActor) -> Option<Self::Projection> {
            match actor.role() {
                Role::Admin | Role::Editor => Some(EditScope::Any),
                Role::Author => Some(EditScope::OwnOnly {
                    author_id: actor.user_id().to_string(),
                }),
                Role::Viewer => None,
            }
        }
    }

    /// Capability: publish content or rename slugs (`Editor`, `Admin`).
    pub struct CanPublishPost(());
    impl sealed::Sealed for CanPublishPost {}
    impl Capability for CanPublishPost {
        type Projection = ();

        fn project(actor: &AuthenticatedActor) -> Option<Self::Projection> {
            actor.can(Action::PublishPost).then_some(())
        }
    }

    /// Capability: upload media assets (`Author`, `Editor`, `Admin`).
    pub struct CanUploadMedia(());
    impl sealed::Sealed for CanUploadMedia {}
    impl Capability for CanUploadMedia {
        type Projection = ();

        fn project(actor: &AuthenticatedActor) -> Option<Self::Projection> {
            actor.can(Action::UploadMedia).then_some(())
        }
    }

    /// Capability: read append-only audit logs (`Admin` only).
    pub struct CanReadAuditLogs(());
    impl sealed::Sealed for CanReadAuditLogs {}
    impl Capability for CanReadAuditLogs {
        type Projection = ();

        fn project(actor: &AuthenticatedActor) -> Option<Self::Projection> {
            actor.can(Action::ReadAuditLogs).then_some(())
        }
    }

    /// Axum extractor proving the caller is authenticated AND holds capability `C`
    /// (for safe `GET` admin endpoints such as audit log reads).
    #[derive(Debug)]
    pub struct AuthorizedActor<C: sealed::Sealed + Capability> {
        actor: AuthenticatedActor,
        projection: C::Projection,
        _cap: PhantomData<fn() -> C>,
    }

    impl<C: sealed::Sealed + Capability> AuthorizedActor<C> {
        pub fn actor(&self) -> &AuthenticatedActor {
            &self.actor
        }

        pub fn projection(&self) -> &C::Projection {
            &self.projection
        }
    }

    impl<S, C> FromRequestParts<S> for AuthorizedActor<C>
    where
        AuthContext: FromRef<S>,
        C: sealed::Sealed + Capability,
        S: Send + Sync,
    {
        type Rejection = CmsError;

        async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
            let actor = AuthenticatedActor::from_request_parts(parts, state).await?;
            let projection = C::project(&actor).ok_or(CmsError::Forbidden)?;
            Ok(Self {
                actor,
                projection,
                _cap: PhantomData,
            })
        }
    }

    /// Axum extractor proving the caller is authenticated, passed session-bound CSRF verification,
    /// AND holds capability `C` (for all mutating admin endpoints).
    #[derive(Debug)]
    pub struct CsrfAuthorizedActor<C: sealed::Sealed + Capability> {
        actor: AuthenticatedActor,
        projection: C::Projection,
        _cap: PhantomData<fn() -> C>,
    }

    impl<C: sealed::Sealed + Capability> CsrfAuthorizedActor<C> {
        pub fn actor(&self) -> &AuthenticatedActor {
            &self.actor
        }

        pub fn projection(&self) -> &C::Projection {
            &self.projection
        }
    }

    impl<S, C> FromRequestParts<S> for CsrfAuthorizedActor<C>
    where
        AuthContext: FromRef<S>,
        Arc<CsrfProtector>: FromRef<S>,
        C: sealed::Sealed + Capability,
        S: Send + Sync,
    {
        type Rejection = CmsError;

        async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
            let csrf_actor = CsrfActor::from_request_parts(parts, state).await?;
            let projection = C::project(csrf_actor.actor()).ok_or(CmsError::Forbidden)?;
            Ok(Self {
                actor: csrf_actor.into_actor(),
                projection,
                _cap: PhantomData,
            })
        }
    }
}

/// JSON request extractor that maps domain deserialization failures (such as invalid [`crate::db::Slug`]
/// values) and malformed JSON to [`CmsError::BadRequest`] (`400 Bad Request`).
#[derive(Debug)]
pub struct ValidatedJson<T>(T);

impl<T> ValidatedJson<T> {
    /// Borrows the validated deserialized payload.
    pub fn get(&self) -> &T {
        &self.0
    }

    /// Consumes the extractor and returns the validated deserialized payload.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = CmsError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(JsonRejection::JsonDataError(err)) => {
                Err(CmsError::BadRequest(Cow::Owned(err.body_text())))
            }
            Err(JsonRejection::JsonSyntaxError(err)) => {
                Err(CmsError::BadRequest(Cow::Owned(err.body_text())))
            }
            Err(JsonRejection::MissingJsonContentType(_)) => Err(CmsError::UnsupportedMediaType(
                Cow::Borrowed("expected application/json content type"),
            )),
            Err(JsonRejection::BytesRejection(err)) => {
                if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    Err(CmsError::PayloadTooLarge { actual: 0, max: 0 })
                } else {
                    Err(CmsError::BadRequest(Cow::Owned(err.body_text())))
                }
            }
            Err(_) => Err(CmsError::BadRequest(Cow::Borrowed("invalid JSON payload"))),
        }
    }
}

pub use typestate::{
    AuthorizedActor, CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia,
    Capability, CsrfAuthorizedActor, EditScope,
};
