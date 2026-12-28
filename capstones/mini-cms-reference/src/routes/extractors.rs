//! Typestate Axum extractors enforcing session-bound CSRF verification and RBAC capabilities
//! at compile time (`CsrfActor`, `AuthorizedActor<C>`, `CsrfAuthorizedActor<C>`), plus
//! [`ClientSourceIp`] for zero-allocation per-IP rate limiting.

use std::convert::Infallible;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRef, FromRequestParts};
use axum::http::request::Parts;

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

    /// Sealed compile-time capability marker evaluated against an [`AuthenticatedActor`].
    pub trait Capability: sealed::Sealed + Send + Sync + 'static {
        /// Returns `true` if `actor` holds this capability.
        fn is_allowed(actor: &AuthenticatedActor) -> bool;
    }

    /// Capability: create new content drafts (`Author`, `Editor`, `Admin`).
    pub struct CanCreatePost(());
    impl sealed::Sealed for CanCreatePost {}
    impl Capability for CanCreatePost {
        fn is_allowed(actor: &AuthenticatedActor) -> bool {
            actor.can(Action::CreatePost)
        }
    }

    /// Capability: edit posts (`Author` for own posts via SQL ABAC, `Editor`/`Admin` for any).
    pub struct CanEditPost(());
    impl sealed::Sealed for CanEditPost {}
    impl Capability for CanEditPost {
        fn is_allowed(actor: &AuthenticatedActor) -> bool {
            matches!(actor.role(), Role::Author | Role::Editor | Role::Admin)
        }
    }

    /// Capability: publish content or rename slugs (`Editor`, `Admin`).
    pub struct CanPublishPost(());
    impl sealed::Sealed for CanPublishPost {}
    impl Capability for CanPublishPost {
        fn is_allowed(actor: &AuthenticatedActor) -> bool {
            actor.can(Action::PublishPost)
        }
    }

    /// Capability: upload media assets (`Author`, `Editor`, `Admin`).
    pub struct CanUploadMedia(());
    impl sealed::Sealed for CanUploadMedia {}
    impl Capability for CanUploadMedia {
        fn is_allowed(actor: &AuthenticatedActor) -> bool {
            actor.can(Action::UploadMedia)
        }
    }

    /// Capability: read append-only audit logs (`Admin` only).
    pub struct CanReadAuditLogs(());
    impl sealed::Sealed for CanReadAuditLogs {}
    impl Capability for CanReadAuditLogs {
        fn is_allowed(actor: &AuthenticatedActor) -> bool {
            actor.can(Action::ReadAuditLogs)
        }
    }

    /// Axum extractor proving the caller is authenticated AND holds capability `C`
    /// (for safe `GET` admin endpoints such as audit log reads).
    #[derive(Debug)]
    pub struct AuthorizedActor<C: sealed::Sealed + Capability> {
        actor: AuthenticatedActor,
        _cap: PhantomData<fn() -> C>,
    }

    impl<C: sealed::Sealed + Capability> AuthorizedActor<C> {
        pub fn actor(&self) -> &AuthenticatedActor {
            &self.actor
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
            if !C::is_allowed(&actor) {
                return Err(CmsError::Forbidden);
            }
            Ok(Self {
                actor,
                _cap: PhantomData,
            })
        }
    }

    /// Axum extractor proving the caller is authenticated, passed session-bound CSRF verification,
    /// AND holds capability `C` (for all mutating admin endpoints).
    #[derive(Debug)]
    pub struct CsrfAuthorizedActor<C: sealed::Sealed + Capability> {
        actor: AuthenticatedActor,
        _cap: PhantomData<fn() -> C>,
    }

    impl<C: sealed::Sealed + Capability> CsrfAuthorizedActor<C> {
        pub fn actor(&self) -> &AuthenticatedActor {
            &self.actor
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
            if !C::is_allowed(csrf_actor.actor()) {
                return Err(CmsError::Forbidden);
            }
            Ok(Self {
                actor: csrf_actor.into_actor(),
                _cap: PhantomData,
            })
        }
    }
}

pub use typestate::{
    AuthorizedActor, CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia,
    Capability, CsrfAuthorizedActor,
};
