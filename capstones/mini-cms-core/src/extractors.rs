//! Shared HTTP extractor primitives (`ClientSourceIp`, `EditScope`, `RateLimitSink`,
//! `PolicyActor`, and sealed compile-time `Capability` markers).

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use serde::de::DeserializeOwned;

use crate::error::CmsError;

/// Zero-allocation rate-limit sink interface implemented by the stage `RateLimiter`.
pub trait RateLimitSink {
    /// Checks a composite rate-limit key without heap allocations.
    fn check_parts(&self, parts: &[&[u8]]) -> Result<(), CmsError>;
}

impl<T: RateLimitSink + ?Sized> RateLimitSink for std::sync::Arc<T> {
    fn check_parts(&self, parts: &[&[u8]]) -> Result<(), CmsError> {
        (**self).check_parts(parts)
    }
}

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
    /// [`RateLimitSink::check_parts`] with zero heap allocations.
    pub fn check_rate_limit<L: RateLimitSink>(
        self,
        limiter: &L,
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
    pub fn check_public_rate_limit<L: RateLimitSink>(
        self,
        limiter: &L,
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

/// Compile-time authorization scope projected from a `CanEditPost` capability check.
///
/// Eliminates unreachable role arms (such as `Role::Viewer`) inside edit handlers because
/// the extractor only constructs [`EditScope`] for roles authorized to edit.
/// Uses `Arc<str>` for `OwnOnly` so `PolicyActor::edit_scope` projects without per-request
/// heap allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditScope {
    /// `Admin` and `Editor` may edit any content item.
    Any,
    /// `Author` is scoped to content owned by `author_id` (enforced in SQL `WHERE`).
    OwnOnly { author_id: Arc<str> },
}

impl EditScope {
    /// Returns the required author ID when scoped to [`Self::OwnOnly`], or `None` for [`Self::Any`].
    #[inline]
    pub fn required_author_id(&self) -> Option<&str> {
        match self {
            Self::Any => None,
            Self::OwnOnly { author_id } => Some(author_id.as_ref()),
        }
    }
}

/// Minimal authorization actor surface required by compile-time [`Capability`] markers.
pub trait PolicyActor {
    fn can_create_post(&self) -> bool;
    fn can_publish_post(&self) -> bool;
    fn can_upload_media(&self) -> bool;
    fn can_read_audit_logs(&self) -> bool;
    fn edit_scope(&self) -> Option<EditScope>;
}

mod sealed {
    pub trait Sealed {}
}

/// Sealed compile-time capability marker evaluated against any [`PolicyActor`].
pub trait Capability: sealed::Sealed + Send + Sync + 'static {
    /// Capability-specific authorization proof projected at extraction time.
    type Projection: Send + Sync + fmt::Debug;

    /// Projects the capability proof for `actor`, returning `None` if unauthorized.
    fn project<A: PolicyActor>(actor: &A) -> Option<Self::Projection>;

    /// Returns `true` if `actor` holds this capability.
    fn is_allowed<A: PolicyActor>(actor: &A) -> bool {
        Self::project(actor).is_some()
    }
}

/// Capability: create new content drafts (`Author`, `Editor`, `Admin`).
pub struct CanCreatePost(());
impl sealed::Sealed for CanCreatePost {}
impl Capability for CanCreatePost {
    type Projection = ();

    fn project<A: PolicyActor>(actor: &A) -> Option<Self::Projection> {
        actor.can_create_post().then_some(())
    }
}

/// Capability: edit posts (`Author` for own posts via SQL ABAC, `Editor`/`Admin` for any).
pub struct CanEditPost(());
impl sealed::Sealed for CanEditPost {}
impl Capability for CanEditPost {
    type Projection = EditScope;

    fn project<A: PolicyActor>(actor: &A) -> Option<Self::Projection> {
        actor.edit_scope()
    }
}

/// Capability: publish content or rename slugs (`Editor`, `Admin`).
pub struct CanPublishPost(());
impl sealed::Sealed for CanPublishPost {}
impl Capability for CanPublishPost {
    type Projection = ();

    fn project<A: PolicyActor>(actor: &A) -> Option<Self::Projection> {
        actor.can_publish_post().then_some(())
    }
}

/// Capability: upload media assets (`Author`, `Editor`, `Admin`).
pub struct CanUploadMedia(());
impl sealed::Sealed for CanUploadMedia {}
impl Capability for CanUploadMedia {
    type Projection = ();

    fn project<A: PolicyActor>(actor: &A) -> Option<Self::Projection> {
        actor.can_upload_media().then_some(())
    }
}

/// Capability: read append-only audit logs (`Admin` only).
pub struct CanReadAuditLogs(());
impl sealed::Sealed for CanReadAuditLogs {}
impl Capability for CanReadAuditLogs {
    type Projection = ();

    fn project<A: PolicyActor>(actor: &A) -> Option<Self::Projection> {
        actor.can_read_audit_logs().then_some(())
    }
}

/// Stage-implemented extraction contract for [`CsrfActor`].
pub trait ExtractCsrfActor<S>: Sized + Send {
    fn extract_csrf_actor(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<Self, CmsError>> + Send;
}

/// Stage-implemented extraction contract for [`AuthorizedActor`].
pub trait ExtractAuthorizedActor<S>: PolicyActor + Sized + Send {
    fn extract_authorized_actor<C: Capability>(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<(Self, C::Projection), CmsError>> + Send;
}

/// Stage-implemented extraction contract for [`CsrfAuthorizedActor`].
pub trait ExtractCsrfAuthorizedActor<S>: PolicyActor + Sized + Send {
    fn extract_csrf_authorized_actor<C: Capability>(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<(Self, C::Projection), CmsError>> + Send;
}

/// Stage-implemented JSON boundary extraction contract for [`ValidatedJson`].
pub trait ValidateJsonPayload<S> {
    fn extract_validated_json<T: DeserializeOwned>(
        req: Request,
        state: &S,
    ) -> impl Future<Output = Result<T, CmsError>> + Send;
}

/// Axum extractor proving the caller has a valid session cookie AND a matching
/// session-bound `x-csrf-token` header.
#[derive(Debug)]
pub struct CsrfActor<A> {
    actor: A,
}

impl<A> CsrfActor<A> {
    pub fn actor(&self) -> &A {
        &self.actor
    }

    pub fn into_actor(self) -> A {
        self.actor
    }
}

impl<S, A> FromRequestParts<S> for CsrfActor<A>
where
    A: ExtractCsrfActor<S>,
    S: Send + Sync,
{
    type Rejection = CmsError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let actor = A::extract_csrf_actor(parts, state).await?;
        Ok(Self { actor })
    }
}

/// Axum extractor proving the caller is authenticated AND holds capability `C`.
#[derive(Debug)]
pub struct AuthorizedActor<A, C: Capability> {
    actor: A,
    projection: C::Projection,
    _cap: PhantomData<fn() -> C>,
}

impl<A, C: Capability> AuthorizedActor<A, C> {
    pub fn actor(&self) -> &A {
        &self.actor
    }

    pub fn projection(&self) -> &C::Projection {
        &self.projection
    }
}

impl<S, A, C> FromRequestParts<S> for AuthorizedActor<A, C>
where
    A: ExtractAuthorizedActor<S>,
    C: Capability,
    S: Send + Sync,
{
    type Rejection = CmsError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let (actor, projection) = A::extract_authorized_actor::<C>(parts, state).await?;
        Ok(Self {
            actor,
            projection,
            _cap: PhantomData,
        })
    }
}

/// Axum extractor proving the caller is authenticated, passed session-bound CSRF verification,
/// AND holds capability `C`.
#[derive(Debug)]
pub struct CsrfAuthorizedActor<A, C: Capability> {
    actor: A,
    projection: C::Projection,
    _cap: PhantomData<fn() -> C>,
}

impl<A, C: Capability> CsrfAuthorizedActor<A, C> {
    pub fn actor(&self) -> &A {
        &self.actor
    }

    pub fn projection(&self) -> &C::Projection {
        &self.projection
    }
}

impl<S, A, C> FromRequestParts<S> for CsrfAuthorizedActor<A, C>
where
    A: ExtractCsrfAuthorizedActor<S>,
    C: Capability,
    S: Send + Sync,
{
    type Rejection = CmsError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let (actor, projection) = A::extract_csrf_authorized_actor::<C>(parts, state).await?;
        Ok(Self {
            actor,
            projection,
            _cap: PhantomData,
        })
    }
}

/// JSON request extractor that maps domain deserialization failures and malformed JSON
/// to [`CmsError::BadRequest`] (`400 Bad Request`).
#[derive(Debug)]
pub struct ValidatedJson<T, M = ()>(T, PhantomData<fn() -> M>);

impl<T, M> ValidatedJson<T, M> {
    /// Borrows the validated deserialized payload.
    pub fn get(&self) -> &T {
        &self.0
    }

    /// Consumes the extractor and returns the validated deserialized payload.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<S, T, M> FromRequest<S> for ValidatedJson<T, M>
where
    T: DeserializeOwned,
    M: ValidateJsonPayload<S>,
    S: Send + Sync,
{
    type Rejection = CmsError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let value = M::extract_validated_json::<T>(req, state).await?;
        Ok(Self(value, PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn normalizes_ipv4_mapped_ipv6_to_ipv4() {
        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001));
        assert_eq!(
            ClientSourceIp::new(Some(mapped)).ip(),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }
}
