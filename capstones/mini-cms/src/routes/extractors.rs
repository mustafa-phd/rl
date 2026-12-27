//! Typestate Axum extractors enforcing session-bound CSRF verification and RBAC capabilities
//! at compile time (`CsrfActor`, `AuthorizedActor<C>`, `CsrfAuthorizedActor<C>`) — Stage 5 stubs.

use std::marker::PhantomData;
use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;

use crate::auth::{Action, AuthContext, AuthenticatedActor, Role};
use crate::error::CmsError;
use crate::security::CsrfProtector;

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
}

impl<S> FromRequestParts<S> for CsrfActor
where
    AuthContext: FromRef<S>,
    Arc<CsrfProtector>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = CmsError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let _ = (parts, state);
        todo!("Stage 5: extract AuthenticatedActor and verify session-bound x-csrf-token header")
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

    /// Axum extractor proving the caller is authenticated AND holds capability `C`.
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
            let _ = (parts, state);
            todo!("Stage 5: extract AuthenticatedActor and enforce C::is_allowed")
        }
    }

    /// Axum extractor proving the caller is authenticated, passed CSRF verification,
    /// AND holds capability `C`.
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
            let _ = (parts, state);
            todo!("Stage 5: extract CsrfActor and enforce C::is_allowed")
        }
    }
}

pub use typestate::{
    AuthorizedActor, CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia,
    Capability, CsrfAuthorizedActor,
};
