//! Typestate Axum extractors enforcing session-bound CSRF verification and RBAC capabilities
//! at compile time (`CsrfActor`, `AuthorizedActor<C>`, `CsrfAuthorizedActor<C>`) — Stage 5 stubs.
//!
//! Shared non-stage primitives ([`ClientSourceIp`], [`EditScope`], [`PolicyActor`],
//! [`Capability`], and all five capability markers) are re-exported from
//! [`mini_cms_core::extractors`].

use std::marker::PhantomData;
use std::sync::Arc;

use axum::extract::{FromRef, FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use serde::de::DeserializeOwned;

use crate::auth::{Action, AuthContext, AuthenticatedActor, Role};
use crate::error::CmsError;
use crate::security::CsrfProtector;

pub use mini_cms_core::extractors::{
    CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia, Capability,
    ClientSourceIp, EditScope, PolicyActor,
};

mod sealed {
    pub trait Sealed {}
    impl<C: super::Capability> Sealed for C {}
}

impl PolicyActor for AuthenticatedActor {
    fn can_create_post(&self) -> bool {
        self.can(Action::CreatePost)
    }

    fn can_publish_post(&self) -> bool {
        self.can(Action::PublishPost)
    }

    fn can_upload_media(&self) -> bool {
        self.can(Action::UploadMedia)
    }

    fn can_read_audit_logs(&self) -> bool {
        self.can(Action::ReadAuditLogs)
    }

    fn edit_scope(&self) -> Option<EditScope> {
        match self.role() {
            Role::Admin | Role::Editor => Some(EditScope::Any),
            Role::Author => Some(EditScope::OwnOnly {
                author_id: self.user_id().to_string(),
            }),
            Role::Viewer => None,
        }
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

/// Axum extractor proving the caller is authenticated AND holds capability `C`.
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
        let _ = (parts, state);
        todo!("Stage 5: extract AuthenticatedActor and project C::project(&actor)")
    }
}

/// Axum extractor proving the caller is authenticated, passed CSRF verification,
/// AND holds capability `C`.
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
        let _ = (parts, state);
        todo!("Stage 5: extract CsrfActor and project C::project(csrf_actor.actor())")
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
        let _ = (req, state);
        todo!(
            "Stage 5: deserialize JSON body and map domain validation failures to CmsError::BadRequest"
        )
    }
}
