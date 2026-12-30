//! Typestate Axum extractors enforcing session-bound CSRF verification and RBAC capabilities
//! at compile time (`CsrfActor`, `AuthorizedActor<C>`, `CsrfAuthorizedActor<C>`).
//!
//! Shared non-stage primitives ([`ClientSourceIp`], [`EditScope`], [`PolicyActor`],
//! [`Capability`], and all five capability markers) are re-exported from
//! [`mini_cms_core::extractors`].

use std::borrow::Cow;
use std::marker::PhantomData;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRef, FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use serde::de::DeserializeOwned;

use crate::auth::{Action, AuthContext, AuthenticatedActor, Role};
use crate::error::CmsError;
use crate::security::{CSRF_HEADER_NAME, CsrfProtector};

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
