//! Typestate Axum extractors enforcing session-bound CSRF verification and RBAC capabilities
//! at compile time (`CsrfActor`, `AuthorizedActor<C>`, `CsrfAuthorizedActor<C>`).
//!
//! Shared extractor wrappers and capability markers live in [`mini_cms_core::extractors`];
//! this module supplies the Stage 5 reference extraction implementations.

use std::borrow::Cow;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRef, FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use mini_cms_core::extractors::{
    ExtractAuthorizedActor, ExtractCsrfActor, ExtractCsrfAuthorizedActor, ValidateJsonPayload,
};
use serde::de::DeserializeOwned;

use crate::auth::{Action, AuthContext, AuthenticatedActor, Role};
use crate::error::CmsError;
use crate::security::{CSRF_HEADER_NAME, CsrfProtector};

pub use mini_cms_core::extractors::{
    CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia, Capability,
    ClientSourceIp, EditScope, PolicyActor,
};

/// Axum extractor proving the caller has a valid session cookie AND a matching
/// session-bound `x-csrf-token` header.
pub type CsrfActor = mini_cms_core::extractors::CsrfActor<AuthenticatedActor>;

/// Axum extractor proving the caller is authenticated AND holds capability `C`
/// (for safe `GET` admin endpoints such as audit log reads).
pub type AuthorizedActor<C> = mini_cms_core::extractors::AuthorizedActor<AuthenticatedActor, C>;

/// Axum extractor proving the caller is authenticated, passed session-bound CSRF verification,
/// AND holds capability `C` (for all mutating admin endpoints).
pub type CsrfAuthorizedActor<C> =
    mini_cms_core::extractors::CsrfAuthorizedActor<AuthenticatedActor, C>;

/// Reference Stage 5 JSON boundary validator marker.
pub struct ReferenceJsonValidator;

/// JSON request extractor that maps domain deserialization failures (such as invalid
/// [`crate::db::Slug`] values) and malformed JSON to [`CmsError::BadRequest`].
pub type ValidatedJson<T> = mini_cms_core::extractors::ValidatedJson<T, ReferenceJsonValidator>;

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
                author_id: self.user_id_arc(),
            }),
            Role::Viewer => None,
        }
    }
}

impl<S> ExtractCsrfActor<S> for AuthenticatedActor
where
    AuthContext: FromRef<S>,
    Arc<CsrfProtector>: FromRef<S>,
    S: Send + Sync,
{
    async fn extract_csrf_actor(parts: &mut Parts, state: &S) -> Result<Self, CmsError> {
        let actor = AuthenticatedActor::from_request_parts(parts, state).await?;
        let csrf = Arc::<CsrfProtector>::from_ref(state);
        let token = parts
            .headers
            .get(CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .ok_or(CmsError::Forbidden)?;
        csrf.verify_for_session(actor.session_id(), token)?;
        Ok(actor)
    }
}

impl<S> ExtractAuthorizedActor<S> for AuthenticatedActor
where
    AuthContext: FromRef<S>,
    S: Send + Sync,
{
    async fn extract_authorized_actor<C: Capability>(
        parts: &mut Parts,
        state: &S,
    ) -> Result<(Self, C::Projection), CmsError> {
        let actor = AuthenticatedActor::from_request_parts(parts, state).await?;
        let projection = C::project(&actor).ok_or(CmsError::Forbidden)?;
        Ok((actor, projection))
    }
}

impl<S> ExtractCsrfAuthorizedActor<S> for AuthenticatedActor
where
    AuthContext: FromRef<S>,
    Arc<CsrfProtector>: FromRef<S>,
    S: Send + Sync,
{
    async fn extract_csrf_authorized_actor<C: Capability>(
        parts: &mut Parts,
        state: &S,
    ) -> Result<(Self, C::Projection), CmsError> {
        let csrf_actor = CsrfActor::from_request_parts(parts, state).await?;
        let projection = C::project(csrf_actor.actor()).ok_or(CmsError::Forbidden)?;
        Ok((csrf_actor.into_actor(), projection))
    }
}

impl<S> ValidateJsonPayload<S> for ReferenceJsonValidator
where
    S: Send + Sync,
{
    async fn extract_validated_json<T: DeserializeOwned>(
        req: Request,
        state: &S,
    ) -> Result<T, CmsError> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(value),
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
