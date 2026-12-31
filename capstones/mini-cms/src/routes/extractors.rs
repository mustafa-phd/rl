//! مستخرجات Axum للحالة النمطية التي تفرض التحقق من CSRF المقترن بالجلسة وصلاحيات RBAC
//! وقت الترجمة (`CsrfActor` و`AuthorizedActor<C>` و`CsrfAuthorizedActor<C>`) — قوالب البدء للمرحلة 5.
//!
//! تُعاد تصدير الأساسيات المشتركة ([`ClientSourceIp`] و[`EditScope`] و[`PolicyActor`]
//! و[`Capability`] وعلامات القدرات الخمس) من [`mini_cms_core::extractors`].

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

/// مستخرج Axum يثبت أن المستدعي يملك ملف تعريف ارتباط جلسة صالحًا وترويسة `x-csrf-token` مطابقة مقترنة بالجلسة.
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
        todo!(
            "المرحلة 5: استخرج `AuthenticatedActor` وتحقّق من ترويسة `x-csrf-token` المقترنة بالجلسة"
        )
    }
}

/// مستخرج Axum يثبت أن المستدعي مصادَق عليه ويحمل القدرة `C`.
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
        todo!("المرحلة 5: استخرج `AuthenticatedActor` وأسقط القدرة عبر `C::project(&actor)`")
    }
}

/// مستخرج Axum يثبت أن المستدعي مصادَق عليه واجتاز فحص CSRF ويحمل القدرة `C`.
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
        todo!("المرحلة 5: استخرج `CsrfActor` وأسقط القدرة عبر `C::project(csrf_actor.actor())`")
    }
}

/// مستخرج طلب JSON يحوّل أخطاء التحقق النطاقية (مثل [`crate::db::Slug`] غير الصالح)
/// وJSON الفاسد إلى [`CmsError::BadRequest`] (`400 Bad Request`).
#[derive(Debug)]
pub struct ValidatedJson<T>(T);

impl<T> ValidatedJson<T> {
    /// يستعير الحمولة المفكّكة المحقَّقة.
    pub fn get(&self) -> &T {
        &self.0
    }

    /// يستهلك المستخرج ويعيد الحمولة المفكّكة المحقَّقة.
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
            "المرحلة 5: فكّ ترميز متن JSON وحوّل إخفاقات التحقق النطاقية إلى `CmsError::BadRequest`"
        )
    }
}
