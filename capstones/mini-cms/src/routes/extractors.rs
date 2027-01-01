//! مستخرجات Axum للحالة النمطية التي تفرض التحقق من CSRF المقترن بالجلسة وصلاحيات RBAC
//! وقت الترجمة (`CsrfActor` و`AuthorizedActor<C>` و`CsrfAuthorizedActor<C>`) — قوالب البدء للمرحلة 5.
//!
//! تُعاد تصدير الأغلفة والأساسيات المشتركة من [`mini_cms_core::extractors`] بينما تبقى
//! عقود الاستخراج الخاصة بالمرحلة 5 معزولة هنا كقوالب `todo!()`.

use std::sync::Arc;

use axum::extract::{FromRef, Request};
use axum::http::request::Parts;
use mini_cms_core::extractors::{
    ExtractAuthorizedActor, ExtractCsrfActor, ExtractCsrfAuthorizedActor, ValidateJsonPayload,
};
use serde::de::DeserializeOwned;

use crate::auth::{Action, AuthContext, AuthenticatedActor, Role};
use crate::error::CmsError;
use crate::security::CsrfProtector;

pub use mini_cms_core::extractors::{
    CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia, Capability,
    ClientSourceIp, EditScope, PolicyActor,
};

/// مستخرج Axum يثبت أن المستدعي يملك ملف تعريف ارتباط جلسة صالحًا وترويسة `x-csrf-token` مطابقة مقترنة بالجلسة.
pub type CsrfActor = mini_cms_core::extractors::CsrfActor<AuthenticatedActor>;

/// مستخرج Axum يثبت أن المستدعي مصادَق عليه ويحمل القدرة `C`.
pub type AuthorizedActor<C> = mini_cms_core::extractors::AuthorizedActor<AuthenticatedActor, C>;

/// مستخرج Axum يثبت أن المستدعي مصادَق عليه واجتاز فحص CSRF ويحمل القدرة `C`.
pub type CsrfAuthorizedActor<C> =
    mini_cms_core::extractors::CsrfAuthorizedActor<AuthenticatedActor, C>;

/// علامة محلية لمحقّق JSON في قالب البدء (المرحلة 5).
pub struct StarterJsonValidator;

/// مستخرج طلب JSON يحوّل أخطاء التحقق النطاقية (مثل [`crate::db::Slug`] غير الصالح)
/// وJSON الفاسد إلى [`CmsError::BadRequest`] (`400 Bad Request`).
pub type ValidatedJson<T> = mini_cms_core::extractors::ValidatedJson<T, StarterJsonValidator>;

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
        let _ = (parts, state);
        todo!(
            "المرحلة 5: استخرج `AuthenticatedActor` وتحقّق من ترويسة `x-csrf-token` المقترنة بالجلسة"
        )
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
        let _ = (parts, state);
        todo!("المرحلة 5: استخرج `AuthenticatedActor` وأسقط القدرة عبر `C::project(&actor)`")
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
        let _ = (parts, state);
        todo!("المرحلة 5: استخرج `CsrfActor` وأسقط القدرة عبر `C::project(csrf_actor.actor())`")
    }
}

impl<S> ValidateJsonPayload<S> for StarterJsonValidator
where
    S: Send + Sync,
{
    async fn extract_validated_json<T: DeserializeOwned>(
        req: Request,
        state: &S,
    ) -> Result<T, CmsError> {
        let _ = (req, state);
        todo!(
            "المرحلة 5: فكّ ترميز متن JSON وحوّل إخفاقات التحقق النطاقية إلى `CmsError::BadRequest`"
        )
    }
}
