//! المرحلة 5: تجميع المسارات العامة ومسارات المصادقة والإدارة عبر [`mini_cms_core::define_cms_router!`].

mod admin;
mod auth;
pub mod extractors;
mod public;

use crate::CmsAppState;

pub use self::admin::parse_if_match_version;
pub use self::auth::{UNKNOWN_LOGIN_ACTOR_ID, dummy_login_verification_count};
pub use self::extractors::{
    AuthorizedActor, CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia,
    Capability, ClientSourceIp, CsrfActor, CsrfAuthorizedActor, EditScope, ValidatedJson,
};
pub use mini_cms_core::routes::{
    ContentWithRevisionResponse, CreateContentRequest, LoginRequest, LoginResponse,
    MAX_CONCURRENT_REQUESTS, RenameSlugRequest, UpdateContentRequest,
};

mini_cms_core::define_cms_router!(CmsAppState);
