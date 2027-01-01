//! Stage 5: Separated Public, Auth, and RBAC/CSRF-protected Admin Axum routes
//! assembled via [`mini_cms_core::define_cms_router!`].

mod admin;
mod auth;
pub mod extractors;
mod public;

use axum::http::HeaderMap;

use crate::CmsAppState;
use crate::db::generate_random_id;
use crate::error::CmsError;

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

pub(super) fn request_id_from_headers(headers: &HeaderMap) -> Result<String, CmsError> {
    mini_cms_core::routes::request_id_from_headers(headers, || generate_random_id("req"))
}
