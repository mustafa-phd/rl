//! User, media metadata, and audit log query stubs for [`CmsStore`] (Stage 1).

use crate::db::CmsStore;
use crate::db::models::{AuditLogRecord, MediaRecord, UserRecord};
use crate::error::CmsError;

impl CmsStore {
    /// Inserts a new user with a pre-hashed Argon2id PHC password string.
    pub async fn insert_user(
        &self,
        username: &str,
        password_hash: &str,
        role: &str,
    ) -> Result<UserRecord, CmsError> {
        let _ = (username, password_hash, role);
        todo!("Stage 1: insert user row into users table")
    }

    /// Looks up a user by exact username.
    pub async fn find_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<UserRecord>, CmsError> {
        let _ = username;
        todo!("Stage 1: select user by username")
    }

    /// Looks up a user by ID.
    pub async fn find_user_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, CmsError> {
        let _ = user_id;
        todo!("Stage 1: select user by id")
    }

    /// Inserts a persisted media asset metadata row.
    pub async fn insert_media_asset(
        &self,
        owner_id: &str,
        storage_key: &str,
        original_filename: &str,
        mime_type: &str,
        size_bytes: i64,
        sha256_hex: &str,
    ) -> Result<MediaRecord, CmsError> {
        let _ = (
            owner_id,
            storage_key,
            original_filename,
            mime_type,
            size_bytes,
            sha256_hex,
        );
        todo!("Stage 1: insert media metadata row")
    }

    /// Looks up a media asset metadata row by ID.
    pub async fn get_media_by_id(&self, media_id: &str) -> Result<Option<MediaRecord>, CmsError> {
        let _ = media_id;
        todo!("Stage 1: select media row by id")
    }

    /// Appends an immutable entry to `audit_logs`.
    pub async fn append_audit_log(
        &self,
        actor_id: &str,
        action: &str,
        target_id: &str,
        request_id: &str,
    ) -> Result<AuditLogRecord, CmsError> {
        let _ = (actor_id, action, target_id, request_id);
        todo!("Stage 1: append immutable audit log entry")
    }

    /// Lists recent audit log entries (most recent first, clamped to `1..=200`).
    pub async fn list_audit_logs(&self, limit: i64) -> Result<Vec<AuditLogRecord>, CmsError> {
        let _ = limit;
        todo!("Stage 1: list recent audit logs")
    }
}
