//! User, media metadata, and append-only audit log queries for [`CmsStore`].

use std::borrow::Cow;

use libsql::params;
use secret_primitives::SecretString;

use crate::db::models::{AuditLogRecord, MediaRecord, UserAuthRecord, UserIdentity};
use crate::db::{CmsStore, current_unix_secs, generate_random_id, map_unique_error};
use crate::error::CmsError;

impl CmsStore {
    /// Inserts a user account with an already-hashed Argon2id password.
    pub async fn insert_user(
        &self,
        username: impl Into<String>,
        password_hash: impl Into<String>,
        role: impl Into<String>,
    ) -> Result<UserAuthRecord, CmsError> {
        let username = username.into();
        if username.trim().is_empty() {
            return Err(CmsError::BadRequest(Cow::Borrowed(
                "username must not be empty",
            )));
        }
        let password_hash = SecretString::new(password_hash);
        let role = role.into();
        let id = generate_random_id("usr")?;
        let now = current_unix_secs()?;
        let conn = self.lock_writer().await;
        conn.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                id.as_str(),
                username.as_str(),
                password_hash.as_str(),
                role.as_str(),
                now
            ],
        )
        .await
        .map_err(|err| map_unique_error(err, "username already exists"))?;

        Ok(UserAuthRecord::new(
            UserIdentity::new(id, username, role, now),
            password_hash,
        ))
    }

    /// Looks up a user with their Argon2id `password_hash` strictly for login verification.
    pub async fn find_user_for_login(
        &self,
        username: &str,
    ) -> Result<Option<UserAuthRecord>, CmsError> {
        self.with_reader(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT id, username, password_hash, role, created_at
                     FROM users WHERE username = ?1",
                    params![username],
                )
                .await?;
            rows.next().await?.map(row_to_user_auth).transpose()
        })
        .await
    }

    /// Looks up non-secret user identity by username without selecting `password_hash`.
    pub async fn find_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<UserIdentity>, CmsError> {
        self.with_reader(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT id, username, role, created_at
                     FROM users WHERE username = ?1",
                    params![username],
                )
                .await?;
            rows.next().await?.map(row_to_user_identity).transpose()
        })
        .await
    }

    /// Looks up non-secret user identity by ID without selecting `password_hash`.
    pub async fn find_user_identity_by_id(
        &self,
        user_id: &str,
    ) -> Result<Option<UserIdentity>, CmsError> {
        self.with_reader(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT id, username, role, created_at
                     FROM users WHERE id = ?1",
                    params![user_id],
                )
                .await?;
            rows.next().await?.map(row_to_user_identity).transpose()
        })
        .await
    }

    /// Inserts media asset metadata.
    pub async fn insert_media_asset(
        &self,
        owner_id: impl Into<String>,
        storage_key: impl Into<String>,
        original_filename: impl Into<String>,
        mime_type: impl Into<String>,
        size_bytes: i64,
        sha256_hex: impl Into<String>,
    ) -> Result<MediaRecord, CmsError> {
        let owner_id = owner_id.into();
        let storage_key = storage_key.into();
        let original_filename = original_filename.into();
        let mime_type = mime_type.into();
        let sha256_hex = sha256_hex.into();
        let id = generate_random_id("med")?;
        let now = current_unix_secs()?;
        let conn = self.lock_writer().await;
        conn.execute(
            "INSERT INTO media_assets (
                id, owner_id, storage_key, original_filename, mime_type,
                size_bytes, sha256_hex, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id.as_str(),
                owner_id.as_str(),
                storage_key.as_str(),
                original_filename.as_str(),
                mime_type.as_str(),
                size_bytes,
                sha256_hex.as_str(),
                now
            ],
        )
        .await?;

        Ok(MediaRecord {
            id,
            owner_id,
            storage_key,
            original_filename,
            mime_type,
            size_bytes,
            sha256_hex,
            created_at: now,
        })
    }

    /// Looks up media asset metadata by ID.
    pub async fn get_media_by_id(&self, media_id: &str) -> Result<Option<MediaRecord>, CmsError> {
        self.with_reader(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT id, owner_id, storage_key, original_filename, mime_type,
                            size_bytes, sha256_hex, created_at
                     FROM media_assets WHERE id = ?1",
                    params![media_id],
                )
                .await?;
            match rows.next().await? {
                Some(row) => Ok(Some(MediaRecord {
                    id: row.get(0)?,
                    owner_id: row.get(1)?,
                    storage_key: row.get(2)?,
                    original_filename: row.get(3)?,
                    mime_type: row.get(4)?,
                    size_bytes: row.get(5)?,
                    sha256_hex: row.get(6)?,
                    created_at: row.get(7)?,
                })),
                None => Ok(None),
            }
        })
        .await
    }

    /// Appends a security-relevant event to `audit_logs` (never logs secrets or session tokens).
    pub async fn append_audit_log(
        &self,
        actor_id: impl Into<String>,
        action: impl Into<String>,
        target_id: impl Into<String>,
        request_id: impl Into<String>,
    ) -> Result<AuditLogRecord, CmsError> {
        let actor_id = actor_id.into();
        let action = action.into();
        let target_id = target_id.into();
        let request_id = request_id.into();
        let id = generate_random_id("aud")?;
        let now = current_unix_secs()?;
        let conn = self.lock_writer().await;
        conn.execute(
            "INSERT INTO audit_logs (id, actor_id, action, target_id, request_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id.as_str(),
                actor_id.as_str(),
                action.as_str(),
                target_id.as_str(),
                request_id.as_str(),
                now
            ],
        )
        .await?;

        Ok(AuditLogRecord {
            id,
            actor_id,
            action,
            target_id,
            request_id,
            created_at: now,
        })
    }

    /// Lists recent audit log entries in reverse chronological order.
    pub async fn list_audit_logs(&self, limit: i64) -> Result<Vec<AuditLogRecord>, CmsError> {
        let clamped_limit = limit.clamp(1, 200);
        self.with_reader(async |conn| {
            let mut rows = conn
                .query(
                    "SELECT id, actor_id, action, target_id, request_id, created_at
                     FROM audit_logs
                     ORDER BY rowid DESC
                     LIMIT ?1",
                    params![clamped_limit],
                )
                .await?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().await? {
                out.push(AuditLogRecord {
                    id: row.get(0)?,
                    actor_id: row.get(1)?,
                    action: row.get(2)?,
                    target_id: row.get(3)?,
                    request_id: row.get(4)?,
                    created_at: row.get(5)?,
                });
            }
            Ok(out)
        })
        .await
    }
}

fn row_to_user_identity(row: libsql::Row) -> Result<UserIdentity, CmsError> {
    Ok(UserIdentity::new(
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
    ))
}

fn row_to_user_auth(row: libsql::Row) -> Result<UserAuthRecord, CmsError> {
    Ok(UserAuthRecord::new(
        UserIdentity::new(row.get(0)?, row.get(1)?, row.get(3)?, row.get(4)?),
        SecretString::new(row.get::<String>(2)?),
    ))
}
