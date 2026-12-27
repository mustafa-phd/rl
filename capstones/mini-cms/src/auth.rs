//! Stage 2: Argon2id password hashing, signed server-side sessions (`__Host-session`),
//! pure RBAC + ABAC authorization policy, and verified Axum `AuthenticatedActor` extractor.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::{FromRef, FromRequestParts};
use axum::http::header::COOKIE;
use axum::http::request::Parts;
use base64ct::{Base64UrlUnpadded, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::db::{CmsStore, current_unix_secs};
use crate::error::CmsError;

type HmacSha256 = Hmac<Sha256>;

/// Default hardened session cookie name (`__Host-` prefix enforces `Secure` + `Path=/`).
pub const SESSION_COOKIE_NAME: &str = "__Host-session";

/// Default maximum active sessions held in memory.
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;

/// Minimum password length enforced during user registration.
pub const MIN_PASSWORD_LEN: usize = 10;

/// Domain separation label for session cookie MAC computation.
const SESSION_MAC_DOMAIN: &[u8] = b"mini-cms:session-cookie:v1:";

/// User roles in ascending privilege order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Author,
    Editor,
    Admin,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Author => "author",
            Self::Editor => "editor",
            Self::Admin => "admin",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CmsError> {
        match raw {
            "viewer" => Ok(Self::Viewer),
            "author" => Ok(Self::Author),
            "editor" => Ok(Self::Editor),
            "admin" => Ok(Self::Admin),
            _ => Err(CmsError::Internal(format!("unknown role: {raw}"))),
        }
    }
}

/// Capabilities and resource-scoped actions checked by [`can_perform`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'a> {
    ReadPublished,
    CreatePost,
    EditPost { author_id: &'a str },
    DeletePost { author_id: &'a str },
    PublishPost,
    UploadMedia,
    ManageTaxonomy,
    ManageUsers,
    ReadAuditLogs,
}

/// Pure RBAC + ABAC policy function evaluated before touching privileged resources.
pub fn can_perform(actor_id: &str, role: Role, action: Action<'_>) -> bool {
    match (role, action) {
        (_, Action::ReadPublished) => true,
        (Role::Admin, _) => true,
        (
            Role::Editor,
            Action::CreatePost
            | Action::EditPost { .. }
            | Action::DeletePost { .. }
            | Action::PublishPost
            | Action::UploadMedia
            | Action::ManageTaxonomy,
        ) => true,
        (Role::Author, Action::CreatePost | Action::UploadMedia) => true,
        (Role::Author, Action::EditPost { author_id } | Action::DeletePost { author_id }) => {
            actor_id == author_id
        }
        _ => false,
    }
}

/// Hashes a password with **Argon2id** using a fresh 128-bit OS CSPRNG salt.
pub fn hash_password(password: &str) -> Result<String, CmsError> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(CmsError::BadRequest(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    let mut salt_bytes = [0u8; 16];
    getrandom::fill(&mut salt_bytes)
        .map_err(|err| CmsError::Internal(format!("OS CSPRNG unavailable: {err}")))?;
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|err| CmsError::Internal(format!("salt encoding failed: {err}")))?;
    let argon2 = build_argon2()?;
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| CmsError::Internal(format!("password hashing failed: {err}")))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a stored Argon2id PHC hash string.
pub fn verify_password(password: &str, stored_phc_hash: &str) -> Result<bool, CmsError> {
    let parsed = PasswordHash::new(stored_phc_hash)
        .map_err(|_| CmsError::Internal("corrupted password hash".to_string()))?;
    let argon2 = build_argon2()?;
    Ok(argon2.verify_password(password.as_bytes(), &parsed).is_ok())
}

fn build_argon2() -> Result<Argon2<'static>, CmsError> {
    // Balanced Argon2id parameters (19 MiB, 2 iterations, 1 lane) suitable for fast tests & CI
    // while exercising real memory-hard Argon2id hashing.
    let params = Params::new(19 * 1024, 2, 1, None)
        .map_err(|err| CmsError::Internal(format!("invalid Argon2 params: {err}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Secret signing key zeroized automatically on drop and redacted in `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningKey([u8; 32]);

impl SigningKey {
    /// Generates a fresh 256-bit signing key from the OS CSPRNG.
    pub fn generate() -> Result<Self, CmsError> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)
            .map_err(|err| CmsError::Internal(format!("OS CSPRNG unavailable: {err}")))?;
        Ok(Self(bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey([REDACTED])")
    }
}

/// Server-side session record stored in [`SessionManager`].
#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub session_id: String,
    pub user_id: String,
    pub expires_at: i64,
}

/// Signed server-side session manager with constant-time MAC verification,
/// bounded capacity, session rotation, and instant revocation.
pub struct SessionManager {
    signing_key: SigningKey,
    ttl_secs: i64,
    max_sessions: usize,
    sessions: RwLock<HashMap<String, SessionRecord>>,
}

impl SessionManager {
    /// Creates a new `SessionManager` with a fresh OS CSPRNG signing key.
    pub fn try_new(ttl_secs: i64) -> Result<Self, CmsError> {
        if ttl_secs <= 0 {
            return Err(CmsError::BadRequest(
                "session TTL must be positive".to_string(),
            ));
        }
        Ok(Self {
            signing_key: SigningKey::generate()?,
            ttl_secs,
            max_sessions: DEFAULT_MAX_SESSIONS,
            sessions: RwLock::new(HashMap::new()),
        })
    }

    /// Issues a brand-new server-side session and returns `(session_id, signed_cookie_value)`.
    pub async fn create_session(&self, user_id: &str) -> Result<(String, String), CmsError> {
        let mut id_bytes = [0u8; 32];
        getrandom::fill(&mut id_bytes)
            .map_err(|err| CmsError::Internal(format!("OS CSPRNG unavailable: {err}")))?;
        let session_id = Base64UrlUnpadded::encode_string(&id_bytes);
        let now = current_unix_secs();
        let expires_at = now.saturating_add(self.ttl_secs);

        let mut guard = self.sessions.write().await;
        guard.retain(|_, rec| rec.expires_at > now);
        if guard.len() >= self.max_sessions {
            return Err(CmsError::Internal("session capacity exceeded".to_string()));
        }
        guard.insert(
            session_id.clone(),
            SessionRecord {
                session_id: session_id.clone(),
                user_id: user_id.to_string(),
                expires_at,
            },
        );
        drop(guard);

        let signed = self.sign_session_id(&session_id)?;
        Ok((session_id, signed))
    }

    /// Rotates a session (revokes the old session ID if present and issues a fresh one)
    /// to prevent Session Fixation attacks on login.
    pub async fn rotate_session(
        &self,
        previous_cookie: Option<&str>,
        user_id: &str,
    ) -> Result<(String, String), CmsError> {
        if let Some(cookie_val) = previous_cookie
            && let Ok(old_id) = self.verify_cookie_signature(cookie_val)
        {
            self.revoke_session(&old_id).await;
        }
        self.create_session(user_id).await
    }

    /// Verifies the signed cookie's HMAC-SHA256 tag in constant time and validates
    /// the server-side session record + expiration.
    pub async fn verify_session_cookie(
        &self,
        signed_value: &str,
    ) -> Result<SessionRecord, CmsError> {
        let session_id = self.verify_cookie_signature(signed_value)?;
        let now = current_unix_secs();
        let guard = self.sessions.read().await;
        let record = guard.get(&session_id).ok_or(CmsError::Unauthorized)?;
        if record.expires_at <= now {
            return Err(CmsError::Unauthorized);
        }
        Ok(record.clone())
    }

    /// Immediately revokes a session on logout.
    pub async fn revoke_session(&self, session_id: &str) {
        let mut guard = self.sessions.write().await;
        guard.remove(session_id);
    }

    /// Formats a hardened `Set-Cookie` header value (`HttpOnly; Secure; SameSite=Lax`).
    pub fn format_set_cookie(&self, signed_value: &str) -> String {
        format!(
            "{SESSION_COOKIE_NAME}={signed_value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={}",
            self.ttl_secs
        )
    }

    /// Formats a `Set-Cookie` header that clears the session cookie on logout.
    pub fn format_clear_cookie(&self) -> String {
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0")
    }

    fn sign_session_id(&self, session_id: &str) -> Result<String, CmsError> {
        let mac = self.compute_mac(session_id.as_bytes())?;
        let mac_b64 = Base64UrlUnpadded::encode_string(&mac);
        Ok(format!("{session_id}.{mac_b64}"))
    }

    fn verify_cookie_signature(&self, signed_value: &str) -> Result<String, CmsError> {
        let (session_id, mac_b64) = signed_value.split_once('.').ok_or(CmsError::Unauthorized)?;
        if session_id.is_empty() || mac_b64.is_empty() {
            return Err(CmsError::Unauthorized);
        }
        let mut provided_mac = [0u8; 32];
        let decoded = Base64UrlUnpadded::decode(mac_b64, &mut provided_mac)
            .map_err(|_| CmsError::Unauthorized)?;
        if decoded.len() != 32 {
            return Err(CmsError::Unauthorized);
        }
        let expected_mac = self.compute_mac(session_id.as_bytes())?;
        if bool::from(expected_mac.ct_eq(&provided_mac)) {
            Ok(session_id.to_string())
        } else {
            Err(CmsError::Unauthorized)
        }
    }

    fn compute_mac(&self, session_id_bytes: &[u8]) -> Result<[u8; 32], CmsError> {
        let mut mac = HmacSha256::new_from_slice(self.signing_key.as_bytes())
            .map_err(|_| CmsError::Internal("HMAC init failed".to_string()))?;
        mac.update(SESSION_MAC_DOMAIN);
        mac.update(session_id_bytes);
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

/// Extracts the value of [`SESSION_COOKIE_NAME`] from a raw HTTP `Cookie` header.
pub fn extract_session_cookie_value(cookie_header: &str) -> Option<&str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((name, val)) = trimmed.split_once('=')
            && name.trim() == SESSION_COOKIE_NAME
        {
            return Some(val.trim());
        }
    }
    None
}

/// Verified authenticated actor derived strictly from a signed server-side session cookie
/// and a live database user lookup (private fields prevent caller-forged roles/identities).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedActor {
    user_id: String,
    username: String,
    role: Role,
    session_id: String,
}

impl AuthenticatedActor {
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub const fn role(&self) -> Role {
        self.role
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Evaluates [`can_perform`] for this authenticated actor.
    pub fn can(&self, action: Action<'_>) -> bool {
        can_perform(&self.user_id, self.role, action)
    }
}

/// Shared auth dependencies required by the [`AuthenticatedActor`] Axum extractor.
#[derive(Clone)]
pub struct AuthContext {
    pub store: Arc<CmsStore>,
    pub sessions: Arc<SessionManager>,
}

impl<S> FromRequestParts<S> for AuthenticatedActor
where
    AuthContext: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = CmsError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = AuthContext::from_ref(state);
        let cookie_header = parts
            .headers
            .get(COOKIE)
            .and_then(|v| v.to_str().ok())
            .ok_or(CmsError::Unauthorized)?;
        let cookie_val =
            extract_session_cookie_value(cookie_header).ok_or(CmsError::Unauthorized)?;
        let session = auth.sessions.verify_session_cookie(cookie_val).await?;
        let user = auth
            .store
            .find_user_by_id(&session.user_id)
            .await?
            .ok_or(CmsError::Unauthorized)?;
        let role = Role::parse(&user.role)?;
        Ok(Self {
            user_id: user.id,
            username: user.username,
            role,
            session_id: session.session_id,
        })
    }
}
