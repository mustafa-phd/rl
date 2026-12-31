//! Stage 2: Argon2id password hashing, signed server-side sessions (`__Host-session`)
//! backed by `secret-primitives`, `token-primitives`, and `session-primitives`, pure RBAC + ABAC
//! authorization policy, and verified Axum [`AuthenticatedActor`] extractor.

use std::borrow::Cow;
use std::fmt;
use std::sync::{Arc, RwLock};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::{FromRef, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::header::COOKIE;
use axum::http::request::Parts;
use secret_primitives::SecretString;
use secret_primitives::hmac_framing::DomainHmacVerifier;
use serde::Serialize;
use session_primitives::{
    BlindedSessionRegistry, CookieSameSite, KeyBlinder, SessionRegistryError, SessionStatus,
    format_clear_cookie_header, format_set_cookie_header,
};
use token_primitives::{base64url_decode_fixed, base64url_encode};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::db::CmsStore;
use crate::error::CmsError;
use crate::util::current_unix_secs_u64;

/// Default hardened session cookie name (`__Host-` prefix enforces `Secure` + `Path=/`).
pub const SESSION_COOKIE_NAME: &str = "__Host-session";

/// Default maximum active sessions held in memory.
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;

/// Minimum password length enforced during user registration.
pub const MIN_PASSWORD_LEN: usize = 10;

/// Domain separation label for session cookie MAC computation.
const SESSION_MAC_DOMAIN: &[u8] = b"mini-cms:session-cookie:v1";

ttl_store::define_key_domains! {
    SessionDomain => b"mini-cms.session.v1",
}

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
            _ => Err(CmsError::Internal(Cow::Owned(format!(
                "unknown role: {raw}"
            )))),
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
        return Err(CmsError::BadRequest(Cow::Borrowed(
            "password must be at least 10 characters",
        )));
    }
    let mut salt_bytes = Zeroizing::new([0u8; 16]);
    getrandom::fill(&mut *salt_bytes)
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}"))))?;
    let salt = SaltString::encode_b64(&*salt_bytes)
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("salt encoding failed: {err}"))))?;
    let argon2 = build_argon2()?;
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("password hashing failed: {err}"))))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a stored Argon2id PHC hash string.
pub fn verify_password(password: &str, stored_phc_hash: &str) -> Result<bool, CmsError> {
    let parsed = PasswordHash::new(stored_phc_hash)
        .map_err(|_| CmsError::Internal(Cow::Borrowed("corrupted password hash")))?;
    let argon2 = build_argon2()?;
    Ok(argon2.verify_password(password.as_bytes(), &parsed).is_ok())
}

fn build_argon2() -> Result<Argon2<'static>, CmsError> {
    let params = Params::new(19 * 1024, 2, 1, None)
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("invalid Argon2 params: {err}"))))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Verified server-side session record returned by [`SessionManager::verify_session_cookie`].
///
/// Redacts `session_id` in `Debug` output and shares a zeroizing `Arc<SecretString>` handle
/// allocated once at session creation (zero heap allocations per verified request).
#[derive(Clone)]
pub struct SessionRecord {
    session_id: Arc<SecretString>,
    user_id: Arc<str>,
    expires_at: i64,
}

impl SessionRecord {
    pub fn session_id(&self) -> &str {
        self.session_id.as_str()
    }

    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub const fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRecord")
            .field("session_id", &"[REDACTED]")
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Signed server-side session manager with constant-time `DomainHmacVerifier` checks,
/// an immutable [`KeyBlinder`] held outside [`RwLock`] for lock-free HMAC blinding,
/// single-lock atomic rotation via [`BlindedSessionRegistry`], and zero-allocation verification.
#[derive(Debug)]
pub struct SessionManager {
    verifier: DomainHmacVerifier,
    blinder: KeyBlinder<SessionDomain>,
    ttl_secs: u64,
    sessions: RwLock<BlindedSessionRegistry<SessionDomain, SessionRecord>>,
    #[cfg(test)]
    write_lock_count: std::sync::atomic::AtomicUsize,
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.sessions.write() {
            guard.clear();
        }
    }
}

impl ZeroizeOnDrop for SessionManager {}

impl SessionManager {
    /// Creates a new `SessionManager` with a fresh OS CSPRNG signing key.
    pub fn try_new(ttl_secs: i64) -> Result<Self, CmsError> {
        Self::try_with_capacity(DEFAULT_MAX_SESSIONS, ttl_secs)
    }

    pub(crate) fn try_with_capacity(max_sessions: usize, ttl_secs: i64) -> Result<Self, CmsError> {
        if ttl_secs <= 0 {
            return Err(SessionRegistryError::InvalidTtl.into());
        }
        let ttl_u64 = ttl_secs as u64;
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key).map_err(|_| SessionRegistryError::RngUnavailable)?;
        let (blinder, sessions) =
            BlindedSessionRegistry::try_split_with_capacity(max_sessions, ttl_u64)?;
        Ok(Self {
            verifier: DomainHmacVerifier::new(SESSION_MAC_DOMAIN, "SessionManager", *key),
            blinder,
            ttl_secs: ttl_u64,
            sessions: RwLock::new(sessions),
            #[cfg(test)]
            write_lock_count: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    #[inline]
    fn write_sessions(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, BlindedSessionRegistry<SessionDomain, SessionRecord>> {
        #[cfg(test)]
        self.write_lock_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Issues a brand-new server-side session and returns `(session_id, signed_cookie_value)`.
    pub fn create_session(&self, user_id: &str) -> Result<(SecretString, SecretString), CmsError> {
        let now = current_unix_secs_u64()?;
        self.create_session_at(user_id, now)
    }

    pub(crate) fn create_session_at(
        &self,
        user_id: &str,
        now_unix: u64,
    ) -> Result<(SecretString, SecretString), CmsError> {
        self.rotate_session_at(None, user_id, now_unix)
    }

    /// Rotates a session (atomically replacing any live old session or registering cleanly
    /// inside a single write lock with lock-free HMAC blinding) to prevent Session Fixation.
    pub fn rotate_session(
        &self,
        previous_cookie: Option<&str>,
        user_id: &str,
    ) -> Result<(SecretString, SecretString), CmsError> {
        let now = current_unix_secs_u64()?;
        self.rotate_session_at(previous_cookie, user_id, now)
    }

    pub(crate) fn rotate_session_at(
        &self,
        previous_cookie: Option<&str>,
        user_id: &str,
        now_unix: u64,
    ) -> Result<(SecretString, SecretString), CmsError> {
        let old_key = previous_cookie
            .and_then(|cookie_val| self.verify_cookie_signature(cookie_val).ok())
            .filter(|old_id| !old_id.trim().is_empty())
            .map(|old_id| self.blinder.blind(old_id));

        let mut id_bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *id_bytes).map_err(|_| SessionRegistryError::RngUnavailable)?;
        let raw_sid = base64url_encode(&*id_bytes);
        let signed = self.sign_session_id(&raw_sid);
        let new_key = self.blinder.blind(&raw_sid);
        let shared_sid = Arc::new(SecretString::new(raw_sid.as_str()));
        let session_id = SecretString::new(raw_sid);
        let user_id: Arc<str> = Arc::from(user_id);

        let mut guard = self.write_sessions();
        let deadline_unix = guard
            .effective_now(now_unix)
            .checked_add(self.ttl_secs)
            .ok_or(SessionRegistryError::InvalidTtl)?;
        let expires_at =
            i64::try_from(deadline_unix).map_err(|_| SessionRegistryError::InvalidTtl)?;
        let stored = SessionRecord {
            session_id: shared_sid,
            user_id,
            expires_at,
        };
        match old_key.as_ref() {
            Some(old_k) => match guard.verify_status_blinded(old_k, now_unix) {
                SessionStatus::Live(_) => {
                    guard.rotate_blinded(old_k, &new_key, now_unix, |_| stored)?
                }
                SessionStatus::Expired => {
                    let _ = guard.revoke_blinded(old_k);
                    guard.register_blinded(&new_key, stored, now_unix)?;
                }
                SessionStatus::Unknown => guard.register_blinded(&new_key, stored, now_unix)?,
            },
            None => guard.register_blinded(&new_key, stored, now_unix)?,
        }
        drop(guard);

        Ok((session_id, signed))
    }

    /// Verifies the signed cookie's HMAC-SHA256 tag in constant time and validates
    /// the server-side session record + expiration with lock-free blinding and zero heap allocations.
    pub fn verify_session_cookie(&self, signed_value: &str) -> Result<SessionRecord, CmsError> {
        let now = current_unix_secs_u64()?;
        self.verify_session_cookie_at(signed_value, now)
    }

    pub(crate) fn verify_session_cookie_at(
        &self,
        signed_value: &str,
        now_unix: u64,
    ) -> Result<SessionRecord, CmsError> {
        let session_id = self.verify_cookie_signature(signed_value)?;
        if session_id.trim().is_empty() {
            return Err(CmsError::Unauthorized);
        }
        // Compute HMAC-SHA256 blinded key outside the RwLock.
        let blinded_key = self.blinder.blind(session_id);
        let guard = self
            .sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .verify_blinded(&blinded_key, now_unix)
            .cloned()
            .ok_or(CmsError::Unauthorized)
    }

    /// Immediately revokes a session on logout with lock-free HMAC blinding.
    pub fn revoke_session(&self, session_id: &str) {
        if session_id.trim().is_empty() {
            return;
        }
        let blinded_key = self.blinder.blind(session_id);
        let mut guard = self.write_sessions();
        let _ = guard.revoke_blinded(&blinded_key);
    }

    /// Formats a hardened `Set-Cookie` header value (`HttpOnly; Secure; SameSite=Lax`)
    /// after validating `signed_value` against RFC 6265 `cookie-octet` rules, returning a
    /// redacted, zeroizing [`SecretString`].
    pub fn format_set_cookie(&self, signed_value: &str) -> Result<SecretString, CmsError> {
        format_set_cookie_header(
            SESSION_COOKIE_NAME,
            signed_value,
            CookieSameSite::Lax,
            true,
            self.ttl_secs,
        )
        .map_err(|_| CmsError::BadRequest(Cow::Borrowed("invalid session cookie value")))
    }

    /// Formats a `Set-Cookie` header that clears the session cookie on logout via `session_primitives`.
    pub fn format_clear_cookie(&self) -> String {
        format_clear_cookie_header(SESSION_COOKIE_NAME, CookieSameSite::Lax, true)
            .unwrap_or_default()
    }

    fn sign_session_id(&self, session_id: &str) -> SecretString {
        let tag = self.verifier.compute_tag(&[session_id.as_bytes()]);
        let mac_b64 = base64url_encode(tag.as_slice());
        SecretString::new(format!("{session_id}.{mac_b64}"))
    }

    fn verify_cookie_signature<'a>(&self, signed_value: &'a str) -> Result<&'a str, CmsError> {
        let (session_id, mac_b64) = signed_value.split_once('.').ok_or(CmsError::Unauthorized)?;
        if session_id.is_empty() || mac_b64.is_empty() {
            return Err(CmsError::Unauthorized);
        }
        let provided_mac =
            base64url_decode_fixed::<32>(mac_b64).map_err(|_| CmsError::Unauthorized)?;
        if self
            .verifier
            .verify_tag(&[session_id.as_bytes()], &provided_mac)
        {
            Ok(session_id)
        } else {
            Err(CmsError::Unauthorized)
        }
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

/// Extracts the value of [`SESSION_COOKIE_NAME`] across all `Cookie` headers
/// (supporting HTTP/2 split `Cookie` header frames per RFC 9113 §8.2.3).
pub fn extract_session_cookie_from_headers(headers: &HeaderMap) -> Option<&str> {
    for header_val in headers.get_all(COOKIE) {
        if let Ok(raw) = header_val.to_str()
            && let Some(cookie) = extract_session_cookie_value(raw)
        {
            return Some(cookie);
        }
    }
    None
}

/// Verified authenticated actor derived strictly from a signed server-side session cookie
/// and a live database user lookup (private fields prevent caller-forged roles/identities).
pub struct AuthenticatedActor {
    user_id: Arc<str>,
    username: String,
    role: Role,
    session_id: Arc<SecretString>,
}

impl fmt::Debug for AuthenticatedActor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedActor")
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("session_id", &"[REDACTED]")
            .finish()
    }
}

impl AuthenticatedActor {
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Returns a zero-allocation reference-counted handle to the actor's user ID.
    pub fn user_id_arc(&self) -> Arc<str> {
        Arc::clone(&self.user_id)
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub const fn role(&self) -> Role {
        self.role
    }

    pub fn session_id(&self) -> &str {
        self.session_id.as_str()
    }

    /// Evaluates [`can_perform`] for this authenticated actor.
    pub fn can(&self, action: Action<'_>) -> bool {
        can_perform(&self.user_id, self.role, action)
    }
}

/// Shared auth dependencies required by the [`AuthenticatedActor`] Axum extractor.
#[derive(Clone)]
pub struct AuthContext {
    store: Arc<CmsStore>,
    sessions: Arc<SessionManager>,
}

impl AuthContext {
    pub(crate) fn new(store: Arc<CmsStore>, sessions: Arc<SessionManager>) -> Self {
        Self { store, sessions }
    }
}

impl<S> FromRequestParts<S> for AuthenticatedActor
where
    AuthContext: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = CmsError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = AuthContext::from_ref(state);
        let cookie_val =
            extract_session_cookie_from_headers(&parts.headers).ok_or(CmsError::Unauthorized)?;
        let session = auth.sessions.verify_session_cookie(cookie_val)?;
        let user = auth
            .store
            .find_user_identity_by_id(session.user_id())
            .await?
            .ok_or(CmsError::Unauthorized)?;
        let (user_id, username, role_raw) = user.into_parts();
        let role = Role::parse(&role_raw)?;
        Ok(Self {
            user_id: Arc::from(user_id),
            username,
            role,
            session_id: session.session_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn session_manager_blocks_clock_rollback_revival_after_prune_and_overflow() {
        let manager = SessionManager::try_new(60).unwrap();
        let (_sid, cookie) = manager.create_session_at("user-1", 1_000).unwrap();
        let c = cookie.as_str();
        let live = manager.verify_session_cookie_at(c, 1_059).unwrap();
        assert_eq!((live.user_id(), live.expires_at()), ("user-1", 1_060));
        assert!(matches!(
            manager.verify_session_cookie_at(c, 1_060),
            Err(CmsError::Unauthorized)
        ));
        assert!(manager.verify_session_cookie_at(c, 1_010).is_ok());
        assert_eq!(manager.write_sessions().prune_expired(1_060), 1);
        assert!(matches!(
            manager.verify_session_cookie_at(c, 1_010),
            Err(CmsError::Unauthorized)
        ));
        let (_sid2, cookie2) = manager.create_session_at("user-2", 1_000).unwrap();
        let live2 = manager
            .verify_session_cookie_at(cookie2.as_str(), 1_119)
            .unwrap();
        assert_eq!(live2.expires_at(), 1_120);
        assert!(matches!(
            manager.create_session_at("u1", u64::MAX),
            Err(CmsError::Session(SessionRegistryError::InvalidTtl))
        ));
        assert!(matches!(
            manager.create_session_at("u2", i64::MAX as u64),
            Err(CmsError::Session(SessionRegistryError::InvalidTtl))
        ));
        let (_sid3, cookie3) = manager.create_session_at("user-3", 1_200).unwrap();
        assert_eq!(
            manager
                .verify_session_cookie_at(cookie3.as_str(), 1_200)
                .unwrap()
                .user_id(),
            "user-3"
        );
    }

    #[test]
    fn verify_reuses_shared_secret_string_and_rotate_uses_single_write_lock() {
        let manager = SessionManager::try_with_capacity(1, 60).unwrap();
        let (sid1, cookie1) = manager.create_session_at("user-1", 1_000).unwrap();
        let rec1 = manager
            .verify_session_cookie_at(cookie1.as_str(), 1_010)
            .unwrap();
        let rec2 = manager
            .verify_session_cookie_at(cookie1.as_str(), 1_020)
            .unwrap();
        assert_eq!(rec1.session_id(), sid1.as_str());
        assert!(Arc::ptr_eq(&rec1.session_id, &rec2.session_id));

        let before = manager.write_lock_count.load(Ordering::Relaxed);
        let (sid2, cookie2) = manager
            .rotate_session_at(Some(cookie1.as_str()), "user-1", 1_030)
            .unwrap();
        assert_eq!(manager.write_lock_count.load(Ordering::Relaxed) - before, 1);
        assert_ne!(sid1.as_str(), sid2.as_str());
        assert!(matches!(
            manager.verify_session_cookie_at(cookie1.as_str(), 1_030),
            Err(CmsError::Unauthorized)
        ));
        assert_eq!(
            manager
                .verify_session_cookie_at(cookie2.as_str(), 1_030)
                .unwrap()
                .user_id(),
            "user-1"
        );

        let guard = manager
            .sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(guard.blinder().is_none());
    }
}
