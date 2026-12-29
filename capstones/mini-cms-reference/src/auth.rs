//! Stage 2: Argon2id password hashing, signed server-side sessions (`__Host-session`)
//! backed by `secret-primitives`, `token-primitives`, and `ttl-store`, pure RBAC + ABAC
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
use token_primitives::{base64url_decode_fixed, base64url_encode};
use ttl_store::keyed::{BlindedKey, KeyBlinder};
use ttl_store::{
    AtomicMonotonicWatermark, BoundedTtlStore, FutureDeadline, OverflowPolicy, TtlEntry,
};
use zeroize::Zeroizing;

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
/// Redacts `session_id` in `Debug` output and wraps it in [`SecretString`].
pub struct SessionRecord {
    session_id: SecretString,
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

#[derive(Debug)]
struct StoredSession {
    user_id: Arc<str>,
    expires_at: i64,
}

/// Signed server-side session manager with constant-time `DomainHmacVerifier` checks,
/// lock-free `KeyBlinder` HMAC blinding outside `RwLock`, `O(k log n)` bounded TTL eviction
/// via `BoundedTtlStore`, session rotation, and revocation.
#[derive(Debug)]
pub struct SessionManager {
    verifier: DomainHmacVerifier,
    ttl_secs: u64,
    blinder: KeyBlinder<SessionDomain>,
    watermark: AtomicMonotonicWatermark,
    sessions: RwLock<BoundedTtlStore<BlindedKey<SessionDomain>, StoredSession>>,
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        match self.sessions.get_mut() {
            Ok(sessions) => sessions.clear(),
            Err(poisoned) => poisoned.into_inner().clear(),
        }
    }
}

impl SessionManager {
    /// Creates a new `SessionManager` with a fresh OS CSPRNG signing key.
    pub fn try_new(ttl_secs: i64) -> Result<Self, CmsError> {
        if ttl_secs <= 0 {
            return Err(CmsError::BadRequest(Cow::Borrowed(
                "session TTL must be positive",
            )));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key).map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}")))
        })?;
        let blinder = KeyBlinder::try_new().map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}")))
        })?;
        let sessions = BoundedTtlStore::new(DEFAULT_MAX_SESSIONS, OverflowPolicy::RejectOnFull);
        Ok(Self {
            verifier: DomainHmacVerifier::new(SESSION_MAC_DOMAIN, "SessionManager", *key),
            ttl_secs: ttl_secs as u64,
            blinder,
            watermark: AtomicMonotonicWatermark::new(),
            sessions: RwLock::new(sessions),
        })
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
        let candidate_now = self.watermark.effective_now(now_unix);
        let candidate_deadline =
            FutureDeadline::after(candidate_now, self.ttl_secs).ok_or_else(|| {
                CmsError::Internal(Cow::Borrowed(
                    "session expiry timestamp overflowed u64::MAX",
                ))
            })?;
        let _ = i64::try_from(candidate_deadline.as_unix()).map_err(|_| {
            CmsError::Internal(Cow::Borrowed("session expiry timestamp exceeds i64::MAX"))
        })?;

        let effective_now = self.watermark.observe(candidate_now);
        let deadline = FutureDeadline::after(effective_now, self.ttl_secs).ok_or_else(|| {
            CmsError::Internal(Cow::Borrowed(
                "session expiry timestamp overflowed u64::MAX",
            ))
        })?;
        let expires_at = i64::try_from(deadline.as_unix()).map_err(|_| {
            CmsError::Internal(Cow::Borrowed("session expiry timestamp exceeds i64::MAX"))
        })?;

        let mut id_bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *id_bytes).map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}")))
        })?;
        let session_id = SecretString::new(base64url_encode(&*id_bytes));
        let signed = self.sign_session_id(session_id.as_str());

        let blinded = self.blinder.blind(session_id.as_str());
        let stored = StoredSession {
            user_id: Arc::from(user_id),
            expires_at,
        };

        let mut guard = self
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.entry_live(blinded, effective_now) {
            TtlEntry::Occupied(mut occ) => {
                *occ.get_mut() = stored;
                let _ = occ.update_expiry(Some(deadline.as_unix()));
            }
            TtlEntry::Vacant(vac) => {
                vac.insert_deadline(stored, deadline)
                    .map_err(|_| CmsError::Internal(Cow::Borrowed("session capacity exceeded")))?;
            }
        }
        drop(guard);

        Ok((session_id, signed))
    }

    /// Rotates a session (revokes the old session ID if present and issues a fresh one)
    /// to prevent Session Fixation attacks on login.
    pub fn rotate_session(
        &self,
        previous_cookie: Option<&str>,
        user_id: &str,
    ) -> Result<(SecretString, SecretString), CmsError> {
        if let Some(cookie_val) = previous_cookie
            && let Ok(old_id) = self.verify_cookie_signature(cookie_val)
        {
            self.revoke_session(old_id);
        }
        self.create_session(user_id)
    }

    /// Verifies the signed cookie's HMAC-SHA256 tag in constant time and validates
    /// the server-side session record + expiration.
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
        let effective_now = self.watermark.observe(now_unix);
        let blinded = self.blinder.blind(session_id);
        let (user_id, expires_at) = {
            let guard = self
                .sessions
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let stored = guard
                .get_live(&blinded, effective_now)
                .ok_or(CmsError::Unauthorized)?;
            (Arc::clone(&stored.user_id), stored.expires_at)
        };
        Ok(SessionRecord {
            session_id: SecretString::new(session_id),
            user_id,
            expires_at,
        })
    }

    /// Immediately revokes a session on logout.
    pub fn revoke_session(&self, session_id: &str) {
        let blinded = self.blinder.blind(session_id);
        let mut guard = self
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.remove(&blinded);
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
    user_id: String,
    username: String,
    role: Role,
    session_id: SecretString,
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
            user_id,
            username,
            role,
            session_id: session.session_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_manager_blocks_read_only_clock_rollback_revival_and_overflow() {
        let manager = SessionManager::try_new(60).unwrap();
        let (_sid, cookie) = manager.create_session_at("user-1", 1_000).unwrap();

        let live = manager
            .verify_session_cookie_at(cookie.as_str(), 1_059)
            .unwrap();
        assert_eq!(live.user_id(), "user-1");
        assert_eq!(live.expires_at(), 1_060);

        // Read-only verify at expiry boundary advances the atomic watermark to 1_060.
        assert!(matches!(
            manager.verify_session_cookie_at(cookie.as_str(), 1_060),
            Err(CmsError::Unauthorized)
        ));
        // Clock rollback to 1_010 must NOT revive the expired unpruned session.
        assert!(matches!(
            manager.verify_session_cookie_at(cookie.as_str(), 1_010),
            Err(CmsError::Unauthorized)
        ));

        // Creating a session with a rolled-back timestamp derives its deadline from effective_now (1_060 + 60 = 1_120).
        let (_sid2, cookie2) = manager.create_session_at("user-2", 1_000).unwrap();
        let live2 = manager
            .verify_session_cookie_at(cookie2.as_str(), 1_119)
            .unwrap();
        assert_eq!(live2.expires_at(), 1_120);

        // Overflow at u64::MAX and i64::MAX must fail closed without poisoning the watermark.
        assert!(matches!(
            manager.create_session_at("user-u64-overflow", u64::MAX),
            Err(CmsError::Internal(_))
        ));
        assert!(matches!(
            manager.create_session_at("user-i64-overflow", i64::MAX as u64),
            Err(CmsError::Internal(_))
        ));
        // Manager remains healthy after rejected overflow attempts.
        let (_sid3, cookie3) = manager.create_session_at("user-3", 1_200).unwrap();
        assert_eq!(
            manager
                .verify_session_cookie_at(cookie3.as_str(), 1_200)
                .unwrap()
                .user_id(),
            "user-3"
        );
    }
}
