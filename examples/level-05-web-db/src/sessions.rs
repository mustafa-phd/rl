//! الدرس 5.4: الجلسات الخادمية والموقَّعة (`Signed Server-Side Sessions`) —
//! ملفات تعريف ارتباط محصَّنة بسمات `HttpOnly` و`SameSite` (`Lax`/`Strict`) و`Secure`، توقيع `HMAC-SHA256`
//! فوق `PAE` مع تحقق ثابت الزمن (`subtle::ConstantTimeEq`)، مخزن خادمي محدود السعة بـ `TTL`
//! (`KeyedTtlStore`)، تدوير الجلسة لمنع تثبيت الجلسة (`Session Fixation`)، وإلغاء فوري عند تسجيل الخروج.

use std::fmt;
use std::sync::Arc;

use secret_primitives::{CtDigest32, SecretString};
use subtle::ConstantTimeEq;
use thiserror::Error;
use token_primitives::{Hs256Key, base64url_decode_fixed, base64url_encode, compute_hs256_mac_pae};
use ttl_store::keyed::KeyedTtlStore;
use ttl_store::{MonotonicWatermark, OverflowPolicy, TtlEntry};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::key_domains::SessionKeyDomain;

const SESSION_COOKIE_DOMAIN: &[u8] = b"level-05:session-cookie:v1";

/// الحد الأدنى لإنتروبيا معرّف الجلسة (32 بايت = 256 بت).
pub const SESSION_ID_ENTROPY_BYTES: usize = 32;

/// السقف الافتراضي لعدد الجلسات النشطة في [`SessionStore`].
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;

/// سياسة `SameSite` لملف تعريف ارتباط الجلسة (ترفض `None` افتراضيًا لحماية CSRF).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    Lax,
    Strict,
}

impl SameSite {
    /// يعيد التمثيل النصي القياسي لسمة `SameSite`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
        }
    }
}

/// أخطاء تهيئة وإصدار والتحقق من جلسات ملفات تعريف الارتباط.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SessionError {
    #[error("invalid cookie name or attribute")]
    InvalidCookieConfig,
    #[error("subject must not be empty")]
    EmptySubject,
    #[error("malformed or tampered session cookie")]
    InvalidCookie,
    #[error("session not found or revoked")]
    UnknownSession,
    #[error("session has expired")]
    Expired,
    #[error("session store capacity exceeded")]
    CapacityExceeded,
    #[error("OS CSPRNG unavailable while initializing session store")]
    RngUnavailable,
}

/// تهيئة ملف تعريف ارتباط الجلسة (الاسم، `SameSite`، `Secure`، ومدة الصلاحية `TTL`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCookieConfig {
    name: String,
    same_site: SameSite,
    secure: bool,
    ttl_secs: u64,
}

impl SessionCookieConfig {
    /// ينشئ تهيئة ملف تعريف ارتباط جلسة محصّنة (`__Host-session`, `HttpOnly`, `Secure`, `SameSite=Lax`).
    pub fn hardened_default(ttl_secs: u64) -> Self {
        Self {
            name: "__Host-session".to_string(),
            same_site: SameSite::Lax,
            secure: true,
            ttl_secs: ttl_secs.max(1),
        }
    }

    /// ينشئ تهيئة ملف تعريف ارتباط جلسة مخصّصة بعد التحقق من صحة اسم ملف تعريف الارتباط وقواعد بادئة `__Host-`.
    pub fn try_new(
        name: impl Into<String>,
        same_site: SameSite,
        secure: bool,
        ttl_secs: u64,
    ) -> Result<Self, SessionError> {
        let name = name.into();
        let valid_name = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !valid_name || ttl_secs == 0 {
            return Err(SessionError::InvalidCookieConfig);
        }
        if name.starts_with("__Host-") && !secure {
            return Err(SessionError::InvalidCookieConfig);
        }
        Ok(Self {
            name,
            same_site,
            secure,
            ttl_secs,
        })
    }

    /// يعيد اسم ملف تعريف الارتباط.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// يعيد سياسة `SameSite`.
    pub const fn same_site(&self) -> SameSite {
        self.same_site
    }

    /// يعيد `true` إذا كانت سمة `Secure` مفعّلة.
    pub const fn is_secure(&self) -> bool {
        self.secure
    }

    /// يعيد مدة صلاحية الجلسة بالثواني.
    pub const fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    /// يبني قيمة ترويسة `Set-Cookie` شاملةً `HttpOnly` و`SameSite` و`Path=/` و`Max-Age`.
    pub fn format_set_cookie(&self, signed_value: &str) -> String {
        let secure_attr = if self.secure { "; Secure" } else { "" };
        format!(
            "{}={signed_value}; Path=/; HttpOnly{secure_attr}; SameSite={}; Max-Age={}",
            self.name,
            self.same_site.as_str(),
            self.ttl_secs
        )
    }

    /// يبني قيمة ترويسة `Set-Cookie` لمسح ملف تعريف الارتباط عند تسجيل الخروج (`Max-Age=0`).
    pub fn format_clear_cookie(&self) -> String {
        let secure_attr = if self.secure { "; Secure" } else { "" };
        format!(
            "{}=; Path=/; HttpOnly{secure_attr}; SameSite={}; Max-Age=0",
            self.name,
            self.same_site.as_str()
        )
    }
}

/// قيمة ملف تعريف ارتباط جلسة موقَّعة وترويسة `Set-Cookie` المقابلة لها، تُصفَّر من الذاكرة عند الإسقاط.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IssuedSessionCookie {
    cookie_value: SecretString,
    set_cookie_header: SecretString,
}

impl IssuedSessionCookie {
    /// يعيد القيمة الموقَّعة (`<sid_b64>.<mac_b64>`) لاختبار إرسالها في ترويسة `Cookie`.
    pub fn cookie_value(&self) -> &str {
        self.cookie_value.as_str()
    }

    /// يعيد ترويسة `Set-Cookie` الجاهزة للإرسال إلى المتصفح (`HttpOnly; Secure; SameSite=...`).
    pub fn set_cookie_header(&self) -> &str {
        self.set_cookie_header.as_str()
    }
}

impl fmt::Debug for IssuedSessionCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedSessionCookie([REDACTED])")
    }
}

/// جلسة موثَّقة مستخرَجة من [`SessionStore::verify_cookie`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedSession<'a> {
    subject: &'a str,
    expires_at_unix: u64,
}

impl<'a> VerifiedSession<'a> {
    /// يعيد معرّف المستخدم الموثَّق المرتبط بالجلسة.
    pub const fn subject(&self) -> &'a str {
        self.subject
    }

    /// يعيد طابع انتهاء صلاحية الجلسة بالثواني منذ `UNIX_EPOCH`.
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }
}

#[derive(Debug, Clone)]
struct SessionRecord {
    subject: Arc<str>,
    expires_at_unix: u64,
}

/// يوقّع معرّف جلسة مُرمَّزًا بـ `Base64url` عبر `HMAC-SHA256` فوق `PAE` مربوطًا باسم ملف تعريف الارتباط.
fn sign_session_id(key: &Hs256Key, cookie_name: &str, sid_b64: &str) -> String {
    let mac = compute_hs256_mac_pae(
        key,
        &[
            SESSION_COOKIE_DOMAIN,
            cookie_name.as_bytes(),
            sid_b64.as_bytes(),
        ],
    );
    let mac_b64 = base64url_encode(mac.as_slice());
    format!("{sid_b64}.{mac_b64}")
}

/// يتحقق من توقيع ملف تعريف الارتباط بزمن ثابت (`subtle::ConstantTimeEq`) ويعيد `sid_b64` المستعار فقط عند صحة الوسم.
fn verify_signed_session_id<'a>(
    key: &Hs256Key,
    cookie_name: &str,
    cookie_value: &'a str,
) -> Result<&'a str, SessionError> {
    let (sid_b64, mac_b64) = cookie_value
        .split_once('.')
        .ok_or(SessionError::InvalidCookie)?;
    if sid_b64.is_empty() || mac_b64.is_empty() || mac_b64.contains('.') {
        return Err(SessionError::InvalidCookie);
    }
    let provided_bytes =
        base64url_decode_fixed::<32>(mac_b64).map_err(|_| SessionError::InvalidCookie)?;
    let provided = CtDigest32::new(provided_bytes);
    let expected = compute_hs256_mac_pae(
        key,
        &[
            SESSION_COOKIE_DOMAIN,
            cookie_name.as_bytes(),
            sid_b64.as_bytes(),
        ],
    );
    if !bool::from(provided.ct_eq(&expected)) {
        return Err(SessionError::InvalidCookie);
    }
    Ok(sid_b64)
}

/// مخزن جلسات خادمي محدود السعة بمفاتيح مُعمّاة (`KeyedTtlStore`) وملفات تعريف الارتباط موقَّعة بـ `HMAC-SHA256`.
pub struct SessionStore {
    signing_key: Hs256Key,
    config: SessionCookieConfig,
    records: KeyedTtlStore<SessionKeyDomain, SessionRecord>,
    clock_watermark: MonotonicWatermark,
}

impl Drop for SessionStore {
    fn drop(&mut self) {
        self.signing_key.zeroize();
        self.records.clear();
    }
}

impl ZeroizeOnDrop for SessionStore {}

impl fmt::Debug for SessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionStore")
            .field("signing_key", &"[REDACTED]")
            .field("cookie_name", &self.config.name)
            .field("active_sessions", &self.records.len())
            .finish()
    }
}

impl SessionStore {
    /// ينشئ مخزن جلسات جديدًا بسقف السعة الافتراضي ([`DEFAULT_MAX_SESSIONS`]).
    pub fn try_new(
        signing_key: Hs256Key,
        config: SessionCookieConfig,
    ) -> Result<Self, SessionError> {
        Self::try_with_capacity(signing_key, config, DEFAULT_MAX_SESSIONS)
    }

    /// ينشئ مخزن جلسات بسقف سعة صريح تحت سياسة [`OverflowPolicy::RejectOnFull`].
    pub fn try_with_capacity(
        signing_key: Hs256Key,
        config: SessionCookieConfig,
        max_entries: usize,
    ) -> Result<Self, SessionError> {
        let records = KeyedTtlStore::try_new(max_entries, OverflowPolicy::RejectOnFull)
            .map_err(|_| SessionError::RngUnavailable)?;
        Ok(Self {
            signing_key,
            config,
            records,
            clock_watermark: MonotonicWatermark::new(),
        })
    }

    /// يعيد تهيئة ملف تعريف ارتباط الجلسة.
    pub fn config(&self) -> &SessionCookieConfig {
        &self.config
    }

    /// يعيد عدد الجلسات المخزَّنة حاليًا.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// يُنشئ جلسة خادمية جديدة ويُصدر ملف تعريف ارتباط موقَّعًا بسمات `HttpOnly` + `SameSite` + `Secure`.
    pub fn create_session(
        &mut self,
        subject: &str,
        entropy: &[u8; SESSION_ID_ENTROPY_BYTES],
        now_unix: u64,
    ) -> Result<IssuedSessionCookie, SessionError> {
        let trimmed = subject.trim();
        if trimmed.is_empty() {
            return Err(SessionError::EmptySubject);
        }
        let sid_b64 = base64url_encode(entropy);
        let effective_now = self.clock_watermark.observe(now_unix);
        let expires_at_unix = effective_now.saturating_add(self.config.ttl_secs);
        let record = SessionRecord {
            subject: Arc::from(trimmed),
            expires_at_unix,
        };
        match self.records.entry_live(sid_b64.as_str(), effective_now) {
            TtlEntry::Occupied(_) => return Err(SessionError::InvalidCookie),
            TtlEntry::Vacant(vacant) => {
                vacant
                    .insert(record, expires_at_unix)
                    .map_err(|_| SessionError::CapacityExceeded)?;
            }
        }
        let signed = sign_session_id(&self.signing_key, &self.config.name, &sid_b64);
        let header = self.config.format_set_cookie(&signed);
        Ok(IssuedSessionCookie {
            cookie_value: SecretString::new(signed),
            set_cookie_header: SecretString::new(header),
        })
    }

    /// يتحقق من توقيع ملف تعريف الارتباط بزمن ثابت (MAC-First) ثم يتحقق من وجود الجلسة وعدم انتهائها.
    pub fn verify_cookie(
        &self,
        cookie_value: &str,
        now_unix: u64,
    ) -> Result<VerifiedSession<'_>, SessionError> {
        let sid_b64 = verify_signed_session_id(&self.signing_key, &self.config.name, cookie_value)?;
        let effective_now = self
            .clock_watermark
            .current()
            .map_or(now_unix, |prev| prev.max(now_unix));
        let record = self
            .records
            .get(sid_b64)
            .ok_or(SessionError::UnknownSession)?;
        if effective_now >= record.expires_at_unix {
            return Err(SessionError::Expired);
        }
        Ok(VerifiedSession {
            subject: &record.subject,
            expires_at_unix: record.expires_at_unix,
        })
    }

    /// يدوّر الجلسة بعد تسجيل الدخول أو ترقية الصلاحيات (يلغي القديمة ويُصدر معرّفًا جديدًا لمنع Session Fixation).
    pub fn rotate_session(
        &mut self,
        old_cookie_value: &str,
        new_entropy: &[u8; SESSION_ID_ENTROPY_BYTES],
        now_unix: u64,
    ) -> Result<IssuedSessionCookie, SessionError> {
        let old_sid =
            verify_signed_session_id(&self.signing_key, &self.config.name, old_cookie_value)?;
        let effective_now = self
            .clock_watermark
            .current()
            .map_or(now_unix, |prev| prev.max(now_unix));
        let old_expires_at = self
            .records
            .get(old_sid)
            .ok_or(SessionError::UnknownSession)?
            .expires_at_unix;
        if effective_now >= old_expires_at {
            return Err(SessionError::Expired);
        }

        let new_sid = base64url_encode(new_entropy);
        if new_sid.as_str() == old_sid
            || self
                .records
                .get_live(new_sid.as_str(), effective_now)
                .is_some()
        {
            return Err(SessionError::InvalidCookie);
        }

        let old = self
            .records
            .occupied_entry(old_sid)
            .ok_or(SessionError::UnknownSession)?
            .remove();
        let effective_now = self.clock_watermark.observe(now_unix);
        let expires_at_unix = effective_now.saturating_add(self.config.ttl_secs);
        let new_record = SessionRecord {
            subject: old.subject,
            expires_at_unix,
        };
        match self.records.entry_live(new_sid.as_str(), effective_now) {
            TtlEntry::Occupied(_) => return Err(SessionError::InvalidCookie),
            TtlEntry::Vacant(vacant) => {
                vacant
                    .insert(new_record, expires_at_unix)
                    .map_err(|_| SessionError::CapacityExceeded)?;
            }
        }
        let signed = sign_session_id(&self.signing_key, &self.config.name, &new_sid);
        let header = self.config.format_set_cookie(&signed);
        Ok(IssuedSessionCookie {
            cookie_value: SecretString::new(signed),
            set_cookie_header: SecretString::new(header),
        })
    }

    /// يلغي الجلسة فورًا من الخادم عند تسجيل الخروج.
    pub fn revoke_cookie(&mut self, cookie_value: &str) -> Result<(), SessionError> {
        let sid_b64 = verify_signed_session_id(&self.signing_key, &self.config.name, cookie_value)?;
        let occ = self
            .records
            .occupied_entry(sid_b64)
            .ok_or(SessionError::UnknownSession)?;
        occ.remove();
        Ok(())
    }

    /// يقلّم الجلسات المنتهية صلاحيتها عند اللحظة `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let effective_now = self.clock_watermark.observe(now_unix);
        self.records.prune_expired(effective_now)
    }
}

#[cfg(test)]
#[path = "sessions_tests.rs"]
mod tests;
