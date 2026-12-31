//! الدرس 5.4: الجلسات الخادمية والموقَّعة (`Signed Server-Side Sessions`) —
//! ملفات تعريف ارتباط محصَّنة بسمات `HttpOnly` و`SameSite` (`Lax`/`Strict`) و`Secure`، توقيع `HMAC-SHA256`
//! فوق `PAE` مع تحقق ثابت الزمن (`subtle::ConstantTimeEq`)، سجل جلسات خادمي مُعمّى محدود السعة بـ `TTL`
//! (`BlindedSessionRegistry`)، تدوير الجلسة لمنع تثبيت الجلسة (`Session Fixation`)، وإلغاء فوري عند تسجيل الخروج.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use secret_primitives::{CtDigest32, SecretString};
use session_primitives::{
    BlindedSessionRegistry, CookieFormatError, CookieSameSite, SessionRegistryError, SessionStatus,
    format_clear_cookie_header, format_set_cookie_header, validate_cookie_name_and_prefix,
};
use subtle::ConstantTimeEq;
use thiserror::Error;
#[cfg(test)]
use token_primitives::base64url_encode;
use token_primitives::{
    Hs256Key, base64url_decode_fixed, base64url_encode_into, compute_hs256_mac_pae,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::key_domains::SessionKeyDomain;

const SESSION_COOKIE_DOMAIN: &[u8] = b"level-05:session-cookie:v1";

/// الحد الأدنى لإنتروبيا معرّف الجلسة (32 بايت = 256 بت).
pub const SESSION_ID_ENTROPY_BYTES: usize = 32;

/// السقف الافتراضي لعدد الجلسات النشطة في [`SessionStore`].
pub use session_primitives::DEFAULT_MAX_SESSIONS;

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
    name: Cow<'static, str>,
    same_site: SameSite,
    secure: bool,
    ttl_secs: u64,
}

impl SessionCookieConfig {
    /// ينشئ تهيئة ملف تعريف ارتباط جلسة محصّنة (`__Host-session`, `HttpOnly`, `Secure`, `SameSite=Lax`).
    pub fn hardened_default(ttl_secs: u64) -> Self {
        Self {
            name: Cow::Borrowed("__Host-session"),
            same_site: SameSite::Lax,
            secure: true,
            ttl_secs: ttl_secs.max(1),
        }
    }

    /// ينشئ تهيئة ملف تعريف ارتباط جلسة مخصّصة بعد التحقق من صحة اسم ملف تعريف الارتباط
    /// وقواعد بادئتَي `__Host-` و`__Secure-` (بصرف النظر عن حالة أحرف ASCII وفق RFC 6265bis).
    pub fn try_new(
        name: impl Into<Cow<'static, str>>,
        same_site: SameSite,
        secure: bool,
        ttl_secs: u64,
    ) -> Result<Self, SessionError> {
        let name = name.into();
        if ttl_secs == 0 || validate_cookie_name_and_prefix(&name, secure).is_err() {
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

    /// يبني قيمة ترويسة `Set-Cookie` بعد التحقق من `signed_value` وفق RFC 6265 داخل [`SecretString`]
    /// محجوب في `Debug` ومُصفَّر عند الإسقاط، شاملةً `HttpOnly` و`SameSite` و`Path=/` و`Max-Age`.
    pub fn format_set_cookie(&self, signed_value: &str) -> Result<SecretString, SessionError> {
        let same_site = match self.same_site {
            SameSite::Lax => CookieSameSite::Lax,
            SameSite::Strict => CookieSameSite::Strict,
        };
        format_set_cookie_header(
            &self.name,
            signed_value,
            same_site,
            self.secure,
            self.ttl_secs,
        )
        .map_err(|err| match err {
            CookieFormatError::InvalidCookieName
            | CookieFormatError::InvalidHostPrefix
            | CookieFormatError::InvalidSecurePrefix
            | CookieFormatError::InvalidMaxAge => SessionError::InvalidCookieConfig,
            _ => SessionError::InvalidCookie,
        })
    }

    /// يبني قيمة ترويسة `Set-Cookie` لمسح ملف تعريف الارتباط عند تسجيل الخروج (`Max-Age=0`)
    /// عبر [`format_clear_cookie_header`] المشتركة.
    pub fn format_clear_cookie(&self) -> String {
        let same_site = match self.same_site {
            SameSite::Lax => CookieSameSite::Lax,
            SameSite::Strict => CookieSameSite::Strict,
        };
        format_clear_cookie_header(&self.name, same_site, self.secure).unwrap_or_default()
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

/// الطول الثابت بالبايتات لترميز `Base64url` غير المبطَّن لمدخل طوله 32 بايت (`ceil(32 * 4 / 3) = 43`).
const BASE64URL_32_LEN: usize = 43;

/// يرمّز 32 بايت بترميز `Base64url` غير مبطَّن مباشرةً داخل مخزن مكدّسي ثابت `[u8; 43]` دون أي تخصيص كومة.
#[inline]
fn encode_base64url_32<'a>(
    input: &[u8; 32],
    dst: &'a mut [u8; BASE64URL_32_LEN],
) -> Result<&'a str, SessionError> {
    base64url_encode_into(input, dst).map_err(|_| SessionError::InvalidCookie)
}

/// يوقّع معرّف جلسة مُرمَّزًا بـ `Base64url` عبر `HMAC-SHA256` فوق `PAE` مربوطًا باسم ملف تعريف الارتباط.
fn sign_session_id(
    key: &Hs256Key,
    cookie_name: &str,
    sid_b64: &str,
) -> Result<String, SessionError> {
    let mac = compute_hs256_mac_pae(
        key,
        &[
            SESSION_COOKIE_DOMAIN,
            cookie_name.as_bytes(),
            sid_b64.as_bytes(),
        ],
    );
    let mut mac_buf = Zeroizing::new([0u8; BASE64URL_32_LEN]);
    let mac_b64 = encode_base64url_32(mac.as_bytes(), &mut mac_buf)?;
    let mut signed = String::with_capacity(sid_b64.len() + 1 + mac_b64.len());
    signed.push_str(sid_b64);
    signed.push('.');
    signed.push_str(mac_b64);
    Ok(signed)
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

/// مخزن جلسات خادمي محدود السعة بمفاتيح مُعمّاة ([`BlindedSessionRegistry`]) وملفات تعريف الارتباط موقَّعة بـ `HMAC-SHA256`.
pub struct SessionStore {
    signing_key: Hs256Key,
    config: SessionCookieConfig,
    records: BlindedSessionRegistry<SessionKeyDomain, SessionRecord>,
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

    /// ينشئ مخزن جلسات بسقف سعة صريح تحت سياسة الرفض عند الامتلاء (`RejectOnFull`).
    pub fn try_with_capacity(
        signing_key: Hs256Key,
        config: SessionCookieConfig,
        max_entries: usize,
    ) -> Result<Self, SessionError> {
        let records = BlindedSessionRegistry::try_with_capacity(max_entries, config.ttl_secs())
            .map_err(|err| match err {
                SessionRegistryError::InvalidTtl => SessionError::InvalidCookieConfig,
                _ => SessionError::RngUnavailable,
            })?;
        Ok(Self {
            signing_key,
            config,
            records,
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
        let mut sid_buf = Zeroizing::new([0u8; BASE64URL_32_LEN]);
        let sid_b64 = encode_base64url_32(entropy, &mut sid_buf)?;
        let effective_now = self.records.effective_now(now_unix);
        let expires_at_unix = effective_now
            .checked_add(self.config.ttl_secs)
            .ok_or(SessionError::InvalidCookie)?;
        let record = SessionRecord {
            subject: Arc::from(trimmed),
            expires_at_unix,
        };
        self.records
            .register(sid_b64, record, now_unix)
            .map_err(|err| match err {
                SessionRegistryError::CapacityExceeded => SessionError::CapacityExceeded,
                _ => SessionError::InvalidCookie,
            })?;
        let signed = sign_session_id(&self.signing_key, &self.config.name, sid_b64)?;
        let header = self.config.format_set_cookie(&signed)?;
        Ok(IssuedSessionCookie {
            cookie_value: SecretString::new(signed),
            set_cookie_header: header,
        })
    }

    /// يتحقق من توقيع ملف تعريف الارتباط بزمن ثابت (MAC-First) ثم يتحقق من وجود الجلسة وعدم انتهائها.
    pub fn verify_cookie(
        &self,
        cookie_value: &str,
        now_unix: u64,
    ) -> Result<VerifiedSession<'_>, SessionError> {
        let sid_b64 = verify_signed_session_id(&self.signing_key, &self.config.name, cookie_value)?;
        match self.records.verify_status(sid_b64, now_unix) {
            SessionStatus::Live(record) => Ok(VerifiedSession {
                subject: &record.subject,
                expires_at_unix: record.expires_at_unix,
            }),
            SessionStatus::Expired => Err(SessionError::Expired),
            SessionStatus::Unknown => Err(SessionError::UnknownSession),
        }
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
        let effective_now = self.records.effective_now(now_unix);
        let expires_at_unix = effective_now
            .checked_add(self.config.ttl_secs)
            .ok_or(SessionError::InvalidCookie)?;
        let mut new_sid_buf = Zeroizing::new([0u8; BASE64URL_32_LEN]);
        let new_sid = encode_base64url_32(new_entropy, &mut new_sid_buf)?;
        self.records
            .rotate(old_sid, new_sid, now_unix, |mut old| {
                old.expires_at_unix = expires_at_unix;
                old
            })
            .map_err(|err| match err {
                SessionRegistryError::UnknownToken => SessionError::UnknownSession,
                SessionRegistryError::ExpiredToken => SessionError::Expired,
                SessionRegistryError::CapacityExceeded => SessionError::CapacityExceeded,
                _ => SessionError::InvalidCookie,
            })?;
        let signed = sign_session_id(&self.signing_key, &self.config.name, new_sid)?;
        let header = self.config.format_set_cookie(&signed)?;
        Ok(IssuedSessionCookie {
            cookie_value: SecretString::new(signed),
            set_cookie_header: header,
        })
    }

    /// يلغي الجلسة فورًا من الخادم عند تسجيل الخروج.
    pub fn revoke_cookie(&mut self, cookie_value: &str) -> Result<(), SessionError> {
        let sid_b64 = verify_signed_session_id(&self.signing_key, &self.config.name, cookie_value)?;
        if !self.records.revoke(sid_b64) {
            return Err(SessionError::UnknownSession);
        }
        Ok(())
    }

    /// يقلّم الجلسات المنتهية صلاحيتها عند اللحظة `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.records.prune_expired(now_unix)
    }
}

#[cfg(test)]
#[path = "sessions_tests.rs"]
mod tests;
