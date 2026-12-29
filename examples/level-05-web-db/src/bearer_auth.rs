//! محقّق `Bearer` مشترك ومحايد لطبقة النقل (`HTTP`/`Axum` و`gRPC`/`tonic`).
//!
//! يوحّد هذا الملف استخراج ترويسة `Authorization: Bearer <jwt>` (وفق RFC 9110 §11.1)،
//! وسياسة التحقق الصارمة (`JwtValidationPolicy::strict`) مع تثبيت `HS256`، وفحص قائمة
//! إلغاء `jti` (`RevocationList`)، ورفض `sub` الفارغ؛ بحيث تطبّق واجهات الويب وخدمات
//! `gRPC` الحدود الأمنية نفسها دون أي انجراف بين المسارين.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::time::SystemTime;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::auth::{
    DEFAULT_JWT_MAX_TOKEN_AGE_SECS, Hs256Key, JwtClaims, JwtValidationPolicy, RevocationList,
    verify_jwt_hs256_with_revocation,
};

/// الوقت الافتراضي الحتمي لساعة التحقق في الاختبارات المحلية.
pub const DEFAULT_AUTH_NOW_UNIX: u64 = 1_700_000_100;

/// مصدر الوقت الداخلي للتحقق من صلاحية الرموز (`exp`/`nbf`).
enum AuthClock {
    /// ساعة النظام الحقيقية (`SystemTime::now()`) لبيئات الإنتاج.
    System,
    /// ساعة حتمية قابلة للضبط في الاختبارات عبر [`BearerAuthenticator::with_fixed_clock`].
    Fixed(AtomicU64),
}

/// يحوّل طابع [`SystemTime`] إلى ثوانٍ منذ `UNIX_EPOCH` بفشل مغلق (`u64::MAX`)
/// إذا كانت ساعة المضيف تسبق عام 1970 حتى تُرفَض الرموز المنتهية بدل قبولها عند `0`.
#[cfg(test)]
pub(crate) fn system_time_to_unix_fail_closed(now: SystemTime) -> u64 {
    ttl_store::system_time_to_unix_secs(now).unwrap_or(u64::MAX)
}

/// يستخرج رمز `Bearer` من ترويسة `Authorization` بمطابقة غير حساسة لحالة الأحرف
/// لمخطط المصادقة (`Bearer`/`bearer`/`BEARER`) وفق RFC 9110 §11.1.
pub(crate) fn extract_bearer_token(auth_header: &str) -> Option<&str> {
    let (scheme, token) = auth_header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return None;
    }
    Some(token)
}

/// خطأ مصادقة معتم لا يسرّب تفاصيل فك الرمز أو سبب فشل التوقيع أو مفتاح التحقق.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BearerAuthError;

impl fmt::Display for BearerAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unauthenticated")
    }
}

impl std::error::Error for BearerAuthError {}

/// مستخدم موثَّق محايد لطبقة النقل يُبنى حصريًا بعد نجاح [`BearerAuthenticator::authenticate_header`]
/// (في `Axum` عبر `FromRequestParts` أو في `tonic` عبر فحص `MetadataMap`).
///
/// الحقل الداخلي خاص لمنع تزوير [`AuthenticatedUser`] من خارج هذه الوحدة وتجاوز التحقق:
///
/// ```compile_fail,E0451
/// use level_05_web_db::auth::{Audience, JwtClaims};
/// use level_05_web_db::web::AuthenticatedUser;
///
/// let forged_claims = JwtClaims {
///     sub: String::from("admin"),
///     iss: String::from("https://issuer.example"),
///     aud: Audience::Single(String::from("api")),
///     jti: Some(String::from("jti-forged")),
///     iat: Some(1_700_000_000),
///     exp: 1_700_000_600,
///     nbf: Some(1_700_000_000),
/// };
/// // ❌ خطأ ترجمة E0451: الحقل الداخلي `0` خاص فلا يمكن بناء AuthenticatedUser مباشرةً
/// let _forged = AuthenticatedUser { 0: std::sync::Arc::new(forged_claims) };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser(Arc<JwtClaims>);

impl AuthenticatedUser {
    /// يعيد مرجعًا للقراءة فقط إلى ادعاءات الرمز الموثَّق (`JwtClaims`).
    pub fn claims(&self) -> &JwtClaims {
        &self.0
    }

    /// يستهلك القيمة ويعيد ملكية ادعاءات الرمز الموثَّق (`JwtClaims`).
    pub fn into_claims(self) -> JwtClaims {
        Arc::unwrap_or_clone(self.0)
    }

    /// يعيد معرّف المالك (`sub`) بعد تشذيب الفراغات إذا كان غير فارغ.
    pub fn subject(&self) -> Option<&str> {
        let sub = self.0.sub.trim();
        if sub.is_empty() { None } else { Some(sub) }
    }
}

/// محقّق `Bearer` موحّد يغلّف مفتاح `HS256` والمُصدِر والجمهور وقائمة إلغاء `jti` وساعة التحقق.
///
/// جميع الحقول خاصة لمنع تسريب مفتاح التوقيع (`auth_key`) أو تعديل سياسة التحقق من الخارج:
///
/// ```compile_fail,E0616
/// use level_05_web_db::bearer_auth::BearerAuthenticator;
///
/// fn leak_key(auth: &BearerAuthenticator) {
///     // ❌ خطأ ترجمة E0616: الحقل `auth_key` خاص داخل وحدة `bearer_auth`
///     let _ = &auth.auth_key;
/// }
/// ```
pub struct BearerAuthenticator {
    auth_key: Hs256Key,
    auth_issuer: String,
    auth_audience: String,
    revocations: RevocationList,
    clock: AuthClock,
}

impl Drop for BearerAuthenticator {
    fn drop(&mut self) {
        self.auth_key.zeroize();
    }
}

impl ZeroizeOnDrop for BearerAuthenticator {}

impl fmt::Debug for BearerAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BearerAuthenticator")
            .field("auth_key", &"[REDACTED]")
            .field("auth_issuer", &self.auth_issuer)
            .field("auth_audience", &self.auth_audience)
            .field("revocations_len", &self.revocations.len())
            .finish()
    }
}

impl BearerAuthenticator {
    /// إنشاء محقّق إنتاجي بساعة نظام حقيقية (`SystemTime::now()`).
    pub fn new(
        auth_key: Hs256Key,
        auth_issuer: impl Into<String>,
        auth_audience: impl Into<String>,
        revocations: RevocationList,
    ) -> Self {
        Self {
            auth_key,
            auth_issuer: auth_issuer.into(),
            auth_audience: auth_audience.into(),
            revocations,
            clock: AuthClock::System,
        }
    }

    /// إنشاء محقّق بساعة حتمية ثابتة (`now_unix`) للاختبارات القابلة لإعادة الإنتاج.
    pub fn with_fixed_clock(
        auth_key: Hs256Key,
        auth_issuer: impl Into<String>,
        auth_audience: impl Into<String>,
        revocations: RevocationList,
        now_unix: u64,
    ) -> Self {
        Self {
            auth_key,
            auth_issuer: auth_issuer.into(),
            auth_audience: auth_audience.into(),
            revocations,
            clock: AuthClock::Fixed(AtomicU64::new(now_unix)),
        }
    }

    /// إنشاء محقّق اختباري فقط بمفتاح حتمي (`[0x5A; 32]`) وساعة ثابتة داخل `#[cfg(test)]`.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self::with_fixed_clock(
            Hs256Key::new([0x5A; 32]),
            "https://auth.example.test",
            "level-05-api",
            RevocationList::try_new().unwrap(),
            DEFAULT_AUTH_NOW_UNIX,
        )
    }

    /// يتحقق من قيمة ترويسة `Authorization: Bearer <jwt>` بفشل مغلق عبر `HS256`
    /// وقائمة إلغاء `jti` ورفض `sub` الفارغ.
    pub fn authenticate_header(
        &self,
        auth_header: &str,
    ) -> Result<AuthenticatedUser, BearerAuthError> {
        let token = extract_bearer_token(auth_header).ok_or(BearerAuthError)?;
        self.authenticate_token(token)
    }

    /// يتحقق من رمز `JWT` خام بفشل مغلق عبر سياسة [`JwtValidationPolicy::try_strict`]
    /// وقائمة إلغاء `jti` ورفض `sub` الفارغ.
    pub fn authenticate_token(&self, token: &str) -> Result<AuthenticatedUser, BearerAuthError> {
        let policy = JwtValidationPolicy::try_strict(
            &self.auth_issuer,
            &self.auth_audience,
            Some("JWT"),
            self.now_unix(),
            0,
            DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        )
        .map_err(|_| BearerAuthError)?;

        let claims =
            verify_jwt_hs256_with_revocation(token, &self.auth_key, &policy, &self.revocations)
                .map_err(|_| BearerAuthError)?;

        if claims.sub.trim().is_empty() {
            return Err(BearerAuthError);
        }

        Ok(AuthenticatedUser(Arc::new(claims)))
    }

    /// يعيد مُصدِر الرموز المعتمد (`iss`).
    pub fn auth_issuer(&self) -> &str {
        &self.auth_issuer
    }

    /// يعيد الجمهور المعتمد للرموز (`aud`).
    pub fn auth_audience(&self) -> &str {
        &self.auth_audience
    }

    /// يعيد مرجعًا للقراءة فقط إلى قائمة إلغاء الرموز (`jti`).
    pub fn revocations(&self) -> &RevocationList {
        &self.revocations
    }

    /// يعيد الوقت الحالي المعتمد للتحقق من صلاحية الرموز (`exp`/`nbf`).
    pub fn now_unix(&self) -> u64 {
        match &self.clock {
            AuthClock::System => ttl_store::current_unix_secs().unwrap_or(u64::MAX),
            AuthClock::Fixed(clock) => clock.load(Ordering::Relaxed),
        }
    }

    /// يضبط ساعة التحقق الحتمية عند استخدام [`BearerAuthenticator::with_fixed_clock`] فقط،
    /// ولا يعدّل حالة الساعة الإنتاجية (`SystemTime`).
    pub fn set_now_unix(&self, now_unix: u64) {
        if let AuthClock::Fixed(clock) = &self.clock {
            clock.store(now_unix, Ordering::Relaxed);
        }
    }

    /// يتيح لمختبرات الوحدة داخل الحزمة فقط الوصول لمفتاح التوقيع لتوليد رموز اختبارية.
    #[cfg(test)]
    pub(crate) fn auth_key_for_tests(&self) -> &Hs256Key {
        &self.auth_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_authenticator_implements_zeroize_on_drop_and_redacts_debug() {
        rl_test_utils::assert_zeroize_on_drop::<BearerAuthenticator>();

        let auth = BearerAuthenticator::for_tests();
        let rendered = format!("{auth:?}");
        assert!(rendered.contains("BearerAuthenticator"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("90, 90, 90"));
        assert!(!rendered.contains("0x5A"));
    }
}
