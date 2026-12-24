//! آلة حالة `Typestate` للجلسة والمصادقة متعددة العوامل (`Unauthenticated` -> `PasswordVerified` -> `MfaVerified`).

use secret_primitives::SecretString;
use std::fmt;
use std::marker::PhantomData;
use thiserror::Error;
use token_primitives::{constant_time_eq, hex_encode};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::otp::verify_otp_constant_time;

/// أخطاء انتقالات جلسة المصادقة والتحقق من كلمة المرور و`MFA`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SessionError {
    #[error("secret must not be empty or whitespace-only")]
    EmptySecret,
    #[error("session identifier must not be empty or whitespace-only")]
    EmptySessionId,
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("invalid MFA code")]
    InvalidMfaCode,
    #[error("OS CSPRNG unavailable while rotating session identifier")]
    RngFailed,
}

/// غلاف سرّ نصي مُتحقَّق من عدم فراغه مبني على [`SecretString`] مع تصفير تلقائي عند الإسقاط
/// (`ZeroizeOnDrop`) وحجب كامل في `Debug` (`[REDACTED]`)، دون تنفيذ `PartialEq` لمنع
/// المقارنة قصيرة الدائرة (`==`).
///
/// لا يطبّق `Zeroize` علنًا عمدًا لمنع تفريغ السرّ إلى سلسلة فارغة وهو حيّ.
#[derive(ZeroizeOnDrop)]
pub struct NonEmptySecret {
    inner: SecretString,
}

impl NonEmptySecret {
    /// ينشئ سرًّا غير فارغ، ويرفض النص الفارغ أو المكوَّن من مسافات بيضاء فقط بـ [`SessionError::EmptySecret`].
    pub fn new(value: impl Into<String>) -> Result<Self, SessionError> {
        let inner = SecretString::new(value);
        if inner.as_str().trim().is_empty() {
            return Err(SessionError::EmptySecret);
        }
        Ok(Self { inner })
    }

    /// يعير السرّ كشريحة `&str` للاستخدام المباشر داخل دوال التحقق ثابتة الزمن.
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// يعير بايتات السرّ للاستخدام المباشر داخل دوال التحقق ثابتة الزمن.
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }
}

impl fmt::Debug for NonEmptySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// معرّف جلسة مُتحقَّق من عدم فراغه مبني على [`SecretString`] مع تصفير تلقائي عند الإسقاط
/// (`ZeroizeOnDrop`) وحجب كامل في `Debug` (`[REDACTED]`).
///
/// لا يطبّق `Zeroize` علنًا عمدًا لمنع تفريغ معرّف الجلسة إلى سلسلة فارغة وهو حيّ.
#[derive(ZeroizeOnDrop)]
pub struct SessionId {
    inner: SecretString,
}

impl SessionId {
    /// ينشئ معرّف جلسة غير فارغ، ويرفض النص الفارغ أو المكوَّن من مسافات بيضاء فقط بـ [`SessionError::EmptySessionId`].
    pub fn new(value: impl Into<String>) -> Result<Self, SessionError> {
        let inner = SecretString::new(value);
        if inner.as_str().trim().is_empty() {
            return Err(SessionError::EmptySessionId);
        }
        Ok(Self { inner })
    }

    /// يعير معرّف الجلسة كشريحة `&str`.
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// يولّد معرّف جلسة جديدًا بطول 256 بت (32 بايت -> 64 محرفًا سداسيًا صغيرًا) من مولّد النظام
/// التشفيري (`getrandom::fill`) داخل مخزن [`Zeroizing`] يُصفَّر تلقائيًا عند الإسقاط.
fn rotate_session_id() -> Result<SessionId, SessionError> {
    let mut raw_token = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *raw_token).map_err(|_| SessionError::RngFailed)?;
    let rotated_id = hex_encode(raw_token.as_slice());
    SessionId::new(rotated_id)
}

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ [`super::AuthState`] لحالة مزوّرة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`AuthSession`] في الحالات الشرعية المعرّفة داخل الوحدة فقط.
pub trait AuthState: sealed::Sealed {}

/// حالة جلسة غير مصادَق عليها بعد (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unauthenticated(());
/// حالة جلسة اجتازت كلمة المرور فقط ولم تجتز `MFA` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordVerified(());
/// حالة جلسة اجتازت كلمة المرور و `MFA` بالكامل (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use level_06_web_security::auth::MfaVerified;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = MfaVerified(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfaVerified(());

impl sealed::Sealed for Unauthenticated {}
impl sealed::Sealed for PasswordVerified {}
impl sealed::Sealed for MfaVerified {}

impl AuthState for Unauthenticated {}
impl AuthState for PasswordVerified {}
impl AuthState for MfaVerified {}

/// جلسة مصادقة مختومة بنمط `Typestate` تضمن وقت الترجمة عدم تجاوز خطوة `MFA`
/// وتمنع تزوير حالات خارجية عبر `mod sealed` مع الحفاظ على `Send + Sync` عبر `PhantomData<fn() -> State>`.
///
/// ```compile_fail,E0277
/// use level_06_web_security::auth::AuthState;
///
/// struct ForgedState;
/// impl AuthState for ForgedState {} // ❌ خطأ ترجمة: السمة مختومة عبر mod sealed الخاص
/// ```
///
/// ```compile_fail,E0277
/// use level_06_web_security::auth::AuthSession;
///
/// struct ForgedState;
/// fn accept(_session: AuthSession<ForgedState>) {} // ❌ خطأ ترجمة: ForgedState لا ينفّذ AuthState
/// ```
pub struct AuthSession<State: AuthState> {
    session_id: SessionId,
    _state: PhantomData<fn() -> State>,
}

impl<State: AuthState> ZeroizeOnDrop for AuthSession<State> {}

impl<State: AuthState> fmt::Debug for AuthSession<State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSession")
            .field("session_id", &self.session_id)
            .finish()
    }
}

/// مدقّق كلمات المرور لترقية [`AuthSession<Unauthenticated>`] إلى `PasswordVerified`.
///
/// سمة مختومة (`Sealed Trait`) تمنع الحزم الخارجية من تنفيذ مدقّق مزوّر (مثل `fn verify_password(...) -> true`)
/// لتجاوز بوابة التحقق وتزوير انتقال الحالة.
///
/// ```compile_fail,E0277
/// use level_06_web_security::auth::PasswordVerifier;
///
/// struct AlwaysAllowPassword;
/// // ❌ خطأ ترجمة E0277: السمة PasswordVerifier مختومة عبر mod sealed الخاص
/// impl PasswordVerifier for AlwaysAllowPassword {
///     fn verify_password(&self, _password: &str) -> bool {
///         true
///     }
/// }
/// ```
pub trait PasswordVerifier: sealed::Sealed {
    /// يتحقق من مطابقة كلمة المرور المقدَّمة بالثوابت الأمنية (مثل المقارنة ثابتة الزمن أو `Argon2id`).
    fn verify_password(&self, password: &str) -> bool;
}

/// مدقّق رمز التحقق متعدد العوامل (`MFA` / `OTP`) لترقية الجلسة إلى `MfaVerified`.
///
/// سمة مختومة (`Sealed Trait`) تمنع الحزم الخارجية من تنفيذ مدقّق `MFA` مزوّر لتجاوز التحقق.
///
/// ```compile_fail,E0277
/// use level_06_web_security::auth::MfaVerifier;
///
/// struct AlwaysAllowMfa;
/// // ❌ خطأ ترجمة E0277: السمة MfaVerifier مختومة عبر mod sealed الخاص
/// impl MfaVerifier for AlwaysAllowMfa {
///     fn verify_mfa(&self, _otp_code: &str) -> bool {
///         true
///     }
/// }
/// ```
pub trait MfaVerifier: sealed::Sealed {
    /// يتحقق من صحة رمز `MFA` المقدَّم بزمن ثابت.
    fn verify_mfa(&self, otp_code: &str) -> bool;
}

/// مدقّق كلمة مرور مرجعي بزمن ثابت عبر `subtle::ConstantTimeEq` مع تصفير تلقائي عند الإسقاط
/// وحجب كامل في `Debug`.
///
/// > **تنبيه إنتاجي:** في الأنظمة الإنتاجية يجب استبداله بمدقّق `Argon2id` مقابل التجزئة المخزّنة.
///
/// لا يطبّق `Zeroize` علنًا عمدًا لمنع تفريغ كلمة المرور المتوقّعة إلى سلسلة فارغة وهو حيّ؛
/// تُصفَّر تلقائيًا عند الإسقاط عبر `ZeroizeOnDrop`.
#[derive(ZeroizeOnDrop)]
pub struct ConstantTimePasswordVerifier {
    expected_password: NonEmptySecret,
}

impl ConstantTimePasswordVerifier {
    /// يُنشئ مدقّق كلمة مرور ثابت الزمن، ويرفض الكلمة الفارغة أو المكوَّنة من مسافات فقط بـ [`SessionError::EmptySecret`].
    pub fn new(expected_password: impl Into<String>) -> Result<Self, SessionError> {
        Ok(Self {
            expected_password: NonEmptySecret::new(expected_password)?,
        })
    }
}

impl fmt::Debug for ConstantTimePasswordVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConstantTimePasswordVerifier([REDACTED])")
    }
}

impl sealed::Sealed for ConstantTimePasswordVerifier {}

impl PasswordVerifier for ConstantTimePasswordVerifier {
    fn verify_password(&self, password: &str) -> bool {
        constant_time_eq(self.expected_password.as_bytes(), password.as_bytes())
    }
}

/// مدقّق `OTP`/`MFA` مرجعي بزمن ثابت عبر [`verify_otp_constant_time`] مع تصفير تلقائي عند الإسقاط
/// وحجب كامل في `Debug` (لا يطبّق `Zeroize` علنًا عمدًا لمنع تفريغ الرمز المتوقَّع وهو حيّ).
#[derive(ZeroizeOnDrop)]
pub struct ConstantTimeOtpVerifier {
    expected_code: NonEmptySecret,
}

impl ConstantTimeOtpVerifier {
    /// يُنشئ مدقّق رمز `MFA` ثابت الزمن، ويرفض الرمز الفارغ أو المكوَّن من مسافات فقط بـ [`SessionError::EmptySecret`].
    pub fn new(expected_code: impl Into<String>) -> Result<Self, SessionError> {
        Ok(Self {
            expected_code: NonEmptySecret::new(expected_code)?,
        })
    }
}

impl fmt::Debug for ConstantTimeOtpVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConstantTimeOtpVerifier([REDACTED])")
    }
}

impl sealed::Sealed for ConstantTimeOtpVerifier {}

impl MfaVerifier for ConstantTimeOtpVerifier {
    fn verify_mfa(&self, otp_code: &str) -> bool {
        verify_otp_constant_time(self.expected_code.as_str(), otp_code)
    }
}

impl AuthSession<Unauthenticated> {
    /// يُنشئ جلسة جديدة في حالة غير مصادَق عليها، ويرفض معرّف الجلسة الفارغ أو المكوَّن من مسافات فقط
    /// بـ [`SessionError::EmptySessionId`].
    pub fn new(session_id: impl Into<String>) -> Result<Self, SessionError> {
        Ok(Self {
            session_id: SessionId::new(session_id)?,
            _state: PhantomData,
        })
    }

    /// ينقل الجلسة إلى حالة `PasswordVerified` فقط بعد اجتياز مدقّق [`PasswordVerifier`]،
    /// مع تدوير فوري لمعرّف الجلسة عبر مولّد النظام التشفيري (`256-bit CSPRNG`) وفق `OWASP ASVS V3.2.1`
    /// لمنع تثبيت الجلسة الجزئي (`Partial-Auth Session Fixation`).
    pub fn verify_password(
        self,
        password: &str,
        verifier: &impl PasswordVerifier,
    ) -> Result<AuthSession<PasswordVerified>, SessionError> {
        if !verifier.verify_password(password) {
            return Err(SessionError::InvalidCredentials);
        }
        let session_id = rotate_session_id()?;
        Ok(AuthSession {
            session_id,
            _state: PhantomData,
        })
    }
}

impl AuthSession<PasswordVerified> {
    /// ينقل الجلسة إلى `MfaVerified` فقط بعد اجتياز مدقّق [`MfaVerifier`]،
    /// مع تدوير ثانٍ مستقل لمعرّف الجلسة عبر مولّد عشوائي تشفيري (`CSPRNG` بطول 256 بت عبر `getrandom::fill`)
    /// وترميزه سداسيًا (64 محرفًا صغيرًا) لمنع هجمات تثبيت الجلسة (`Session Fixation`)،
    /// مع فشل مغلق ([`SessionError::RngFailed`]) وتصفير المخزن المؤقت للإنتروبيا عند الإسقاط.
    pub fn verify_mfa(
        self,
        otp_code: &str,
        verifier: &impl MfaVerifier,
    ) -> Result<AuthSession<MfaVerified>, SessionError> {
        if !verifier.verify_mfa(otp_code) {
            return Err(SessionError::InvalidMfaCode);
        }
        let session_id = rotate_session_id()?;
        Ok(AuthSession {
            session_id,
            _state: PhantomData,
        })
    }

    /// يعيد معرّف الجلسة المُدوَّر بعد اجتياز كلمة المرور (قبل إتمام `MFA`).
    pub fn session_id(&self) -> &str {
        self.session_id.as_str()
    }
}

impl AuthSession<MfaVerified> {
    /// عملية حساسة متاحة **فقط** لجلسة اجتازت `MFA` بالكامل؛ تعيد إيصال تدقيق محجوبًا
    /// لا يحتوي أبدًا على معرّف الجلسة الخام لمنع تسريبه في السجلات أو المخرجات.
    pub fn perform_privileged_action(&self, action: &str) -> String {
        format!("[REDACTED]:{action}")
    }

    /// يعيد معرّف الجلسة الموثَّقة.
    pub fn session_id(&self) -> &str {
        self.session_id.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_is_256bit_lower_hex(id: &str) {
        assert_eq!(id.len(), 64, "rotated session_id must be 64 hex chars");
        assert!(
            id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "rotated session_id must be lowercase hex"
        );
    }

    #[test]
    fn verify_password_and_mfa_both_rotate_to_distinct_256bit_hex_and_redact_receipt() {
        let pwd = ConstantTimePasswordVerifier::new("strong-pass").unwrap();
        let otp = ConstantTimeOtpVerifier::new("482910").unwrap();

        let pre_id = "pre-auth-sess-01";
        let pwd1 = AuthSession::new(pre_id)
            .unwrap()
            .verify_password("strong-pass", &pwd)
            .unwrap();
        let pwd1_id = pwd1.session_id().to_string();
        let s1 = pwd1.verify_mfa("482910", &otp).unwrap();

        let pwd2 = AuthSession::new(pre_id)
            .unwrap()
            .verify_password("strong-pass", &pwd)
            .unwrap();
        let pwd2_id = pwd2.session_id().to_string();
        let s2 = pwd2.verify_mfa("482910", &otp).unwrap();

        for id in [
            pwd1_id.as_str(),
            s1.session_id(),
            pwd2_id.as_str(),
            s2.session_id(),
        ] {
            assert_is_256bit_lower_hex(id);
            assert_ne!(id, pre_id);
            assert!(!id.contains(pre_id));
        }

        assert_ne!(
            pwd1_id.as_str(),
            s1.session_id(),
            "verify_mfa must rotate to a new ID distinct from the PasswordVerified ID"
        );
        assert_ne!(
            pwd2_id.as_str(),
            s2.session_id(),
            "verify_mfa must rotate to a new ID distinct from the PasswordVerified ID"
        );
        assert_ne!(
            pwd1_id, pwd2_id,
            "repeated verify_password calls must yield distinct CSPRNG session IDs"
        );
        assert_ne!(
            s1.session_id(),
            s2.session_id(),
            "repeated verify_mfa calls must yield distinct CSPRNG session IDs"
        );

        let receipt = s1.perform_privileged_action("rotate_keys");
        assert!(receipt.contains("rotate_keys"));
        assert!(receipt.contains("[REDACTED]"));
        assert!(!receipt.contains(s1.session_id()));
        assert!(!receipt.contains(&pwd1_id));
        assert!(!receipt.contains(pre_id));

        let empty_receipt = s1.perform_privileged_action("");
        assert_eq!(empty_receipt, "[REDACTED]:");
        assert!(!empty_receipt.contains(s1.session_id()));
    }

    #[test]
    fn constructors_reject_empty_and_whitespace_only_secrets_and_session_ids() {
        for blank in ["", " ", "   ", "\t\r\n"] {
            assert_eq!(
                AuthSession::new(blank).unwrap_err(),
                SessionError::EmptySessionId,
                "AuthSession::new must reject blank input {blank:?}"
            );
            assert_eq!(
                SessionId::new(blank).unwrap_err(),
                SessionError::EmptySessionId,
                "SessionId::new must reject blank input {blank:?}"
            );
            assert_eq!(
                NonEmptySecret::new(blank).unwrap_err(),
                SessionError::EmptySecret,
                "NonEmptySecret::new must reject blank input {blank:?}"
            );
            assert_eq!(
                ConstantTimePasswordVerifier::new(blank).unwrap_err(),
                SessionError::EmptySecret,
                "ConstantTimePasswordVerifier::new must reject blank input {blank:?}"
            );
            assert_eq!(
                ConstantTimeOtpVerifier::new(blank).unwrap_err(),
                SessionError::EmptySecret,
                "ConstantTimeOtpVerifier::new must reject blank input {blank:?}"
            );
        }

        let secret = NonEmptySecret::new("top-secret-value").unwrap();
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert!(!format!("{secret:?}").contains("top-secret-value"));

        let sid = SessionId::new("sess-non-empty").unwrap();
        assert_eq!(format!("{sid:?}"), "[REDACTED]");
        assert!(!format!("{sid:?}").contains("sess-non-empty"));
    }
}
