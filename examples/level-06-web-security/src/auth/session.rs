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
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("invalid MFA code")]
    InvalidMfaCode,
    #[error("OS CSPRNG unavailable while rotating session identifier")]
    RngFailed,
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
    session_id: SecretString,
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
    expected_password: SecretString,
}

impl ConstantTimePasswordVerifier {
    /// يُنشئ مدقّق كلمة مرور ثابت الزمن.
    pub fn new(expected_password: impl Into<String>) -> Self {
        Self {
            expected_password: SecretString::new(expected_password),
        }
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
    expected_code: SecretString,
}

impl ConstantTimeOtpVerifier {
    /// يُنشئ مدقّق رمز `MFA` ثابت الزمن.
    pub fn new(expected_code: impl Into<String>) -> Self {
        Self {
            expected_code: SecretString::new(expected_code),
        }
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
    /// يُنشئ جلسة جديدة في حالة غير مصادَق عليها.
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: SecretString::new(session_id),
            _state: PhantomData,
        }
    }

    /// ينقل الجلسة إلى حالة `PasswordVerified` فقط بعد اجتياز مدقّق [`PasswordVerifier`].
    pub fn verify_password(
        self,
        password: &str,
        verifier: &impl PasswordVerifier,
    ) -> Result<AuthSession<PasswordVerified>, SessionError> {
        if !verifier.verify_password(password) {
            return Err(SessionError::InvalidCredentials);
        }
        Ok(AuthSession {
            session_id: self.session_id,
            _state: PhantomData,
        })
    }
}

impl AuthSession<PasswordVerified> {
    /// ينقل الجلسة إلى `MfaVerified` فقط بعد اجتياز مدقّق [`MfaVerifier`]،
    /// مع تدوير معرّف الجلسة عبر مولّد عشوائي تشفيري (`CSPRNG` بطول 256 بت عبر `getrandom::fill`)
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
        let mut raw_token = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw_token).map_err(|_| SessionError::RngFailed)?;
        let rotated_id = hex_encode(raw_token.as_slice());
        Ok(AuthSession {
            session_id: SecretString::new(rotated_id),
            _state: PhantomData,
        })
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

    #[test]
    fn verify_mfa_rotates_to_unpredictable_256bit_hex_and_redacts_audit_receipt() {
        let pwd = ConstantTimePasswordVerifier::new("strong-pass");
        let otp = ConstantTimeOtpVerifier::new("482910");

        let pre_id = "pre-auth-sess-01";
        let s1 = AuthSession::new(pre_id)
            .verify_password("strong-pass", &pwd)
            .unwrap()
            .verify_mfa("482910", &otp)
            .unwrap();
        let s2 = AuthSession::new(pre_id)
            .verify_password("strong-pass", &pwd)
            .unwrap()
            .verify_mfa("482910", &otp)
            .unwrap();

        for id in [s1.session_id(), s2.session_id()] {
            assert_eq!(id.len(), 64, "rotated session_id must be 64 hex chars");
            assert!(
                id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "rotated session_id must be lowercase hex"
            );
            assert_ne!(id, pre_id);
            assert!(!id.contains(pre_id));
        }
        assert_ne!(
            s1.session_id(),
            s2.session_id(),
            "repeated verify_mfa calls must yield distinct CSPRNG session IDs"
        );

        let receipt = s1.perform_privileged_action("rotate_keys");
        assert!(receipt.contains("rotate_keys"));
        assert!(receipt.contains("[REDACTED]"));
        assert!(!receipt.contains(s1.session_id()));
        assert!(!receipt.contains(pre_id));

        let empty_receipt = s1.perform_privileged_action("");
        assert_eq!(empty_receipt, "[REDACTED]:");
        assert!(!empty_receipt.contains(s1.session_id()));
    }
}
