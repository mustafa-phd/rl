//! # وحدة المصادقة والهوية والتفويض وعزل البيانات (الدرسان 6.1 و 6.2)
//!
//! تغطي هذه الوحدة 6 ثوابت أمنية أساسية بصفر تبعيات خارجية (`std` فقط):
//! 1. **المقارنة ثابتة الزمن (`constant_time_eq`):** منع تسريب التوقيت عند مقارنة رموز CSRF/HMAC/OTP.
//! 2. **تطبيع البريد الإلكتروني (`CanonicalEmail`):** منع ازدواجية الحسابات وهجمات Pre-Hijacking.
//! 3. **آلة حالة المصادقة و`MFA` المغلقة (`AuthSession<State>`):** فرض تسلسل
//!    `Unauthenticated -> PasswordVerified -> MfaVerified` وقت الترجمة بسمة مغلقة (`Sealed`)
//!    و`PhantomData<fn() -> State>`.
//! 4. **عزل المستأجرين ضد BOLA/IDOR (`Role`, `authorize_tenant_resource`):** منع الوصول العابر للمستأجرين.
//! 5. **حجب الأسرار (`Secret<T>`):** منع تسريب المفاتيح والرموز في `Debug`/`Display` (`[REDACTED]`).
//! 6. **تعقيم خلايا CSV (`sanitize_csv_cell`):** منع حقن الصيغ (`CSV / Formula Injection`).

use std::fmt;
use std::marker::PhantomData;

// ============================================================================
// التمرين 1 (درسا 6.1 و 6.3): المقارنة ثابتة الزمن لرموز CSRF و HMAC و OTP
// ============================================================================

/// قارن شريحتَي بايتات بزمن ثابت لمنع تسريب توقيت التوقيعات ورموز CSRF/OTP.
///
/// القواعد المطلوبة:
/// - إذا اختلف الطولان، أعد `false`.
/// - عند تساوي الطولين، قارن جميع البايتات بتراكم الفروق دون أي توقّف مبكر عند أول اختلاف،
///   ومرّر الفروق عبر حاجز تحسين (`std::hint::black_box`) قبل الفحص النهائي.
///
/// تحذير: `std::hint::black_box` تلميح قياس أداء ولا يقدّم ضمانًا تشفيريًا رسميًا؛
/// هذه الدالة اليدوية تعليمية فقط (بصفر تبعيات) — في الإنتاج استخدم
/// `subtle::ConstantTimeEq` لأن المحسِّن (`LLVM`) قد يحوّل حلقة المقارنة
/// اليدوية إلى تفرّع مبكر عبر الأهداف.
pub fn constant_time_eq(_a: &[u8], _b: &[u8]) -> bool {
    // تحذير: دالة تعليمية فقط — في الإنتاج استخدم subtle::ConstantTimeEq.
    todo!("أكمل constant_time_eq وفق المواصفة")
}

// ============================================================================
// التمرين 2 (درس 6.1): أخطاء المصادقة وتطبيع البريد الإلكتروني (CanonicalEmail)
// ============================================================================

/// أخطاء المصادقة والهوية في وحدة `auth_access`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// صيغة البريد الإلكتروني غير صالحة أو تحتوي على أحرف تحكم/مسافات داخلية.
    InvalidEmail,
    /// بيانات الدخول الأولية (كلمة المرور) غير صحيحة.
    InvalidCredentials,
    /// رمز التحقق متعدد العوامل (`MFA`) غير صحيح.
    InvalidMfaCode,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEmail => f.write_str("invalid email address"),
            Self::InvalidCredentials => f.write_str("invalid credentials"),
            Self::InvalidMfaCode => f.write_str("invalid MFA code"),
        }
    }
}

impl std::error::Error for AuthError {}

/// بريد إلكتروني مطبَّع بشكل حتمي لمنع ازدواجية الحسابات وهجمات Pre-Hijacking.
///
/// القواعد المطلوبة في [`CanonicalEmail::parse`]:
/// - أزل المسافات الطرفية (`trim()`)؛ ارفض النص الفارغ أو الذي يتجاوز `254` بايتًا.
/// - ارفض أي نص غير ASCII أو يحتوي على أحرف تحكم أو مسافات داخلية (`is_ascii_control` / `is_ascii_whitespace`).
/// - اشترط وجود علامة `@` واحدة بالضبط تقسم البريد إلى `local` و `domain`:
///   - `local` غير فارغ وطوله `<= 64` بايتًا، لا يبدأ ولا ينتهي بـ `.` ولا يحتوي على `..`،
///     ويقتصر على أحرف ASCII الأبجدية الرقمية أو `.` / `_` / `+` / `-` / `%`.
///   - `domain` غير فارغ وطوله `<= 253` بايتًا، يحتوي على `.` ولا يبدأ بـ `.` ولا ينتهي بـ `.` ولا يحتوي على `..`،
///     وكل تسمية DNS مفصولة بنقطة (RFC 1035) غير فارغة وطولها `<= 63` بايتًا، لا تبدأ ولا تنتهي بـ `-`،
///     وتقتصر على أحرف ASCII الأبجدية الرقمية أو `-`.
/// - طبّع الجزأين إلى أحرف ASCII صغيرة (`to_ascii_lowercase`) بصيغة `"{local}@{domain}"`.
///
/// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_06_web_security::CanonicalEmail;
///
/// fn forge() -> CanonicalEmail {
///     CanonicalEmail { 0: String::from("not-an-email") }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CanonicalEmail(#[allow(dead_code)] String);

impl CanonicalEmail {
    /// يحلّل البريد الإلكتروني ويطبّعه؛ يرفض الصيغ المشوّهة أو أحرف التحكم بـ [`AuthError::InvalidEmail`].
    pub fn parse(_raw: &str) -> Result<Self, AuthError> {
        todo!("أكمل CanonicalEmail::parse وفق المواصفة")
    }

    /// يعيد التمثيل النصي المطبَّع للبريد الإلكتروني.
    pub fn as_str(&self) -> &str {
        todo!("أكمل CanonicalEmail::as_str وفق المواصفة")
    }
}

// ============================================================================
// التمرين 3 (درس 6.1): آلة حالة المصادقة و MFA المغلقة (Sealed Typestate)
// ============================================================================

mod private {
    pub trait Sealed {}
}

/// سمة مغلقة تحصر حالات [`AuthSession`] المسموح بها داخل هذه الوحدة فقط
/// بحيث لا يمكن لأي شيفرة خارجية اختراع حالة مزيّفة لتجاوز `MFA`.
///
/// ```compile_fail,E0277
/// use ex_06_web_security::auth_access::SessionState;
///
/// struct ForgedState;
/// // ❌ خطأ ترجمة E0277: السمة مغلقة عبر `private::Sealed` لمنع تزوير حالات جديدة
/// impl SessionState for ForgedState {}
/// ```
pub trait SessionState: private::Sealed {}

/// حالة جلسة غير مصادَق عليها بعد (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug)]
pub struct Unauthenticated(());
/// حالة جلسة اجتازت كلمة المرور فقط ولم تجتز التحقق متعدد العوامل (`MFA`).
#[derive(Debug)]
pub struct PasswordVerified(());
/// حالة جلسة اجتازت كلمة المرور و `MFA` بالكامل (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use ex_06_web_security::auth_access::MfaVerified;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = MfaVerified(());
/// ```
#[derive(Debug)]
pub struct MfaVerified(());

impl private::Sealed for Unauthenticated {}
impl private::Sealed for PasswordVerified {}
impl private::Sealed for MfaVerified {}

impl SessionState for Unauthenticated {}
impl SessionState for PasswordVerified {}
impl SessionState for MfaVerified {}

/// جلسة مصادقة بنمط `Typestate` مغلق تضمن وقت الترجمة عدم تنفيذ العمليات الحساسة قبل `MFA`.
///
/// يستخدم الحقل `_state: PhantomData<fn() -> State>` لحمل علامة الحالة دون امتلاك قيمة منها.
///
/// ```compile_fail,E0599
/// use ex_06_web_security::auth_access::AuthSession;
///
/// let session = AuthSession::new("sid-1");
/// // ❌ خطأ ترجمة E0599: لا يمكن تنفيذ عملية حساسة على جلسة لم تجتز كلمة المرور و `MFA`
/// let _ = session.perform_privileged_action("delete-account");
/// ```
///
/// ```compile_fail,E0599
/// use ex_06_web_security::auth_access::{AuthSession, ConstantTimeOtpVerifier};
///
/// let session = AuthSession::new("sid-1");
/// let otp = ConstantTimeOtpVerifier::new("123456");
/// // ❌ خطأ ترجمة E0599: لا يمكن استدعاء `verify_mfa` قبل اجتياز `verify_password`
/// let _ = session.verify_mfa("123456", &otp);
/// ```
pub struct AuthSession<State: SessionState> {
    #[allow(dead_code)]
    session_id: String,
    #[allow(dead_code)]
    _state: PhantomData<fn() -> State>,
}

impl<State: SessionState> fmt::Debug for AuthSession<State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSession")
            .field("session_id", &"[REDACTED]")
            .finish()
    }
}

/// مدقّق كلمات المرور لترقية [`AuthSession<Unauthenticated>`] إلى `PasswordVerified`.
///
/// يمنع تزوير الانتقال بقيمة منطقية خام (`bool`) ويفرض تمرير كلمة المرور عبر مدقّق فعلي
/// محصور بهذه الوحدة عبر السمة المغلقة `private::Sealed`.
///
/// ```compile_fail,E0277
/// use ex_06_web_security::auth_access::PasswordVerifier;
///
/// struct AlwaysTrueVerifier;
/// // ❌ خطأ ترجمة E0277: السمة مغلقة عبر `private::Sealed` لمنع تزوير مدقّق متساهل
/// impl PasswordVerifier for AlwaysTrueVerifier {
///     fn verify_password(&self, _password: &str) -> bool {
///         true
///     }
/// }
/// ```
pub trait PasswordVerifier: private::Sealed {
    /// يتحقق من مطابقة كلمة المرور المقدَّمة بزمن ثابت.
    fn verify_password(&self, password: &str) -> bool;
}

/// مدقّق رمز التحقق متعدد العوامل (`MFA` / `OTP`) لترقية الجلسة إلى `MfaVerified`.
///
/// ```compile_fail,E0277
/// use ex_06_web_security::auth_access::MfaVerifier;
///
/// struct AlwaysTrueMfa;
/// // ❌ خطأ ترجمة E0277: السمة مغلقة عبر `private::Sealed` لمنع تزوير مدقّق `MFA` متساهل
/// impl MfaVerifier for AlwaysTrueMfa {
///     fn verify_mfa(&self, _otp_code: &str) -> bool {
///         true
///     }
/// }
/// ```
pub trait MfaVerifier: private::Sealed {
    /// يتحقق من صحة رمز `MFA` المقدَّم بزمن ثابت.
    fn verify_mfa(&self, otp_code: &str) -> bool;
}

/// مدقّق كلمة مرور تعليمي (بصفر تبعيات) يعتمد على [`constant_time_eq`] ويحجب السر في `Debug`.
pub struct ConstantTimePasswordVerifier {
    expected_password: String,
}

impl ConstantTimePasswordVerifier {
    /// يُنشئ مدقّق كلمة مرور ثابت الزمن.
    pub fn new(expected_password: impl Into<String>) -> Self {
        Self {
            expected_password: expected_password.into(),
        }
    }
}

impl fmt::Debug for ConstantTimePasswordVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConstantTimePasswordVerifier([REDACTED])")
    }
}

impl private::Sealed for ConstantTimePasswordVerifier {}

impl PasswordVerifier for ConstantTimePasswordVerifier {
    fn verify_password(&self, password: &str) -> bool {
        constant_time_eq(self.expected_password.as_bytes(), password.as_bytes())
    }
}

/// مدقّق `OTP`/`MFA` تعليمي (بصفر تبعيات) يعتمد على [`constant_time_eq`] ويحجب الرمز في `Debug`.
pub struct ConstantTimeOtpVerifier {
    expected_code: String,
}

impl ConstantTimeOtpVerifier {
    /// يُنشئ مدقّق رمز `MFA` ثابت الزمن.
    pub fn new(expected_code: impl Into<String>) -> Self {
        Self {
            expected_code: expected_code.into(),
        }
    }
}

impl fmt::Debug for ConstantTimeOtpVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConstantTimeOtpVerifier([REDACTED])")
    }
}

impl private::Sealed for ConstantTimeOtpVerifier {}

impl MfaVerifier for ConstantTimeOtpVerifier {
    fn verify_mfa(&self, otp_code: &str) -> bool {
        constant_time_eq(self.expected_code.as_bytes(), otp_code.as_bytes())
    }
}

impl AuthSession<Unauthenticated> {
    /// يُنشئ جلسة جديدة في حالة `Unauthenticated`.
    pub fn new(_session_id: impl Into<String>) -> Self {
        todo!("أكمل AuthSession::new وفق المواصفة")
    }

    /// ينقل الجلسة إلى `PasswordVerified` فقط إذا نجح `verifier.verify_password(password)`،
    /// وإلا يعيد `Err(AuthError::InvalidCredentials)`.
    pub fn verify_password(
        self,
        _password: &str,
        _verifier: &impl PasswordVerifier,
    ) -> Result<AuthSession<PasswordVerified>, AuthError> {
        todo!("أكمل AuthSession::verify_password وفق المواصفة")
    }
}

impl AuthSession<PasswordVerified> {
    /// ينقل الجلسة إلى `MfaVerified` فقط إذا نجح `verifier.verify_mfa(otp_code)`
    /// مع تدوير معرّف الجلسة إلى `format!("rot-{}", self.session_id)` لمنع تثبيت الجلسة،
    /// وإلا يعيد `Err(AuthError::InvalidMfaCode)`.
    pub fn verify_mfa(
        self,
        _otp_code: &str,
        _verifier: &impl MfaVerifier,
    ) -> Result<AuthSession<MfaVerified>, AuthError> {
        todo!("أكمل AuthSession::verify_mfa وفق المواصفة")
    }
}

impl AuthSession<MfaVerified> {
    /// ينفّذ عملية حساسة متاحة **فقط** بعد اجتياز `MFA` ويعيد `"{session_id}:{action}"`.
    pub fn perform_privileged_action(&self, _action: &str) -> String {
        todo!("أكمل perform_privileged_action وفق المواصفة")
    }

    /// يعيد معرّف الجلسة الموثَّقة.
    pub fn session_id(&self) -> &str {
        todo!("أكمل session_id وفق المواصفة")
    }
}

// ============================================================================
// التمرين 4 (درس 6.2): تفويض عزل المستأجرين ضد BOLA / IDOR
// ============================================================================

/// دور المستخدم داخل المستأجر.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Member,
    Admin,
}

/// فحص عزل المستأجر وملكية المورد لمنع BOLA / IDOR.
///
/// القواعد المطلوبة:
/// - يجب أن يتطابق `actor_tenant_id == resource_tenant_id` دائمًا (حتى للمشرف `Role::Admin`!).
/// - داخل نفس المستأجر: اسمح (`true`) فقط إذا كان `actor_user_id == resource_owner_id`
///   أو `actor_role == Role::Admin`.
/// - **قاعدة الاستجابة الخارجية:** في نقاط HTTP يجب تعيين الرفض العابر للمستأجرين إلى
///   **`404 Not Found`** (وليس `403 Forbidden` أبدًا) لمنع تسريب وجود معرّفات المستأجرين الآخرين.
pub fn authorize_tenant_resource(
    _actor_tenant_id: u64,
    _actor_user_id: u64,
    _actor_role: Role,
    _resource_tenant_id: u64,
    _resource_owner_id: u64,
) -> bool {
    todo!("أكمل authorize_tenant_resource وفق المواصفة")
}

// ============================================================================
// التمرين 5 (درس 6.2): غلاف حجب الأسرار (Secret<T>)
// ============================================================================

/// غلاف آمن للأسرار (مفاتيح API، كلمات المرور، رموز الجلسات) يحجب القيمة في `Debug` و `Display`.
///
/// القواعد المطلوبة:
/// - [`Secret::new`] يغلّف القيمة السرية دون فضحها.
/// - [`Secret::expose_secret`] يعيد مرجعًا صريحًا `&T` عند الحاجة المقصودة فقط.
/// - كلٌّ من `fmt::Debug` و `fmt::Display` يكتبان `"[REDACTED]"` دائمًا ولا يطبعان القيمة الداخلية أبدًا.
///
/// محاولة بناء أو قراءة الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_06_web_security::Secret;
///
/// fn bypass() -> Secret<String> {
///     Secret { 0: String::from("raw-secret") }
/// }
/// ```
pub struct Secret<T>(#[allow(dead_code)] T);

impl<T> Secret<T> {
    /// يغلّف قيمة سرية لمنع تسريبها العرضي في السجلات.
    pub fn new(_value: T) -> Self {
        todo!("أكمل Secret::new وفق المواصفة")
    }

    /// وصول صريح ومقصود إلى القيمة السرية عند الحاجة فقط.
    pub fn expose_secret(&self) -> &T {
        todo!("أكمل Secret::expose_secret وفق المواصفة")
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("أكمل fmt::Debug لـ Secret وفق المواصفة")
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("أكمل fmt::Display لـ Secret وفق المواصفة")
    }
}

// ============================================================================
// التمرين 6 (درس 6.2): تعقيم خلايا CSV ضد حقن الصيغ (Formula Injection)
// ============================================================================

/// يعقّم خلية CSV لمنع حقن الصيغ (`CSV / Formula Injection`) في Excel و LibreOffice.
///
/// القواعد المطلوبة:
/// - إذا بدأ النص بأحد المحارف الخطرة (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`)،
///   أو إذا بدأ النص بعد تجاهل المسافات الطرفية البادئة ومحارف التحكم (`char::is_control()` مثل `\0`)
///   ومحارف التنسيق الخفية (مثل `\u{00AD}` soft hyphen و `\u{061C}` ALM و BOM `\u{FEFF}`
///   و `\u{200B}..=\u{200F}` و `\u{202A}..=\u{202E}` و `\u{2060}` و `\u{2066}..=\u{2069}`)
///   بأحد بادئات الصيغ (`=`, `+`, `-`, `@`):
///   أعد سلسلة نصية مسبوقة بعلامة اقتباس مفردة `'` قبل محتوى الخلية الأصلي دون تعديل بقيته.
/// - خلاف ذلك (بما يشمل النص الفارغ والنص العادي أو المبدوء بمسافة/BOM تليها أحرف عادية):
///   أعد النص كما هو دون تعديل.
/// - **افتراض التصدير (RFC 4180):** يُفترض تمرير الناتج لاحقًا إلى مُسلسِل CSV متوافق مع
///   **RFC 4180** (مثل حزمة `csv`) لتولّي التنصيص وهروب الفواصل والأسطر الجديدة.
pub fn sanitize_csv_cell(_cell: &str) -> String {
    todo!("أكمل sanitize_csv_cell وفق المواصفة")
}

#[cfg(test)]
pub(crate) fn dynamic_test_secret(prefix: &str) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{prefix}-{}-{nanos}-{seq}", std::process::id())
}

#[cfg(test)]
pub(crate) struct CountingPasswordVerifier {
    inner: ConstantTimePasswordVerifier,
    calls: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl CountingPasswordVerifier {
    pub(crate) fn new(expected_password: impl Into<String>) -> Self {
        Self {
            inner: ConstantTimePasswordVerifier::new(expected_password),
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(crate) fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
impl private::Sealed for CountingPasswordVerifier {}

#[cfg(test)]
impl PasswordVerifier for CountingPasswordVerifier {
    fn verify_password(&self, password: &str) -> bool {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.verify_password(password)
    }
}

#[cfg(test)]
pub(crate) struct CountingMfaVerifier {
    inner: ConstantTimeOtpVerifier,
    calls: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl CountingMfaVerifier {
    pub(crate) fn new(expected_code: impl Into<String>) -> Self {
        Self {
            inner: ConstantTimeOtpVerifier::new(expected_code),
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(crate) fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
impl private::Sealed for CountingMfaVerifier {}

#[cfg(test)]
impl MfaVerifier for CountingMfaVerifier {
    fn verify_mfa(&self, otp_code: &str) -> bool {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.verify_mfa(otp_code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_eq() {
        let parsed = ex_guard_kit::ParsedSource::parse(include_str!("auth_access.rs"))
            .expect("auth_access.rs must parse cleanly as Rust 2024 source");
        parsed
            .assert_non_exhaustive("src/auth_access.rs", &["AuthError"])
            .expect("حارس #[non_exhaustive] على AuthError");
        parsed
            .assert_newtype_private("src/auth_access.rs", "CanonicalEmail")
            .expect("حارس خصوصية الحقل الداخلي في CanonicalEmail");
        parsed
            .assert_newtype_private("src/auth_access.rs", "Secret")
            .expect("حارس خصوصية الحقل الداخلي في Secret");
        let body = parsed
            .unique_fn_body("src/auth_access.rs", "constant_time_eq")
            .expect("constant_time_eq must have a unique production definition");

        assert!(constant_time_eq(b"hmac-tag-1234", b"hmac-tag-1234"));
        assert!(!constant_time_eq(b"hmac-tag-1234", b"hmac-tag-1235"));
        assert!(!constant_time_eq(b"Xmac-tag-1234", b"hmac-tag-1234"));
        assert!(!constant_time_eq(b"hmac-Xag-1234", b"hmac-tag-1234"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(constant_time_eq(b"", b""));

        assert!(
            !parsed.fn_params_have_short_circuit_with_helpers(&body, &[]),
            "constant_time_eq must not use short-circuit equality (`==`, `!=`, `.eq()`, `.cmp()`, `.all()`, `.any()`, helper delegation, or local alias rebindings) on its parameters"
        );
        assert!(
            !body.contains_call("constant_time_eq"),
            "constant_time_eq must not self-recurse"
        );
        assert!(
            body.has_loop(),
            "constant_time_eq must iterate across all bytes in a loop"
        );
        assert!(
            !body.has_loop_early_exit(),
            "constant_time_eq must not use early exit (`return`, `break`, or `?`) inside the comparison loop"
        );
        assert!(
            (body.has_bitwise_op_or_trait_fn("^") || body.has_bitwise_op_or_trait_fn("^="))
                && (body.has_bitwise_op_or_trait_fn("|") || body.has_bitwise_op_or_trait_fn("|="))
                && body.has_call_with_tainted_param_arg(&["black_box"]),
            "constant_time_eq must accumulate differences with bitwise `^` and `|`/`|=` and pass the tainted accumulator through `black_box`"
        );
    }

    #[test]
    fn test_canonical_email() {
        let a = CanonicalEmail::parse("  Alice@Company.COM ").expect("valid email");
        let b = CanonicalEmail::parse("alice@company.com").expect("valid email");
        assert_eq!(a, b);
        assert_eq!(a.as_str(), "alice@company.com");

        for (raw, expected) in [
            (
                "User.Name_1+tag-2%3@Sub-1.Example-2.COM",
                "user.name_1+tag-2%3@sub-1.example-2.com",
            ),
            (
                "123_456+789-0%a.b@99-mail.01-corp.org",
                "123_456+789-0%a.b@99-mail.01-corp.org",
            ),
        ] {
            assert_eq!(
                CanonicalEmail::parse(raw)
                    .expect("valid email with allowed non-alphabetic characters should succeed")
                    .as_str(),
                expected
            );
        }

        for invalid in [
            "",
            "   ",
            "no-at-sign.com",
            "a@b@c.com",
            "@company.com",
            "alice@",
            "a@localhost",
            "a@.company.com",
            "a@company.com.",
            "a@company..com",
            "a b@company.com",
            "a\r\n@company.com",
            "älice@company.com",
            ".alice@company.com",
            "alice.@company.com",
            "ali..ce@company.com",
            "alice!@company.com",
            "alice$bob@company.com",
            "alice/bob@company.com",
            "alice@-company.com",
            "alice@company-.com",
            "alice@comp_any.com",
            "alice@comp!any.com",
        ] {
            assert_eq!(
                CanonicalEmail::parse(invalid),
                Err(AuthError::InvalidEmail),
                "must reject invalid email: {invalid:?}"
            );
        }

        let too_long_local = format!("{}@company.com", "a".repeat(65));
        assert_eq!(
            CanonicalEmail::parse(&too_long_local),
            Err(AuthError::InvalidEmail)
        );

        let too_long_label = format!("alice@{}.com", "b".repeat(64));
        assert_eq!(
            CanonicalEmail::parse(&too_long_label),
            Err(AuthError::InvalidEmail)
        );

        let max_len_email = format!(
            "{}@{}.{}.{}.com",
            "a".repeat(64),
            "b".repeat(61),
            "c".repeat(61),
            "d".repeat(61)
        );
        assert_eq!(max_len_email.len(), 254);
        assert_eq!(
            CanonicalEmail::parse(&max_len_email)
                .expect("254-byte email with valid <=63-byte RFC 1035 labels should be accepted")
                .as_str(),
            max_len_email
        );

        let too_long_total = format!(
            "{}@{}.{}.{}.com",
            "a".repeat(64),
            "b".repeat(62),
            "c".repeat(61),
            "d".repeat(61)
        );
        assert_eq!(too_long_total.len(), 255);
        assert_eq!(
            CanonicalEmail::parse(&too_long_total),
            Err(AuthError::InvalidEmail)
        );
    }

    #[test]
    fn test_mfa_typestate_session() {
        let expected_pwd = dynamic_test_secret("pwd");
        let wrong_pwd = format!("{expected_pwd}-wrong");
        let expected_otp = dynamic_test_secret("otp");
        let wrong_otp = format!("{expected_otp}-wrong");

        let raw_pwd_verifier = ConstantTimePasswordVerifier::new(&expected_pwd);
        let raw_mfa_verifier = ConstantTimeOtpVerifier::new(&expected_otp);

        let pwd_debug = format!("{raw_pwd_verifier:?}");
        assert!(pwd_debug.contains("[REDACTED]"));
        assert!(!pwd_debug.contains(&expected_pwd));

        let mfa_debug = format!("{raw_mfa_verifier:?}");
        assert!(mfa_debug.contains("[REDACTED]"));
        assert!(!mfa_debug.contains(&expected_otp));

        let pwd_verifier = CountingPasswordVerifier::new(&expected_pwd);
        let mfa_verifier = CountingMfaVerifier::new(&expected_otp);

        assert_eq!(
            AuthSession::new("s1")
                .verify_password(&wrong_pwd, &pwd_verifier)
                .unwrap_err(),
            AuthError::InvalidCredentials
        );
        assert_eq!(
            pwd_verifier.calls(),
            1,
            "verify_password must invoke PasswordVerifier on rejection"
        );
        assert_eq!(mfa_verifier.calls(), 0);

        let pwd_ok = AuthSession::new("s1")
            .verify_password(&expected_pwd, &pwd_verifier)
            .expect("password should succeed");
        assert_eq!(
            pwd_verifier.calls(),
            2,
            "verify_password must invoke PasswordVerifier on acceptance"
        );
        assert_eq!(
            pwd_ok.verify_mfa(&wrong_otp, &mfa_verifier).unwrap_err(),
            AuthError::InvalidMfaCode
        );
        assert_eq!(
            mfa_verifier.calls(),
            1,
            "verify_mfa must invoke MfaVerifier on rejection"
        );

        let mfa_ok = AuthSession::new("s2")
            .verify_password(&expected_pwd, &pwd_verifier)
            .expect("password should succeed")
            .verify_mfa(&expected_otp, &mfa_verifier)
            .expect("MFA should succeed");
        assert_eq!(pwd_verifier.calls(), 3);
        assert_eq!(
            mfa_verifier.calls(),
            2,
            "verify_mfa must invoke MfaVerifier on acceptance"
        );

        let session_debug = format!("{mfa_ok:?}");
        assert!(session_debug.contains("[REDACTED]"));
        assert!(!session_debug.contains("rot-s2"));
        assert!(!session_debug.contains("s2"));
        assert_ne!(mfa_ok.session_id(), "s2");
        assert_eq!(mfa_ok.session_id(), "rot-s2");
        assert_eq!(mfa_ok.perform_privileged_action("export"), "rot-s2:export");
    }

    #[test]
    fn test_authorize_tenant_resource() {
        // Owner in same tenant
        assert!(authorize_tenant_resource(10, 42, Role::Member, 10, 42));
        // Admin in same tenant
        assert!(authorize_tenant_resource(10, 99, Role::Admin, 10, 42));
        // Another member in same tenant (BOLA)
        assert!(!authorize_tenant_resource(10, 43, Role::Member, 10, 42));
        // Admin from another tenant (cross-tenant isolation)
        assert!(!authorize_tenant_resource(20, 99, Role::Admin, 10, 42));
        // Same user ID across different tenants must still be rejected
        assert!(!authorize_tenant_resource(20, 42, Role::Member, 10, 42));
        assert!(!authorize_tenant_resource(20, 42, Role::Admin, 10, 42));
    }

    #[test]
    fn test_secret_redaction() {
        let api_key = Secret::new("sk_live_very_secret_token".to_string());
        assert_eq!(format!("{api_key:?}"), "[REDACTED]");
        assert_eq!(format!("{api_key}"), "[REDACTED]");
        assert_eq!(api_key.expose_secret(), "sk_live_very_secret_token");

        let db_pass = Secret::new("pg_pass_9f8e7d".to_string());
        assert_eq!(format!("{db_pass:?}"), "[REDACTED]");
        assert_eq!(format!("{db_pass}"), "[REDACTED]");
        assert_eq!(db_pass.expose_secret(), "pg_pass_9f8e7d");
    }

    #[test]
    fn test_sanitize_csv_cell() {
        assert_eq!(
            sanitize_csv_cell("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(sanitize_csv_cell("+1+1"), "'+1+1");
        assert_eq!(sanitize_csv_cell("-2+3"), "'-2+3");
        assert_eq!(sanitize_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(sanitize_csv_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(sanitize_csv_cell("\r=1+1"), "'\r=1+1");
        assert_eq!(sanitize_csv_cell("\n=1+1"), "'\n=1+1");
        assert_eq!(sanitize_csv_cell("\tnormal"), "'\tnormal");
        assert_eq!(sanitize_csv_cell("\rnormal"), "'\rnormal");
        assert_eq!(sanitize_csv_cell("\nnormal"), "'\nnormal");
        assert_eq!(sanitize_csv_cell(" =1+1"), "' =1+1");
        assert_eq!(sanitize_csv_cell("   -2+3"), "'   -2+3");
        assert_eq!(sanitize_csv_cell(" normal"), " normal");
        assert_eq!(sanitize_csv_cell("normal value"), "normal value");
        assert_eq!(sanitize_csv_cell(""), "");

        // Invisible format/control prefixes (soft hyphen, ALM, BOM, ZWSP, ZWNJ, ZWJ, LRM, RLM,
        // bidi embeddings/overrides/isolates, WJ, NUL, C0 controls) before formulas
        for bypassed in [
            "\u{00AD}=1+1",
            "\u{061C}=1+1",
            "\u{FEFF}=1+1",
            "\u{200B}+1+1",
            "\u{200C}-2+3",
            "\u{200D}@SUM(A1:A2)",
            "\u{200E}=1+1",
            "\u{200F}+1+1",
            "\u{202A}-2+3",
            "\u{202E}=CMD|' /C calc'!A0",
            "\u{2060}=HYPERLINK(\"http://evil\")",
            "\u{2066}=1+1",
            "\u{2069}@SUM(A1:A2)",
            "\0=CMD|' /C calc'!A0",
            "\x01\x02 =1+1",
            "\u{FEFF}\u{200B}\u{202E}  =1+1",
        ] {
            assert_eq!(
                sanitize_csv_cell(bypassed),
                format!("'{bypassed}"),
                "must neutralize invisible/control prefix before formula: {bypassed:?}"
            );
        }
        assert_eq!(sanitize_csv_cell("\u{FEFF}hello"), "\u{FEFF}hello");
        assert_eq!(sanitize_csv_cell("\u{200F}مرحبا"), "\u{200F}مرحبا");
    }
}
