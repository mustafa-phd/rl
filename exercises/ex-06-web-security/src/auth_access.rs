//! # وحدة المصادقة والهوية والتفويض وعزل البيانات (الدرسان 6.1 و 6.2)
//!
//! تغطي هذه الوحدة 6 ثوابت أمنية أساسية تحت `#![forbid(unsafe_code)]` مع حزمة `secret-primitives` المحلية لتصفير الأسرار عند الإسقاط (`ZeroizeOnDrop`):
//! 1. **المقارنة ثابتة الزمن (`constant_time_eq`):** منع تسريب التوقيت عند مقارنة رموز CSRF/HMAC/OTP.
//! 2. **تطبيع البريد الإلكتروني (`CanonicalEmail`):** منع ازدواجية الحسابات وهجمات Pre-Hijacking.
//! 3. **آلة حالة المصادقة و`MFA` المغلقة (`AuthSession<State>`):** فرض تسلسل
//!    `Unauthenticated -> PasswordVerified -> MfaVerified` وقت الترجمة بسمة مغلقة (`Sealed`)
//!    و`PhantomData<fn() -> State>`.
//! 4. **عزل المستأجرين ضد BOLA/IDOR (`Role`, `authorize_tenant_resource`):** منع الوصول العابر للمستأجرين.
//! 5. **حجب الأسرار (`Secret<T>`):** منع تسريب المفاتيح والرموز في `Debug`/`Display` (`[REDACTED]`).
//! 6. **تعقيم خلايا CSV (`sanitize_csv_cell`):** منع حقن الصيغ (`CSV / Formula Injection`).

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

use secret_primitives::SecretString;
use zeroize::{Zeroize, ZeroizeOnDrop};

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

/// أخطاء تحليل وتطبيع البريد الإلكتروني.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailError {
    /// صيغة البريد الإلكتروني غير صالحة أو تحتوي على أحرف تحكم/مسافات داخلية.
    InvalidEmail,
}

impl fmt::Display for EmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEmail => f.write_str("invalid email address"),
        }
    }
}

impl std::error::Error for EmailError {}

/// أخطاء جلسة المصادقة ومدقّقات كلمة المرور و`MFA`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// السرّ المُمرَّر (كلمة مرور أو رمز `OTP`) فارغ أو مكوَّن من مسافات فقط.
    EmptySecret,
    /// معرّف الجلسة فارغ أو مكوَّن من مسافات فقط.
    EmptySessionId,
    /// بيانات الدخول الأولية (كلمة المرور) غير صحيحة.
    InvalidCredentials,
    /// رمز التحقق متعدد العوامل (`MFA`) غير صحيح.
    InvalidMfaCode,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند تدوير معرّف الجلسة.
    RngFailed,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySecret => f.write_str("secret must not be empty or whitespace-only"),
            Self::EmptySessionId => {
                f.write_str("session identifier must not be empty or whitespace-only")
            }
            Self::InvalidCredentials => f.write_str("invalid credentials"),
            Self::InvalidMfaCode => f.write_str("invalid MFA code"),
            Self::RngFailed => {
                f.write_str("OS CSPRNG unavailable while rotating session identifier")
            }
        }
    }
}

impl std::error::Error for SessionError {}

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
    /// يحلّل البريد الإلكتروني ويطبّعه؛ يرفض الصيغ المشوّهة أو أحرف التحكم بـ [`EmailError::InvalidEmail`].
    pub fn parse(_raw: &str) -> Result<Self, EmailError> {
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
/// let session = AuthSession::new("sid-1").unwrap();
/// // ❌ خطأ ترجمة E0599: لا يمكن تنفيذ عملية حساسة على جلسة لم تجتز كلمة المرور و `MFA`
/// let _ = session.perform_privileged_action("delete-account");
/// ```
///
/// ```compile_fail,E0599
/// use ex_06_web_security::auth_access::{AuthSession, ConstantTimeOtpVerifier};
///
/// let session = AuthSession::new("sid-1").unwrap();
/// let otp = ConstantTimeOtpVerifier::new("123456").unwrap();
/// // ❌ خطأ ترجمة E0599: لا يمكن استدعاء `verify_mfa` قبل اجتياز `verify_password`
/// let _ = session.verify_mfa("123456", &otp);
/// ```
pub struct AuthSession<State: SessionState> {
    #[allow(dead_code)]
    session_id: SecretString,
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

/// مدقّق كلمة مرور يعتمد على [`constant_time_eq`] ويغلّف السر في [`SecretString`] من `secret-primitives`
/// لضمان التصفير التلقائي عند الإسقاط (`ZeroizeOnDrop`) وحجب السر في `Debug` تحت `#![forbid(unsafe_code)]`.
pub struct ConstantTimePasswordVerifier {
    expected_password: SecretString,
}

impl ConstantTimePasswordVerifier {
    /// يُنشئ مدقّق كلمة مرور ثابت الزمن، ويرفض النص الفارغ أو المكوَّن من مسافات فقط بـ [`SessionError::EmptySecret`].
    pub fn new(expected_password: impl Into<String>) -> Result<Self, SessionError> {
        let expected_password = expected_password.into();
        if expected_password.trim().is_empty() {
            return Err(SessionError::EmptySecret);
        }
        Ok(Self {
            expected_password: SecretString::new(expected_password),
        })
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

/// مدقّق `OTP`/`MFA` يعتمد على [`constant_time_eq`] ويغلّف الرمز في [`SecretString`] من `secret-primitives`
/// لضمان التصفير التلقائي عند الإسقاط (`ZeroizeOnDrop`) وحجب الرمز في `Debug` تحت `#![forbid(unsafe_code)]`.
pub struct ConstantTimeOtpVerifier {
    expected_code: SecretString,
}

impl ConstantTimeOtpVerifier {
    /// يُنشئ مدقّق رمز `MFA` ثابت الزمن، ويرفض النص الفارغ أو المكوَّن من مسافات فقط بـ [`SessionError::EmptySecret`].
    pub fn new(expected_code: impl Into<String>) -> Result<Self, SessionError> {
        let expected_code = expected_code.into();
        if expected_code.trim().is_empty() {
            return Err(SessionError::EmptySecret);
        }
        Ok(Self {
            expected_code: SecretString::new(expected_code),
        })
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
    /// يُنشئ جلسة جديدة في حالة `Unauthenticated`، ويرفض معرّف الجلسة الفارغ أو المكوَّن من مسافات فقط
    /// بـ [`SessionError::EmptySessionId`].
    pub fn new(_session_id: impl Into<String>) -> Result<Self, SessionError> {
        todo!("أكمل AuthSession::new وفق المواصفة")
    }

    /// ينقل الجلسة إلى `PasswordVerified` فقط إذا نجح `verifier.verify_password(password)`،
    /// مع تدوير فوري لمعرّف الجلسة إلى معرّف جديد غير فارغ ومختلف عن المعرّف السابق ولا يضمّنه
    /// ومختلف عبر الاستدعاءات المتكررة (مثل توليد رمز سداسي عبر `RandomState` + عدّاد `AtomicU64`
    /// في التمرين بصفر تبعيات، و`getrandom::fill` بطول 256 بت في الإنتاج وفق `OWASP ASVS V3.2.1`)؛
    /// وإلا يعيد `Err(SessionError::InvalidCredentials)`.
    pub fn verify_password(
        self,
        _password: &str,
        _verifier: &impl PasswordVerifier,
    ) -> Result<AuthSession<PasswordVerified>, SessionError> {
        todo!("أكمل AuthSession::verify_password وفق المواصفة")
    }
}

impl AuthSession<PasswordVerified> {
    /// ينقل الجلسة إلى `MfaVerified` فقط إذا نجح `verifier.verify_mfa(otp_code)`،
    /// مع تدوير ثانٍ مستقل لمعرّف الجلسة إلى معرّف جديد غير فارغ ومختلف عن معرّف `PasswordVerified`
    /// وعن المعرّف الأولي ولا يضمّن أيًّا منهما ومختلف عبر الاستدعاءات المتكررة لمنع تثبيت الجلسة؛
    /// وإلا يعيد `Err(SessionError::InvalidMfaCode)`.
    pub fn verify_mfa(
        self,
        _otp_code: &str,
        _verifier: &impl MfaVerifier,
    ) -> Result<AuthSession<MfaVerified>, SessionError> {
        todo!("أكمل AuthSession::verify_mfa وفق المواصفة")
    }

    /// يعيد معرّف الجلسة المُدوَّر بعد اجتياز كلمة المرور (قبل إتمام `MFA`).
    pub fn session_id(&self) -> &str {
        todo!("أكمل AuthSession<PasswordVerified>::session_id وفق المواصفة")
    }
}

impl AuthSession<MfaVerified> {
    /// ينفّذ عملية حساسة متاحة **فقط** بعد اجتياز `MFA` ويعيد إيصالًا محجوبًا `"[REDACTED]:{action}"`
    /// لا يحتوي أبدًا على معرّف الجلسة الخام.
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

/// غلاف آمن للأسرار (مفاتيح API، كلمات المرور، رموز الجلسات) يحجب القيمة في `Debug` و `Display`
/// ويصفّر الذاكرة تلقائيًا عند الإسقاط (`Drop` + `ZeroizeOnDrop`).
///
/// القواعد المطلوبة:
/// - يشترط النوع الداخلي `T: Zeroize` لتصفير البايتات الحساسة حتميًا عند الإسقاط.
/// - [`Secret::new`] يغلّف القيمة السرية دون فضحها.
/// - [`Secret::expose_secret`] يعيد مرجعًا صريحًا `&T` عند الحاجة المقصودة فقط.
/// - كلٌّ من `fmt::Debug` و `fmt::Display` يكتبان `"[REDACTED]"` دائمًا ولا يطبعان القيمة الداخلية أبدًا.
/// - عند إسقاط [`Secret<T>`] يُستدعى `self.0.zeroize()` تلقائيًا داخل `Drop` مع تنفيذ `ZeroizeOnDrop`.
///
/// محاولة بناء أو قراءة الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_06_web_security::Secret;
///
/// fn bypass() -> Secret<String> {
///     Secret { 0: String::from("raw-secret") }
/// }
/// ```
pub struct Secret<T: Zeroize>(#[allow(dead_code)] T);

impl<T: Zeroize> Secret<T> {
    /// يغلّف قيمة سرية لمنع تسريبها العرضي في السجلات وتصفيرها عند الإسقاط.
    pub fn new(_value: T) -> Self {
        todo!("أكمل Secret::new وفق المواصفة")
    }

    /// وصول صريح ومقصود إلى القيمة السرية عند الحاجة فقط.
    pub fn expose_secret(&self) -> &T {
        todo!("أكمل Secret::expose_secret وفق المواصفة")
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> ZeroizeOnDrop for Secret<T> {}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("أكمل fmt::Debug لـ Secret وفق المواصفة")
    }
}

impl<T: Zeroize> fmt::Display for Secret<T> {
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
///   أعد `Cow::Borrowed(cell)` بصفر تخصيص دون تعديل.
/// - **افتراض التصدير (RFC 4180):** يُفترض تمرير الناتج لاحقًا إلى مُسلسِل CSV متوافق مع
///   **RFC 4180** (مثل حزمة `csv`) لتولّي التنصيص وهروب الفواصل والأسطر الجديدة.
pub fn sanitize_csv_cell(_cell: &str) -> Cow<'_, str> {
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
            inner: ConstantTimePasswordVerifier::new(expected_password)
                .expect("test password must be non-empty"),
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
            inner: ConstantTimeOtpVerifier::new(expected_code)
                .expect("test OTP code must be non-empty"),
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
#[path = "auth_access_tests.rs"]
mod tests;
