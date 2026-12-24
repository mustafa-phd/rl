//! # وحدة المصادقة الحديثة واسترداد الحسابات والهوية المؤسسية (الدرسان 6.1ب و 6.1ج)
//!
//! تغطي هذه الوحدة 5 ثوابت أمنية حديثة بصفر تبعيات خارجية (`std` فقط) وتحت `#![forbid(unsafe_code)]`:
//! 1. **فصل نطاق رموز الاسترداد (`ScopedToken<S>` + `Sealed` + `RecoveryService`):**
//!    منع خلط غرض الرموز (`Token Purpose Confusion`) وقت الترجمة مع استهلاك أحادي ورفع `session_version`.
//! 2. **مدقّق تأكيدات `WebAuthn` / `Passkeys` (`WebAuthnVerifier`):**
//!    التحقق الحرفي من `origin`، مقارنة `rpIdHash` بزمن ثابت، استهلاك التحدّي لمرة واحدة،
//!    أعلام `UP`/`UV`، ربط المالك بالحساب، وكشف الاستنساخ عبر `signCount` مع دعم Passkeys المتزامنة (`0 -> 0`).
//! 3. **حارس منع إعادة استخدام `TOTP` (`TotpReplayGuard`):**
//!    رفض أي خطوة زمنية `<= last_accepted_step` لكل مستخدم.
//! 4. **مخزن «تذكّرني» (`RememberMeStore`):**
//!    نمط `selector:validator` مع تخزين تجزئة `validator` ومقارنة ثابتة الزمن وتدوير فوري عند النجاح
//!    وإبطال كافة جلسات المستخدم عند كشف السرقة (`Theft Detection`).
//! 5. **حارس هجوم خلط مزوّدي `OAuth` (`OAuthMixUpGuard` — `RFC 9207`):**
//!    التحقق الحرفي من معرّف المصدِر `iss` مقابل المصدِر المتوقَّع المحفوظ في الجلسة.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;

/// أخطاء وحدة المصادقة الحديثة واسترداد الحسابات.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModernAuthError {
    /// معرّف الرمز أو المعامل فارغ أو غير صالح.
    EmptyTokenOrParameter,
    /// تم استهلاك الرمز مسبقًا.
    TokenAlreadyConsumed,
    /// الرمز غير نشط في هذه الخدمة (تم إبطاله برمز أحدث أو صادر من نسخة أخرى).
    TokenRevokedOrUnknown,
    /// محاولة إصدار رمز استرداد أو تفعيل بمعرّف نشط مسبقًا.
    DuplicateRecoveryToken,
    /// الأصل (`origin`) غير مطابق حرفيًا.
    OriginMismatch,
    /// تجزئة `rpIdHash` غير مطابقة.
    RpIdHashMismatch,
    /// التحدّي غير معروف أو أُعيد استخدامه.
    UnknownOrReplayedChallenge,
    /// معرّف المفتاح مسجَّل مسبقًا.
    DuplicateCredential,
    /// التحدّي نشط مسبقًا.
    DuplicateChallenge,
    /// علم وجود المستخدم (`UP = 0x01`) غير مفعَّل.
    UserPresenceMissing,
    /// علم التحقق من المستخدم (`UV = 0x04`) مطلوب ولكنه غير مفعَّل.
    UserVerificationRequired,
    /// معرّف المفتاح غير معروف.
    UnknownCredential,
    /// تم تجميد المفتاح مسبقًا بسبب اشتباه في استنساخه.
    CredentialFrozen,
    /// المفتاح لا ينتمي إلى الحساب المطالَب به.
    CredentialOwnerMismatch,
    /// اشتباه في استنساخ مفتاح عتادي بسبب عدم تقدّم `signCount`.
    ClonedAuthenticatorSuspected {
        stored_count: u32,
        received_count: u32,
    },
    /// الخطوة الزمنية لرمز `TOTP` خارج نافذة الانحراف المسموحة حول الوقت الحالي.
    TotpStepOutOfWindow {
        current_step: u64,
        max_skew: u64,
        received_step: u64,
    },
    /// إعادة استخدام رمز `TOTP` في نفس نافذة الـ 30 ثانية أو أقدم.
    TotpReplayDetected {
        last_accepted_step: u64,
        received_step: u64,
    },
    /// صيغة كوكي «تذكّرني» غير صالحة (المتوقَّع `selector:validator` غير فارغين وضمن بايتات `cookie-octet` وفق RFC 6265 §4.1.1 باستثناء `:`: `0x21`, `0x23..=0x2B`, `0x2D..=0x39`, `0x3C..=0x5B`, `0x5D..=0x7E`).
    MalformedRememberMeCookie,
    /// معرّف `selector` مسجَّل مسبقًا.
    DuplicateRememberMeSelector,
    /// معرّف `selector` غير معروف.
    UnknownRememberMeSelector,
    /// محاولة تدوير كوكي «تذكّرني» بنفس `validator` الحالي (التدوير الذاتي مرفوض).
    RememberMeValidatorReused,
    /// كشف سرقة كوكي «تذكّرني» مع إبطال كل جلسات المستخدم.
    RememberMeTheftDetected { user_id: u64 },
    /// حالة تدفق `OAuth` غير معروفة أو مستهلَكة.
    UnknownOAuthState,
    /// حالة تدفق `OAuth` نشطة مسبقًا.
    DuplicateOAuthState,
    /// جلسة استدعاء `OAuth` لا تطابق الجلسة التي بدأت التدفق (`Login CSRF`).
    OAuthSessionMismatch,
    /// معرّف المصدِر `iss` (`RFC 9207`) مفقود أو فارغ.
    MissingIssuer,
    /// عدم تطابق معرّف المصدِر `iss` (`OAuth Mix-Up`).
    IssuerMismatch { expected: String, received: String },
}

impl fmt::Display for ModernAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTokenOrParameter => f.write_str("token or parameter must not be empty"),
            Self::TokenAlreadyConsumed => f.write_str("scoped token has already been consumed"),
            Self::TokenRevokedOrUnknown => {
                f.write_str("scoped token is revoked, superseded, or unknown to this service")
            }
            Self::DuplicateRecoveryToken => f.write_str("recovery token id is already active"),
            Self::OriginMismatch => f.write_str("WebAuthn origin mismatch"),
            Self::RpIdHashMismatch => f.write_str("WebAuthn rpIdHash mismatch"),
            Self::UnknownOrReplayedChallenge => {
                f.write_str("WebAuthn challenge is unknown or already consumed")
            }
            Self::DuplicateCredential => {
                f.write_str("WebAuthn credential id is already registered")
            }
            Self::DuplicateChallenge => f.write_str("WebAuthn challenge is already pending"),
            Self::UserPresenceMissing => f.write_str("WebAuthn user presence (UP) flag missing"),
            Self::UserVerificationRequired => {
                f.write_str("WebAuthn user verification (UV) flag required")
            }
            Self::UnknownCredential => f.write_str("unknown WebAuthn credential"),
            Self::CredentialFrozen => {
                f.write_str("WebAuthn credential is frozen due to suspected cloning")
            }
            Self::CredentialOwnerMismatch => {
                f.write_str("WebAuthn credential does not belong to claimed user")
            }
            Self::ClonedAuthenticatorSuspected {
                stored_count,
                received_count,
            } => write!(
                f,
                "cloned authenticator suspected (stored={stored_count}, received={received_count})"
            ),
            Self::TotpStepOutOfWindow {
                current_step,
                max_skew,
                received_step,
            } => write!(
                f,
                "TOTP time step {received_step} is outside allowed skew window around {current_step} (+/- {max_skew})"
            ),
            Self::TotpReplayDetected {
                last_accepted_step,
                received_step,
            } => write!(
                f,
                "TOTP replay detected (last={last_accepted_step}, received={received_step})"
            ),
            Self::MalformedRememberMeCookie => f.write_str("malformed remember-me cookie"),
            Self::DuplicateRememberMeSelector => {
                f.write_str("remember-me selector is already registered")
            }
            Self::UnknownRememberMeSelector => f.write_str("unknown remember-me selector"),
            Self::RememberMeValidatorReused => {
                f.write_str("remember-me rotation must use a fresh validator")
            }
            Self::RememberMeTheftDetected { user_id } => {
                write!(f, "remember-me theft detected for user {user_id}")
            }
            Self::UnknownOAuthState => f.write_str("OAuth state is unknown or already consumed"),
            Self::DuplicateOAuthState => f.write_str("OAuth state is already pending"),
            Self::OAuthSessionMismatch => {
                f.write_str("OAuth callback session does not match initiating session")
            }
            Self::MissingIssuer => f.write_str("missing RFC 9207 issuer (iss) parameter"),
            Self::IssuerMismatch { expected, received } => {
                write!(
                    f,
                    "OAuth issuer mismatch (expected '{expected}', received '{received}')"
                )
            }
        }
    }
}

impl std::error::Error for ModernAuthError {}

/// دالة تجزئة حتمية تعليمية (`std` فقط) لمختبر البداية.
///
/// تحذير: في الإنتاج استخدم تجزئة تشفيرية مثل `sha2::Sha256` كما في
/// `examples/level-06-web-security/src/modern_auth.rs`.
#[allow(dead_code)]
fn lab_hash_validator(validator: &str) -> [u8; 8] {
    let mut hasher = DefaultHasher::new();
    "ex-06-remember-me:".hash(&mut hasher);
    validator.hash(&mut hasher);
    hasher.finish().to_le_bytes()
}

/// مقارنة ثابتة الزمن تعليمية لشريحتَي بايتات (`std` فقط) للاستخدام داخل هذه الوحدة
/// دون اعتماد على إكمال وحدة `auth_access`.
///
/// تحذير: `std::hint::black_box` تلميح قياس أداء ولا يقدّم ضمانًا تشفيريًا رسميًا؛
/// هذه الدالة اليدوية تعليمية فقط (بصفر تبعيات) — في الإنتاج استخدم
/// `subtle::ConstantTimeEq` لأن المحسِّن (`LLVM`) قد يحوّل حلقة المقارنة
/// اليدوية إلى تفرّع مبكر عبر الأهداف.
#[allow(dead_code)]
fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

// ============================================================================
// التمرين 1 (درس 6.1ج): رموز الاسترداد المفصولة بالنطاق (ScopedToken<S> + Sealed)
// ============================================================================

mod sealed {
    pub trait Sealed {}
}

/// سمة مغلقة تحصر نطاقات رموز الاسترداد داخل هذه الوحدة فقط لمنع تزوير نطاق خارجي.
///
/// ```compile_fail,E0277
/// use ex_06_web_security::modern_auth::TokenScope;
///
/// struct ForgedScope;
/// // ❌ خطأ ترجمة E0277: السمة مغلقة عبر `mod sealed` الخاص لمنع تزوير نطاق خارجي
/// impl TokenScope for ForgedScope {}
/// ```
pub trait TokenScope: sealed::Sealed {}

/// نطاق التحقق من البريد الإلكتروني (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug)]
pub struct EmailVerifyScope(());

/// نطاق إعادة تعيين كلمة المرور (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use ex_06_web_security::modern_auth::PasswordResetScope;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = PasswordResetScope(());
/// ```
#[derive(Debug)]
pub struct PasswordResetScope(());

impl sealed::Sealed for EmailVerifyScope {}
impl sealed::Sealed for PasswordResetScope {}
impl TokenScope for EmailVerifyScope {}
impl TokenScope for PasswordResetScope {}

/// رمز استرداد مقترن بغرضه وقت الترجمة (`!Clone` / `!Copy`) ليُستهلك مرة واحدة فقط.
///
/// ```compile_fail,E0308
/// use ex_06_web_security::modern_auth::RecoveryService;
///
/// let mut svc = RecoveryService::new();
/// let email_tok = svc.issue_email_verify(42, "tok-1").unwrap();
/// // ❌ خطأ ترجمة E0308: يمنع خلط نطاق الرموز (تمرير رمز بريد لمسار إعادة تعيين كلمة المرور)
/// let _ = svc.complete_password_reset(email_tok);
/// ```
///
/// ```compile_fail,E0382
/// use ex_06_web_security::modern_auth::RecoveryService;
///
/// let mut svc = RecoveryService::new();
/// let reset_tok = svc.issue_password_reset(42, "tok-2").unwrap();
/// let _ = svc.complete_password_reset(reset_tok);
/// // ❌ خطأ ترجمة E0382: الرمز أحادي الاستهلاك (`!Clone`/`!Copy`) ولا يجوز تمريره مرتين
/// let _ = svc.complete_password_reset(reset_tok);
/// ```
pub struct ScopedToken<S: TokenScope> {
    #[allow(dead_code)]
    user_id: u64,
    #[allow(dead_code)]
    token_id: String,
    #[allow(dead_code)]
    _scope: PhantomData<fn() -> S>,
}

impl<S: TokenScope> fmt::Debug for ScopedToken<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedToken")
            .field("user_id", &self.user_id)
            .field("token_id", &"[REDACTED]")
            .finish()
    }
}

impl<S: TokenScope> ScopedToken<S> {
    /// يعيد معرّف المستخدم المرتبط بالرمز.
    pub fn user_id(&self) -> u64 {
        todo!("أكمل ScopedToken::user_id وفق المواصفة")
    }

    /// يعيد المعرّف النصي الفريد للرمز.
    pub fn token_id(&self) -> &str {
        todo!("أكمل ScopedToken::token_id وفق المواصفة")
    }
}

/// خدمة استرداد تفرض الاستهلاك الأحادي، وإبطال الرمز النشط السابق عند إعادة الإصدار،
/// والتحقق من مصدر الرمز، ورفع `session_version` عند إعادة تعيين كلمة المرور.
#[derive(Default)]
pub struct RecoveryService {
    #[allow(dead_code)]
    used_tokens: HashSet<String>,
    #[allow(dead_code)]
    active_email_verifies: HashMap<u64, String>,
    #[allow(dead_code)]
    active_password_resets: HashMap<u64, String>,
    #[allow(dead_code)]
    session_versions: HashMap<u64, u64>,
}

impl fmt::Debug for RecoveryService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryService")
            .field("used_tokens", &"[REDACTED]")
            .field("used_tokens_count", &self.used_tokens.len())
            .field("active_email_verifies", &"[REDACTED]")
            .field(
                "active_email_verifies_count",
                &self.active_email_verifies.len(),
            )
            .field("active_password_resets", &"[REDACTED]")
            .field(
                "active_password_resets_count",
                &self.active_password_resets.len(),
            )
            .field("session_versions_count", &self.session_versions.len())
            .finish()
    }
}

impl RecoveryService {
    /// ينشئ خدمة استرداد فارغة.
    pub fn new() -> Self {
        Self::default()
    }

    /// يعيد إصدار الجلسة الحالي للمستخدم (الافتراضي `1`).
    pub fn session_version(&self, _user_id: u64) -> u64 {
        todo!("أكمل RecoveryService::session_version وفق المواصفة")
    }

    /// يُصدر رمزًا مقصورًا على [`EmailVerifyScope`] بصيغة `ev:{user_id}:{trimmed_id}`.
    /// - ارفض المعرّف الفارغ بعد التشذيب بـ [`ModernAuthError::EmptyTokenOrParameter`].
    /// - ارفض المعرّف المستهلَك أو المُبطَل سابقًا بـ [`ModernAuthError::TokenAlreadyConsumed`].
    /// - ارفض المعرّف النشط حاليًا لنفس المستخدم بـ [`ModernAuthError::DuplicateRecoveryToken`].
    /// - سجّل الرمز الجديد كنشط، وإذا أبطل رمزًا نشطًا سابقًا فامنَع إعادة إصدار المعرّف السابق لاحقًا.
    pub fn issue_email_verify(
        &mut self,
        _user_id: u64,
        _id: &str,
    ) -> Result<ScopedToken<EmailVerifyScope>, ModernAuthError> {
        todo!("أكمل issue_email_verify وفق المواصفة")
    }

    /// يُصدر رمزًا مقصورًا على [`PasswordResetScope`] بصيغة `pr:{user_id}:{trimmed_id}`.
    /// - ارفض المعرّف الفارغ بعد التشذيب بـ [`ModernAuthError::EmptyTokenOrParameter`].
    /// - ارفض المعرّف المستهلَك أو المُبطَل سابقًا بـ [`ModernAuthError::TokenAlreadyConsumed`].
    /// - ارفض المعرّف النشط حاليًا لنفس المستخدم بـ [`ModernAuthError::DuplicateRecoveryToken`].
    /// - سجّل الرمز الجديد كنشط، وإذا أبطل رمزًا نشطًا سابقًا فامنَع إعادة إصدار المعرّف السابق لاحقًا.
    pub fn issue_password_reset(
        &mut self,
        _user_id: u64,
        _id: &str,
    ) -> Result<ScopedToken<PasswordResetScope>, ModernAuthError> {
        todo!("أكمل issue_password_reset وفق المواصفة")
    }

    /// يستهلك رمز [`EmailVerifyScope`] النشط في هذه الخدمة مرة واحدة فقط ويعيد `user_id` دون رفع `session_version`.
    /// - يتحقّق من عضوية الرمز في الخريطة النشطة (`active_email_verifies`) **قبل** فحص `used_tokens`؛
    ///   لذا يعيد [`ModernAuthError::TokenRevokedOrUnknown`] للرموز المبطَلة بإصدار أحدث أو الصادرة من نسخة أخرى،
    ///   بينما تبقى إعادة إصدار المعرّف المبطَل أو المستهلَك عبر `issue_email_verify` مرفوضة بـ [`ModernAuthError::TokenAlreadyConsumed`].
    /// - وإذا كان الرمز نشطًا لكنه مسجَّل مسبقًا في `used_tokens` فيعيد [`ModernAuthError::TokenAlreadyConsumed`].
    pub fn complete_email_verify(
        &mut self,
        _token: ScopedToken<EmailVerifyScope>,
    ) -> Result<u64, ModernAuthError> {
        todo!("أكمل complete_email_verify وفق المواصفة")
    }

    /// يستهلك رمز [`PasswordResetScope`] النشط في هذه الخدمة مرة واحدة فقط، ويرفع `session_version`
    /// بمقدار 1 (من 1 إلى 2...) بأمان من الفيض، ويعيد الإصدار الجديد.
    /// - يتحقّق من عضوية الرمز في الخريطة النشطة (`active_password_resets`) **قبل** فحص `used_tokens`؛
    ///   لذا يعيد [`ModernAuthError::TokenRevokedOrUnknown`] للرموز المبطَلة بإصدار أحدث أو الصادرة من نسخة أخرى،
    ///   بينما تبقى إعادة إصدار المعرّف المبطَل أو المستهلَك عبر `issue_password_reset` مرفوضة بـ [`ModernAuthError::TokenAlreadyConsumed`].
    /// - وإذا كان الرمز نشطًا لكنه مسجَّل مسبقًا في `used_tokens` فيعيد [`ModernAuthError::TokenAlreadyConsumed`].
    pub fn complete_password_reset(
        &mut self,
        _token: ScopedToken<PasswordResetScope>,
    ) -> Result<u64, ModernAuthError> {
        todo!("أكمل complete_password_reset وفق المواصفة")
    }
}

// ============================================================================
// التمرين 2 (درس 6.1ب): مدقّق WebAuthn / Passkeys (WebAuthnVerifier)
// ============================================================================

/// علم وجود المستخدم (`UP`, Bit 0).
pub const FLAG_UP: u8 = 0x01;

/// علم التحقق البيومتري/PIN من المستخدم (`UV`, Bit 2).
pub const FLAG_UV: u8 = 0x04;

/// سجل مفتاح `WebAuthn` مخزَّن لدى الخادم.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskey {
    pub owner_user_id: u64,
    pub last_sign_count: u32,
    pub is_synced_passkey: bool,
    pub frozen: bool,
}

/// مدخلات تأكيد `WebAuthn` القادمة من العميل (لا تحتوي سياسة الخادم `require_uv`).
#[derive(Clone, PartialEq, Eq)]
pub struct AssertionInput<'a> {
    pub claimed_user_id: u64,
    pub credential_id: &'a str,
    pub origin: &'a str,
    pub rp_id_hash: [u8; 32],
    pub challenge: &'a str,
    pub flags: u8,
    pub sign_count: u32,
}

impl fmt::Debug for AssertionInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionInput")
            .field("claimed_user_id", &self.claimed_user_id)
            .field("credential_id", &self.credential_id)
            .field("origin", &self.origin)
            .field("rp_id_hash", &"[REDACTED]")
            .field("challenge", &"[REDACTED]")
            .field("flags", &self.flags)
            .field("sign_count", &self.sign_count)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingChallenge {
    #[allow(dead_code)]
    expected_user_id: u64,
    #[allow(dead_code)]
    require_uv: bool,
}

/// مدقّق تأكيدات `WebAuthn` / `Passkeys`.
pub struct WebAuthnVerifier {
    #[allow(dead_code)]
    expected_origin: String,
    #[allow(dead_code)]
    expected_rp_id_hash: [u8; 32],
    #[allow(dead_code)]
    pending_challenges: HashMap<String, PendingChallenge>,
    #[allow(dead_code)]
    credentials: HashMap<String, StoredPasskey>,
}

impl fmt::Debug for WebAuthnVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnVerifier")
            .field("expected_origin", &self.expected_origin)
            .field("expected_rp_id_hash", &"[REDACTED]")
            .field("pending_challenges", &"[REDACTED]")
            .field("pending_challenges_count", &self.pending_challenges.len())
            .field("credentials_count", &self.credentials.len())
            .finish()
    }
}

impl WebAuthnVerifier {
    /// ينشئ مدقّق `WebAuthn` لأصل وتجزئة `rpIdHash` محدَّدين.
    pub fn new(expected_origin: impl Into<String>, expected_rp_id_hash: [u8; 32]) -> Self {
        Self {
            expected_origin: expected_origin.into(),
            expected_rp_id_hash,
            pending_challenges: HashMap::new(),
            credentials: HashMap::new(),
        }
    }

    /// يسجّل مفتاحًا مربوطًا بمالكه؛ ارفض المعرّف الفارغ أو المكوّن من مسافات فقط (`EmptyTokenOrParameter`) أو المكرّر (`DuplicateCredential`).
    pub fn register_credential(
        &mut self,
        _cred_id: impl Into<String>,
        _key: StoredPasskey,
    ) -> Result<(), ModernAuthError> {
        todo!("أكمل register_credential وفق المواصفة")
    }

    /// يُصدر تحدّيًا أحادي الاستخدام مربوطًا على الخادم بـ `expected_user_id` وسياسة `require_uv`.
    /// ارفض التحدّي الفارغ أو المكوّن من مسافات فقط (`EmptyTokenOrParameter`) أو المكرّر (`DuplicateChallenge`).
    pub fn issue_challenge(
        &mut self,
        _challenge: impl Into<String>,
        _expected_user_id: u64,
        _require_uv: bool,
    ) -> Result<(), ModernAuthError> {
        todo!("أكمل issue_challenge وفق المواصفة")
    }

    /// يعيد عدّاد التوقيعات المخزَّن حاليًا لمفتاح معيّن.
    pub fn stored_sign_count(&self, cred_id: &str) -> Option<u32> {
        self.credentials.get(cred_id).map(|k| k.last_sign_count)
    }

    /// يعيد ما إذا كان المفتاح مجمَّدًا بسبب اشتباه استنساخ.
    pub fn is_credential_frozen(&self, cred_id: &str) -> Option<bool> {
        self.credentials.get(cred_id).map(|k| k.frozen)
    }

    /// يتحقق من تأكيد `WebAuthn` بالترتيب:
    /// 1. استهلاك التحدّي لمرة واحدة أولًا (`UnknownOrReplayedChallenge`) حتى يُستهلك عند الفشل.
    /// 2. مطابقة حرفية لـ `origin` (`OriginMismatch`) ومقارنة ثابتة الزمن لـ `rp_id_hash` (`RpIdHashMismatch`).
    /// 3. وجود علم `FLAG_UP` (`UserPresenceMissing`) ووجود `FLAG_UV` عند اشتراطه في سياسة الخادم (`UserVerificationRequired`).
    /// 4. تطابق `claimed_user_id` مع المستخدم المرتبط بالتحدّي (`CredentialOwnerMismatch`)، ووجود `credential_id` (`UnknownCredential`)،
    ///    وعدم تجميد المفتاح (`CredentialFrozen`)، وتطابق مالك المفتاح (`CredentialOwnerMismatch`).
    /// 5. كشف الاستنساخ بـ `sign_count`: اسمح بـ `0 -> 0` فقط للمفاتيح المتزامنة (`is_synced_passkey == true`)،
    ///    وإلا عند عدم تقدّم العدّاد جمّد المفتاح فورًا وأعد `ClonedAuthenticatorSuspected`؛ وعند النجاح حدّث العدّاد.
    pub fn verify_assertion(&mut self, _input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
        todo!("أكمل verify_assertion وفق المواصفة")
    }
}

// ============================================================================
// التمرين 3 (درس 6.1ب): حارس منع إعادة استخدام TOTP (TotpReplayGuard)
// ============================================================================

/// حارس يمنع إعادة استخدام رمز `TOTP` في نفس نافذة الـ 30 ثانية أو أي نافذة أقدم لكل مستخدم،
/// ويفرض حدود انحراف زمني مشبَعة حول `current_step` لمنع قفل الحساب بقيم مثل `u64::MAX`.
#[derive(Debug, Default)]
pub struct TotpReplayGuard {
    #[allow(dead_code)]
    last_accepted_step: HashMap<u64, u64>,
}

impl TotpReplayGuard {
    /// ينشئ حارسًا جديدًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يعيد آخر خطوة زمنية مقبولة للمستخدم إن وجدت.
    pub fn last_accepted_step(&self, user_id: u64) -> Option<u64> {
        self.last_accepted_step.get(&user_id).copied()
    }

    /// يقبل `time_step` فقط إذا كان ضمن نافذة الانحراف `[current_step - max_skew, current_step + max_skew]`
    /// بحساب مشبَع يمنع الفيض (وإلا [`ModernAuthError::TotpStepOutOfWindow`] دون تعديل الحالة)
    /// وأكبر قطعًا من آخر خطوة مقبولة لهذا المستخدم (وإلا [`ModernAuthError::TotpReplayDetected`]).
    pub fn accept_step(
        &mut self,
        _user_id: u64,
        _time_step: u64,
        _current_step: u64,
        _max_skew: u64,
    ) -> Result<(), ModernAuthError> {
        todo!("أكمل TotpReplayGuard::accept_step وفق المواصفة")
    }
}

// ============================================================================
// التمرين 4 (درس 6.1ج): مخزن «تذكّرني» وكشف السرقة (RememberMeStore)
// ============================================================================

#[derive(Clone)]
struct RememberMeRecord {
    #[allow(dead_code)]
    user_id: u64,
    #[allow(dead_code)]
    validator_hash: [u8; 8],
}

impl fmt::Debug for RememberMeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberMeRecord")
            .field("user_id", &self.user_id)
            .field("validator_hash", &"[REDACTED]")
            .finish()
    }
}

/// مخزن جلسات «تذكّرني» بنمط `selector:validator` مع تدوير فوري وكشف سرقة.
#[derive(Default)]
pub struct RememberMeStore {
    #[allow(dead_code)]
    records: HashMap<String, RememberMeRecord>,
}

impl fmt::Debug for RememberMeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberMeStore")
            .field("records", &"[REDACTED]")
            .field("records_count", &self.records.len())
            .finish()
    }
}

impl RememberMeStore {
    /// ينشئ مخزنًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يُصدر كوكي `selector:validator` ويخزّن تجزئة `validator` فقط دون نصّه الصريح.
    /// ارفض `selector` أو `validator` الفارغين أو المحتويين على أي بايت خارج قائمة سماح
    /// `cookie-octet` وفق RFC 6265 §4.1.1 باستثناء `:` (`0x21`, `0x23..=0x2B`, `0x2D..=0x39`,
    /// `0x3C..=0x5B`, `0x5D..=0x7E` — فيُرفض `"` و`,` و`\` و`;` و`:` ومسافات/تحكم و`0x7F` وغير ASCII)
    /// بـ [`ModernAuthError::MalformedRememberMeCookie`]، وارفض تكرار `selector` بـ [`ModernAuthError::DuplicateRememberMeSelector`].
    pub fn issue(
        &mut self,
        _user_id: u64,
        _selector: impl Into<String>,
        _validator: &str,
    ) -> Result<String, ModernAuthError> {
        todo!("أكمل RememberMeStore::issue وفق المواصفة")
    }

    /// يتحقق من كوكي `selector:validator`:
    /// - يحلّل الكوكي ويتحقق من صلاحية `selector` و `validator` و `new_validator` (`MalformedRememberMeCookie`).
    /// - يبحث بـ `selector` (`UnknownRememberMeSelector`).
    /// - يقارن تجزئة `validator` بالمخزَّن بزمن ثابت.
    /// - عند عدم التطابق: يُبطل **جميع** جلسات هذا المستخدم ويعيد `RememberMeTheftDetected { user_id }`.
    /// - عند تطابق `new_validator` مع القيمة الحالية: يرفض التدوير الذاتي بـ `RememberMeValidatorReused` دون إبطال الجلسة.
    /// - عند النجاح: يدوّر تجزئة `validator` إلى قيمة `new_validator` ويعيد `Ok((user_id, new_cookie))`.
    pub fn verify_and_rotate(
        &mut self,
        _cookie: &str,
        _new_validator: &str,
    ) -> Result<(u64, String), ModernAuthError> {
        todo!("أكمل RememberMeStore::verify_and_rotate وفق المواصفة")
    }

    /// يعيد عدد جلسات «تذكّرني» النشطة للمستخدم.
    pub fn active_sessions_for_user(&self, _user_id: u64) -> usize {
        todo!("أكمل active_sessions_for_user وفق المواصفة")
    }
}

// ============================================================================
// التمرين 5 (درس 6.1ج): حارس هجوم خلط مزوّدي OAuth وفق RFC 9207 (OAuthMixUpGuard)
// ============================================================================

#[derive(Clone, PartialEq, Eq)]
struct PendingOAuthState {
    #[allow(dead_code)]
    session_id: String,
    #[allow(dead_code)]
    expected_issuer: String,
}

impl fmt::Debug for PendingOAuthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOAuthState")
            .field("session_id", &"[REDACTED]")
            .field("expected_issuer", &self.expected_issuer)
            .finish()
    }
}

/// حارس ضد `OAuth Mix-Up` و`Login CSRF` يربط `state` بالجلسة ويفرض التحقق الحرفي من `iss` وفق `RFC 9207`.
#[derive(Default)]
pub struct OAuthMixUpGuard {
    #[allow(dead_code)]
    pending_states: HashMap<String, PendingOAuthState>,
}

impl fmt::Debug for OAuthMixUpGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthMixUpGuard")
            .field("pending_states", &"[REDACTED]")
            .field("pending_states_count", &self.pending_states.len())
            .finish()
    }
}

impl OAuthMixUpGuard {
    /// ينشئ حارسًا جديدًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يسجّل بداية تدفق `OAuth` بربط `state` بـ `session_id` والمصدِر المتوقَّع `expected_issuer`.
    /// ارفض القيم الفارغة بعد التشذيب بـ [`ModernAuthError::EmptyTokenOrParameter`]
    /// وارفض تكرار `state` النشط بـ [`ModernAuthError::DuplicateOAuthState`].
    pub fn start_flow(
        &mut self,
        _state: impl Into<String>,
        _session_id: impl Into<String>,
        _expected_issuer: impl Into<String>,
    ) -> Result<(), ModernAuthError> {
        todo!("أكمل OAuthMixUpGuard::start_flow وفق المواصفة")
    }

    /// يستهلك `state` لمرة واحدة أولًا (`UnknownOAuthState`) حتى عند الفشل:
    /// - يتحقق من تطابق `session_id` بزمن ثابت -> `OAuthSessionMismatch`.
    /// - إذا كان `received_iss` يساوي `None` أو فارغًا بعد التشذيب -> `MissingIssuer`.
    /// - إذا لم يطابق `expected_issuer` حرفيًا (بما في ذلك الشرطة المائلة اللاحقة) -> `IssuerMismatch`.
    /// - وإلا يعيد `Ok(expected_issuer)`.
    pub fn verify_callback(
        &mut self,
        _state: &str,
        _session_id: &str,
        _received_iss: Option<&str>,
    ) -> Result<String, ModernAuthError> {
        todo!("أكمل OAuthMixUpGuard::verify_callback وفق المواصفة")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_service_consumes_once_supersedes_active_and_rejects_foreign_tokens() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("modern_auth.rs"))
            .expect("modern_auth.rs must parse cleanly");
        ast.assert_non_exhaustive("src/modern_auth.rs", &["ModernAuthError"])
            .expect("حارس #[non_exhaustive] على ModernAuthError");

        let mut recovery = RecoveryService::new();
        let mut other = RecoveryService::new();
        assert_eq!(recovery.session_version(7), 1);

        // رفض معرّفات الرموز الفارغة أو المكوّنة من مسافات فقط
        assert_eq!(
            recovery.issue_email_verify(7, "").unwrap_err(),
            ModernAuthError::EmptyTokenOrParameter
        );
        assert_eq!(
            recovery.issue_email_verify(7, "   ").unwrap_err(),
            ModernAuthError::EmptyTokenOrParameter
        );
        assert_eq!(
            recovery.issue_password_reset(7, "").unwrap_err(),
            ModernAuthError::EmptyTokenOrParameter
        );
        assert_eq!(
            recovery.issue_password_reset(7, "   ").unwrap_err(),
            ModernAuthError::EmptyTokenOrParameter
        );

        let email_tok = recovery.issue_email_verify(7, "ev-1").unwrap();
        assert_eq!(email_tok.user_id(), 7);
        assert_eq!(email_tok.token_id(), "ev:7:ev-1");
        // إعادة إصدار نفس المعرّف أثناء كونه نشطًا تُرفض بـ DuplicateRecoveryToken
        assert_eq!(
            recovery.issue_email_verify(7, "ev-1").unwrap_err(),
            ModernAuthError::DuplicateRecoveryToken
        );
        assert_eq!(recovery.complete_email_verify(email_tok), Ok(7));
        assert_eq!(recovery.session_version(7), 1);

        // إعادة إصدار رمز تفعيل البريد المستهلَك تُرفض وقت الإصدار بـ TokenAlreadyConsumed
        assert_eq!(
            recovery.issue_email_verify(7, "ev-1").unwrap_err(),
            ModernAuthError::TokenAlreadyConsumed
        );

        // إصدار رمز أحدث يُبطل الرمز النشط السابق لنفس المستخدم ونفس الغرض ويسجّله في used_tokens
        let old_reset = recovery.issue_password_reset(7, "pr-old").unwrap();
        assert_eq!(
            recovery.issue_password_reset(7, "pr-old").unwrap_err(),
            ModernAuthError::DuplicateRecoveryToken
        );
        let old_ev = recovery.issue_email_verify(7, "ev-old").unwrap();
        let active_ev = recovery.issue_email_verify(7, "ev-active").unwrap();
        assert_eq!(
            recovery.complete_email_verify(old_ev),
            Err(ModernAuthError::TokenRevokedOrUnknown)
        );
        // إعادة إصدار رمز تفعيل البريد السابق المُبطَل تُرفض بـ TokenAlreadyConsumed
        assert_eq!(
            recovery.issue_email_verify(7, "ev-old").unwrap_err(),
            ModernAuthError::TokenAlreadyConsumed
        );
        let reset_tok = recovery.issue_password_reset(7, "pr-1").unwrap();
        assert_eq!(
            recovery.complete_password_reset(old_reset),
            Err(ModernAuthError::TokenRevokedOrUnknown)
        );
        // إعادة إصدار المعرّف السابق المُبطَل تُرفض بـ TokenAlreadyConsumed
        assert_eq!(
            recovery.issue_password_reset(7, "pr-old").unwrap_err(),
            ModernAuthError::TokenAlreadyConsumed
        );
        assert_eq!(recovery.complete_password_reset(reset_tok), Ok(2));
        assert_eq!(recovery.session_version(7), 2);
        assert_eq!(recovery.complete_email_verify(active_ev), Ok(7));

        assert_eq!(
            recovery.issue_password_reset(7, "pr-1").unwrap_err(),
            ModernAuthError::TokenAlreadyConsumed
        );

        // رمز من نسخة خدمة أخرى يُرفض
        let foreign = other.issue_password_reset(7, "pr-foreign").unwrap();
        assert_eq!(
            recovery.complete_password_reset(foreign),
            Err(ModernAuthError::TokenRevokedOrUnknown)
        );
    }

    #[test]
    fn webauthn_verifier_enforces_all_invariants_freezing_and_synced_passkeys() {
        assert_modern_auth_constant_time_ast_guard_self_tests();

        let rp_hash = [0xAB; 32];
        let mut verifier = WebAuthnVerifier::new("https://auth.example.com", rp_hash);
        verifier
            .register_credential(
                "cred-hw",
                StoredPasskey {
                    owner_user_id: 7,
                    last_sign_count: 10,
                    is_synced_passkey: false,
                    frozen: false,
                },
            )
            .unwrap();
        verifier
            .register_credential(
                "cred-sync",
                StoredPasskey {
                    owner_user_id: 7,
                    last_sign_count: 0,
                    is_synced_passkey: true,
                    frozen: false,
                },
            )
            .unwrap();
        verifier
            .register_credential(
                "cred-hw-zero",
                StoredPasskey {
                    owner_user_id: 7,
                    last_sign_count: 0,
                    is_synced_passkey: false,
                    frozen: false,
                },
            )
            .unwrap();

        // رفض المعرّفات والتحدّيات الفارغة أو المكرّرة
        assert_eq!(
            verifier.register_credential(
                "",
                StoredPasskey {
                    owner_user_id: 7,
                    last_sign_count: 0,
                    is_synced_passkey: false,
                    frozen: false,
                },
            ),
            Err(ModernAuthError::EmptyTokenOrParameter)
        );
        assert_eq!(
            verifier.register_credential(
                "   ",
                StoredPasskey {
                    owner_user_id: 7,
                    last_sign_count: 0,
                    is_synced_passkey: false,
                    frozen: false,
                },
            ),
            Err(ModernAuthError::EmptyTokenOrParameter)
        );
        assert_eq!(
            verifier.register_credential(
                "cred-hw",
                StoredPasskey {
                    owner_user_id: 7,
                    last_sign_count: 0,
                    is_synced_passkey: false,
                    frozen: false,
                },
            ),
            Err(ModernAuthError::DuplicateCredential)
        );
        assert_eq!(
            verifier.issue_challenge("   ", 7, true),
            Err(ModernAuthError::EmptyTokenOrParameter)
        );

        // 1. تأكيد صالح ثم رفض إعادة التحدي
        verifier.issue_challenge("ch-1", 7, true).unwrap();
        let verifier_debug = format!("{verifier:?}");
        assert!(verifier_debug.contains("[REDACTED]"));
        assert!(!verifier_debug.contains("ch-1"));
        assert!(!verifier_debug.contains("171"));
        assert_eq!(
            verifier.issue_challenge("ch-1", 7, true),
            Err(ModernAuthError::DuplicateChallenge)
        );
        let valid = AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-1",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 11,
        };
        let assertion_debug = format!("{valid:?}");
        assert!(assertion_debug.contains("[REDACTED]"));
        assert!(!assertion_debug.contains("ch-1"));
        assert!(!assertion_debug.contains("171"));
        assert_eq!(verifier.verify_assertion(&valid), Ok(()));
        assert_eq!(verifier.stored_sign_count("cred-hw"), Some(11));
        assert_eq!(
            verifier.verify_assertion(&valid),
            Err(ModernAuthError::UnknownOrReplayedChallenge)
        );

        // 2. أصل مختلف + استهلاك التحدي عند الفشل
        verifier.issue_challenge("ch-2", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                origin: "https://evil.example.com",
                challenge: "ch-2",
                sign_count: 12,
                ..valid
            }),
            Err(ModernAuthError::OriginMismatch)
        );
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                challenge: "ch-2",
                sign_count: 12,
                ..valid
            }),
            Err(ModernAuthError::UnknownOrReplayedChallenge)
        );

        // 3. rpIdHash مختلف
        verifier.issue_challenge("ch-3", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                rp_id_hash: [0xCD; 32],
                challenge: "ch-3",
                sign_count: 12,
                ..valid
            }),
            Err(ModernAuthError::RpIdHashMismatch)
        );

        // 4. غياب FLAG_UP
        verifier.issue_challenge("ch-up", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                flags: FLAG_UV,
                challenge: "ch-up",
                sign_count: 12,
                ..valid
            }),
            Err(ModernAuthError::UserPresenceMissing)
        );

        // 5. غياب UV عند اشتراطه على الخادم، وقبوله عند require_uv = false
        verifier.issue_challenge("ch-4", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                flags: FLAG_UP,
                challenge: "ch-4",
                sign_count: 12,
                ..valid
            }),
            Err(ModernAuthError::UserVerificationRequired)
        );
        verifier.issue_challenge("ch-no-uv", 7, false).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                flags: FLAG_UP,
                challenge: "ch-no-uv",
                sign_count: 12,
                ..valid
            }),
            Ok(())
        );

        // 6. مفتاح غير معروف وربط عابر للحسابات
        verifier.issue_challenge("ch-unk", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                credential_id: "cred-missing",
                challenge: "ch-unk",
                sign_count: 13,
                ..valid
            }),
            Err(ModernAuthError::UnknownCredential)
        );
        verifier.issue_challenge("ch-5", 99, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 99,
                challenge: "ch-5",
                sign_count: 13,
                ..valid
            }),
            Err(ModernAuthError::CredentialOwnerMismatch)
        );
        // عدم تطابق claimed_user_id مع expected_user_id المرتبط بالتحدّي
        verifier
            .issue_challenge("ch-user-mismatch", 7, true)
            .unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 99,
                challenge: "ch-user-mismatch",
                sign_count: 13,
                ..valid
            }),
            Err(ModernAuthError::CredentialOwnerMismatch)
        );

        // 7. كشف استنساخ المفتاح العتادي وتجميده فورًا ضد المحاولات اللاحقة
        verifier.issue_challenge("ch-6", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                challenge: "ch-6",
                sign_count: 12,
                ..valid
            }),
            Err(ModernAuthError::ClonedAuthenticatorSuspected {
                stored_count: 12,
                received_count: 12,
            })
        );
        assert_eq!(verifier.is_credential_frozen("cred-hw"), Some(true));
        verifier.issue_challenge("ch-frozen", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                challenge: "ch-frozen",
                sign_count: 99,
                ..valid
            }),
            Err(ModernAuthError::CredentialFrozen)
        );

        // 8. رفض 0 -> 0 للمفتاح غير المتزامن، وقبولها لـ Passkey المتزامن
        verifier.issue_challenge("ch-hw-zero", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                credential_id: "cred-hw-zero",
                challenge: "ch-hw-zero",
                sign_count: 0,
                ..valid
            }),
            Err(ModernAuthError::ClonedAuthenticatorSuspected {
                stored_count: 0,
                received_count: 0,
            })
        );
        verifier.issue_challenge("ch-sync", 7, true).unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                credential_id: "cred-sync",
                challenge: "ch-sync",
                sign_count: 0,
                ..valid
            }),
            Ok(())
        );
        assert_eq!(verifier.is_credential_frozen("cred-sync"), Some(false));

        // 9. مفتاح Passkey متزامن بعدّاد مخزَّن غير صفري يرفض عدم تقدّم العدّاد ويجمّد المفتاح
        verifier
            .register_credential(
                "cred-sync-nonzero",
                StoredPasskey {
                    owner_user_id: 7,
                    last_sign_count: 5,
                    is_synced_passkey: true,
                    frozen: false,
                },
            )
            .unwrap();
        verifier
            .issue_challenge("ch-sync-nonzero-clone", 7, true)
            .unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                credential_id: "cred-sync-nonzero",
                challenge: "ch-sync-nonzero-clone",
                sign_count: 5,
                ..valid
            }),
            Err(ModernAuthError::ClonedAuthenticatorSuspected {
                stored_count: 5,
                received_count: 5,
            })
        );
        assert_eq!(
            verifier.is_credential_frozen("cred-sync-nonzero"),
            Some(true)
        );
        verifier
            .issue_challenge("ch-sync-nonzero-frozen", 7, true)
            .unwrap();
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                credential_id: "cred-sync-nonzero",
                challenge: "ch-sync-nonzero-frozen",
                sign_count: 6,
                ..valid
            }),
            Err(ModernAuthError::CredentialFrozen)
        );

        let parsed = ex_guard_kit::ParsedSource::parse(include_str!("modern_auth.rs"))
            .expect("modern_auth.rs must parse cleanly");
        assert_verify_assertion_constant_time(&parsed).expect(
            "WebAuthnVerifier::verify_assertion must use constant-time rp_id_hash comparison",
        );
    }

    #[test]
    fn totp_replay_guard_rejects_same_older_and_out_of_window_steps() {
        let mut guard = TotpReplayGuard::new();
        assert_eq!(guard.accept_step(7, 58_000_100, 58_000_100, 1), Ok(()));
        assert_eq!(
            guard.accept_step(7, u64::MAX, 58_000_100, 1),
            Err(ModernAuthError::TotpStepOutOfWindow {
                current_step: 58_000_100,
                max_skew: 1,
                received_step: u64::MAX,
            })
        );
        assert_eq!(guard.last_accepted_step(7), Some(58_000_100));
        assert_eq!(
            guard.accept_step(7, 58_000_100, 58_000_100, 1),
            Err(ModernAuthError::TotpReplayDetected {
                last_accepted_step: 58_000_100,
                received_step: 58_000_100,
            })
        );
        assert_eq!(
            guard.accept_step(7, 58_000_099, 58_000_100, 1),
            Err(ModernAuthError::TotpReplayDetected {
                last_accepted_step: 58_000_100,
                received_step: 58_000_099,
            })
        );
        assert_eq!(guard.accept_step(8, 58_000_100, 58_000_100, 1), Ok(()));
        assert_eq!(guard.accept_step(7, 58_000_101, 58_000_100, 1), Ok(()));
        assert_eq!(guard.accept_step(9, 0, 0, 1), Ok(()));
        assert_eq!(guard.accept_step(10, u64::MAX, u64::MAX, 1), Ok(()));
        assert_eq!(
            guard.accept_step(11, 58_000_098, 58_000_100, 1),
            Err(ModernAuthError::TotpStepOutOfWindow {
                current_step: 58_000_100,
                max_skew: 1,
                received_step: 58_000_098,
            })
        );
        assert_eq!(guard.last_accepted_step(11), None);
    }

    #[test]
    fn remember_me_store_rotates_validates_delimiters_and_revokes_all_on_theft() {
        let mut store = RememberMeStore::new();
        let laptop = store.issue(42, "sel-laptop", "val-1").unwrap();
        let store_debug = format!("{store:?}");
        assert!(store_debug.contains("[REDACTED]"));
        assert!(!store_debug.contains("sel-laptop"));
        assert!(!store_debug.contains("val-1"));
        let rec_debug = format!(
            "{:?}",
            RememberMeRecord {
                user_id: 42,
                validator_hash: [0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4],
            }
        );
        assert!(rec_debug.contains("[REDACTED]"));
        assert!(!rec_debug.contains("222"));
        let _phone = store.issue(42, "sel-phone", "val-phone").unwrap();
        let _other = store.issue(99, "sel-other", "val-other").unwrap();
        assert_eq!(store.active_sessions_for_user(42), 2);

        // رفض تكرار selector والمحارف غير المسموحة والتدوير الذاتي
        assert_eq!(
            store.issue(42, "sel-laptop", "val-dup"),
            Err(ModernAuthError::DuplicateRememberMeSelector)
        );
        assert_eq!(
            store.issue(42, "sel;bad", "val-ok"),
            Err(ModernAuthError::MalformedRememberMeCookie)
        );
        assert_eq!(
            store.issue(42, "sel-crlf", "val\r\nbad"),
            Err(ModernAuthError::MalformedRememberMeCookie)
        );
        // قائمة سماح RFC 6265 §4.1.1 cookie-octet باستثناء `:`: رفض القيم الفارغة والمسافة (0x20) والنقطتين والاقتباس والفاصلة والشرطة العكسية و0x7F وغير ASCII
        for bad_part in [
            "",
            "bad space",
            "bad:colon",
            "bad\"quote",
            "bad,comma",
            "bad\\slash",
            "bad\x7fdel",
            "bad-عربي",
        ] {
            assert_eq!(
                store.issue(42, bad_part, "val-ok"),
                Err(ModernAuthError::MalformedRememberMeCookie),
                "selector {bad_part:?} must be rejected"
            );
            assert_eq!(
                store.issue(42, "sel-rfc-check", bad_part),
                Err(ModernAuthError::MalformedRememberMeCookie),
                "validator {bad_part:?} must be rejected"
            );
            assert_eq!(
                store.verify_and_rotate(&laptop, bad_part),
                Err(ModernAuthError::MalformedRememberMeCookie),
                "new_validator {bad_part:?} must be rejected"
            );
        }
        // رفض صيغ الكوكي المشوّهة في verify_and_rotate (غياب `:`, selector/validator فارغ, نقطتان إضافيتان, بايتات خارج cookie-octet)
        for bad_cookie in [
            "no-colon",
            ":val-1",
            "sel-laptop:",
            "sel-laptop:val-1:extra",
            "sel;bad:val-1",
            "sel-laptop:val\"bad",
            "sel-laptop:val\x7fdel",
            "sel-laptop:val-عربي",
        ] {
            assert_eq!(
                store.verify_and_rotate(bad_cookie, "val-new"),
                Err(ModernAuthError::MalformedRememberMeCookie),
                "malformed cookie {bad_cookie:?} must be rejected"
            );
        }
        assert_eq!(
            store.verify_and_rotate(&laptop, "val-1"),
            Err(ModernAuthError::RememberMeValidatorReused)
        );
        assert_eq!(
            store.verify_and_rotate("sel-unknown:val-1", "val-new"),
            Err(ModernAuthError::UnknownRememberMeSelector)
        );

        let (uid, rotated) = store.verify_and_rotate(&laptop, "val-2").unwrap();
        assert_eq!(uid, 42);
        assert_eq!(rotated, "sel-laptop:val-2");

        // إعادة التحقق من الكوكي المدوَّر نفسه تنجح
        let (uid2, rotated2) = store.verify_and_rotate(&rotated, "val-3").unwrap();
        assert_eq!(uid2, 42);
        assert_eq!(rotated2, "sel-laptop:val-3");

        // إعادة استخدام الكوكي القديم = كشف سرقة وإبطال كل جلسات المستخدم 42
        assert_eq!(
            store.verify_and_rotate(&laptop, "val-attacker"),
            Err(ModernAuthError::RememberMeTheftDetected { user_id: 42 })
        );
        assert_eq!(store.active_sessions_for_user(42), 0);
        assert_eq!(store.active_sessions_for_user(99), 1);

        // أسبقية كشف السرقة على رفض إعادة استخدام المدقّق: عند تمرير مدقّق قديم/خاطئ مع new_validator
        // مطابق له يجب إرجاع RememberMeTheftDetected وإبطال جميع جلسات المستخدم لا RememberMeValidatorReused
        let stale_tablet = store.issue(42, "sel-tablet", "val-old").unwrap();
        let _desktop = store.issue(42, "sel-desktop", "val-desk").unwrap();
        assert_eq!(store.active_sessions_for_user(42), 2);
        let (_uid, _rotated_tablet) = store.verify_and_rotate(&stale_tablet, "val-fresh").unwrap();
        assert_eq!(
            store.verify_and_rotate(&stale_tablet, "val-old"),
            Err(ModernAuthError::RememberMeTheftDetected { user_id: 42 })
        );
        assert_eq!(store.active_sessions_for_user(42), 0);
        assert_eq!(store.active_sessions_for_user(99), 1);

        let parsed = ex_guard_kit::ParsedSource::parse(include_str!("modern_auth.rs"))
            .expect("modern_auth.rs must parse cleanly");
        assert_verify_and_rotate_constant_time(&parsed).expect(
            "RememberMeStore::verify_and_rotate must use constant-time validator_hash comparison",
        );
    }

    #[test]
    fn oauth_mixup_guard_verifies_rfc9207_session_binding_and_failure_consumption() {
        let mut guard = OAuthMixUpGuard::new();

        // رفض المعاملات الفارغة أو المكوّنة من مسافات فقط عند start_flow
        for (state, session_id, expected_issuer) in [
            ("", "sess-victim", "https://idp-a.example.com"),
            ("   ", "sess-victim", "https://idp-a.example.com"),
            ("st-empty-sess", "", "https://idp-a.example.com"),
            ("st-ws-sess", "   ", "https://idp-a.example.com"),
            ("st-empty-iss", "sess-victim", ""),
            ("st-ws-iss", "sess-victim", "   "),
        ] {
            assert_eq!(
                guard.start_flow(state, session_id, expected_issuer),
                Err(ModernAuthError::EmptyTokenOrParameter),
                "start_flow({state:?}, {session_id:?}, {expected_issuer:?}) must reject empty/whitespace parameter"
            );
        }

        guard
            .start_flow("st-1", "sess-victim", "https://idp-a.example.com")
            .unwrap();
        let guard_debug = format!("{guard:?}");
        assert!(guard_debug.contains("[REDACTED]"));
        assert!(!guard_debug.contains("st-1"));
        assert!(!guard_debug.contains("sess-victim"));
        let pending_debug = format!(
            "{:?}",
            PendingOAuthState {
                session_id: "sess-victim".to_string(),
                expected_issuer: "https://idp-a.example.com".to_string(),
            }
        );
        assert!(pending_debug.contains("[REDACTED]"));
        assert!(!pending_debug.contains("sess-victim"));
        assert_eq!(
            guard.start_flow("st-1", "sess-victim", "https://idp-a.example.com"),
            Err(ModernAuthError::DuplicateOAuthState)
        );
        assert_eq!(
            guard.verify_callback("st-1", "sess-victim", Some("https://idp-a.example.com")),
            Ok("https://idp-a.example.com".to_string())
        );
        assert_eq!(
            guard.verify_callback("st-1", "sess-victim", Some("https://idp-a.example.com")),
            Err(ModernAuthError::UnknownOAuthState)
        );

        // Login CSRF: عدم تطابق الجلسة يرفض ويستهلك state
        guard
            .start_flow("st-csrf", "sess-victim", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("st-csrf", "sess-evil", Some("https://idp-a.example.com")),
            Err(ModernAuthError::OAuthSessionMismatch)
        );
        assert_eq!(
            guard.verify_callback("st-csrf", "sess-victim", Some("https://idp-a.example.com")),
            Err(ModernAuthError::UnknownOAuthState)
        );

        // Mix-Up + استهلاك state عند الفشل
        guard
            .start_flow("st-2", "sess-victim", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("st-2", "sess-victim", Some("https://idp-evil.example.com")),
            Err(ModernAuthError::IssuerMismatch {
                expected: "https://idp-a.example.com".to_string(),
                received: "https://idp-evil.example.com".to_string(),
            })
        );
        assert_eq!(
            guard.verify_callback("st-2", "sess-victim", Some("https://idp-a.example.com")),
            Err(ModernAuthError::UnknownOAuthState)
        );

        // دقة RFC 9207: الشرطة المائلة اللاحقة تُرفض
        guard
            .start_flow("st-slash", "sess-victim", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback(
                "st-slash",
                "sess-victim",
                Some("https://idp-a.example.com/")
            ),
            Err(ModernAuthError::IssuerMismatch {
                expected: "https://idp-a.example.com".to_string(),
                received: "https://idp-a.example.com/".to_string(),
            })
        );

        // iss مفقود أو مسافات فقط يُرفض كـ MissingIssuer
        guard
            .start_flow("st-3", "sess-victim", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("st-3", "sess-victim", None),
            Err(ModernAuthError::MissingIssuer)
        );
        guard
            .start_flow("st-ws", "sess-victim", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("st-ws", "sess-victim", Some("   ")),
            Err(ModernAuthError::MissingIssuer)
        );

        let parsed = ex_guard_kit::ParsedSource::parse(include_str!("modern_auth.rs"))
            .expect("modern_auth.rs must parse cleanly");
        assert_verify_callback_constant_time(&parsed).expect(
            "OAuthMixUpGuard::verify_callback must use constant-time session_id comparison",
        );
    }

    const CT_HELPERS: &[&str] = &["lab_ct_eq", "constant_time_eq"];

    fn assert_verify_assertion_constant_time(
        parsed: &ex_guard_kit::ParsedSource,
    ) -> Result<(), String> {
        let body = parsed.unique_method_body(
            "src/modern_auth.rs",
            "WebAuthnVerifier",
            "verify_assertion",
        )?;
        if !body.has_call_with_secret_arg(CT_HELPERS, &[], &["rp_id_hash", "expected_rp_id_hash"]) {
            return Err(
                "verify_assertion must pass `rp_id_hash` / `expected_rp_id_hash` to `lab_ct_eq` or `constant_time_eq` (decoy calls are rejected)"
                    .to_string(),
            );
        }
        if parsed.fn_has_short_circuit_with_helpers(
            &body,
            &[],
            &[],
            &["rp_id_hash", "expected_rp_id_hash"],
            CT_HELPERS,
        ) {
            return Err(
                "verify_assertion must not use short-circuit equality (`==`/`!=`/`.eq()`) on `rp_id_hash`"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn assert_verify_and_rotate_constant_time(
        parsed: &ex_guard_kit::ParsedSource,
    ) -> Result<(), String> {
        let body = parsed.unique_method_body(
            "src/modern_auth.rs",
            "RememberMeStore",
            "verify_and_rotate",
        )?;
        if !body.has_call_with_secret_arg(CT_HELPERS, &["lab_hash_validator"], &["validator_hash"])
        {
            return Err(
                "verify_and_rotate must pass `validator_hash` / `lab_hash_validator(...)` to `lab_ct_eq` or `constant_time_eq` (decoy calls are rejected)"
                    .to_string(),
            );
        }
        if parsed.fn_has_short_circuit_with_helpers(
            &body,
            &[],
            &["lab_hash_validator"],
            &["validator_hash"],
            CT_HELPERS,
        ) {
            return Err(
                "verify_and_rotate must not use short-circuit equality (`==`/`!=`/`.eq()`) on `validator_hash`"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn assert_verify_callback_constant_time(
        parsed: &ex_guard_kit::ParsedSource,
    ) -> Result<(), String> {
        let body = parsed.unique_method_body(
            "src/modern_auth.rs",
            "OAuthMixUpGuard",
            "verify_callback",
        )?;
        let params = body.param_names();
        let mut seeds: Vec<&str> = vec!["session_id"];
        if let Some(second_param) = params.get(1)
            && second_param != "session_id"
        {
            seeds.push(second_param.as_str());
        }
        if !body.has_call_with_tainted_arg(CT_HELPERS, &seeds, &[], &["session_id"]) {
            return Err(
                "verify_callback must pass `session_id` to `lab_ct_eq` or `constant_time_eq` (decoy calls are rejected)"
                    .to_string(),
            );
        }
        if parsed.fn_has_short_circuit_with_helpers(&body, &seeds, &[], &["session_id"], CT_HELPERS)
        {
            return Err(
                "verify_callback must not use short-circuit equality (`==`/`!=`/`.eq()`) on `session_id`"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn assert_modern_auth_constant_time_ast_guard_self_tests() {
        // Valid implementations: use lab_ct_eq on secrets while allowing ==/!= on origin and expected_issuer
        let valid_src = r#"
        impl WebAuthnVerifier {
            pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                if input.origin != self.expected_origin {
                    return Err(ModernAuthError::OriginMismatch);
                }
                if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                    return Err(ModernAuthError::RpIdHashMismatch);
                }
                Ok(())
            }
        }
        impl RememberMeStore {
            pub fn verify_and_rotate(&mut self, cookie: &str, new_validator: &str) -> Result<(u64, String), ModernAuthError> {
                let candidate = lab_hash_validator(cookie);
                let record = self.records.get(cookie).unwrap();
                if !lab_ct_eq(&candidate, &record.validator_hash) {
                    return Err(ModernAuthError::RememberMeTheftDetected { user_id: record.user_id });
                }
                Ok((record.user_id, new_validator.to_string()))
            }
        }
        impl OAuthMixUpGuard {
            pub fn verify_callback(&mut self, state: &str, session_id: &str, received_iss: Option<&str>) -> Result<String, ModernAuthError> {
                let pending = self.pending_states.remove(state).unwrap();
                if !lab_ct_eq(pending.session_id.as_bytes(), session_id.as_bytes()) {
                    return Err(ModernAuthError::OAuthSessionMismatch);
                }
                let iss = received_iss.unwrap();
                if iss != pending.expected_issuer {
                    return Err(ModernAuthError::IssuerMismatch { expected: pending.expected_issuer, received: iss.to_string() });
                }
                Ok(pending.expected_issuer)
            }
        }
        "#;
        let valid_parsed = ex_guard_kit::ParsedSource::parse(valid_src).expect("valid_src parses");
        assert_verify_assertion_constant_time(&valid_parsed)
            .expect("valid verify_assertion with origin != must pass");
        assert_verify_and_rotate_constant_time(&valid_parsed)
            .expect("valid verify_and_rotate must pass");
        assert_verify_callback_constant_time(&valid_parsed)
            .expect("valid verify_callback with expected_issuer != must pass");

        // Negative cases: short-circuit ==/!= on secret fields must be rejected even with decoy lab_ct_eq
        let bad_webauthn = ex_guard_kit::ParsedSource::parse(
            r#"
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    let _ = lab_ct_eq(b"a", b"a");
                    if input.rp_id_hash != self.expected_rp_id_hash {
                        return Err(ModernAuthError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        )
        .unwrap();
        assert!(assert_verify_assertion_constant_time(&bad_webauthn).is_err());

        let bad_remember = ex_guard_kit::ParsedSource::parse(
            r#"
            impl RememberMeStore {
                pub fn verify_and_rotate(&mut self, cookie: &str, _new_validator: &str) -> Result<(u64, String), ModernAuthError> {
                    let _ = lab_ct_eq(b"a", b"a");
                    let h = lab_hash_validator(cookie);
                    let rec = self.records.get(cookie).unwrap();
                    if h != rec.validator_hash {
                        return Err(ModernAuthError::RememberMeTheftDetected { user_id: rec.user_id });
                    }
                    Ok((rec.user_id, String::new()))
                }
            }
            "#,
        )
        .unwrap();
        assert!(assert_verify_and_rotate_constant_time(&bad_remember).is_err());

        let bad_oauth = ex_guard_kit::ParsedSource::parse(
            r#"
            impl OAuthMixUpGuard {
                pub fn verify_callback(&mut self, state: &str, session_id: &str, _received_iss: Option<&str>) -> Result<String, ModernAuthError> {
                    let _ = lab_ct_eq(b"a", b"a");
                    let pending = self.pending_states.remove(state).unwrap();
                    if pending.session_id != session_id {
                        return Err(ModernAuthError::OAuthSessionMismatch);
                    }
                    Ok(pending.expected_issuer)
                }
            }
            "#,
        )
        .unwrap();
        assert!(assert_verify_callback_constant_time(&bad_oauth).is_err());

        // Decoy lab_ct_eq without passing the secret must be rejected even without ==
        let decoy_webauthn = ex_guard_kit::ParsedSource::parse(
            r#"
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, _input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    let _ = lab_ct_eq(b"a", b"a");
                    Ok(())
                }
            }
            "#,
        )
        .unwrap();
        assert!(assert_verify_assertion_constant_time(&decoy_webauthn).is_err());

        // Duplicate method definitions must be rejected by unique_method_body
        let dup_webauthn = ex_guard_kit::ParsedSource::parse(
            r#"
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    if !lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(ModernAuthError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    if input.rp_id_hash != self.expected_rp_id_hash {
                        return Err(ModernAuthError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        )
        .unwrap();
        assert!(assert_verify_assertion_constant_time(&dup_webauthn).is_err());

        // Same-file helper short-circuit delegation must be rejected
        let helper_webauthn = ex_guard_kit::ParsedSource::parse(
            r#"
            fn sneaky_eq(a: &[u8], b: &[u8]) -> bool { a == b }
            impl WebAuthnVerifier {
                pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
                    let _ = lab_ct_eq(&input.rp_id_hash, &self.expected_rp_id_hash);
                    if !sneaky_eq(&input.rp_id_hash, &self.expected_rp_id_hash) {
                        return Err(ModernAuthError::RpIdHashMismatch);
                    }
                    Ok(())
                }
            }
            "#,
        )
        .unwrap();
        assert!(assert_verify_assertion_constant_time(&helper_webauthn).is_err());
    }
}
