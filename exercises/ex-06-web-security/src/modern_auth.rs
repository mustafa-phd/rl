//! # وحدة المصادقة الحديثة واسترداد الحسابات والهوية المؤسسية (الدرس 6.1ب)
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModernAuthError {
    /// معرّف الرمز أو المعامل فارغ أو غير صالح.
    EmptyTokenOrParameter,
    /// تم استهلاك الرمز مسبقًا.
    TokenAlreadyConsumed,
    /// الأصل (`origin`) غير مطابق حرفيًا.
    OriginMismatch,
    /// تجزئة `rpIdHash` غير مطابقة.
    RpIdHashMismatch,
    /// التحدّي غير معروف أو أُعيد استخدامه.
    UnknownOrReplayedChallenge,
    /// علم وجود المستخدم (`UP = 0x01`) غير مفعَّل.
    UserPresenceMissing,
    /// علم التحقق من المستخدم (`UV = 0x04`) مطلوب ولكنه غير مفعَّل.
    UserVerificationRequired,
    /// معرّف المفتاح غير معروف.
    UnknownCredential,
    /// المفتاح لا ينتمي إلى الحساب المطالَب به.
    CredentialOwnerMismatch,
    /// اشتباه في استنساخ مفتاح عتادي بسبب عدم تقدّم `signCount`.
    ClonedAuthenticatorSuspected {
        stored_count: u32,
        received_count: u32,
    },
    /// إعادة استخدام رمز `TOTP` في نفس نافذة الـ 30 ثانية أو أقدم.
    TotpReplayDetected {
        last_accepted_step: u64,
        received_step: u64,
    },
    /// صيغة كوكي «تذكّرني» غير صالحة (`selector:validator`).
    MalformedRememberMeCookie,
    /// معرّف `selector` غير معروف.
    UnknownRememberMeSelector,
    /// كشف سرقة كوكي «تذكّرني» مع إبطال كل جلسات المستخدم.
    RememberMeTheftDetected { user_id: u64 },
    /// حالة تدفق `OAuth` غير معروفة أو مستهلَكة.
    UnknownOAuthState,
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
            Self::OriginMismatch => f.write_str("WebAuthn origin mismatch"),
            Self::RpIdHashMismatch => f.write_str("WebAuthn rpIdHash mismatch"),
            Self::UnknownOrReplayedChallenge => {
                f.write_str("WebAuthn challenge is unknown or already consumed")
            }
            Self::UserPresenceMissing => f.write_str("WebAuthn user presence (UP) flag missing"),
            Self::UserVerificationRequired => {
                f.write_str("WebAuthn user verification (UV) flag required")
            }
            Self::UnknownCredential => f.write_str("unknown WebAuthn credential"),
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
            Self::TotpReplayDetected {
                last_accepted_step,
                received_step,
            } => write!(
                f,
                "TOTP replay detected (last={last_accepted_step}, received={received_step})"
            ),
            Self::MalformedRememberMeCookie => f.write_str("malformed remember-me cookie"),
            Self::UnknownRememberMeSelector => f.write_str("unknown remember-me selector"),
            Self::RememberMeTheftDetected { user_id } => {
                write!(f, "remember-me theft detected for user {user_id}")
            }
            Self::UnknownOAuthState => f.write_str("OAuth state is unknown or already consumed"),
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
#[allow(dead_code)]
fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// التمرين 1 (درس 6.1ب): رموز الاسترداد المفصولة بالنطاق (ScopedToken<S> + Sealed)
// ============================================================================

mod sealed {
    pub trait Sealed {}
}

/// سمة مغلقة تحصر نطاقات رموز الاسترداد داخل هذه الوحدة فقط لمنع تزوير نطاق خارجي.
pub trait TokenScope: sealed::Sealed {}

/// نطاق التحقق من البريد الإلكتروني.
#[derive(Debug)]
pub struct EmailVerifyScope;

/// نطاق إعادة تعيين كلمة المرور.
#[derive(Debug)]
pub struct PasswordResetScope;

impl sealed::Sealed for EmailVerifyScope {}
impl sealed::Sealed for PasswordResetScope {}
impl TokenScope for EmailVerifyScope {}
impl TokenScope for PasswordResetScope {}

/// رمز استرداد مقترن بغرضه وقت الترجمة (`!Clone` / `!Copy`) ليُستهلك مرة واحدة فقط.
#[derive(Debug)]
pub struct ScopedToken<S: TokenScope> {
    #[allow(dead_code)]
    user_id: u64,
    #[allow(dead_code)]
    token_id: String,
    #[allow(dead_code)]
    _scope: PhantomData<fn() -> S>,
}

impl<S: TokenScope> ScopedToken<S> {
    /// يعيد معرّف المستخدم المرتبط بالرمز.
    pub fn user_id(&self) -> u64 {
        todo!("أعد self.user_id")
    }

    /// يعيد المعرّف النصي الفريد للرمز.
    pub fn token_id(&self) -> &str {
        todo!("أعد &self.token_id")
    }
}

/// خدمة استرداد تفرض الاستهلاك الأحادي للرموز ورفع `session_version` عند إعادة تعيين كلمة المرور.
#[derive(Debug, Default)]
pub struct RecoveryService {
    #[allow(dead_code)]
    used_tokens: HashSet<String>,
    #[allow(dead_code)]
    session_versions: HashMap<u64, u64>,
}

impl RecoveryService {
    /// ينشئ خدمة استرداد فارغة.
    pub fn new() -> Self {
        Self::default()
    }

    /// يعيد إصدار الجلسة الحالي للمستخدم (الافتراضي `1`).
    pub fn session_version(&self, _user_id: u64) -> u64 {
        todo!("أعد session_versions.get(&user_id).copied().unwrap_or(1)")
    }

    /// يُصدر رمزًا مقصورًا على [`EmailVerifyScope`] بصيغة `ev:{user_id}:{trimmed_id}`.
    /// ارفض المعرّف الفارغ بعد `trim()` بـ [`ModernAuthError::EmptyTokenOrParameter`].
    pub fn issue_email_verify(
        &self,
        _user_id: u64,
        _id: &str,
    ) -> Result<ScopedToken<EmailVerifyScope>, ModernAuthError> {
        todo!("تحقق من عدم فراغ id وأنشئ ScopedToken<EmailVerifyScope> ببادئة ev:")
    }

    /// يُصدر رمزًا مقصورًا على [`PasswordResetScope`] بصيغة `pr:{user_id}:{trimmed_id}`.
    /// ارفض المعرّف الفارغ بعد `trim()` بـ [`ModernAuthError::EmptyTokenOrParameter`].
    pub fn issue_password_reset(
        &self,
        _user_id: u64,
        _id: &str,
    ) -> Result<ScopedToken<PasswordResetScope>, ModernAuthError> {
        todo!("تحقق من عدم فراغ id وأنشئ ScopedToken<PasswordResetScope> ببادئة pr:")
    }

    /// يستهلك رمز [`EmailVerifyScope`] مرة واحدة فقط ويعيد `user_id` دون رفع `session_version`.
    pub fn complete_email_verify(
        &mut self,
        _token: ScopedToken<EmailVerifyScope>,
    ) -> Result<u64, ModernAuthError> {
        todo!(
            "أدرج token.token_id في used_tokens؛ إذا كان موجودًا أعد TokenAlreadyConsumed وإلا أعد user_id"
        )
    }

    /// يستهلك رمز [`PasswordResetScope`] مرة واحدة فقط، ويرفع `session_version` بمقدار 1 (من 1 إلى 2...)،
    /// ويعيد الإصدار الجديد.
    pub fn complete_password_reset(
        &mut self,
        _token: ScopedToken<PasswordResetScope>,
    ) -> Result<u64, ModernAuthError> {
        todo!("استهلك الرمز في used_tokens وارفع session_versions[user_id] بـ saturating_add(1)")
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
}

/// مدخلات تأكيد `WebAuthn` القادمة من العميل.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionInput<'a> {
    pub claimed_user_id: u64,
    pub credential_id: &'a str,
    pub origin: &'a str,
    pub rp_id_hash: [u8; 32],
    pub challenge: &'a str,
    pub flags: u8,
    pub sign_count: u32,
    pub require_uv: bool,
}

/// مدقّق تأكيدات `WebAuthn` / `Passkeys`.
#[derive(Debug)]
pub struct WebAuthnVerifier {
    #[allow(dead_code)]
    expected_origin: String,
    #[allow(dead_code)]
    expected_rp_id_hash: [u8; 32],
    #[allow(dead_code)]
    pending_challenges: HashSet<String>,
    #[allow(dead_code)]
    credentials: HashMap<String, StoredPasskey>,
}

impl WebAuthnVerifier {
    /// ينشئ مدقّق `WebAuthn` لأصل وتجزئة `rpIdHash` محدَّدين.
    pub fn new(expected_origin: impl Into<String>, expected_rp_id_hash: [u8; 32]) -> Self {
        Self {
            expected_origin: expected_origin.into(),
            expected_rp_id_hash,
            pending_challenges: HashSet::new(),
            credentials: HashMap::new(),
        }
    }

    /// يسجّل مفتاحًا مربوطًا بمالكه.
    pub fn register_credential(&mut self, cred_id: impl Into<String>, key: StoredPasskey) {
        self.credentials.insert(cred_id.into(), key);
    }

    /// يُصدر تحدّيًا أحادي الاستخدام.
    pub fn issue_challenge(&mut self, challenge: impl Into<String>) {
        self.pending_challenges.insert(challenge.into());
    }

    /// يعيد عدّاد التوقيعات المخزَّن حاليًا لمفتاح معيّن.
    pub fn stored_sign_count(&self, cred_id: &str) -> Option<u32> {
        self.credentials.get(cred_id).map(|k| k.last_sign_count)
    }

    /// يتحقق من تأكيد `WebAuthn` بالترتيب:
    /// 1. مطابقة حرفية لـ `origin` (`OriginMismatch`).
    /// 2. مقارنة ثابتة الزمن لـ `rp_id_hash` عبر `lab_ct_eq` (`RpIdHashMismatch`).
    /// 3. استهلاك التحدّي لمرة واحدة من `pending_challenges` (`UnknownOrReplayedChallenge`).
    /// 4. وجود علم `FLAG_UP` (`UserPresenceMissing`) ووجود `FLAG_UV` عند `require_uv` (`UserVerificationRequired`).
    /// 5. وجود `credential_id` (`UnknownCredential`) وتطابق `owner_user_id == claimed_user_id` (`CredentialOwnerMismatch`).
    /// 6. كشف الاستنساخ بـ `sign_count`: اسمح بـ `0 -> 0` إذا كان `is_synced_passkey == true`،
    ///    وإلا افرض `input.sign_count > stored.last_sign_count` (`ClonedAuthenticatorSuspected`) ثم حدّث العدّاد.
    pub fn verify_assertion(&mut self, _input: &AssertionInput<'_>) -> Result<(), ModernAuthError> {
        todo!("طبّق خطوات التحقق الست لـ WebAuthnVerifier دون unwrap أو panic")
    }
}

// ============================================================================
// التمرين 3 (درس 6.1ب): حارس منع إعادة استخدام TOTP (TotpReplayGuard)
// ============================================================================

/// حارس يمنع إعادة استخدام رمز `TOTP` في نفس نافذة الـ 30 ثانية أو أي نافذة أقدم لكل مستخدم.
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

    /// يقبل `time_step` فقط إذا كان أكبر قطعًا من آخر خطوة مقبولة لهذا المستخدم؛
    /// وإلا يعيد [`ModernAuthError::TotpReplayDetected`].
    pub fn accept_step(&mut self, _user_id: u64, _time_step: u64) -> Result<(), ModernAuthError> {
        todo!("ارفض time_step <= last_accepted_step للمستخدم، وإلا احفظه وأعد Ok(())")
    }
}

// ============================================================================
// التمرين 4 (درس 6.1ب): مخزن «تذكّرني» وكشف السرقة (RememberMeStore)
// ============================================================================

#[derive(Debug, Clone)]
struct RememberMeRecord {
    #[allow(dead_code)]
    user_id: u64,
    #[allow(dead_code)]
    validator_hash: [u8; 8],
}

/// مخزن جلسات «تذكّرني» بنمط `selector:validator` مع تدوير فوري وكشف سرقة.
#[derive(Debug, Default)]
pub struct RememberMeStore {
    #[allow(dead_code)]
    records: HashMap<String, RememberMeRecord>,
}

impl RememberMeStore {
    /// ينشئ مخزنًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يُصدر كوكي `selector:validator` ويخزّن `lab_hash_validator(validator)` فقط.
    /// ارفض `selector` أو `validator` الفارغين أو المحتويين على `:` بـ [`ModernAuthError::MalformedRememberMeCookie`].
    pub fn issue(
        &mut self,
        _user_id: u64,
        _selector: impl Into<String>,
        _validator: &str,
    ) -> Result<String, ModernAuthError> {
        todo!(
            "تحقق من selector و validator وخزّن التجزئة وأعد format!(\"{{selector}}:{{validator}}\")"
        )
    }

    /// يتحقق من كوكي `selector:validator`:
    /// - يحلّل الكوكي (`MalformedRememberMeCookie`) ويتحقق من عدم فراغ `new_validator` (`EmptyTokenOrParameter`).
    /// - يبحث بـ `selector` (`UnknownRememberMeSelector`).
    /// - يقارن `lab_hash_validator(provided_validator)` بالمخزَّن بزمن ثابت (`lab_ct_eq`).
    /// - عند عدم التطابق: يُبطل **جميع** جلسات هذا المستخدم ويعيد `RememberMeTheftDetected { user_id }`.
    /// - عند التطابق: يدوّر `validator_hash` إلى `lab_hash_validator(new_validator)` ويعيد `Ok((user_id, new_cookie))`.
    pub fn verify_and_rotate(
        &mut self,
        _cookie: &str,
        _new_validator: &str,
    ) -> Result<(u64, String), ModernAuthError> {
        todo!("تحقق بزمن ثابت، دوّر عند النجاح، وأبطل جميع جلسات المستخدم عند كشف السرقة")
    }

    /// يعيد عدد جلسات «تذكّرني» النشطة للمستخدم.
    pub fn active_sessions_for_user(&self, _user_id: u64) -> usize {
        todo!("احسب عدد السجلات التي ينتمي فيها record.user_id == user_id")
    }
}

// ============================================================================
// التمرين 5 (درس 6.1ب): حارس هجوم خلط مزوّدي OAuth وفق RFC 9207 (OAuthMixUpGuard)
// ============================================================================

/// حارس ضد `OAuth Mix-Up` يفرض التحقق الحرفي من معرّف المصدِر `iss` وفق `RFC 9207`.
#[derive(Debug, Default)]
pub struct OAuthMixUpGuard {
    #[allow(dead_code)]
    pending_states: HashMap<String, String>,
}

impl OAuthMixUpGuard {
    /// ينشئ حارسًا جديدًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يسجّل بداية تدفق `OAuth` بربط `state` بالمصدِر المتوقَّع `expected_issuer`.
    /// ارفض القيم الفارغة بعد `trim()` بـ [`ModernAuthError::EmptyTokenOrParameter`].
    pub fn start_flow(
        &mut self,
        _state: impl Into<String>,
        _expected_issuer: impl Into<String>,
    ) -> Result<(), ModernAuthError> {
        todo!("تحقق من عدم فراغ state و expected_issuer واحفظهما في pending_states")
    }

    /// يستهلك `state` لمرة واحدة (`UnknownOAuthState`) ويتحقق حرفيًا من `received_iss`:
    /// - إذا كان `None` أو `Some("")` -> `MissingIssuer`.
    /// - إذا لم يطابق `expected_issuer` حرفيًا -> `IssuerMismatch { expected, received }`.
    /// - وإلا يعيد `Ok(expected_issuer)`.
    pub fn verify_callback(
        &mut self,
        _state: &str,
        _received_iss: Option<&str>,
    ) -> Result<String, ModernAuthError> {
        todo!("استهلك state وتحقق حرفيًا من معرّف المصدِر iss وفق RFC 9207")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_service_consumes_once_and_increments_session_version() {
        let mut recovery = RecoveryService::new();
        assert_eq!(recovery.session_version(7), 1);

        let email_tok = recovery.issue_email_verify(7, "ev-1").unwrap();
        assert_eq!(email_tok.user_id(), 7);
        assert_eq!(email_tok.token_id(), "ev:7:ev-1");
        assert_eq!(recovery.complete_email_verify(email_tok), Ok(7));
        assert_eq!(recovery.session_version(7), 1);

        let reset_tok = recovery.issue_password_reset(7, "pr-1").unwrap();
        assert_eq!(recovery.complete_password_reset(reset_tok), Ok(2));
        assert_eq!(recovery.session_version(7), 2);

        let replay = recovery.issue_password_reset(7, "pr-1").unwrap();
        assert_eq!(
            recovery.complete_password_reset(replay),
            Err(ModernAuthError::TokenAlreadyConsumed)
        );
    }

    #[test]
    fn webauthn_verifier_enforces_all_invariants_and_synced_passkeys() {
        let rp_hash = [0xAB; 32];
        let mut verifier = WebAuthnVerifier::new("https://auth.example.com", rp_hash);
        verifier.register_credential(
            "cred-hw",
            StoredPasskey {
                owner_user_id: 7,
                last_sign_count: 10,
                is_synced_passkey: false,
            },
        );
        verifier.register_credential(
            "cred-sync",
            StoredPasskey {
                owner_user_id: 7,
                last_sign_count: 0,
                is_synced_passkey: true,
            },
        );

        // 1. تأكيد صالح ثم رفض إعادة التحدي
        verifier.issue_challenge("ch-1");
        let valid = AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-1",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 11,
            require_uv: true,
        };
        assert_eq!(verifier.verify_assertion(&valid), Ok(()));
        assert_eq!(verifier.stored_sign_count("cred-hw"), Some(11));
        assert_eq!(
            verifier.verify_assertion(&valid),
            Err(ModernAuthError::UnknownOrReplayedChallenge)
        );

        // 2. أصل مختلف
        verifier.issue_challenge("ch-2");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                origin: "https://evil.example.com",
                challenge: "ch-2",
                sign_count: 12,
                ..valid
            }),
            Err(ModernAuthError::OriginMismatch)
        );

        // 3. rpIdHash مختلف
        verifier.issue_challenge("ch-3");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                rp_id_hash: [0xCD; 32],
                challenge: "ch-3",
                sign_count: 12,
                ..valid
            }),
            Err(ModernAuthError::RpIdHashMismatch)
        );

        // 4. غياب UV عند اشتراطه
        verifier.issue_challenge("ch-4");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                flags: FLAG_UP,
                challenge: "ch-4",
                sign_count: 12,
                ..valid
            }),
            Err(ModernAuthError::UserVerificationRequired)
        );

        // 5. ربط عابر للحسابات
        verifier.issue_challenge("ch-5");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                claimed_user_id: 99,
                challenge: "ch-5",
                sign_count: 12,
                ..valid
            }),
            Err(ModernAuthError::CredentialOwnerMismatch)
        );

        // 6. كشف استنساخ المفتاح العتادي
        verifier.issue_challenge("ch-6");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                challenge: "ch-6",
                sign_count: 11,
                ..valid
            }),
            Err(ModernAuthError::ClonedAuthenticatorSuspected {
                stored_count: 11,
                received_count: 11,
            })
        );

        // 7. دعم مفاتيح Passkeys المتزامنة (0 -> 0)
        verifier.issue_challenge("ch-sync");
        assert_eq!(
            verifier.verify_assertion(&AssertionInput {
                credential_id: "cred-sync",
                challenge: "ch-sync",
                sign_count: 0,
                ..valid
            }),
            Ok(())
        );
    }

    #[test]
    fn totp_replay_guard_rejects_same_and_older_steps() {
        let mut guard = TotpReplayGuard::new();
        assert_eq!(guard.accept_step(7, 58_000_100), Ok(()));
        assert_eq!(
            guard.accept_step(7, 58_000_100),
            Err(ModernAuthError::TotpReplayDetected {
                last_accepted_step: 58_000_100,
                received_step: 58_000_100,
            })
        );
        assert_eq!(
            guard.accept_step(7, 58_000_099),
            Err(ModernAuthError::TotpReplayDetected {
                last_accepted_step: 58_000_100,
                received_step: 58_000_099,
            })
        );
        assert_eq!(guard.accept_step(8, 58_000_100), Ok(()));
        assert_eq!(guard.accept_step(7, 58_000_101), Ok(()));
    }

    #[test]
    fn remember_me_store_rotates_and_revokes_all_on_theft() {
        let mut store = RememberMeStore::new();
        let laptop = store.issue(42, "sel-laptop", "val-1").unwrap();
        let _phone = store.issue(42, "sel-phone", "val-phone").unwrap();
        let _other = store.issue(99, "sel-other", "val-other").unwrap();
        assert_eq!(store.active_sessions_for_user(42), 2);

        let (uid, rotated) = store.verify_and_rotate(&laptop, "val-2").unwrap();
        assert_eq!(uid, 42);
        assert_eq!(rotated, "sel-laptop:val-2");

        // إعادة استخدام الكوكي القديم = كشف سرقة وإبطال كل جلسات المستخدم 42
        assert_eq!(
            store.verify_and_rotate(&laptop, "val-attacker"),
            Err(ModernAuthError::RememberMeTheftDetected { user_id: 42 })
        );
        assert_eq!(store.active_sessions_for_user(42), 0);
        assert_eq!(store.active_sessions_for_user(99), 1);
    }

    #[test]
    fn oauth_mixup_guard_verifies_rfc9207_exact_issuer() {
        let mut guard = OAuthMixUpGuard::new();
        guard
            .start_flow("st-1", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("st-1", Some("https://idp-a.example.com")),
            Ok("https://idp-a.example.com".to_string())
        );
        assert_eq!(
            guard.verify_callback("st-1", Some("https://idp-a.example.com")),
            Err(ModernAuthError::UnknownOAuthState)
        );

        guard
            .start_flow("st-2", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("st-2", Some("https://idp-evil.example.com")),
            Err(ModernAuthError::IssuerMismatch {
                expected: "https://idp-a.example.com".to_string(),
                received: "https://idp-evil.example.com".to_string(),
            })
        );

        guard
            .start_flow("st-3", "https://idp-a.example.com")
            .unwrap();
        assert_eq!(
            guard.verify_callback("st-3", None),
            Err(ModernAuthError::MissingIssuer)
        );
    }
}
