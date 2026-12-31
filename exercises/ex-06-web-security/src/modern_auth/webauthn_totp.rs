use super::{TotpError, TotpMaxSkew, WebAuthnError};
use std::collections::HashMap;
use std::fmt;
use ttl_store::OverflowPolicy;
use ttl_store::keyed::MonotonicKeyedTtlStore;
use zeroize::{ZeroizeOnDrop, Zeroizing};

ttl_store::define_key_domains! {
    /// نطاق معرّفات المستخدمين في حارس منع إعادة استخدام `TOTP`.
    pub(crate) TotpReplayDomain => b"ex06.modern_auth.totp_replay",
}

/// السقف الافتراضي لعدد سجلات منع إعادة تشغيل `TOTP` النشطة في الذاكرة.
pub const DEFAULT_MAX_TOTP_REPLAY_ENTRIES: usize = 10_000;

// ============================================================================
// التمرين 2 (درس 6.1ب): مدقّق WebAuthn / Passkeys (WebAuthnVerifier)
// ============================================================================

/// علم وجود المستخدم (`UP`, Bit 0).
pub const FLAG_UP: u8 = 0x01;

/// علم التحقق البيومتري/PIN من المستخدم (`UV`, Bit 2).
pub const FLAG_UV: u8 = 0x04;

/// وضع مزامنة مفتاح `WebAuthn` (مربوط بعتاد محلي أم `Passkey` متزامن سحابيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeySyncMode {
    /// مفتاح عتادي مربوط بجهاز واحد (يسمح بـ `0 -> 0` للمصادِقات بلا عدّاد توقيع وفق مواصفة W3C WebAuthn، ويرفض عدم تقدّم العدّاد غير الصفري).
    DeviceBound,
    /// `Passkey` متزامن سحابيًا (يسمح بـ `0 -> 0` ويرفض عدم تقدّم العدّاد غير الصفري).
    Synced,
}

/// حالة صلاحية مفتاح `Passkey` المخزَّن (نشط أم مجمَّد بسبب اشتباه استنساخ).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyStatus {
    /// المفتاح نشط ويُسمح باستخدامه في المصادقة.
    Active,
    /// المفتاح مجمَّد نهائيًا بعد رصد شذوذ `signCount` (اشتباه استنساخ).
    Frozen,
}

/// سياسة التحقق البيومتري/PIN من المستخدم (`UV`) التي يفرضها الخادم على التحدّي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserVerificationRequirement {
    /// يكفي وجود المستخدم (`UP`) دون اشتراط `UV`.
    Optional,
    /// يشترط الخادم وجود علم `FLAG_UV` إلى جانب `FLAG_UP`.
    Required,
}

/// سجل مفتاح `WebAuthn` مخزَّن لدى الخادم.
///
/// الحقول خاصة لمنع تجاوز ثوابت التسجيل أو تعديل حالة التجميد خارج [`WebAuthnVerifier`]:
///
/// ```compile_fail,E0451
/// use ex_06_web_security::modern_auth::{PasskeyStatus, PasskeySyncMode, StoredPasskey};
///
/// // ❌ خطأ ترجمة E0451: حقول StoredPasskey خاصة ولا يمكن بناؤها مباشرة
/// let _forged = StoredPasskey {
///     owner_user_id: 7,
///     last_sign_count: 0,
///     sync_mode: PasskeySyncMode::DeviceBound,
///     status: PasskeyStatus::Active,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskey {
    owner_user_id: u64,
    last_sign_count: u32,
    sync_mode: PasskeySyncMode,
    status: PasskeyStatus,
}

impl StoredPasskey {
    /// ينشئ سجل مفتاح `WebAuthn` جديدًا نشطًا ([`PasskeyStatus::Active`]).
    pub const fn new(owner_user_id: u64, last_sign_count: u32, sync_mode: PasskeySyncMode) -> Self {
        Self {
            owner_user_id,
            last_sign_count,
            sync_mode,
            status: PasskeyStatus::Active,
        }
    }

    /// يعيد معرّف المستخدم المالك للمفتاح.
    pub const fn owner_user_id(&self) -> u64 {
        self.owner_user_id
    }

    /// يعيد آخر قيمة مقبولة لعدّاد التوقيعات (`signCount`).
    pub const fn last_sign_count(&self) -> u32 {
        self.last_sign_count
    }

    /// يعيد وضع مزامنة المفتاح ([`PasskeySyncMode::DeviceBound`] أو [`PasskeySyncMode::Synced`]).
    pub const fn sync_mode(&self) -> PasskeySyncMode {
        self.sync_mode
    }

    /// يعيد `true` إذا كان المفتاح `Passkey` متزامنًا سحابيًا.
    pub const fn is_synced_passkey(&self) -> bool {
        matches!(self.sync_mode, PasskeySyncMode::Synced)
    }

    /// يعيد حالة صلاحية المفتاح الصريحة ([`PasskeyStatus`]).
    pub const fn status(&self) -> PasskeyStatus {
        self.status
    }

    /// يعيد `true` إذا كان المفتاح مجمَّدًا بسبب اشتباه استنساخ.
    pub const fn is_frozen(&self) -> bool {
        matches!(self.status, PasskeyStatus::Frozen)
    }
}

/// مدخلات تأكيد `WebAuthn` القادمة من العميل (لا تحتوي سياسة الخادم `UserVerificationRequirement`).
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
    uv_requirement: UserVerificationRequirement,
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
        _cred_id: &str,
        _key: StoredPasskey,
    ) -> Result<(), WebAuthnError> {
        todo!("أكمل register_credential وفق المواصفة")
    }

    /// يُصدر تحدّيًا أحادي الاستخدام مربوطًا على الخادم بـ `expected_user_id` وسياسة [`UserVerificationRequirement`].
    /// ارفض التحدّي الفارغ أو المكوّن من مسافات فقط (`EmptyTokenOrParameter`) أو المكرّر (`DuplicateChallenge`).
    pub fn issue_challenge(
        &mut self,
        _challenge: &str,
        _expected_user_id: u64,
        _uv_requirement: UserVerificationRequirement,
    ) -> Result<(), WebAuthnError> {
        todo!("أكمل issue_challenge وفق المواصفة")
    }

    /// يعيد عدّاد التوقيعات المخزَّن حاليًا لمفتاح معيّن.
    pub fn stored_sign_count(&self, cred_id: &str) -> Option<u32> {
        self.credentials.get(cred_id).map(|k| k.last_sign_count)
    }

    /// يعيد حالة صلاحية المفتاح الصريحة ([`PasskeyStatus`]).
    pub fn credential_status(&self, cred_id: &str) -> Option<PasskeyStatus> {
        self.credentials.get(cred_id).map(|k| k.status)
    }

    /// يعيد ما إذا كان المفتاح مجمَّدًا بسبب اشتباه استنساخ.
    pub fn is_credential_frozen(&self, cred_id: &str) -> Option<bool> {
        self.credentials.get(cred_id).map(StoredPasskey::is_frozen)
    }

    /// يتحقق من تأكيد `WebAuthn` بالترتيب:
    /// 1. استهلاك التحدّي لمرة واحدة أولًا (`UnknownOrReplayedChallenge`) حتى يُستهلك عند الفشل.
    /// 2. مطابقة حرفية لـ `origin` (`OriginMismatch`) ومقارنة ثابتة الزمن لـ `rp_id_hash` (`RpIdHashMismatch`).
    /// 3. وجود علم `FLAG_UP` (`UserPresenceMissing`) ووجود `FLAG_UV` عند اشتراطه في سياسة الخادم (`UserVerificationRequired`).
    /// 4. تطابق `claimed_user_id` مع المستخدم المرتبط بالتحدّي (`CredentialOwnerMismatch`)، ووجود `credential_id` (`UnknownCredential`)،
    ///    وعدم تجميد المفتاح (`CredentialFrozen`)، وتطابق مالك المفتاح (`CredentialOwnerMismatch`).
    /// 5. كشف الاستنساخ بـ `sign_count` وفق مواصفة W3C WebAuthn: اسمح بـ `0 -> 0` لأي مصادِق لا يطبّق عدّاد توقيع
    ///    (سواء `DeviceBound` أو `Synced`)، وإذا كان العدّاد المخزَّن غير صفري ولم يتقدّم (`stored > 0 && incoming <= stored`)
    ///    جمّد المفتاح فورًا وأعد `ClonedAuthenticatorSuspected`؛ وعند النجاح حدّث العدّاد.
    pub fn verify_assertion(&mut self, _input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
        todo!("أكمل verify_assertion وفق المواصفة")
    }
}

// ============================================================================
// التمرين 3 (درس 6.1ب): حارس منع إعادة استخدام TOTP (TotpReplayGuard)
// ============================================================================

/// حارس محدود السعة وواعٍ بانتهاء النافذة (`TTL`) والرتابة الزمنية (`MonotonicKeyedTtlStore`)
/// يمنع إعادة استخدام رمز `TOTP` في نفس نافذة الـ 30 ثانية أو أي نافذة أقدم لكل مستخدم،
/// ويصفّر حالته تلقائيًا عند الإسقاط (`ZeroizeOnDrop`).
#[derive(ZeroizeOnDrop)]
pub struct TotpReplayGuard {
    #[allow(dead_code)]
    last_accepted_step: MonotonicKeyedTtlStore<TotpReplayDomain, Zeroizing<u64>>,
}

impl fmt::Debug for TotpReplayGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpReplayGuard")
            .field("last_accepted_step", &self.last_accepted_step)
            .finish()
    }
}

impl Default for TotpReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl TotpReplayGuard {
    /// ينشئ حارسًا جديدًا بالسعة الافتراضية ([`DEFAULT_MAX_TOTP_REPLAY_ENTRIES`]) دون `panic!`.
    pub fn try_new() -> Result<Self, TotpError> {
        Self::try_with_capacity(DEFAULT_MAX_TOTP_REPLAY_ENTRIES)
    }

    /// ينشئ حارسًا جديدًا بسقف سعة صريح (فشل مغلق عند الامتلاء بـ [`TotpError::CapacityExceeded`]).
    pub fn try_with_capacity(max_entries: usize) -> Result<Self, TotpError> {
        Ok(Self {
            last_accepted_step: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| TotpError::RngUnavailable)?,
        })
    }

    /// ينشئ حارسًا جديدًا بالسعة الافتراضية (يفضّل في الإنتاج استخدام [`TotpReplayGuard::try_new`]).
    pub fn new() -> Self {
        Self::try_new().expect("OS CSPRNG unavailable while initializing TotpReplayGuard")
    }

    /// يعيد آخر خطوة زمنية مقبولة للمستخدم إن وجدت.
    pub fn last_accepted_step(&self, user_id: u64) -> Option<u64> {
        let user_key = user_id.to_be_bytes();
        self.last_accepted_step.get(&user_key[..]).map(|v| **v)
    }

    /// يقلّم سجلات منع إعادة التشغيل المنتهية نافذتها عند `current_step` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, current_step: u64) -> usize {
        self.last_accepted_step.prune_expired(current_step)
    }

    /// يعيد عدد سجلات المستخدمين المتتبَّعة حاليًا في الحارس.
    pub fn len(&self) -> usize {
        self.last_accepted_step.len()
    }

    /// يعيد `true` إذا لم توجد أي سجلات متتبَّعة حاليًا.
    pub fn is_empty(&self) -> bool {
        self.last_accepted_step.is_empty()
    }

    /// يقبل `time_step` فقط إذا كان ضمن نافذة الانحراف حول العلامة المائية الرتيبة
    /// (`[effective_step - max_skew, effective_step + max_skew]` بحساب مشبَع يمنع الفيضان،
    /// وإلا [`TotpError::StepOutOfWindow`] دون تعديل الحالة)
    /// وأكبر قطعًا من آخر خطوة مقبولة لهذا المستخدم (وإلا [`TotpError::ReplayDetected`])،
    /// مع تسجيل انتهاء النافذة بجمع مُتحقَّق منه (`checked_add` باستخدام سقف البروتوكول
    /// `MAX_TOTP_SKEW_STEPS + 1`؛ وعند فيضان `u64::MAX` مرّر `None` إلى
    /// `commit_insert_optional_expiry` / `commit_update_with_expiry` لتخزينه كسجل دائم بدل الرفض)،
    /// والرفض بفشل مغلق عند امتلاء السعة ([`TotpError::CapacityExceeded`]).
    pub fn accept_step(
        &mut self,
        _user_id: u64,
        _time_step: u64,
        _current_step: u64,
        _max_skew: TotpMaxSkew,
    ) -> Result<(), TotpError> {
        todo!("أكمل TotpReplayGuard::accept_step وفق المواصفة")
    }
}
