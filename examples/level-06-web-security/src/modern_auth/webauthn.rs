//! التحقق الصارم من تأكيدات `WebAuthn` / `FIDO2` / `Passkeys` ([`WebAuthnVerifier`]).

use crate::key_domains::{WebAuthnChallengeDomain, WebAuthnCredentialDomain};
use authority_primitives::{
    AuthorityHost, AuthorityScheme, HttpOrigin, OwnedAuthority, ValidatedAuthority,
};
use ed25519_dalek::{Signature, VerifyingKey};
use secret_primitives::CtDigest32;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use token_primitives::CanonicalEd25519Key;
use ttl_store::keyed::KeyedTtlStore;
use ttl_store::{FutureDeadline, OverflowPolicy, TtlEntry};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// السقف الافتراضي لعدد تحدّيات `WebAuthn` المعلّقة قبل التفعيل.
pub const DEFAULT_MAX_PENDING_CHALLENGES: usize = 10_000;

/// السقف الافتراضي لعدد مفاتيح `WebAuthn` / `Passkeys` المسجّلة في الذاكرة.
pub const DEFAULT_MAX_CREDENTIALS: usize = 10_000;

/// المهلة الافتراضية لصلاحية تحدّي `WebAuthn` بالثواني (`5` دقائق).
pub const DEFAULT_CHALLENGE_TTL_SECS: u64 = 300;

/// السقف الأقصى لحجم `clientDataJSON` بالبايت قبل تحليل JSON لمنع استهلاك الذاكرة (`8 KiB`).
pub const MAX_CLIENT_DATA_JSON_BYTES: usize = 8 * 1024;

/// السقف الأقصى لحجم `authenticatorData` بالبايت قبل التخصيص أو التحقق (`16 KiB`).
pub const MAX_AUTHENTICATOR_DATA_BYTES: usize = 16 * 1024;

/// أخطاء التحقق من تأكيدات `WebAuthn` / `Passkeys`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebAuthnError {
    /// معرّف المفتاح أو التحدّي فارغ أو غير صالح.
    #[error("token or parameter must not be empty")]
    EmptyTokenOrParameter,
    /// الأصل (`origin`) الممرَّر عند التهيئة غير صالح (ليس أصل `http://` أو `https://` مجردًا).
    #[error("WebAuthn expected origin is malformed or invalid")]
    InvalidOrigin,
    /// الأصل (`origin`) في تأكيد WebAuthn لا يطابق الأصل المتوقَّع قياسيًا.
    #[error("WebAuthn origin mismatch")]
    OriginMismatch,
    /// تم إرسال التأكيد من سياق عابر للأصول (`crossOrigin: true`) وهو غير مسموح.
    #[error("WebAuthn cross-origin assertion is not allowed")]
    CrossOriginNotAllowed,
    /// تجزئة معرّف الطرف المعتمِد (`rpIdHash`) لا تطابق القيمة المتوقَّعة.
    #[error("WebAuthn rpIdHash mismatch")]
    RpIdHashMismatch,
    /// التحدّي (`challenge`) غير معروف أو تم استهلاكه سابقًا (`Assertion Replay`).
    #[error("WebAuthn challenge is unknown or already consumed")]
    UnknownOrReplayedChallenge,
    /// محاولة تسجيل معرّف مفتاح `WebAuthn` مسجَّل مسبقًا.
    #[error("WebAuthn credential id is already registered")]
    DuplicateCredential,
    /// محاولة إصدار تحدّي `WebAuthn` نشط مسبقًا.
    #[error("WebAuthn challenge is already pending")]
    DuplicateChallenge,
    /// علم وجود المستخدم (`UP = 0x01`) غير مفعَّل في التأكيد.
    #[error("WebAuthn user presence (UP) flag missing")]
    UserPresenceMissing,
    /// علم التحقق من المستخدم (`UV = 0x04`) مطلوب ولكنه غير مفعَّل.
    #[error("WebAuthn user verification (UV) flag required")]
    UserVerificationRequired,
    /// معرّف المفتاح (`credential_id`) غير مسجّل لدى الطرف المعتمِد.
    #[error("unknown WebAuthn credential")]
    UnknownCredential,
    /// تم تجميد المفتاح مسبقًا بسبب اشتباه في استنساخه (`signCount` anomaly).
    #[error("WebAuthn credential is frozen due to suspected cloning")]
    CredentialFrozen,
    /// المفتاح لا ينتمي إلى الحساب المطالَب به (`Cross-Account Credential Binding`).
    #[error("WebAuthn credential does not belong to claimed user")]
    CredentialOwnerMismatch,
    /// امتلاء سعة مخزن التحدّيات المعلّقة أو المفاتيح المسجّلة (فشل مغلق).
    #[error("WebAuthn store capacity exceeded")]
    CapacityExceeded,
    /// اشتباه في استنساخ مفتاح عتادي بسبب عدم تقدّم `signCount`.
    #[error(
        "cloned authenticator suspected (stored signCount={stored_count}, received={received_count})"
    )]
    ClonedAuthenticatorSuspected {
        stored_count: u32,
        received_count: u32,
    },
    /// مهلة الصلاحية (`ttl_secs`) صفرية غير صالحة (فشل مغلق).
    #[error("WebAuthn challenge TTL must be greater than zero")]
    InvalidTtl,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    #[error("OS CSPRNG unavailable while initializing WebAuthn verifier")]
    RngUnavailable,
    /// المفتاح العام المسجَّل ليس مفتاح تحقق `Ed25519` صالحًا (أو نقطة ضعيفة الرتبة).
    #[error("WebAuthn credential public key is not a valid Ed25519 verifying key")]
    InvalidPublicKey,
    /// بيانات `authenticatorData` ناقصة (أقل من 37 بايت) أو غير متسقة مع الحقول المعلنة.
    #[error("WebAuthn authenticatorData is malformed or inconsistent")]
    MalformedAuthenticatorData,
    /// بيانات `clientDataJSON` غير صالحة أو لا تحمل نوع `webauthn.get`.
    #[error("WebAuthn clientDataJSON is malformed or invalid")]
    MalformedClientData,
    /// فشل التحقق الصارم من توقيع `Ed25519` على `authenticatorData || SHA-256(clientDataJSON)`.
    #[error("WebAuthn Ed25519 assertion signature verification failed")]
    InvalidSignature,
}

/// علم وجود المستخدم (`User Presence`, Bit 0) في `authenticatorData.flags`.
pub const FLAG_UP: u8 = 0x01;

/// علم التحقق البيومتري أو PIN من المستخدم (`User Verification`, Bit 2) في `authenticatorData.flags`.
pub const FLAG_UV: u8 = 0x04;

/// يحسب تجزئة `SHA-256` لمعرّف الطرف المعتمِد (`rpId`) وفق مواصفة W3C WebAuthn.
pub fn compute_rp_id_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

/// يبني ترويسة `authenticatorData` القياسية بطول 37 بايت (`rpIdHash[32] || flags[1] || signCount_be[4]`).
pub fn build_authenticator_data(rp_id_hash: &[u8; 32], flags: u8, sign_count: u32) -> [u8; 37] {
    let mut out = [0u8; 37];
    out[0..32].copy_from_slice(rp_id_hash);
    out[32] = flags;
    out[33..37].copy_from_slice(&sign_count.to_be_bytes());
    out
}

/// حالة مزامنة مفتاح `Passkey` لتحديد سياسة كشف الاستنساخ عبر `signCount`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PasskeySyncState {
    /// مفتاح مرتبط بجهاز عتادي (`YubiKey`/TPM): يجب أن يرتفع `signCount` باطّراد وإلا يُجمَّد المفتاح.
    DeviceBound,
    /// مفتاح `Passkey` متزامن سحابيًا (iCloud/Google): يُسمح ببقاء `signCount` عند `0 -> 0`.
    Synced,
}

/// حالة صلاحية مفتاح `Passkey` المخزَّن (نشط أم مجمَّد بسبب اشتباه استنساخ).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PasskeyStatus {
    /// المفتاح نشط ويُسمح باستخدامه في المصادقة.
    Active,
    /// المفتاح مجمَّد نهائيًا بعد رصد شذوذ `signCount` (اشتباه استنساخ).
    Frozen,
}

/// سياسة الخادم لشرط التحقق الفعلي من المستخدم (`UV` — البصمة أو `PIN`) عند إصدار التحدّي.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UserVerificationRequirement {
    /// يشترط وجود علم `FLAG_UV` في بيانات المصادقة (`authenticatorData`).
    Required,
    /// يكتفي بوجود المستخدم (`FLAG_UP`) دون فرض `FLAG_UV`.
    Optional,
}

/// سجل مفتاح `WebAuthn` / `Passkey` المخزَّن لدى الخادم.
///
/// الحقول خاصة ويُحقَّق ويُخزَّن [`CanonicalEd25519Key`] مرة واحدة عند البناء عبر [`StoredPasskey::try_new`]
/// لمنع تمرير نقاط ضعيفة الرتبة أو غير قياسية ومنع إعادة فك ضغط المفتاح في كل تأكيد:
///
/// ```compile_fail,E0451
/// use level_06_web_security::modern_auth::{PasskeyStatus, PasskeySyncState, StoredPasskey};
///
/// // ❌ خطأ ترجمة E0451: حقول StoredPasskey خاصة ولا يمكن بناؤها مباشرة لتجاوز فحص المفتاح العام
/// let _forged = StoredPasskey {
///     owner_user_id: 7,
///     public_key: todo!(),
///     last_sign_count: 0,
///     sync_state: PasskeySyncState::DeviceBound,
///     status: PasskeyStatus::Active,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct StoredPasskey {
    /// معرّف المستخدم المالك للمفتاح لمنع الربط العابر للحسابات.
    owner_user_id: u64,
    /// مفتاح التحقق العام `Ed25519` المحقَّق قياسيًا والمفكوك مرة واحدة عبر [`CanonicalEd25519Key`].
    #[zeroize(skip)]
    public_key: CanonicalEd25519Key,
    /// آخر قيمة مقبولة لعدّاد التوقيعات (`signCount`).
    last_sign_count: u32,
    /// يميّز مفاتيح `Passkeys` المتزامنة سحابيًا ([`PasskeySyncState::Synced`]) عن المفاتيح العتادية ([`PasskeySyncState::DeviceBound`]).
    #[zeroize(skip)]
    sync_state: PasskeySyncState,
    /// حالة صلاحية المفتاح ([`PasskeyStatus::Active`] أو [`PasskeyStatus::Frozen`] عند كشف اشتباه استنساخ).
    #[zeroize(skip)]
    status: PasskeyStatus,
}

impl StoredPasskey {
    /// ينشئ سجل مفتاح `WebAuthn` محقَّقًا مرة واحدة (يتحقق من التمثيل القياسي `y < p`
    /// وصلاحية نقطة `Ed25519` وعدم ضعف رتبتها `!is_weak()` عبر [`CanonicalEd25519Key`]).
    pub fn try_new(
        owner_user_id: u64,
        public_key: [u8; 32],
        last_sign_count: u32,
        sync_state: PasskeySyncState,
    ) -> Result<Self, WebAuthnError> {
        let public_key = CanonicalEd25519Key::try_from_bytes(&public_key)
            .map_err(|_| WebAuthnError::InvalidPublicKey)?;
        Ok(Self {
            owner_user_id,
            public_key,
            last_sign_count,
            sync_state,
            status: PasskeyStatus::Active,
        })
    }

    /// يعيد معرّف المستخدم المالك للمفتاح.
    pub const fn owner_user_id(&self) -> u64 {
        self.owner_user_id
    }

    /// يعيد بايتات المفتاح العام `Ed25519` (32 بايت).
    pub const fn public_key(&self) -> &[u8; 32] {
        self.public_key.as_bytes()
    }

    /// يعيد مرجعًا لمفتاح التحقق المفكوك `Ed25519`.
    pub const fn verifying_key(&self) -> &VerifyingKey {
        self.public_key.verifying_key()
    }

    /// يعيد آخر قيمة مقبولة لعدّاد التوقيعات (`signCount`).
    pub const fn last_sign_count(&self) -> u32 {
        self.last_sign_count
    }

    /// يعيد حالة مزامنة المفتاح الصريحة ([`PasskeySyncState`]).
    pub const fn sync_state(&self) -> PasskeySyncState {
        self.sync_state
    }

    /// يعيد `true` إذا كان المفتاح `Passkey` متزامنًا سحابيًا.
    pub const fn is_synced_passkey(&self) -> bool {
        matches!(self.sync_state, PasskeySyncState::Synced)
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

/// مدخلات التحقق من تأكيد `WebAuthn` الواردة من العميل (لا تحتوي سياسة الخادم مثل `require_uv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionInput<'a> {
    pub claimed_user_id: u64,
    pub credential_id: &'a str,
    pub origin: &'a str,
    pub rp_id_hash: [u8; 32],
    pub challenge: &'a str,
    pub flags: u8,
    pub sign_count: u32,
    pub authenticator_data: &'a [u8],
    pub client_data_json: &'a [u8],
    pub signature: &'a [u8; 64],
}

#[derive(Deserialize)]
struct CollectedClientData<'a> {
    #[serde(rename = "type", borrow)]
    kind: Cow<'a, str>,
    #[serde(borrow)]
    challenge: Cow<'a, str>,
    #[serde(borrow)]
    origin: Cow<'a, str>,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

fn is_secure_webauthn_origin(origin: ValidatedAuthority<'_, HttpOrigin>) -> bool {
    match origin.origin_scheme() {
        AuthorityScheme::Https => true,
        AuthorityScheme::Http => match origin.host() {
            AuthorityHost::DnsName(host) => {
                host.eq_ignore_ascii_case("localhost")
                    || (host.len() > ".localhost".len()
                        && host[host.len() - ".localhost".len()..]
                            .eq_ignore_ascii_case(".localhost"))
            }
            AuthorityHost::Ipv4(addr) => addr.is_loopback(),
            AuthorityHost::Ipv6(addr) => addr.is_loopback(),
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
struct PendingChallenge {
    expected_user_id: u64,
    #[zeroize(skip)]
    uv_requirement: UserVerificationRequirement,
}

/// مدقّق تأكيدات `WebAuthn` / `FIDO2` / `Passkeys` على الخادم.
///
/// يتحقق بالترتيب من:
/// 1. استهلاك التحدّي (`challenge`) ذرّيًا لمرة واحدة أولًا (حتى عند فشل الفحوص اللاحقة)
///    مع استرجاع `expected_user_id` وسياسة `require_uv` المحفوظة على الخادم.
/// 2. فك وربط `clientDataJSON` (`type == "webauthn.get"`, `challenge`, `origin`) مع الأصل المتوقَّع.
/// 3. فك وربط `authenticatorData` (`rpIdHash` بزمن ثابت، `UP`/`UV`، و`signCount`).
/// 4. ملكية `credential_id` للحساب المرتبط بالتحدّي وحالة عدم التجميد (`!frozen`).
/// 5. التحقق الصارم من توقيع `Ed25519` (`verify_strict`) على `authenticatorData || SHA-256(clientDataJSON)`
///    قبل تعديل `signCount` أو تجميد المفتاح.
/// 6. كشف الاستنساخ عبر `signCount` وتجميد المفتاح فورًا قبل رفض الطلب،
///    مع دعم مفاتيح Passkeys المتزامنة (`0 -> 0`).
#[derive(ZeroizeOnDrop)]
pub struct WebAuthnVerifier {
    #[zeroize(skip)]
    expected_origin: OwnedAuthority<HttpOrigin>,
    expected_rp_id_hash: CtDigest32,
    pending_challenges: KeyedTtlStore<WebAuthnChallengeDomain, PendingChallenge>,
    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>,
}

impl fmt::Debug for WebAuthnVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnVerifier")
            .field("expected_origin", &self.expected_origin)
            .field("expected_rp_id_hash", &self.expected_rp_id_hash)
            .field("pending_challenges", &self.pending_challenges)
            .field("credentials", &self.credentials)
            .finish()
    }
}

impl WebAuthnVerifier {
    /// ينشئ مدقّق `WebAuthn` لأصل وتجزئة `rpIdHash` محددين بالسعات الافتراضية دون `panic!`.
    pub fn try_new(
        expected_origin: impl AsRef<str>,
        expected_rp_id_hash: [u8; 32],
    ) -> Result<Self, WebAuthnError> {
        Self::try_with_capacity(
            expected_origin,
            expected_rp_id_hash,
            DEFAULT_MAX_PENDING_CHALLENGES,
            DEFAULT_MAX_CREDENTIALS,
        )
    }

    /// ينشئ مدقّق `WebAuthn` بسقوف سعة صريحة للتحدّيات المعلّقة والمفاتيح المسجّلة دون `panic!`.
    pub fn try_with_capacity(
        expected_origin: impl AsRef<str>,
        expected_rp_id_hash: [u8; 32],
        max_pending_challenges: usize,
        max_credentials: usize,
    ) -> Result<Self, WebAuthnError> {
        let expected_origin = OwnedAuthority::<HttpOrigin>::parse_origin(expected_origin.as_ref())
            .map_err(|_| WebAuthnError::InvalidOrigin)?;
        if !is_secure_webauthn_origin(expected_origin.as_validated()) {
            return Err(WebAuthnError::InvalidOrigin);
        }
        Ok(Self {
            expected_origin,
            expected_rp_id_hash: CtDigest32::new(expected_rp_id_hash),
            pending_challenges: KeyedTtlStore::try_new(
                max_pending_challenges,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| WebAuthnError::RngUnavailable)?,
            credentials: KeyedTtlStore::try_new(max_credentials, OverflowPolicy::RejectOnFull)
                .map_err(|_| WebAuthnError::RngUnavailable)?,
        })
    }

    /// يعيد الأصل المتوقَّع المحقَّق بصفر نسخ (`ValidatedAuthority<HttpOrigin>`).
    pub fn expected_origin(&self) -> ValidatedAuthority<'_, HttpOrigin> {
        self.expected_origin.as_validated()
    }

    /// يسجّل مفتاح `Passkey` أو مفتاح عتادي مربوطًا بصاحبه،
    /// ويرفض المعرّف الفارغ أو المكرَّر أو عند امتلاء السعة (مع ضمان صلاحية المفتاح العام عبر [`StoredPasskey::try_new`]).
    pub fn register_credential(
        &mut self,
        cred_id: &str,
        key: StoredPasskey,
    ) -> Result<(), WebAuthnError> {
        if cred_id.trim().is_empty() {
            return Err(WebAuthnError::EmptyTokenOrParameter);
        }
        match self.credentials.entry(cred_id) {
            TtlEntry::Occupied(_) => Err(WebAuthnError::DuplicateCredential),
            TtlEntry::Vacant(vac) => {
                vac.insert_permanent(key)
                    .map_err(|_| WebAuthnError::CapacityExceeded)?;
                Ok(())
            }
        }
    }

    /// يُصدر تحدّيًا أحادي الاستخدام مربوطًا على الخادم بمعرّف المستخدم المتوقَّع وسياسة [`UserVerificationRequirement`]
    /// بمهلة صلاحية افتراضية باستخدام ساعة النظام الحقيقية.
    pub fn issue_challenge(
        &mut self,
        challenge: &str,
        expected_user_id: u64,
        uv_requirement: UserVerificationRequirement,
    ) -> Result<(), WebAuthnError> {
        let now_unix = crate::modern_auth::current_unix_secs().ok_or(WebAuthnError::InvalidTtl)?;
        self.issue_challenge_at(
            challenge,
            expected_user_id,
            uv_requirement,
            now_unix,
            DEFAULT_CHALLENGE_TTL_SECS,
        )
    }

    /// يُصدر تحدّيًا أحادي الاستخدام بمهلة صلاحية صريحة (`ttl_secs`) عند اللحظة `now_unix`.
    pub fn issue_challenge_at(
        &mut self,
        challenge: &str,
        expected_user_id: u64,
        uv_requirement: UserVerificationRequirement,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), WebAuthnError> {
        let deadline =
            FutureDeadline::after(now_unix, ttl_secs).ok_or(WebAuthnError::InvalidTtl)?;
        if challenge.trim().is_empty() {
            return Err(WebAuthnError::EmptyTokenOrParameter);
        }
        match self.pending_challenges.entry_live(challenge, now_unix) {
            TtlEntry::Occupied(_) => Err(WebAuthnError::DuplicateChallenge),
            TtlEntry::Vacant(vac) => {
                vac.insert_deadline(
                    PendingChallenge {
                        expected_user_id,
                        uv_requirement,
                    },
                    deadline,
                )
                .map_err(|_| WebAuthnError::CapacityExceeded)?;
                Ok(())
            }
        }
    }

    /// يقلّم التحدّيات المنتهية صلاحيتها عند اللحظة `now_unix` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired_challenges(&mut self, now_unix: u64) -> usize {
        self.pending_challenges.prune_expired(now_unix)
    }

    /// يعيد عدد التحدّيات المعلّقة المخزّنة حاليًا.
    pub fn pending_challenges_len(&self) -> usize {
        self.pending_challenges.len()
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

    /// يتحقق من تأكيد `WebAuthn` ويحدّث `last_sign_count` عند النجاح، أو يجمّد المفتاح عند اشتباه الاستنساخ.
    pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
        let now_unix = crate::modern_auth::current_unix_secs()
            .ok_or(WebAuthnError::UnknownOrReplayedChallenge)?;
        self.verify_assertion_at(input, now_unix)
    }

    /// يتحقق من تأكيد `WebAuthn` عند اللحظة `now_unix` مع رفض التحدّيات المنتهية صلاحيتها.
    pub fn verify_assertion_at(
        &mut self,
        input: &AssertionInput<'_>,
        now_unix: u64,
    ) -> Result<(), WebAuthnError> {
        // 1. استهلاك التحدّي ذرّيًا أولًا لمنع Replay ومنع إعادة المحاولة عند فشل أي فحص لاحق
        let pending = self
            .pending_challenges
            .remove_live(input.challenge, now_unix)
            .ok_or(WebAuthnError::UnknownOrReplayedChallenge)?;

        // 1b. فرض سقوف الحجم قبل فك JSON أو تخصيص الذاكرة لمنع استنزاف الذاكرة (Memory DoS)
        if input.client_data_json.len() > MAX_CLIENT_DATA_JSON_BYTES {
            return Err(WebAuthnError::MalformedClientData);
        }
        if input.authenticator_data.len() > MAX_AUTHENTICATOR_DATA_BYTES {
            return Err(WebAuthnError::MalformedAuthenticatorData);
        }

        // 2. فك وربط clientDataJSON (type, challenge, origin) والتحقق الحرفي من الأصل
        let client_data: CollectedClientData<'_> =
            serde_json::from_slice(input.client_data_json)
                .map_err(|_| WebAuthnError::MalformedClientData)?;
        if client_data.kind.as_ref() != "webauthn.get" {
            return Err(WebAuthnError::MalformedClientData);
        }
        if client_data.cross_origin == Some(true) {
            return Err(WebAuthnError::CrossOriginNotAllowed);
        }
        if client_data.challenge.as_ref() != input.challenge {
            return Err(WebAuthnError::UnknownOrReplayedChallenge);
        }
        let input_origin = ValidatedAuthority::<HttpOrigin>::parse_origin(input.origin)
            .map_err(|_| WebAuthnError::OriginMismatch)?;
        let client_origin =
            ValidatedAuthority::<HttpOrigin>::parse_origin(client_data.origin.as_ref())
                .map_err(|_| WebAuthnError::OriginMismatch)?;
        let expected_origin = self.expected_origin.as_validated();
        if input_origin != expected_origin || client_origin != expected_origin {
            return Err(WebAuthnError::OriginMismatch);
        }

        // 3. فك وربط authenticatorData (rpIdHash, flags, signCount)
        if input.authenticator_data.len() < 37 {
            return Err(WebAuthnError::MalformedAuthenticatorData);
        }
        let auth_rp_id_hash = &input.authenticator_data[0..32];
        let auth_flags = input.authenticator_data[32];
        let auth_sign_count = u32::from_be_bytes([
            input.authenticator_data[33],
            input.authenticator_data[34],
            input.authenticator_data[35],
            input.authenticator_data[36],
        ]);

        if !bool::from(auth_rp_id_hash.ct_eq(self.expected_rp_id_hash.as_bytes()))
            || !bool::from(input.rp_id_hash.ct_eq(self.expected_rp_id_hash.as_bytes()))
        {
            return Err(WebAuthnError::RpIdHashMismatch);
        }
        if auth_flags != input.flags || auth_sign_count != input.sign_count {
            return Err(WebAuthnError::MalformedAuthenticatorData);
        }

        // 4. التحقق من أعلام UP (إلزامي) و UV (وفق سياسة الخادم المرتبطة بالتحدّي)
        if (auth_flags & FLAG_UP) == 0 {
            return Err(WebAuthnError::UserPresenceMissing);
        }
        if pending.uv_requirement == UserVerificationRequirement::Required
            && (auth_flags & FLAG_UV) == 0
        {
            return Err(WebAuthnError::UserVerificationRequired);
        }

        // 5. منع ربط المفتاح عبر الحسابات ورفض المفاتيح المجمَّدة فورًا
        if input.claimed_user_id != pending.expected_user_id {
            return Err(WebAuthnError::CredentialOwnerMismatch);
        }
        let stored = self
            .credentials
            .get_mut(input.credential_id)
            .ok_or(WebAuthnError::UnknownCredential)?;
        if stored.status == PasskeyStatus::Frozen {
            return Err(WebAuthnError::CredentialFrozen);
        }
        if stored.owner_user_id != pending.expected_user_id {
            return Err(WebAuthnError::CredentialOwnerMismatch);
        }

        // 6. التحقق الصارم من توقيع Ed25519 على authenticatorData || SHA-256(clientDataJSON)
        // باستخدام المفتاح المفكوك المخزَّن مؤقتًا ومخزن مكدس بسعة 256 بايت (بصفر تخصيص للمسار القياسي)
        // قبل تعديل signCount أو تجميد المفتاح لمنع تجميد المفتاح بتأكيدات مزوّرة
        const STACK_SIGNED_PAYLOAD_CAPACITY: usize = 256;
        let client_data_hash: [u8; 32] = Sha256::digest(input.client_data_json).into();
        let signature = Signature::from_bytes(input.signature);
        let auth_len = input.authenticator_data.len();
        let total_len = auth_len.saturating_add(client_data_hash.len());
        if total_len <= STACK_SIGNED_PAYLOAD_CAPACITY {
            let mut stack_buf = [0u8; STACK_SIGNED_PAYLOAD_CAPACITY];
            stack_buf[..auth_len].copy_from_slice(input.authenticator_data);
            stack_buf[auth_len..total_len].copy_from_slice(&client_data_hash);
            stored
                .verifying_key()
                .verify_strict(&stack_buf[..total_len], &signature)
                .map_err(|_| WebAuthnError::InvalidSignature)?;
        } else {
            let mut signed_payload = Vec::with_capacity(total_len);
            signed_payload.extend_from_slice(input.authenticator_data);
            signed_payload.extend_from_slice(&client_data_hash);
            stored
                .verifying_key()
                .verify_strict(&signed_payload, &signature)
                .map_err(|_| WebAuthnError::InvalidSignature)?;
        }

        // 7. كشف الاستنساخ عبر signCount وتجميد المفتاح فورًا مع دعم Passkeys المتزامنة (0 -> 0)
        if stored.sync_state == PasskeySyncState::Synced
            && stored.last_sign_count == 0
            && auth_sign_count == 0
        {
            return Ok(());
        }
        if auth_sign_count <= stored.last_sign_count {
            stored.status = PasskeyStatus::Frozen;
            return Err(WebAuthnError::ClonedAuthenticatorSuspected {
                stored_count: stored.last_sign_count,
                received_count: auth_sign_count,
            });
        }

        stored.last_sign_count = auth_sign_count;
        Ok(())
    }
}
