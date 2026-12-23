//! التحقق الصارم من تأكيدات `WebAuthn` / `FIDO2` / `Passkeys` ([`WebAuthnVerifier`]).

use secret_primitives::CtDigest32;
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use ttl_store::OverflowPolicy;
use zeroize::ZeroizeOnDrop;

use super::keyed_store::{KeyDomain, KeyedTtlStore};

/// السقف الافتراضي لعدد تحدّيات `WebAuthn` المعلّقة قبل التفعيل.
pub const DEFAULT_MAX_PENDING_CHALLENGES: usize = 10_000;

/// السقف الافتراضي لعدد مفاتيح `WebAuthn` / `Passkeys` المسجّلة في الذاكرة.
pub const DEFAULT_MAX_CREDENTIALS: usize = 10_000;

/// المهلة الافتراضية لصلاحية تحدّي `WebAuthn` بالثواني (`5` دقائق).
pub const DEFAULT_CHALLENGE_TTL_SECS: u64 = 300;

/// أخطاء التحقق من تأكيدات `WebAuthn` / `Passkeys`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebAuthnError {
    /// معرّف المفتاح أو التحدّي فارغ أو غير صالح.
    #[error("token or parameter must not be empty")]
    EmptyTokenOrParameter,
    /// الأصل (`origin`) في تأكيد WebAuthn لا يطابق الأصل المتوقَّع حرفيًا.
    #[error("WebAuthn origin mismatch")]
    OriginMismatch,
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
}

/// علم وجود المستخدم (`User Presence`, Bit 0) في `authenticatorData.flags`.
pub const FLAG_UP: u8 = 0x01;

/// علم التحقق البيومتري أو PIN من المستخدم (`User Verification`, Bit 2) في `authenticatorData.flags`.
pub const FLAG_UV: u8 = 0x04;

/// يحسب تجزئة `SHA-256` لمعرّف الطرف المعتمِد (`rpId`) وفق مواصفة W3C WebAuthn.
pub fn compute_rp_id_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

/// سجل مفتاح `WebAuthn` / `Passkey` المخزَّن لدى الخادم.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskey {
    /// معرّف المستخدم المالك للمفتاح لمنع الربط العابر للحسابات.
    pub owner_user_id: u64,
    /// آخر قيمة مقبولة لعدّاد التوقيعات (`signCount`).
    pub last_sign_count: u32,
    /// يميّز مفاتيح Passkeys المتزامنة سحابيًا (التي تُبقي `signCount == 0`) عن المفاتيح العتادية.
    pub is_synced_passkey: bool,
    /// يجمّد المفتاح نهائيًا عند كشف شذوذ `signCount` (اشتباه استنساخ) لمنع أي مصادقة لاحقة به.
    pub frozen: bool,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingChallenge {
    expected_user_id: u64,
    require_uv: bool,
}

struct WebAuthnChallengeDomain;
impl KeyDomain for WebAuthnChallengeDomain {
    const DOMAIN: &'static [u8] = b"level06.webauthn.challenge";
}

struct WebAuthnCredentialDomain;
impl KeyDomain for WebAuthnCredentialDomain {
    const DOMAIN: &'static [u8] = b"level06.webauthn.credential";
}

/// مدقّق تأكيدات `WebAuthn` / `FIDO2` / `Passkeys` على الخادم.
///
/// يتحقق بالترتيب من:
/// 1. استهلاك التحدّي (`challenge`) ذرّيًا لمرة واحدة أولًا (حتى عند فشل الفحوص اللاحقة)
///    مع استرجاع `expected_user_id` وسياسة `require_uv` المحفوظة على الخادم.
/// 2. تطابق `origin` الحرفي ضد الأصل المتوقَّع.
/// 3. تطابق `rpIdHash` بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`).
/// 4. أعلام `UP` (إلزامي دائمًا) و `UV` (عند `pending.require_uv == true`).
/// 5. ملكية `credential_id` للحساب المرتبط بالتحدّي وحالة عدم التجميد (`!frozen`).
/// 6. كشف الاستنساخ عبر `signCount` وتجميد المفتاح فورًا قبل رفض الطلب،
///    مع دعم مفاتيح Passkeys المتزامنة (`0 -> 0`).
pub struct WebAuthnVerifier {
    expected_origin: String,
    expected_rp_id_hash: CtDigest32,
    pending_challenges: KeyedTtlStore<WebAuthnChallengeDomain, PendingChallenge>,
    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>,
}

impl ZeroizeOnDrop for WebAuthnVerifier {}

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
    /// ينشئ مدقّق `WebAuthn` لأصل وتجزئة `rpIdHash` محددين بالسعات الافتراضية.
    pub fn new(expected_origin: impl Into<String>, expected_rp_id_hash: [u8; 32]) -> Self {
        Self::with_capacity(
            expected_origin,
            expected_rp_id_hash,
            DEFAULT_MAX_PENDING_CHALLENGES,
            DEFAULT_MAX_CREDENTIALS,
        )
    }

    /// ينشئ مدقّق `WebAuthn` بسقوف سعة صريحة للتحدّيات المعلّقة والمفاتيح المسجّلة.
    pub fn with_capacity(
        expected_origin: impl Into<String>,
        expected_rp_id_hash: [u8; 32],
        max_pending_challenges: usize,
        max_credentials: usize,
    ) -> Self {
        Self {
            expected_origin: expected_origin.into(),
            expected_rp_id_hash: CtDigest32::new(expected_rp_id_hash),
            pending_challenges: KeyedTtlStore::new(
                max_pending_challenges,
                OverflowPolicy::RejectOnFull,
            ),
            credentials: KeyedTtlStore::new(max_credentials, OverflowPolicy::RejectOnFull),
        }
    }

    /// يسجّل مفتاح `Passkey` أو مفتاح عتادي مربوطًا بصاحبه، ويرفض المعرّف الفارغ أو المكرَّر أو عند امتلاء السعة.
    pub fn register_credential(
        &mut self,
        cred_id: impl Into<String>,
        key: StoredPasskey,
    ) -> Result<(), WebAuthnError> {
        let cred_id = cred_id.into();
        if cred_id.trim().is_empty() {
            return Err(WebAuthnError::EmptyTokenOrParameter);
        }
        if self.credentials.contains_key(&cred_id) {
            return Err(WebAuthnError::DuplicateCredential);
        }
        self.credentials
            .insert_permanent(&cred_id, key)
            .map_err(|_| WebAuthnError::CapacityExceeded)?;
        Ok(())
    }

    /// يُصدر تحدّيًا أحادي الاستخدام مربوطًا على الخادم بمعرّف المستخدم المتوقَّع وسياسة `require_uv`
    /// بمهلة صلاحية افتراضية.
    pub fn issue_challenge(
        &mut self,
        challenge: impl Into<String>,
        expected_user_id: u64,
        require_uv: bool,
    ) -> Result<(), WebAuthnError> {
        self.issue_challenge_at(
            challenge,
            expected_user_id,
            require_uv,
            0,
            DEFAULT_CHALLENGE_TTL_SECS,
        )
    }

    /// يُصدر تحدّيًا أحادي الاستخدام بمهلة صلاحية صريحة (`ttl_secs`) عند اللحظة `now_unix`.
    pub fn issue_challenge_at(
        &mut self,
        challenge: impl Into<String>,
        expected_user_id: u64,
        require_uv: bool,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), WebAuthnError> {
        let challenge = challenge.into();
        if challenge.trim().is_empty() {
            return Err(WebAuthnError::EmptyTokenOrParameter);
        }
        self.pending_challenges.prune_expired(now_unix);
        if self.pending_challenges.contains_live(&challenge, now_unix) {
            return Err(WebAuthnError::DuplicateChallenge);
        }
        self.pending_challenges
            .insert(
                &challenge,
                PendingChallenge {
                    expected_user_id,
                    require_uv,
                },
                now_unix.saturating_add(ttl_secs),
                now_unix,
            )
            .map_err(|_| WebAuthnError::CapacityExceeded)?;
        Ok(())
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

    /// يعيد ما إذا كان المفتاح مجمَّدًا بسبب اشتباه استنساخ.
    pub fn is_credential_frozen(&self, cred_id: &str) -> Option<bool> {
        self.credentials.get(cred_id).map(|k| k.frozen)
    }

    /// يتحقق من تأكيد `WebAuthn` ويحدّث `last_sign_count` عند النجاح، أو يجمّد المفتاح عند اشتباه الاستنساخ.
    pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {
        self.verify_assertion_at(input, 0)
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

        // 2. التحقق الحرفي من الأصل (Origin) وتجزئة rpIdHash بزمن ثابت
        if input.origin != self.expected_origin {
            return Err(WebAuthnError::OriginMismatch);
        }
        if !bool::from(input.rp_id_hash.ct_eq(self.expected_rp_id_hash.as_bytes())) {
            return Err(WebAuthnError::RpIdHashMismatch);
        }

        // 3. التحقق من أعلام UP (إلزامي) و UV (وفق سياسة الخادم المرتبطة بالتحدّي)
        if (input.flags & FLAG_UP) == 0 {
            return Err(WebAuthnError::UserPresenceMissing);
        }
        if pending.require_uv && (input.flags & FLAG_UV) == 0 {
            return Err(WebAuthnError::UserVerificationRequired);
        }

        // 4. منع ربط المفتاح عبر الحسابات ورفض المفاتيح المجمَّدة فورًا
        if input.claimed_user_id != pending.expected_user_id {
            return Err(WebAuthnError::CredentialOwnerMismatch);
        }
        let stored = self
            .credentials
            .get_mut(input.credential_id)
            .ok_or(WebAuthnError::UnknownCredential)?;
        if stored.frozen {
            return Err(WebAuthnError::CredentialFrozen);
        }
        if stored.owner_user_id != pending.expected_user_id {
            return Err(WebAuthnError::CredentialOwnerMismatch);
        }

        // 5. كشف الاستنساخ عبر signCount وتجميد المفتاح فورًا مع دعم Passkeys المتزامنة (0 -> 0)
        if stored.is_synced_passkey && stored.last_sign_count == 0 && input.sign_count == 0 {
            return Ok(());
        }
        if input.sign_count <= stored.last_sign_count {
            stored.frozen = true;
            return Err(WebAuthnError::ClonedAuthenticatorSuspected {
                stored_count: stored.last_sign_count,
                received_count: input.sign_count,
            });
        }

        stored.last_sign_count = input.sign_count;
        Ok(())
    }
}
