//! رموز الاسترداد المفصولة بالنطاق (`ScopedToken<S>`) وخدمة [`RecoveryService`].

use crate::key_domains::{
    RecoveryEmailVerifyDomain, RecoveryPasswordResetDomain, RecoverySessionVersionDomain,
    RecoveryUsedTokenDomain,
};
use secret_primitives::{CtDigest32, SecretString};
use sha2::{Digest, Sha256};
use std::fmt;
use std::marker::PhantomData;
use subtle::ConstantTimeEq;
use thiserror::Error;
use ttl_store::keyed::{KeyDomain, MonotonicKeyedTtlStore};
use ttl_store::{OverflowPolicy, TtlEntry};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// السقف الافتراضي لعدد السجلات في كل مخزن داخلي لخدمة [`RecoveryService`].
pub const DEFAULT_MAX_RECOVERY_ENTRIES: usize = 10_000;

/// المهلة الافتراضية لصلاحية رمز التفعيل أو إعادة تعيين كلمة المرور بالثواني (`15` دقيقة).
pub const DEFAULT_RECOVERY_TOKEN_TTL_SECS: u64 = 15 * 60;

/// المهلة الافتراضية للاحتفاظ ببصمات الرموز المستهلَكة لمنع إعادة التشغيل بالثواني (`24` ساعة).
pub const DEFAULT_USED_TOKEN_TTL_SECS: u64 = 24 * 60 * 60;

/// أخطاء خدمة استرداد الحسابات والرموز المفصولة بالنطاق.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RecoveryError {
    /// معرّف الرمز أو المعامل فارغ أو غير صالح.
    #[error("token or parameter must not be empty")]
    EmptyTokenOrParameter,
    /// تم استهلاك رمز الاسترداد أو التفعيل مسبقًا (منع إعادة الاستخدام).
    #[error("scoped token has already been consumed")]
    TokenAlreadyConsumed,
    /// رمز الاسترداد أو التفعيل غير نشط في هذه الخدمة (تم إبطاله برمز أحدث أو صادر من نسخة أخرى أو انتهت صلاحيته).
    #[error("scoped token is revoked, superseded, expired, or unknown to this service")]
    TokenRevokedOrUnknown,
    /// محاولة إصدار رمز استرداد أو تفعيل بمعرّف نشط مسبقًا.
    #[error("recovery token id is already active")]
    DuplicateRecoveryToken,
    /// امتلاء سعة أحد مخازن خدمة الاسترداد (فشل مغلق).
    #[error("recovery store capacity exceeded")]
    CapacityExceeded,
    /// مهلة الصلاحية (`ttl_secs`) صفرية غير صالحة (فشل مغلق).
    #[error("recovery token TTL must be greater than zero")]
    InvalidTtl,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    #[error("OS CSPRNG unavailable while initializing recovery service")]
    RngUnavailable,
    /// بلغ إصدار الجلسة `u64::MAX` ولا يمكن رفعه لإبطال الجلسات السابقة (فشل مغلق).
    #[error("session version counter reached u64::MAX and cannot be incremented")]
    SessionVersionExhausted,
}

mod sealed {
    pub trait Sealed {}
}

/// سمة مغلقة تحصر نطاقات الرموز المسموح بها داخل هذه الوحدة فقط لمنع تزوير نطاق جديد.
pub trait TokenScope: sealed::Sealed {}

/// نطاق رمز التحقق من ملكية البريد الإلكتروني (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug)]
pub struct EmailVerifyScope(());

/// نطاق رمز إعادة تعيين كلمة المرور (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use level_06_web_security::modern_auth::PasswordResetScope;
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

/// رمز استرداد مقترن بغرضه وقت الترجمة لمنع `Token Purpose Confusion`.
///
/// غير قابل للاستنساخ (`!Clone` / `!Copy`) ليُستهلك بالقيمة مرة واحدة فقط عند التنفيذ،
/// ويغلّف معرّف الرمز داخل [`SecretString`] لضمان التصفير التلقائي (`ZeroizeOnDrop`) وحجب `Debug`.
/// لا يطبّق `Zeroize` علنًا عمدًا لمنع تفريغ `token_id` إلى سلسلة فارغة وهو حيّ.
#[derive(ZeroizeOnDrop)]
pub struct ScopedToken<S: TokenScope> {
    #[zeroize(skip)]
    user_id: u64,
    token_id: SecretString,
    #[zeroize(skip)]
    _scope: PhantomData<fn() -> S>,
}

impl<S: TokenScope> fmt::Debug for ScopedToken<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedToken")
            .field("user_id", &self.user_id)
            .field("token_id", &self.token_id)
            .finish()
    }
}

impl<S: TokenScope> ScopedToken<S> {
    /// يعيد معرّف المستخدم المرتبط بالرمز.
    pub fn user_id(&self) -> u64 {
        self.user_id
    }

    /// يعيد المعرّف النصي الفريد المقترن بالنطاق للرمز.
    pub fn token_id(&self) -> &str {
        self.token_id.as_str()
    }
}

/// خدمة استرداد الحسابات التي تفرض الاستهلاك الأحادي، وإبطال الرمز النشط السابق عند إعادة الإصدار،
/// والتحقق من مصدر الرمز عبر تجزئات `SHA-256` ثابتة الزمن ([`CtDigest32`])، ورفع `session_version`
/// عند إعادة تعيين كلمة المرور — مع سقوف سعة صريحة وانتهاء `TTL` رتيب وتصفير كامل (`ZeroizeOnDrop`)
/// عبر [`MonotonicKeyedTtlStore`] في جميع الخرائط الأربع الداخلية.
#[derive(ZeroizeOnDrop)]
pub struct RecoveryService {
    used_tokens: MonotonicKeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,
    active_email_verifies: MonotonicKeyedTtlStore<RecoveryEmailVerifyDomain, CtDigest32>,
    active_password_resets: MonotonicKeyedTtlStore<RecoveryPasswordResetDomain, CtDigest32>,
    session_versions: MonotonicKeyedTtlStore<RecoverySessionVersionDomain, Zeroizing<u64>>,
}

impl fmt::Debug for RecoveryService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryService")
            .field("used_tokens", &self.used_tokens)
            .field("active_email_verifies", &self.active_email_verifies)
            .field("active_password_resets", &self.active_password_resets)
            .field("session_versions", &self.session_versions)
            .finish()
    }
}

impl RecoveryService {
    /// ينشئ خدمة استرداد فارغة بالسعة الافتراضية (`DEFAULT_MAX_RECOVERY_ENTRIES`) دون `panic!`.
    pub fn try_new() -> Result<Self, RecoveryError> {
        Self::try_with_capacity(DEFAULT_MAX_RECOVERY_ENTRIES)
    }

    /// ينشئ خدمة استرداد فارغة بسقف سعة صريح دون `panic!` عند تعذّر مولّد العشوائية.
    pub fn try_with_capacity(max_entries: usize) -> Result<Self, RecoveryError> {
        Ok(Self {
            used_tokens: MonotonicKeyedTtlStore::try_new(max_entries, OverflowPolicy::RejectOnFull)
                .map_err(|_| RecoveryError::RngUnavailable)?,
            active_email_verifies: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| RecoveryError::RngUnavailable)?,
            active_password_resets: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| RecoveryError::RngUnavailable)?,
            session_versions: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| RecoveryError::RngUnavailable)?,
        })
    }

    fn digest_token(token_id: &str) -> CtDigest32 {
        CtDigest32::new(Sha256::digest(token_id.as_bytes()).into())
    }

    /// يعيد إصدار الجلسة الحالي للمستخدم (الافتراضي `1`).
    pub fn session_version(&self, user_id: u64) -> u64 {
        let user_key = user_id.to_be_bytes();
        self.session_versions
            .get(&user_key)
            .map_or(1, |version| **version)
    }

    /// يقلّم السجلات المنتهية صلاحيتها عند اللحظة `now_unix` عبر مخازن الرموز النشطة والمستهلَكة،
    /// مع التحقق المسبق من عدم فيضان `DEFAULT_USED_TOKEN_TTL_SECS` قبل تقديم أي علامة مائية رتيبة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let ttl = DEFAULT_USED_TOKEN_TTL_SECS;
        if self.used_tokens.try_deadline_for(now_unix, ttl).is_err()
            || self
                .active_email_verifies
                .try_deadline_for(now_unix, ttl)
                .is_err()
            || self
                .active_password_resets
                .try_deadline_for(now_unix, ttl)
                .is_err()
        {
            return 0;
        }
        self.used_tokens.prune_expired(now_unix)
            + self.active_email_verifies.prune_expired(now_unix)
            + self.active_password_resets.prune_expired(now_unix)
    }

    /// يعيد عدد الرموز المستهلَكة المتتبَّعة حاليًا.
    pub fn used_tokens_len(&self) -> usize {
        self.used_tokens.len()
    }

    /// يعيد عدد رموز تفعيل البريد النشطة حاليًا.
    pub fn active_email_verifies_len(&self) -> usize {
        self.active_email_verifies.len()
    }

    /// يعيد عدد رموز إعادة تعيين كلمة المرور النشطة حاليًا.
    pub fn active_password_resets_len(&self) -> usize {
        self.active_password_resets.len()
    }

    /// يعيد عدد سجلات `session_version` المتتبَّعة حاليًا.
    pub fn session_versions_len(&self) -> usize {
        self.session_versions.len()
    }

    /// يعيد العلامة المائية الرتيبة لمخزن الرموز المستهلَكة.
    #[inline]
    pub fn used_tokens_watermark(&self) -> Option<u64> {
        self.used_tokens.watermark()
    }

    /// يعيد العلامة المائية الرتيبة لمخزن رموز تفعيل البريد النشطة.
    #[inline]
    pub fn active_email_verifies_watermark(&self) -> Option<u64> {
        self.active_email_verifies.watermark()
    }

    /// يعيد العلامة المائية الرتيبة لمخزن رموز إعادة تعيين كلمة المرور النشطة.
    #[inline]
    pub fn active_password_resets_watermark(&self) -> Option<u64> {
        self.active_password_resets.watermark()
    }

    fn issue_scoped_token_at<S, D>(
        used_tokens: &mut MonotonicKeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,
        active_tokens: &mut MonotonicKeyedTtlStore<D, CtDigest32>,
        prefix: &str,
        user_id: u64,
        id: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<ScopedToken<S>, RecoveryError>
    where
        S: TokenScope,
        D: KeyDomain,
    {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(RecoveryError::EmptyTokenOrParameter);
        }
        let active_staged = active_tokens.stage(now_unix);
        let deadline = active_staged
            .try_deadline(ttl_secs)
            .map_err(|_| RecoveryError::InvalidTtl)?;
        let effective_now = active_staged.effective_now();
        let token_id = SecretString::new(format!("{prefix}:{user_id}:{trimmed}"));
        let token_digest = Self::digest_token(token_id.as_str());
        let user_key = user_id.to_be_bytes();

        let used_staged = used_tokens.stage(effective_now);
        if used_staged.contains_live(token_digest.as_slice()) {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }

        if let Some(existing_digest) = active_staged.get_live(&user_key) {
            if bool::from(existing_digest.ct_eq(&token_digest)) {
                return Err(RecoveryError::DuplicateRecoveryToken);
            }
            let used_deadline = used_staged
                .try_deadline(DEFAULT_USED_TOKEN_TTL_SECS.max(ttl_secs))
                .map_err(|_| RecoveryError::InvalidTtl)?;
            let old_digest = existing_digest.clone();
            used_staged
                .commit_insert_deadline(old_digest.as_slice(), Zeroizing::new(()), used_deadline)
                .map_err(|_| RecoveryError::CapacityExceeded)?;
            let _ = active_staged.commit_update_with_expiry(
                &user_key,
                Some(deadline.as_unix()),
                |digest| *digest = token_digest,
            );
        } else {
            drop(used_staged);
            active_staged
                .commit_insert_deadline(&user_key, token_digest, deadline)
                .map_err(|_| RecoveryError::CapacityExceeded)?;
        }

        Ok(ScopedToken {
            user_id,
            token_id,
            _scope: PhantomData,
        })
    }

    /// يُصدر رمزًا مقصورًا على التحقق من البريد الإلكتروني (`EmailVerifyScope`) بمهلة افتراضية
    /// ويُبطل أي رمز تفعيل بريد نشط سابق لنفس المستخدم.
    pub fn issue_email_verify(
        &mut self,
        user_id: u64,
        id: &str,
    ) -> Result<ScopedToken<EmailVerifyScope>, RecoveryError> {
        let now_unix = crate::modern_auth::current_unix_secs().ok_or(RecoveryError::InvalidTtl)?;
        self.issue_email_verify_at(user_id, id, now_unix, DEFAULT_RECOVERY_TOKEN_TTL_SECS)
    }

    /// يُصدر رمزًا مقصورًا على التحقق من البريد الإلكتروني بمهلة صلاحية صريحة (`ttl_secs`) عند `now_unix`.
    pub fn issue_email_verify_at(
        &mut self,
        user_id: u64,
        id: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<ScopedToken<EmailVerifyScope>, RecoveryError> {
        Self::issue_scoped_token_at(
            &mut self.used_tokens,
            &mut self.active_email_verifies,
            "ev",
            user_id,
            id,
            now_unix,
            ttl_secs,
        )
    }

    /// يُصدر رمزًا مقصورًا على إعادة تعيين كلمة المرور (`PasswordResetScope`) بمهلة افتراضية
    /// ويُبطل أي رمز إعادة تعيين نشط سابق لنفس المستخدم.
    pub fn issue_password_reset(
        &mut self,
        user_id: u64,
        id: &str,
    ) -> Result<ScopedToken<PasswordResetScope>, RecoveryError> {
        let now_unix = crate::modern_auth::current_unix_secs().ok_or(RecoveryError::InvalidTtl)?;
        self.issue_password_reset_at(user_id, id, now_unix, DEFAULT_RECOVERY_TOKEN_TTL_SECS)
    }

    /// يُصدر رمزًا مقصورًا على إعادة تعيين كلمة المرور بمهلة صلاحية صريحة (`ttl_secs`) عند `now_unix`.
    pub fn issue_password_reset_at(
        &mut self,
        user_id: u64,
        id: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<ScopedToken<PasswordResetScope>, RecoveryError> {
        Self::issue_scoped_token_at(
            &mut self.used_tokens,
            &mut self.active_password_resets,
            "pr",
            user_id,
            id,
            now_unix,
            ttl_secs,
        )
    }

    /// يستهلك رمز [`EmailVerifyScope`] النشط لمرة واحدة فقط ويعيد معرّف المستخدم الموثَّق.
    pub fn complete_email_verify(
        &mut self,
        token: ScopedToken<EmailVerifyScope>,
    ) -> Result<u64, RecoveryError> {
        let now_unix =
            crate::modern_auth::current_unix_secs().ok_or(RecoveryError::TokenRevokedOrUnknown)?;
        self.complete_email_verify_at(token, now_unix)
    }

    /// يستهلك رمز [`EmailVerifyScope`] النشط عند اللحظة `now_unix` مع رفض الرموز المنتهية صلاحيتها.
    pub fn complete_email_verify_at(
        &mut self,
        token: ScopedToken<EmailVerifyScope>,
        now_unix: u64,
    ) -> Result<u64, RecoveryError> {
        let token_digest = Self::digest_token(token.token_id());
        let user_key = token.user_id.to_be_bytes();

        let active_staged = self.active_email_verifies.stage(now_unix);
        let effective_now = active_staged.effective_now();
        let used_staged = self.used_tokens.stage(effective_now);
        let used_deadline = used_staged
            .try_deadline(DEFAULT_USED_TOKEN_TTL_SECS)
            .map_err(|_| RecoveryError::InvalidTtl)?;
        let Some(active_digest) = active_staged.get_live(&user_key) else {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        };
        if !bool::from(active_digest.ct_eq(&token_digest)) {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        }
        if used_staged.contains_live(token_digest.as_slice()) {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }

        used_staged
            .commit_insert_deadline(token_digest.as_slice(), Zeroizing::new(()), used_deadline)
            .map_err(|_| RecoveryError::CapacityExceeded)?;
        let _ = active_staged.commit_remove(&user_key);

        Ok(token.user_id)
    }

    /// يستهلك رمز [`PasswordResetScope`] النشط لمرة واحدة فقط ويرفع `session_version`
    /// لإبطال جميع الجلسات النشطة ورموز التحديث فور تغيير كلمة المرور.
    pub fn complete_password_reset(
        &mut self,
        token: ScopedToken<PasswordResetScope>,
    ) -> Result<u64, RecoveryError> {
        let now_unix =
            crate::modern_auth::current_unix_secs().ok_or(RecoveryError::TokenRevokedOrUnknown)?;
        self.complete_password_reset_at(token, now_unix)
    }

    /// يستهلك رمز [`PasswordResetScope`] النشط عند اللحظة `now_unix` مع رفض الرموز المنتهية صلاحيتها.
    pub fn complete_password_reset_at(
        &mut self,
        token: ScopedToken<PasswordResetScope>,
        now_unix: u64,
    ) -> Result<u64, RecoveryError> {
        let token_digest = Self::digest_token(token.token_id());
        let user_key = token.user_id.to_be_bytes();

        let active_staged = self.active_password_resets.stage(now_unix);
        let effective_now = active_staged.effective_now();
        let used_staged = self.used_tokens.stage(effective_now);
        let used_deadline = used_staged
            .try_deadline(DEFAULT_USED_TOKEN_TTL_SECS)
            .map_err(|_| RecoveryError::InvalidTtl)?;
        let Some(active_digest) = active_staged.get_live(&user_key) else {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        };
        if !bool::from(active_digest.ct_eq(&token_digest)) {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        }
        if used_staged.contains_live(token_digest.as_slice()) {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }

        let session_store_full = self.session_versions.len() >= self.session_versions.max_entries();
        let session_entry = self.session_versions.entry(&user_key);
        let new_version = match &session_entry {
            TtlEntry::Occupied(occ) => occ
                .get()
                .checked_add(1)
                .ok_or(RecoveryError::SessionVersionExhausted)?,
            TtlEntry::Vacant(_) => {
                if session_store_full {
                    return Err(RecoveryError::CapacityExceeded);
                }
                2u64
            }
        };

        used_staged
            .commit_insert_deadline(token_digest.as_slice(), Zeroizing::new(()), used_deadline)
            .map_err(|_| RecoveryError::CapacityExceeded)?;
        let _ = active_staged.commit_remove(&user_key);

        match session_entry {
            TtlEntry::Occupied(mut occ) => **occ.get_mut() = new_version,
            TtlEntry::Vacant(vac) => {
                vac.insert_permanent(Zeroizing::new(new_version))
                    .map_err(|_| RecoveryError::CapacityExceeded)?;
            }
        }

        Ok(new_version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_service_and_all_internal_stores_implement_zeroize_on_drop() {
        rl_test_utils::assert_zeroize_on_drop::<RecoveryService>();
        rl_test_utils::assert_zeroize_on_drop::<
            MonotonicKeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,
        >();
        rl_test_utils::assert_zeroize_on_drop::<
            MonotonicKeyedTtlStore<RecoveryEmailVerifyDomain, CtDigest32>,
        >();
        rl_test_utils::assert_zeroize_on_drop::<
            MonotonicKeyedTtlStore<RecoveryPasswordResetDomain, CtDigest32>,
        >();
        rl_test_utils::assert_zeroize_on_drop::<
            MonotonicKeyedTtlStore<RecoverySessionVersionDomain, Zeroizing<u64>>,
        >();
    }

    #[test]
    fn recovery_service_enforces_capacity_and_ttl_expiry() {
        let mut recovery = RecoveryService::try_with_capacity(2).unwrap();

        let ev1 = recovery
            .issue_email_verify_at(1, "ev-1", 1_000, 60)
            .unwrap();
        let ev2 = recovery
            .issue_email_verify_at(2, "ev-2", 1_000, 120)
            .unwrap();
        assert_eq!(recovery.active_email_verifies_len(), 2);

        // Third distinct user exceeds active_email_verifies capacity (max = 2).
        assert_eq!(
            recovery
                .issue_email_verify_at(3, "ev-3", 1_030, 60)
                .unwrap_err(),
            RecoveryError::CapacityExceeded
        );

        // At t = 1_060, ev1 is expired and rejected on completion.
        assert_eq!(
            recovery.complete_email_verify_at(ev1, 1_060),
            Err(RecoveryError::TokenRevokedOrUnknown)
        );

        // Pruning expired ev1 frees a slot for user 3.
        let ev3 = recovery
            .issue_email_verify_at(3, "ev-3", 1_060, 60)
            .unwrap();
        assert_eq!(recovery.active_email_verifies_len(), 2);
        assert_eq!(recovery.complete_email_verify_at(ev2, 1_100), Ok(2));
        assert_eq!(recovery.complete_email_verify_at(ev3, 1_100), Ok(3));
        assert_eq!(recovery.used_tokens_len(), 2);

        // Password reset capacity and session_versions capacity enforcement.
        let pr1 = recovery
            .issue_password_reset_at(10, "pr-1", 2_000, 60)
            .unwrap();
        let pr2 = recovery
            .issue_password_reset_at(20, "pr-2", 2_000, 120)
            .unwrap();
        assert_eq!(
            recovery
                .issue_password_reset_at(30, "pr-3", 2_010, 60)
                .unwrap_err(),
            RecoveryError::CapacityExceeded
        );
        // Completing pr1 fails closed while used_tokens is still full (2 entries from t=1_100).
        assert_eq!(
            recovery.complete_password_reset_at(pr1, 2_010),
            Err(RecoveryError::CapacityExceeded)
        );

        // After used_tokens TTL expires, prune_expired frees them and password reset succeeds.
        let after_used_ttl = 1_100 + DEFAULT_USED_TOKEN_TTL_SECS;
        assert!(recovery.prune_expired(after_used_ttl) >= 2);
        assert_eq!(recovery.used_tokens_len(), 0);

        let pr_fresh_1 = recovery
            .issue_password_reset_at(10, "pr-fresh-1", after_used_ttl, 60)
            .unwrap();
        let pr_fresh_2 = recovery
            .issue_password_reset_at(20, "pr-fresh-2", after_used_ttl, 60)
            .unwrap();
        assert_eq!(
            recovery.complete_password_reset_at(pr_fresh_1, after_used_ttl + 10),
            Ok(2)
        );
        assert_eq!(
            recovery.complete_password_reset_at(pr_fresh_2, after_used_ttl + 10),
            Ok(2)
        );
        assert_eq!(recovery.session_versions_len(), 2);
        // Old expired pr2 is rejected.
        assert_eq!(
            recovery.complete_password_reset_at(pr2, after_used_ttl + 10),
            Err(RecoveryError::TokenRevokedOrUnknown)
        );
    }

    #[test]
    fn complete_password_reset_rejects_u64_max_session_version_atomically() {
        let mut recovery = RecoveryService::try_with_capacity(4).unwrap();
        let user_id = 42u64;
        let pr = recovery
            .issue_password_reset_at(user_id, "pr-max-ver", 1_000, 120)
            .unwrap();
        recovery
            .session_versions
            .insert_permanent(&user_id.to_be_bytes(), Zeroizing::new(u64::MAX))
            .unwrap();

        assert_eq!(recovery.used_tokens_len(), 0);
        assert_eq!(recovery.active_password_resets_len(), 1);
        assert_eq!(
            recovery.complete_password_reset_at(pr, 1_050),
            Err(RecoveryError::SessionVersionExhausted)
        );
        assert_eq!(recovery.session_version(user_id), u64::MAX);
        assert_eq!(recovery.used_tokens_len(), 0);
        assert_eq!(recovery.active_password_resets_len(), 1);
        assert_eq!(recovery.active_password_resets_watermark(), Some(1_000));
        assert_eq!(recovery.used_tokens_watermark(), None);
    }
}
