//! رموز الاسترداد المفصولة بالنطاق (`ScopedToken<S>`) وخدمة [`RecoveryService`].

use secret_primitives::{CtDigest32, SecretString};
use sha2::{Digest, Sha256};
use std::fmt;
use std::marker::PhantomData;
use subtle::ConstantTimeEq;
use thiserror::Error;
use ttl_store::OverflowPolicy;
use ttl_store::keyed::{
    KeyedTtlStore, RecoveryEmailVerifyDomain, RecoveryPasswordResetDomain,
    RecoverySessionVersionDomain, RecoveryUsedTokenDomain,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// السقف الافتراضي لعدد السجلات في كل مخزن داخلي لخدمة [`RecoveryService`].
pub const DEFAULT_MAX_RECOVERY_ENTRIES: usize = 10_000;

/// المهلة الافتراضية لصلاحية رمز التفعيل أو إعادة تعيين كلمة المرور بالثواني (`15` دقيقة).
pub const DEFAULT_RECOVERY_TOKEN_TTL_SECS: u64 = 15 * 60;

/// المهلة الافتراضية للاحتفاظ ببصمات الرموز المستهلَكة لمنع إعادة التشغيل بالثواني (`24` ساعة).
pub const DEFAULT_USED_TOKEN_TTL_SECS: u64 = 24 * 60 * 60;

/// أخطاء خدمة استرداد الحسابات والرموز المفصولة بالنطاق.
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
#[derive(Zeroize, ZeroizeOnDrop)]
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
/// عند إعادة تعيين كلمة المرور — مع سقوف سعة صريحة وانتهاء `TTL` وتصفير كامل (`ZeroizeOnDrop`)
/// عبر [`KeyedTtlStore`] في جميع الخرائط الأربع الداخلية.
pub struct RecoveryService {
    used_tokens: KeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,
    active_email_verifies: KeyedTtlStore<RecoveryEmailVerifyDomain, CtDigest32>,
    active_password_resets: KeyedTtlStore<RecoveryPasswordResetDomain, CtDigest32>,
    session_versions: KeyedTtlStore<RecoverySessionVersionDomain, Zeroizing<u64>>,
}

impl Default for RecoveryService {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_RECOVERY_ENTRIES)
    }
}

impl ZeroizeOnDrop for RecoveryService {}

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
    /// ينشئ خدمة استرداد فارغة بالسعة الافتراضية (`DEFAULT_MAX_RECOVERY_ENTRIES`).
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ خدمة استرداد فارغة بسقف سعة صريح لكل مخزن داخلي (فشل مغلق عند الامتلاء).
    pub fn with_capacity(max_entries: usize) -> Self {
        Self::try_with_capacity(max_entries)
            .expect("OS CSPRNG must be available to initialize RecoveryService")
    }

    /// ينشئ خدمة استرداد فارغة بسقف سعة صريح دون `panic!` عند تعذّر مولّد العشوائية.
    pub fn try_with_capacity(max_entries: usize) -> Result<Self, getrandom::Error> {
        Ok(Self {
            used_tokens: KeyedTtlStore::try_new(max_entries, OverflowPolicy::RejectOnFull)?,
            active_email_verifies: KeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )?,
            active_password_resets: KeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )?,
            session_versions: KeyedTtlStore::try_new(max_entries, OverflowPolicy::RejectOnFull)?,
        })
    }

    fn digest_token(token_id: &str) -> CtDigest32 {
        CtDigest32::new(Sha256::digest(token_id.as_bytes()).into())
    }

    /// يعيد إصدار الجلسة الحالي للمستخدم (الافتراضي `1`).
    pub fn session_version(&self, user_id: u64) -> u64 {
        let user_key = user_id.to_be_bytes();
        self.session_versions
            .get_parts(&[&user_key])
            .map_or(1, |version| **version)
    }

    /// يقلّم السجلات المنتهية صلاحيتها عند اللحظة `now_unix` عبر مخازن الرموز النشطة والمستهلَكة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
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

    /// يُصدر رمزًا مقصورًا على التحقق من البريد الإلكتروني (`EmailVerifyScope`) بمهلة افتراضية
    /// ويُبطل أي رمز تفعيل بريد نشط سابق لنفس المستخدم.
    pub fn issue_email_verify(
        &mut self,
        user_id: u64,
        id: &str,
    ) -> Result<ScopedToken<EmailVerifyScope>, RecoveryError> {
        self.issue_email_verify_at(user_id, id, 0, DEFAULT_RECOVERY_TOKEN_TTL_SECS)
    }

    /// يُصدر رمزًا مقصورًا على التحقق من البريد الإلكتروني بمهلة صلاحية صريحة (`ttl_secs`) عند `now_unix`.
    pub fn issue_email_verify_at(
        &mut self,
        user_id: u64,
        id: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<ScopedToken<EmailVerifyScope>, RecoveryError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(RecoveryError::EmptyTokenOrParameter);
        }
        let token_id = SecretString::new(format!("ev:{user_id}:{trimmed}"));
        let token_digest = Self::digest_token(token_id.as_str());
        let user_key = user_id.to_be_bytes();

        self.used_tokens.prune_expired(now_unix);
        self.active_email_verifies.prune_expired(now_unix);

        if self
            .used_tokens
            .contains_live_parts(&[token_digest.as_slice()], now_unix)
        {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }

        let prev_active = self
            .active_email_verifies
            .get_live_parts(&[&user_key], now_unix)
            .cloned();
        if let Some(ref active_digest) = prev_active
            && bool::from(active_digest.ct_eq(&token_digest))
        {
            return Err(RecoveryError::DuplicateRecoveryToken);
        }
        if let Some(prev) = prev_active {
            let used_exp = now_unix.saturating_add(DEFAULT_USED_TOKEN_TTL_SECS.max(ttl_secs));
            self.used_tokens
                .insert_parts(&[prev.as_slice()], Zeroizing::new(()), used_exp, now_unix)
                .map_err(|_| RecoveryError::CapacityExceeded)?;
        }

        self.active_email_verifies
            .insert_parts(
                &[&user_key],
                token_digest,
                now_unix.saturating_add(ttl_secs),
                now_unix,
            )
            .map_err(|_| RecoveryError::CapacityExceeded)?;

        Ok(ScopedToken {
            user_id,
            token_id,
            _scope: PhantomData,
        })
    }

    /// يُصدر رمزًا مقصورًا على إعادة تعيين كلمة المرور (`PasswordResetScope`) بمهلة افتراضية
    /// ويُبطل أي رمز إعادة تعيين نشط سابق لنفس المستخدم.
    pub fn issue_password_reset(
        &mut self,
        user_id: u64,
        id: &str,
    ) -> Result<ScopedToken<PasswordResetScope>, RecoveryError> {
        self.issue_password_reset_at(user_id, id, 0, DEFAULT_RECOVERY_TOKEN_TTL_SECS)
    }

    /// يُصدر رمزًا مقصورًا على إعادة تعيين كلمة المرور بمهلة صلاحية صريحة (`ttl_secs`) عند `now_unix`.
    pub fn issue_password_reset_at(
        &mut self,
        user_id: u64,
        id: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<ScopedToken<PasswordResetScope>, RecoveryError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(RecoveryError::EmptyTokenOrParameter);
        }
        let token_id = SecretString::new(format!("pr:{user_id}:{trimmed}"));
        let token_digest = Self::digest_token(token_id.as_str());
        let user_key = user_id.to_be_bytes();

        self.used_tokens.prune_expired(now_unix);
        self.active_password_resets.prune_expired(now_unix);

        if self
            .used_tokens
            .contains_live_parts(&[token_digest.as_slice()], now_unix)
        {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }

        let prev_active = self
            .active_password_resets
            .get_live_parts(&[&user_key], now_unix)
            .cloned();
        if let Some(ref active_digest) = prev_active
            && bool::from(active_digest.ct_eq(&token_digest))
        {
            return Err(RecoveryError::DuplicateRecoveryToken);
        }
        if let Some(prev) = prev_active {
            let used_exp = now_unix.saturating_add(DEFAULT_USED_TOKEN_TTL_SECS.max(ttl_secs));
            self.used_tokens
                .insert_parts(&[prev.as_slice()], Zeroizing::new(()), used_exp, now_unix)
                .map_err(|_| RecoveryError::CapacityExceeded)?;
        }

        self.active_password_resets
            .insert_parts(
                &[&user_key],
                token_digest,
                now_unix.saturating_add(ttl_secs),
                now_unix,
            )
            .map_err(|_| RecoveryError::CapacityExceeded)?;

        Ok(ScopedToken {
            user_id,
            token_id,
            _scope: PhantomData,
        })
    }

    /// يستهلك رمز [`EmailVerifyScope`] النشط لمرة واحدة فقط ويعيد معرّف المستخدم الموثَّق.
    pub fn complete_email_verify(
        &mut self,
        token: ScopedToken<EmailVerifyScope>,
    ) -> Result<u64, RecoveryError> {
        self.complete_email_verify_at(token, 0)
    }

    /// يستهلك رمز [`EmailVerifyScope`] النشط عند اللحظة `now_unix` مع رفض الرموز المنتهية صلاحيتها.
    pub fn complete_email_verify_at(
        &mut self,
        token: ScopedToken<EmailVerifyScope>,
        now_unix: u64,
    ) -> Result<u64, RecoveryError> {
        let token_digest = Self::digest_token(token.token_id());
        let user_key = token.user_id.to_be_bytes();

        let is_active = self
            .active_email_verifies
            .get_live_parts(&[&user_key], now_unix)
            .is_some_and(|active_digest| bool::from(active_digest.ct_eq(&token_digest)));
        if !is_active {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        }

        self.used_tokens.prune_expired(now_unix);
        if self
            .used_tokens
            .contains_live_parts(&[token_digest.as_slice()], now_unix)
        {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }

        self.used_tokens
            .insert_parts(
                &[token_digest.as_slice()],
                Zeroizing::new(()),
                now_unix.saturating_add(DEFAULT_USED_TOKEN_TTL_SECS),
                now_unix,
            )
            .map_err(|_| RecoveryError::CapacityExceeded)?;
        self.active_email_verifies.remove_parts(&[&user_key]);

        Ok(token.user_id)
    }

    /// يستهلك رمز [`PasswordResetScope`] النشط لمرة واحدة فقط ويرفع `session_version`
    /// لإبطال جميع الجلسات النشطة ورموز التحديث فور تغيير كلمة المرور.
    pub fn complete_password_reset(
        &mut self,
        token: ScopedToken<PasswordResetScope>,
    ) -> Result<u64, RecoveryError> {
        self.complete_password_reset_at(token, 0)
    }

    /// يستهلك رمز [`PasswordResetScope`] النشط عند اللحظة `now_unix` مع رفض الرموز المنتهية صلاحيتها.
    pub fn complete_password_reset_at(
        &mut self,
        token: ScopedToken<PasswordResetScope>,
        now_unix: u64,
    ) -> Result<u64, RecoveryError> {
        let token_digest = Self::digest_token(token.token_id());
        let user_key = token.user_id.to_be_bytes();

        let is_active = self
            .active_password_resets
            .get_live_parts(&[&user_key], now_unix)
            .is_some_and(|active_digest| bool::from(active_digest.ct_eq(&token_digest)));
        if !is_active {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        }

        self.used_tokens.prune_expired(now_unix);
        if self
            .used_tokens
            .contains_live_parts(&[token_digest.as_slice()], now_unix)
        {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }

        let has_existing_version = self.session_versions.contains_parts(&[&user_key]);
        if !has_existing_version
            && self.session_versions.len() >= self.session_versions.max_entries()
        {
            return Err(RecoveryError::CapacityExceeded);
        }

        self.used_tokens
            .insert_parts(
                &[token_digest.as_slice()],
                Zeroizing::new(()),
                now_unix.saturating_add(DEFAULT_USED_TOKEN_TTL_SECS),
                now_unix,
            )
            .map_err(|_| RecoveryError::CapacityExceeded)?;
        self.active_password_resets.remove_parts(&[&user_key]);

        let new_version = if let Some(version) = self.session_versions.get_mut_parts(&[&user_key]) {
            **version = version.saturating_add(1);
            **version
        } else {
            let bumped = 2u64;
            self.session_versions
                .insert_permanent_parts(&[&user_key], Zeroizing::new(bumped))
                .map_err(|_| RecoveryError::CapacityExceeded)?;
            bumped
        };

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
            KeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,
        >();
        rl_test_utils::assert_zeroize_on_drop::<KeyedTtlStore<RecoveryEmailVerifyDomain, CtDigest32>>(
        );
        rl_test_utils::assert_zeroize_on_drop::<
            KeyedTtlStore<RecoveryPasswordResetDomain, CtDigest32>,
        >();
        rl_test_utils::assert_zeroize_on_drop::<
            KeyedTtlStore<RecoverySessionVersionDomain, Zeroizing<u64>>,
        >();
    }

    #[test]
    fn recovery_service_enforces_capacity_and_ttl_expiry() {
        let mut recovery = RecoveryService::with_capacity(2);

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
}
