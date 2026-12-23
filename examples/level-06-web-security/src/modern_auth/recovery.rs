//! رموز الاسترداد المفصولة بالنطاق (`ScopedToken<S>`) وخدمة [`RecoveryService`].

use secret_primitives::{CtDigest32, SecretString};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::marker::PhantomData;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// أخطاء خدمة استرداد الحسابات والرموز المفصولة بالنطاق.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RecoveryError {
    /// معرّف الرمز أو المعامل فارغ أو غير صالح.
    #[error("token or parameter must not be empty")]
    EmptyTokenOrParameter,
    /// تم استهلاك رمز الاسترداد أو التفعيل مسبقًا (منع إعادة الاستخدام).
    #[error("scoped token has already been consumed")]
    TokenAlreadyConsumed,
    /// رمز الاسترداد أو التفعيل غير نشط في هذه الخدمة (تم إبطاله برمز أحدث أو صادر من نسخة أخرى).
    #[error("scoped token is revoked, superseded, or unknown to this service")]
    TokenRevokedOrUnknown,
    /// محاولة إصدار رمز استرداد أو تفعيل بمعرّف نشط مسبقًا.
    #[error("recovery token id is already active")]
    DuplicateRecoveryToken,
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
/// عند إعادة تعيين كلمة المرور.
#[derive(Default)]
pub struct RecoveryService {
    used_tokens: HashSet<CtDigest32>,
    active_email_verifies: HashMap<u64, CtDigest32>,
    active_password_resets: HashMap<u64, CtDigest32>,
    session_versions: HashMap<u64, u64>,
}

impl Drop for RecoveryService {
    fn drop(&mut self) {
        self.used_tokens.clear();
        self.active_email_verifies.clear();
        self.active_password_resets.clear();
    }
}

impl ZeroizeOnDrop for RecoveryService {}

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

    fn digest_token(token_id: &str) -> CtDigest32 {
        CtDigest32::new(Sha256::digest(token_id.as_bytes()).into())
    }

    /// يعيد إصدار الجلسة الحالي للمستخدم (الافتراضي `1`).
    pub fn session_version(&self, user_id: u64) -> u64 {
        self.session_versions.get(&user_id).copied().unwrap_or(1)
    }

    /// يُصدر رمزًا مقصورًا على التحقق من البريد الإلكتروني (`EmailVerifyScope`)
    /// ويُبطل أي رمز تفعيل بريد نشط سابق لنفس المستخدم.
    pub fn issue_email_verify(
        &mut self,
        user_id: u64,
        id: &str,
    ) -> Result<ScopedToken<EmailVerifyScope>, RecoveryError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(RecoveryError::EmptyTokenOrParameter);
        }
        let token_id = SecretString::new(format!("ev:{user_id}:{trimmed}"));
        let token_digest = Self::digest_token(token_id.as_str());
        if self.used_tokens.contains(&token_digest) {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }
        if self
            .active_email_verifies
            .get(&user_id)
            .is_some_and(|active_digest| bool::from(active_digest.ct_eq(&token_digest)))
        {
            return Err(RecoveryError::DuplicateRecoveryToken);
        }
        if let Some(prev) = self.active_email_verifies.insert(user_id, token_digest) {
            self.used_tokens.insert(prev);
        }
        Ok(ScopedToken {
            user_id,
            token_id,
            _scope: PhantomData,
        })
    }

    /// يُصدر رمزًا مقصورًا على إعادة تعيين كلمة المرور (`PasswordResetScope`)
    /// ويُبطل أي رمز إعادة تعيين نشط سابق لنفس المستخدم.
    pub fn issue_password_reset(
        &mut self,
        user_id: u64,
        id: &str,
    ) -> Result<ScopedToken<PasswordResetScope>, RecoveryError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(RecoveryError::EmptyTokenOrParameter);
        }
        let token_id = SecretString::new(format!("pr:{user_id}:{trimmed}"));
        let token_digest = Self::digest_token(token_id.as_str());
        if self.used_tokens.contains(&token_digest) {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }
        if self
            .active_password_resets
            .get(&user_id)
            .is_some_and(|active_digest| bool::from(active_digest.ct_eq(&token_digest)))
        {
            return Err(RecoveryError::DuplicateRecoveryToken);
        }
        if let Some(prev) = self.active_password_resets.insert(user_id, token_digest) {
            self.used_tokens.insert(prev);
        }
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
        let token_digest = Self::digest_token(token.token_id());
        let is_active = self
            .active_email_verifies
            .get(&token.user_id)
            .is_some_and(|active_digest| bool::from(active_digest.ct_eq(&token_digest)));
        if !is_active {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        }
        self.active_email_verifies.remove(&token.user_id);
        if !self.used_tokens.insert(token_digest) {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }
        Ok(token.user_id)
    }

    /// يستهلك رمز [`PasswordResetScope`] النشط لمرة واحدة فقط ويرفع `session_version`
    /// لإبطال جميع الجلسات النشطة ورموز التحديث فور تغيير كلمة المرور.
    pub fn complete_password_reset(
        &mut self,
        token: ScopedToken<PasswordResetScope>,
    ) -> Result<u64, RecoveryError> {
        let token_digest = Self::digest_token(token.token_id());
        let is_active = self
            .active_password_resets
            .get(&token.user_id)
            .is_some_and(|active_digest| bool::from(active_digest.ct_eq(&token_digest)));
        if !is_active {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        }
        self.active_password_resets.remove(&token.user_id);
        if !self.used_tokens.insert(token_digest) {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }
        let version = self.session_versions.entry(token.user_id).or_insert(1);
        *version = version.saturating_add(1);
        Ok(*version)
    }
}
