//! دفاعات المصادقة الحديثة، استرداد الحسابات، والهوية المؤسسية (الدرسان 6.1ب و 6.1ج).
//!
//! تجمع هذه الوحدة خمس بدائيات دفاعية حتمية تحت `#![forbid(unsafe_code)]`
//! وبلا أي `unwrap()` أو `panic!` على المدخلات غير الموثوقة:
//!
//! 1. **[`ScopedToken<S>`] و [`RecoveryService`]**: فصل نطاق رموز الاسترداد وقت الترجمة
//!    عبر سمة مغلقة (`Sealed`) لمنع خلط غرض الرمز (`Token Purpose Confusion`)،
//!    مع استهلاك أحادي للرمز ورفع `session_version` لإبطال كل الجلسات النشطة فورًا.
//! 2. **[`WebAuthnVerifier`]**: التحقق الصارم من الأصل (`origin`)، وتجزئة `rpIdHash`
//!    بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`)، واستهلاك التحدّي لمرة واحدة،
//!    وفحص أعلام `UP`/`UV`، وربط ملكية المفتاح بالحساب، وكشف الاستنساخ عبر `signCount`
//!    مع دعم مفاتيح Passkeys المتزامنة (`0 -> 0`).
//! 3. **[`TotpReplayGuard`]**: منع إعادة استخدام رمز `TOTP` داخل نفس نافذة الـ 30 ثانية
//!    أو أي نافذة أقدم لكل مستخدم.
//! 4. **[`RememberMeStore`]**: نمط `selector:validator` بتخزين تجزئة `SHA-256` فقط
//!    ومقارنة ثابتة الزمن (`subtle::ConstantTimeEq`)، وتدوير فوري عند النجاح، وإبطال
//!    كافة جلسات «تذكّرني» للمستخدم عند كشف السرقة (`Theft Detection`).
//! 5. **[`OAuthMixUpGuard`]**: تطبيق `RFC 9207` عبر التحقق الحرفي الصارم من معرّف المصدِر
//!    (`iss`) في استجابة `OAuth` مقابل المصدِر المتوقَّع المحفوظ في الجلسة.
//!
//! # منع خلط غرض الرموز وقت الترجمة (`compile_fail`)
//!
//! ```
//! use level_06_web_security::modern_auth::RecoveryService;
//!
//! let mut recovery = RecoveryService::new();
//! let reset_token = recovery.issue_password_reset(7, "tok-1").unwrap();
//! let new_ver = recovery.complete_password_reset(reset_token).unwrap();
//! assert_eq!(new_ver, 2);
//! ```
//!
//! محاولة تمرير رمز تفعيل البريد إلى دالة إعادة تعيين كلمة المرور تفشل وقت الترجمة:
//!
//! ```compile_fail,E0308
//! use level_06_web_security::modern_auth::RecoveryService;
//!
//! let mut recovery = RecoveryService::new();
//! let email_token = recovery.issue_email_verify(7, "ev-1").unwrap();
//! // ❌ لا يُترجم: الدالة تقبل ScopedToken<PasswordResetScope> فقط
//! let _ = recovery.complete_password_reset(email_token);
//! ```
//!
//! ومحاولة اختراع نطاق رمز خارجي تفشل أيضًا بسبب السمة المغلقة (`Sealed`):
//!
//! ```compile_fail,E0277
//! use level_06_web_security::modern_auth::TokenScope;
//!
//! struct ForgedScope;
//! // ❌ لا يُترجم: السمة TokenScope تتطلب السمة الخاصة Sealed
//! impl TokenScope for ForgedScope {}
//! ```

pub mod oauth_mixup;
pub mod recovery;
pub mod remember_me;
pub mod totp;
pub mod webauthn;

use std::borrow::Borrow;
use std::fmt;
use std::hash::{Hash, Hasher};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// مفتاح خريطة سرّي (`HashMap` key) يُصفَّر تلقائيًا عند التحرير (`ZeroizeOnDrop`)
/// ويُحجَب في `Debug` مع دعم البحث المستعار بـ `&str` عبر `Borrow<str>`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub(crate) struct SecretMapKey(String);

impl SecretMapKey {
    pub(crate) fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Hash for SecretMapKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

impl Borrow<str> for SecretMapKey {
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretMapKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

pub use oauth_mixup::{OAuthMixUpError, OAuthMixUpGuard};
pub use recovery::{
    EmailVerifyScope, PasswordResetScope, RecoveryError, RecoveryService, ScopedToken, TokenScope,
};
pub use remember_me::{RememberMeError, RememberMeStore};
pub use secret_primitives::{CtDigest32, SecretString};
pub use totp::{TotpError, TotpReplayGuard};
pub use webauthn::{
    AssertionInput, FLAG_UP, FLAG_UV, StoredPasskey, WebAuthnError, WebAuthnVerifier,
    compute_rp_id_hash,
};

/// أخطاء المصادقة الحديثة المجمَّعة من أخطاء الوحدات الفرعية عبر `#[from]`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ModernAuthError {
    #[error(transparent)]
    Recovery(#[from] RecoveryError),
    #[error(transparent)]
    WebAuthn(#[from] WebAuthnError),
    #[error(transparent)]
    Totp(#[from] TotpError),
    #[error(transparent)]
    RememberMe(#[from] RememberMeError),
    #[error(transparent)]
    OAuthMixUp(#[from] OAuthMixUpError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn secret_map_key_implements_zeroize_on_drop_redacts_debug_and_borrows_str() {
        rl_test_utils::assert_zeroize_on_drop::<SecretMapKey>();

        let key = SecretMapKey::new("super-secret-map-key-123");
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "[REDACTED]");
        assert!(!dbg.contains("super-secret-map-key-123"));

        let mut map = HashMap::new();
        map.insert(key, 42u32);
        assert_eq!(map.get("super-secret-map-key-123"), Some(&42));
        assert_eq!(map.remove("super-secret-map-key-123"), Some(42));
    }
}
