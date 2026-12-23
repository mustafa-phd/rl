//! مخزن جلسات «تذكّرني» بنمط `selector:validator` وتدوير فوري وكشف سرقة ([`RememberMeStore`]).

use secret_primitives::CtDigest32;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// أخطاء مخزن جلسات «تذكّرني» (`Remember-Me`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RememberMeError {
    /// صيغة كوكي «تذكّرني» غير صالحة (المتوقَّع `selector:validator` غير فارغين وضمن بايتات `cookie-octet` وفق RFC 6265 §4.1.1 باستثناء `:`).
    #[error("malformed remember-me cookie format")]
    MalformedCookie,
    /// محاولة إصدار معرّف `selector` مستخدم مسبقًا في مخزن جلسات «تذكّرني».
    #[error("remember-me selector is already registered")]
    DuplicateSelector,
    /// معرّف `selector` غير موجود في مخزن جلسات «تذكّرني».
    #[error("unknown remember-me selector")]
    UnknownSelector,
    /// محاولة تدوير كوكي «تذكّرني» بنفس `validator` الحالي (رفض التدوير الذاتي).
    #[error("remember-me rotation must use a fresh validator distinct from the current one")]
    ValidatorReused,
    /// تطابق `selector` مع فشل `validator`: يُشتبه في سرقة الكوكي وتم إبطال كل جلسات المستخدم.
    #[error("remember-me token theft detected for user {user_id}; all sessions revoked")]
    TheftDetected { user_id: u64 },
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct RememberMeRecord {
    #[zeroize(skip)]
    user_id: u64,
    validator_hash: CtDigest32,
}

impl fmt::Debug for RememberMeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberMeRecord")
            .field("user_id", &self.user_id)
            .field("validator_hash", &self.validator_hash)
            .finish()
    }
}

/// مخزن جلسات «تذكّرني» (`Remember-Me`) بنمط `selector:validator`.
///
/// - يُخزَّن `validator` كتجزئة `SHA-256` فقط داخل [`CtDigest32`].
/// - تُقارن التجزئة بزمن ثابت عبر [`subtle::ConstantTimeEq`].
/// - يرفض تكرار `selector`، ويفرض قائمة سماح `cookie-octet` وفق RFC 6265 §4.1.1 (باستثناء `:`)، ويرفض التدوير الذاتي.
/// - عند النجاح يُدوَّر `validator` فورًا.
/// - عند تطابق `selector` مع خطأ `validator` يُكتشَف اختراق السلسلة فتُبطَل **جميع**
///   جلسات «تذكّرني» لهذا المستخدم فورًا.
#[derive(Default)]
pub struct RememberMeStore {
    records: HashMap<String, RememberMeRecord>,
}

impl Drop for RememberMeStore {
    fn drop(&mut self) {
        for (mut selector, _record) in self.records.drain() {
            selector.zeroize();
        }
    }
}

impl ZeroizeOnDrop for RememberMeStore {}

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

    fn hash_validator(validator: &str) -> CtDigest32 {
        CtDigest32::new(Sha256::digest(validator.as_bytes()).into())
    }

    fn is_valid_cookie_component(part: &str) -> bool {
        // RFC 6265 §4.1.1 `cookie-octet` minus `:` (0x3A, used as selector:validator delimiter):
        // %x21 / %x23-2B / %x2D-39 / %x3C-5B / %x5D-7E
        !part.is_empty()
            && part
                .bytes()
                .all(|b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E))
    }

    fn parse_cookie(cookie: &str) -> Result<(&str, &str), RememberMeError> {
        let (selector, validator) = cookie
            .split_once(':')
            .ok_or(RememberMeError::MalformedCookie)?;
        if !Self::is_valid_cookie_component(selector) || !Self::is_valid_cookie_component(validator)
        {
            return Err(RememberMeError::MalformedCookie);
        }
        Ok((selector, validator))
    }

    /// يُصدر كوكي `selector:validator` ويخزّن تجزئة `SHA-256(validator)` فقط،
    /// مع رفض `selector` المكرّر وفرض قائمة سماح `cookie-octet` وفق RFC 6265 §4.1.1 (باستثناء `:`).
    pub fn issue(
        &mut self,
        user_id: u64,
        selector: impl Into<String>,
        validator: &str,
    ) -> Result<String, RememberMeError> {
        let selector = selector.into();
        if !Self::is_valid_cookie_component(&selector)
            || !Self::is_valid_cookie_component(validator)
        {
            return Err(RememberMeError::MalformedCookie);
        }
        if self.records.contains_key(&selector) {
            return Err(RememberMeError::DuplicateSelector);
        }
        let validator_hash = Self::hash_validator(validator);
        self.records.insert(
            selector.clone(),
            RememberMeRecord {
                user_id,
                validator_hash,
            },
        );
        Ok(format!("{selector}:{validator}"))
    }

    /// يتحقق من كوكي `selector:validator`، ويرفض التدوير الذاتي، ويدوّره عند النجاح،
    /// ويُبطل كل جلسات المستخدم عند كشف السرقة.
    pub fn verify_and_rotate(
        &mut self,
        cookie: &str,
        new_validator: &str,
    ) -> Result<(u64, String), RememberMeError> {
        let (selector, provided_validator) = Self::parse_cookie(cookie)?;
        if !Self::is_valid_cookie_component(new_validator) {
            return Err(RememberMeError::MalformedCookie);
        }

        let (user_id, matches) = {
            let record = self
                .records
                .get(selector)
                .ok_or(RememberMeError::UnknownSelector)?;
            let provided_hash = Self::hash_validator(provided_validator);
            let is_match = bool::from(provided_hash.ct_eq(&record.validator_hash));
            (record.user_id, is_match)
        };

        if !matches {
            // كشف السرقة: إبطال كل جلسات Remember-Me لهذا المستخدم فورًا
            self.revoke_all_for_user(user_id);
            return Err(RememberMeError::TheftDetected { user_id });
        }

        let new_hash = Self::hash_validator(new_validator);
        if let Some(record) = self.records.get_mut(selector) {
            if bool::from(new_hash.ct_eq(&record.validator_hash)) {
                return Err(RememberMeError::ValidatorReused);
            }
            // تدوير validator فورًا لمنع إعادة استخدام الكوكي القديم
            record.validator_hash = new_hash;
        }
        Ok((user_id, format!("{selector}:{new_validator}")))
    }

    /// يُبطل كافة جلسات «تذكّرني» النشطة لمستخدم معيّن.
    pub fn revoke_all_for_user(&mut self, user_id: u64) {
        self.records.retain(|_, record| record.user_id != user_id);
    }

    /// يعيد عدد جلسات «تذكّرني» النشطة للمستخدم.
    pub fn active_sessions_for_user(&self, user_id: u64) -> usize {
        self.records
            .values()
            .filter(|record| record.user_id == user_id)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remember_me_record_implements_zeroize_on_drop() {
        rl_test_utils::assert_zeroize_on_drop::<RememberMeRecord>();
    }
}
