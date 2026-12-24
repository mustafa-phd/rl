//! مخزن جلسات «تذكّرني» بنمط `selector:validator` وتدوير فوري وكشف سرقة ([`RememberMeStore`]).

use secret_primitives::{CtDigest32, SecretString};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use ttl_store::keyed::{KeyedTtlStore, RememberMeSelectorDomain};
use ttl_store::{OverflowPolicy, TtlEntry};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// السقف الافتراضي لعدد سجلات جلسات «تذكّرني» النشطة في الذاكرة.
pub const DEFAULT_MAX_REMEMBER_ME_RECORDS: usize = 10_000;

/// المهلة الافتراضية لصلاحية جلسة «تذكّرني» بالثواني (`30` يومًا).
pub const DEFAULT_REMEMBER_ME_TTL_SECS: u64 = 30 * 24 * 60 * 60;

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
    /// امتلاء سعة مخزن جلسات «تذكّرني» (فشل مغلق).
    #[error("remember-me store capacity exceeded")]
    CapacityExceeded,
    /// تطابق `selector` مع فشل `validator`: يُشتبه في سرقة الكوكي وتم إبطال كل جلسات المستخدم.
    #[error("remember-me token theft detected for user {user_id}; all sessions revoked")]
    TheftDetected { user_id: u64 },
    /// مهلة الصلاحية (`ttl_secs`) صفرية غير صالحة (فشل مغلق).
    #[error("remember-me TTL must be greater than zero")]
    InvalidTtl,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    #[error("OS CSPRNG unavailable while initializing remember-me store")]
    RngUnavailable,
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

/// مخزن جلسات «تذكّرني» (`Remember-Me`) بنمط `selector:validator` ومخزن محدود السعة وواعٍ بالـ `TTL`.
///
/// - يُخزَّن `selector` كبصمة `HMAC-SHA256` مفصولة بالنطاق داخل [`KeyedTtlStore`] دون حفظ النص الخام.
/// - يُخزَّن `validator` كتجزئة `SHA-256` فقط داخل [`CtDigest32`].
/// - تُقارن التجزئة بزمن ثابت عبر [`subtle::ConstantTimeEq`].
/// - يرفض تكرار `selector`، ويفرض قائمة سماح `cookie-octet` وفق RFC 6265 §4.1.1 (باستثناء `:`)، ويرفض التدوير الذاتي.
/// - عند النجاح يُدوَّر `validator` فورًا.
/// - عند تطابق `selector` مع خطأ `validator` يُكتشَف اختراق السلسلة فتُبطَل **جميع**
///   جلسات «تذكّرني» لهذا المستخدم فورًا.
#[derive(ZeroizeOnDrop)]
pub struct RememberMeStore {
    records: KeyedTtlStore<RememberMeSelectorDomain, RememberMeRecord>,
}

impl fmt::Debug for RememberMeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberMeStore")
            .field("records", &self.records)
            .finish()
    }
}

impl RememberMeStore {
    /// ينشئ مخزنًا فارغًا بالسعة الافتراضية دون `panic!`.
    pub fn try_new() -> Result<Self, RememberMeError> {
        Self::try_with_capacity(DEFAULT_MAX_REMEMBER_ME_RECORDS)
    }

    /// ينشئ مخزنًا فارغًا بسقف سعة صريح (فشل مغلق عند الامتلاء) دون `panic!`.
    pub fn try_with_capacity(max_records: usize) -> Result<Self, RememberMeError> {
        Ok(Self {
            records: KeyedTtlStore::try_new(max_records, OverflowPolicy::RejectOnFull)
                .map_err(|_| RememberMeError::RngUnavailable)?,
        })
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

    /// يُصدر كوكي `selector:validator` داخل [`SecretString`] بمهلة الصلاحية الافتراضية ويخزّن تجزئة `SHA-256(validator)` فقط،
    /// مع رفض `selector` المكرّر وفرض قائمة سماح `cookie-octet` وفق RFC 6265 §4.1.1 (باستثناء `:`).
    pub fn issue(
        &mut self,
        user_id: u64,
        selector: &str,
        validator: &str,
    ) -> Result<SecretString, RememberMeError> {
        self.issue_at(
            user_id,
            selector,
            validator,
            0,
            DEFAULT_REMEMBER_ME_TTL_SECS,
        )
    }

    /// يُصدر كوكي `selector:validator` داخل [`SecretString`] بمهلة صلاحية صريحة (`ttl_secs`) عند اللحظة `now_unix`.
    pub fn issue_at(
        &mut self,
        user_id: u64,
        selector: &str,
        validator: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<SecretString, RememberMeError> {
        if ttl_secs == 0 {
            return Err(RememberMeError::InvalidTtl);
        }
        if !Self::is_valid_cookie_component(selector) || !Self::is_valid_cookie_component(validator)
        {
            return Err(RememberMeError::MalformedCookie);
        }
        match self.records.entry_live(selector, now_unix) {
            TtlEntry::Occupied(_) => Err(RememberMeError::DuplicateSelector),
            TtlEntry::Vacant(vac) => {
                let validator_hash = Self::hash_validator(validator);
                let cookie = SecretString::new(format!("{selector}:{validator}"));
                vac.insert(
                    RememberMeRecord {
                        user_id,
                        validator_hash,
                    },
                    now_unix.saturating_add(ttl_secs),
                )
                .map_err(|_| RememberMeError::CapacityExceeded)?;
                Ok(cookie)
            }
        }
    }

    /// يتحقق من كوكي `selector:validator`، ويرفض التدوير الذاتي، ويدوّره عند النجاح داخل [`SecretString`]،
    /// ويُبطل كل جلسات المستخدم عند كشف السرقة.
    pub fn verify_and_rotate(
        &mut self,
        cookie: &str,
        new_validator: &str,
    ) -> Result<(u64, SecretString), RememberMeError> {
        self.verify_and_rotate_at(cookie, new_validator, 0)
    }

    /// يتحقق من كوكي `selector:validator` عند اللحظة `now_unix` مع رفض السجلات المنتهية صلاحيتها
    /// وإعادة الكوكي المدوَّر داخل [`SecretString`].
    pub fn verify_and_rotate_at(
        &mut self,
        cookie: &str,
        new_validator: &str,
        now_unix: u64,
    ) -> Result<(u64, SecretString), RememberMeError> {
        let (selector, provided_validator) = Self::parse_cookie(cookie)?;
        if !Self::is_valid_cookie_component(new_validator) {
            return Err(RememberMeError::MalformedCookie);
        }

        let provided_hash = Self::hash_validator(provided_validator);
        match self.records.entry_live(selector, now_unix) {
            TtlEntry::Vacant(_) => Err(RememberMeError::UnknownSelector),
            TtlEntry::Occupied(mut occ) => {
                let user_id = occ.get().user_id;
                let is_match = bool::from(provided_hash.ct_eq(&occ.get().validator_hash));
                if !is_match {
                    // كشف السرقة: إبطال كل جلسات Remember-Me لهذا المستخدم فورًا
                    self.revoke_all_for_user(user_id);
                    return Err(RememberMeError::TheftDetected { user_id });
                }

                let new_hash = Self::hash_validator(new_validator);
                if bool::from(new_hash.ct_eq(&occ.get().validator_hash)) {
                    return Err(RememberMeError::ValidatorReused);
                }
                // تدوير validator فورًا لمنع إعادة استخدام الكوكي القديم
                occ.get_mut().validator_hash = new_hash;
                Ok((
                    user_id,
                    SecretString::new(format!("{selector}:{new_validator}")),
                ))
            }
        }
    }

    /// يُبطل كافة جلسات «تذكّرني» النشطة لمستخدم معيّن.
    pub fn revoke_all_for_user(&mut self, user_id: u64) {
        self.records.retain(|record| record.user_id != user_id);
    }

    /// يعيد عدد جلسات «تذكّرني» المخزّنة للمستخدم (بغض النظر عن الساعة).
    pub fn active_sessions_for_user(&self, user_id: u64) -> usize {
        self.records
            .values()
            .filter(|record| record.user_id == user_id)
            .count()
    }

    /// يعيد عدد جلسات «تذكّرني» الحية للمستخدم عند اللحظة `now_unix`.
    pub fn active_sessions_for_user_at(&self, user_id: u64, now_unix: u64) -> usize {
        self.records
            .values_live(now_unix)
            .filter(|record| record.user_id == user_id)
            .count()
    }

    /// يقلّم السجلات المنتهية صلاحيتها عند اللحظة `now_unix` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.records.prune_expired(now_unix)
    }

    /// يعيد العدد الإجمالي للسجلات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remember_me_record_implements_zeroize_on_drop() {
        rl_test_utils::assert_zeroize_on_drop::<RememberMeRecord>();
    }

    #[test]
    fn remember_me_issuers_return_redacted_zeroize_on_drop_secret_string() {
        rl_test_utils::assert_zeroize_on_drop::<SecretString>();
        let mut store = RememberMeStore::try_new().unwrap();

        let issued = store.issue(42, "sel-redaction-1", "val-secret-1").unwrap();
        assert_eq!(format!("{issued:?}"), "SecretString([REDACTED])");
        assert!(!format!("{issued:?}").contains("val-secret-1"));

        let (uid, rotated) = store
            .verify_and_rotate(issued.as_str(), "val-secret-2")
            .unwrap();
        assert_eq!(uid, 42);
        assert_eq!(format!("{rotated:?}"), "SecretString([REDACTED])");
        assert!(!format!("{rotated:?}").contains("val-secret-2"));

        let issued_at = store
            .issue_at(99, "sel-redaction-2", "val-secret-3", 1_000, 600)
            .unwrap();
        assert_eq!(format!("{issued_at:?}"), "SecretString([REDACTED])");

        let (uid_at, rotated_at) = store
            .verify_and_rotate_at(issued_at.as_str(), "val-secret-4", 1_200)
            .unwrap();
        assert_eq!(uid_at, 99);
        assert_eq!(format!("{rotated_at:?}"), "SecretString([REDACTED])");
    }
}
