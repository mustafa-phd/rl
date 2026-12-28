//! مخزن جلسات «تذكّرني» بنمط `selector:validator` وتدوير فوري وكشف سرقة ([`RememberMeStore`]).

use crate::key_domains::RememberMeSelectorDomain;
use secret_primitives::{CtDigest32, SecretString};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use ttl_store::keyed::{BlindedKey, KeyedTtlStore};
use ttl_store::{FutureDeadline, OverflowPolicy, TtlEntry};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// السقف الافتراضي لعدد سجلات جلسات «تذكّرني» النشطة في الذاكرة.
pub const DEFAULT_MAX_REMEMBER_ME_RECORDS: usize = 10_000;

/// المهلة الافتراضية لصلاحية جلسة «تذكّرني» بالثواني (`30` يومًا).
pub const DEFAULT_REMEMBER_ME_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// أخطاء مخزن جلسات «تذكّرني» (`Remember-Me`).
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RememberMeError {
    /// صيغة ملف تعريف ارتباط «تذكّرني» غير صالحة (المتوقَّع `selector:validator` غير فارغين وضمن بايتات `cookie-octet` وفق RFC 6265 §4.1.1 باستثناء `:`).
    #[error("malformed remember-me cookie format")]
    MalformedCookie,
    /// محاولة إصدار معرّف `selector` مستخدم مسبقًا في مخزن جلسات «تذكّرني».
    #[error("remember-me selector is already registered")]
    DuplicateSelector,
    /// معرّف `selector` غير موجود في مخزن جلسات «تذكّرني».
    #[error("unknown remember-me selector")]
    UnknownSelector,
    /// محاولة تدوير ملف تعريف ارتباط «تذكّرني» بنفس `validator` الحالي (رفض التدوير الذاتي).
    #[error("remember-me rotation must use a fresh validator distinct from the current one")]
    ValidatorReused,
    /// امتلاء سعة مخزن جلسات «تذكّرني» (فشل مغلق).
    #[error("remember-me store capacity exceeded")]
    CapacityExceeded,
    /// تطابق `selector` مع فشل `validator`: يُشتبه في سرقة ملف تعريف الارتباط وتم إبطال كل جلسات المستخدم.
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
pub struct RememberMeStore {
    records: KeyedTtlStore<RememberMeSelectorDomain, RememberMeRecord>,
    user_sessions: HashMap<u64, HashSet<BlindedKey<RememberMeSelectorDomain>>>,
}

impl Drop for RememberMeStore {
    fn drop(&mut self) {
        // Dropping every `BlindedKey` in `user_sessions` triggers `BlindedKey`'s `ZeroizeOnDrop`,
        // and `records.clear()` scrubs every stored `BlindedKey` and `RememberMeRecord`
        // (`validator_hash`) before `KeyedTtlStore::drop` zeroizes its HMAC key.
        self.user_sessions.clear();
        self.records.clear();
    }
}

impl ZeroizeOnDrop for RememberMeStore {}

impl fmt::Debug for RememberMeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberMeStore")
            .field("records", &self.records)
            .field("indexed_users", &self.user_sessions.len())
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
            user_sessions: HashMap::new(),
        })
    }

    fn remove_from_user_index(
        user_sessions: &mut HashMap<u64, HashSet<BlindedKey<RememberMeSelectorDomain>>>,
        user_id: u64,
        key: &BlindedKey<RememberMeSelectorDomain>,
    ) {
        if let Some(keys) = user_sessions.get_mut(&user_id) {
            keys.remove(key);
            if keys.is_empty() {
                user_sessions.remove(&user_id);
            }
        }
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

    /// يُصدر ملف تعريف ارتباط `selector:validator` داخل [`SecretString`] بمهلة الصلاحية الافتراضية ويخزّن تجزئة `SHA-256(validator)` فقط،
    /// مع رفض `selector` المكرّر وفرض قائمة سماح `cookie-octet` وفق RFC 6265 §4.1.1 (باستثناء `:`).
    pub fn issue(
        &mut self,
        user_id: u64,
        selector: &str,
        validator: &str,
    ) -> Result<SecretString, RememberMeError> {
        let now_unix =
            crate::modern_auth::current_unix_secs().ok_or(RememberMeError::InvalidTtl)?;
        self.issue_at(
            user_id,
            selector,
            validator,
            now_unix,
            DEFAULT_REMEMBER_ME_TTL_SECS,
        )
    }

    /// يُصدر ملف تعريف ارتباط `selector:validator` داخل [`SecretString`] بمهلة صلاحية صريحة (`ttl_secs`) عند اللحظة `now_unix`.
    pub fn issue_at(
        &mut self,
        user_id: u64,
        selector: &str,
        validator: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<SecretString, RememberMeError> {
        let deadline =
            FutureDeadline::after(now_unix, ttl_secs).ok_or(RememberMeError::InvalidTtl)?;
        if !Self::is_valid_cookie_component(selector) || !Self::is_valid_cookie_component(validator)
        {
            return Err(RememberMeError::MalformedCookie);
        }
        self.prune_expired(now_unix);
        let blinded = self.records.blinder().blind(selector);
        let expires_at_unix = deadline.as_unix();
        match self.records.entry(&blinded) {
            TtlEntry::Occupied(mut occ) => {
                if occ.expires_at_unix().is_some_and(|exp| exp <= now_unix) {
                    let old_user_id = occ.get().user_id;
                    let validator_hash = Self::hash_validator(validator);
                    *occ.get_mut() = RememberMeRecord {
                        user_id,
                        validator_hash,
                    };
                    occ.update_expiry(Some(expires_at_unix));
                    let cookie = SecretString::new(format!("{selector}:{validator}"));
                    if old_user_id != user_id {
                        Self::remove_from_user_index(
                            &mut self.user_sessions,
                            old_user_id,
                            &blinded,
                        );
                        self.user_sessions
                            .entry(user_id)
                            .or_default()
                            .insert(blinded);
                    }
                    Ok(cookie)
                } else {
                    Err(RememberMeError::DuplicateSelector)
                }
            }
            TtlEntry::Vacant(vac) => {
                let validator_hash = Self::hash_validator(validator);
                vac.insert(
                    RememberMeRecord {
                        user_id,
                        validator_hash,
                    },
                    expires_at_unix,
                )
                .map_err(|_| RememberMeError::CapacityExceeded)?;
                let cookie = SecretString::new(format!("{selector}:{validator}"));
                self.user_sessions
                    .entry(user_id)
                    .or_default()
                    .insert(blinded);
                Ok(cookie)
            }
        }
    }

    /// يتحقق من ملف تعريف ارتباط `selector:validator`، ويرفض التدوير الذاتي، ويدوّره عند النجاح داخل [`SecretString`]،
    /// ويُبطل كل جلسات المستخدم عند كشف السرقة.
    pub fn verify_and_rotate(
        &mut self,
        cookie: &str,
        new_validator: &str,
    ) -> Result<(u64, SecretString), RememberMeError> {
        let now_unix =
            crate::modern_auth::current_unix_secs().ok_or(RememberMeError::UnknownSelector)?;
        self.verify_and_rotate_at(cookie, new_validator, now_unix)
    }

    /// يتحقق من ملف تعريف ارتباط `selector:validator` عند اللحظة `now_unix` مع رفض السجلات المنتهية صلاحيتها
    /// وإعادة ملف تعريف الارتباط المدوَّر داخل [`SecretString`].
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
        self.prune_expired(now_unix);
        let blinded = self.records.blinder().blind(selector);
        match self.records.occupied_entry(&blinded) {
            None => Err(RememberMeError::UnknownSelector),
            Some(mut occ) => {
                if occ.expires_at_unix().is_some_and(|exp| exp <= now_unix) {
                    let expired = occ.remove();
                    Self::remove_from_user_index(
                        &mut self.user_sessions,
                        expired.user_id,
                        &blinded,
                    );
                    return Err(RememberMeError::UnknownSelector);
                }

                let user_id = occ.get().user_id;
                let is_match = bool::from(provided_hash.ct_eq(&occ.get().validator_hash));
                if !is_match {
                    // كشف السرقة: إبطال كل جلسات Remember-Me لهذا المستخدم فورًا بزمن O(k_user)
                    self.revoke_all_for_user(user_id);
                    return Err(RememberMeError::TheftDetected { user_id });
                }

                let new_hash = Self::hash_validator(new_validator);
                if bool::from(new_hash.ct_eq(&occ.get().validator_hash)) {
                    return Err(RememberMeError::ValidatorReused);
                }
                // تدوير validator فورًا لمنع إعادة استخدام ملف تعريف الارتباط القديم
                occ.get_mut().validator_hash = new_hash;
                Ok((
                    user_id,
                    SecretString::new(format!("{selector}:{new_validator}")),
                ))
            }
        }
    }

    /// يُبطل كافة جلسات «تذكّرني» النشطة لمستخدم معيّن بزمن `O(k_user)` (مستقل عن إجمالي حجم المخزن `N`).
    pub fn revoke_all_for_user(&mut self, user_id: u64) {
        if let Some(keys) = self.user_sessions.remove(&user_id) {
            for key in &keys {
                let _ = self.records.remove(key);
            }
        }
    }

    /// يعيد عدد جلسات «تذكّرني» المخزّنة للمستخدم بزمن `O(1)` (بغض النظر عن الساعة).
    pub fn active_sessions_for_user(&self, user_id: u64) -> usize {
        self.user_sessions.get(&user_id).map_or(0, HashSet::len)
    }

    /// يعيد عدد جلسات «تذكّرني» الحية للمستخدم عند اللحظة `now_unix` بزمن `O(k_user)`.
    pub fn active_sessions_for_user_at(&self, user_id: u64, now_unix: u64) -> usize {
        self.user_sessions.get(&user_id).map_or(0, |keys| {
            keys.iter()
                .filter(|key| self.records.contains_live(*key, now_unix))
                .count()
        })
    }

    /// يقلّم السجلات المنتهية صلاحيتها عند اللحظة `now_unix` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let user_sessions = &mut self.user_sessions;
        self.records.prune_expired_with(now_unix, |key, record| {
            Self::remove_from_user_index(user_sessions, record.user_id, key);
        })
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

    #[test]
    fn user_index_stays_exact_across_expiry_prune_duplicate_rotation_and_theft() {
        let mut store = RememberMeStore::try_with_capacity(8).unwrap();

        // Issue 2 sessions for user 1 (different TTLs) and 1 for user 2.
        let u1_short = store.issue_at(1, "u1-short", "v1a", 1_000, 100).unwrap();
        let u1_long = store.issue_at(1, "u1-long", "v1b", 1_000, 500).unwrap();
        let u2_sess = store.issue_at(2, "u2-sess", "v2a", 1_000, 500).unwrap();

        assert_eq!(store.len(), 3);
        assert_eq!(store.active_sessions_for_user(1), 2);
        assert_eq!(store.active_sessions_for_user(2), 1);
        assert_eq!(store.active_sessions_for_user(999), 0);

        // Duplicate selector must not corrupt the user index.
        assert_eq!(
            store.issue_at(1, "u1-short", "v-dup", 1_050, 100).err(),
            Some(RememberMeError::DuplicateSelector)
        );
        assert_eq!(store.active_sessions_for_user(1), 2);

        // Rotation preserves user index count.
        let (uid, rotated) = store
            .verify_and_rotate_at(u1_long.as_str(), "v1b-rot", 1_050)
            .unwrap();
        assert_eq!(uid, 1);
        assert_eq!(store.active_sessions_for_user(1), 2);
        assert_eq!(store.active_sessions_for_user_at(1, 1_050), 2);

        // At t=1_100, u1-short is expired (not yet pruned):
        // active_sessions_for_user_at reports 1 while stored count is still 2.
        assert_eq!(store.active_sessions_for_user(1), 2);
        assert_eq!(store.active_sessions_for_user_at(1, 1_100), 1);

        // Pruning at t=1_100 removes u1-short from both records and user_sessions.
        assert_eq!(store.prune_expired(1_100), 1);
        assert_eq!(store.len(), 2);
        assert_eq!(store.active_sessions_for_user(1), 1);
        assert_eq!(store.active_sessions_for_user_at(1, 1_100), 1);

        // Expired selector can now be re-issued to a different user cleanly.
        let _u3_reused = store.issue_at(3, "u1-short", "v3a", 1_100, 400).unwrap();
        assert_eq!(store.active_sessions_for_user(1), 1);
        assert_eq!(store.active_sessions_for_user(3), 1);
        assert_eq!(store.len(), 3);

        // Lazy expiry during verify_and_rotate_at reconciles user_sessions.
        let _u4_exp = store.issue_at(4, "u4-exp", "v4a", 1_100, 50).unwrap();
        assert_eq!(store.active_sessions_for_user(4), 1);
        assert_eq!(
            store.verify_and_rotate_at("u4-exp:v4a", "v4b", 1_150).err(),
            Some(RememberMeError::UnknownSelector)
        );
        assert_eq!(store.active_sessions_for_user(4), 0);
        assert!(!store.user_sessions.contains_key(&4));

        // Theft detection on user 1 (reusing pre-rotation cookie u1_long) revokes all of user 1
        // without affecting users 2 and 3.
        assert_eq!(
            store
                .verify_and_rotate_at(u1_long.as_str(), "v-evil", 1_200)
                .err(),
            Some(RememberMeError::TheftDetected { user_id: 1 })
        );
        assert_eq!(store.active_sessions_for_user(1), 0);
        assert!(!store.user_sessions.contains_key(&1));
        assert_eq!(store.active_sessions_for_user(2), 1);
        assert_eq!(store.active_sessions_for_user(3), 1);
        assert!(
            store
                .verify_and_rotate_at(u2_sess.as_str(), "v2b", 1_200)
                .is_ok()
        );
        // Rotated cookie for user 1 is also revoked.
        assert_eq!(
            store
                .verify_and_rotate_at(rotated.as_str(), "v1b-next", 1_200)
                .err(),
            Some(RememberMeError::UnknownSelector)
        );
        // Original expired u1_short cookie is now owned by user 3, so wrong validator triggers theft for user 3.
        assert_eq!(
            store
                .verify_and_rotate_at(u1_short.as_str(), "v3-evil", 1_200)
                .err(),
            Some(RememberMeError::TheftDetected { user_id: 3 })
        );
        assert_eq!(store.active_sessions_for_user(3), 0);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn revoke_all_for_user_removes_only_target_user_at_large_n() {
        let mut store = RememberMeStore::try_with_capacity(2_100).unwrap();
        for i in 0..2_000u64 {
            let sel = format!("bg-{i}");
            store
                .issue_at(i + 100, &sel, "val-bg", 1_000, 3_600)
                .unwrap();
        }
        for j in 0..5u64 {
            let sel = format!("target-{j}");
            store
                .issue_at(42, &sel, "val-target", 1_000, 3_600)
                .unwrap();
        }
        assert_eq!(store.len(), 2_005);
        assert_eq!(store.active_sessions_for_user(42), 5);
        assert_eq!(store.active_sessions_for_user_at(42, 1_500), 5);

        store.revoke_all_for_user(42);
        assert_eq!(store.len(), 2_000);
        assert_eq!(store.active_sessions_for_user(42), 0);
        assert_eq!(store.active_sessions_for_user_at(42, 1_500), 0);
        assert!(!store.user_sessions.contains_key(&42));
        assert_eq!(store.active_sessions_for_user(100), 1);
        assert_eq!(store.active_sessions_for_user(2_099), 1);
    }
}
