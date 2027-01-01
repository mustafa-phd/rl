//! الدرس 5.3ب: معمارية مفاتيح API الإنتاجية — بادئة مميّزة (`sk_live_<key_id>_<secret>`)،
//! تخزين بصمة `HMAC-SHA256` بمفتاح فلفل (`Pepper`) داخل [`KeyedTtlStore`] محدود السعة
//! وبمفاتيح مُعمّاة (`BlindedKey`) دون حفظ السرّ الخام أبدًا،
//! التحقق بزمن ثابت (`subtle::ConstantTimeEq`)، صلاحيات بأقل امتياز (`Scopes`) بصفر تخصيص
//! عند الرفض، انتهاء الصلاحية وتقليم `O(k log n)` والإلغاء، وتدوير المفاتيح بلا توقف عبر نافذة المفتاحين النشطين.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

pub use secret_primitives::CtDigest32;
use secret_primitives::SecretString;
use subtle::ConstantTimeEq;
pub use token_primitives::ApiKeyPepper;
#[cfg(test)]
use token_primitives::base64url_encode;
use token_primitives::{
    base64url_decoded_len_validated, base64url_encode_into, compute_hs256_mac_pae,
    constant_time_dummy_digest_eq,
};
use ttl_store::{
    AtomicMonotonicWatermark, OverflowPolicy, PendingAtomicWatermarkGuard as WatermarkGuard,
    TtlEntry, keyed::KeyedTtlStore,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::key_domains::ApiKeyDomain;

/// الحد الأدنى لإنتروبيا الجزء السري من مفتاح API (32 بايت = 256 بت).
pub const MIN_API_KEY_SECRET_BYTES: usize = 32;

/// الطول الثابت بالبايتات لترميز `Base64url` غير المبطَّن لسرّ طوله 32 بايت (`ceil(32 * 4 / 3) = 43`).
const API_KEY_SECRET_B64_LEN: usize = 43;

/// السقف الافتراضي لعدد مفاتيح API النشطة المخزّنة في [`ApiKeyStore`].
pub const DEFAULT_MAX_API_KEYS: usize = 10_000;

mod types;
use types::is_valid_key_id;
pub use types::{ApiKeyError, ApiKeyId, ApiKeyScope, ApiKeyStatus, IssuedApiKey, OwnerId};

/// يحسب بصمة `HMAC-SHA256` لمفتاح API بالتدفق المباشر فوق `PAE([env_prefix, key_id, secret])` دون أي تخصيص كومة.
pub fn compute_api_key_mac(
    pepper: &ApiKeyPepper,
    env_prefix: &str,
    key_id: &str,
    secret: &str,
) -> CtDigest32 {
    compute_hs256_mac_pae(
        pepper,
        &[env_prefix.as_bytes(), key_id.as_bytes(), secret.as_bytes()],
    )
}

/// الأجزاء المفكّكة لمفتاح API قادم في الطلب: `<env_prefix>_<key_id>_<secret>`.
///
/// الحقول الداخلية خاصة لمنع تزوير [`ParsedApiKey`] دون المرور ببوابة التحقق [`ParsedApiKey::parse`]:
///
/// ```compile_fail,E0451
/// use level_05_web_db::api_keys::{EnvPrefix, ParsedApiKey};
///
/// // ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع بناء ParsedApiKey مباشرة خارج ParsedApiKey::parse
/// let _forged = ParsedApiKey {
///     env_prefix: EnvPrefix::Live,
///     key_id: "k01",
///     secret: "short",
/// };
/// ```
pub struct ParsedApiKey<'a> {
    env_prefix: EnvPrefix,
    key_id: &'a str,
    secret: &'a str,
}

impl fmt::Debug for ParsedApiKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedApiKey")
            .field("env_prefix", &self.env_prefix)
            .field("key_id", &self.key_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl<'a> ParsedApiKey<'a> {
    /// يحلّل مفتاحًا بالصيغة `sk_live_<key_id>_<secret>` أو `sk_test_<key_id>_<secret>`.
    pub fn parse(raw: &'a str) -> Result<Self, ApiKeyError> {
        let (env_prefix, rest) = if let Some(r) = raw.strip_prefix("sk_live_") {
            (EnvPrefix::Live, r)
        } else if let Some(r) = raw.strip_prefix("sk_test_") {
            (EnvPrefix::Test, r)
        } else {
            return Err(ApiKeyError::MalformedFormat);
        };

        let (key_id, secret) = rest.split_once('_').ok_or(ApiKeyError::MalformedFormat)?;
        if !is_valid_key_id(key_id) {
            return Err(ApiKeyError::MalformedFormat);
        }

        let decoded_len =
            base64url_decoded_len_validated(secret).map_err(|_| ApiKeyError::MalformedFormat)?;
        if decoded_len < MIN_API_KEY_SECRET_BYTES {
            return Err(ApiKeyError::WeakSecret);
        }

        Ok(Self {
            env_prefix,
            key_id,
            secret,
        })
    }

    /// يعيد بادئة البيئة المحقَّقة ([`EnvPrefix`]).
    pub const fn env_prefix(&self) -> EnvPrefix {
        self.env_prefix
    }

    /// يعيد معرّف المفتاح العلني (`key_id`) باستعارة صفرية النسخ.
    pub const fn key_id(&self) -> &'a str {
        self.key_id
    }

    /// يعيد الجزء السري المستعار لحساب بصمة التحقق فقط.
    pub const fn secret(&self) -> &'a str {
        self.secret
    }
}

/// بادئة بيئة مفتاح API المعتمدة (`sk_live` أو `sk_test`) بنوع `Copy` بلا تخصيص كومة.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvPrefix {
    Live,
    Test,
}

impl EnvPrefix {
    /// يعيد التمثيل النصي الثابت للبادئة.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "sk_live",
            Self::Test => "sk_test",
        }
    }

    /// يحلّل بادئة البيئة النصية إلى [`EnvPrefix`] أو يعيد [`ApiKeyError::MalformedFormat`].
    pub fn parse(raw: &str) -> Result<Self, ApiKeyError> {
        match raw {
            "sk_live" => Ok(Self::Live),
            "sk_test" => Ok(Self::Test),
            _ => Err(ApiKeyError::MalformedFormat),
        }
    }
}

impl fmt::Debug for EnvPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for EnvPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// مرادف دلالي لبيئة مفتاح API ([`EnvPrefix`]) ببايت واحد على المكدس دون تخصيص كومة.
pub type ApiKeyEnv = EnvPrefix;

/// سجل مفتاح API المخزّن في قاعدة البيانات (بصمة `HMAC-SHA256` فقط — صفر نص خام!).
///
/// جميع الحقول خاصة لمنع تزوير السجل أو كشف/تعديل البصمة والحالة مباشرة من خارج [`ApiKeyStore`]:
///
/// ```compile_fail,E0451
/// use std::{collections::HashSet, sync::Arc};
/// use level_05_web_db::api_keys::{ApiKeyRecord, ApiKeyStatus, CtDigest32, EnvPrefix};
/// let _forged = ApiKeyRecord {
///     key_id: Arc::from("k01"), owner_id: Arc::from("admin"), env_prefix: EnvPrefix::Live,
///     digest: CtDigest32::from_writer(|out| out.fill(0)), scopes: Arc::new(HashSet::new()),
///     status: ApiKeyStatus::Active { expires_at_unix: None },
/// };
/// ```
/// ولا ينفّذ `Clone` لحماية الملكية الأحادية لبصمة [`CtDigest32`] الخاضعة لـ `ZeroizeOnDrop`:
/// ```compile_fail,E0599
/// use level_05_web_db::api_keys::ApiKeyRecord;
/// fn forbid_clone(record: ApiKeyRecord) { let _dup = record.clone(); }
/// ```
#[derive(Debug)]
pub struct ApiKeyRecord {
    key_id: Arc<str>,
    owner_id: Arc<str>,
    env_prefix: EnvPrefix,
    digest: CtDigest32,
    scopes: Arc<HashSet<ApiKeyScope>>,
    status: ApiKeyStatus,
}

impl ApiKeyRecord {
    /// يعيد معرّف المفتاح العلني (`key_id`).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// يعيد معرّف مالك المفتاح (`owner_id`).
    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }

    /// يعيد بادئة البيئة المرتبطة بالسجل.
    pub const fn env_prefix(&self) -> EnvPrefix {
        self.env_prefix
    }

    /// يعيد مجموعة النطاقات الممنوحة للسجل.
    pub fn scopes(&self) -> &HashSet<ApiKeyScope> {
        &self.scopes
    }

    /// يعيد حالة دورة الحياة المغلقة للسجل (`Active` أو `Revoked`).
    pub const fn status(&self) -> ApiKeyStatus {
        self.status
    }
}

impl Drop for ApiKeyRecord {
    fn drop(&mut self) {
        self.digest.zeroize();
    }
}

impl ZeroizeOnDrop for ApiKeyRecord {}

/// هوية العميل المستعارة بعد نجاح التحقق من مفتاح API دون نسخ في المسار الساخن.
///
/// الحقول الداخلية خاصة لمنع تزوير [`VerifiedApiKey`] خارج [`ApiKeyStore::verify`]:
///
/// ```compile_fail,E0451
/// use std::collections::HashSet;
/// use level_05_web_db::api_keys::VerifiedApiKey;
///
/// let scopes = HashSet::new();
/// // ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع تزوير VerifiedApiKey خارج ApiKeyStore::verify
/// let _forged = VerifiedApiKey {
///     key_id: "k01",
///     owner_id: "admin",
///     scopes: &scopes,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedApiKey<'a> {
    key_id: &'a str,
    owner_id: &'a str,
    scopes: &'a HashSet<ApiKeyScope>,
}

impl<'a> VerifiedApiKey<'a> {
    /// يعيد معرّف المفتاح الموثَّق (`key_id`) باستعارة صفرية النسخ.
    pub const fn key_id(&self) -> &'a str {
        self.key_id
    }

    /// يعيد معرّف مالك المفتاح الموثَّق (`owner_id`) باستعارة صفرية النسخ.
    pub const fn owner_id(&self) -> &'a str {
        self.owner_id
    }

    /// يعيد مجموعة النطاقات الممنوحة للمفتاح الموثَّق باستعارة صفرية النسخ.
    pub const fn scopes(&self) -> &'a HashSet<ApiKeyScope> {
        self.scopes
    }
}

/// مخزن مفاتيح API محدود السعة فوق [`KeyedTtlStore`] بمفاتيح مُعمّاة (`BlindedKey<ApiKeyDomain>`)،
/// يدعم البحث بـ `O(1)`، التحقق ثابت الزمن (`MAC-First`)، تقليم المنتهي بـ `O(k log n)`، وتدوير المفاتيح بلا توقف.
pub struct ApiKeyStore {
    pepper: ApiKeyPepper,
    records: KeyedTtlStore<ApiKeyDomain, ApiKeyRecord>,
    clock_watermark: AtomicMonotonicWatermark,
}

impl Drop for ApiKeyStore {
    fn drop(&mut self) {
        self.pepper.zeroize();
        self.records.clear();
    }
}

impl ZeroizeOnDrop for ApiKeyStore {}

impl fmt::Debug for ApiKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyStore")
            .field("pepper", &"[REDACTED]")
            .field("record_count", &self.records.len())
            .field("max_entries", &self.records.max_entries())
            .finish()
    }
}

impl ApiKeyStore {
    /// ينشئ مخزن مفاتيح API محميًا بمفتاح فلفل خادمي وسقف السعة الافتراضي ([`DEFAULT_MAX_API_KEYS`]) دون `panic!`.
    pub fn try_new(pepper: ApiKeyPepper) -> Result<Self, ApiKeyError> {
        Self::try_with_capacity(pepper, DEFAULT_MAX_API_KEYS)
    }

    /// ينشئ مخزن مفاتيح API محميًا بمفتاح فلفل خادمي وسقف سعة صريح تحت سياسة [`OverflowPolicy::RejectOnFull`].
    pub fn try_with_capacity(
        pepper: ApiKeyPepper,
        max_entries: usize,
    ) -> Result<Self, ApiKeyError> {
        let records = KeyedTtlStore::try_new(max_entries, OverflowPolicy::RejectOnFull)
            .map_err(|_| ApiKeyError::RngUnavailable)?;
        Ok(Self {
            pepper,
            records,
            clock_watermark: AtomicMonotonicWatermark::new(),
        })
    }

    /// يعيد عدد سجلات المفاتيح المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// يعيد السقف الأقصى لعدد المفاتيح المسموح بتخزينها.
    pub fn max_entries(&self) -> usize {
        self.records.max_entries()
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    #[inline]
    pub fn watermark(&self) -> Option<u64> {
        self.clock_watermark.current()
    }

    /// يقلّم جميع المفاتيح المنتهية صلاحيتها عند اللحظة `now_unix` بزمن `O(k log n)` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.clock_watermark
            .try_observe_with_horizon(now_unix, 1)
            .map_or(0, |effective_now| self.records.prune_expired(effective_now))
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_new_key(
        &mut self,
        env_prefix: EnvPrefix,
        key_id: &ApiKeyId,
        owner_id: Arc<str>,
        secret_entropy: &[u8; MIN_API_KEY_SECRET_BYTES],
        scopes: Arc<HashSet<ApiKeyScope>>,
        expires_at_unix: Option<u64>,
        now_unix: Option<u64>,
    ) -> Result<IssuedApiKey, ApiKeyError> {
        let staged = now_unix
            .map(|t| self.clock_watermark.try_stage_with_horizon(t, 1))
            .transpose()
            .map_err(|_| ApiKeyError::ClockOverflow)?;
        let eff_now = staged.as_ref().map(WatermarkGuard::effective_now);
        if let Some(now) = eff_now
            && expires_at_unix.is_some_and(|exp| exp <= now)
        {
            return Err(ApiKeyError::Expired);
        }
        let key_id_str = key_id.as_str();
        let is_dup = eff_now.map_or_else(
            || self.records.contains_key(key_id_str),
            |now| self.records.contains_live(key_id_str, now),
        );
        if is_dup {
            return Err(ApiKeyError::DuplicateKeyId);
        }
        let can_fit = self.records.contains_key(key_id_str)
            || (self.records.max_entries() > 0
                && (self.records.len() < self.records.max_entries()
                    || eff_now.is_some_and(|now| {
                        self.records
                            .earliest_live_expiry()
                            .is_some_and(|exp| exp <= now)
                    })));
        if !can_fit {
            return Err(ApiKeyError::CapacityExceeded);
        }
        let mut secret_b64_buf = Zeroizing::new([0u8; API_KEY_SECRET_B64_LEN]);
        let secret_b64 = base64url_encode_into(secret_entropy, secret_b64_buf.as_mut())
            .map_err(|_| ApiKeyError::MalformedFormat)?;
        let env_str = env_prefix.as_str();
        let digest = compute_api_key_mac(&self.pepper, env_str, key_id_str, secret_b64);
        let record = ApiKeyRecord {
            key_id: key_id.as_arc(),
            owner_id,
            env_prefix,
            digest,
            scopes,
            status: ApiKeyStatus::Active { expires_at_unix },
        };
        let entry = match eff_now {
            Some(now) => self.records.entry_live(key_id_str, now),
            None => self.records.entry(key_id_str),
        };
        match entry {
            TtlEntry::Occupied(_) => return Err(ApiKeyError::DuplicateKeyId),
            TtlEntry::Vacant(v) => match expires_at_unix {
                Some(exp) => v.insert(record, exp),
                None => v.insert_permanent(record),
            }
            .map_err(|_| ApiKeyError::CapacityExceeded)?,
        };
        if let Some(guard) = staged {
            guard.commit();
        }
        let mut raw_key =
            String::with_capacity(env_str.len() + key_id_str.len() + secret_b64.len() + 2);
        raw_key.push_str(env_str);
        raw_key.push('_');
        raw_key.push_str(key_id_str);
        raw_key.push('_');
        raw_key.push_str(secret_b64);
        Ok(IssuedApiKey::from_secret(SecretString::new(raw_key)))
    }

    /// يُصدر مفتاح API جديدًا من 32 بايت إنتروبيا (256-bit) بمدخلات محقَّقة الأنواع ويخزّن البصمة فقط.
    pub fn issue(
        &mut self,
        env_prefix: EnvPrefix,
        key_id: &ApiKeyId,
        owner_id: &OwnerId,
        secret_entropy: &[u8; MIN_API_KEY_SECRET_BYTES],
        scopes: &[ApiKeyScope],
        expires_at_unix: Option<u64>,
    ) -> Result<IssuedApiKey, ApiKeyError> {
        let scopes = Arc::new(scopes.iter().cloned().collect());
        self.insert_new_key(
            env_prefix,
            key_id,
            owner_id.as_arc(),
            secret_entropy,
            scopes,
            expires_at_unix,
            None,
        )
    }

    /// يُصدر مفتاح API جديدًا عند اللحظة `now_unix` مع تقليم السجلات المنتهية تلقائيًا وتحديث العلامة الرتيبة.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_at(
        &mut self,
        env_prefix: EnvPrefix,
        key_id: &ApiKeyId,
        owner_id: &OwnerId,
        secret_entropy: &[u8; MIN_API_KEY_SECRET_BYTES],
        scopes: &[ApiKeyScope],
        expires_at_unix: Option<u64>,
        now_unix: u64,
    ) -> Result<IssuedApiKey, ApiKeyError> {
        let scopes = Arc::new(scopes.iter().cloned().collect());
        self.insert_new_key(
            env_prefix,
            key_id,
            owner_id.as_arc(),
            secret_entropy,
            scopes,
            expires_at_unix,
            Some(now_unix),
        )
    }

    /// يتحقق من مفتاح API بنهج MAC-أولًا وبزمن ثابت (`subtle::ConstantTimeEq`)
    /// قبل أي فحص لحالة السجل (`status` / `scopes`) لمنع كواشف الحالة، وبصفر تخصيص كومة.
    pub fn verify(
        &self,
        raw_key: &str,
        required_scope: &str,
        now_unix: u64,
    ) -> Result<VerifiedApiKey<'_>, ApiKeyError> {
        let parsed = ParsedApiKey::parse(raw_key)?;
        let candidate = compute_api_key_mac(
            &self.pepper,
            parsed.env_prefix.as_str(),
            parsed.key_id,
            parsed.secret,
        );
        let Some(record) = self.records.get(parsed.key_id) else {
            let _ = constant_time_dummy_digest_eq(&candidate);
            return Err(ApiKeyError::InvalidKey);
        };
        if !bool::from(candidate.ct_eq(&record.digest)) || record.env_prefix != parsed.env_prefix {
            return Err(ApiKeyError::InvalidKey);
        }
        let staged = self.clock_watermark.stage(now_unix);
        let eff = staged.effective_now();
        match record.status {
            ApiKeyStatus::Revoked => return Err(ApiKeyError::Revoked),
            ApiKeyStatus::Active {
                expires_at_unix: Some(exp),
            } if eff >= exp => {
                return Err(ApiKeyError::Expired);
            }
            ApiKeyStatus::Active { .. } => {}
        }
        if !record.scopes.contains(required_scope) {
            return Err(ApiKeyError::MissingScope);
        }
        staged
            .try_commit_with_horizon(1)
            .map_err(|_| ApiKeyError::ClockOverflow)?;
        Ok(VerifiedApiKey {
            key_id: &record.key_id,
            owner_id: &record.owner_id,
            scopes: &record.scopes,
        })
    }

    /// يبدأ تدويرًا بلا توقف: يتحقق من صلاحية المفتاح القديم وتوفّر `new_key_id` قبل أي تعديل،
    /// ثم يُصدر المفتاح الجديد بصلاحية صريحة بمشاركة البيانات الوصفية عبر `Arc::clone` ويُبقي القديم نشطًا
    /// لنافذة سماح (`grace_window_secs`) مع تحديث كومة الانتهاء في [`KeyedTtlStore`].
    pub fn rotate_with_grace(
        &mut self,
        old_key_id: &str,
        new_key_id: &str,
        new_secret_entropy: &[u8; MIN_API_KEY_SECRET_BYTES],
        now_unix: u64,
        grace_window_secs: u64,
        new_expires_at_unix: Option<u64>,
    ) -> Result<IssuedApiKey, ApiKeyError> {
        let parsed_new_id = ApiKeyId::parse(new_key_id)?;
        let staged = self.clock_watermark.stage(now_unix);
        let candidate = staged.effective_now();
        let grace_exp = candidate
            .checked_add(grace_window_secs)
            .ok_or(ApiKeyError::ClockOverflow)?;
        if new_expires_at_unix.is_some_and(|exp| exp <= candidate) {
            return Err(ApiKeyError::Expired);
        }
        let (env_prefix, owner_id, scopes) = {
            let old = self
                .records
                .get(old_key_id)
                .ok_or(ApiKeyError::UnknownKeyId)?;
            match old.status {
                ApiKeyStatus::Revoked => return Err(ApiKeyError::Revoked),
                ApiKeyStatus::Active { expires_at_unix }
                    if expires_at_unix.is_some_and(|exp| candidate >= exp) =>
                {
                    return Err(ApiKeyError::Expired);
                }
                ApiKeyStatus::Active { .. } => {}
            }
            if self.records.contains_live(new_key_id, candidate) {
                return Err(ApiKeyError::DuplicateKeyId);
            }
            (
                old.env_prefix,
                Arc::clone(&old.owner_id),
                Arc::clone(&old.scopes),
            )
        };
        drop(staged);
        let issued = self.insert_new_key(
            env_prefix,
            &parsed_new_id,
            owner_id,
            new_secret_entropy,
            scopes,
            new_expires_at_unix,
            Some(candidate),
        )?;
        if let Some(mut occ) = self.records.occupied_entry(old_key_id)
            && let ApiKeyStatus::Active { expires_at_unix } = &mut occ.get_mut().status
        {
            let next = Some(expires_at_unix.map_or(grace_exp, |prev| prev.min(grace_exp)));
            *expires_at_unix = next;
            occ.update_expiry(next);
        }
        Ok(issued)
    }

    /// يُبطِل مفتاحًا فورًا عند الاشتباه بتسريبه ويحوّله إلى شاهد قبر دائم (`update_expiry(None)`)
    /// حتى لا يزيله `prune_expired` ولا يُعاد إصدار نفس `key_id`.
    pub fn revoke(&mut self, key_id: &str) -> Result<(), ApiKeyError> {
        let mut occ = self
            .records
            .occupied_entry(key_id)
            .ok_or(ApiKeyError::UnknownKeyId)?;
        occ.get_mut().status = ApiKeyStatus::Revoked;
        occ.update_expiry(None);
        Ok(())
    }
}

#[cfg(test)]
#[path = "api_keys_tests.rs"]
mod tests;
