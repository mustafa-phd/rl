//! التمرين 10 (درس 5.3ب): معمارية مفاتيح API الإنتاجية بصفر تبعيات خارجية:
//! - تحليل بادئة البيئة (`sk_live_`/`sk_test_`) وحصر `key_id` بأحرف ASCII أبجدية رقمية أو `'-'` وفرض طول الجزء السري.
//! - ربط `[env_prefix, key_id, secret]` ببصمة PAE مسبوقة الطول، والتحقق **MAC-first** بزمن ثابت مع خطأ معتم (`InvalidKey`)
//!   ومقارنة وهمية عبر `std::hint::black_box` قبل كشف حالة الإلغاء أو الانتهاء أو النطاقات.
//! - فحص النطاقات والصلاحية وتدوير المفاتيح بلا توقف عبر نافذة المفتاحين النشطين.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;

/// الحد الأدنى لطول الجزء السري في مفتاح API (43 حرفًا تقابل 32 بايت Base64url = 256 بت).
pub const MIN_SECRET_CHARS: usize = 43;

/// يتحقق من أن `key_id` غير فارغ ويحتوي فقط على أحرف ASCII أبجدية رقمية أو `'-'`.
fn is_valid_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// أخطاء تحليل والتحقق وتدوير مفاتيح API.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyError {
    /// صيغة المفتاح أو البادئة أو `key_id` غير صالحة.
    MalformedFormat,
    /// طول الجزء السري أقل من الحد الأدنى المطلوب (`MIN_SECRET_CHARS`).
    WeakSecret,
    /// خطأ مصادقة معتم (`key_id` غير معروف أو اختلاف `env_prefix` أو فشل بصمة MAC).
    InvalidKey,
    /// معرّف المفتاح غير موجود في المخزن (في عمليات الإدارة مثل `rotate_with_grace` و`revoke`).
    UnknownKeyId,
    /// معرّف المفتاح الجديد مستخدم مسبقًا في المخزن.
    DuplicateKeyId,
    /// المفتاح ملغًى صراحةً (يُعاد بعد نجاح التحقق من MAC فقط).
    Revoked,
    /// انتهت صلاحية المفتاح (`now_unix >= exp`) (يُعاد بعد نجاح التحقق من MAC فقط).
    Expired,
    /// المفتاح لا يملك النطاق المطلوب (يُعاد بعد نجاح التحقق من MAC فقط).
    MissingScope(String),
}

/// الأجزاء المفكّكة لمفتاح API قادم في الطلب: `<env_prefix>_<key_id>_<secret>`.
pub struct ParsedApiKey<'a> {
    pub env_prefix: &'a str,
    pub key_id: &'a str,
    pub secret: &'a str,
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
    /// يحلّل مفتاح API بالصيغة `sk_live_<key_id>_<secret>` أو `sk_test_<key_id>_<secret>`:
    ///
    /// 1. ارفض أي بادئة غير `"sk_live_"` أو `"sk_test_"` بخطأ `MalformedFormat`.
    /// 2. افصل الباقي عند أول شرطة سفلية (`'_'`) إلى `key_id` و `secret`؛ وتحقّق أن `key_id`
    ///    غير فارغ ولا يحتوي إلا على أحرف ASCII أبجدية رقمية أو `'-'`، وإلا أعد `MalformedFormat`.
    /// 3. إذا كان طول الجزء السري أقل من `MIN_SECRET_CHARS` أعد `WeakSecret`.
    pub fn parse(_raw: &'a str) -> Result<Self, ApiKeyError> {
        todo!("implement ParsedApiKey::parse")
    }
}

/// دالة بصمة مفتاحية تعليمية (32 بايت) خالية من التبعيات تربط `pepper` مع `[env_prefix, key_id, secret]`
/// بترميز **PAE** مسبوق الطول (عدد العناصر ثم طول كل عنصر كعدد صحيح 64 بت بترتيب Little-Endian متبوعًا ببايتاته)
/// بدل اللصق بفاصل `':'` حتى يستحيل تصادم الحدود مثل `("ab", "c")` مع `("a", "bc")` أو تبديل بادئة البيئة.
///
/// > **ملاحظة أمنية:** هذه الدالة مخصّصة للتمرين الخالي من التبعيات فقط؛
/// > في الإنتاج استخدم `HMAC-SHA256` الحقيقي مع `zeroize` كما في `examples/level-05-web-db/src/api_keys.rs`.
pub fn educational_keyed_digest(
    _pepper: &[u8; 32],
    _env_prefix: &str,
    _key_id: &str,
    _secret: &str,
) -> [u8; 32] {
    todo!("implement educational_keyed_digest")
}

/// قارن بصمتَين بطول 32 بايت بزمن ثابت (دون خروج مبكر).
///
/// > **ملاحظة أمنية مهمة:** `std::hint::black_box` تلميح قياس أداء ولا يقدّم ضمانًا تشفيريًا رسميًا؛
/// > وحلقة المقارنة اليدوية هنا مخصّصة لهذا التمرين الخالي من التبعيات فقط؛
/// > قد يُحسّن مترجم LLVM الحلقة اليدوية إلى خروج مبكر (`early exit`) يكسر ثبات الزمن،
/// > بينما يجب في الشيفرة الإنتاجية استخدام `subtle::ConstantTimeEq` (كما في `examples/level-05-web-db/src/api_keys.rs`).
pub fn ct_digest_eq(_a: &[u8; 32], _b: &[u8; 32]) -> bool {
    todo!("implement ct_digest_eq")
}

/// سجل مفتاح API المخزّن (بصمة فقط — دون تخزين السرّ الخام أبدًا).
/// يحجب البصمة في `Debug` ويقارنها بزمن ثابت عبر [`ct_digest_eq`].
pub struct ApiKeyRecord {
    pub key_id: String,
    pub owner_id: String,
    pub env_prefix: String,
    pub digest: [u8; 32],
    pub scopes: HashSet<String>,
    pub expires_at_unix: Option<u64>,
    pub revoked: bool,
}

impl fmt::Debug for ApiKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyRecord")
            .field("key_id", &self.key_id)
            .field("owner_id", &self.owner_id)
            .field("env_prefix", &self.env_prefix)
            .field("digest", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("revoked", &self.revoked)
            .finish()
    }
}

impl PartialEq for ApiKeyRecord {
    fn eq(&self, other: &Self) -> bool {
        self.key_id == other.key_id
            && self.owner_id == other.owner_id
            && self.env_prefix == other.env_prefix
            && ct_digest_eq(&self.digest, &other.digest)
            && self.scopes == other.scopes
            && self.expires_at_unix == other.expires_at_unix
            && self.revoked == other.revoked
    }
}

impl Eq for ApiKeyRecord {}

/// هوية العميل بعد نجاح التحقق من مفتاح API.
///
/// الحقول الداخلية خاصة لمنع تزوير [`VerifiedApiKey`] خارج [`ApiKeyStore::verify`]:
///
/// ```compile_fail,E0451
/// use std::collections::HashSet;
/// use ex_05_web_db::api_keys::VerifiedApiKey;
///
/// // ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع تزوير VerifiedApiKey خارج ApiKeyStore::verify
/// let _forged = VerifiedApiKey {
///     key_id: String::from("k-01"),
///     owner_id: String::from("admin"),
///     scopes: HashSet::new(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApiKey {
    key_id: String,
    owner_id: String,
    scopes: HashSet<String>,
}

impl VerifiedApiKey {
    /// يعيد معرّف المفتاح الموثَّق (`key_id`).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// يعيد معرّف مالك المفتاح الموثَّق (`owner_id`).
    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }

    /// يعيد مجموعة النطاقات الممنوحة للمفتاح الموثَّق.
    pub fn scopes(&self) -> &HashSet<String> {
        &self.scopes
    }
}

/// مخزن مفاتيح API يدعم التحقق **MAC-first** بزمن ثابت وتدوير المفاتيح بلا توقف.
pub struct ApiKeyStore {
    pepper: [u8; 32],
    records: HashMap<String, ApiKeyRecord>,
}

impl Drop for ApiKeyStore {
    /// تصفير تعليمي بصفر تبعيات لمصفوفة `pepper` عند الإسقاط.
    ///
    /// > **ملاحظة إنتاجية:** `std::hint::black_box` مع حلقة تصفير عادية مسحٌ بأفضل جهد
    /// > مخصّص لهذا التمرين الخالي من التبعيات؛ في الإنتاج استخدم `zeroize::ZeroizeOnDrop`
    /// > (التي تعتمد كتابة متطايرة `volatile` وموانع مترجم قياسية كما في `examples/level-05-web-db`).
    fn drop(&mut self) {
        self.pepper.fill(0);
        std::hint::black_box(&self.pepper);
    }
}

impl fmt::Debug for ApiKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyStore")
            .field("pepper", &"[REDACTED]")
            .field("record_count", &self.records.len())
            .finish()
    }
}

impl ApiKeyStore {
    /// ينشئ مخزن مفاتيح محميًا بمفتاح فلفل (`pepper`).
    pub fn new(pepper: [u8; 32]) -> Self {
        Self {
            pepper,
            records: HashMap::new(),
        }
    }

    /// يُصدر مفتاح API جديدًا ويخزّن بصمته فقط، ثم يعيد النص الخام `<env_prefix>_<key_id>_<secret>`.
    pub fn issue(
        &mut self,
        env_prefix: &str,
        key_id: &str,
        owner_id: &str,
        secret: &str,
        scopes: &[&str],
        expires_at_unix: Option<u64>,
    ) -> Result<String, ApiKeyError> {
        if env_prefix != "sk_live" && env_prefix != "sk_test" {
            return Err(ApiKeyError::MalformedFormat);
        }
        if !is_valid_key_id(key_id) {
            return Err(ApiKeyError::MalformedFormat);
        }
        if secret.len() < MIN_SECRET_CHARS {
            return Err(ApiKeyError::WeakSecret);
        }
        if self.records.contains_key(key_id) {
            return Err(ApiKeyError::DuplicateKeyId);
        }

        let digest = educational_keyed_digest(&self.pepper, env_prefix, key_id, secret);
        self.records.insert(
            key_id.to_string(),
            ApiKeyRecord {
                key_id: key_id.to_string(),
                owner_id: owner_id.to_string(),
                env_prefix: env_prefix.to_string(),
                digest,
                scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
                expires_at_unix,
                revoked: false,
            },
        );
        Ok(format!("{env_prefix}_{key_id}_{secret}"))
    }

    /// يتحقق من مفتاح API وفق ترتيب **MAC-first** لمنع تسريب حالة المفتاح لمهاجم لا يملك السرّ:
    ///
    /// 1. حلّل المفتاح الخام عبر `ParsedApiKey::parse`.
    /// 2. **احسب البصمة أولًا:** اشتقّ بصمة مرشّحة تربط `pepper` ببادئة البيئة ومعرّف المفتاح والسرّ.
    /// 3. ابحث عن `key_id` في المخزن:
    ///    - عند غياب السجل: نفّذ مقارنة وهمية ثابتة الزمن ضد بصمة صفرية محمية من حذف المترجم،
    ///      وأعد خطأ المصادقة المعتم `InvalidKey` دون كشف وجود أو غياب `key_id`.
    /// 4. **MAC-first:** قارن البصمة المرشّحة بالبصمة المخزّنة بزمن ثابت وتحقّق من تطابق بادئة البيئة؛
    ///    عند أي عدم تطابق أعد `InvalidKey` فورًا قبل فحص الإلغاء أو الانتهاء أو النطاقات.
    /// 5. بعد ثبوت صحة البصمة والبادئة فقط: افحص الإلغاء (`Revoked`)، ثم انتهاء الصلاحية (`Expired`)،
    ///    ثم امتلاك النطاق المطلوب (`MissingScope`).
    /// 6. عند النجاح أعد `VerifiedApiKey` ببيانات المفتاح.
    pub fn verify(
        &self,
        _raw_key: &str,
        _required_scope: &str,
        _now_unix: u64,
    ) -> Result<VerifiedApiKey, ApiKeyError> {
        let _ = (&self.pepper, &self.records);
        todo!("implement ApiKeyStore::verify")
    }

    /// يدوّر مفتاحًا نشطًا بلا توقف عبر نافذة سماح (`grace_window_secs`) مع حراس السلامة:
    ///
    /// 1. ابحث عن `old_key_id` وأعد `UnknownKeyId` إن لم يوجد.
    /// 2. ارفض تدوير مفتاح ملغًى (`Revoked`) أو منتهي الصلاحية أصلًا (`Expired`).
    /// 3. تحقّق قبل تعديل المفتاح القديم أن `new_key_id` صالح الشكل (`MalformedFormat`)
    ///    وغير مكرر في المخزن (`DuplicateKeyId`)، وأن طول السر الجديد لا يقل عن `MIN_SECRET_CHARS` (`WeakSecret`).
    /// 4. قصّر وقت انتهاء المفتاح القديم إلى الأصغر بين انتهائه الحالي وبين `now_unix + grace_window_secs` بحساب مشبَع،
    ///    ليعمل المفتاحان معًا خلال النافذة، ثم أصدر المفتاح الجديد بنفس البيئة والمالك والنطاقات وبلا تاريخ انتهاء.
    pub fn rotate_with_grace(
        &mut self,
        _old_key_id: &str,
        _new_key_id: &str,
        _new_secret: &str,
        _now_unix: u64,
        _grace_window_secs: u64,
    ) -> Result<String, ApiKeyError> {
        todo!("implement ApiKeyStore::rotate_with_grace")
    }

    /// يُبطِل مفتاحًا فورًا عند الاشتباه بتسريبه.
    pub fn revoke(&mut self, _key_id: &str) -> Result<(), ApiKeyError> {
        todo!("implement ApiKeyStore::revoke")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET_V1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SECRET_V2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SECRET_BAD: &str = "ccccccccccccccccccccccccccccccccccccccccccc";

    #[test]
    fn parse_api_key_enforces_env_prefix_key_id_charset_and_secret_length() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("api_keys.rs"))
            .expect("api_keys.rs must parse cleanly");
        ast.assert_non_exhaustive("src/api_keys.rs", &["ApiKeyError"])
            .expect("حارس #[non_exhaustive] على ApiKeyError");

        let valid = format!("sk_live_k-01-Prod_{SECRET_V1}");
        let parsed = ParsedApiKey::parse(&valid).unwrap();
        assert_eq!(parsed.env_prefix, "sk_live");
        assert_eq!(parsed.key_id, "k-01-Prod");
        assert_eq!(parsed.secret, SECRET_V1);
        let parsed_dbg = format!("{parsed:?}");
        assert!(parsed_dbg.contains("sk_live"));
        assert!(parsed_dbg.contains("k-01-Prod"));
        assert!(parsed_dbg.contains("[REDACTED]"));
        assert!(!parsed_dbg.contains(SECRET_V1));

        let test_key = format!("sk_test_t1_{SECRET_V2}");
        let parsed_test = ParsedApiKey::parse(&test_key).unwrap();
        assert_eq!(parsed_test.env_prefix, "sk_test");
        assert_eq!(parsed_test.key_id, "t1");
        assert_eq!(parsed_test.secret, SECRET_V2);

        assert_eq!(
            ParsedApiKey::parse(&format!("pk_live_k01_{SECRET_V1}")).unwrap_err(),
            ApiKeyError::MalformedFormat
        );
        for bad_id in ["", "k:01", "k/01", "k 01", "k.01", "مفتاح"] {
            assert_eq!(
                ParsedApiKey::parse(&format!("sk_live_{bad_id}_{SECRET_V1}")).unwrap_err(),
                ApiKeyError::MalformedFormat
            );
        }
        assert_eq!(
            ParsedApiKey::parse("sk_live_k01_too_short").unwrap_err(),
            ApiKeyError::WeakSecret
        );
    }

    #[test]
    fn pae_digest_binds_env_prefix_and_prevents_concatenation_ambiguity() {
        let pepper = [0x42; 32];
        let other_pepper = [0x43; 32];
        assert_ne!(
            educational_keyed_digest(&pepper, "sk_live", "k01", SECRET_V1),
            educational_keyed_digest(&other_pepper, "sk_live", "k01", SECRET_V1)
        );
        assert_ne!(
            educational_keyed_digest(&pepper, "sk_live", "k01", SECRET_V1),
            educational_keyed_digest(&pepper, "sk_test", "k01", SECRET_V1)
        );
        assert_ne!(
            educational_keyed_digest(&pepper, "sk_live", "ab", "c"),
            educational_keyed_digest(&pepper, "sk_live", "a", "bc")
        );
    }

    #[test]
    fn verify_checks_mac_first_in_constant_time_and_hides_state_oracles() {
        let mut store = ApiKeyStore::new([0xA5; 32]);
        let key = store
            .issue(
                "sk_live",
                "k-01",
                "svc-billing",
                SECRET_V1,
                &["invoices:read"],
                Some(2_000),
            )
            .unwrap();
        let store_dbg = format!("{store:?}");
        assert!(store_dbg.contains("[REDACTED]"));
        assert!(store_dbg.contains("record_count: 1"));
        assert!(!store_dbg.contains("165"));
        assert!(!store_dbg.contains(SECRET_V1));

        assert!(ct_digest_eq(&[0x11; 32], &[0x11; 32]));
        assert!(!ct_digest_eq(&[0x11; 32], &[0x12; 32]));

        // 1) نجاح بنطاق مسموح
        let verified = store.verify(&key, "invoices:read", 1_000).unwrap();
        assert_eq!(verified.owner_id(), "svc-billing");
        assert_eq!(verified.key_id(), "k-01");

        // 2) MAC-first: غياب key_id أو تبديل env_prefix أو سرّ مزوّر (حتى بعد انتهاء الصلاحية/نطاق خاطئ)
        // يعيد نفس الخطأ المعتم InvalidKey دون كشف الحالة!
        let unknown = format!("sk_live_k-unknown_{SECRET_BAD}");
        assert_eq!(
            store.verify(&unknown, "invoices:read", 1_000),
            Err(ApiKeyError::InvalidKey)
        );
        let swapped_prefix = key.replacen("sk_live_", "sk_test_", 1);
        assert_eq!(
            store.verify(&swapped_prefix, "invoices:read", 1_000),
            Err(ApiKeyError::InvalidKey)
        );
        let forged = format!("sk_live_k-01_{SECRET_BAD}");
        assert_eq!(
            store.verify(&forged, "admin:delete", 9_999),
            Err(ApiKeyError::InvalidKey)
        );

        // 3) بعد صحة البصمة: فحص النطاق والانتهاء والإلغاء
        assert_eq!(
            store.verify(&key, "admin:delete", 1_000),
            Err(ApiKeyError::MissingScope("admin:delete".into()))
        );
        assert_eq!(
            store.verify(&key, "invoices:read", 2_000),
            Err(ApiKeyError::Expired)
        );

        store.revoke("k-01").unwrap();
        assert_eq!(
            store.verify(&forged, "invoices:read", 1_000),
            Err(ApiKeyError::InvalidKey)
        );
        assert_eq!(
            store.verify(&key, "invoices:read", 1_000),
            Err(ApiKeyError::Revoked)
        );
    }

    #[test]
    fn rotate_with_grace_supports_dual_key_window_and_rejects_invalid_rotations() {
        let mut store = ApiKeyStore::new([0x5A; 32]);
        for bad_id in ["", "k:01", "k_01", "k 01"] {
            assert_eq!(
                store.issue("sk_live", bad_id, "svc-billing", SECRET_V1, &["read"], None),
                Err(ApiKeyError::MalformedFormat)
            );
        }

        let key_v1 = store
            .issue(
                "sk_live",
                "k01",
                "svc-billing",
                SECRET_V1,
                &["invoices:read", "invoices:write"],
                Some(2_000),
            )
            .unwrap();

        // رفض معرف غير صالح أو مكرر أو سرّ ضعيف دون إتلاف المفتاح القديم
        assert_eq!(
            store.rotate_with_grace("k01", "bad:id", SECRET_V2, 1_000, 300),
            Err(ApiKeyError::MalformedFormat)
        );
        assert_eq!(
            store.rotate_with_grace("k01", "k01", SECRET_V2, 1_000, 300),
            Err(ApiKeyError::DuplicateKeyId)
        );
        assert_eq!(
            store.rotate_with_grace("k01", "k02", "short", 1_000, 300),
            Err(ApiKeyError::WeakSecret)
        );

        // تدوير سليم بنافذة سماح 300 ثانية (1000..1300): المفتاحان يعملان معًا
        let key_v2 = store
            .rotate_with_grace("k01", "k02", SECRET_V2, 1_000, 300)
            .unwrap();
        assert!(store.verify(&key_v1, "invoices:read", 1_200).is_ok());
        assert!(store.verify(&key_v2, "invoices:read", 1_200).is_ok());

        // عند 1300: ينتهي k01 ويبقى k02 نشطًا
        assert_eq!(
            store.verify(&key_v1, "invoices:read", 1_300),
            Err(ApiKeyError::Expired)
        );
        assert!(store.verify(&key_v2, "invoices:read", 1_300).is_ok());

        // رفض تدوير مفتاح منتهٍ أو ملغًى
        assert_eq!(
            store.rotate_with_grace("k01", "k03", SECRET_BAD, 1_300, 300),
            Err(ApiKeyError::Expired)
        );
        store.revoke("k02").unwrap();
        assert_eq!(
            store.rotate_with_grace("k02", "k03", SECRET_BAD, 1_301, 300),
            Err(ApiKeyError::Revoked)
        );
    }
}
