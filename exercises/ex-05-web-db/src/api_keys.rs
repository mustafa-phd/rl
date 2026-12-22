//! التمرين 10 (درس 5.3): معمارية مفاتيح API الإنتاجية بصفر تبعيات خارجية:
//! - تحليل بادئة البيئة (`sk_live_`/`sk_test_`) وفرض طول الجزء السري.
//! - مقارنة بصمة MAC بزمن ثابت أولًا (**MAC-first**) قبل كشف حالة الإلغاء أو الانتهاء أو النطاقات.
//! - فحص النطاقات والصلاحية وتدوير المفاتيح بلا توقف عبر نافذة المفتاحين النشطين.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

/// الحد الأدنى لطول الجزء السري في مفتاح API (43 حرفًا تقابل 32 بايت Base64url = 256 بت).
pub const MIN_SECRET_CHARS: usize = 43;

/// أخطاء تحليل والتحقق وتدوير مفاتيح API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyError {
    /// صيغة المفتاح أو البادئة أو `key_id` غير صالحة.
    MalformedFormat,
    /// طول الجزء السري أقل من الحد الأدنى المطلوب (`MIN_SECRET_CHARS`).
    WeakSecret,
    /// معرّف المفتاح غير موجود في المخزن.
    UnknownKeyId,
    /// معرّف المفتاح الجديد مستخدم مسبقًا في المخزن.
    DuplicateKeyId,
    /// فشلت مطابقة بصمة السرّ.
    InvalidSecret,
    /// المفتاح ملغًى صراحةً.
    Revoked,
    /// انتهت صلاحية المفتاح (`now_unix >= exp`).
    Expired,
    /// المفتاح لا يملك النطاق المطلوب.
    MissingScope(String),
}

/// الأجزاء المفكّكة لمفتاح API قادم في الطلب: `<env_prefix>_<key_id>_<secret>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedApiKey<'a> {
    pub env_prefix: &'a str,
    pub key_id: &'a str,
    pub secret: &'a str,
}

impl<'a> ParsedApiKey<'a> {
    /// يحلّل مفتاح API بالصيغة `sk_live_<key_id>_<secret>` أو `sk_test_<key_id>_<secret>`:
    ///
    /// 1. ارفض أي بادئة غير `"sk_live_"` أو `"sk_test_"` بـ `Err(ApiKeyError::MalformedFormat)`.
    /// 2. افصل الباقي عند أول `'_'` عبر `split_once('_')`؛ إن لم توجد أو كان `key_id.is_empty()` أعد `MalformedFormat`.
    /// 3. إذا كان `secret.len() < MIN_SECRET_CHARS` أعد `Err(ApiKeyError::WeakSecret)`.
    pub fn parse(_raw: &'a str) -> Result<Self, ApiKeyError> {
        todo!("حلّل sk_live_/sk_test_ ثم key_id و secret مع فرض طول secret >= MIN_SECRET_CHARS")
    }
}

/// دالة بصمة مفتاحية تعليمية (32 بايت) خالية من التبعيات لربط `pepper` و`key_id` و`secret`.
///
/// > **ملاحظة أمنية:** هذه الدالة مخصّصة للتمرين الخالي من التبعيات فقط؛
/// > في الإنتاج استخدم `HMAC-SHA256` الحقيقي مع `zeroize` كما في `examples/level-05-web-db/src/api_keys.rs`.
pub fn educational_keyed_digest(pepper: &[u8; 32], key_id: &str, secret: &str) -> [u8; 32] {
    let mut state = *pepper;
    for (i, &b) in key_id
        .as_bytes()
        .iter()
        .chain(std::iter::once(&b':'))
        .chain(secret.as_bytes().iter())
        .enumerate()
    {
        let idx = i % 32;
        state[idx] = state[idx].wrapping_add(b).rotate_left(3) ^ state[(idx + 13) % 32];
    }
    state
}

/// قارن بصمتَين بطول 32 بايت بزمن ثابت (دون خروج مبكر).
///
/// > **ملاحظة أمنية مهمة:** حلقة `XOR` اليدوية هنا مخصّصة لهذا التمرين الخالي من التبعيات فقط؛
/// > قد يُحسّن مترجم LLVM الحلقة اليدوية إلى خروج مبكر (`early exit`) يكسر ثبات الزمن،
/// > بينما يجب في الشيفرة الإنتاجية استخدام `subtle::ConstantTimeEq` (كما في `examples/level-05-web-db/src/api_keys.rs`).
pub fn ct_digest_eq(_a: &[u8; 32], _b: &[u8; 32]) -> bool {
    // ملاحظة: حلقة XOR اليدوية للتمرين التعليمي الخالي من التبعيات فقط وقد يحسّنها LLVM إلى خروج مبكر؛
    // في الإنتاج استخدم `subtle::ConstantTimeEq` كما في `api_keys.rs`.
    todo!("اجمع فروق البايتات عبر diff |= x ^ y على كامل 32 بايت ثم أعد diff == 0")
}

/// سجل مفتاح API المخزّن (بصمة فقط — دون تخزين السرّ الخام أبدًا).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRecord {
    pub key_id: String,
    pub owner_id: String,
    pub env_prefix: String,
    pub digest: [u8; 32],
    pub scopes: HashSet<String>,
    pub expires_at_unix: Option<u64>,
    pub revoked: bool,
}

/// هوية العميل بعد نجاح التحقق من مفتاح API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApiKey {
    pub key_id: String,
    pub owner_id: String,
    pub scopes: HashSet<String>,
}

/// مخزن مفاتيح API يدعم التحقق **MAC-first** بزمن ثابت وتدوير المفاتيح بلا توقف.
#[derive(Debug)]
pub struct ApiKeyStore {
    pepper: [u8; 32],
    records: HashMap<String, ApiKeyRecord>,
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
        if key_id.is_empty() || key_id.contains('_') {
            return Err(ApiKeyError::MalformedFormat);
        }
        if secret.len() < MIN_SECRET_CHARS {
            return Err(ApiKeyError::WeakSecret);
        }
        if self.records.contains_key(key_id) {
            return Err(ApiKeyError::DuplicateKeyId);
        }

        let digest = educational_keyed_digest(&self.pepper, key_id, secret);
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
    /// 1. حلّل `raw_key` عبر `ParsedApiKey::parse`.
    /// 2. ابحث عن `parsed.key_id` في `self.records` (`UnknownKeyId`) وتحقّق من تطابق `env_prefix` (`MalformedFormat`).
    /// 3. **MAC-first:** احسب البصمة عبر `educational_keyed_digest(&self.pepper, parsed.key_id, parsed.secret)`
    ///    وقارنها بـ `ct_digest_eq(&candidate, &record.digest)`؛ عند الفشل أعد `Err(ApiKeyError::InvalidSecret)` فورًا
    ///    قبل فحص الإلغاء أو الانتهاء أو النطاقات!
    /// 4. بعد ثبوت صحة السرّ: افحص `record.revoked` (`Revoked`)، ثم `expires_at_unix` (`now_unix >= exp` -> `Expired`)،
    ///    ثم احتواء `record.scopes` على `required_scope` (`MissingScope`).
    /// 5. أعد `Ok(VerifiedApiKey { ... })`.
    pub fn verify(
        &self,
        _raw_key: &str,
        _required_scope: &str,
        _now_unix: u64,
    ) -> Result<VerifiedApiKey, ApiKeyError> {
        let _ = (&self.pepper, &self.records);
        todo!(
            "حلّل المفتاح، طابق السجل و env_prefix، تحقّق من MAC أولًا بـ ct_digest_eq، ثم revoked/expired/scope"
        )
    }

    /// يدوّر مفتاحًا نشطًا بلا توقف عبر نافذة سماح (`grace_window_secs`) مع حراس السلامة:
    ///
    /// 1. ابحث عن `old_key_id` (`UnknownKeyId`).
    /// 2. ارفض تدوير مفتاح ملغًى (`Revoked`) أو منتهي الصلاحية أصلًا (`now_unix >= exp` -> `Expired`).
    /// 3. تحقّق من صلاحية `new_key_id` (غير فارغ، بلا `'_'` -> `MalformedFormat`) وعدم تكراره في `self.records` (`DuplicateKeyId`),
    ///    ومن طول `new_secret >= MIN_SECRET_CHARS` (`WeakSecret`) قبل تعديل المفتاح القديم!
    /// 4. قصّر انتهاء المفتاح القديم إلى `min(old_exp, now_unix.saturating_add(grace_window_secs))`
    ///    ليعمل المفتاحان معًا خلال النافذة، ثم أصدر المفتاح الجديد بنفس `env_prefix` و `owner_id` و `scopes` وبلا انتهاء (`None`).
    pub fn rotate_with_grace(
        &mut self,
        _old_key_id: &str,
        _new_key_id: &str,
        _new_secret: &str,
        _now_unix: u64,
        _grace_window_secs: u64,
    ) -> Result<String, ApiKeyError> {
        todo!(
            "تحقّق من حراس التدوير قبل تعديل old، قصّر انتهاء old إلى نافذة السماح، ثم أصدر المفتاح الجديد"
        )
    }

    /// يُبطِل مفتاحًا فورًا عند الاشتباه بتسريبه.
    pub fn revoke(&mut self, _key_id: &str) -> Result<(), ApiKeyError> {
        todo!("ابحث عن key_id (أو UnknownKeyId) واضبط revoked = true")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET_V1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SECRET_V2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SECRET_BAD: &str = "ccccccccccccccccccccccccccccccccccccccccccc";

    #[test]
    fn parse_api_key_enforces_env_prefix_and_secret_length() {
        let valid = format!("sk_live_k01_{SECRET_V1}");
        assert_eq!(
            ParsedApiKey::parse(&valid),
            Ok(ParsedApiKey {
                env_prefix: "sk_live",
                key_id: "k01",
                secret: SECRET_V1,
            })
        );

        let test_key = format!("sk_test_t1_{SECRET_V2}");
        assert_eq!(
            ParsedApiKey::parse(&test_key),
            Ok(ParsedApiKey {
                env_prefix: "sk_test",
                key_id: "t1",
                secret: SECRET_V2,
            })
        );

        assert_eq!(
            ParsedApiKey::parse(&format!("pk_live_k01_{SECRET_V1}")),
            Err(ApiKeyError::MalformedFormat)
        );
        assert_eq!(
            ParsedApiKey::parse(&format!("sk_live__secret_{SECRET_V1}")),
            Err(ApiKeyError::MalformedFormat)
        );
        assert_eq!(
            ParsedApiKey::parse("sk_live_k01_too_short"),
            Err(ApiKeyError::WeakSecret)
        );
    }

    #[test]
    fn verify_checks_mac_first_in_constant_time_before_expiry_revocation_and_scopes() {
        let mut store = ApiKeyStore::new([0xA5; 32]);
        let key = store
            .issue(
                "sk_live",
                "k01",
                "svc-billing",
                SECRET_V1,
                &["invoices:read"],
                Some(2_000),
            )
            .unwrap();

        assert!(ct_digest_eq(&[0x11; 32], &[0x11; 32]));
        assert!(!ct_digest_eq(&[0x11; 32], &[0x12; 32]));

        // 1) نجاح بنطاق مسموح
        let verified = store.verify(&key, "invoices:read", 1_000).unwrap();
        assert_eq!(verified.owner_id, "svc-billing");
        assert_eq!(verified.key_id, "k01");

        // 2) MAC-first: سرّ مزوّر حتى بعد انتهاء الصلاحية ومع نطاق خاطئ يعيد InvalidSecret لا Expired/MissingScope!
        let forged = format!("sk_live_k01_{SECRET_BAD}");
        assert_eq!(
            store.verify(&forged, "admin:delete", 9_999),
            Err(ApiKeyError::InvalidSecret)
        );

        // 3) بعد صحة السرّ: فحص النطاق والانتهاء والإلغاء
        assert_eq!(
            store.verify(&key, "admin:delete", 1_000),
            Err(ApiKeyError::MissingScope("admin:delete".into()))
        );
        assert_eq!(
            store.verify(&key, "invoices:read", 2_000),
            Err(ApiKeyError::Expired)
        );

        store.revoke("k01").unwrap();
        assert_eq!(
            store.verify(&forged, "invoices:read", 1_000),
            Err(ApiKeyError::InvalidSecret)
        );
        assert_eq!(
            store.verify(&key, "invoices:read", 1_000),
            Err(ApiKeyError::Revoked)
        );
    }

    #[test]
    fn rotate_with_grace_supports_dual_key_window_and_rejects_invalid_rotations() {
        let mut store = ApiKeyStore::new([0x5A; 32]);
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

        // رفض معرف مكرر أو سرّ ضعيف دون إتلاف المفتاح القديم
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
