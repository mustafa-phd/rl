//! محقّق `JWKS` غير متماثل (`Ed25519`/`EdDSA`) بلقطات قراءة حرة من القفل وتحديث غير حاجب.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::VerifyingKey;
use thiserror::Error;
use token_primitives::{
    CanonicalEd25519Key, DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, InlineLabel,
    JwtClaims, JwtError, JwtValidationPolicy, SplitJwtParts, ValidatedJwtHeader,
};
use tokio::sync::{Mutex as AsyncMutex, watch};

use super::AuthError;
use super::jwt::{
    DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES, DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES,
    verify_eddsa_signature_and_claims_with_hook,
};
use super::revocation::{RevocationStore, enforce_jti_revocation};

/// السقف الافتراضي لعدد مفاتيح `JWKS` المسموح بها في لقطة واحدة لمنع استنزاف الذاكرة (`OOM DoS`).
pub const MAX_JWKS_KEYS: usize = 64;

/// أخطاء مخزن ومحقّق مفاتيح `JWKS` بصفر تخصيصات كومة (`Copy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum JwksError {
    #[error(transparent)]
    InvalidKeyId(#[from] JwtError),
    #[error("JWT header is missing required 'kid'")]
    MissingKeyId,
    #[error("unknown JWT key id '{0}'")]
    UnknownKeyId(InlineLabel),
    #[error("JWKS refresh returned an empty key set")]
    EmptyJwks,
    #[error("JWKS payload contains {actual} keys, exceeding max_keys limit of {max}")]
    TooManyKeys { actual: usize, max: usize },
    #[error("JWKS refresh contains duplicate key id '{0}'")]
    DuplicateKeyId(InlineLabel),
    #[error("JWKS entry contains a weak or non-canonical Ed25519 public key")]
    InvalidPublicKey,
    #[error("JWKS refresh failed: {0}")]
    RefreshFailed(InlineLabel),
}

/// الخوارزمية غير المتماثلة المثبّتة لمفتاح داخل مجموعة `JWKS` (تُقرأ من المفتاح الموثوق لا من ترويسة الرمز).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwkAlgorithm {
    EdDsa,
}

impl JwkAlgorithm {
    /// قائمة الخوارزميات غير المتماثلة المدعومة للتحقق المبكر قبل البحث في ذاكرة التخزين المؤقت أو تحديث `JWKS`.
    pub const SUPPORTED_ALGORITHMS: &'static [&'static str] = &[Self::EdDsa.as_str()];

    /// الاسم القياسي للخوارزمية وفق سجل IANA JOSE.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
        }
    }
}

/// قيد مفتاح عام واحد داخل `JWKS` يربط `kid` بالخوارزمية المثبّتة ومفتاح التحقق العام `Ed25519` فقط.
///
/// الحقول خاصة لمنع تجاوز التحقق من سلامة `kid` وقوة مفتاح `Ed25519`:
///
/// ```compile_fail,E0451
/// use level_05_web_db::auth::{Ed25519SigningKey, JwkAlgorithm, JwkEntry};
/// use token_primitives::CanonicalEd25519Key;
///
/// let sk = Ed25519SigningKey::from_bytes(&[0x11; 32]);
/// let key = CanonicalEd25519Key::try_from_verifying_key(sk.verifying_key()).unwrap();
/// // ❌ خطأ ترجمة E0451: حقول JwkEntry خاصة ولا يمكن بناؤها مباشرة دون المرور عبر JwkEntry::try_ed25519
/// let _forged = JwkEntry {
///     kid: "../escape".to_string(),
///     alg: JwkAlgorithm::EdDsa,
///     verifying_key: key,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwkEntry {
    kid: String,
    alg: JwkAlgorithm,
    verifying_key: CanonicalEd25519Key,
}

impl JwkEntry {
    /// ينشئ قيد مفتاح عام `Ed25519` (`EdDSA`) جديدًا داخل `JWKS` بعد التحقق من:
    /// - عدم فراغ `kid` واجتيازه `token_primitives::validate_safe_kid`،
    /// - التمثيل القياسي لنقطة `Ed25519` (`y < p`) وعدم ضعف رتبتها عبر [`CanonicalEd25519Key`].
    pub fn try_ed25519(
        kid: impl Into<String>,
        verifying_key: VerifyingKey,
    ) -> Result<Self, JwksError> {
        let kid = kid.into();
        if kid.is_empty() {
            return Err(JwksError::MissingKeyId);
        }
        token_primitives::validate_safe_kid(&kid)?;
        let verifying_key = CanonicalEd25519Key::try_from_verifying_key(verifying_key)
            .map_err(|_| JwksError::InvalidPublicKey)?;
        Ok(Self {
            kid,
            alg: JwkAlgorithm::EdDsa,
            verifying_key,
        })
    }

    /// يحلّل 32 بايت خام لمفتاح عام `Ed25519` وينشئ قيد `JWKS` بعد التحقق من `kid` والتمثيل القياسي وعدم الضعف.
    pub fn try_ed25519_bytes(
        kid: impl Into<String>,
        public_key: &[u8; 32],
    ) -> Result<Self, JwksError> {
        let kid = kid.into();
        if kid.is_empty() {
            return Err(JwksError::MissingKeyId);
        }
        token_primitives::validate_safe_kid(&kid)?;
        let verifying_key = CanonicalEd25519Key::try_from_bytes(public_key)
            .map_err(|_| JwksError::InvalidPublicKey)?;
        Ok(Self {
            kid,
            alg: JwkAlgorithm::EdDsa,
            verifying_key,
        })
    }

    /// يعيد معرّف المفتاح (`kid`) المحقَّق.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// يعيد الخوارزمية المثبّتة لهذا المفتاح.
    pub const fn alg(&self) -> JwkAlgorithm {
        self.alg
    }

    /// يعيد مرجعًا لمفتاح التحقق العام `Ed25519`.
    pub const fn verifying_key(&self) -> &VerifyingKey {
        self.verifying_key.verifying_key()
    }
}

/// مزوّد `JWKS` غير متزامن قابل للاختبار الحتمي دون شبكات حقيقية وآمن للمشاركة بين الخيوط (`Send + Sync`).
pub trait JwksProvider: Send + Sync {
    /// يجلب أحدث لقطة من مفاتيح `JWKS` العامة الموثوقة دون حجب خيوط `Tokio`.
    fn fetch_jwks(&self) -> impl Future<Output = Result<Vec<JwkEntry>, JwksError>> + Send;
}

/// ساعة رتيبة (`Monotonic Clock`) غير متأثرة بقفزات NTP لحساب فترات تبريد تحديث `JWKS`.
pub trait MonotonicClock: Send + Sync {
    /// يعيد لحظة رتيبة حالية (`Instant`).
    fn now(&self) -> Instant;
}

/// الساعة الرتيبة القياسية المعتمدة على `std::time::Instant::now`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemMonotonicClock;

impl MonotonicClock for SystemMonotonicClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

impl<C: MonotonicClock + ?Sized> MonotonicClock for Arc<C> {
    fn now(&self) -> Instant {
        (**self).now()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JwkKeyMaterial {
    alg: JwkAlgorithm,
    verifying_key: CanonicalEd25519Key,
}

/// محقّق `JWT` غير متماثل (`Ed25519`/`EdDSA`) ينشر لقطات ذاكرة التخزين المؤقت عبر `tokio::sync::watch`
/// (`Arc<HashMap<String, JwkKeyMaterial>>`) حتى لا تنتظر القراءات المخزَّنة أثناء التحديث،
/// ويسلسل التحديث البطيء عبر `tokio::sync::Mutex<Option<Instant>>` مع إعادة الفحص
/// وحارس تبريد رتيب (`MonotonicClock`) آمن ضد الإلغاء (`Cancel-Safe`).
pub struct JwksVerifier<P: JwksProvider, C: MonotonicClock = SystemMonotonicClock> {
    keys_tx: watch::Sender<Arc<HashMap<String, JwkKeyMaterial>>>,
    refresh_gate: AsyncMutex<Option<Instant>>,
    cooldown: Duration,
    max_keys: usize,
    provider: P,
    clock: C,
}

fn build_validated_jwks_map(
    entries: Vec<JwkEntry>,
    allow_empty: bool,
    max_keys: usize,
) -> Result<HashMap<String, JwkKeyMaterial>, JwksError> {
    if entries.len() > max_keys {
        return Err(JwksError::TooManyKeys {
            actual: entries.len(),
            max: max_keys,
        });
    }
    if !allow_empty && entries.is_empty() {
        return Err(JwksError::EmptyJwks);
    }
    let mut keys = HashMap::with_capacity(entries.len());
    for entry in entries {
        match keys.entry(entry.kid) {
            Entry::Occupied(occupied) => {
                return Err(JwksError::DuplicateKeyId(InlineLabel::from_str_trunc(
                    occupied.key(),
                )));
            }
            Entry::Vacant(vacant) => {
                vacant.insert(JwkKeyMaterial {
                    alg: entry.alg,
                    verifying_key: entry.verifying_key,
                });
            }
        }
    }
    Ok(keys)
}

impl<P: JwksProvider> JwksVerifier<P, SystemMonotonicClock> {
    /// ينشئ محقّقًا بذاكرة تخزين مؤقت مبدئي وفترة تبريد دنيا (`cooldown_secs`) وسقف مفاتيح افتراضي
    /// ([`MAX_JWKS_KEYS`]) باستخدام الساعة الرتيبة للنظام (`Instant`).
    ///
    /// يرفض الباني أي `kid` مبدئي فارغ أو غير آمن أو مكرر أو تجاوز السقف بفشل مغلق، مع السماح بقائمة
    /// مبدئية فارغة (`vec![]`) لبدء التشغيل الكسول الذي يجلب المفاتيح عند أول طلب.
    pub fn new(
        initial_keys: Vec<JwkEntry>,
        cooldown_secs: u64,
        provider: P,
    ) -> Result<Self, JwksError> {
        Self::with_clock_and_max_keys(
            initial_keys,
            cooldown_secs,
            MAX_JWKS_KEYS,
            provider,
            SystemMonotonicClock,
        )
    }

    /// ينشئ محقّقًا بسقف مفاتيح مخصّص (`max_keys`) باستخدام الساعة الرتيبة للنظام (`Instant`).
    pub fn with_max_keys(
        initial_keys: Vec<JwkEntry>,
        cooldown_secs: u64,
        max_keys: usize,
        provider: P,
    ) -> Result<Self, JwksError> {
        Self::with_clock_and_max_keys(
            initial_keys,
            cooldown_secs,
            max_keys,
            provider,
            SystemMonotonicClock,
        )
    }
}

impl<P: JwksProvider, C: MonotonicClock> JwksVerifier<P, C> {
    /// ينشئ محقّقًا بساعة رتيبة مخصّصة (`MonotonicClock`) وسقف مفاتيح افتراضي ([`MAX_JWKS_KEYS`])
    /// لتسهيل الاختبارات الحتمية دون انتظار حقيقي.
    ///
    /// يرفض الباني أي `kid` مبدئي فارغ أو غير آمن أو مكرر أو تجاوز السقف بفشل مغلق، مع السماح بقائمة
    /// مبدئية فارغة (`vec![]`) لبدء التشغيل الكسول.
    pub fn with_clock(
        initial_keys: Vec<JwkEntry>,
        cooldown_secs: u64,
        provider: P,
        clock: C,
    ) -> Result<Self, JwksError> {
        Self::with_clock_and_max_keys(initial_keys, cooldown_secs, MAX_JWKS_KEYS, provider, clock)
    }

    /// ينشئ محقّقًا بساعة رتيبة مخصّصة (`MonotonicClock`) وسقف مفاتيح صريح (`max_keys`).
    pub fn with_clock_and_max_keys(
        initial_keys: Vec<JwkEntry>,
        cooldown_secs: u64,
        max_keys: usize,
        provider: P,
        clock: C,
    ) -> Result<Self, JwksError> {
        let keys = build_validated_jwks_map(initial_keys, true, max_keys)?;
        let (keys_tx, _keys_rx) = watch::channel(Arc::new(keys));
        Ok(Self {
            keys_tx,
            refresh_gate: AsyncMutex::new(None),
            cooldown: Duration::from_secs(cooldown_secs),
            max_keys,
            provider,
            clock,
        })
    }

    /// يعيد عدد المفاتيح المخزَّنة حاليًا في أحدث لقطة ذاكرة تخزين مؤقت.
    pub fn cached_key_count(&self) -> usize {
        self.keys_tx.borrow().len()
    }

    /// يعيد السقف الأقصى المسموح به لعدد مفاتيح `JWKS` في اللقطة الواحدة.
    pub const fn max_keys(&self) -> usize {
        self.max_keys
    }

    /// يعيد مرجعًا لمزوّد `JWKS` المرتبط بهذا المحقّق.
    pub fn provider(&self) -> &P {
        &self.provider
    }

    /// يتحقق من رمز `JWT` غير متزامنًا عبر:
    /// 1. رفض `alg: none` (بأي حالة أحرف) وأي خوارزمية غير مدرجة في `JwkAlgorithm::SUPPORTED_ALGORITHMS` والترويسات الحرجة `crit` و`typ` غير المطابق مبكرًا قبل أي بحث في ذاكرة التخزين المؤقت أو تحديث `JWKS`.
    /// 2. استخراج `kid` غير الفارغ من الترويسة، وقراءة لقطة `watch` فورًا دون قفل كتابة.
    /// 3. عند غياب `kid`: الدخول إلى بوابة `tokio::sync::Mutex` (دون حجب القارئين المخزَّنين)،
    ///    إعادة فحص اللقطة، تطبيق حارس التبريد الرتيب `cooldown`، وجلب `fetch_jwks().await` مرة واحدة:
    ///    - **إلغاء المستقبل (`Cancel-Safety`):** إسقاط `.await` قبل اكتماله لا يختم التبريد،
    ///      فيُعيد الطلب التالي المحاولة فورًا دون قفل التحديثات.
    ///    - **فشل مكتمل أو حمولة مشوَّهة:** فور اكتمال `.await` يُسجَّل وقت التبريد قبل فحص الخطأ (`?`)
    ///      وقبل رفض اللقطة الفارغة أو `kid` الفارغ/المكرر، مع الإبقاء على اللقطة المخزَّنة الصالحة
    ///      دون مسحها عبر `send_replace`.
    /// 4. تثبيت `header.alg` بصرامة ضد `entry.alg` (يرفض `HS256` حتى لو وُقّع ببايتات المفتاح العام).
    /// 5. التحقق من توقيع `Ed25519` والمطالبات، ثم فرض فحص إلغاء `jti` عند تمرير `revocations`.
    pub async fn verify_jwt(
        &self,
        token: &str,
        policy: &JwtValidationPolicy<'_>,
        revocations: Option<&dyn RevocationStore>,
    ) -> Result<JwtClaims, AuthError> {
        if token.len() > DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES {
            return Err(AuthError::Jwt(JwtError::TokenTooLarge {
                actual: token.len(),
                max: DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES,
            }));
        }
        let parts = token_primitives::split_jwt_parts(
            token,
            token_primitives::SignatureRequirement::Required,
        )?;
        if parts.header_b64().len() > DEFAULT_MAX_JWT_HEADER_BYTES {
            return Err(AuthError::Jwt(JwtError::TokenTooLarge {
                actual: parts.header_b64().len(),
                max: DEFAULT_MAX_JWT_HEADER_BYTES,
            }));
        }
        if parts.claims_b64().len() > DEFAULT_MAX_JWT_CLAIMS_BYTES {
            return Err(AuthError::Jwt(JwtError::TokenTooLarge {
                actual: parts.claims_b64().len(),
                max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
            }));
        }
        if parts.sig_b64().len() > DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES {
            return Err(AuthError::Jwt(JwtError::TokenTooLarge {
                actual: parts.sig_b64().len(),
                max: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
            }));
        }
        let validated_header = match ValidatedJwtHeader::validate(
            parts.header_b64(),
            JwkAlgorithm::SUPPORTED_ALGORITHMS,
            policy,
        ) {
            Ok(header) => header,
            Err(JwtError::MissingKeyId) => return Err(AuthError::Jwks(JwksError::MissingKeyId)),
            Err(err) => return Err(AuthError::Jwt(err)),
        };
        let kid = validated_header.kid().ok_or(JwksError::MissingKeyId)?;

        // المسار السريع (قراءة لقطة Arc من watch دون قفل تحديث): المفتاح موجود في ذاكرة التخزين المؤقت.
        let snapshot = Arc::clone(&*self.keys_tx.borrow());
        if let Some(entry) = snapshot.get(kid) {
            return Self::verify_with_entry(parts, validated_header, entry, policy, revocations);
        }

        // المسار البطيء (kid مجهول): تسلسل أحادي الرحلة عبر tokio::sync::Mutex دون حجب القارئين.
        let mut last_refresh = self.refresh_gate.lock().await;

        let latest = Arc::clone(&*self.keys_tx.borrow());
        if let Some(entry) = latest.get(kid) {
            drop(last_refresh);
            return Self::verify_with_entry(parts, validated_header, entry, policy, revocations);
        }

        if let Some(last_ts) = *last_refresh
            && self.clock.now().saturating_duration_since(last_ts) < self.cooldown
        {
            return Err(AuthError::Jwks(JwksError::UnknownKeyId(
                InlineLabel::from_str_trunc(kid),
            )));
        }

        // أمان ضد الإلغاء مقابل تضخيم الفشل: لا نسجّل وقت التبريد قبل `.await` (فإلغاء المستقبل
        // تحت `TimeoutLayer` يترك `last_refresh` دون تغيير)، لكن فور اكتمال `fetch_jwks().await`
        // نختم التبريد مباشرةً قبل `?` وقبل فحص صحة اللقطة حتى لا تتسبّب الأخطاء أو الحمولة
        // المشوَّهة في إغراق مزوّد الهوية.
        let fetch_res = self.provider.fetch_jwks().await;
        *last_refresh = Some(self.clock.now());
        let refreshed = fetch_res?;

        // منع مسح ذاكرة تخزين مؤقت JWKS الصالح: نرفض اللقطة التي تتجاوز `max_keys` أو الفارغة أو التي تحوي
        // `kid` فارغًا أو غير آمن أو مكررًا قبل `send_replace` حتى تبقى المفاتيح المخزَّنة الصالحة تعمل دون انقطاع.
        let next_keys = build_validated_jwks_map(refreshed, false, self.max_keys)?;

        let new_snapshot = Arc::new(next_keys);
        self.keys_tx.send_replace(Arc::clone(&new_snapshot));
        drop(last_refresh);

        let entry = new_snapshot.get(kid).ok_or_else(|| {
            AuthError::Jwks(JwksError::UnknownKeyId(InlineLabel::from_str_trunc(kid)))
        })?;

        Self::verify_with_entry(parts, validated_header, entry, policy, revocations)
    }

    fn verify_with_entry(
        parts: SplitJwtParts<'_>,
        validated_header: ValidatedJwtHeader<'_>,
        entry: &JwkKeyMaterial,
        policy: &JwtValidationPolicy<'_>,
        revocations: Option<&dyn RevocationStore>,
    ) -> Result<JwtClaims, AuthError> {
        // تثبيت الخوارزمية وفق المفتاح العام الموثوق في JWKS لا وفق ترويسة الرمز غير الموثوقة.
        if validated_header.alg() != entry.alg.as_str() {
            return Err(AuthError::Jwt(JwtError::DisallowedAlgorithm(
                InlineLabel::from_str_trunc(validated_header.alg()),
            )));
        }

        match entry.alg {
            JwkAlgorithm::EdDsa => verify_eddsa_signature_and_claims_with_hook(
                parts,
                validated_header,
                &entry.verifying_key,
                policy,
                |claims| {
                    if let Some(store) = revocations {
                        enforce_jti_revocation(
                            claims.jti().unwrap_or(""),
                            policy.now_unix(),
                            policy.exp_nbf_leeway_secs(),
                            store,
                        )?;
                    }
                    Ok(())
                },
            ),
        }
    }
}

#[cfg(test)]
#[path = "jwks_tests.rs"]
mod tests;
