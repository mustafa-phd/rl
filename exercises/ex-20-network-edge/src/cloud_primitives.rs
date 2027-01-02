//! تمارين الدرس 20.8: قرار الطابور و`DLQ`، تعويض `Saga`، وحارس روابط `S3` المسبقة التوقيع (`SigV4`).

use core::marker::PhantomData;
use secret_primitives::CtDigest32;
use secret_primitives::hmac_framing::DomainHmacVerifier;

/// الحد الأقصى القياسي لمدة صلاحية رابط `AWS S3` مسبق التوقيع (7 أيام = `604_800` ثانية).
pub const MAX_SIGV4_EXPIRES_SECS: u64 = 604_800;

/// أخطاء تمارين الطوابير وسير العمل وتخزين الكائنات `S3`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudDrillError {
    /// فشل التحقق التشفيري ثابت الزمن من وسم `SigV4 HMAC` للرابط مسبق التوقيع.
    InvalidSignature,
    /// طريقة `HTTP` أو الدلو أو المفتاح أو `content_sha256` لا يطابق النطاق الموقّع.
    ScopeMismatch,
    /// مدة صلاحية الرابط غير صالحة (`expires_at <= issued_at`) أو تتجاوز سقف 7 أيام (`MAX_SIGV4_EXPIRES_SECS`).
    ExpirationTooLong,
    /// الرابط لم يبدأ وقته بعد (`now < issued_at`) أو انتهت صلاحيته (`expires_at <= now`).
    PresignedExpired,
    /// يحتوي أحد حقول الطلب الموقّع (`method`/`bucket`/`key`/`content_sha256`) على `CR`/`LF`/`NUL`.
    InvalidInput,
}

impl core::fmt::Display for CloudDrillError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidSignature => f.write_str("S3 presigned SigV4 HMAC verification failed"),
            Self::ScopeMismatch => {
                f.write_str("S3 presigned URL method/bucket/key/content_sha256 mismatch")
            }
            Self::ExpirationTooLong => f.write_str(
                "S3 presigned URL TTL is invalid or exceeds 7-day MAX_SIGV4_EXPIRES_SECS",
            ),
            Self::PresignedExpired => {
                f.write_str("S3 presigned URL is not yet valid or has expired")
            }
            Self::InvalidInput => {
                f.write_str("S3 presigned SigV4 input contains forbidden CR/LF/NUL byte")
            }
        }
    }
}

impl core::error::Error for CloudDrillError {}

mod sealed {
    pub trait Sealed {}
}

/// سمة حالة مختومة (`Sealed Trait`) لطلبات `S3` مسبقة التوقيع تمنع تزوير شاهد التحقق وقت الترجمة.
///
/// ```compile_fail,E0277
/// use ex_20_network_edge::cloud_primitives::S3PresignedState;
///
/// struct ForgedS3State;
/// // ❌ لا يُترجم: السمة S3PresignedState مختومة ولا يمكن تطبيقها خارج الحزمة
/// impl S3PresignedState for ForgedS3State {}
/// ```
pub trait S3PresignedState: sealed::Sealed {}

/// حالة طلب `S3` قبل اجتياز التحقق التشفيري من `SigV4` والنطاق وسقف الصلاحية.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsignedS3Scope(());

/// حالة طلب `S3` بعد اجتياز التحقق التشفيري من `SigV4` والنطاق و`content_sha256` ونافذة الصلاحية.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedS3Scope(());

impl sealed::Sealed for UnsignedS3Scope {}
impl sealed::Sealed for VerifiedS3Scope {}
impl S3PresignedState for UnsignedS3Scope {}
impl S3PresignedState for VerifiedS3Scope {}

/// شاهد طلب `S3` مسبق التوقيع محمي بحالة نوعية مختومة (`UnsignedS3Scope` -> `VerifiedS3Scope`).
///
/// غير قابل للنسخ أو الاستنساخ (`!Copy` و`!Clone`) وجميع حقوله خاصة لمنع التزوير وإعادة الاستهلاك.
///
/// ```compile_fail,E0451
/// use core::marker::PhantomData;
/// use ex_20_network_edge::cloud_primitives::{S3PresignedWitness, VerifiedS3Scope};
///
/// // ❌ لا يُترجم: حقول S3PresignedWitness خاصة ولا يمكن تزوير شاهد موثّق مباشرةً
/// let _forged: S3PresignedWitness<'_, VerifiedS3Scope> = S3PresignedWitness {
///     method: "GET",
///     bucket: "docs",
///     key: "secret.pdf",
///     content_sha256: "e3b0c442",
///     _state: PhantomData,
/// };
/// ```
///
/// ```compile_fail,E0599
/// use ex_20_network_edge::cloud_primitives::{S3PresignSigner, S3PresignedWitness};
///
/// let signer = S3PresignSigner::new([0xA5u8; 32]);
/// let req = signer.sign("GET", "docs", "a/b.pdf", "sha256:abc", 100, 1_000);
/// let unverified = S3PresignedWitness::from_unverified(&req);
/// // ❌ لا يُترجم: لا يمكن قراءة authorized_key قبل اجتياز check_s3_presigned_scope
/// let _ = unverified.authorized_key();
/// ```
///
/// ```compile_fail,E0382
/// use ex_20_network_edge::cloud_primitives::{
///     S3PresignSigner, S3PresignedScopeTarget, check_s3_presigned_scope,
/// };
///
/// let signer = S3PresignSigner::new([0xA5u8; 32]);
/// let req = signer.sign("GET", "docs", "a/b.pdf", "sha256:abc", 100, 1_000);
/// let verified = check_s3_presigned_scope(
///     &signer,
///     &req,
///     S3PresignedScopeTarget {
///         method: "GET",
///         bucket: "docs",
///         key: "a/b.pdf",
///         content_sha256: "sha256:abc",
///     },
///     500,
/// )
/// .unwrap();
/// let _first = verified.execute_once(|_, _, key, _| key.len());
/// // ❌ لا يُترجم (E0382): الشاهد الموثّق أُحادي الاستهلاك وقد نُقلت ملكيته بالفعل
/// let _second = verified.execute_once(|_, _, key, _| key.len());
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct S3PresignedWitness<'a, S: S3PresignedState> {
    method: &'a str,
    bucket: &'a str,
    key: &'a str,
    content_sha256: &'a str,
    _state: PhantomData<fn() -> S>,
}

impl<'a> S3PresignedWitness<'a, UnsignedS3Scope> {
    /// يُنشئ مظروفًا غير موثّق من طلب `S3` وارد قبل التحقق التشفيري.
    pub const fn from_unverified(req: &'a S3PresignedRequest<'a>) -> Self {
        Self {
            method: req.method,
            bucket: req.bucket,
            key: req.key,
            content_sha256: req.content_sha256,
            _state: PhantomData,
        }
    }
}

impl<'a> S3PresignedWitness<'a, VerifiedS3Scope> {
    pub const fn authorized_method(&self) -> &'a str {
        self.method
    }

    pub const fn authorized_bucket(&self) -> &'a str {
        self.bucket
    }

    pub const fn authorized_key(&self) -> &'a str {
        self.key
    }

    pub const fn content_sha256(&self) -> &'a str {
        self.content_sha256
    }

    /// يستهلك الشاهد الموثّق بالقيمة لتنفيذ عملية كائن واحدة مخوَّلة فقط (`!Copy` و`!Clone`).
    pub fn execute_once<T>(
        self,
        action: impl FnOnce(&'a str, &'a str, &'a str, &'a str) -> T,
    ) -> T {
        action(self.method, self.bucket, self.key, self.content_sha256)
    }
}

/// طلب `S3` مسبق التوقيع وارد من الشبكة يحمل النطاق و`content_sha256` ونافذة الصلاحية ووسم `SigV4 HMAC`.
#[derive(Debug, PartialEq, Eq)]
pub struct S3PresignedRequest<'a> {
    pub method: &'a str,
    pub bucket: &'a str,
    pub key: &'a str,
    pub content_sha256: &'a str,
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature: CtDigest32,
}

/// موقّع ومُدقّق `SigV4 HMAC` لتمارين `S3` مبني فوق [`DomainHmacVerifier`] (`ZeroizeOnDrop` وزمن ثابت وصفر تخصيص).
#[derive(Debug)]
pub struct S3PresignSigner {
    verifier: DomainHmacVerifier,
}

impl S3PresignSigner {
    /// يُنشئ موقّعًا جديدًا بمفتاح سري بطول 32 بايت معزول النطاق ومصفّر تلقائيًا عند التحرير.
    pub const fn new(secret_key: [u8; 32]) -> Self {
        Self {
            verifier: DomainHmacVerifier::new(
                b"level20-ex-s3-presign-v1",
                "S3PresignSigner",
                secret_key,
            ),
        }
    }

    /// يحسب وسم `HMAC-SHA256` المسبوق بالطول بصفر تخصيص فوق جميع حقول طلب `S3` الموقّع.
    pub fn compute_mac(
        &self,
        method: &str,
        bucket: &str,
        key: &str,
        content_sha256: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> CtDigest32 {
        let issued_be = issued_at.to_be_bytes();
        let expires_be = expires_at.to_be_bytes();
        self.verifier.compute_tag(&[
            method.as_bytes(),
            bucket.as_bytes(),
            key.as_bytes(),
            content_sha256.as_bytes(),
            &issued_be,
            &expires_be,
        ])
    }

    /// يتحقق بزمن ثابت وبصفر تخصيص من وسم `SigV4 HMAC` المرفق مع `req`.
    pub fn verify_mac(&self, req: &S3PresignedRequest<'_>) -> bool {
        let issued_be = req.issued_at.to_be_bytes();
        let expires_be = req.expires_at.to_be_bytes();
        self.verifier.verify_tag(
            &[
                req.method.as_bytes(),
                req.bucket.as_bytes(),
                req.key.as_bytes(),
                req.content_sha256.as_bytes(),
                &issued_be,
                &expires_be,
            ],
            req.signature.as_bytes(),
        )
    }

    /// يوقّع طلب `S3` مسبق التوقيع لاستخدامه في الاختبارات والمحاكاة.
    pub fn sign<'a>(
        &self,
        method: &'a str,
        bucket: &'a str,
        key: &'a str,
        content_sha256: &'a str,
        issued_at: u64,
        expires_at: u64,
    ) -> S3PresignedRequest<'a> {
        let signature =
            self.compute_mac(method, bucket, key, content_sha256, issued_at, expires_at);
        S3PresignedRequest {
            method,
            bucket,
            key,
            content_sha256,
            issued_at,
            expires_at,
            signature,
        }
    }
}

/// قرار جدولة رسالة في طابور موثوق.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueDisposition {
    /// الرسالة ما زالت مخفية داخل مهلة الظهور (`Visibility Timeout`).
    StillHidden,
    /// استأجر الرسالة للمعالجة.
    LeaseNow,
    /// استنفدت المحاولات ويجب عزلها في طابور الرسائل الميتة (`DLQ`).
    MoveToDlq,
}

/// التمرين 24 (درس 20.8): حدّد مصير رسالة في الطابور بصفر تخصيص:
/// - إذا كان `visible_at > now` أعد `QueueDisposition::StillHidden`.
/// - وإلا إذا كان `attempts >= max_attempts` أعد `QueueDisposition::MoveToDlq`.
/// - وإلا أعد `QueueDisposition::LeaseNow`.
pub fn decide_queue_disposition(
    _attempts: u32,
    _max_attempts: u32,
    _visible_at: u64,
    _now: u64,
) -> QueueDisposition {
    todo!("حدّد مصير رسالة الطابور بين الإخفاء والاستئجار والعزل في DLQ")
}

/// التمرين 25 (درس 20.8): ابنِ خطة تعويض `Saga` للخطوات المكتملة قبل الفشل:
/// - أعد متجهًا بأسماء إجراءات التعويض بالترتيب العكسي لـ `completed_compensations`.
pub fn build_saga_compensation_plan(_completed_compensations: &[&str]) -> Vec<String> {
    todo!("أعد إجراءات تعويض Saga بالترتيب العكسي")
}

/// هدف عملية `S3` المقترض للتحقق من نطاق رابط مسبق التوقيع بحقول مسمّاة بصفر تخصيص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S3PresignedScopeTarget<'a> {
    pub method: &'a str,
    pub bucket: &'a str,
    pub key: &'a str,
    pub content_sha256: &'a str,
}

/// التمرين 26 (درس 20.8): تحقّق من رابط `S3` مسبق التوقيع بصفر تخصيص وبالترتيب الآمن المغلق على الفشل:
/// 1. ارفض أي حقل في `req` أو `target` يحتوي `\r` أو `\n` أو `\0` بـ `Err(CloudDrillError::InvalidInput)`.
/// 2. تحقّق من توقيع `SigV4 HMAC` بزمن ثابت عبر [`S3PresignSigner::verify_mac`]؛
///    عند الفشل أعد `Err(CloudDrillError::InvalidSignature)` (قبل فحص النطاق أو انتهاء الصلاحية
///    لمنع تسريب أوراكل التوقيت للطلبات المزوّرة).
/// 3. تحقّق من تطابق `req.method == target.method` و`req.bucket == target.bucket`
///    و`req.key == target.key` و`req.content_sha256 == target.content_sha256`؛
///    عند الاختلاف أعد `Err(CloudDrillError::ScopeMismatch)`.
/// 4. افرض سقف الصلاحية القياسي لـ 7 أيام (`MAX_SIGV4_EXPIRES_SECS = 604_800` ثانية) بحساب خالٍ من الفيضان:
///    إذا كان `req.expires_at <= req.issued_at || req.expires_at.saturating_sub(req.issued_at) > MAX_SIGV4_EXPIRES_SECS`
///    أعد `Err(CloudDrillError::ExpirationTooLong)`.
/// 5. تحقّق من نافذة الزمن الحالية: إذا كان `now < req.issued_at || req.expires_at <= now`
///    أعد `Err(CloudDrillError::PresignedExpired)`.
/// 6. أعد شاهدًا مختومًا أُحادي الاستهلاك `Ok(S3PresignedWitness<'a, VerifiedS3Scope>)`.
pub fn check_s3_presigned_scope<'a>(
    _signer: &S3PresignSigner,
    _req: &'a S3PresignedRequest<'a>,
    _target: S3PresignedScopeTarget<'_>,
    _now: u64,
) -> Result<S3PresignedWitness<'a, VerifiedS3Scope>, CloudDrillError> {
    todo!("تحقّق من وسم SigV4 HMAC وcontent_sha256 وسقف 7 أيام وأعد شاهدًا مختومًا")
}

#[cfg(test)]
#[path = "cloud_primitives_tests.rs"]
mod tests;
