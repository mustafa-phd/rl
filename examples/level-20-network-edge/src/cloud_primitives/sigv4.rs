//! توقيع والتحقق من روابط `S3` مسبقة التوقيع وفق اشتقاق `AWS SigV4` القياسي ذي 4 خطوات
//! وسقف الصلاحية 7 أيام (`604_800` ثانية) وربط `content_sha256` وحالة نوعية مختومة (`Sealed Typestate`).

use super::CloudPrimitivesError;
use crate::cmp_ascii_case_insensitive;
use secret_primitives::hmac_framing::{
    compute_hs256_mac_length_prefixed, finalize_hmac_digest, init_hmac_sha256,
};
use secret_primitives::{CtDigest32, SecretBuffer};
use sha2::digest::Update as _;
use std::marker::PhantomData;

/// الحد الأقصى القياسي لمدة صلاحية رابط `AWS S3` مسبق التوقيع (7 أيام = `604_800` ثانية).
pub const MAX_SIGV4_EXPIRES_SECS: u64 = 604_800;
/// الحد الأقصى لعدد الترويسات الموقّعة في طلب `SigV4`.
pub const MAX_SIGNED_HEADERS: usize = 64;
/// الحد الأقصى لإجمالي بايتات الترويسات الموقّعة المطبَّعة (شاملًا فواصل `;`).
pub const MAX_SIGNED_HEADERS_BYTES: usize = 4_096;

mod sealed {
    pub trait Sealed {}
}

/// سمة حالة مختومة (`Sealed Trait`) لطلبات `S3` مسبقة التوقيع تمنع تجاوز التحقق وقت الترجمة.
///
/// ```compile_fail,E0277
/// use level_20_network_edge::cloud_primitives::SigV4State;
///
/// struct ForgedSigV4;
/// // ❌ لا يُترجم: السمة SigV4State مختومة ولا يمكن تطبيقها خارج الحزمة
/// impl SigV4State for ForgedSigV4 {}
/// ```
pub trait SigV4State: sealed::Sealed {}

/// حالة طلب `S3` قبل التحقق التشفيري من توقيع `SigV4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsignedS3Request(());

/// حالة طلب `S3` بعد التحقق التشفيري من `SigV4` والنطاق و`content_sha256` ونافذة الصلاحية.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedS3Request(());

impl sealed::Sealed for UnsignedS3Request {}
impl sealed::Sealed for VerifiedS3Request {}
impl SigV4State for UnsignedS3Request {}
impl SigV4State for VerifiedS3Request {}

/// مظروف طلب `S3` مسبق التوقيع محمي بحالة نوعية مختومة (`UnsignedS3Request` -> `VerifiedS3Request`).
///
/// غير قابل للنسخ أو الاستنساخ (`!Copy` و`!Clone`) ليُستهلك بالقيمة مرة واحدة فقط عند تنفيذ عملية الكائن.
///
/// ```compile_fail,E0599
/// use level_20_network_edge::cloud_primitives::{
///     PresignedS3SignInput, PresignedS3Target, S3PresignedEnvelope, SigV4Scope, SigV4Signer,
///     SigV4ValidityWindow, sign_presigned_s3_request,
/// };
///
/// let signer = SigV4Signer::new([0xA5u8; 32]);
/// let req = sign_presigned_s3_request(
///     &signer,
///     PresignedS3SignInput {
///         scope: SigV4Scope { date_scope: "20261227", region: "eu-central-1" },
///         target: PresignedS3Target {
///             method: "GET",
///             bucket: "edge-artifacts",
///             key: "releases/v1.bin",
///             content_sha256: "UNSIGNED-PAYLOAD",
///         },
///         signed_headers: &["host"],
///         validity: SigV4ValidityWindow { issued_at: 100, expires_at: 1_000 },
///     },
/// ).unwrap();
/// let unverified = S3PresignedEnvelope::from_unverified(&req);
/// // ❌ لا يُترجم: لا يمكن قراءة authorized_key قبل اجتياز التحقق إلى VerifiedS3Request
/// let _ = unverified.authorized_key();
/// ```
///
/// ```compile_fail,E0382
/// use level_20_network_edge::cloud_primitives::{
///     PresignedS3SignInput, PresignedS3Target, PresignedS3VerifyInput, SigV4Scope, SigV4Signer,
///     SigV4ValidityWindow, sign_presigned_s3_request, verify_presigned_s3_request,
/// };
///
/// let signer = SigV4Signer::new([0xA5u8; 32]);
/// let scope = SigV4Scope { date_scope: "20261227", region: "eu-central-1" };
/// let target = PresignedS3Target {
///     method: "GET",
///     bucket: "edge-artifacts",
///     key: "releases/v1.bin",
///     content_sha256: "UNSIGNED-PAYLOAD",
/// };
/// let req = sign_presigned_s3_request(
///     &signer,
///     PresignedS3SignInput {
///         scope,
///         target,
///         signed_headers: &["host"],
///         validity: SigV4ValidityWindow { issued_at: 100, expires_at: 1_000 },
///     },
/// ).unwrap();
/// let verified = verify_presigned_s3_request(
///     &signer,
///     &req,
///     PresignedS3VerifyInput { scope, target, now: 500 },
/// ).unwrap();
/// let _first = verified.execute_once(|_, _, key, _| key.len());
/// // ❌ لا يُترجم (E0382): المظروف الموثّق أُحادي الاستهلاك وقد نُقلت ملكيته بالفعل
/// let _second = verified.execute_once(|_, _, key, _| key.len());
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct S3PresignedEnvelope<'a, S: SigV4State> {
    method: &'a str,
    bucket: &'a str,
    key: &'a str,
    content_sha256: &'a str,
    _state: PhantomData<fn() -> S>,
}

impl<'a> S3PresignedEnvelope<'a, UnsignedS3Request> {
    pub fn from_unverified(req: &'a PresignedS3Request) -> Self {
        Self {
            method: req.method(),
            bucket: req.bucket(),
            key: req.key(),
            content_sha256: req.content_sha256(),
            _state: PhantomData,
        }
    }
}

impl<'a> S3PresignedEnvelope<'a, VerifiedS3Request> {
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

    /// يستهلك مظروف `S3` الموثّق بالقيمة لتنفيذ عملية كائن واحدة مخوَّلة فقط،
    /// فيمنع المترجم إعادة استخدام المظروف أو نسخه بعد الاستهلاك (`E0382`).
    pub fn execute_once<T>(
        self,
        action: impl FnOnce(&'a str, &'a str, &'a str, &'a str) -> T,
    ) -> T {
        action(self.method, self.bucket, self.key, self.content_sha256)
    }
}

/// موقّع ومُدقّق `AWS SigV4` يحفظ المفتاح السري داخل `SecretBuffer` (`ZeroizeOnDrop`)
/// ويشتق المفاتيح الوسطية داخل `CtDigest32` دون أي نسخ خام على المكدس.
#[derive(Debug)]
pub struct SigV4Signer {
    prefixed_secret_key: SecretBuffer,
}

impl SigV4Signer {
    pub fn new(secret_key: [u8; 32]) -> Self {
        Self::from_secret_bytes(&secret_key)
    }

    /// يُنشئ موقّعًا من مفتاح سري بطول متغير (يدعم مفاتيح `AWS` القياسية مثل 40 بايت)
    /// مع تثبيت بادئة `"AWS4"` مسبقًا داخل `SecretBuffer` لمنع أي تخصيص على الكومة عند التحقق.
    pub fn from_secret_bytes(secret_key: &[u8]) -> Self {
        let mut prefixed = Vec::with_capacity(4 + secret_key.len());
        prefixed.extend_from_slice(b"AWS4");
        prefixed.extend_from_slice(secret_key);
        Self {
            prefixed_secret_key: SecretBuffer::new(prefixed),
        }
    }

    /// يشتق مفتاح التوقيع `kSigning` وفق الخطوات الأربع القياسية لـ `AWS SigV4`:
    /// `kDate = HMAC("AWS4" || secret, date)` -> `kRegion = HMAC(kDate, region)`
    /// -> `kService = HMAC(kRegion, service)` -> `kSigning = HMAC(kService, "aws4_request")`.
    pub fn derive_signing_key(
        &self,
        date_scope: &str,
        region: &str,
        service: &str,
    ) -> Result<CtDigest32, CloudPrimitivesError> {
        for field in [date_scope, region, service] {
            if has_forbidden_sigv4_bytes(field) {
                return Err(CloudPrimitivesError::InvalidSigV4Input);
            }
        }

        let mut k_date_mac = init_hmac_sha256(self.prefixed_secret_key.as_slice());
        k_date_mac.update(date_scope.as_bytes());
        let k_date = finalize_hmac_digest(k_date_mac);

        let mut k_region_mac = init_hmac_sha256(k_date.as_slice());
        k_region_mac.update(region.as_bytes());
        let k_region = finalize_hmac_digest(k_region_mac);

        let mut k_service_mac = init_hmac_sha256(k_region.as_slice());
        k_service_mac.update(service.as_bytes());
        let k_service = finalize_hmac_digest(k_service_mac);

        let mut k_signing_mac = init_hmac_sha256(k_service.as_slice());
        k_signing_mac.update(b"aws4_request");
        Ok(finalize_hmac_digest(k_signing_mac))
    }

    fn compute_mac(
        &self,
        scope: SigV4Scope<'_>,
        target: PresignedS3Target<'_>,
        signed_headers: &str,
        validity: SigV4ValidityWindow,
    ) -> Result<CtDigest32, CloudPrimitivesError> {
        if signed_headers.is_empty() || signed_headers.len() > MAX_SIGNED_HEADERS_BYTES {
            return Err(CloudPrimitivesError::InvalidSigV4Input);
        }
        for field in [
            scope.date_scope,
            scope.region,
            target.method,
            target.bucket,
            target.key,
            target.content_sha256,
            signed_headers,
        ] {
            if has_forbidden_sigv4_bytes(field) {
                return Err(CloudPrimitivesError::InvalidSigV4Input);
            }
        }
        let signing_key = self.derive_signing_key(scope.date_scope, scope.region, "s3")?;
        let issued_be = validity.issued_at.to_be_bytes();
        let exp_be = validity.expires_at.to_be_bytes();
        Ok(compute_hs256_mac_length_prefixed(
            signing_key.as_slice(),
            &[
                b"level20-s3-presign-v2",
                target.method.as_bytes(),
                target.bucket.as_bytes(),
                target.key.as_bytes(),
                target.content_sha256.as_bytes(),
                signed_headers.as_bytes(),
                &issued_be,
                &exp_be,
            ],
        ))
    }
}

fn has_forbidden_sigv4_bytes(field: &str) -> bool {
    field
        .as_bytes()
        .iter()
        .any(|&b| b == b'\r' || b == b'\n' || b == 0)
}

fn is_sigv4_header_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn validate_sigv4_header_name(header: &str) -> Result<&str, CloudPrimitivesError> {
    if has_forbidden_sigv4_bytes(header) {
        return Err(CloudPrimitivesError::InvalidSigV4Input);
    }
    let trimmed = header.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(is_sigv4_header_tchar) {
        return Err(CloudPrimitivesError::InvalidSigV4Input);
    }
    Ok(trimmed)
}

fn validate_and_dedup_signed_headers<'a>(
    raw: &[&'a str],
    buf: &mut [&'a str; MAX_SIGNED_HEADERS],
) -> Result<(usize, usize), CloudPrimitivesError> {
    if raw.is_empty() || raw.len() > MAX_SIGNED_HEADERS {
        return Err(CloudPrimitivesError::InvalidSigV4Input);
    }
    let mut raw_bytes = 0usize;
    for (idx, &header) in raw.iter().enumerate() {
        let trimmed = validate_sigv4_header_name(header)?;
        raw_bytes = raw_bytes
            .checked_add(trimmed.len())
            .and_then(|bytes| bytes.checked_add(usize::from(idx > 0)))
            .ok_or(CloudPrimitivesError::InvalidSigV4Input)?;
        if raw_bytes > MAX_SIGNED_HEADERS_BYTES {
            return Err(CloudPrimitivesError::InvalidSigV4Input);
        }
        if let Some(slot) = buf.get_mut(idx) {
            *slot = trimmed;
        }
    }
    let slice = buf
        .get_mut(..raw.len())
        .ok_or(CloudPrimitivesError::InvalidSigV4Input)?;
    slice.sort_unstable_by(|left, right| cmp_ascii_case_insensitive(left, right));
    let mut unique = 0usize;
    let mut total_len = 0usize;
    for idx in 0..slice.len() {
        let Some(&current) = slice.get(idx) else {
            break;
        };
        let is_dup = unique
            .checked_sub(1)
            .and_then(|prev| slice.get(prev))
            .is_some_and(|prev| current.eq_ignore_ascii_case(prev));
        if !is_dup {
            total_len += current.len() + usize::from(unique > 0);
            if let Some(dst) = slice.get_mut(unique) {
                *dst = current;
            }
            unique += 1;
        }
    }
    Ok((unique, total_len))
}

/// يطبّع ويرتّب ويزيل تكرار ترويسات `SigV4` الموقّعة (حتى 64 ترويسة و4096 بايت) موضعيًا على المكدس
/// ويكتبها بحروف صغيرة مفصولة بـ `;` داخل `out_buf` بصفر تخصيص على الكومة.
pub fn canonicalize_signed_headers_into<'a>(
    headers: &[&str],
    out_buf: &'a mut [u8],
) -> Result<&'a str, CloudPrimitivesError> {
    let mut stack_headers = [""; MAX_SIGNED_HEADERS];
    let (unique, total_len) = validate_and_dedup_signed_headers(headers, &mut stack_headers)?;
    if total_len > out_buf.len() {
        return Err(CloudPrimitivesError::InvalidSigV4Input);
    }
    let unique_headers = stack_headers
        .get(..unique)
        .ok_or(CloudPrimitivesError::InvalidSigV4Input)?;
    let mut written = 0usize;
    for (idx, header) in unique_headers.iter().enumerate() {
        if idx > 0 {
            let slot = out_buf
                .get_mut(written)
                .ok_or(CloudPrimitivesError::InvalidSigV4Input)?;
            *slot = b';';
            written += 1;
        }
        for byte in header.bytes() {
            let slot = out_buf
                .get_mut(written)
                .ok_or(CloudPrimitivesError::InvalidSigV4Input)?;
            *slot = byte.to_ascii_lowercase();
            written += 1;
        }
    }
    let written_slice = out_buf
        .get(..written)
        .ok_or(CloudPrimitivesError::InvalidSigV4Input)?;
    std::str::from_utf8(written_slice).map_err(|_| CloudPrimitivesError::InvalidSigV4Input)
}

fn canonicalize_signed_headers(headers: &[&str]) -> Result<String, CloudPrimitivesError> {
    let mut stack_headers = [""; MAX_SIGNED_HEADERS];
    let (unique, total_len) = validate_and_dedup_signed_headers(headers, &mut stack_headers)?;
    let mut out = String::with_capacity(total_len);
    for (idx, header) in stack_headers
        .get(..unique)
        .unwrap_or(&[])
        .iter()
        .enumerate()
    {
        if idx > 0 {
            out.push(';');
        }
        out.extend(header.chars().map(|ch| ch.to_ascii_lowercase()));
    }
    Ok(out)
}

/// نطاق اشتقاق مفتاح `AWS SigV4` المقترض (التاريخ والمنطقة) بصفر تخصيص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigV4Scope<'a> {
    pub date_scope: &'a str,
    pub region: &'a str,
}

/// هدف عملية `S3` المقترض (الطريقة، الدلو، المفتاح، وبصمة المحتوى) بصفر تخصيص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresignedS3Target<'a> {
    pub method: &'a str,
    pub bucket: &'a str,
    pub key: &'a str,
    pub content_sha256: &'a str,
}

/// نافذة صلاحية توقيع `SigV4` (`issued_at` و`expires_at` بالثواني).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigV4ValidityWindow {
    pub issued_at: u64,
    pub expires_at: u64,
}

/// مدخلات توقيع رابط `S3` مسبق التوقيع بحقول مسمّاة ومقترضة بصفر تخصيص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresignedS3SignInput<'a> {
    pub scope: SigV4Scope<'a>,
    pub target: PresignedS3Target<'a>,
    pub signed_headers: &'a [&'a str],
    pub validity: SigV4ValidityWindow,
}

/// مدخلات التحقق من رابط `S3` مسبق التوقيع بحقول مسمّاة ومقترضة بصفر تخصيص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresignedS3VerifyInput<'a> {
    pub scope: SigV4Scope<'a>,
    pub target: PresignedS3Target<'a>,
    pub now: u64,
}

/// أجزاء سلكية لبناء [`PresignedS3Request`] بحقول مسمّاة بدل قائمة معاملات موضعية طويلة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresignedS3WireParts<'a> {
    pub target: PresignedS3Target<'a>,
    pub signed_headers: &'a str,
    pub validity: SigV4ValidityWindow,
    pub signature: [u8; 32],
}

/// طلب رابط مسبق التوقيع بنمط `AWS SigV4` بحقول خاصة وتوقيع محجوب في `Debug`.
#[derive(Debug, PartialEq, Eq)]
pub struct PresignedS3Request {
    method: String,
    bucket: String,
    key: String,
    content_sha256: String,
    signed_headers: String,
    issued_at: u64,
    expires_at: u64,
    signature: CtDigest32,
}

impl PresignedS3Request {
    pub fn from_wire_parts(parts: PresignedS3WireParts<'_>) -> Self {
        Self {
            method: parts.target.method.to_owned(),
            bucket: parts.target.bucket.to_owned(),
            key: parts.target.key.to_owned(),
            content_sha256: parts.target.content_sha256.to_owned(),
            signed_headers: parts.signed_headers.to_owned(),
            issued_at: parts.validity.issued_at,
            expires_at: parts.validity.expires_at,
            signature: CtDigest32::new(parts.signature),
        }
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn content_sha256(&self) -> &str {
        &self.content_sha256
    }

    pub fn signed_headers(&self) -> &str {
        &self.signed_headers
    }

    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn signature_bytes(&self) -> &[u8; 32] {
        self.signature.as_bytes()
    }
}

/// يحسب توقيع `SigV4` والترويسات المطبَّعة داخل مخزن مكدس `headers_buf` بصفر تخصيص على الكومة.
pub fn sign_presigned_s3_signature_into<'a>(
    signer: &SigV4Signer,
    input: PresignedS3SignInput<'_>,
    headers_buf: &'a mut [u8],
) -> Result<(CtDigest32, &'a str), CloudPrimitivesError> {
    let validity = input.validity;
    if validity.expires_at <= validity.issued_at
        || validity.expires_at - validity.issued_at > MAX_SIGV4_EXPIRES_SECS
    {
        return Err(CloudPrimitivesError::PresignedExpirationTooLong {
            duration_secs: validity.expires_at.saturating_sub(validity.issued_at),
            max_secs: MAX_SIGV4_EXPIRES_SECS,
        });
    }
    let canonical_headers = canonicalize_signed_headers_into(input.signed_headers, headers_buf)?;
    let signature = signer.compute_mac(input.scope, input.target, canonical_headers, validity)?;
    Ok((signature, canonical_headers))
}

/// يوقّع طلب `S3` مسبق التوقيع عبر [`SigV4Signer`] مع فرض سقف 7 أيام (`604_800` ثانية)
/// وربط `content_sha256` والترويسات الموقّعة.
pub fn sign_presigned_s3_request(
    signer: &SigV4Signer,
    input: PresignedS3SignInput<'_>,
) -> Result<PresignedS3Request, CloudPrimitivesError> {
    let validity = input.validity;
    if validity.expires_at <= validity.issued_at
        || validity.expires_at - validity.issued_at > MAX_SIGV4_EXPIRES_SECS
    {
        return Err(CloudPrimitivesError::PresignedExpirationTooLong {
            duration_secs: validity.expires_at.saturating_sub(validity.issued_at),
            max_secs: MAX_SIGV4_EXPIRES_SECS,
        });
    }
    for field in [
        input.scope.date_scope,
        input.scope.region,
        input.target.method,
        input.target.bucket,
        input.target.key,
        input.target.content_sha256,
    ] {
        if has_forbidden_sigv4_bytes(field) {
            return Err(CloudPrimitivesError::InvalidSigV4Input);
        }
    }
    let canonical_headers = canonicalize_signed_headers(input.signed_headers)?;
    let signature = signer.compute_mac(input.scope, input.target, &canonical_headers, validity)?;
    Ok(PresignedS3Request {
        method: input.target.method.to_string(),
        bucket: input.target.bucket.to_string(),
        key: input.target.key.to_string(),
        content_sha256: input.target.content_sha256.to_string(),
        signed_headers: canonical_headers,
        issued_at: validity.issued_at,
        expires_at: validity.expires_at,
        signature,
    })
}

/// يتحقق من رابط `S3` مسبق التوقيع بالترتيب الآمن: التوقيع التشفيري أولًا، ثم النطاق و`content_sha256`،
/// ثم سقف الأيام السبعة (`7` أيام) ونافذة الزمن، ويعيد مظروفًا مختومًا [`S3PresignedEnvelope<VerifiedS3Request>`].
pub fn verify_presigned_s3_request<'a>(
    signer: &SigV4Signer,
    req: &'a PresignedS3Request,
    input: PresignedS3VerifyInput<'_>,
) -> Result<S3PresignedEnvelope<'a, VerifiedS3Request>, CloudPrimitivesError> {
    let req_target = PresignedS3Target {
        method: &req.method,
        bucket: &req.bucket,
        key: &req.key,
        content_sha256: &req.content_sha256,
    };
    let req_validity = SigV4ValidityWindow {
        issued_at: req.issued_at,
        expires_at: req.expires_at,
    };
    let expected =
        signer.compute_mac(input.scope, req_target, &req.signed_headers, req_validity)?;
    if req.signature != expected {
        return Err(CloudPrimitivesError::InvalidPresignedSignature);
    }
    if !req.signed_headers.split(';').any(|h| h == "host") {
        return Err(CloudPrimitivesError::InvalidSigV4Input);
    }
    if req.method != input.target.method
        || req.bucket != input.target.bucket
        || req.key != input.target.key
        || req.content_sha256 != input.target.content_sha256
    {
        return Err(CloudPrimitivesError::InvalidPresignedSignature);
    }
    if req.expires_at <= req.issued_at || req.expires_at - req.issued_at > MAX_SIGV4_EXPIRES_SECS {
        return Err(CloudPrimitivesError::PresignedExpirationTooLong {
            duration_secs: req.expires_at.saturating_sub(req.issued_at),
            max_secs: MAX_SIGV4_EXPIRES_SECS,
        });
    }
    if input.now < req.issued_at || req.expires_at <= input.now {
        return Err(CloudPrimitivesError::PresignedExpired {
            expires_at: req.expires_at,
            now: input.now,
        });
    }
    Ok(S3PresignedEnvelope {
        method: req.method.as_str(),
        bucket: req.bucket.as_str(),
        key: req.key.as_str(),
        content_sha256: req.content_sha256.as_str(),
        _state: PhantomData,
    })
}
