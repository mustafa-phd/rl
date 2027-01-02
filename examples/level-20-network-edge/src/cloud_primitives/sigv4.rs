//! توقيع والتحقق من روابط `S3` مسبقة التوقيع وفق اشتقاق `AWS SigV4` القياسي ذي 4 خطوات
//! وسقف الصلاحية 7 أيام (`604_800` ثانية) وربط `content_sha256` وحالة نوعية مختومة (`Sealed Typestate`).

use super::CloudPrimitivesError;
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
const MAX_STACK_SIGNED_HEADERS: usize = 16;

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
/// use level_20_network_edge::cloud_primitives::{S3PresignedEnvelope, SigV4Signer, sign_presigned_s3_request};
///
/// let signer = SigV4Signer::new([0xA5u8; 32]);
/// let req = sign_presigned_s3_request(
///     &signer,
///     "20261227",
///     "eu-central-1",
///     "GET",
///     "edge-artifacts",
///     "releases/v1.bin",
///     "UNSIGNED-PAYLOAD",
///     &["host"],
///     100,
///     1_000,
/// ).unwrap();
/// let unverified = S3PresignedEnvelope::from_unverified(&req);
/// // ❌ لا يُترجم: لا يمكن قراءة authorized_key قبل اجتياز التحقق إلى VerifiedS3Request
/// let _ = unverified.authorized_key();
/// ```
///
/// ```compile_fail,E0382
/// use level_20_network_edge::cloud_primitives::{
///     SigV4Signer, sign_presigned_s3_request, verify_presigned_s3_request,
/// };
///
/// let signer = SigV4Signer::new([0xA5u8; 32]);
/// let req = sign_presigned_s3_request(
///     &signer,
///     "20261227",
///     "eu-central-1",
///     "GET",
///     "edge-artifacts",
///     "releases/v1.bin",
///     "UNSIGNED-PAYLOAD",
///     &["host"],
///     100,
///     1_000,
/// )
/// .unwrap();
/// let verified = verify_presigned_s3_request(
///     &signer,
///     "20261227",
///     "eu-central-1",
///     &req,
///     "GET",
///     "edge-artifacts",
///     "releases/v1.bin",
///     "UNSIGNED-PAYLOAD",
///     500,
/// )
/// .unwrap();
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

    #[allow(clippy::too_many_arguments)]
    fn compute_mac(
        &self,
        date_scope: &str,
        region: &str,
        method: &str,
        bucket: &str,
        key: &str,
        content_sha256: &str,
        signed_headers: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<CtDigest32, CloudPrimitivesError> {
        for field in [
            date_scope,
            region,
            method,
            bucket,
            key,
            content_sha256,
            signed_headers,
        ] {
            if has_forbidden_sigv4_bytes(field) {
                return Err(CloudPrimitivesError::InvalidSigV4Input);
            }
        }
        let signing_key = self.derive_signing_key(date_scope, region, "s3")?;
        let issued_be = issued_at.to_be_bytes();
        let exp_be = expires_at.to_be_bytes();
        Ok(compute_hs256_mac_length_prefixed(
            signing_key.as_slice(),
            &[
                b"level20-s3-presign-v2",
                method.as_bytes(),
                bucket.as_bytes(),
                key.as_bytes(),
                content_sha256.as_bytes(),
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

fn cmp_ascii_case_insensitive(left: &str, right: &str) -> std::cmp::Ordering {
    left.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(right.bytes().map(|byte| byte.to_ascii_lowercase()))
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

fn validate_and_dedup_header_slices<'a>(
    raw: &[&'a str],
    buf: &mut [&'a str],
) -> Result<usize, CloudPrimitivesError> {
    if raw.is_empty() || raw.len() > buf.len() {
        return Err(CloudPrimitivesError::InvalidSigV4Input);
    }
    for (slot, &header) in buf.iter_mut().zip(raw.iter()) {
        *slot = validate_sigv4_header_name(header)?;
    }
    let slice = &mut buf[..raw.len()];
    slice.sort_unstable_by(|left, right| cmp_ascii_case_insensitive(left, right));
    let mut unique = 0usize;
    for idx in 0..slice.len() {
        if unique == 0 || !slice[idx].eq_ignore_ascii_case(slice[unique - 1]) {
            slice[unique] = slice[idx];
            unique += 1;
        }
    }
    Ok(unique)
}

/// يطبّع ويرتّب ويزيل تكرار ترويسات `SigV4` الموقّعة (حتى 16 ترويسة) موضعيًا على المكدس
/// ويكتبها بحروف صغيرة مفصولة بـ `;` داخل `out_buf` بصفر تخصيص على الكومة.
pub fn canonicalize_signed_headers_into<'a>(
    headers: &[&str],
    out_buf: &'a mut [u8],
) -> Result<&'a str, CloudPrimitivesError> {
    let mut stack_headers = [""; MAX_STACK_SIGNED_HEADERS];
    let unique = validate_and_dedup_header_slices(headers, &mut stack_headers)?;
    let mut written = 0usize;
    for (idx, header) in stack_headers[..unique].iter().enumerate() {
        if idx > 0 {
            if written >= out_buf.len() {
                return Err(CloudPrimitivesError::InvalidSigV4Input);
            }
            out_buf[written] = b';';
            written += 1;
        }
        if written.saturating_add(header.len()) > out_buf.len() {
            return Err(CloudPrimitivesError::InvalidSigV4Input);
        }
        for byte in header.bytes() {
            out_buf[written] = byte.to_ascii_lowercase();
            written += 1;
        }
    }
    std::str::from_utf8(&out_buf[..written]).map_err(|_| CloudPrimitivesError::InvalidSigV4Input)
}

fn canonicalize_signed_headers(headers: &[&str]) -> Result<String, CloudPrimitivesError> {
    if headers.is_empty() || headers.len() > MAX_SIGNED_HEADERS {
        return Err(CloudPrimitivesError::InvalidSigV4Input);
    }
    let mut stack_headers = [""; MAX_SIGNED_HEADERS];
    let mut raw_bytes = 0usize;
    for (idx, &header) in headers.iter().enumerate() {
        let trimmed = validate_sigv4_header_name(header)?;
        raw_bytes = raw_bytes
            .checked_add(trimmed.len())
            .and_then(|bytes| bytes.checked_add(usize::from(idx > 0)))
            .ok_or(CloudPrimitivesError::InvalidSigV4Input)?;
        if raw_bytes > MAX_SIGNED_HEADERS_BYTES {
            return Err(CloudPrimitivesError::InvalidSigV4Input);
        }
        stack_headers[idx] = trimmed;
    }
    let slice = &mut stack_headers[..headers.len()];
    slice.sort_unstable_by(|left, right| cmp_ascii_case_insensitive(left, right));
    let mut unique = 0usize;
    for idx in 0..slice.len() {
        if unique == 0 || !slice[idx].eq_ignore_ascii_case(slice[unique - 1]) {
            slice[unique] = slice[idx];
            unique += 1;
        }
    }
    let total_len: usize = slice[..unique]
        .iter()
        .map(|header| header.len())
        .sum::<usize>()
        + unique.saturating_sub(1);
    let mut out = String::with_capacity(total_len);
    for (idx, header) in slice[..unique].iter().enumerate() {
        if idx > 0 {
            out.push(';');
        }
        out.extend(header.chars().map(|ch| ch.to_ascii_lowercase()));
    }
    Ok(out)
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
    #[allow(clippy::too_many_arguments)]
    pub fn from_wire_parts(
        method: impl Into<String>,
        bucket: impl Into<String>,
        key: impl Into<String>,
        content_sha256: impl Into<String>,
        signed_headers: impl Into<String>,
        issued_at: u64,
        expires_at: u64,
        signature: [u8; 32],
    ) -> Self {
        Self {
            method: method.into(),
            bucket: bucket.into(),
            key: key.into(),
            content_sha256: content_sha256.into(),
            signed_headers: signed_headers.into(),
            issued_at,
            expires_at,
            signature: CtDigest32::new(signature),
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
#[allow(clippy::too_many_arguments)]
pub fn sign_presigned_s3_signature_into<'a>(
    signer: &SigV4Signer,
    date_scope: &str,
    region: &str,
    method: &str,
    bucket: &str,
    key: &str,
    content_sha256: &str,
    signed_headers: &[&str],
    issued_at: u64,
    expires_at: u64,
    headers_buf: &'a mut [u8],
) -> Result<(CtDigest32, &'a str), CloudPrimitivesError> {
    if expires_at <= issued_at || expires_at - issued_at > MAX_SIGV4_EXPIRES_SECS {
        return Err(CloudPrimitivesError::PresignedExpirationTooLong {
            duration_secs: expires_at.saturating_sub(issued_at),
            max_secs: MAX_SIGV4_EXPIRES_SECS,
        });
    }
    let canonical_headers = canonicalize_signed_headers_into(signed_headers, headers_buf)?;
    let signature = signer.compute_mac(
        date_scope,
        region,
        method,
        bucket,
        key,
        content_sha256,
        canonical_headers,
        issued_at,
        expires_at,
    )?;
    Ok((signature, canonical_headers))
}

/// يوقّع طلب `S3` مسبق التوقيع عبر [`SigV4Signer`] مع فرض سقف 7 أيام (`604_800` ثانية)
/// وربط `content_sha256` والترويسات الموقّعة.
#[allow(clippy::too_many_arguments)]
pub fn sign_presigned_s3_request(
    signer: &SigV4Signer,
    date_scope: &str,
    region: &str,
    method: &str,
    bucket: &str,
    key: &str,
    content_sha256: &str,
    signed_headers: &[&str],
    issued_at: u64,
    expires_at: u64,
) -> Result<PresignedS3Request, CloudPrimitivesError> {
    if expires_at <= issued_at || expires_at - issued_at > MAX_SIGV4_EXPIRES_SECS {
        return Err(CloudPrimitivesError::PresignedExpirationTooLong {
            duration_secs: expires_at.saturating_sub(issued_at),
            max_secs: MAX_SIGV4_EXPIRES_SECS,
        });
    }
    for field in [date_scope, region, method, bucket, key, content_sha256] {
        if has_forbidden_sigv4_bytes(field) {
            return Err(CloudPrimitivesError::InvalidSigV4Input);
        }
    }
    let canonical_headers = canonicalize_signed_headers(signed_headers)?;
    let signature = signer.compute_mac(
        date_scope,
        region,
        method,
        bucket,
        key,
        content_sha256,
        &canonical_headers,
        issued_at,
        expires_at,
    )?;
    Ok(PresignedS3Request {
        method: method.to_string(),
        bucket: bucket.to_string(),
        key: key.to_string(),
        content_sha256: content_sha256.to_string(),
        signed_headers: canonical_headers,
        issued_at,
        expires_at,
        signature,
    })
}

/// يتحقق من رابط `S3` مسبق التوقيع بالترتيب الآمن: التوقيع التشفيري أولًا، ثم النطاق و`content_sha256`،
/// ثم سقف الأيام السبعة (`7` أيام) ونافذة الزمن، ويعيد مظروفًا مختومًا [`S3PresignedEnvelope<VerifiedS3Request>`].
#[allow(clippy::too_many_arguments)]
pub fn verify_presigned_s3_request<'a>(
    signer: &SigV4Signer,
    date_scope: &str,
    region: &str,
    req: &'a PresignedS3Request,
    target_method: &str,
    target_bucket: &str,
    target_object_path: &str,
    target_content_sha256: &str,
    now: u64,
) -> Result<S3PresignedEnvelope<'a, VerifiedS3Request>, CloudPrimitivesError> {
    let expected = signer.compute_mac(
        date_scope,
        region,
        &req.method,
        &req.bucket,
        &req.key,
        &req.content_sha256,
        &req.signed_headers,
        req.issued_at,
        req.expires_at,
    )?;
    if req.signature != expected {
        return Err(CloudPrimitivesError::InvalidPresignedSignature);
    }
    if !req.signed_headers.split(';').any(|h| h == "host") {
        return Err(CloudPrimitivesError::InvalidSigV4Input);
    }
    if req.method != target_method
        || req.bucket != target_bucket
        || req.key != target_object_path
        || req.content_sha256 != target_content_sha256
    {
        return Err(CloudPrimitivesError::InvalidPresignedSignature);
    }
    if req.expires_at <= req.issued_at || req.expires_at - req.issued_at > MAX_SIGV4_EXPIRES_SECS {
        return Err(CloudPrimitivesError::PresignedExpirationTooLong {
            duration_secs: req.expires_at.saturating_sub(req.issued_at),
            max_secs: MAX_SIGV4_EXPIRES_SECS,
        });
    }
    if now < req.issued_at || req.expires_at <= now {
        return Err(CloudPrimitivesError::PresignedExpired {
            expires_at: req.expires_at,
            now,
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
