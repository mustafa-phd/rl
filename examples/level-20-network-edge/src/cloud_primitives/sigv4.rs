//! توقيع والتحقق من روابط `S3` مسبقة التوقيع وفق اشتقاق `AWS SigV4` القياسي ذي 4 خطوات
//! وسقف الصلاحية 7 أيام (`604_800` ثانية) وربط `content_sha256` وحالة نوعية مختومة (`Sealed Typestate`).

use super::{
    CloudPrimitivesError, InlineBucketName, MultipartUpload, S3BucketStore, S3ObjectBucketEntry,
    S3ObjectVersion, sha256_hex,
};
use secret_primitives::hmac_framing::{
    compute_hs256_mac_length_prefixed, finalize_hmac_digest, init_hmac_sha256,
};
use secret_primitives::{CtDigest32, SecretBuffer, constant_time_eq};
use sha2::digest::Update as _;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};
use std::marker::PhantomData;
use std::sync::Arc;
use ttl_store::BoundedTtlStore;

/// الحد الأقصى القياسي لمدة صلاحية رابط `AWS S3` مسبق التوقيع (7 أيام = `604_800` ثانية).
pub const MAX_SIGV4_EXPIRES_SECS: u64 = 604_800;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

fn canonicalize_signed_headers(headers: &[&str]) -> Result<String, CloudPrimitivesError> {
    if headers.is_empty() {
        return Err(CloudPrimitivesError::InvalidSigV4Input);
    }
    let mut lowered: Vec<String> = Vec::with_capacity(headers.len());
    for &h in headers {
        let trimmed = h.trim();
        if trimmed.is_empty() || has_forbidden_sigv4_bytes(trimmed) || trimmed.contains(';') {
            return Err(CloudPrimitivesError::InvalidSigV4Input);
        }
        lowered.push(trimmed.to_ascii_lowercase());
    }
    lowered.sort_unstable();
    lowered.dedup();
    Ok(lowered.join(";"))
}

/// طلب رابط مسبق التوقيع بنمط `AWS SigV4` بحقول خاصة وتوقيع محجوب في `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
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
/// ثم سقف الـ 7 أيام ونافذة الزمن، ويعيد مظروفًا مختومًا [`S3PresignedEnvelope<VerifiedS3Request>`].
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

impl S3BucketStore {
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    #[allow(clippy::too_many_arguments)]
    fn put_object_in<'a>(
        objects: &'a mut BoundedTtlStore<String, S3ObjectBucketEntry>,
        bucket_name: InlineBucketName,
        public_access_blocked: bool,
        next_version: &mut u64,
        max_versions_per_key: usize,
        key: std::borrow::Cow<'_, str>,
        bytes: Vec<u8>,
        expected_sha256: Option<&str>,
        public_read: bool,
    ) -> Result<&'a S3ObjectVersion, CloudPrimitivesError> {
        if public_read && public_access_blocked {
            return Err(CloudPrimitivesError::PublicAccessBlocked {
                bucket: bucket_name,
            });
        }
        let digest = sha256_hex(&bytes);
        if let Some(expected) = expected_sha256
            && !constant_time_eq(digest.as_bytes(), expected.as_bytes())
        {
            return Err(CloudPrimitivesError::ContentDigestMismatch);
        }
        let version = S3ObjectVersion {
            version_id: *next_version,
            sha256_hex: digest,
            bytes,
        };
        *next_version += 1;

        if objects.get_mut(key.as_ref()).is_some() {
            let entry = objects
                .get_mut(key.as_ref())
                .ok_or(CloudPrimitivesError::ContentDigestMismatch)?;
            if entry.versions.len() >= max_versions_per_key {
                let _ = entry.versions.pop_front();
            }
            entry.versions.push_back(version);
            return entry
                .versions
                .back()
                .ok_or(CloudPrimitivesError::ContentDigestMismatch);
        }
        let max_entries = objects.max_entries();
        let entry = S3ObjectBucketEntry {
            key: Arc::from(key.as_ref()),
            versions: VecDeque::from([version]),
        };
        let lookup_key = Arc::clone(&entry.key);
        objects
            .insert_permanent(key.into_owned(), entry)
            .map_err(|_| CloudPrimitivesError::BucketCapacityExceeded { max_entries })?;
        objects
            .get(lookup_key.as_ref())
            .and_then(|e| e.versions.back())
            .ok_or(CloudPrimitivesError::ContentDigestMismatch)
    }

    pub fn put_object(
        &mut self,
        key: &str,
        bytes: Vec<u8>,
        expected_sha256: Option<&str>,
        public_read: bool,
    ) -> Result<&S3ObjectVersion, CloudPrimitivesError> {
        Self::put_object_in(
            &mut self.objects,
            self.bucket_name,
            self.public_access_blocked,
            &mut self.next_version,
            self.max_versions_per_key,
            std::borrow::Cow::Borrowed(key),
            bytes,
            expected_sha256,
            public_read,
        )
    }

    pub fn begin_multipart(&mut self, key: &str) -> Result<u64, CloudPrimitivesError> {
        let id = self.next_upload_id;
        self.multipart
            .insert_permanent(
                id,
                MultipartUpload {
                    key: key.to_string(),
                    parts: BTreeMap::new(),
                    total_bytes: 0,
                },
            )
            .map_err(|_| CloudPrimitivesError::BucketCapacityExceeded {
                max_entries: self.multipart.max_entries(),
            })?;
        self.next_upload_id += 1;
        Ok(id)
    }

    pub fn upload_part(
        &mut self,
        upload_id: u64,
        part_number: u16,
        bytes: Vec<u8>,
    ) -> Result<(), CloudPrimitivesError> {
        if part_number == 0 {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        }
        if bytes.len() > self.max_part_bytes {
            return Err(CloudPrimitivesError::MultipartPartTooLarge {
                size: bytes.len(),
                max_bytes: self.max_part_bytes,
            });
        }
        let Some(upload) = self.multipart.get_mut(&upload_id) else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        };
        let current_len = upload.parts.len();
        let new_part_len = bytes.len();
        match upload.parts.entry(part_number) {
            Entry::Occupied(mut slot) => {
                let old_len = slot.get().len();
                let next_total = upload
                    .total_bytes
                    .saturating_sub(old_len)
                    .saturating_add(new_part_len);
                if next_total > self.max_multipart_total_bytes {
                    return Err(CloudPrimitivesError::MultipartTotalTooLarge {
                        size: next_total,
                        max_bytes: self.max_multipart_total_bytes,
                    });
                }
                upload.total_bytes = next_total;
                slot.insert(bytes);
            }
            Entry::Vacant(slot) => {
                if current_len >= self.max_parts_per_upload {
                    return Err(CloudPrimitivesError::BucketCapacityExceeded {
                        max_entries: self.max_parts_per_upload,
                    });
                }
                let next_total = upload.total_bytes.saturating_add(new_part_len);
                if next_total > self.max_multipart_total_bytes {
                    return Err(CloudPrimitivesError::MultipartTotalTooLarge {
                        size: next_total,
                        max_bytes: self.max_multipart_total_bytes,
                    });
                }
                upload.total_bytes = next_total;
                slot.insert(bytes);
            }
        }
        Ok(())
    }

    pub fn complete_multipart(
        &mut self,
        upload_id: u64,
    ) -> Result<&S3ObjectVersion, CloudPrimitivesError> {
        let Some(upload) = self.multipart.get(&upload_id) else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        };
        if upload.parts.is_empty() {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        }
        if self.objects.get(upload.key.as_str()).is_none()
            && self.objects.len() >= self.objects.max_entries()
        {
            return Err(CloudPrimitivesError::BucketCapacityExceeded {
                max_entries: self.objects.max_entries(),
            });
        }
        let Some(upload) = self.multipart.remove(&upload_id) else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        };
        let mut combined = Vec::with_capacity(upload.total_bytes);
        for chunk in upload.parts.values() {
            combined.extend_from_slice(chunk);
        }
        Self::put_object_in(
            &mut self.objects,
            self.bucket_name,
            self.public_access_blocked,
            &mut self.next_version,
            self.max_versions_per_key,
            std::borrow::Cow::Owned(upload.key),
            combined,
            None,
            false,
        )
    }
}
