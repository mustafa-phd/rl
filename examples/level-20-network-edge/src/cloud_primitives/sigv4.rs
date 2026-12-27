//! توقيع والتحقق من روابط `S3` مسبقة التوقيع بنمط `AWS SigV4`.

use super::CloudPrimitivesError;
use secret_primitives::hmac_framing::{
    compute_hs256_mac_length_prefixed, finalize_hmac_digest, init_hmac_sha256,
};
use secret_primitives::{CtDigest32, SecretKeyBytes};
use sha2::digest::Update as _;

/// موقّع ومُدقّق `AWS SigV4` يحفظ المفتاح السري داخل `SecretKeyBytes<32>` بالتصفير وحجب `Debug`.
#[derive(Debug)]
pub struct SigV4Signer {
    secret_key: SecretKeyBytes<32>,
}

impl SigV4Signer {
    pub const fn new(secret_key: [u8; 32]) -> Self {
        Self {
            secret_key: SecretKeyBytes::new(secret_key),
        }
    }

    fn compute_mac(
        &self,
        date_scope: &str,
        region: &str,
        method: &str,
        bucket: &str,
        key: &str,
        expires_at: u64,
    ) -> Result<CtDigest32, CloudPrimitivesError> {
        for field in [date_scope, region, method, bucket, key] {
            if field.as_bytes().iter().any(|&b| b == b'\r' || b == b'\n') {
                return Err(CloudPrimitivesError::InvalidSigV4Input);
            }
        }

        let mut k_date = init_hmac_sha256(self.secret_key.as_slice());
        k_date.update(b"AWS4");
        k_date.update(date_scope.as_bytes());
        let k_date_bytes = SecretKeyBytes::new(*finalize_hmac_digest(k_date).as_bytes());

        let mut k_region = init_hmac_sha256(k_date_bytes.as_slice());
        k_region.update(region.as_bytes());
        let k_region_bytes = SecretKeyBytes::new(*finalize_hmac_digest(k_region).as_bytes());

        let mut k_service = init_hmac_sha256(k_region_bytes.as_slice());
        k_service.update(b"s3/aws4_request");
        let signing_key = SecretKeyBytes::new(*finalize_hmac_digest(k_service).as_bytes());

        let exp = expires_at.to_be_bytes();
        Ok(compute_hs256_mac_length_prefixed(
            signing_key.as_slice(),
            &[method.as_bytes(), bucket.as_bytes(), key.as_bytes(), &exp],
        ))
    }
}

/// طلب رابط مسبق التوقيع بنمط `AWS SigV4` بحقول خاصة وتوقيع محجوب في `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedS3Request {
    method: String,
    bucket: String,
    key: String,
    expires_at: u64,
    signature: CtDigest32,
}

impl PresignedS3Request {
    pub fn from_wire_parts(
        method: impl Into<String>,
        bucket: impl Into<String>,
        key: impl Into<String>,
        expires_at: u64,
        signature: [u8; 32],
    ) -> Self {
        Self {
            method: method.into(),
            bucket: bucket.into(),
            key: key.into(),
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

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn signature_bytes(&self) -> &[u8; 32] {
        self.signature.as_bytes()
    }
}

/// يوقّع طلب `S3` مسبق التوقيع عبر [`SigV4Signer`] مع رفض محارف `CR`/`LF` وتصفير المفاتيح الوسطية.
pub fn sign_presigned_s3_request(
    signer: &SigV4Signer,
    date_scope: &str,
    region: &str,
    method: &str,
    bucket: &str,
    key: &str,
    expires_at: u64,
) -> Result<PresignedS3Request, CloudPrimitivesError> {
    let signature = signer.compute_mac(date_scope, region, method, bucket, key, expires_at)?;
    Ok(PresignedS3Request {
        method: method.to_string(),
        bucket: bucket.to_string(),
        key: key.to_string(),
        expires_at,
        signature,
    })
}

/// يتحقق من رابط `S3` مسبق التوقيع بالترتيب الآمن: التوقيع التشفيري أولًا، ثم النطاق، ثم الانتهاء.
#[allow(clippy::too_many_arguments)]
pub fn verify_presigned_s3_request(
    signer: &SigV4Signer,
    date_scope: &str,
    region: &str,
    req: &PresignedS3Request,
    target_method: &str,
    target_bucket: &str,
    target_object_path: &str,
    now: u64,
) -> Result<(), CloudPrimitivesError> {
    let expected = signer.compute_mac(
        date_scope,
        region,
        &req.method,
        &req.bucket,
        &req.key,
        req.expires_at,
    )?;
    if req.signature != expected {
        return Err(CloudPrimitivesError::InvalidPresignedSignature);
    }
    if req.method != target_method || req.bucket != target_bucket || req.key != target_object_path {
        return Err(CloudPrimitivesError::InvalidPresignedSignature);
    }
    if req.expires_at <= now {
        return Err(CloudPrimitivesError::PresignedExpired {
            expires_at: req.expires_at,
            now,
        });
    }
    Ok(())
}
