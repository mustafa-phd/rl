//! التحقق التشفيري الكامل من إثبات مصدر `SLSA` (`Verify-Before-Parse`)
//! وفحص جذر الثقة وقائمة `SBOM` ومقارنة بصمة `SHA-256` بزمن ثابت.

use std::borrow::Cow;

use ed25519_dalek::Signature;
use sha2::{Digest, Sha256};
use stack_buf_primitives::{BufFull, FixedAscii};
use subtle::ConstantTimeEq;
use token_primitives::hex_decode_fixed;

use super::super::isolation::{MAX_PROVENANCE_PAYLOAD_BYTES, PolicyViolation};
use super::codec::BorrowedSlsaProvenance;
use super::pae::with_dsse_pae_bounded;
use super::types::{DSSE_SLSA_PAYLOAD_TYPE, SignedSlsaProvenance, TrustedRootPolicy};

pub(super) fn verify_provenance_signature(
    signed: &SignedSlsaProvenance,
    policy: &TrustedRootPolicy,
) -> Result<(), PolicyViolation<'static>> {
    // 1. فرض سقف حجم الحمولة قبل أي تخصيص على الكومة أو تحقق تشفيري (`Fail-Closed`)
    if signed.payload_bytes.len() > MAX_PROVENANCE_PAYLOAD_BYTES {
        return Err(PolicyViolation::ProvenanceTooLarge {
            actual: signed.payload_bytes.len(),
            max: MAX_PROVENANCE_PAYLOAD_BYTES,
        });
    }

    // 2. التحقق الصارم من توقيع Ed25519 على بايتات DSSE PAE قبل أي فك ترميز (`Verify-Before-Parse`)
    //    عبر FixedBuf واحد على المكدّس، مع مسار كومة احتياطي مقفول بسقف `MAX_PROVENANCE_PAYLOAD_BYTES + 128`
    let signature = Signature::from_bytes(&signed.signature);
    let verify_result =
        with_dsse_pae_bounded(DSSE_SLSA_PAYLOAD_TYPE, &signed.payload_bytes, |pae_bytes| {
            policy.verifying_key().verify_strict(pae_bytes, &signature)
        })
        .map_err(|BufFull| PolicyViolation::ProvenanceTooLarge {
            actual: signed.payload_bytes.len(),
            max: MAX_PROVENANCE_PAYLOAD_BYTES,
        })?;
    verify_result.map_err(|_| PolicyViolation::InvalidSignature)
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    hex_decode_fixed::<32>(hex)
}

/// حساب بصمة SHA-256 بصيغة ستّ عشرية صغيرة (lowercase hex) عبر [`FixedAscii`].
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    FixedAscii::<64>::from_lower_hex(&digest)
        .as_str()
        .to_owned()
}

/// التحقق التشفيري الكامل من إثبات مصدر `SLSA` وإرجاع بصمة `SHA-256` المعتمدة (`[u8; 32]`)
/// مع استعارة نصوص الأخطاء عبر `Cow<'a, str>` بصفر تخصيص على مسارات الرفض.
pub fn verify_artifact_provenance_digest<'a>(
    artifact_bytes: &[u8],
    expected_artifact_name: Option<&'a str>,
    signed: &'a SignedSlsaProvenance,
    policy: &'a TrustedRootPolicy,
) -> Result<[u8; 32], PolicyViolation<'a>> {
    // 1. التحقق من سقف الحمولة والتوقيع التشفيري Ed25519 على DSSE PAE قبل فك ترميز أي حقل (`Verify-Before-Parse`)
    verify_provenance_signature(signed, policy)?;

    // 2. فك ترميز البايتات القانونية الموثَّقة بالاستعارة وبصفر تخصيص مع فرض سقوف SBOM والحقول
    let provenance = BorrowedSlsaProvenance::decode(&signed.payload_bytes)?;

    // 3. التحقق من هوية الباني الموقَّع ضد سياسة جذر الثقة المثبَّتة على الخادم بصفر تخصيص
    if policy.trusted_builder().is_empty() || provenance.builder_id != policy.trusted_builder() {
        return Err(PolicyViolation::UntrustedBuilder {
            expected: Cow::Borrowed(policy.trusted_builder()),
            actual: Cow::Borrowed(provenance.builder_id),
        });
    }

    // 4. التحقق من مطابقة اسم الثنائي (عند الاستدعاء عبر Artifact::verify) لمنع استبدال الإثبات بصفر تخصيص
    if let Some(expected_name) = expected_artifact_name
        && expected_name != provenance.artifact_name
    {
        return Err(PolicyViolation::ArtifactNameMismatch {
            expected: Cow::Borrowed(expected_name),
            actual: Cow::Borrowed(provenance.artifact_name),
        });
    }

    // 5. التحقق من وجود قائمة SBOM غير فارغة وصلاحية كل مكوّن فيها
    if provenance.sbom_count == 0 {
        return Err(PolicyViolation::EmptySbom);
    }
    for (index, component) in provenance.sbom_iter().enumerate() {
        if component.name.trim().is_empty()
            || component.version.trim().is_empty()
            || decode_sha256_hex(component.sha256_hex).is_none()
        {
            return Err(PolicyViolation::InvalidSbomComponent { index });
        }
    }

    // 6. مقارنة بصمة SHA-256 بزمن ثابت على 32 بايت بصفر تخصيص
    let actual: [u8; 32] = Sha256::digest(artifact_bytes).into();
    let Some(expected) = decode_sha256_hex(provenance.expected_sha256_hex) else {
        return Err(PolicyViolation::DigestMismatch);
    };
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(PolicyViolation::DigestMismatch);
    }
    Ok(actual)
}

/// التحقق من توقيع إثبات مصدر الثنائي (`Ed25519` على `DSSE PAE`) أمام جذر الثقة المثبَّت على الخادم،
/// ثم فحص الباني الموثوق وقائمة `SBOM` وبصمة `SHA-256` بمقارنة ثابتة الزمن بصفر تخصيص.
pub fn verify_artifact_provenance<'a>(
    artifact_bytes: &[u8],
    signed: &'a SignedSlsaProvenance,
    policy: &'a TrustedRootPolicy,
) -> Result<(), PolicyViolation<'a>> {
    verify_artifact_provenance_digest(artifact_bytes, None, signed, policy).map(|_| ())
}
