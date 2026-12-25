//! الدرس 11.5: التحقق التشفيري من إثبات مصدر البناء (`SLSA Provenance`) وقائمة `SBOM`
//! فوق توقيعات `Ed25519` وترميز `DSSE PAE` الموحّد عبر سمة `ByteSink` المحلية.
//!
//! مقسَّمة إلى أربع وحدات فرعية متخصّصة:
//! - [`types`]: هياكل المجال وجذر الثقة والظرف الموقّع (`SlsaProvenance`, `SignedSlsaProvenance`, `TrustedRootPolicy`).
//! - [`codec`]: الترميز القانوني الثنائي والعرض المستعار صفري التخصيص (`ByteSink`, `BorrowedSlsaProvenance`).
//! - [`pae`]: ترميز `DSSE PAE` بالمسار المكدّس أولًا (`FixedBuf<STACK_PAE_CAPACITY>`) مع مسار كومة مقفول السقف.
//! - [`verify`]: التحقق التشفيري `Verify-Before-Parse` وفحص `SBOM` ومقارنة `SHA-256` ثابتة الزمن.

mod codec;
mod pae;
mod types;
mod verify;

pub use types::{
    DSSE_SLSA_PAYLOAD_TYPE, MAX_PROVENANCE_FIELD_LEN, MAX_SBOM_COMPONENTS, SbomComponent,
    SignedSlsaProvenance, SlsaProvenance, TrustedRootPolicy,
};
pub use verify::{
    compute_sha256_hex, verify_artifact_provenance, verify_artifact_provenance_digest,
};

#[cfg(test)]
pub(super) mod test_helpers {
    use ed25519_dalek::SigningKey;

    use super::*;

    pub(in crate::policy) const SAMPLE_BINARY: &[u8] = b"\x7fELF-mock-release-binary-v1";
    pub(in crate::policy) const TRUSTED_BUILDER: &str = "https://github.com/actions/runner";

    pub(in crate::policy) fn sample_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32])
    }

    pub(in crate::policy) fn sample_policy(signing_key: &SigningKey) -> TrustedRootPolicy {
        TrustedRootPolicy::new(TRUSTED_BUILDER, signing_key.verifying_key())
    }

    pub(in crate::policy) fn sample_provenance(binary: &[u8]) -> SlsaProvenance {
        SlsaProvenance {
            artifact_name: "edge-gateway".into(),
            expected_sha256_hex: compute_sha256_hex(binary),
            builder_id: TRUSTED_BUILDER.into(),
            sbom: vec![SbomComponent {
                name: "snow".into(),
                version: "0.9".into(),
                sha256_hex: compute_sha256_hex(binary),
            }],
        }
    }

    pub(in crate::policy) fn sample_signed_with(
        binary: &[u8],
        signing_key: &SigningKey,
        mutate: impl FnOnce(&mut SlsaProvenance),
    ) -> SignedSlsaProvenance {
        let mut prov = sample_provenance(binary);
        mutate(&mut prov);
        SignedSlsaProvenance::sign(&prov, signing_key)
    }
}
