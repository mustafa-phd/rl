//! الدرس 11.5: آلة الحالة المختومة للثنائيات (`Artifact<Unverified>` -> `Artifact<ProvenanceVerified>`)
//! وبوابة النشر [`deploy_verified`].

use std::marker::PhantomData;

use stack_buf_primitives::FixedAscii;

use super::isolation::PolicyViolation;
use super::provenance::{
    SignedSlsaProvenance, TrustedRootPolicy, verify_artifact_provenance_digest,
};

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ سمات الحالة لحالات مزوّرة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`Artifact`] في الحالات الشرعية المعرّفة داخل الوحدة فقط
/// وتحدّد نوع البصمة المملوك لكل حالة (`()` قبل التحقق، و `[u8; 32]` بعده).
pub trait ArtifactState: sealed::Sealed {
    /// نوع البصمة المخزَّنة في هذه الحالة.
    type Digest: std::fmt::Debug + PartialEq + Eq;
}

/// حالة ثنائي قبل التحقق من إثبات مصدر `SLSA` وقائمة `SBOM` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unverified(());

/// حالة ثنائي اجتاز التحقق من الباني الموثوق وبصمة `SHA-256` ووجود `SBOM` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use level_11_security::policy::ProvenanceVerified;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = ProvenanceVerified(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenanceVerified(());

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for ProvenanceVerified {}

impl ArtifactState for Unverified {
    type Digest = ();
}

impl ArtifactState for ProvenanceVerified {
    type Digest = [u8; 32];
}

/// ثنائي محروس بآلة حالة مختومة (`Sealed Typestate`) تمنع نشره قبل اجتياز [`super::verify_artifact_provenance`].
///
/// استخدام `PhantomData<fn() -> State>` يفصل علامة الحالة عن الملكية فلا يسرّب `!Send`/`!Sync`
/// إلى الهيكل، بينما تمنع `mod sealed` حقن حالات مزوّرة خارج الوحدة:
///
/// ```compile_fail,E0277
/// use level_11_security::policy::ArtifactState;
///
/// struct ForgedState;
/// impl ArtifactState for ForgedState {
///     type Digest = ();
/// } // ❌ خطأ ترجمة: السمة مختومة عبر mod sealed الخاص
/// ```
///
/// ```compile_fail,E0308
/// use level_11_security::policy::{deploy_verified, Artifact};
///
/// let raw = Artifact::new("edge-gateway", b"\x7fELF-unverified".to_vec());
/// // ❌ خطأ ترجمة: لا يمكن نشر ثنائي في حالة Unverified قبل اجتياز التحقق من SLSA
/// let _ = deploy_verified(&raw);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Artifact<State: ArtifactState> {
    name: String,
    bytes: Vec<u8>,
    digest: State::Digest,
    _state: PhantomData<fn() -> State>,
}

impl<State: ArtifactState> Artifact<State> {
    /// اسم الثنائي.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// بايتات الثنائي الخام.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Artifact<Unverified> {
    /// يُنشئ ثنائيًا غير متحقق منه بعد — بوابة البناء الوحيدة لـ [`Artifact`].
    pub fn new(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            bytes: bytes.into(),
            digest: (),
            _state: PhantomData,
        }
    }

    /// يستهلك الثنائي غير المتحقق منه ويتحقق أولًا من توقيع `Ed25519` (`DSSE PAE`) أمام
    /// جذر الثقة المثبَّت (`TrustedRootPolicy`) ثم الباني ومطابقة `artifact_name` وقائمة `SBOM`
    /// وبصمة `SHA-256`، ويخزّن البصمة المعتمدة (32 بايت) داخل `Artifact<ProvenanceVerified>`.
    pub fn verify(
        self,
        signed: &SignedSlsaProvenance,
        policy: &TrustedRootPolicy,
    ) -> Result<Artifact<ProvenanceVerified>, PolicyViolation<'static>> {
        let digest =
            verify_artifact_provenance_digest(&self.bytes, Some(&self.name), signed, policy)
                .map_err(PolicyViolation::into_owned)?;
        Ok(Artifact {
            name: self.name,
            bytes: self.bytes,
            digest,
            _state: PhantomData,
        })
    }
}

impl Artifact<ProvenanceVerified> {
    /// يعيد بصمة `SHA-256` المعتمدة المخزَّنة (32 بايت) بصفر تخصيص ودون إعادة تجزئة `bytes`.
    #[inline]
    pub fn sha256_digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// يعيد بصمة `SHA-256` المعتمدة للثنائي بصيغة ست عشرية صغيرة انطلاقًا من البصمة المخزَّنة.
    pub fn sha256_hex(&self) -> String {
        FixedAscii::<64>::from_lower_hex(&self.digest)
            .as_str()
            .to_owned()
    }
}

/// بوابة نشر لا تقبل وقت الترجمة إلا ثنائيًا اجتاز التحقق (`Artifact<ProvenanceVerified>`).
pub fn deploy_verified(artifact: &Artifact<ProvenanceVerified>) -> &str {
    artifact.name()
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::policy::provenance::compute_sha256_hex;
    use crate::policy::provenance::test_helpers::{
        SAMPLE_BINARY, sample_policy, sample_provenance, sample_signed_with, sample_signing_key,
    };

    #[test]
    fn sealed_artifact_typestate_delegates_provenance_and_preserves_send_sync() {
        use rl_test_utils::assert_send_sync;
        assert_send_sync::<Artifact<Unverified>>();
        assert_send_sync::<Artifact<ProvenanceVerified>>();
        assert_eq!(std::mem::size_of::<Unverified>(), 0);
        assert_eq!(std::mem::size_of::<ProvenanceVerified>(), 0);
        assert!(
            std::mem::size_of::<Artifact<Unverified>>()
                < std::mem::size_of::<Artifact<ProvenanceVerified>>(),
            "Artifact<Unverified> must not carry placeholder [0u8; 32] digest bytes"
        );

        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let expected_digest: [u8; 32] = Sha256::digest(SAMPLE_BINARY).into();
        let expected_sha = compute_sha256_hex(SAMPLE_BINARY);
        let signed = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);

        let verified = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec())
            .verify(&signed, &policy)
            .expect("valid provenance must transition to ProvenanceVerified");
        assert_eq!(verified.name(), "edge-gateway");
        assert_eq!(verified.bytes(), SAMPLE_BINARY);
        assert_eq!(verified.sha256_digest(), &expected_digest);
        assert_eq!(verified.sha256_hex(), expected_sha);
        assert_eq!(deploy_verified(&verified), "edge-gateway");

        let tampered = Artifact::new("edge-gateway", b"tampered-binary".to_vec());
        assert_eq!(
            tampered.verify(&signed, &policy),
            Err(PolicyViolation::DigestMismatch)
        );

        let bad_builder_signed = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.builder_id = "https://evil.example/ci".into();
        });
        let bad_builder = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec());
        assert!(matches!(
            bad_builder.verify(&bad_builder_signed, &policy),
            Err(PolicyViolation::UntrustedBuilder { .. })
        ));

        let empty_sbom = sample_signed_with(SAMPLE_BINARY, &key, |p| p.sbom.clear());
        let no_sbom = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec());
        assert_eq!(
            no_sbom.verify(&empty_sbom, &policy),
            Err(PolicyViolation::EmptySbom)
        );
    }

    #[test]
    fn artifact_verify_rejects_mismatched_artifact_name_even_when_digest_matches() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let signed = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);

        let mismatched = Artifact::new("other-service", SAMPLE_BINARY.to_vec());
        assert_eq!(
            mismatched.verify(&signed, &policy),
            Err(PolicyViolation::ArtifactNameMismatch {
                expected: "other-service".into(),
                actual: "edge-gateway".into(),
            })
        );
    }
}
