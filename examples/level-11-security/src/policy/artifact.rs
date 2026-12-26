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
