//! درسا 11.4 و 11.5: التحقق من سياسات عزل Linux (Syscall Allowlist & Capabilities)
//! والتحقق من بصمات سلسلة التوريد (`SBOM` / `SLSA` Provenance).
//!
//! مقسَّمة إلى ثلاث وحدات فرعية متخصّصة وفق بنية Rust 2024:
//! - [`isolation`]: سياسة عزل Linux (`IsolationPolicy<State>`، [`PolicyState`]، [`PolicyViolation`]).
//! - [`provenance`]: إثبات مصدر البناء (`SlsaProvenance`، `SignedSlsaProvenance`، [`TrustedRootPolicy`]) وترميز `DSSE PAE` الموحّد عبر `ByteSink`.
//! - [`artifact`]: آلة الحالة المختومة للثنائيات ([`Artifact`]، [`ArtifactState`]، [`deploy_verified`]).

pub mod artifact;
pub mod isolation;
pub mod provenance;

pub use artifact::{Artifact, ArtifactState, ProvenanceVerified, Unverified, deploy_verified};
pub use isolation::{
    CapabilityPolicy, IsolationPolicy, MAX_ALLOWED_SYSCALLS, MAX_PROVENANCE_PAYLOAD_BYTES,
    MAX_SYSCALL_NAME_LEN, PolicyState, PolicyViolation, RootfsMode, Unvalidated, Validated,
    is_valid_syscall_name,
};
pub use provenance::{
    DSSE_SLSA_PAYLOAD_TYPE, MAX_PROVENANCE_FIELD_LEN, MAX_SBOM_COMPONENTS, SbomComponent,
    SignedSlsaProvenance, SlsaProvenance, TrustedRootPolicy, compute_sha256_hex,
    verify_artifact_provenance,
};
