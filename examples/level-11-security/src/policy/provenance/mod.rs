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
