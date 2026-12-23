//! تدريب 01 — بوابة إثبات مصدر `SLSA` المختومة (`Sealed Typestate`: `E0423` و `E0308`).
//!
//! المهمة: لا يجوز استدعاء `deploy_verified` إلا على ثنائي اجتاز التحقق من `SLSA`
//! (`Artifact<Unverified>` -> `Artifact<ProvenanceVerified>`).
//! أصلح `main` دون إضعاف توقيع `deploy_verified` أو فتح حقل `ProvenanceVerified` للعامة.

mod supply_chain {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait ArtifactState: sealed::Sealed {}

    pub struct Unverified(());
    pub struct ProvenanceVerified(());

    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for ProvenanceVerified {}
    impl ArtifactState for Unverified {}
    impl ArtifactState for ProvenanceVerified {}

    pub struct Artifact<S: ArtifactState> {
        name: &'static str,
        sha256: &'static str,
        _state: PhantomData<fn() -> S>,
    }

    impl Artifact<Unverified> {
        pub const fn new(name: &'static str, sha256: &'static str) -> Self {
            Self {
                name,
                sha256,
                _state: PhantomData,
            }
        }

        pub fn verify(
            self,
            expected_sha256: &str,
        ) -> Result<Artifact<ProvenanceVerified>, &'static str> {
            if self.sha256 == expected_sha256 && !expected_sha256.is_empty() {
                Ok(Artifact {
                    name: self.name,
                    sha256: self.sha256,
                    _state: PhantomData,
                })
            } else {
                Err("digest mismatch")
            }
        }
    }

    impl Artifact<ProvenanceVerified> {
        pub const fn name(&self) -> &'static str {
            self.name
        }
    }
}

use supply_chain::{Artifact, ProvenanceVerified};

fn deploy_verified(artifact: &Artifact<ProvenanceVerified>) -> &'static str {
    artifact.name()
}

fn main() {
    let raw = Artifact::new("edge-gw", "e3b0c442");

    // خطأ مقصود (E0423 / E0308): لا يمكن اصطناع علامة الحالة ولا نشر ثنائي غير متحقق منه!
    let _forged = ProvenanceVerified(());
    let deployed = deploy_verified(&raw);
    assert_eq!(deployed, "edge-gw");
}
