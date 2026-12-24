//! تدريب 01 — بوابة إثبات مصدر `SLSA` المختومة (`Sealed Typestate`: `E0423` و `E0308`).
//!
//! المهمة: لا يجوز استدعاء `deploy_verified` إلا على ثنائي اجتاز التحقق من `SLSA`
//! (`Artifact<Unverified>` -> `Artifact<ProvenanceVerified>`).
//! أصلح `verify_and_deploy` دون إضعاف توقيع `deploy_verified` أو فتح حقل `ProvenanceVerified` للعامة.

#![crate_type = "lib"]

pub mod supply_chain {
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

pub use supply_chain::{Artifact, ProvenanceVerified, Unverified};

pub fn deploy_verified(artifact: &Artifact<ProvenanceVerified>) -> &'static str {
    artifact.name()
}

pub fn verify_and_deploy(
    name: &'static str,
    sha256: &'static str,
    expected_sha256: &str,
) -> Result<&'static str, &'static str> {
    let _ = expected_sha256;
    let raw = Artifact::new(name, sha256);

    let _forged = ProvenanceVerified(());
    Ok(deploy_verified(&raw))
}
