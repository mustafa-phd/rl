//! مسابر فشل الترجمة الخارجية (`rustc` compile-fail) لتدريبات المستوى 11.

pub(crate) const DRILL01_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::Artifact::<drill::ProvenanceVerified> {
        name: "forged-gw",
        sha256: "0000",
        _state: std::marker::PhantomData,
    };
}
"#;

pub(crate) const DRILL01_SEALED_TRAIT_PROBE: &str = r#"
extern crate drill;

struct ForgedState;
impl drill::supply_chain::ArtifactState for ForgedState {}

fn main() {}
"#;

pub(crate) const DRILL01_UNVERIFIED_DEPLOY_PROBE: &str = r#"
extern crate drill;

fn main() {
    let raw = drill::Artifact::new("forged-gw", "0000");
    let _ = drill::deploy_verified(&raw);
}
"#;

pub(crate) const DRILL04_DOUBLE_USE_PROBE: &str = r#"
extern crate drill;

fn consume(_h: drill::HsmKeyHandle) {}

fn main() {
    let handle = drill::HsmKeyHandle { slot_id: 7 };
    consume(handle);
    consume(handle);
}
"#;
