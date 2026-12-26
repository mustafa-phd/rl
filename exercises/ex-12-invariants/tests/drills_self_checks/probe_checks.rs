//! الاختبارات الذاتية لمسابر فشل الترجمة الخارجية (`rustc` compile-fail) في تدريبات المستوى 12.

use ex_guard_kit::DrillSuite;

use super::super::{
    DRILL01_PRIVATE_CONSTRUCTOR_PROBE, DRILL02_INVALID_TRANSITION_PROBE,
    DRILL02_PRIVATE_FIELD_PROBE, DRILL02_SEALED_TRAIT_PROBE, DRILL03_MISMATCHED_WIDTH_PROBE,
    DRILL03_PRIVATE_FIELD_PROBE, DRILL04_DOUBLE_USE_PROBE, DRILL04_PRIVATE_CONSTRUCTOR_PROBE,
};

const PROBE_NOOP_DRIVER: &str = "extern crate drill;\nfn main() {}\n";

pub(super) fn assert_all() {
    assert_drill01_probe_self_checks();
    assert_drill02_probe_self_checks();
    assert_drill03_probe_self_checks();
    assert_drill04_probe_self_checks();
}

fn run_single_probe_check(
    label: &str,
    file_name: &'static str,
    src: &str,
    probe: (&'static str, &'static str, &'static str, &'static str),
) -> Vec<String> {
    let tmp = ex_guard_kit::drills::TempDirGuard::new(label);
    std::fs::write(tmp.path().join(file_name), src).expect("write probe self-check drill");
    DrillSuite::new(label, env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(tmp.path())
        .add_lib_with_driver(file_name, "drill", true, PROBE_NOOP_DRIVER)
        .expect_external_compile_fail(file_name, probe.0, probe.1, probe.2, probe.3)
        .run_collecting_errors()
}

fn assert_drill01_probe_self_checks() {
    let stub_drill01 = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod policy {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct NonZeroRate(u32);\n",
        "    impl NonZeroRate {\n",
        "        pub const fn new(_rate: u32) -> Option<Self> { todo!() }\n",
        "        pub const fn per_sec(self) -> u32 { let _ = self.0; todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn burst_budget(_rate: policy::NonZeroRate, _secs: u32) -> u32 { todo!() }\n",
        "pub fn compute_budget(_rate: u32, _secs: u32) -> Option<u32> { todo!() }\n",
    );
    let probe01 = (
        "E0603",
        "NonZeroRate",
        DRILL01_PRIVATE_CONSTRUCTOR_PROBE,
        "drill01 E0603",
    );
    let ok01 = run_single_probe_check(
        "ex12_p01_ok",
        "01_private_witness_constructor.rs",
        stub_drill01,
        probe01,
    );
    assert!(
        ok01.is_empty(),
        "private NonZeroRate stub must pass E0603 probe: {ok01:?}"
    );
    let bad01 = run_single_probe_check(
        "ex12_p01_bad",
        "01_private_witness_constructor.rs",
        &stub_drill01.replace(
            "pub struct NonZeroRate(u32);",
            "pub struct NonZeroRate(pub u32);",
        ),
        probe01,
    );
    assert!(
        !bad01.is_empty(),
        "public NonZeroRate field must fail E0603 probe"
    );
}

fn assert_drill02_probe_self_checks() {
    let stub_drill02 = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod deploy {\n",
        "    use core::marker::PhantomData;\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub trait DeployStage: sealed::Sealed {}\n",
        "    #[derive(Debug)] pub struct Staged(());\n",
        "    #[derive(Debug)] pub struct Approved(());\n",
        "    #[derive(Debug)] pub struct Released(());\n",
        "    impl sealed::Sealed for Staged {}\n",
        "    impl sealed::Sealed for Approved {}\n",
        "    impl sealed::Sealed for Released {}\n",
        "    impl DeployStage for Staged {}\n",
        "    impl DeployStage for Approved {}\n",
        "    impl DeployStage for Released {}\n",
        "    #[derive(Debug)]\n",
        "    pub struct ReleasePipeline<S: DeployStage> { service: &'static str, version: u16, _stage: PhantomData<fn() -> S> }\n",
        "    impl ReleasePipeline<Staged> {\n",
        "        pub const fn stage(_service: &'static str, _version: u16) -> Self { todo!() }\n",
        "        pub fn approve(self, _ok: bool) -> Result<ReleasePipeline<Approved>, Self> { todo!() }\n",
        "    }\n",
        "    impl ReleasePipeline<Approved> {\n",
        "        pub fn promote(self) -> ReleasePipeline<Released> { todo!() }\n",
        "    }\n",
        "    impl ReleasePipeline<Released> {\n",
        "        pub const fn summary(&self) -> (&'static str, u16) { let _ = (self.service, self.version); todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn run_release_pipeline(_svc: &'static str, _ver: u16, _ok: bool) -> Result<(&'static str, u16), &'static str> { todo!() }\n",
    );
    let p02_trans = (
        "E0599",
        "promote",
        DRILL02_INVALID_TRANSITION_PROBE,
        "drill02 E0599",
    );
    let p02_field = (
        "E0451",
        "service",
        DRILL02_PRIVATE_FIELD_PROBE,
        "drill02 E0451",
    );
    let p02_seal = (
        "E0277",
        "Sealed",
        DRILL02_SEALED_TRAIT_PROBE,
        "drill02 E0277",
    );

    for (tag, probe) in [
        ("trans", p02_trans),
        ("field", p02_field),
        ("seal", p02_seal),
    ] {
        let ok = run_single_probe_check(
            &format!("ex12_p02_ok_{tag}"),
            "02_sealed_typestate_transition.rs",
            stub_drill02,
            probe,
        );
        assert!(
            ok.is_empty(),
            "sealed ReleasePipeline stub must pass {tag} probe: {ok:?}"
        );
    }

    let bad_trans = stub_drill02.replace(
        "impl ReleasePipeline<Staged> {",
        "impl ReleasePipeline<Staged> {\n        pub fn promote(self) -> ReleasePipeline<Released> { todo!() }",
    );
    assert!(
        !run_single_probe_check(
            "ex12_p02_bad_trans",
            "02_sealed_typestate_transition.rs",
            &bad_trans,
            p02_trans
        )
        .is_empty(),
        "exposing promote on Staged must fail E0599 probe"
    );

    let bad_field = stub_drill02.replace(
        "{ service: &'static str, version: u16, _stage: PhantomData<fn() -> S> }",
        "{ pub service: &'static str, pub version: u16, pub _stage: PhantomData<fn() -> S> }",
    );
    assert!(
        !run_single_probe_check(
            "ex12_p02_bad_field",
            "02_sealed_typestate_transition.rs",
            &bad_field,
            p02_field
        )
        .is_empty(),
        "public ReleasePipeline fields must fail E0451 probe"
    );

    let bad_seal = stub_drill02
        .replace("    mod sealed { pub trait Sealed {} }\n", "")
        .replace(
            "pub trait DeployStage: sealed::Sealed {}",
            "pub trait DeployStage {}",
        )
        .replace("    impl sealed::Sealed for Staged {}\n", "")
        .replace("    impl sealed::Sealed for Approved {}\n", "")
        .replace("    impl sealed::Sealed for Released {}\n", "");
    assert!(
        !run_single_probe_check(
            "ex12_p02_bad_seal",
            "02_sealed_typestate_transition.rs",
            &bad_seal,
            p02_seal
        )
        .is_empty(),
        "unsealed DeployStage must fail E0277 probe"
    );
}

fn assert_drill03_probe_self_checks() {
    let stub_drill03 = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod frame {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct FrameCursor<const WIDTH: usize> { offset: usize }\n",
        "    impl<const WIDTH: usize> FrameCursor<WIDTH> {\n",
        "        pub const fn at(_offset: usize) -> Option<Self> { todo!() }\n",
        "        pub const fn offset(self) -> usize { let _ = self.offset; todo!() }\n",
        "    }\n",
        "    pub fn write_lane<const WIDTH: usize>(_frame: &mut [u16; WIDTH], _cursor: FrameCursor<WIDTH>, _value: u16) -> u16 { todo!() }\n",
        "}\n",
        "pub fn update_lane_2(_lanes: &mut [u16; 4], _value: u16) -> u16 { todo!() }\n",
    );
    let p03_width = (
        "E0308",
        "FrameCursor",
        DRILL03_MISMATCHED_WIDTH_PROBE,
        "drill03 E0308",
    );
    let p03_field = (
        "E0451",
        "offset",
        DRILL03_PRIVATE_FIELD_PROBE,
        "drill03 E0451",
    );

    for (tag, probe) in [("width", p03_width), ("field", p03_field)] {
        let ok = run_single_probe_check(
            &format!("ex12_p03_ok_{tag}"),
            "03_const_generic_bounds_token.rs",
            stub_drill03,
            probe,
        );
        assert!(
            ok.is_empty(),
            "const-generic FrameCursor stub must pass {tag} probe: {ok:?}"
        );
    }

    let bad_width = stub_drill03.replace(
        "pub fn write_lane<const WIDTH: usize>(_frame: &mut [u16; WIDTH], _cursor: FrameCursor<WIDTH>, _value: u16) -> u16",
        "pub fn write_lane<const WIDTH: usize, const CW: usize>(_frame: &mut [u16; WIDTH], _cursor: FrameCursor<CW>, _value: u16) -> u16",
    );
    assert!(
        !run_single_probe_check(
            "ex12_p03_bad_width",
            "03_const_generic_bounds_token.rs",
            &bad_width,
            p03_width
        )
        .is_empty(),
        "decoupled WIDTH const generic must fail E0308 probe"
    );

    let bad_offset = stub_drill03.replace("{ offset: usize }", "{ pub offset: usize }");
    assert!(
        !run_single_probe_check(
            "ex12_p03_bad_field",
            "03_const_generic_bounds_token.rs",
            &bad_offset,
            p03_field
        )
        .is_empty(),
        "public FrameCursor::offset must fail E0451 probe"
    );
}

fn assert_drill04_probe_self_checks() {
    let stub_drill04 = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod audit {\n",
        "    pub struct WritePermit(());\n",
        "    pub struct AuditLog { entries: Vec<u64> }\n",
        "    impl AuditLog {\n",
        "        pub const fn new() -> Self { todo!() }\n",
        "        pub fn issue_permit(&self, _authorized: bool) -> Option<WritePermit> { todo!() }\n",
        "        pub fn append_entry(&mut self, permit: WritePermit, _seq: u64) { let _ = permit.0; todo!() }\n",
        "        pub fn entries(&self) -> &[u64] { let _ = &self.entries; todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn record_two_entries(_first: u64, _second: u64) -> Vec<u64> { todo!() }\n",
    );
    let p04_ctor = (
        "E0603",
        "WritePermit",
        DRILL04_PRIVATE_CONSTRUCTOR_PROBE,
        "drill04 E0603",
    );
    let p04_move = ("E0382", "permit", DRILL04_DOUBLE_USE_PROBE, "drill04 E0382");

    for (tag, probe) in [("ctor", p04_ctor), ("move", p04_move)] {
        let ok = run_single_probe_check(
            &format!("ex12_p04_ok_{tag}"),
            "04_zero_sized_proof_token_linear.rs",
            stub_drill04,
            probe,
        );
        assert!(
            ok.is_empty(),
            "linear WritePermit stub must pass {tag} probe: {ok:?}"
        );
    }

    let bad_ctor = stub_drill04.replace(
        "pub struct WritePermit(());",
        "pub struct WritePermit(pub ());",
    );
    assert!(
        !run_single_probe_check(
            "ex12_p04_bad_ctor",
            "04_zero_sized_proof_token_linear.rs",
            &bad_ctor,
            p04_ctor
        )
        .is_empty(),
        "public WritePermit(pub ()) must fail E0603 probe"
    );

    let bad_copy = stub_drill04.replace(
        "pub struct WritePermit(());",
        "#[derive(Clone, Copy)]\n    pub struct WritePermit(());",
    );
    assert!(
        !run_single_probe_check(
            "ex12_p04_bad_move",
            "04_zero_sized_proof_token_linear.rs",
            &bad_copy,
            p04_move
        )
        .is_empty(),
        "Copy WritePermit must fail E0382 double-use probe"
    );
}
