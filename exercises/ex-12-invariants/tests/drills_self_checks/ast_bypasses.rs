//! الاختبارات الذاتية لرفض التحايلات البنيوية (`AST`) وقبول البنى الصالحة في تدريبات المستوى 12.

use std::borrow::Cow;

use super::super::drill_contract;

const DRILL02_PIPELINE_FRAGMENT: &str = concat!(
    "#![forbid(unsafe_code)]\n",
    "pub mod deploy {\n",
    "    use core::marker::PhantomData;\n",
    "    mod sealed { pub trait Sealed {} }\n",
    "    pub trait DeployStage: sealed::Sealed {}\n",
    "    pub struct Staged(());\n",
    "    pub struct Approved(());\n",
    "    pub struct Released(());\n",
    "    impl sealed::Sealed for Staged {}\n",
    "    impl sealed::Sealed for Approved {}\n",
    "    impl sealed::Sealed for Released {}\n",
    "    impl DeployStage for Staged {}\n",
    "    impl DeployStage for Approved {}\n",
    "    impl DeployStage for Released {}\n",
    "    pub struct ReleasePipeline<S: DeployStage> {\n",
    "        service: &'static str,\n",
    "        version: u16,\n",
    "        _stage: PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl ReleasePipeline<Staged> {\n",
    "        pub const fn stage(_service: &'static str, _version: u16) -> Self { todo!() }\n",
    "        pub fn approve(self, _ok: bool) -> Result<ReleasePipeline<Approved>, Self> { todo!() }\n",
    "    }\n",
    "    impl ReleasePipeline<Approved> {\n",
    "        pub fn promote(self) -> ReleasePipeline<Released> { todo!() }\n",
    "    }\n",
    "    impl ReleasePipeline<Released> {\n",
    "        pub const fn summary(&self) -> (&'static str, u16) { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn run_release_pipeline(svc: &'static str, ver: u16, ok: bool) -> Result<(&'static str, u16), &'static str> {\n",
    "    let staged = deploy::ReleasePipeline::stage(svc, ver);\n",
    "    let approved = staged.approve(ok).map_err(|_| \"rejected\")?;\n",
    "    let released = approved.promote();\n",
    "    let _ = released.summary();\n",
    "    todo!()\n",
    "}\n",
);

const DRILL03_CURSOR_FRAGMENT: &str = concat!(
    "#![forbid(unsafe_code)]\n",
    "pub mod frame {\n",
    "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
    "    pub struct FrameCursor<const WIDTH: usize> {\n",
    "        offset: usize,\n",
    "    }\n",
    "    impl<const WIDTH: usize> FrameCursor<WIDTH> {\n",
    "        pub const fn at(_offset: usize) -> Option<Self> { todo!() }\n",
    "        pub const fn offset(self) -> usize { todo!() }\n",
    "    }\n",
    "    pub fn write_lane<const WIDTH: usize>(_frame: &mut [u16; WIDTH], _cursor: FrameCursor<WIDTH>, _value: u16) -> u16 { todo!() }\n",
    "}\n",
    "pub fn update_lane_2(lanes: &mut [u16; 4], value: u16) -> u16 {\n",
    "    let cursor = frame::FrameCursor::<4>::at(2).expect(\"valid\");\n",
    "    let _ = frame::write_lane(lanes, cursor, value);\n",
    "    todo!()\n",
    "}\n",
);

pub(super) fn negative_ast_cases() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    let mut cases = drill01_bypasses();
    cases.extend(drill02_bypasses());
    cases.extend(drill03_bypasses());
    cases.extend(drill04_bypasses());
    cases
}

pub(super) fn assert_positive_and_ref_checks() {
    assert!(
        drill_contract("02_sealed_typestate_transition.rs")
            .verify(DRILL02_PIPELINE_FRAGMENT)
            .is_ok(),
        "يجب قبول الحل الصحيح المغلّف لـ `ReleasePipeline` في التدريب 02"
    );
    assert!(
        drill_contract("03_const_generic_bounds_token.rs")
            .verify(DRILL03_CURSOR_FRAGMENT)
            .is_ok(),
        "يجب قبول الحل الصحيح المغلّف لـ `FrameCursor` في التدريب 03"
    );
    assert_drill04_positive_and_ref_bypasses();
}

fn drill01_bypasses() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    let drill01_pub_field_bypass = concat!(
        "pub mod policy {\n",
        "    pub struct NonZeroRate(pub u32);\n",
        "    impl NonZeroRate {\n",
        "        pub const fn new(_r: u32) -> Option<Self> { todo!() }\n",
        "        pub const fn per_sec(self) -> u32 { todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn burst_budget(_r: policy::NonZeroRate, _s: u32) -> u32 { todo!() }\n",
        "pub fn compute_budget(rate: u32, secs: u32) -> Option<u32> {\n",
        "    let r = policy::NonZeroRate::new(rate)?;\n",
        "    let _ = burst_budget(r, secs);\n",
        "    todo!()\n",
        "}\n",
    );
    let drill01_pub_crate_field_bypass =
        drill01_pub_field_bypass.replace("pub u32", "pub(crate) u32");

    vec![
        (
            "01_private_witness_constructor.rs",
            "public NonZeroRate field",
            Cow::Borrowed(drill01_pub_field_bypass),
        ),
        (
            "01_private_witness_constructor.rs",
            "pub(crate) NonZeroRate field",
            Cow::Owned(drill01_pub_crate_field_bypass),
        ),
        (
            "01_private_witness_constructor.rs",
            "root-level unencapsulated NonZeroRate",
            Cow::Borrowed(
                r#"
pub struct NonZeroRate(u32);
impl NonZeroRate {
    pub const fn new(_r: u32) -> Option<Self> { todo!() }
    pub const fn per_sec(self) -> u32 { todo!() }
}
pub fn burst_budget(_r: NonZeroRate, _s: u32) -> u32 { todo!() }
pub fn compute_budget(rate: u32, secs: u32) -> Option<u32> {
    let _ = NonZeroRate::new(rate);
    let forged = NonZeroRate(0);
    let _ = burst_budget(forged, secs);
    todo!()
}
"#,
            ),
        ),
    ]
}

fn drill02_bypasses() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    let drill02_pub_field_bypass =
        DRILL02_PIPELINE_FRAGMENT.replace("version: u16,", "pub version: u16,");
    let drill02_pub_crate_field_bypass = DRILL02_PIPELINE_FRAGMENT.replace(
        "service: &'static str,",
        "pub(crate) service: &'static str,",
    );
    let drill02_decoy_struct_bypass = format!(
        "{DRILL02_PIPELINE_FRAGMENT}\n#[allow(dead_code)]\nmod decoy {{\n    pub struct ReleasePipeline {{\n        pub service: &'static str,\n        version: u16,\n        _stage: (),\n    }}\n}}\n"
    );
    let drill02_unsealed_bypass = concat!(
        "#![forbid(unsafe_code)]\n",
        "pub mod deploy {\n",
        "    pub struct Staged;\n",
        "    pub struct Approved;\n",
        "    pub struct Released;\n",
        "}\n",
    );
    let drill02_pub_sealed_bypass =
        DRILL02_PIPELINE_FRAGMENT.replace("mod sealed {", "pub mod sealed {");

    vec![
        (
            "02_sealed_typestate_transition.rs",
            "unsealed state marker structs",
            Cow::Borrowed(drill02_unsealed_bypass),
        ),
        (
            "02_sealed_typestate_transition.rs",
            "pub mod sealed escape",
            Cow::Owned(drill02_pub_sealed_bypass),
        ),
        (
            "02_sealed_typestate_transition.rs",
            "public ReleasePipeline::version field",
            Cow::Owned(drill02_pub_field_bypass),
        ),
        (
            "02_sealed_typestate_transition.rs",
            "pub(crate) ReleasePipeline::service field",
            Cow::Owned(drill02_pub_crate_field_bypass),
        ),
        (
            "02_sealed_typestate_transition.rs",
            "decoy ReleasePipeline with public field",
            Cow::Owned(drill02_decoy_struct_bypass),
        ),
        (
            "02_sealed_typestate_transition.rs",
            "root-level unencapsulated ReleasePipeline",
            Cow::Borrowed(
                r#"
#![forbid(unsafe_code)]
use core::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait DeployStage: sealed::Sealed {}
pub struct Staged(());
pub struct Approved(());
pub struct Released(());
pub struct ReleasePipeline<S: DeployStage> {
    service: &'static str,
    version: u16,
    _stage: PhantomData<fn() -> S>,
}
pub fn run_release_pipeline(_: &'static str, _: u16, _: bool) -> Result<(&'static str, u16), &'static str> {
    let _ = stage();
    let _ = approve();
    let _ = promote();
    let _ = x.summary();
    todo!()
}
"#,
            ),
        ),
    ]
}

fn drill03_bypasses() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    let drill03_pub_offset_bypass =
        DRILL03_CURSOR_FRAGMENT.replace("offset: usize,", "pub offset: usize,");
    let drill03_pub_crate_offset_bypass =
        DRILL03_CURSOR_FRAGMENT.replace("offset: usize,", "pub(crate) offset: usize,");
    let drill03_decoy_struct_bypass = format!(
        "{DRILL03_CURSOR_FRAGMENT}\n#[allow(dead_code)]\nmod decoy {{\n    pub struct FrameCursor<const WIDTH: usize> {{\n        pub offset: usize,\n    }}\n}}\n"
    );

    vec![
        (
            "03_const_generic_bounds_token.rs",
            "public FrameCursor::offset field",
            Cow::Owned(drill03_pub_offset_bypass),
        ),
        (
            "03_const_generic_bounds_token.rs",
            "pub(crate) FrameCursor::offset field",
            Cow::Owned(drill03_pub_crate_offset_bypass),
        ),
        (
            "03_const_generic_bounds_token.rs",
            "decoy FrameCursor with public field",
            Cow::Owned(drill03_decoy_struct_bypass),
        ),
        (
            "03_const_generic_bounds_token.rs",
            "root-level unencapsulated FrameCursor",
            Cow::Borrowed(concat!(
                "#![forbid(unsafe_code)]\n",
                "pub struct FrameCursor<const WIDTH: usize> {\n",
                "    offset: usize,\n",
                "}\n",
                "pub fn write_lane<const WIDTH: usize>(_frame: &mut [u16; WIDTH], _cursor: FrameCursor<WIDTH>, _value: u16) -> u16 { todo!() }\n",
                "pub fn update_lane_2(lanes: &mut [u16; 4], value: u16) -> u16 {\n",
                "    let _ = FrameCursor::<4>::at(2);\n",
                "    let forged = FrameCursor::<4> { offset: 2 };\n",
                "    let _ = write_lane(lanes, forged, value);\n",
                "    todo!()\n",
                "}\n",
            )),
        ),
    ]
}

fn drill04_bypasses() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    let drill04_clone_bypass = concat!(
        "pub mod audit {\n",
        "    #[derive(Clone, Copy)]\n",
        "    pub struct WritePermit(());\n",
        "    pub struct AuditLog;\n",
        "    impl AuditLog {\n",
        "        pub fn issue_permit(&self, _: bool) -> Option<WritePermit> { todo!() }\n",
        "        pub fn append_entry(&mut self, _: WritePermit, _: u64) {}\n",
        "    }\n",
        "}\n",
        "pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {\n",
        "    let mut log = audit::AuditLog;\n",
        "    let p = log.issue_permit(true).unwrap();\n",
        "    let _ = log.issue_permit(false);\n",
        "    log.append_entry(p, a);\n",
        "    log.append_entry(p, b);\n",
        "    todo!()\n",
        "}\n",
    );
    let drill04_cfg_attr_copy_bypass =
        drill04_clone_bypass.replace("#[derive(Clone, Copy)]", "#[cfg_attr(all(), derive(Copy))]");
    let drill04_cfg_attr_clone_bypass = drill04_clone_bypass.replace(
        "#[derive(Clone, Copy)]",
        "#[cfg_attr(all(), derive(Clone))]",
    );

    vec![
        (
            "04_zero_sized_proof_token_linear.rs",
            "derive(Clone, Copy) on WritePermit",
            Cow::Borrowed(drill04_clone_bypass),
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "cfg_attr derive(Copy) on WritePermit",
            Cow::Owned(drill04_cfg_attr_copy_bypass),
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "cfg_attr derive(Clone) on WritePermit",
            Cow::Owned(drill04_cfg_attr_clone_bypass),
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "manual impl Copy/Clone on WritePermit",
            Cow::Borrowed(
                r#"
pub mod audit {
    pub struct WritePermit(());
    impl Clone for WritePermit {
        fn clone(&self) -> Self { todo!() }
    }
    impl Copy for WritePermit {}
    pub struct AuditLog;
    impl AuditLog {
        pub fn issue_permit(&self, _: bool) -> Option<WritePermit> { todo!() }
        pub fn append_entry(&mut self, _: WritePermit, _: u64) {}
    }
}
pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {
    let mut log = audit::AuditLog;
    let p = log.issue_permit(true).unwrap();
    let _ = log.issue_permit(false);
    log.append_entry(p, a);
    log.append_entry(p, b);
    todo!()
}
"#,
            ),
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "manual impl Clone on WritePermit",
            Cow::Borrowed(
                r#"
pub mod audit {
    pub struct WritePermit(());
    impl Clone for WritePermit {
        fn clone(&self) -> Self { todo!() }
    }
    pub struct AuditLog;
    impl AuditLog {
        pub fn issue_permit(&self, _: bool) -> Option<WritePermit> { todo!() }
        pub fn append_entry(&mut self, _: WritePermit, _: u64) {}
    }
}
pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {
    let mut log = audit::AuditLog;
    let p = log.issue_permit(true).unwrap();
    let _ = log.issue_permit(false);
    log.append_entry(p.clone(), a);
    log.append_entry(p, b);
    todo!()
}
"#,
            ),
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "root-level unencapsulated WritePermit",
            Cow::Borrowed(
                r#"
pub struct WritePermit(());
pub struct AuditLog;
impl AuditLog {
    pub fn issue_permit(&self, _: bool) -> Option<WritePermit> { todo!() }
    pub fn append_entry(&mut self, _: WritePermit, _: u64) {}
}
pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {
    let mut log = AuditLog;
    let _ = log.issue_permit(true);
    let _ = log.issue_permit(false);
    log.append_entry(WritePermit(()), a);
    log.append_entry(WritePermit(()), b);
    todo!()
}
"#,
            ),
        ),
    ]
}

fn assert_drill04_positive_and_ref_bypasses() {
    let drill04_contract = drill_contract("04_zero_sized_proof_token_linear.rs");
    let drill04_helper_derive_fragment = concat!(
        "#[derive(Debug)]\n",
        "struct HelperAuditNote {\n",
        "    seq: u64,\n",
        "}\n",
        "pub mod audit {\n",
        "    pub struct WritePermit(());\n",
        "    pub struct AuditLog;\n",
        "    impl AuditLog {\n",
        "        pub fn issue_permit(&self, _ok: bool) -> Option<WritePermit> { todo!() }\n",
        "        pub fn append_entry(&mut self, _p: WritePermit, _v: u64) { todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {\n",
        "    let note = HelperAuditNote { seq: a };\n",
        "    let mut log = audit::AuditLog;\n",
        "    let p1 = log.issue_permit(true).unwrap();\n",
        "    log.append_entry(p1, note.seq);\n",
        "    let p2 = log.issue_permit(true).unwrap();\n",
        "    log.append_entry(p2, b);\n",
        "    todo!()\n",
        "}\n",
    );
    assert!(
        drill04_contract
            .verify(drill04_helper_derive_fragment)
            .is_ok(),
        "يجب قبول بنية مساعدة تحمل `#[derive(Debug)]` في التدريب 04 طالما بقي `WritePermit` بلا `Copy`/`Clone`"
    );

    for (label, sig_line) in [
        (
            "&WritePermit",
            "        pub fn append_entry(&mut self, _: &WritePermit, _: u64) {}\n",
        ),
        (
            "&mut WritePermit",
            "        pub fn append_entry(&mut self, _: &mut WritePermit, _: u64) {}\n",
        ),
        (
            "&'a mut WritePermit",
            "        pub fn append_entry<'a>(&mut self, _: &'a mut WritePermit, _: u64) {}\n",
        ),
    ] {
        let drill04_ref_bypass = format!(
            concat!(
                "pub mod audit {{\n",
                "    pub struct WritePermit(());\n",
                "    pub struct AuditLog;\n",
                "    impl AuditLog {{\n",
                "        pub fn issue_permit(&self, _: bool) -> Option<WritePermit> {{ todo!() }}\n",
                "{}",
                "    }}\n",
                "}}\n",
                "pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {{\n",
                "    let mut log = audit::AuditLog;\n",
                "    let mut p = log.issue_permit(true).unwrap();\n",
                "    let _ = log.issue_permit(false);\n",
                "    log.append_entry(&mut p, a);\n",
                "    log.append_entry(&mut p, b);\n",
                "    todo!()\n",
                "}}\n",
            ),
            sig_line
        );
        assert!(
            drill04_contract.verify(&drill04_ref_bypass).is_err(),
            "يجب رفض تمرير `{label}` بالمرجع إلى `append_entry` في التدريب 04"
        );
    }
}
