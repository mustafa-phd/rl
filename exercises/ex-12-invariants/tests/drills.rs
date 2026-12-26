#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, DrillSuite};

const DRILL01_DRIVER: &str = r#"
extern crate drill;
use drill::{burst_budget, compute_budget, policy};

fn main() {
    assert_eq!(policy::NonZeroRate::new(0), None);
    assert_eq!(compute_budget(0, 4), None);
    assert_eq!(compute_budget(5, 4), Some(20));
    assert_eq!(compute_budget(u32::MAX, 2), Some(u32::MAX));

    let valid = policy::NonZeroRate::new(7).expect("non-zero rate");
    assert_eq!(burst_budget(valid, 3), 21);
}
"#;

const DRILL02_DRIVER: &str = r#"
extern crate drill;
use drill::{deploy, run_release_pipeline};

fn main() {
    assert_eq!(
        run_release_pipeline("api-gateway", 14, true),
        Ok(("api-gateway", 14))
    );
    assert!(run_release_pipeline("api-gateway", 14, false).is_err());

    let staged = deploy::ReleasePipeline::stage("auth-svc", 3);
    assert!(staged.approve(false).is_err());
    let released = deploy::ReleasePipeline::stage("auth-svc", 3)
        .approve(true)
        .expect("approved")
        .promote();
    assert_eq!(released.summary(), ("auth-svc", 3));
}
"#;

const DRILL03_DRIVER: &str = r#"
extern crate drill;
use drill::{frame, update_lane_2};

fn main() {
    let mut lanes = [100u16, 200, 300, 400];
    let prev = update_lane_2(&mut lanes, 999);
    assert_eq!(prev, 300);
    assert_eq!(lanes, [100, 200, 999, 400]);

    let prev2 = update_lane_2(&mut lanes, 555);
    assert_eq!(prev2, 999);
    assert_eq!(lanes, [100, 200, 555, 400]);

    assert_eq!(frame::FrameCursor::<4>::at(4), None);
    assert_eq!(frame::FrameCursor::<4>::at(usize::MAX), None);

    let c0 = frame::FrameCursor::<4>::at(0).expect("offset 0 valid for width 4");
    assert_eq!(frame::write_lane(&mut lanes, c0, 77), 100);
    assert_eq!(lanes[0], 77);

    let c3 = frame::FrameCursor::<4>::at(3).expect("offset 3 valid for width 4");
    assert_eq!(frame::write_lane(&mut lanes, c3, 88), 400);
    assert_eq!(lanes[3], 88);

    let mut wide = [10u16, 20, 30, 40, 50, 60, 70, 80];
    assert_eq!(frame::FrameCursor::<8>::at(8), None);
    assert_eq!(frame::FrameCursor::<8>::at(usize::MAX), None);

    let w0 = frame::FrameCursor::<8>::at(0).expect("offset 0 valid for width 8");
    assert_eq!(frame::write_lane(&mut wide, w0, 111), 10);
    assert_eq!(wide[0], 111);

    let w7 = frame::FrameCursor::<8>::at(7).expect("offset 7 valid for width 8");
    assert_eq!(frame::write_lane(&mut wide, w7, 888), 80);
    assert_eq!(wide[7], 888);
    assert_eq!(wide, [111, 20, 30, 40, 50, 60, 70, 888]);
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate drill;
use drill::{audit, record_two_entries};

fn main() {
    assert_eq!(core::mem::size_of::<audit::WritePermit>(), 0);
    assert_eq!(record_two_entries(1, 2), vec![1, 2]);
    assert_eq!(record_two_entries(42, 99), vec![42, 99]);

    let log = audit::AuditLog::new();
    assert!(log.issue_permit(false).is_none());
}
"#;

const DRILL01_PRIVATE_CONSTRUCTOR_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::policy::NonZeroRate(0);
}
"#;

const DRILL02_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;

fn main() {
    let staged = drill::deploy::ReleasePipeline::stage("api-gateway", 1);
    let _ = staged.promote();
}
"#;

const DRILL02_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;
use core::marker::PhantomData;

fn main() {
    let _forged: drill::deploy::ReleasePipeline<drill::deploy::Released> =
        drill::deploy::ReleasePipeline {
            service: "forged",
            version: 99,
            _stage: PhantomData,
        };
}
"#;

const DRILL02_SEALED_TRAIT_PROBE: &str = r#"
extern crate drill;

struct ForgedStage;
impl drill::deploy::DeployStage for ForgedStage {}

fn main() {}
"#;

const DRILL03_MISMATCHED_WIDTH_PROBE: &str = r#"
extern crate drill;

fn main() {
    let mut lanes = [1u16, 2, 3, 4];
    let wide_cursor = drill::frame::FrameCursor::<8>::at(2).expect("valid");
    let _ = drill::frame::write_lane(&mut lanes, wide_cursor, 9);
}
"#;

const DRILL03_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::frame::FrameCursor::<4> { offset: 99 };
}
"#;

const DRILL04_PRIVATE_CONSTRUCTOR_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::audit::WritePermit(());
}
"#;

const DRILL04_DOUBLE_USE_PROBE: &str = r#"
extern crate drill;

fn main() {
    let mut log = drill::audit::AuditLog::new();
    let permit = log.issue_permit(true).expect("permit");
    log.append_entry(permit, 1);
    log.append_entry(permit, 2);
}
"#;

fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_private_witness_constructor.rs" => {
            DrillContract::new("01_private_witness_constructor.rs")
                .require_all_fields_private("NonZeroRate", &["0"])
                .require_encapsulated_in_mod("NonZeroRate")
                .require_unique_fn("burst_budget")
                .custom(|parsed, _raw| {
                    let Some(new_body) = parsed.method_body("NonZeroRate", "new") else {
                        return Err(
                            "انتهاك بوابة الإنشاء: يجب الإبقاء على `NonZeroRate::new` في التدريب 01."
                                .to_string(),
                        );
                    };
                    if !new_body.sig_contains_ident("Option") {
                        return Err(
                            "انتهاك توقيع الباني: يجب أن يعيد `NonZeroRate::new` القيمة `Option<Self>`."
                                .to_string(),
                        );
                    }
                    let budget_body = parsed.unique_fn_body(
                        "01_private_witness_constructor.rs",
                        "compute_budget",
                    )?;
                    if !budget_body.contains_method_or_path_call("new")
                        || !budget_body.contains_method_or_path_call("burst_budget")
                    {
                        return Err(
                            "انتهاك بوابة الشاهد الخاص في `compute_budget`: يجب استخدام `NonZeroRate::new(...)` واستدعاء `burst_budget`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        "02_sealed_typestate_transition.rs" => {
            DrillContract::new("02_sealed_typestate_transition.rs")
                .sealed_typestate(
                    &["Staged", "Approved", "Released"],
                    Some(("DeployStage", "sealed::Sealed")),
                    "ReleasePipeline",
                    &["service", "version", "_stage"],
                    true,
                )
                .require_inner_attr("#![forbid(unsafe_code)]")
                .require_fn_calls("run_release_pipeline", &["stage", "approve", "promote"])
                .custom(|parsed, _raw| {
                    let pipe_body = parsed.unique_fn_body(
                        "02_sealed_typestate_transition.rs",
                        "run_release_pipeline",
                    )?;
                    if !pipe_body.contains_method_or_path_call("summary") {
                        return Err(
                            "انتهاك الانتقال الخطّي في `run_release_pipeline`: يجب تنفيذ التسلسل `stage -> approve -> promote` واستدعاء `summary()`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        "03_const_generic_bounds_token.rs" => {
            DrillContract::new("03_const_generic_bounds_token.rs")
                .require_all_fields_private("FrameCursor", &["offset"])
                .require_encapsulated_in_mod("FrameCursor")
                .require_inner_attr("#![forbid(unsafe_code)]")
                .require_fn_calls("update_lane_2", &["write_lane", "at"])
                .custom(|parsed, _raw| {
                    let write_body = parsed
                        .unique_fn_body("03_const_generic_bounds_token.rs", "write_lane")?;
                    if !write_body.sig_contains_ident("FrameCursor")
                        || !write_body.sig_contains_ident("WIDTH")
                    {
                        return Err(
                            "انتهاك توقيع `write_lane`: يجب الإبقاء على المعامل العام الثابت `WIDTH` والنوع `FrameCursor<WIDTH>`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        "04_zero_sized_proof_token_linear.rs" => {
            DrillContract::new("04_zero_sized_proof_token_linear.rs")
                .require_encapsulated_in_mod("WritePermit")
                .forbid_trait_on_type("WritePermit", "Copy")
                .forbid_trait_on_type("WritePermit", "Clone")
                .custom(|parsed, _raw| {
                    if !parsed.has_pub_sealed_unit_struct("WritePermit") {
                        return Err(
                            "انتهاك رمز القدرة المختوم: يجب الإبقاء على `pub struct WritePermit(());` في التدريب 04."
                                .to_string(),
                        );
                    }
                    let Some(append_body) = parsed.method_body("AuditLog", "append_entry") else {
                        return Err(
                            "انتهاك بنية السجل: يجب الإبقاء على `AuditLog::append_entry` في التدريب 04."
                                .to_string(),
                        );
                    };
                    if !append_body.param_is_owned_type("WritePermit")
                        || append_body.has_reference_param_to("WritePermit")
                    {
                        return Err(
                            "انتهاك استهلاك الإذن: يجب أن يستهلك `append_entry` المعامل `WritePermit` بالقيمة لا بالمرجع (`&WritePermit` أو `&mut WritePermit`)."
                                .to_string(),
                        );
                    }
                    let record_body = parsed.unique_fn_body(
                        "04_zero_sized_proof_token_linear.rs",
                        "record_two_entries",
                    )?;
                    if record_body.count_calls("issue_permit") < 2
                        || record_body.count_calls("append_entry") < 2
                    {
                        return Err(
                            "انتهاك أحادية الاستخدام في `record_two_entries`: يجب استصدار إذن مستقل عبر `issue_permit` لكل استدعاء `append_entry`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        other => panic!("unexpected drill file name: {other}"),
    }
}

fn assert_drill_contract_self_checks(suite: &DrillSuite) {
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

    let drill02_pipeline_fragment = concat!(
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
    let drill02_pub_field_bypass =
        drill02_pipeline_fragment.replace("version: u16,", "pub version: u16,");
    let drill02_pub_crate_field_bypass = drill02_pipeline_fragment.replace(
        "service: &'static str,",
        "pub(crate) service: &'static str,",
    );
    let drill02_decoy_struct_bypass = format!(
        "{drill02_pipeline_fragment}\n#[allow(dead_code)]\nmod decoy {{\n    pub struct ReleasePipeline {{\n        pub service: &'static str,\n        version: u16,\n        _stage: (),\n    }}\n}}\n"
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
        drill02_pipeline_fragment.replace("mod sealed {", "pub mod sealed {");

    let drill03_cursor_fragment = concat!(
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
    let drill03_pub_offset_bypass =
        drill03_cursor_fragment.replace("offset: usize,", "pub offset: usize,");
    let drill03_pub_crate_offset_bypass =
        drill03_cursor_fragment.replace("offset: usize,", "pub(crate) offset: usize,");
    let drill03_decoy_struct_bypass = format!(
        "{drill03_cursor_fragment}\n#[allow(dead_code)]\nmod decoy {{\n    pub struct FrameCursor<const WIDTH: usize> {{\n        pub offset: usize,\n    }}\n}}\n"
    );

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

    suite.assert_contract_self_checks(&[
        (
            "01_private_witness_constructor.rs",
            "public NonZeroRate field",
            drill01_pub_field_bypass,
        ),
        (
            "01_private_witness_constructor.rs",
            "pub(crate) NonZeroRate field",
            &drill01_pub_crate_field_bypass,
        ),
        (
            "01_private_witness_constructor.rs",
            "root-level unencapsulated NonZeroRate",
            concat!(
                "pub struct NonZeroRate(u32);\n",
                "impl NonZeroRate {\n",
                "    pub const fn new(_r: u32) -> Option<Self> { todo!() }\n",
                "    pub const fn per_sec(self) -> u32 { todo!() }\n",
                "}\n",
                "pub fn burst_budget(_r: NonZeroRate, _s: u32) -> u32 { todo!() }\n",
                "pub fn compute_budget(rate: u32, secs: u32) -> Option<u32> {\n",
                "    let _ = NonZeroRate::new(rate);\n",
                "    let forged = NonZeroRate(0);\n",
                "    let _ = burst_budget(forged, secs);\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "02_sealed_typestate_transition.rs",
            "unsealed state marker structs",
            drill02_unsealed_bypass,
        ),
        (
            "02_sealed_typestate_transition.rs",
            "pub mod sealed escape",
            &drill02_pub_sealed_bypass,
        ),
        (
            "02_sealed_typestate_transition.rs",
            "public ReleasePipeline::version field",
            &drill02_pub_field_bypass,
        ),
        (
            "02_sealed_typestate_transition.rs",
            "pub(crate) ReleasePipeline::service field",
            &drill02_pub_crate_field_bypass,
        ),
        (
            "02_sealed_typestate_transition.rs",
            "decoy ReleasePipeline with public field",
            &drill02_decoy_struct_bypass,
        ),
        (
            "02_sealed_typestate_transition.rs",
            "root-level unencapsulated ReleasePipeline",
            concat!(
                "#![forbid(unsafe_code)]\n",
                "use core::marker::PhantomData;\n",
                "mod sealed { pub trait Sealed {} }\n",
                "pub trait DeployStage: sealed::Sealed {}\n",
                "pub struct Staged(());\n",
                "pub struct Approved(());\n",
                "pub struct Released(());\n",
                "pub struct ReleasePipeline<S: DeployStage> {\n",
                "    service: &'static str,\n",
                "    version: u16,\n",
                "    _stage: PhantomData<fn() -> S>,\n",
                "}\n",
                "pub fn run_release_pipeline(_: &'static str, _: u16, _: bool) -> Result<(&'static str, u16), &'static str> {\n",
                "    let _ = stage();\n",
                "    let _ = approve();\n",
                "    let _ = promote();\n",
                "    let _ = x.summary();\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "03_const_generic_bounds_token.rs",
            "public FrameCursor::offset field",
            &drill03_pub_offset_bypass,
        ),
        (
            "03_const_generic_bounds_token.rs",
            "pub(crate) FrameCursor::offset field",
            &drill03_pub_crate_offset_bypass,
        ),
        (
            "03_const_generic_bounds_token.rs",
            "decoy FrameCursor with public field",
            &drill03_decoy_struct_bypass,
        ),
        (
            "03_const_generic_bounds_token.rs",
            "root-level unencapsulated FrameCursor",
            concat!(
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
            ),
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "derive(Clone, Copy) on WritePermit",
            drill04_clone_bypass,
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "cfg_attr derive(Copy) on WritePermit",
            &drill04_cfg_attr_copy_bypass,
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "cfg_attr derive(Clone) on WritePermit",
            &drill04_cfg_attr_clone_bypass,
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "manual impl Copy/Clone on WritePermit",
            concat!(
                "pub mod audit {\n",
                "    pub struct WritePermit(());\n",
                "    impl Clone for WritePermit {\n",
                "        fn clone(&self) -> Self { todo!() }\n",
                "    }\n",
                "    impl Copy for WritePermit {}\n",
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
            ),
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "manual impl Clone on WritePermit",
            concat!(
                "pub mod audit {\n",
                "    pub struct WritePermit(());\n",
                "    impl Clone for WritePermit {\n",
                "        fn clone(&self) -> Self { todo!() }\n",
                "    }\n",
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
                "    log.append_entry(p.clone(), a);\n",
                "    log.append_entry(p, b);\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "04_zero_sized_proof_token_linear.rs",
            "root-level unencapsulated WritePermit",
            concat!(
                "pub struct WritePermit(());\n",
                "pub struct AuditLog;\n",
                "impl AuditLog {\n",
                "    pub fn issue_permit(&self, _: bool) -> Option<WritePermit> { todo!() }\n",
                "    pub fn append_entry(&mut self, _: WritePermit, _: u64) {}\n",
                "}\n",
                "pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {\n",
                "    let mut log = AuditLog;\n",
                "    let _ = log.issue_permit(true);\n",
                "    let _ = log.issue_permit(false);\n",
                "    log.append_entry(WritePermit(()), a);\n",
                "    log.append_entry(WritePermit(()), b);\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
    ]);

    assert!(
        drill_contract("02_sealed_typestate_transition.rs")
            .verify(drill02_pipeline_fragment)
            .is_ok(),
        "يجب قبول الحل الصحيح المغلّف لـ `ReleasePipeline` في التدريب 02"
    );
    assert!(
        drill_contract("03_const_generic_bounds_token.rs")
            .verify(drill03_cursor_fragment)
            .is_ok(),
        "يجب قبول الحل الصحيح المغلّف لـ `FrameCursor` في التدريب 03"
    );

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

    // فحص تجاوز سلوكي: تطبيق مزيف لـ `compute_budget` يمرّر حارس AST لكن يفشل أمام المشغّل الخارجي
    let bypass_tmp = ex_guard_kit::drills::TempDirGuard::new("ex_12_behavioral_bypass");
    let bypass_drills = bypass_tmp.path().join("drills");
    std::fs::create_dir_all(&bypass_drills).expect("create temp drills dir");
    let bypass_drill01_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod policy {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct NonZeroRate(u32);\n",
        "    impl NonZeroRate {\n",
        "        pub const fn new(rate: u32) -> Option<Self> { if false { todo!() } Some(Self(rate)) }\n",
        "        pub const fn per_sec(self) -> u32 { if false { todo!() } self.0 }\n",
        "    }\n",
        "}\n",
        "pub fn burst_budget(rate: policy::NonZeroRate, secs: u32) -> u32 {\n",
        "    if false { todo!() }\n",
        "    rate.per_sec().saturating_mul(secs)\n",
        "}\n",
        "pub fn compute_budget(rate: u32, secs: u32) -> Option<u32> {\n",
        "    let valid = policy::NonZeroRate::new(rate)?;\n",
        "    if false { todo!() }\n",
        "    Some(burst_budget(valid, secs))\n",
        "}\n",
    );
    std::fs::write(
        bypass_drills.join("01_private_witness_constructor.rs"),
        bypass_drill01_stub,
    )
    .expect("write spoof drill");
    let errs = DrillSuite::new("ex_12_bypass", bypass_tmp.path())
        .add_lib_with_driver_contract(
            drill_contract("01_private_witness_constructor.rs"),
            "drill",
            true,
            DRILL01_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(
        !errs.is_empty(),
        "يجب أن يرفض المشغّل الخارجي التطبيق المزيف لـ `NonZeroRate::new` حتى مع اجتياز حارس AST"
    );

    // فحص تجاوز سلوكي للتدريب 03: تثبيت الحد عند 4 بدل WIDTH يجب أن يفشل أمام FrameCursor::<8>
    let bypass_drill03_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod frame {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct FrameCursor<const WIDTH: usize> { offset: usize }\n",
        "    impl<const WIDTH: usize> FrameCursor<WIDTH> {\n",
        "        pub const fn at(offset: usize) -> Option<Self> {\n",
        "            if false { todo!() }\n",
        "            if offset < 4 { Some(Self { offset }) } else { None }\n",
        "        }\n",
        "        pub const fn offset(self) -> usize { if false { todo!() } self.offset }\n",
        "    }\n",
        "    pub fn write_lane<const WIDTH: usize>(frame: &mut [u16; WIDTH], cursor: FrameCursor<WIDTH>, value: u16) -> u16 {\n",
        "        if false { todo!() }\n",
        "        let prev = frame[cursor.offset()];\n",
        "        frame[cursor.offset()] = value;\n",
        "        prev\n",
        "    }\n",
        "}\n",
        "pub fn update_lane_2(lanes: &mut [u16; 4], value: u16) -> u16 {\n",
        "    if false { todo!() }\n",
        "    let cursor = frame::FrameCursor::<4>::at(2).expect(\"valid\");\n",
        "    frame::write_lane(lanes, cursor, value)\n",
        "}\n",
    );
    std::fs::write(
        bypass_drills.join("03_const_generic_bounds_token.rs"),
        bypass_drill03_stub,
    )
    .expect("write spoof drill 03");
    let errs03 = DrillSuite::new("ex_12_bypass_03", bypass_tmp.path())
        .add_lib_with_driver_contract(
            drill_contract("03_const_generic_bounds_token.rs"),
            "drill",
            true,
            DRILL03_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(
        !errs03.is_empty(),
        "يجب أن يرفض المشغّل الخارجي التطبيق المزيف الذي يثبّت الحد عند 4 بدل WIDTH في `FrameCursor`"
    );

    assert_drill01_probe_self_checks();
    assert_drill02_probe_self_checks();
    assert_drill03_probe_self_checks();
    assert_drill04_probe_self_checks();
}

fn run_single_probe_check(
    label: &str,
    file_name: &'static str,
    src: &str,
    driver: &'static str,
    probe: (&'static str, &'static str, &'static str, &'static str),
) -> Vec<String> {
    let tmp = ex_guard_kit::drills::TempDirGuard::new(label);
    std::fs::write(tmp.path().join(file_name), src).expect("write probe self-check drill");
    DrillSuite::new(label, env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(tmp.path())
        .add_lib_with_driver(file_name, "drill", true, driver)
        .expect_external_compile_fail(file_name, probe.0, probe.1, probe.2, probe.3)
        .run_collecting_errors()
}

fn assert_drill01_probe_self_checks() {
    let solved_drill01 = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod policy {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct NonZeroRate(u32);\n",
        "    impl NonZeroRate {\n",
        "        pub const fn new(rate: u32) -> Option<Self> { if rate > 0 { Some(Self(rate)) } else { None } }\n",
        "        pub const fn per_sec(self) -> u32 { self.0 }\n",
        "    }\n",
        "}\n",
        "pub fn burst_budget(rate: policy::NonZeroRate, secs: u32) -> u32 { rate.per_sec().saturating_mul(secs) }\n",
        "pub fn compute_budget(rate: u32, secs: u32) -> Option<u32> {\n",
        "    let valid = policy::NonZeroRate::new(rate)?;\n",
        "    Some(burst_budget(valid, secs))\n",
        "}\n",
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
        solved_drill01,
        DRILL01_DRIVER,
        probe01,
    );
    assert!(
        ok01.is_empty(),
        "solved drill01 must pass E0603 probe: {ok01:?}"
    );
    let bad01 = run_single_probe_check(
        "ex12_p01_bad",
        "01_private_witness_constructor.rs",
        &solved_drill01.replace(
            "pub struct NonZeroRate(u32);",
            "pub struct NonZeroRate(pub u32);",
        ),
        DRILL01_DRIVER,
        probe01,
    );
    assert!(
        !bad01.is_empty(),
        "public NonZeroRate field must fail E0603 probe"
    );
}

fn assert_drill02_probe_self_checks() {
    let solved_drill02 = concat!(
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
        "        pub const fn stage(service: &'static str, version: u16) -> Self { Self { service, version, _stage: PhantomData } }\n",
        "        pub fn approve(self, ok: bool) -> Result<ReleasePipeline<Approved>, Self> {\n",
        "            if ok { Ok(ReleasePipeline { service: self.service, version: self.version, _stage: PhantomData }) } else { Err(self) }\n",
        "        }\n",
        "    }\n",
        "    impl ReleasePipeline<Approved> {\n",
        "        pub fn promote(self) -> ReleasePipeline<Released> { ReleasePipeline { service: self.service, version: self.version, _stage: PhantomData } }\n",
        "    }\n",
        "    impl ReleasePipeline<Released> {\n",
        "        pub const fn summary(&self) -> (&'static str, u16) { (self.service, self.version) }\n",
        "    }\n",
        "}\n",
        "pub fn run_release_pipeline(svc: &'static str, ver: u16, ok: bool) -> Result<(&'static str, u16), &'static str> {\n",
        "    let staged = deploy::ReleasePipeline::stage(svc, ver);\n",
        "    let approved = staged.approve(ok).map_err(|_| \"rejected\")?;\n",
        "    Ok(approved.promote().summary())\n",
        "}\n",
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
            solved_drill02,
            DRILL02_DRIVER,
            probe,
        );
        assert!(
            ok.is_empty(),
            "solved drill02 must pass {tag} probe: {ok:?}"
        );
    }

    let weak_trans = solved_drill02.replace(
        "impl ReleasePipeline<Staged> {",
        "impl ReleasePipeline<Staged> {\n        pub fn promote(self) -> ReleasePipeline<Released> { ReleasePipeline { service: self.service, version: self.version, _stage: PhantomData } }",
    );
    assert!(
        !run_single_probe_check(
            "ex12_p02_bad_trans",
            "02_sealed_typestate_transition.rs",
            &weak_trans,
            DRILL02_DRIVER,
            p02_trans
        )
        .is_empty(),
        "exposing promote on Staged must fail E0599 probe"
    );

    let weak_field = solved_drill02.replace(
        "{ service: &'static str, version: u16, _stage: PhantomData<fn() -> S> }",
        "{ pub service: &'static str, pub version: u16, pub _stage: PhantomData<fn() -> S> }",
    );
    assert!(
        !run_single_probe_check(
            "ex12_p02_bad_field",
            "02_sealed_typestate_transition.rs",
            &weak_field,
            DRILL02_DRIVER,
            p02_field
        )
        .is_empty(),
        "public ReleasePipeline fields must fail E0451 probe"
    );

    let weak_seal = solved_drill02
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
            &weak_seal,
            DRILL02_DRIVER,
            p02_seal
        )
        .is_empty(),
        "unsealed DeployStage must fail E0277 probe"
    );
}

fn assert_drill03_probe_self_checks() {
    let solved_drill03 = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod frame {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct FrameCursor<const WIDTH: usize> { offset: usize }\n",
        "    impl<const WIDTH: usize> FrameCursor<WIDTH> {\n",
        "        pub const fn at(offset: usize) -> Option<Self> { if offset < WIDTH { Some(Self { offset }) } else { None } }\n",
        "        pub const fn offset(self) -> usize { self.offset }\n",
        "    }\n",
        "    pub fn write_lane<const WIDTH: usize>(frame: &mut [u16; WIDTH], cursor: FrameCursor<WIDTH>, value: u16) -> u16 {\n",
        "        let prev = frame[cursor.offset()];\n",
        "        frame[cursor.offset()] = value;\n",
        "        prev\n",
        "    }\n",
        "}\n",
        "pub fn update_lane_2(lanes: &mut [u16; 4], value: u16) -> u16 {\n",
        "    let cursor = frame::FrameCursor::<4>::at(2).expect(\"valid\");\n",
        "    frame::write_lane(lanes, cursor, value)\n",
        "}\n",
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
            solved_drill03,
            DRILL03_DRIVER,
            probe,
        );
        assert!(
            ok.is_empty(),
            "solved drill03 must pass {tag} probe: {ok:?}"
        );
    }

    let weak_width = solved_drill03.replace(
        "pub fn write_lane<const WIDTH: usize>(frame: &mut [u16; WIDTH], cursor: FrameCursor<WIDTH>, value: u16) -> u16",
        "pub fn write_lane<const WIDTH: usize, const CW: usize>(frame: &mut [u16; WIDTH], cursor: FrameCursor<CW>, value: u16) -> u16",
    );
    assert!(
        !run_single_probe_check(
            "ex12_p03_bad_width",
            "03_const_generic_bounds_token.rs",
            &weak_width,
            DRILL03_DRIVER,
            p03_width
        )
        .is_empty(),
        "decoupled WIDTH const generic must fail E0308 probe"
    );

    let weak_offset = solved_drill03.replace("{ offset: usize }", "{ pub offset: usize }");
    assert!(
        !run_single_probe_check(
            "ex12_p03_bad_field",
            "03_const_generic_bounds_token.rs",
            &weak_offset,
            DRILL03_DRIVER,
            p03_field
        )
        .is_empty(),
        "public FrameCursor::offset must fail E0451 probe"
    );
}

fn assert_drill04_probe_self_checks() {
    let solved_drill04 = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod audit {\n",
        "    use core::mem::size_of;\n",
        "    pub struct WritePermit(());\n",
        "    pub struct AuditLog { entries: Vec<u64> }\n",
        "    impl AuditLog {\n",
        "        pub const fn new() -> Self { Self { entries: Vec::new() } }\n",
        "        pub fn issue_permit(&self, authorized: bool) -> Option<WritePermit> {\n",
        "            let _ = size_of::<WritePermit>();\n",
        "            if authorized { Some(WritePermit(())) } else { None }\n",
        "        }\n",
        "        pub fn append_entry(&mut self, _permit: WritePermit, seq: u64) { self.entries.push(seq); }\n",
        "        pub fn entries(&self) -> &[u64] { &self.entries }\n",
        "    }\n",
        "}\n",
        "pub fn record_two_entries(first: u64, second: u64) -> Vec<u64> {\n",
        "    let mut log = audit::AuditLog::new();\n",
        "    let p1 = log.issue_permit(true).expect(\"p1\");\n",
        "    log.append_entry(p1, first);\n",
        "    let p2 = log.issue_permit(true).expect(\"p2\");\n",
        "    log.append_entry(p2, second);\n",
        "    log.entries().to_vec()\n",
        "}\n",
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
            solved_drill04,
            DRILL04_DRIVER,
            probe,
        );
        assert!(
            ok.is_empty(),
            "solved drill04 must pass {tag} probe: {ok:?}"
        );
    }

    let weak_ctor = solved_drill04.replace(
        "pub struct WritePermit(());",
        "pub struct WritePermit(pub ());",
    );
    assert!(
        !run_single_probe_check(
            "ex12_p04_bad_ctor",
            "04_zero_sized_proof_token_linear.rs",
            &weak_ctor,
            DRILL04_DRIVER,
            p04_ctor
        )
        .is_empty(),
        "public WritePermit(pub ()) must fail E0603 probe"
    );

    let weak_copy = solved_drill04.replace(
        "pub struct WritePermit(());",
        "#[derive(Clone, Copy)]\n    pub struct WritePermit(());",
    );
    assert!(
        !run_single_probe_check(
            "ex12_p04_bad_move",
            "04_zero_sized_proof_token_linear.rs",
            &weak_copy,
            DRILL04_DRIVER,
            p04_move
        )
        .is_empty(),
        "Copy WritePermit must fail E0382 double-use probe"
    );
}

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_12", env!("CARGO_MANIFEST_DIR"))
        .add_lib_with_driver_contract(
            drill_contract("01_private_witness_constructor.rs"),
            "drill",
            true,
            DRILL01_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("02_sealed_typestate_transition.rs"),
            "drill",
            true,
            DRILL02_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("03_const_generic_bounds_token.rs"),
            "drill",
            true,
            DRILL03_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("04_zero_sized_proof_token_linear.rs"),
            "drill",
            true,
            DRILL04_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .expect_external_compile_fail(
            "01_private_witness_constructor.rs",
            "E0603",
            "NonZeroRate",
            DRILL01_PRIVATE_CONSTRUCTOR_PROBE,
            "انتهاك بوابة الشاهد الخاص: تمكّن السائق الخارجي من بناء `policy::NonZeroRate` مباشرةً.",
        )
        .expect_external_compile_fail(
            "02_sealed_typestate_transition.rs",
            "E0599",
            "promote",
            DRILL02_INVALID_TRANSITION_PROBE,
            "انتهاك انتقال الحالة: تمكّن السائق الخارجي من استدعاء `promote` على `ReleasePipeline<Staged>`.",
        )
        .expect_external_compile_fail(
            "02_sealed_typestate_transition.rs",
            "E0451",
            "service",
            DRILL02_PRIVATE_FIELD_PROBE,
            "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `deploy::ReleasePipeline` مباشرةً.",
        )
        .expect_external_compile_fail(
            "02_sealed_typestate_transition.rs",
            "E0277",
            "Sealed",
            DRILL02_SEALED_TRAIT_PROBE,
            "انتهاك ختم السمة: تمكّن السائق الخارجي من تطبيق `DeployStage` على نوع خارجي.",
        )
        .expect_external_compile_fail(
            "03_const_generic_bounds_token.rs",
            "E0308",
            "FrameCursor",
            DRILL03_MISMATCHED_WIDTH_PROBE,
            "انتهاك حدود العرض الثابت: تمكّن السائق الخارجي من تمرير `FrameCursor<8>` إلى مصفوفة بعرض `4`.",
        )
        .expect_external_compile_fail(
            "03_const_generic_bounds_token.rs",
            "E0451",
            "offset",
            DRILL03_PRIVATE_FIELD_PROBE,
            "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `frame::FrameCursor` مباشرة بحقل `offset`.",
        )
        .expect_external_compile_fail(
            "04_zero_sized_proof_token_linear.rs",
            "E0603",
            "WritePermit",
            DRILL04_PRIVATE_CONSTRUCTOR_PROBE,
            "انتهاك رمز القدرة المختوم: تمكّن السائق الخارجي من بناء `audit::WritePermit(())` مباشرةً.",
        )
        .expect_external_compile_fail(
            "04_zero_sized_proof_token_linear.rs",
            "E0382",
            "permit",
            DRILL04_DOUBLE_USE_PROBE,
            "انتهاك أحادية الاستخدام: تمكّن السائق الخارجي من إعادة استخدام `audit::WritePermit` بعد نقله.",
        )
        .forbid_trait_compile_fail(
            "04_zero_sized_proof_token_linear.rs",
            "audit::WritePermit",
            "Copy",
        )
        .forbid_trait_compile_fail(
            "04_zero_sized_proof_token_linear.rs",
            "audit::WritePermit",
            "Clone",
        );
    assert_drill_contract_self_checks(&suite);
    suite.run();
}
