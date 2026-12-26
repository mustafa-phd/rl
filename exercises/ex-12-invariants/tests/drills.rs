#![forbid(unsafe_code)]

mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite};

pub(crate) const DRILL01_DRIVER: &str = r#"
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

pub(crate) const DRILL03_DRIVER: &str = r#"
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

pub(crate) const DRILL01_PRIVATE_CONSTRUCTOR_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::policy::NonZeroRate(0);
}
"#;

pub(crate) const DRILL02_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;

fn main() {
    let staged = drill::deploy::ReleasePipeline::stage("api-gateway", 1);
    let _ = staged.promote();
}
"#;

pub(crate) const DRILL02_PRIVATE_FIELD_PROBE: &str = r#"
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

pub(crate) const DRILL02_SEALED_TRAIT_PROBE: &str = r#"
extern crate drill;

struct ForgedStage;
impl drill::deploy::DeployStage for ForgedStage {}

fn main() {}
"#;

pub(crate) const DRILL03_MISMATCHED_WIDTH_PROBE: &str = r#"
extern crate drill;

fn main() {
    let mut lanes = [1u16, 2, 3, 4];
    let wide_cursor = drill::frame::FrameCursor::<8>::at(2).expect("valid");
    let _ = drill::frame::write_lane(&mut lanes, wide_cursor, 9);
}
"#;

pub(crate) const DRILL03_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::frame::FrameCursor::<4> { offset: 99 };
}
"#;

pub(crate) const DRILL04_PRIVATE_CONSTRUCTOR_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::audit::WritePermit(());
}
"#;

pub(crate) const DRILL04_DOUBLE_USE_PROBE: &str = r#"
extern crate drill;

fn main() {
    let mut log = drill::audit::AuditLog::new();
    let permit = log.issue_permit(true).expect("permit");
    log.append_entry(permit, 1);
    log.append_entry(permit, 2);
}
"#;

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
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
    let cases = drills_self_checks::negative_ast_cases();
    let case_refs: Vec<_> = cases
        .iter()
        .map(|(file, desc, src)| (*file, *desc, src.as_ref()))
        .collect();
    suite.assert_contract_self_checks(&case_refs);
    drills_self_checks::assert_extra_self_checks();
    suite.run();
}
