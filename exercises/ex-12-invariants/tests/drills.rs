#![cfg(test)]
#![forbid(unsafe_code)]

mod drill_drivers;
mod drills_self_checks;

pub(crate) use drill_drivers::{
    DRILL01_DRIVER, DRILL01_PRIVATE_CONSTRUCTOR_PROBE, DRILL02_INVALID_TRANSITION_PROBE,
    DRILL02_PRIVATE_FIELD_PROBE, DRILL02_SEALED_TRAIT_PROBE, DRILL03_DRIVER,
    DRILL03_MISMATCHED_WIDTH_PROBE, DRILL03_PRIVATE_FIELD_PROBE, DRILL04_DOUBLE_USE_PROBE,
    DRILL04_PRIVATE_CONSTRUCTOR_PROBE,
};
use ex_guard_kit::{DrillContract, DrillSuite};

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_private_witness_constructor.rs" => {
            DrillContract::new("01_private_witness_constructor.rs")
                .private_encapsulated_struct("NonZeroRate", &["0"])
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
                .forbid_unsafe_attr()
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
                .private_encapsulated_struct("FrameCursor", &["offset"])
                .forbid_unsafe_attr()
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
                .forbid_copy_clone("WritePermit")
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
        .add_lib_drills_with_contracts(drill_drivers::DRILL_SPECS, drill_contract)
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .expect_external_compile_fails(drill_drivers::EXTERNAL_PROBES)
        .forbid_traits_compile_fail(
            "04_zero_sized_proof_token_linear.rs",
            "audit::WritePermit",
            &["Copy", "Clone"],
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
