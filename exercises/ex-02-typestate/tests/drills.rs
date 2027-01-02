//! حارس تدريبات المترجم للمستوى 2 (`exercises/ex-02-typestate/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` مع فحوص ذاتية موحّدة عبر [`DrillSuite::assert_contract_self_checks`].

#![cfg(test)]
#![forbid(unsafe_code)]

mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite};

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_sealed_typestate_private_field.rs" => {
            DrillContract::new("01_sealed_typestate_private_field.rs")
                .sealed_typestate(
                    &["Unauthenticated", "Authenticated"],
                    Some(("SessionState", "sealed::Sealed")),
                    "Session",
                    &["user", "_state"],
                    true,
                )
                .require_fn_calls("login_alice", &["new", "authenticate"])
                .custom(|parsed, _raw| {
                    let auth_fn = parsed.unique_fn_body(
                        "01_sealed_typestate_private_field.rs",
                        "authenticate",
                    )?;
                    if !auth_fn.sig_contains_ident("Authenticated") {
                        return Err(
                            "انتهاك توقيع التدريب 01: يجب أن تُعيد `authenticate` جلسة `Session<Authenticated>`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        "02_dyn_compat_where_self_sized.rs" => {
            DrillContract::new("02_dyn_compat_where_self_sized.rs").custom(|parsed, _raw| {
                let fmt_fn = parsed.unique_fn_body(
                    "02_dyn_compat_where_self_sized.rs",
                    "formatted_with",
                )?;
                if !fmt_fn.sig_contains_ident("Display") || !fmt_fn.has_where_self_sized() {
                    return Err(
                        "انتهاك توافق الكائنات في التدريب 02: يجب إبقاء `<T: Display>` وإضافة القيد `where Self: Sized` على `formatted_with`."
                            .to_string(),
                    );
                }
                let sum_fn =
                    parsed.unique_fn_body("02_dyn_compat_where_self_sized.rs", "sum_all")?;
                if !sum_fn.sig_compact().contains("dynMetric") {
                    return Err(
                        "انتهاك توقيع التدريب 02: يجب أن تستقبل `sum_all` شريحة `&[&dyn Metric]`."
                            .to_string(),
                    );
                }
                Ok(())
            })
        }
        "03_phantom_unused_and_send.rs" => DrillContract::new("03_phantom_unused_and_send.rs")
            .require_field_type_ident("LocalOnly", "Rc")
            .require_field_type_ident("Ticket", "PhantomData")
            .custom(|parsed, _raw| {
                if parsed.has_any_unsafe_code()
                    || parsed.has_any_unsafe_impl()
                    || parsed.has_trait_impl_for("Send", "Ticket")
                {
                    return Err(
                        "انتهاك ثابت الأمان في التدريب 03: يُمنع استخدام `unsafe` أو `unsafe impl Send` (بما في ذلك عبر نوع غلافي)؛ استخدم `PhantomData<fn() -> State>`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "04_fnonce_vs_fnmut_capture.rs" => DrillContract::new("04_fnonce_vs_fnmut_capture.rs")
            .require_fn_calls("collect_tagged_events", &["apply_twice"])
            .custom(|parsed, _raw| {
                let apply_fn =
                    parsed.unique_fn_body("04_fnonce_vs_fnmut_capture.rs", "apply_twice")?;
                if !apply_fn.sig_contains_ident("FnMut") || apply_fn.count_calls("f") < 2 {
                    return Err(
                        "انتهاك توقيع التدريب 04: يجب أن تشترط `apply_twice` القيد `FnMut` وتستدعي `f` مرتين."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "05_hrtb_for_lifetime.rs" => DrillContract::new("05_hrtb_for_lifetime.rs")
            .require_fn_calls("inspect_local_frame", &["validate"])
            .custom(|parsed, _raw| {
                if !parsed.contains_ident("SliceValidator")
                    || !parsed.contains_ident("AsciiPrefixValidator")
                {
                    return Err(
                        "انتهاك بنية التدريب 05: يجب الإبقاء على `trait SliceValidator<'a>` و`AsciiPrefixValidator`."
                            .to_string(),
                    );
                }
                let inspect_fn =
                    parsed.unique_fn_body("05_hrtb_for_lifetime.rs", "inspect_local_frame")?;
                if !inspect_fn.has_hrtb_trait_bound("SliceValidator") {
                    return Err(
                        "انتهاك ثابت HRTB في التدريب 05: يجب تقييد `inspect_local_frame` بـ `for<'a> SliceValidator<'a>` واستدعاء `validator.validate(...)`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        other => panic!("unexpected drill file name: {other}"),
    }
}

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_02", env!("CARGO_MANIFEST_DIR"))
        .add_lib_drills_with_contracts(drills_self_checks::DRILL_SPECS, drill_contract)
        .expect_external_compile_fails(drills_self_checks::EXTERNAL_PROBES);

    suite.assert_contract_self_checks(drills_self_checks::NEGATIVE_AST_CASES);
    suite.assert_contract_bypasses(&drills_self_checks::mutated_bypass_cases());
    drills_self_checks::assert_extra_self_checks();
    suite.run();
}
