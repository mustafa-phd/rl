//! حارس تدريبات المترجم للمستوى 1 (`exercises/ex-01-ownership/drills/*.rs`).
//!
//! تُفعَّل حراسة AST الكاملة دائمًا عبر `ex_guard_kit::DrillSuite` والفحوص الذاتية القياسية
//! [`DrillSuite::assert_contract_self_checks`] إضافةً إلى فحوص [`ex_guard_kit::ParsedSource`]
//! لوحدات `src/`.

#![cfg(test)]
#![forbid(unsafe_code)]

mod drills_self_checks;
mod src_guards;

use ex_guard_kit::{DrillContract, DrillSuite};

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_move_and_borrow.rs" => DrillContract::new("01_move_and_borrow.rs")
            .forbid_calls(&["clone", "to_owned"])
            .require_fn_calls("inspect_payload", &["count_bytes"])
            .custom(|parsed, _raw| {
                let count_fn = parsed.unique_fn_body("01_move_and_borrow.rs", "count_bytes")?;
                if !count_fn.sig_compact().contains('&') {
                    return Err(
                        "انتهاك الاستعارة في التدريب 01: يجب أن تستقبل `count_bytes` مرجعًا (`&str` أو `&String`) بدل امتلاك القيمة."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_split_borrow.rs" => DrillContract::new("02_split_borrow.rs")
            .forbid_any_unsafe(
                "انتهاك ثابت الأمان في التدريب 02: يُمنع استخدام `unsafe` في أي موضع بالملف لتقسيم الاستعارة المتغيرة.",
            )
            .custom(|parsed, _raw| {
                let adjust_fn = parsed.unique_fn_body("02_split_borrow.rs", "adjust_scores")?;
                let uses_safe_split_api = adjust_fn.has_non_wildcard_slice_split(&[
                    "split_at_mut",
                    "split_at_mut_checked",
                    "get_disjoint_mut",
                    "chunks_mut",
                    "chunks_exact_mut",
                    "split_first_mut",
                    "split_last_mut",
                    "rchunks_mut",
                    "rchunks_exact_mut",
                ]) || adjust_fn.has_disjoint_mut_slice_pattern("scores", 2);
                if !uses_safe_split_api {
                    return Err(
                        "انتهاك ثابت التقسيم في التدريب 02: يجب تقسيم الاستعارة المتغيرة بواجهة آمنة (`split_at_mut` أو `get_disjoint_mut` أو `chunks_mut`) دون تجاهل الناتج، أو تفكيك نمط شريحة متغيرة مثل `let [a, b, c, d] = scores;`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "03_write_lifetimes.rs" => DrillContract::new("03_write_lifetimes.rs").custom(|parsed, _raw| {
            let pick_fn = parsed.unique_fn_body("03_write_lifetimes.rs", "pick_longer")?;
            let pick_sig = pick_fn.sig_compact();
            if !pick_sig.contains('\'')
                || !pick_sig.contains("->&'")
                || pick_sig.contains("'static")
                || pick_fn.sig_contains_ident("String")
            {
                return Err(
                    "انتهاك مدد الصلاحية في التدريب 03: يجب كتابة مدة صلاحية صريحة في `pick_longer` تُعيد مرجعًا (`&'a str`) دون تخصيص `String` أو `'static`."
                        .to_string(),
                );
            }
            let take_fn = parsed.unique_fn_body("03_write_lifetimes.rs", "take_prefix")?;
            let take_sig = take_fn.sig_compact();
            if !take_sig.contains('\'')
                || !take_sig.contains("mut&'")
                || !take_sig.contains("->&'")
                || take_sig.contains("'static")
                || take_fn.sig_contains_ident("String")
            {
                return Err(
                    "انتهاك مدد الصلاحية في التدريب 03: يجب كتابة مدة صلاحية صريحة في `take_prefix` (`input: &mut &'a str` -> `&'a str`) دون تخصيص `String` أو `'static`."
                        .to_string(),
                );
            }
            Ok(())
        }),
        "04_reborrow_and_nll.rs" => DrillContract::new("04_reborrow_and_nll.rs")
            .require_fn_calls("append_audit_log", &["push_str"])
            .custom(|parsed, _raw| {
                let append_fn =
                    parsed.unique_fn_body("04_reborrow_and_nll.rs", "append_audit_log")?;
                if !append_fn.has_any_mut_reborrow() {
                    return Err(
                        "انتهاك إعادة الاستعارة في التدريب 04: يجب استخدام إعادة استعارة متغيرة صريحة (`&mut *r`) في `let moved = &mut *r;` بدل استهلاك المرجع."
                            .to_string(),
                    );
                }
                if !append_fn.contains_ident("moved") {
                    return Err(
                        "انتهاك إعادة الاستعارة في التدريب 04: يجب الإبقاء على الربط `moved` مع إعادة الاستعارة الصريحة `&mut *r`."
                            .to_string(),
                    );
                }
                if !append_fn.contains_ident("prefix") {
                    return Err(
                        "انتهاك ثابت NLL في التدريب 04: يجب الإبقاء على الاستعارة المشتركة `prefix` دون حذف كتلة NLL."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "05_variance_and_hrtb.rs" => DrillContract::new("05_variance_and_hrtb.rs")
            .require_fn_calls("resolve_version", &["replace_if_nonempty"])
            .custom(|parsed, _raw| {
                let measure_fn =
                    parsed.unique_fn_body("05_variance_and_hrtb.rs", "measure_local")?;
                if !measure_fn.has_hrtb_fn_pointer() || !measure_fn.contains_call("transform") {
                    return Err(
                        "انتهاك HRTB في التدريب 05: يجب تقييد `measure_local` بمؤشّر الدالة `for<'a> fn(&'a str) -> &'a str` واستدعاء `transform`."
                            .to_string(),
                    );
                }
                let replace_fn =
                    parsed.unique_fn_body("05_variance_and_hrtb.rs", "replace_if_nonempty")?;
                if !replace_fn.has_mut_ref_to_lifetime_ref_param("str") {
                    return Err(
                        "انتهاك توقيع التدريب 05: يجب الإبقاء على المعامل الثابت `&mut &'a str` (أو `&'b mut &'a str`) في `replace_if_nonempty`."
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
    src_guards::assert_src_module_structural_guards();

    let suite = DrillSuite::new("ex_01", env!("CARGO_MANIFEST_DIR"))
        .add_lib_drills_with_contracts(drills_self_checks::DRILL_SPECS, drill_contract)
        .with_source_guard(ex_guard_kit::contract_backed_source_guard);

    suite.assert_contract_self_checks(drills_self_checks::NEGATIVE_AST_CASES);
    suite.assert_contract_bypasses(&drills_self_checks::mutated_bypass_cases());
    drills_self_checks::assert_extra_self_checks();
    suite.run();
}
