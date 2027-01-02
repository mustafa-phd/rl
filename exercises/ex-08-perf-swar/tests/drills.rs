#![cfg(test)]
#![forbid(unsafe_code)]

mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite};

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_cache_line_alignment.rs" => DrillContract::new("01_cache_line_alignment.rs")
            .require_field_type_ident("ShardCounter", "AtomicU64")
            .custom(|parsed, _raw| {
                if !parsed.struct_has_repr("ShardCounter", "align(64)") {
                    return Err(
                        "انتهاك بنية المحاذاة: يجب الإبقاء على `#[repr(align(64))]` فوق `ShardCounter` مع حقل `AtomicU64` في التدريب 01."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_target_feature_unsafe_boundary.rs" => {
            DrillContract::new("02_target_feature_unsafe_boundary.rs")
                .require_fn_macro_calls("sum_u32_fast", &["is_x86_feature_detected"])
                .require_call_in_unsafe_block("sum_u32_fast", "sum_u32_kernel")
                .require_unsafe_safety_comments()
                .custom(|parsed, _raw| {
                    let kernels = parsed.fn_bodies("sum_u32_kernel");
                    if kernels.is_empty()
                        || kernels.iter().any(|k| k.is_unsafe_fn())
                        || !kernels.iter().any(|k| k.has_attr_path("target_feature"))
                    {
                        return Err(
                            "انتهاك حد `target_feature` في Rust 2024: يجب أن تبقى جميع تعريفات `sum_u32_kernel` دوال `fn` آمنة (ليست `unsafe fn`) وأن يحمل تعريف العتاد `#[target_feature]`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        "03_slice_chunks_tail_handling.rs" => {
            DrillContract::new("03_slice_chunks_tail_handling.rs")
                .require_fn_macro_calls("count_zero_bytes_tail", &["assert"])
                .require_fn_calls("count_zero_bytes_tail", &["from_le_bytes", "count_ones"])
        }
        "04_fnmut_bench_capture_move.rs" => DrillContract::new("04_fnmut_bench_capture_move.rs")
            .forbid_calls_in_fn(
                "measure_capture_sum",
                &["clone", "to_vec", "to_owned", "into_owned"],
            )
            .require_fn_calls("measure_capture_sum", &["run_bench", "black_box"])
            .custom(|parsed, _raw| {
                let bench_body =
                    parsed.unique_fn_body("04_fnmut_bench_capture_move.rs", "run_bench")?;
                if !bench_body.sig_contains_ident("FnMut") {
                    return Err(
                        "انتهاك توقيع القياس: يجب الإبقاء على قيد `FnMut` في توقيع `run_bench`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "05_repr_packed_unaligned_read.rs" => {
            DrillContract::new("05_repr_packed_unaligned_read.rs")
                .require_call_in_unsafe_block("read_payload_len", "read_unaligned")
                .require_unsafe_safety_comments()
                .forbid_copy_clone("WireFrameHeader")
                .forbid_copy_clone("PackedPayloadLen")
                .custom(|parsed, _raw| {
                    if !parsed.struct_has_repr("WireFrameHeader", "C")
                        || !parsed.struct_has_repr("WireFrameHeader", "packed")
                        || !parsed.struct_has_repr("PackedPayloadLen", "transparent")
                    {
                        return Err(
                            "انتهاك التخطيط المضغوط: يجب الإبقاء على `#[repr(C, packed)]` فوق `WireFrameHeader` و`#[repr(transparent)]` فوق `PackedPayloadLen` في التدريب 05."
                                .to_string(),
                        );
                    }
                    let read_body = parsed.unique_fn_body(
                        "05_repr_packed_unaligned_read.rs",
                        "read_payload_len",
                    )?;
                    if !read_body.has_raw_ref_const() {
                        return Err(
                            "انتهاك القراءة غير المحاذاة: يجب أن تستخدم `read_payload_len` المعامل `&raw const` مع `read_unaligned` داخل كتلة `unsafe { ... }`."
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
#[cfg_attr(miri, ignore)]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_08", env!("CARGO_MANIFEST_DIR"))
        .add_lib_drills_with_contracts(drills_self_checks::DRILL_SPECS, drill_contract)
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .forbid_traits_compile_fail(
            "05_repr_packed_unaligned_read.rs",
            "WireFrameHeader",
            &["Copy", "Clone"],
        )
        .forbid_traits_compile_fail(
            "05_repr_packed_unaligned_read.rs",
            "PackedPayloadLen",
            &["Copy", "Clone"],
        );
    suite.assert_contract_self_checks(drills_self_checks::NEGATIVE_AST_CASES);
    suite.assert_contract_bypasses(&drills_self_checks::mutated_bypass_cases());
    drills_self_checks::assert_extra_self_checks();
    suite.run();
}
