#![cfg(test)]
#![forbid(unsafe_code)]

mod drill_probes;
mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite};

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_sealed_artifact_typestate.rs" => DrillContract::new("01_sealed_artifact_typestate.rs")
            .sealed_typestate(
                &["Unverified", "ProvenanceVerified"],
                Some(("ArtifactState", "sealed::Sealed")),
                "Artifact",
                &["name", "sha256", "_state"],
                true,
            )
            .require_fn_calls("verify_and_deploy", &["verify", "deploy_verified"])
            .custom(|parsed, _raw| {
                let deploy_body =
                    parsed.unique_fn_body("01_sealed_artifact_typestate.rs", "deploy_verified")?;
                if !deploy_body.sig_contains_ident("Artifact")
                    || !deploy_body.sig_contains_ident("ProvenanceVerified")
                {
                    return Err(
                        "انتهاك توقيع بوابة النشر: يجب أن تقبل `deploy_verified` النوع `&Artifact<ProvenanceVerified>` فقط."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_repr_c_and_rust2024_unsafe.rs" => {
            DrillContract::new("02_repr_c_and_rust2024_unsafe.rs")
                .require_struct_repr("AbiVtableHeader", "C")
                .require_unsafe_fn("read_vtable_align")
                .require_fn_calls("read_vtable_align", &["is_null", "is_aligned"])
                .require_call_in_unsafe_block("read_vtable_align", "read")
                .require_unsafe_safety_comments()
                .custom(|parsed, _raw| {
                    if parsed.has_allow_lint("unsafe_op_in_unsafe_fn")
                        || parsed.contains_ident("unsafe_op_in_unsafe_fn")
                    {
                        return Err(
                            "انتهاك قاعدة Rust 2024: يُمنع تعطيل تحذير `unsafe_op_in_unsafe_fn`؛ غلّف قراءة المؤشر الخام داخل كتلة `unsafe { ... }`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        "03_uring_buffer_lifetime_escape.rs" => {
            DrillContract::new("03_uring_buffer_lifetime_escape.rs")
                .forbid_static_or_static_lifetime()
                .custom(|parsed, _raw| {
                    if parsed.contains_path(&["Box", "leak"])
                        || parsed.contains_path(&["Vec", "leak"])
                    {
                        return Err(
                            "انتهاك نقل الملكية في `io_uring`: يُمنع الهروب عبر `Box::leak` أو `Vec::leak` أو `'static`؛ أعد ملكية `Vec<u8>`."
                                .to_string(),
                        );
                    }
                    let read_body = parsed.unique_fn_body(
                        "03_uring_buffer_lifetime_escape.rs",
                        "complete_uring_read",
                    )?;
                    if !read_body.sig_contains_ident("Vec")
                        || !read_body.contains_call("copy_from_slice")
                    {
                        return Err(
                            "انتهاك توقيع `complete_uring_read`: يجب إرجاع `(usize, Vec<u8>)` والنسخ عبر `copy_from_slice`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        "04_non_cloneable_hsm_handle.rs" => DrillContract::new("04_non_cloneable_hsm_handle.rs")
            .custom(|parsed, _raw| {
                if !parsed.contains_ident("HsmKeyHandle") {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `HsmKeyHandle` في التدريب 04."
                            .to_string(),
                    );
                }
                if parsed.contains_ident("derive")
                    || parsed.contains_ident("Copy")
                    || parsed.contains_ident("Clone")
                {
                    return Err(
                        "انتهاك عدم قابلية الاستنساخ: يُمنع إضافة `Copy` أو `Clone` إلى `HsmKeyHandle` في التدريب 04؛ استعر المقبض بـ `&HsmKeyHandle`."
                            .to_string(),
                    );
                }
                let sign_body =
                    parsed.unique_fn_body("04_non_cloneable_hsm_handle.rs", "sign_digest")?;
                if !sign_body.sig_compact().contains("&HsmKeyHandle")
                    || !sign_body.contains_call("rotate_left")
                {
                    return Err(
                        "انتهاك توقيع `sign_digest`: يجب استعارة `&HsmKeyHandle` والإبقاء على `rotate_left`."
                            .to_string(),
                    );
                }
                let pair_body =
                    parsed.unique_fn_body("04_non_cloneable_hsm_handle.rs", "sign_pair")?;
                if pair_body.count_calls("sign_digest") < 2 {
                    return Err(
                        "انتهاك بنية التدريب: يجب أن تستدعي `sign_pair` الدالة `sign_digest` مرتين على الأقل."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "05_rodata_immutability_and_nospec.rs" => {
            DrillContract::new("05_rodata_immutability_and_nospec.rs").custom(|parsed, _raw| {
                if !parsed.contains_ident("POLICY_FLAGS") {
                    return Err(
                        "انتهاك جدول القراءة فقط: يجب الإبقاء على الثابت `POLICY_FLAGS` في التدريب 05."
                            .to_string(),
                    );
                }
                let read_body = parsed.unique_fn_body(
                    "05_rodata_immutability_and_nospec.rs",
                    "read_rodata_flag",
                )?;
                let sig_compact = read_body.sig_compact();
                if !sig_compact.contains("&[u8]")
                    || sig_compact.contains("&mut")
                    || !read_body.contains_call("get")
                {
                    return Err(
                        "انتهاك عدم القابلية للتعديل: يجب الإبقاء على `table: &[u8]` (بلا `&mut`) واستخدام `.get(...)` في `read_rodata_flag`."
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
    let suite = DrillSuite::new("ex_11", env!("CARGO_MANIFEST_DIR"))
        .add_lib_drills_with_contracts(drills_self_checks::DRILL_SPECS, drill_contract)
        .expect_external_compile_fails(drills_self_checks::EXTERNAL_PROBES)
        .forbid_traits_compile_fail(
            "04_non_cloneable_hsm_handle.rs",
            "HsmKeyHandle",
            &["Copy", "Clone"],
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard);
    suite.assert_contract_self_checks(drills_self_checks::NEGATIVE_AST_CASES);
    suite.assert_contract_bypasses(&drills_self_checks::mutated_bypass_cases());
    drills_self_checks::assert_extra_self_checks();
    suite.run();
}
