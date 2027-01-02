#![cfg(test)]
#![forbid(unsafe_code)]

mod drill_drivers;
mod drills_self_checks;

pub(crate) use drill_drivers::{DRILL02_DRIVER, verify_drill_02};
use ex_guard_kit::{
    DrillContract, DrillSuite, TaintedCtRuleInput, count_reachable_calls_in_source,
};

fn drill_02_contract() -> DrillContract {
    DrillContract::new("02_sealed_key_typestate.rs")
        .require_unsafe_safety_comments()
        .require_volatile_zeroize_fn("scrub_key_bytes", "buf")
        .sealed_typestate(
            &["Unverified", "Verified"],
            Some(("KeyState", "sealed::Sealed")),
            "KeyEnvelope",
            &["key_bytes", "binding_tag", "_state"],
            true,
        )
        .require_owned_self_receiver("verify_binding")
        .require_zeroize_drop_impl("KeyEnvelope", "scrub_key_bytes")
        .require_tainted_ct_method(
            "KeyEnvelope",
            "verify_binding",
            TaintedCtRuleInput {
                secret_param_indices: &[0],
                extra_secret_seeds: &[],
                secret_producers: &[],
                secret_fields: &["binding_tag"],
                allowed_ct_helpers: &["black_box"],
                allow_inline_ct: true,
                allow_unique_helper_def: false,
            },
        )
        .require_fn_calls(
            "verify_and_decrypt",
            &["verify_binding", "decrypt_with_verified"],
        )
        .custom(|parsed, _raw| {
            let Some(verify_body) = parsed.method_body("KeyEnvelope", "verify_binding") else {
                return Err(
                    "انتهاك بوابة التحقق: يجب الإبقاء على `KeyEnvelope::verify_binding` في التدريب 02."
                        .to_string(),
                );
            };
            if !verify_body.has_attr_path("must_use") || !verify_body.sig_contains_ident("Verified")
            {
                return Err(
                    "انتهاك انتقال الحالة: يجب الإبقاء على `#[must_use]` وإرجاع `KeyEnvelope<Verified>` في `verify_binding`."
                        .to_string(),
                );
            }
            let expected_param = verify_body.param_names();
            let expected_tainted = expected_param.first().is_some_and(|p| {
                verify_body.has_call_with_tainted_arg(&["black_box"], &[p.as_str()], &[], &[])
            });
            let binding_tainted = verify_body.has_call_with_tainted_arg(
                &["black_box"],
                &[],
                &[],
                &["binding_tag"],
            );
            if !verify_body.has_bitwise_op_or_trait_fn("^")
                || !expected_tainted
                || !binding_tainted
            {
                return Err(
                    "انتهاك مقارنة الوسم ثابتة الزمن: يجب مقارنة `binding_tag` و`expected_tag` عبر `^` وتمرير النتيجة إلى `black_box` دون مقارنة قصيرة الدائرة في `KeyEnvelope::verify_binding`."
                        .to_string(),
                );
            }
            let decrypt_body =
                parsed.unique_fn_body("02_sealed_key_typestate.rs", "decrypt_with_verified")?;
            if !decrypt_body.sig_contains_ident("KeyEnvelope")
                || !decrypt_body.sig_contains_ident("Verified")
            {
                return Err(
                    "انتهاك توقيع فك التشفير: يجب أن تقبل `decrypt_with_verified` النوع `&KeyEnvelope<Verified>` فقط."
                        .to_string(),
                );
            }
            Ok(())
        })
}

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_oneshot_nonce_move.rs" => DrillContract::new("01_oneshot_nonce_move.rs")
            .forbid_copy_clone("OneShotNonce")
            .require_all_fields_private("OneShotNonce", &["0"])
            .require_all_fields_private("NonceCounter", &["static_iv", "next_seq"])
            .require_param_owned_type("seal_record", "OneShotNonce")
            .custom(|parsed, _raw| {
                if !parsed.contains_ident("OneShotNonce") || !parsed.contains_ident("NonceCounter") {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `OneShotNonce` و`NonceCounter` في التدريب 01."
                            .to_string(),
                    );
                }
                let seal_two_body =
                    parsed.unique_fn_body("01_oneshot_nonce_move.rs", "seal_two_records")?;
                if count_reachable_calls_in_source(parsed, &seal_two_body, "next_nonce") < 2
                    || count_reachable_calls_in_source(parsed, &seal_two_body, "seal_record") < 2
                {
                    return Err(
                        "انتهاك استخراج Nonce مستقل: يجب أن تستدعي `seal_two_records` الدالة `next_nonce()` و`seal_record` في مسار قابل للوصول مرتين على الأقل."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_sealed_key_typestate.rs" => drill_02_contract(),
        "03_zero_copy_tlv_lifetime.rs" => DrillContract::new("03_zero_copy_tlv_lifetime.rs")
            .forbid_call("to_vec")
            .forbid_static_or_static_lifetime()
            .custom(|parsed, _raw| {
                if !parsed.contains_ident("TlvSlice") || !parsed.contains_ident("parse_first_tlv") {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `TlvSlice` و`parse_first_tlv` في التدريب 03."
                            .to_string(),
                    );
                }
                if parsed.contains_ident("Vec") || parsed.contains_path(&["Box", "leak"]) {
                    return Err(
                        "انتهاك الصفرية في النسخ: يُمنع التخصيص بـ `Vec`/`to_vec` أو التسريب بـ `Box::leak` أو `'static` في التدريب 03."
                            .to_string(),
                    );
                }
                let extract_body =
                    parsed.unique_fn_body("03_zero_copy_tlv_lifetime.rs", "extract_first_tlv")?;
                if !extract_body.sig_contains_ident("TlvSlice")
                    || !extract_body.contains_reachable_call_in_source(parsed, "parse_first_tlv")
                {
                    return Err(
                        "انتهاك استخراج TLV: يجب أن تعيد `extract_first_tlv` النوع `Option<TlvSlice<'a>>` وتفوّض إلى `parse_first_tlv` في مسار قابل للوصول."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "04_secret_redaction_no_clone.rs" => DrillContract::new("04_secret_redaction_no_clone.rs")
            .require_unsafe_safety_comments()
            .require_volatile_zeroize_fn("scrub_secret_bytes", "buf")
            .forbid_copy_clone("SessionSecret")
            .require_all_fields_private("SessionSecret", &["0"])
            .require_zeroize_drop_impl("SessionSecret", "scrub_secret_bytes")
            .require_trait_impl_for("Debug", "SessionSecret")
            .custom(|parsed, _raw| {
                if !parsed.contains_ident("SessionSecret") {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `SessionSecret` في التدريب 04."
                            .to_string(),
                    );
                }
                if parsed.struct_has_derive("SessionSecret", "Debug") {
                    return Err(
                        "انتهاك حظر الاشتقاق والاستنساخ: يُمنع استخدام `#[derive(Debug/Copy/Clone)]` على `SessionSecret` في التدريب 04؛ طبّق `Debug` يدويًا."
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
    let suite = DrillSuite::new("ex_09", env!("CARGO_MANIFEST_DIR"))
        .add_lib_drills_with_contracts(drill_drivers::LIB_DRILL_SPECS, drill_contract)
        .add_custom_contract(
            drill_contract("02_sealed_key_typestate.rs"),
            verify_drill_02,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .forbid_traits_compile_fail(
            "01_oneshot_nonce_move.rs",
            "OneShotNonce",
            &["Copy", "Clone"],
        )
        .forbid_traits_compile_fail(
            "04_secret_redaction_no_clone.rs",
            "SessionSecret",
            &["Copy", "Clone"],
        );
    suite.assert_contract_self_checks(drills_self_checks::NEGATIVE_AST_CASES);
    suite.assert_contract_bypasses(&drills_self_checks::mutated_bypass_cases());
    drills_self_checks::assert_extra_self_checks();
    suite.run();
}
