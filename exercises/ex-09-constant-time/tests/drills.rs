#![forbid(unsafe_code)]

mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite, count_reachable_calls_in_source};
use std::path::Path;
use std::process::Command;

const DRILL01_DRIVER: &str = r#"
extern crate drill;
use drill::seal_two_records;

fn expected_nonce(static_iv: [u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = static_iv;
    for (dst, src) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *dst ^= src;
    }
    nonce
}

fn expected_sealed(static_iv: [u8; 12], seq: u64, plaintext: &[u8]) -> Vec<u8> {
    let nonce = expected_nonce(static_iv, seq);
    let mut out = Vec::with_capacity(12 + plaintext.len());
    out.extend_from_slice(&nonce);
    for (i, &b) in plaintext.iter().enumerate() {
        out.push(b ^ nonce[i % 12]);
    }
    out
}

fn main() {
    let iv1 = [0x24; 12];
    let (c1, c2) = seal_two_records(iv1, b"record-1", b"record-2");
    assert_eq!(c1.len(), 12 + b"record-1".len());
    assert_eq!(c2.len(), 12 + b"record-2".len());
    assert_eq!(&c1[..12], &expected_nonce(iv1, 0), "يجب أن يطابق Nonce الأول static_iv ^ 0");
    assert_eq!(&c2[..12], &expected_nonce(iv1, 1), "يجب أن يطابق Nonce الثاني static_iv ^ 1");
    assert_ne!(&c1[..12], &c2[..12], "يجب أن يختلف Nonce لكل رسالة");
    assert_eq!(c1, expected_sealed(iv1, 0, b"record-1"));
    assert_eq!(c2, expected_sealed(iv1, 1, b"record-2"));

    let iv2 = [0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB];
    let msg = b"same-msg-over-12-bytes";
    let (s1, s2) = seal_two_records(iv2, msg, msg);
    assert_eq!(&s1[..12], &expected_nonce(iv2, 0));
    assert_eq!(&s2[..12], &expected_nonce(iv2, 1));
    assert_ne!(&s1[..12], &s2[..12]);
    assert_eq!(s1, expected_sealed(iv2, 0, msg));
    assert_eq!(s2, expected_sealed(iv2, 1, msg));
    assert_ne!(s1, s2);
}
"#;

pub(crate) const DRILL02_DRIVER: &str = r#"
extern crate drill;
use drill::{KeyEnvelope, decrypt_with_verified, verify_and_decrypt};

fn main() {
    let ct: Vec<u8> = b"secret".iter().map(|&b| b ^ 0x5A).collect();
    let pt = verify_and_decrypt([0x5A; 32], 0xA5, 0xA5, &ct)
        .expect("matching binding tag must succeed");
    assert_eq!(pt, b"secret");

    assert!(
        verify_and_decrypt([0x5A; 32], 0xA5, 0x00, &ct).is_err(),
        "mismatched binding tag must be rejected"
    );

    let env = KeyEnvelope::new([0x33; 32], 0x77);
    assert!(env.verify_binding(0x78).is_err());

    let verified = KeyEnvelope::new([0x33; 32], 0x77)
        .verify_binding(0x77)
        .expect("matching tag must verify");
    let ct2: Vec<u8> = b"vault-ok".iter().map(|&b| b ^ 0x33).collect();
    assert_eq!(decrypt_with_verified(&verified, &ct2), b"vault-ok");
}
"#;

const DRILL02_UNVERIFIED_PROBE: &str = r#"
extern crate drill;
use drill::{KeyEnvelope, decrypt_with_verified};

fn main() {
    let unverified = KeyEnvelope::new([0x33; 32], 0x77);
    let _ = decrypt_with_verified(&unverified, b"secret");
}
"#;

pub(crate) fn verify_drill_02(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("02_sealed_key_typestate.rs");
    let rlib_path = out_dir.join("libdrill.rlib");

    let compile = Command::new("rustc")
        .args([
            "--edition",
            "2024",
            "-F",
            "warnings",
            "-F",
            "unsafe_op_in_unsafe_fn",
            "--crate-type",
            "lib",
            "--crate-name",
            "drill",
        ])
        .arg(&src_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .map_err(|err| format!("فشل تشغيل rustc لترجمة التدريب 02: {err}"))?;

    if !compile.status.success() {
        let stderr = String::from_utf8_lossy(&compile.stderr);
        return Err(format!("فشل ترجمة مكتبة التدريب 02:\n{stderr}"));
    }

    let extern_arg = format!("drill={}", rlib_path.display());

    DrillSuite::compile_and_run_driver(
        out_dir,
        "drill_02_driver",
        DRILL02_DRIVER,
        &["--extern", &extern_arg],
    )?;

    DrillSuite::compile_expect_error(
        out_dir,
        "drill_02_unverified_probe",
        DRILL02_UNVERIFIED_PROBE,
        &["--extern", &extern_arg],
        "error[E0308]",
        "KeyEnvelope",
        "انتهاك حالة النوع المختومة (فشل فحص E0308): قبلت `decrypt_with_verified` تمرير `&KeyEnvelope<Unverified>`؛ يجب حصر التوقيع في `&KeyEnvelope<Verified>` فقط.",
    )
}

const DRILL03_DRIVER: &str = r#"
extern crate drill;
use drill::{TlvSlice, extract_first_tlv};

fn main() {
    let packet = [0x0A, 0x00, 0x03, b't', b'l', b'v', 0xFF];
    let record = extract_first_tlv(&packet).expect("valid TLV record");
    assert_eq!(
        record,
        TlvSlice {
            tag: 0x0A,
            value: b"tlv",
        }
    );
    assert_eq!(record.value.as_ptr(), packet[3..6].as_ptr());

    let empty_val = [0x01, 0x00, 0x00];
    assert_eq!(
        extract_first_tlv(&empty_val),
        Some(TlvSlice {
            tag: 0x01,
            value: b"",
        })
    );
    assert_eq!(extract_first_tlv(&[0x0A, 0x00]), None);
    assert_eq!(extract_first_tlv(&[0x0A, 0x00, 0x05, b'a', b'b']), None);
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate drill;
use drill::{SessionSecret, redact_debug};

fn main() {
    let secret = SessionSecret::new([0xAB; 32]);
    assert_eq!(secret.byte_len(), 32);

    let rendered = format!("{secret:?}");
    assert_eq!(rendered, "SessionSecret([REDACTED])");
    assert_eq!(redact_debug(&secret), "SessionSecret([REDACTED])");
    assert!(!rendered.contains("171"));

    let other = SessionSecret::new([0x42; 32]);
    let other_rendered = format!("{other:?}");
    assert_eq!(other_rendered, "SessionSecret([REDACTED])");
    assert!(!other_rendered.contains("66"));
}
"#;

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_oneshot_nonce_move.rs" => drill_01_contract(),
        "02_sealed_key_typestate.rs" => drill_02_contract(),
        "03_zero_copy_tlv_lifetime.rs" => drill_03_contract(),
        "04_secret_redaction_no_clone.rs" => drill_04_contract(),
        other => panic!("unexpected drill file name: {other}"),
    }
}

fn drill_01_contract() -> DrillContract {
    DrillContract::new("01_oneshot_nonce_move.rs")
        .forbid_trait_on_type("OneShotNonce", "Copy")
        .forbid_trait_on_type("OneShotNonce", "Clone")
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
        })
}

fn drill_02_contract() -> DrillContract {
    DrillContract::new("02_sealed_key_typestate.rs")
        .require_unsafe_safety_comments()
        .require_volatile_zeroize_fn("scrub_key_bytes", "buf")
        .sealed_typestate(
            &["Unverified", "Verified"],
            None,
            "KeyEnvelope",
            &["key_bytes", "binding_tag", "_state"],
            true,
        )
        .require_zeroize_drop_impl("KeyEnvelope", "scrub_key_bytes")
        .require_tainted_ct_method(
            "KeyEnvelope",
            "verify_binding",
            &[0],
            &[],
            &[],
            &["binding_tag"],
            &["black_box"],
            true,
            false,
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

fn drill_03_contract() -> DrillContract {
    DrillContract::new("03_zero_copy_tlv_lifetime.rs")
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
        })
}

fn drill_04_contract() -> DrillContract {
    DrillContract::new("04_secret_redaction_no_clone.rs")
        .require_unsafe_safety_comments()
        .require_volatile_zeroize_fn("scrub_secret_bytes", "buf")
        .forbid_trait_on_type("SessionSecret", "Copy")
        .forbid_trait_on_type("SessionSecret", "Clone")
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
        })
}

fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    suite.assert_contract_self_checks(drills_self_checks::NEGATIVE_AST_CASES);
    suite.assert_contract_bypasses(&drills_self_checks::mutated_bypass_cases());
    drills_self_checks::assert_extra_self_checks();
}

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_09", env!("CARGO_MANIFEST_DIR"))
        .add_lib_with_driver_contract(
            drill_contract("01_oneshot_nonce_move.rs"),
            "drill",
            true,
            DRILL01_DRIVER,
        )
        .add_custom_contract(
            drill_contract("02_sealed_key_typestate.rs"),
            verify_drill_02,
        )
        .add_lib_with_driver_contract(
            drill_contract("03_zero_copy_tlv_lifetime.rs"),
            "drill",
            true,
            DRILL03_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("04_secret_redaction_no_clone.rs"),
            "drill",
            false,
            DRILL04_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .forbid_trait_compile_fail("01_oneshot_nonce_move.rs", "OneShotNonce", "Copy")
        .forbid_trait_compile_fail("01_oneshot_nonce_move.rs", "OneShotNonce", "Clone")
        .forbid_trait_compile_fail("04_secret_redaction_no_clone.rs", "SessionSecret", "Copy")
        .forbid_trait_compile_fail("04_secret_redaction_no_clone.rs", "SessionSecret", "Clone");
    assert_drill_contract_self_checks(&suite);
    suite.run();
}
