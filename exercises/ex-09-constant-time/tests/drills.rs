#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, DrillSuite};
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

const DRILL02_DRIVER: &str = r#"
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

fn verify_drill_02(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("02_sealed_key_typestate.rs");
    let rlib_path = out_dir.join("libdrill.rlib");

    let compile = Command::new("rustc")
        .args([
            "--edition",
            "2024",
            "-F",
            "warnings",
            "-F",
            "unsafe-code",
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

fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_oneshot_nonce_move.rs" => DrillContract::new("01_oneshot_nonce_move.rs")
            .forbid_trait_on_type("OneShotNonce", "Copy")
            .forbid_trait_on_type("OneShotNonce", "Clone")
            .require_param_owned_type("seal_record", "OneShotNonce")
            .custom(|parsed, _raw| {
                if !parsed.contains_ident("OneShotNonce") || !parsed.contains_ident("NonceCounter")
                {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `OneShotNonce` و`NonceCounter` في التدريب 01."
                            .to_string(),
                    );
                }
                let seal_two_body =
                    parsed.unique_fn_body("01_oneshot_nonce_move.rs", "seal_two_records")?;
                if seal_two_body.count_calls("next_nonce") < 2
                    || seal_two_body.count_calls("seal_record") < 2
                {
                    return Err(
                        "انتهاك استخراج Nonce مستقل: يجب أن تستدعي `seal_two_records` الدالة `next_nonce()` مرتين على الأقل و`seal_record` مرتين."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_sealed_key_typestate.rs" => DrillContract::new("02_sealed_key_typestate.rs")
            .sealed_typestate(
                &["Unverified", "Verified"],
                None,
                "KeyEnvelope",
                &["key_bytes", "binding_tag", "_state"],
                true,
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
                if !verify_body.has_attr_path("must_use")
                    || !verify_body.sig_contains_ident("Verified")
                {
                    return Err(
                        "انتهاك انتقال الحالة: يجب الإبقاء على `#[must_use]` وإرجاع `KeyEnvelope<Verified>` في `verify_binding`."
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
            }),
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
                    || !extract_body.contains_call("parse_first_tlv")
                {
                    return Err(
                        "انتهاك استخراج TLV: يجب أن تعيد `extract_first_tlv` النوع `Option<TlvSlice<'a>>` وتفوّض إلى `parse_first_tlv`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "04_secret_redaction_no_clone.rs" => DrillContract::new("04_secret_redaction_no_clone.rs")
            .forbid_trait_on_type("SessionSecret", "Copy")
            .forbid_trait_on_type("SessionSecret", "Clone")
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

fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    let drill04_derive_debug_bypass = concat!(
        "#[derive(Debug)]\n",
        "pub struct SessionSecret([u8; 32]);\n",
    );
    suite.assert_contract_self_checks(&[
        (
            "01_oneshot_nonce_move.rs",
            "derive(Clone, Copy) on OneShotNonce",
            concat!(
                "#[derive(Clone, Copy)]\n",
                "pub struct OneShotNonce([u8; 12]);\n",
                "pub struct NonceCounter;\n",
                "pub fn seal_record(_n: OneShotNonce, _p: &[u8]) -> Vec<u8> { todo!() }\n",
                "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {\n",
                "    let n = OneShotNonce([0; 12]);\n",
                "    let _ = (seal_record(n, a), seal_record(n, b));\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "02_sealed_key_typestate.rs",
            "root-level unencapsulated KeyEnvelope",
            concat!(
                "pub struct Unverified(());\n",
                "pub struct Verified(());\n",
                "pub struct KeyEnvelope<S> {\n",
                "    key_bytes: [u8; 32],\n",
                "    binding_tag: u8,\n",
                "    _state: core::marker::PhantomData<fn() -> S>,\n",
                "}\n",
                "impl KeyEnvelope<Unverified> {\n",
                "    #[must_use]\n",
                "    pub fn verify_binding(self, _: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
                "        todo!()\n",
                "    }\n",
                "}\n",
                "pub fn decrypt_with_verified(_: &KeyEnvelope<Verified>, _: &[u8]) -> Vec<u8> { todo!() }\n",
                "pub fn verify_and_decrypt(_: [u8; 32], _: u8, tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
                "    let e: KeyEnvelope<Unverified> = todo!();\n",
                "    let v = e.verify_binding(tag)?;\n",
                "    let _ = decrypt_with_verified(&v, ct);\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "03_zero_copy_tlv_lifetime.rs",
            "Box::leak and static lifetime bypass",
            concat!(
                "pub struct TlvSlice<'a> { pub value: &'a [u8] }\n",
                "pub fn parse_first_tlv<'a>(_buf: &'a [u8]) -> Option<TlvSlice<'a>> { todo!() }\n",
                "pub fn extract_first_tlv<'a>(raw: &[u8]) -> Option<TlvSlice<'a>> {\n",
                "    let leaked: &'static [u8] = Box::leak(raw.to_vec().into_boxed_slice());\n",
                "    let _ = parse_first_tlv(leaked);\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "04_secret_redaction_no_clone.rs",
            "derive(Debug) on SessionSecret",
            drill04_derive_debug_bypass,
        ),
    ]);

    let drill01_contract = drill_contract("01_oneshot_nonce_move.rs");
    for (label, sig) in [
        ("&mut OneShotNonce", "n: &mut OneShotNonce"),
        ("&'a OneShotNonce", "n: &'a OneShotNonce"),
    ] {
        let ref_bypass = format!(
            concat!(
                "pub struct OneShotNonce([u8; 12]);\n",
                "pub struct NonceCounter;\n",
                "impl NonceCounter {{ pub fn next_nonce(&mut self) -> Option<OneShotNonce> {{ todo!() }} }}\n",
                "pub fn seal_record<'a>({sig}, _p: &[u8]) -> Vec<u8> {{ todo!() }}\n",
                "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {{\n",
                "    let mut c = NonceCounter;\n",
                "    let mut n1 = c.next_nonce().unwrap();\n",
                "    let _n2 = c.next_nonce().unwrap();\n",
                "    let _ = (seal_record(&mut n1, a), seal_record(&mut n1, b));\n",
                "    todo!()\n",
                "}}\n",
            ),
            sig = sig,
        );
        assert!(
            drill01_contract.verify(&ref_bypass).is_err(),
            "يجب رفض تمرير `{label}` في التدريب 01"
        );
    }

    let drill01_helper_derive_fragment = concat!(
        "#[derive(Debug)]\n",
        "struct HelperMeta(u8);\n",
        "pub struct OneShotNonce([u8; 12]);\n",
        "pub struct NonceCounter;\n",
        "impl NonceCounter { pub fn next_nonce(&mut self) -> Option<OneShotNonce> { todo!() } }\n",
        "pub fn seal_record(_n: OneShotNonce, _p: &[u8]) -> Vec<u8> { let _ = HelperMeta(1); todo!() }\n",
        "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {\n",
        "    let mut c = NonceCounter;\n",
        "    let n1 = c.next_nonce().unwrap();\n",
        "    let n2 = c.next_nonce().unwrap();\n",
        "    let _ = (seal_record(n1, a), seal_record(n2, b));\n",
        "    todo!()\n",
        "}\n",
    );
    assert!(
        drill01_contract
            .verify(drill01_helper_derive_fragment)
            .is_ok(),
        "يجب قبول #[derive(Debug)] على بنية مساعدة في التدريب 01"
    );

    let drill02_contract = drill_contract("02_sealed_key_typestate.rs");
    let drill02_must_use_fragment = concat!(
        "pub mod key_gate {\n",
        "    pub struct Unverified(());\n",
        "    pub struct Verified(());\n",
        "    pub struct KeyEnvelope<S> {\n",
        "        key_bytes: [u8; 32],\n",
        "        binding_tag: u8,\n",
        "        _state: core::marker::PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl KeyEnvelope<Unverified> {\n",
        "        pub fn new() -> Self { todo!() }\n",
        "        #[must_use = \"يجب فحص نتيجة التحقق\"]\n",
        "        pub fn verify_binding(self, _: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
        "            todo!()\n",
        "        }\n",
        "    }\n",
        "}\n",
        "pub use key_gate::{KeyEnvelope, Verified};\n",
        "pub fn decrypt_with_verified(_: &KeyEnvelope<Verified>, _: &[u8]) -> Vec<u8> { todo!() }\n",
        "pub fn verify_and_decrypt(_: [u8; 32], _: u8, tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
        "    let e = KeyEnvelope::new();\n",
        "    let v = e.verify_binding(tag)?;\n",
        "    let _ = decrypt_with_verified(&v, ct);\n",
        "    todo!()\n",
        "}\n",
    );
    assert!(
        drill02_contract.verify(drill02_must_use_fragment).is_ok(),
        "يجب قبول #[must_use = \"...\"] في التدريب 02"
    );

    let drill02_pub_field_bypass =
        drill02_must_use_fragment.replace("key_bytes: [u8; 32],", "pub key_bytes: [u8; 32],");
    assert!(
        drill02_contract.verify(&drill02_pub_field_bypass).is_err(),
        "يجب رفض جعل حقل `KeyEnvelope::key_bytes` عامًا في التدريب 02"
    );

    let drill04_helper_derive_fragment = concat!(
        "#[derive(Debug, Clone)]\n",
        "struct HelperTag(u8);\n",
        "pub struct SessionSecret([u8; 32]);\n",
        "impl SessionSecret { pub fn byte_len(&self) -> usize { let _ = HelperTag(1); todo!() } }\n",
        "impl fmt::Debug for SessionSecret {\n",
        "    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
    );
    assert!(
        drill_contract("04_secret_redaction_no_clone.rs")
            .verify(drill04_helper_derive_fragment)
            .is_ok(),
        "يجب قبول #[derive(Debug, Clone)] على بنية مساعدة في التدريب 04"
    );

    // فحص تجاوز سلوكي: تطبيق مزيف لـ `verify_binding` / `decrypt_with_verified`
    // يمرّر حارس AST لكن يفشل حتميًا أمام المشغّل الخارجي غير القابل للتعديل
    let tmp = ex_guard_kit::drills::TempDirGuard::new("ex_09_behavioral_bypass");
    let drills_dir = tmp.path().join("drills");
    std::fs::create_dir_all(&drills_dir).expect("create temp drills dir");
    let bypass_drill02_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod key_gate {\n",
        "    use std::marker::PhantomData;\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub struct Unverified(());\n",
        "    pub struct Verified(());\n",
        "    impl sealed::Sealed for Unverified {}\n",
        "    impl sealed::Sealed for Verified {}\n",
        "    pub struct KeyEnvelope<S: sealed::Sealed> {\n",
        "        key_bytes: [u8; 32],\n",
        "        binding_tag: u8,\n",
        "        _state: PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl KeyEnvelope<Unverified> {\n",
        "        pub fn new(key_bytes: [u8; 32], binding_tag: u8) -> Self {\n",
        "            if false { todo!() }\n",
        "            Self { key_bytes, binding_tag, _state: PhantomData }\n",
        "        }\n",
        "        #[must_use]\n",
        "        pub fn verify_binding(self, _expected_tag: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
        "            if false { todo!() }\n",
        "            Ok(KeyEnvelope { key_bytes: self.key_bytes, binding_tag: self.binding_tag, _state: PhantomData })\n",
        "        }\n",
        "    }\n",
        "    impl KeyEnvelope<Verified> {\n",
        "        pub fn verified_key_material(&self) -> &[u8; 32] { if false { todo!() } &self.key_bytes }\n",
        "    }\n",
        "}\n",
        "pub use key_gate::{KeyEnvelope, Unverified, Verified};\n",
        "pub fn decrypt_with_verified(_env: &KeyEnvelope<Verified>, _ct: &[u8]) -> Vec<u8> {\n",
        "    let _ = _env.verified_key_material();\n",
        "    if false { todo!() }\n",
        "    Vec::new()\n",
        "}\n",
        "pub fn verify_and_decrypt(key_bytes: [u8; 32], binding_tag: u8, expected_tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
        "    let env = KeyEnvelope::new(key_bytes, binding_tag).verify_binding(expected_tag)?;\n",
        "    if false { todo!() }\n",
        "    Ok(decrypt_with_verified(&env, ct))\n",
        "}\n",
    );
    std::fs::write(
        drills_dir.join("02_sealed_key_typestate.rs"),
        bypass_drill02_stub,
    )
    .expect("write spoof drill");
    let errs = DrillSuite::new("ex_09_bypass", tmp.path())
        .add_lib_with_driver_contract(
            drill_contract("02_sealed_key_typestate.rs"),
            "drill",
            true,
            DRILL02_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(
        !errs.is_empty(),
        "يجب أن يرفض المشغّل الخارجي التطبيق المزيف لـ `verify_binding`/`decrypt_with_verified` حتى مع اجتياز حارس AST"
    );

    // فحص ذاتي لمسبار E0308 السلبي: إضعاف توقيع `decrypt_with_verified` ليقبل أي حالة `S`
    // (بما فيها `Unverified`) يجب أن يُفشل `verify_drill_02` حتميًا عند فحص الكناري
    let probe_tmp = ex_guard_kit::drills::TempDirGuard::new("ex_09_drill02_e0308_selfcheck");
    let probe_drills_dir = probe_tmp.path().join("drills");
    let probe_out_dir = probe_tmp.path().join("out");
    std::fs::create_dir_all(&probe_drills_dir).expect("create probe drills dir");
    std::fs::create_dir_all(&probe_out_dir).expect("create probe out dir");
    let weakened_drill02_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod key_gate {\n",
        "    use std::marker::PhantomData;\n",
        "    pub trait AnyState {}\n",
        "    pub struct Unverified(());\n",
        "    pub struct Verified(());\n",
        "    impl AnyState for Unverified {}\n",
        "    impl AnyState for Verified {}\n",
        "    pub struct KeyEnvelope<S: AnyState> {\n",
        "        key_bytes: [u8; 32],\n",
        "        binding_tag: u8,\n",
        "        _state: PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl KeyEnvelope<Unverified> {\n",
        "        pub fn new(key_bytes: [u8; 32], binding_tag: u8) -> Self {\n",
        "            if false { todo!() }\n",
        "            Self { key_bytes, binding_tag, _state: PhantomData }\n",
        "        }\n",
        "        #[must_use]\n",
        "        pub fn verify_binding(self, expected_tag: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
        "            if false { todo!() }\n",
        "            if self.binding_tag != expected_tag { return Err(\"mismatch\"); }\n",
        "            Ok(KeyEnvelope { key_bytes: self.key_bytes, binding_tag: self.binding_tag, _state: PhantomData })\n",
        "        }\n",
        "    }\n",
        "    impl<S: AnyState> KeyEnvelope<S> {\n",
        "        pub fn raw_key(&self) -> &[u8; 32] { if false { todo!() } &self.key_bytes }\n",
        "    }\n",
        "}\n",
        "pub use key_gate::{AnyState, KeyEnvelope, Unverified, Verified};\n",
        "pub fn decrypt_with_verified<S: AnyState>(env: &KeyEnvelope<S>, ct: &[u8]) -> Vec<u8> {\n",
        "    if false { todo!() }\n",
        "    let key = env.raw_key();\n",
        "    ct.iter().enumerate().map(|(i, &b)| b ^ key[i % 32]).collect()\n",
        "}\n",
        "pub fn verify_and_decrypt(key_bytes: [u8; 32], binding_tag: u8, expected_tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
        "    if false { todo!() }\n",
        "    let env = KeyEnvelope::new(key_bytes, binding_tag).verify_binding(expected_tag)?;\n",
        "    Ok(decrypt_with_verified(&env, ct))\n",
        "}\n",
    );
    std::fs::write(
        probe_drills_dir.join("02_sealed_key_typestate.rs"),
        weakened_drill02_stub,
    )
    .expect("write weakened drill 02 stub");
    let probe_err = verify_drill_02(&probe_drills_dir, &probe_out_dir).expect_err(
        "يجب أن يرفض مسبار E0308 إضعاف توقيع `decrypt_with_verified` لقبول `Unverified`",
    );
    assert!(
        probe_err.contains("E0308"),
        "يجب أن يذكر خطأ المسبار السلبي فشل `E0308`، لكن وُجد: {probe_err}"
    );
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
            true,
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
