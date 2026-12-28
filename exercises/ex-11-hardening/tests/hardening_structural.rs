//! اختبارات تكامل وتدقيق بنيوي وفك مكدس للمستوى 11 (`ex-11-hardening`):
//! 1. فحص بنيوي لدالة `verify_pinned_fingerprint`: منع المقارنة قصيرة الدائرة (`==` / `!=` على
//!    شرائح الإدخال، `.eq(`، `PartialEq::eq`، `.all(`، `.any(`، والخروج المبكر داخل حلقات البايتات)
//!    مع السماح بفحص الطول الابتدائي (`.len()`) وإلزام التراكم البتّي (`^` و `|`) مع `black_box`.
//! 2. فحص بنيوي لدالة `array_index_mask_nospec`: منع أي تفرّع شرطي (`if` / `match`) وإلزام
//!    العمليات البتّية مع `black_box`.
//! 3. فحص بنيوي لدالة `SecretBuf::drop`: منع حراس `panicking(` ومنع `.fill(0)` المجردة،
//!    وإلزام التفويض إلى الدالة المدقَّقة `stack_buf_primitives::volatile_zeroize` المقاومة لـ `DSE`
//!    تحت `#![forbid(unsafe_code)]`.
//! 4. اختبار فك المكدس عند الذعر (`catch_unwind` + `AssertUnwindSafe`) للتحقق من أن `SecretBuf`
//!    يصفّر الشريحة الخلفية بالكامل حتى أثناء `panic unwind`.
//! 5. فحص بنيوي لدالة `lookup_policy_flag` في `src/milestone.rs`: إلزام التقييد ضد `Spectre v1`
//!    (`spectre_safe_get` أو `spectre_safe_get_with_mask` أو `array_index_mask_nospec` مع قناع `&`)
//!    ومنع `.get(` المجردة أو الفهرسة المباشرة غير المقنَّعة.
//! 6. فحص بنيوي لدالة `dispatch_with_secret` في `src/milestone.rs`: إلزام تغليف `ephemeral_token`
//!    داخل `SecretBuf` والتحقق بزمن ثابت (`verify_pinned_fingerprint` أو تراكم بتّي مع `black_box`)
//!    ومنع المقارنات قصيرة الدائرة والخروج المبكر داخل الحلقات.
//! 7. فحص بنيوي لدالة `Artifact::verify` في `src/lib.rs`: إلزام التحقق من توقيع `HMAC-SHA256` عبر
//!    `sign_slsa_attestation` (`Verify-Before-Trust`) ومقارنة التوقيع والبصمة بزمن ثابت
//!    (`verify_pinned_fingerprint` أو تراكم بتّي مع `black_box`) ومنع المقارنات قصيرة الدائرة على
//!    `signature_mac` و`expected_sha256` و`sha256` ومفتاح التحقق.

#![forbid(unsafe_code)]

use ex_11_hardening::SecretBuf;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

fn load_production_source(rel_path: &str) -> ex_guard_kit::ParsedSource {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let raw = fs::read_to_string(manifest_dir.join(rel_path))
        .unwrap_or_else(|e| panic!("قراءة {rel_path} للفحص البنيوي: {e}"));
    ex_guard_kit::ParsedSource::parse_or_panic(&raw)
}

fn load_production_lib_source() -> ex_guard_kit::ParsedSource {
    load_production_source("src/lib.rs")
}

fn load_production_milestone_source() -> ex_guard_kit::ParsedSource {
    load_production_source("src/milestone.rs")
}

fn load_production_hsm_transport_source() -> ex_guard_kit::ParsedSource {
    load_production_source("src/hsm_transport.rs")
}

fn hsm_vault_verify_has_short_circuit(body: &ex_guard_kit::FnBody<'_>) -> bool {
    let params = body.param_names();
    let tag_params: Vec<&str> = params.get(2).map(String::as_str).into_iter().collect();
    body.has_short_circuit_on_tainted_bindings(
        &tag_params,
        &["compute_hs256_mac_framed", "compute_hs256_mac"],
        &["secret"],
        &["verify_pinned_fingerprint", "constant_time_eq"],
    )
}

fn verify_noise_peer_pin_has_short_circuit(body: &ex_guard_kit::FnBody<'_>) -> bool {
    body.has_short_circuit_on_params(&["verify_pinned_fingerprint", "constant_time_eq"])
}

fn verify_pinned_fingerprint_has_short_circuit(body: &ex_guard_kit::FnBody<'_>) -> bool {
    body.has_short_circuit_on_params(&[])
}

fn dispatch_with_secret_has_short_circuit(body: &ex_guard_kit::FnBody<'_>) -> bool {
    let params = body.param_names();
    let token_params: Vec<&str> = params.iter().take(2).map(String::as_str).collect();
    body.has_short_circuit_on_tainted_bindings(
        &token_params,
        &["as_bytes"],
        &[],
        &["verify_pinned_fingerprint", "verify"],
    )
}

fn artifact_verify_has_short_circuit(body: &ex_guard_kit::FnBody<'_>) -> bool {
    let params = body.param_names();
    let key_params: Vec<&str> = params.get(2).map(String::as_str).into_iter().collect();
    body.has_short_circuit_on_tainted_bindings(
        &key_params,
        &["sign_slsa_attestation"],
        &["signature_mac", "expected_sha256", "sha256"],
        &["verify_pinned_fingerprint"],
    )
}

#[test]
fn verify_pinned_fingerprint_enforces_constant_time_structure() {
    assert_hardening_taint_guard_self_tests();

    let lib_parsed = load_production_lib_source();
    let body = lib_parsed
        .fn_body("verify_pinned_fingerprint")
        .expect("تعذّر العثور على الدالة verify_pinned_fingerprint في src/lib.rs");

    assert!(
        !verify_pinned_fingerprint_has_short_circuit(&body),
        "verify_pinned_fingerprint يجب ألا تستخدم مقارنة قصيرة الدائرة مثل `expected == received` أو `!=` أو إعادة ربط محلية (`let a = expected; a == b`) أو `.eq()` أو `.cmp()` أو مركّبات المكررات قصيرة الدائرة (يُسمح فقط بفحص الطول الابتدائي `.len()`)"
    );
    assert!(
        !body.has_loop_early_exit(),
        "verify_pinned_fingerprint يجب ألا تحتوي على خروج مبكر (`return` أو `break` أو `continue`) داخل حلقة مقارنة البايتات"
    );
    assert!(
        (body.has_bitwise_op("^") || body.has_bitwise_op("^="))
            && (body.has_bitwise_op("|") || body.has_bitwise_op("|="))
            && body.contains_call("black_box"),
        "verify_pinned_fingerprint يجب أن تستخدم تراكمًا بتّيًا (`^` و `|`) مع `black_box` عبر جميع البايتات"
    );
}

#[test]
fn array_index_mask_nospec_enforces_branchless_structure() {
    let lib_parsed = load_production_lib_source();
    let body = lib_parsed
        .fn_body("array_index_mask_nospec")
        .expect("تعذّر العثور على الدالة array_index_mask_nospec في src/lib.rs");

    assert!(
        !body.has_branch(),
        "array_index_mask_nospec يجب أن تكون خالية تمامًا من التفرّع الشرطي (`if` أو `match`)"
    );
    let has_bitwise_ops = body.has_bitwise_op("|")
        || body.has_bitwise_op("&")
        || body.has_bitwise_op("^")
        || body.has_bitwise_op(">>")
        || body.has_bitwise_op("<<")
        || body.has_bitwise_op("|=")
        || body.has_bitwise_op("&=")
        || body.has_bitwise_op("^=")
        || body.has_bitwise_op(">>=")
        || body.has_bitwise_op("<<=");
    assert!(
        has_bitwise_ops && body.contains_call("black_box"),
        "array_index_mask_nospec يجب أن تستخدم عمليات بتّية مع حاجز اعتمادية البيانات `black_box`"
    );
}

#[test]
fn secret_buf_drop_enforces_dse_barriers_without_panicking_guard() {
    let lib_parsed = load_production_lib_source();
    let drop_body = lib_parsed
        .drop_impl_body("SecretBuf")
        .expect("تعذّر العثور على الدالة SecretBuf::drop في src/lib.rs");

    assert!(
        !drop_body.contains_call("panicking"),
        "SecretBuf::drop يجب ألا تُقيَّد بشرط `panicking()` بل تصفّر الذاكرة دائمًا حتى أثناء فك المكدس"
    );
    let delegates_to_volatile_zeroize = drop_body.contains_call("volatile_zeroize");
    assert!(
        !(drop_body.contains_call("fill") && !delegates_to_volatile_zeroize),
        "SecretBuf::drop يجب ألا تكتفي بـ `.fill(0)` المجردة القابلة للحذف بتحسين Dead Store Elimination؛ فوّض التصفير إلى `stack_buf_primitives::volatile_zeroize`"
    );
    assert!(
        delegates_to_volatile_zeroize,
        "SecretBuf::drop يجب أن تفوّض التصفير المقاوم لـ DSE إلى `stack_buf_primitives::volatile_zeroize(self.bytes)` مع الحفاظ على `#![forbid(unsafe_code)]`"
    );
}

#[test]
fn secret_buf_zeroizes_backing_slice_on_panic_unwind() {
    let mut backing = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
    let unwind_result = catch_unwind(AssertUnwindSafe(|| {
        let secret = SecretBuf::new(&mut backing);
        assert_eq!(
            secret.as_bytes(),
            &[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE]
        );
        panic!("فك مكدس متعمّد للتحقق من تصفير SecretBuf أثناء الذعر");
    }));

    assert!(
        unwind_result.is_err(),
        "يجب أن يلتقط catch_unwind حالة الذعر المتعمّدة"
    );
    assert_eq!(
        backing, [0u8; 8],
        "SecretBuf::drop يجب أن تصفّر الشريحة الخلفية بالكامل حتى أثناء فك المكدس (panic unwind)"
    );
}

#[test]
fn milestone_lookup_policy_flag_enforces_spectre_masking_structure() {
    let milestone_parsed = load_production_milestone_source();
    let body = milestone_parsed
        .fn_body("lookup_policy_flag")
        .expect("تعذّر العثور على الدالة lookup_policy_flag في src/milestone.rs");
    let params = body.param_names();

    assert!(
        !body.contains_call("get"),
        "lookup_policy_flag في src/milestone.rs يجب ألا تستخدم `.get()` المجردة بل القراءة المقنّعة ضد Spectre v1"
    );

    let uses_spectre_helper =
        body.contains_call("spectre_safe_get") || body.contains_call("spectre_safe_get_with_mask");
    let uses_mask_nospec = body.contains_call("array_index_mask_nospec");

    let direct_unmasked_index = params
        .first()
        .zip(params.get(1))
        .is_some_and(|(table_param, index_param)| body.has_direct_index(table_param, index_param));
    assert!(
        !direct_unmasked_index,
        "lookup_policy_flag في src/milestone.rs يجب ألا تفهرس شريحة السياسة مباشرةً دون تطبيق قناع Spectre v1"
    );

    assert!(
        uses_spectre_helper
            || (uses_mask_nospec && (body.has_bitwise_op("&") || body.has_bitwise_op("&="))),
        "lookup_policy_flag في src/milestone.rs يجب أن تستخدم `spectre_safe_get` أو `spectre_safe_get_with_mask` أو `array_index_mask_nospec` مع قناع `&` البتّي"
    );
}

#[test]
fn milestone_dispatch_with_secret_enforces_secret_buf_and_constant_time_structure() {
    let milestone_parsed = load_production_milestone_source();
    let body = milestone_parsed
        .fn_body("dispatch_with_secret")
        .expect("تعذّر العثور على الدالة dispatch_with_secret في src/milestone.rs");
    let params = body.param_names();

    let wraps_ephemeral_in_secret_buf = params.get(1).is_some_and(|ephemeral_param| {
        body.has_call_with_arg_ident(&["SecretBuf", "new"], ephemeral_param)
    });
    assert!(
        wraps_ephemeral_in_secret_buf,
        "dispatch_with_secret في src/milestone.rs يجب أن تغلّف رمز التفويض العابر (`ephemeral_token`) داخل `SecretBuf::new(...)` لضمان تصفيره حتميًا عند الخروج"
    );

    assert!(
        !dispatch_with_secret_has_short_circuit(&body),
        "dispatch_with_secret في src/milestone.rs يجب ألا تستخدم مقارنة قصيرة الدائرة (`==` أو `!=` أو إعادة ربط محلية أو `.eq()` أو `.cmp()` أو مركّبات المكررات قصيرة الدائرة) على معاملات الرمز أو `as_bytes()`"
    );

    assert!(
        !body.has_loop_early_exit(),
        "dispatch_with_secret في src/milestone.rs يجب ألا تحتوي على خروج مبكر (`return` أو `break` أو `continue`) داخل حلقة مقارنة الرمز"
    );

    let uses_ct_helper =
        body.contains_call("verify_pinned_fingerprint") || body.contains_call("verify");
    let uses_inline_ct = (body.has_bitwise_op("^") || body.has_bitwise_op("^="))
        && (body.has_bitwise_op("|") || body.has_bitwise_op("|="))
        && body.contains_call("black_box");
    assert!(
        uses_ct_helper || uses_inline_ct,
        "dispatch_with_secret يجب أن تتحقق بزمن ثابت عبر DispatchTokenVerifier::verify أو verify_pinned_fingerprint أو (^ و | + black_box)"
    );
}

#[test]
fn artifact_verify_enforces_hmac_and_constant_time_structure() {
    assert_hardening_taint_guard_self_tests();

    let lib_parsed = load_production_lib_source();
    let body = lib_parsed
        .unique_method_body("src/lib.rs", "Artifact", "verify")
        .unwrap_or_else(|e| panic!("تعذّر العثور على الدالة Artifact::verify في src/lib.rs: {e}"));

    assert!(
        body.contains_call("sign_slsa_attestation"),
        "Artifact::verify في src/lib.rs يجب أن تحسب توقيع HMAC-SHA256 المتوقع عبر `sign_slsa_attestation` (Verify-Before-Trust)"
    );
    assert!(
        !artifact_verify_has_short_circuit(&body),
        "Artifact::verify في src/lib.rs يجب ألا تستخدم مقارنة قصيرة الدائرة (`==` أو `!=` أو إعادة ربط محلية أو `.eq()` أو `.cmp()` أو مركّبات المكررات قصيرة الدائرة) على `signature_mac` أو `expected_sha256` أو `sha256` أو مفتاح التحقق"
    );
    assert!(
        !body.has_loop_early_exit(),
        "Artifact::verify في src/lib.rs يجب ألا تحتوي على خروج مبكر (`return` أو `break` أو `continue`) داخل حلقة مقارنة التوقيع أو البصمة"
    );

    let uses_ct_helper = body.contains_call("verify_pinned_fingerprint");
    let uses_inline_ct = (body.has_bitwise_op("^") || body.has_bitwise_op("^="))
        && (body.has_bitwise_op("|") || body.has_bitwise_op("|="))
        && body.contains_call("black_box");
    assert!(
        uses_ct_helper || uses_inline_ct,
        "Artifact::verify في src/lib.rs يجب أن تتحقق من التوقيع والبصمة بزمن ثابت عبر `verify_pinned_fingerprint` أو عبر تراكم بتّي (`^` و `|`) مع `black_box`"
    );
}

fn assert_hardening_taint_guard_self_tests() {
    let alias_fingerprint_bypass = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        pub fn verify_pinned_fingerprint(expected: &[u8], received: &[u8]) -> bool {
            let a = expected;
            let b = received;
            a == b
        }
        "#,
    );
    assert!(
        verify_pinned_fingerprint_has_short_circuit(
            &alias_fingerprint_bypass
                .fn_body("verify_pinned_fingerprint")
                .unwrap()
        ),
        "يجب رفض إعادة الربط المحلية `let a = expected; let b = received; a == b` في verify_pinned_fingerprint"
    );

    let alias_dispatch_bypass = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        pub fn dispatch_with_secret(expected: &[u8], ephemeral_token: &mut [u8], table: &[u8], idx: usize) -> Option<u8> {
            let secret = SecretBuf::new(ephemeral_token);
            let a = expected;
            let b = secret.as_bytes();
            if a != b {
                return None;
            }
            Some(table[idx])
        }
        "#,
    );
    assert!(
        dispatch_with_secret_has_short_circuit(
            &alias_dispatch_bypass
                .fn_body("dispatch_with_secret")
                .unwrap()
        ),
        "يجب رفض إعادة الربط المحلية `a != b` على الرمز و `as_bytes()` في dispatch_with_secret"
    );

    let valid_dispatch = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        pub fn dispatch_with_secret(verifier: &DispatchTokenVerifier, ephemeral_token: &mut [u8], table: &[u8], idx: usize) -> Option<u8> {
            let secret = SecretBuf::new(ephemeral_token);
            if !verifier.verify(secret.as_bytes()) {
                return None;
            }
            spectre_safe_get(table, idx)
        }
        "#,
    );
    assert!(
        !dispatch_with_secret_has_short_circuit(
            &valid_dispatch.fn_body("dispatch_with_secret").unwrap()
        ),
        "يجب قبول التفويض إلى DispatchTokenVerifier::verify في dispatch_with_secret"
    );
    assert_artifact_verify_taint_guard_self_tests();
}

fn assert_artifact_verify_taint_guard_self_tests() {
    let alias_mac_bypass = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        impl Artifact<Unverified> {
            pub fn check_artifact(
                self,
                att: &SlsaAttestation,
                trusted_builder: &str,
                verifying_key: &[u8; 32],
            ) -> Result<Artifact<ProvenanceVerified>, ProvenanceError> {
                let expected_mac = sign_slsa_attestation(
                    verifying_key,
                    att.artifact_name,
                    att.builder_id,
                    att.expected_sha256,
                );
                let actual_mac = att.signature_mac;
                if expected_mac != actual_mac {
                    return Err(ProvenanceError::InvalidSignature);
                }
                Ok(Artifact {
                    name: self.name,
                    sha256: self.sha256,
                    _state: PhantomData,
                })
            }
        }
        "#,
    );
    assert!(
        artifact_verify_has_short_circuit(
            &alias_mac_bypass
                .unique_method_body("self_test", "Artifact", "check_artifact")
                .unwrap()
        ),
        "يجب رفض إعادة الربط المحلية `expected_mac != actual_mac` على `signature_mac` في Artifact::verify"
    );

    let alias_digest_bypass = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        impl Artifact<Unverified> {
            pub fn check_artifact(
                self,
                att: &SlsaAttestation,
                trusted_builder: &str,
                verifying_key: &[u8; 32],
            ) -> Result<Artifact<ProvenanceVerified>, ProvenanceError> {
                let expected_mac = sign_slsa_attestation(
                    verifying_key,
                    att.artifact_name,
                    att.builder_id,
                    att.expected_sha256,
                );
                if !verify_pinned_fingerprint(&expected_mac, &att.signature_mac) {
                    return Err(ProvenanceError::InvalidSignature);
                }
                let lhs = self.sha256.as_bytes();
                let rhs = att.expected_sha256.as_bytes();
                if !(lhs == rhs) {
                    return Err(ProvenanceError::DigestMismatch);
                }
                Ok(Artifact {
                    name: self.name,
                    sha256: self.sha256,
                    _state: PhantomData,
                })
            }
        }
        "#,
    );
    assert!(
        artifact_verify_has_short_circuit(
            &alias_digest_bypass
                .unique_method_body("self_test", "Artifact", "check_artifact")
                .unwrap()
        ),
        "يجب رفض إعادة الربط المحلية `lhs == rhs` على `sha256` و `expected_sha256` في Artifact::verify"
    );

    let valid_artifact_verify = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        impl Artifact<Unverified> {
            pub fn check_artifact(
                self,
                att: &SlsaAttestation,
                trusted_builder: &str,
                verifying_key: &[u8; 32],
            ) -> Result<Artifact<ProvenanceVerified>, ProvenanceError> {
                let expected_mac = sign_slsa_attestation(
                    verifying_key,
                    att.artifact_name,
                    att.builder_id,
                    att.expected_sha256,
                );
                if !verify_pinned_fingerprint(&expected_mac, &att.signature_mac) {
                    return Err(ProvenanceError::InvalidSignature);
                }
                if self.name != att.artifact_name {
                    return Err(ProvenanceError::ArtifactNameMismatch);
                }
                if att.builder_id.is_empty() || att.builder_id != trusted_builder {
                    return Err(ProvenanceError::UntrustedBuilder);
                }
                if self.sha256.is_empty()
                    || att.expected_sha256.is_empty()
                    || !verify_pinned_fingerprint(
                        self.sha256.as_bytes(),
                        att.expected_sha256.as_bytes(),
                    )
                {
                    return Err(ProvenanceError::DigestMismatch);
                }
                Ok(Artifact {
                    name: self.name,
                    sha256: self.sha256,
                    _state: PhantomData,
                })
            }
        }
        "#,
    );
    assert!(
        !artifact_verify_has_short_circuit(
            &valid_artifact_verify
                .unique_method_body("self_test", "Artifact", "check_artifact")
                .unwrap()
        ),
        "يجب قبول التفويض إلى sign_slsa_attestation و verify_pinned_fingerprint مع السماح بـ `!=` على `artifact_name` و `builder_id` في Artifact::verify"
    );
}

fn uses_constant_time_primitive(body: &ex_guard_kit::FnBody) -> bool {
    let helper =
        body.contains_call("verify_pinned_fingerprint") || body.contains_call("constant_time_eq");
    let inline = (body.has_bitwise_op("^") || body.has_bitwise_op("^="))
        && (body.has_bitwise_op("|") || body.has_bitwise_op("|="))
        && body.contains_call("black_box");
    helper || inline
}

#[test]
fn hsm_quota_vault_verify_enforces_constant_time_structure() {
    assert_hsm_transport_taint_guard_self_tests();
    assert_hsm_transport_api_types_guarded();
    let parsed = load_production_hsm_transport_source();
    let body = parsed
        .unique_method_body("src/hsm_transport.rs", "HsmQuotaVault", "verify")
        .unwrap_or_else(|e| {
            panic!("تعذّر العثور على HsmQuotaVault::verify في src/hsm_transport.rs: {e}")
        });
    assert!(
        !hsm_vault_verify_has_short_circuit(&body),
        "HsmQuotaVault::verify في src/hsm_transport.rs يجب ألا تستخدم مقارنة قصيرة الدائرة على الوسم `tag` أو ناتج `compute_hs256_mac_framed`"
    );
    assert!(
        !body.has_loop_early_exit(),
        "HsmQuotaVault::verify يجب ألا تحتوي على خروج مبكر داخل حلقة مقارنة الوسم"
    );
    assert!(
        uses_constant_time_primitive(&body),
        "HsmQuotaVault::verify يجب أن تتحقق من التوقيع بزمن ثابت عبر `verify_pinned_fingerprint` (أو تراكم بتّي `^` و `|` مع `black_box`)"
    );
}

#[test]
fn verify_noise_peer_pin_enforces_constant_time_structure() {
    assert_hsm_transport_taint_guard_self_tests();
    let parsed = load_production_hsm_transport_source();
    let body = parsed
        .fn_body("verify_noise_peer_pin")
        .expect("تعذّر العثور على الدالة verify_noise_peer_pin في src/hsm_transport.rs");
    assert!(
        !verify_noise_peer_pin_has_short_circuit(&body),
        "verify_noise_peer_pin في src/hsm_transport.rs يجب ألا تستخدم مقارنة قصيرة الدائرة على `expected` أو `received`"
    );
    assert!(
        !body.has_loop_early_exit(),
        "verify_noise_peer_pin يجب ألا تحتوي على خروج مبكر داخل حلقة مقارنة المفتاح"
    );
    assert!(
        uses_constant_time_primitive(&body),
        "verify_noise_peer_pin يجب أن تقارن المفتاح بزمن ثابت عبر `verify_pinned_fingerprint` (أو تراكم بتّي `^` و `|` مع `black_box`)"
    );
}

fn assert_hsm_transport_taint_guard_self_tests() {
    let vault_bypass = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"impl HsmQuotaVault {
            pub fn check_vault_tag(&self, handle: &HsmKeyHandle, message: &[u8], tag: &[u8; 32]) -> Result<bool, HsmOracleError> {
                if handle.slot_id() != self.slot_id || handle.label() != self.label { return Err(HsmOracleError::UnknownSlot); }
                let expected = compute_hs256_mac_framed(&self.secret, HSM_ORACLE_DOMAIN, &[message]);
                Ok(expected == *tag)
            }
        }"#,
    );
    assert!(
        hsm_vault_verify_has_short_circuit(
            &vault_bypass
                .unique_method_body("self_test", "HsmQuotaVault", "check_vault_tag")
                .unwrap()
        ),
        "يجب رفض المقارنة قصيرة الدائرة `expected == *tag` في HsmQuotaVault::verify"
    );
    let vault_valid = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"impl HsmQuotaVault {
            pub fn check_vault_tag(&self, handle: &HsmKeyHandle, message: &[u8], tag: &[u8; 32]) -> Result<bool, HsmOracleError> {
                if handle.slot_id() != self.slot_id || handle.label() != self.label { return Err(HsmOracleError::UnknownSlot); }
                let expected = compute_hs256_mac_framed(&self.secret, HSM_ORACLE_DOMAIN, &[message]);
                Ok(crate::verify_pinned_fingerprint(&expected, tag))
            }
        }"#,
    );
    assert!(
        !hsm_vault_verify_has_short_circuit(
            &vault_valid
                .unique_method_body("self_test", "HsmQuotaVault", "check_vault_tag")
                .unwrap()
        ),
        "يجب قبول التفويض إلى verify_pinned_fingerprint مع السماح بفحص slot_id/label في HsmQuotaVault::verify"
    );
    let pin_bypass = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"pub fn check_pin(expected: &[u8; 32], received: &[u8]) -> Result<(), TransportPolicyError> {
            let a = expected.as_slice();
            if a == received { Ok(()) } else { Err(TransportPolicyError::PeerPinMismatch) }
        }"#,
    );
    assert!(
        verify_noise_peer_pin_has_short_circuit(&pin_bypass.fn_body("check_pin").unwrap()),
        "يجب رفض المقارنة قصيرة الدائرة `a == received` في verify_noise_peer_pin"
    );
    let pin_valid = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"pub fn check_pin(expected: &[u8; 32], received: &[u8]) -> Result<(), TransportPolicyError> {
            if crate::verify_pinned_fingerprint(expected, received) { Ok(()) } else { Err(TransportPolicyError::PeerPinMismatch) }
        }"#,
    );
    assert!(
        !verify_noise_peer_pin_has_short_circuit(&pin_valid.fn_body("check_pin").unwrap()),
        "يجب قبول التفويض إلى verify_pinned_fingerprint في verify_noise_peer_pin"
    );
}

fn assert_hsm_transport_api_types_guarded() {
    let tys = ["HsmOracleError", "TransportPolicyError"];
    let parsed = load_production_hsm_transport_source();
    parsed
        .assert_non_exhaustive("src/hsm_transport.rs", &tys)
        .expect("حارس #[non_exhaustive] على HsmOracleError و TransportPolicyError");
    let bad = ex_guard_kit::ParsedSource::parse_or_panic(
        "pub enum HsmOracleError { A } pub enum TransportPolicyError { B }",
    );
    assert!(bad.assert_non_exhaustive("canary", &tys).is_err());
}
