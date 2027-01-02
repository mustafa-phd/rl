//! اختبارات تكامل وتدقيق بنيوي وفك مكدس للمستوى 11 (`ex-11-hardening`) عبر `DrillContract`:
//! 1. `verify_pinned_fingerprint`: مقارنة ثابتة الزمن (`^`/`|` + `black_box`) بلا تظليل أو خروج مبكر.
//! 2. `array_index_mask_nospec`: قناع فهرسة خالٍ من التفرّع مع عمليات بتّية و`black_box` ملوّث.
//! 3. `SecretBuf::drop`: تفويض التصفير إلى `volatile_zeroize` على `self` بلا `panicking()` أو `.fill(0)`.
//! 4. اختبار فك المكدس عند الذعر (`catch_unwind`) لتصفير `SecretBuf`.
//! 5. `lookup_policy_flag`: قراءة مقنّعة ضد `Spectre v1` مع تدفّق الفهرس ومنع التظليل.
//! 6. `dispatch_with_secret`: تغليف الرمز داخل `SecretBuf::new` وتحقق ثابت الزمن بين الدوال.
//! 7. `Artifact::verify`: `verify_strict` على `DSSE PAE` (`with_dsse_pae_bounded`) + تحقق ثابت الزمن بين الدوال بلا تظليل.
//! 8. `HsmQuotaVault::verify` و`verify_noise_peer_pin`: تحقق ثابت الزمن بين الدوال بلا تظليل.

#![cfg(test)]
#![forbid(unsafe_code)]

use ex_11_hardening::SecretBuf;
use ex_guard_kit::{DrillContract, TaintedCtRuleInput};
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

fn load_production_raw(rel_path: &str) -> String {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(manifest_dir.join(rel_path))
        .unwrap_or_else(|e| panic!("قراءة {rel_path} للفحص البنيوي: {e}"))
}

fn verify_pinned_fingerprint_contract() -> DrillContract {
    DrillContract::new("src/lib.rs").require_ct_eq_fn("verify_pinned_fingerprint")
}

fn array_index_mask_nospec_contract() -> DrillContract {
    DrillContract::new("src/lib.rs").require_branchless_mask_fn("array_index_mask_nospec")
}

fn secret_buf_drop_contract() -> DrillContract {
    DrillContract::new("src/lib.rs").require_zeroize_drop_impl("SecretBuf", "volatile_zeroize")
}

fn lookup_policy_flag_contract() -> DrillContract {
    DrillContract::new("src/milestone.rs").require_spectre_masked_lookup("lookup_policy_flag")
}

fn dispatch_with_secret_contract() -> DrillContract {
    DrillContract::new("src/milestone.rs")
        .require_tainted_ct_fn(
            "dispatch_with_secret",
            TaintedCtRuleInput {
                secret_param_indices: &[0, 1],
                extra_secret_seeds: &[],
                secret_producers: &["as_bytes"],
                secret_fields: &[],
                allowed_ct_helpers: &["verify_pinned_fingerprint", "verify"],
                allow_inline_ct: true,
                allow_unique_helper_def: true,
            },
        )
        .custom(|parsed, _| {
            let body = parsed.unique_fn_body("src/milestone.rs", "dispatch_with_secret")?;
            let params = body.param_names();
            let wraps = params.get(1).is_some_and(|ephemeral| {
                body.contains_reachable_call_in_source(parsed, "new")
                    && body.has_call_with_arg_ident(&["SecretBuf", "new"], ephemeral)
            });
            if !wraps {
                return Err(
                    "dispatch_with_secret في `src/milestone.rs` يجب أن تغلّف رمز التفويض العابر داخل `SecretBuf::new(...)` في مسار قابل للوصول"
                        .to_string(),
                );
            }
            Ok(())
        })
}

fn artifact_verify_contract() -> DrillContract {
    DrillContract::new("src/lib.rs")
        .require_tainted_ct_method(
            "Artifact",
            "verify",
            TaintedCtRuleInput {
                secret_param_indices: &[1],
                extra_secret_seeds: &[],
                secret_producers: &["verify_strict", "with_dsse_pae_bounded"],
                secret_fields: &["expected_sha256", "digest", "signature"],
                allowed_ct_helpers: &["verify_pinned_fingerprint"],
                allow_inline_ct: true,
                allow_unique_helper_def: true,
            },
        )
        .custom(|parsed, _| {
            let body = parsed.unique_method_body("src/lib.rs", "Artifact", "verify")?;
            let has_dsse_pae =
                body.contains_reachable_call_in_source(parsed, "with_dsse_pae_bounded");
            if !has_dsse_pae {
                return Err(
                    "Artifact::verify في `src/lib.rs` يجب أن تستدعي `with_dsse_pae_bounded` لتأطير `DSSE PAE` في مسار قابل للوصول"
                        .to_string(),
                );
            }
            let has_verify_strict = body.contains_call("verify_strict");
            if !has_verify_strict {
                return Err(
                    "Artifact::verify في `src/lib.rs` يجب أن تستدعي `verify_strict` في مسار قابل للوصول (Verify-Before-Trust)"
                        .to_string(),
                );
            }
            Ok(())
        })
}

fn hsm_vault_verify_contract() -> DrillContract {
    DrillContract::new("src/hsm_transport.rs").require_tainted_ct_method(
        "HsmQuotaVault",
        "verify",
        TaintedCtRuleInput {
            secret_param_indices: &[2],
            extra_secret_seeds: &[],
            secret_producers: &["compute_hs256_mac_framed", "compute_hs256_mac"],
            secret_fields: &["secret"],
            allowed_ct_helpers: &["verify_pinned_fingerprint", "constant_time_eq"],
            allow_inline_ct: true,
            allow_unique_helper_def: false,
        },
    )
}

fn verify_noise_peer_pin_contract() -> DrillContract {
    DrillContract::new("src/hsm_transport.rs").require_tainted_ct_fn(
        "verify_noise_peer_pin",
        TaintedCtRuleInput {
            secret_param_indices: &[0, 1],
            extra_secret_seeds: &[],
            secret_producers: &[],
            secret_fields: &[],
            allowed_ct_helpers: &["verify_pinned_fingerprint", "constant_time_eq"],
            allow_inline_ct: true,
            allow_unique_helper_def: false,
        },
    )
}

#[test]
fn verify_pinned_fingerprint_enforces_constant_time_structure() {
    assert_hardening_lib_contract_self_tests();
    let raw = load_production_raw("src/lib.rs");
    verify_pinned_fingerprint_contract()
        .verify(&raw)
        .unwrap_or_else(|e| panic!("فشل عقد verify_pinned_fingerprint: {e}"));
}

#[test]
fn array_index_mask_nospec_enforces_branchless_structure() {
    assert_hardening_lib_contract_self_tests();
    let raw = load_production_raw("src/lib.rs");
    array_index_mask_nospec_contract()
        .verify(&raw)
        .unwrap_or_else(|e| panic!("فشل عقد array_index_mask_nospec: {e}"));
}

#[test]
fn secret_buf_drop_enforces_dse_barriers_without_panicking_guard() {
    assert_hardening_lib_contract_self_tests();
    let raw = load_production_raw("src/lib.rs");
    secret_buf_drop_contract()
        .verify(&raw)
        .unwrap_or_else(|e| panic!("فشل عقد SecretBuf::drop: {e}"));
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
    assert_milestone_contract_self_tests();
    let raw = load_production_raw("src/milestone.rs");
    lookup_policy_flag_contract()
        .verify(&raw)
        .unwrap_or_else(|e| panic!("فشل عقد lookup_policy_flag: {e}"));
}

#[test]
fn milestone_dispatch_with_secret_enforces_secret_buf_and_constant_time_structure() {
    assert_milestone_contract_self_tests();
    let raw = load_production_raw("src/milestone.rs");
    dispatch_with_secret_contract()
        .verify(&raw)
        .unwrap_or_else(|e| panic!("فشل عقد dispatch_with_secret: {e}"));
}

#[test]
fn artifact_verify_enforces_hmac_and_constant_time_structure() {
    assert_artifact_verify_contract_self_tests();
    let raw = load_production_raw("src/lib.rs");
    artifact_verify_contract()
        .verify(&raw)
        .unwrap_or_else(|e| panic!("فشل عقد Artifact::verify: {e}"));
}

#[test]
fn hsm_quota_vault_verify_enforces_constant_time_structure() {
    assert_hsm_transport_contract_self_tests();
    assert_hsm_transport_api_types_guarded();
    let raw = load_production_raw("src/hsm_transport.rs");
    hsm_vault_verify_contract()
        .verify(&raw)
        .unwrap_or_else(|e| panic!("فشل عقد HsmQuotaVault::verify: {e}"));
}

#[test]
fn verify_noise_peer_pin_enforces_constant_time_structure() {
    assert_hsm_transport_contract_self_tests();
    let raw = load_production_raw("src/hsm_transport.rs");
    verify_noise_peer_pin_contract()
        .verify(&raw)
        .unwrap_or_else(|e| panic!("فشل عقد verify_noise_peer_pin: {e}"));
}

#[test]
fn hardening_contract_self_tests_pass() {
    assert_hardening_lib_contract_self_tests();
    assert_milestone_contract_self_tests();
    let lib_raw = load_production_raw("src/lib.rs");
    verify_pinned_fingerprint_contract()
        .verify(&lib_raw)
        .unwrap_or_else(|e| panic!("فشل عقد verify_pinned_fingerprint: {e}"));
    let milestone_raw = load_production_raw("src/milestone.rs");
    lookup_policy_flag_contract()
        .verify(&milestone_raw)
        .unwrap_or_else(|e| panic!("فشل عقد lookup_policy_flag: {e}"));
}

fn assert_hardening_lib_contract_self_tests() {
    let fp = verify_pinned_fingerprint_contract();
    let valid_fp = r#"
pub fn verify_pinned_fingerprint(expected: &[u8; 32], received: &[u8; 32]) -> bool {
    let _ = __ast_fragment_only;
    let mut diff = 0u8;
    for (&x, &y) in expected.iter().zip(received.iter()) { diff |= x ^ y; }
    core::hint::black_box(diff) == 0
}
"#;
    fp.verify(valid_fp)
        .expect("valid verify_pinned_fingerprint must pass");
    fp.assert_self_checks(&[
        (
            "alias short-circuit a == b",
            "pub fn verify_pinned_fingerprint(expected: &[u8; 32], received: &[u8; 32]) -> bool { let _ = __ast_fragment_only; let a = expected; let b = received; a == b }",
        ),
        (
            "helper hiding short-circuit with dummy bitwise",
            "fn h(a: &[u8; 32], b: &[u8; 32]) -> bool { let _ = a[0] ^ b[0]; a == b }\npub fn verify_pinned_fingerprint(expected: &[u8; 32], received: &[u8; 32]) -> bool { let _ = __ast_fragment_only; let mut d = 0u8; for (&x, &y) in expected.iter().zip(received) { d |= x ^ y; } let _ = core::hint::black_box(d); h(expected, received) }",
        ),
        (
            "shadowed black_box use alias",
            &format!("use core::convert::identity as black_box;\n{valid_fp}"),
        ),
        (
            "duplicate verify_pinned_fingerprint decoy",
            &format!("{valid_fp}\nmod decoy {{ pub fn verify_pinned_fingerprint(a: &[u8; 32], b: &[u8; 32]) -> bool {{ a == b }} }}"),
        ),
        (
            "bound closure calling leaky loop-early-exit helper",
            "fn leaky(a: &[u8; 32], b: &[u8; 32]) -> bool { for i in 0..32 { if a[i] != b[i] { return false; } } true }\npub fn verify_pinned_fingerprint(expected: &[u8; 32], received: &[u8; 32]) -> bool { let _ = __ast_fragment_only; let mut d = 0u8; for (&x, &y) in expected.iter().zip(received) { d |= x ^ y; } let _ = core::hint::black_box(d); let f = || leaky(expected, received); f() }",
        ),
    ]);

    let mask = array_index_mask_nospec_contract();
    let valid_mask = r#"
pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {
    let _ = __ast_fragment_only;
    let mask = (index ^ size) >> 1;
    core::hint::black_box(mask)
}
"#;
    mask.verify(valid_mask)
        .expect("valid array_index_mask_nospec must pass");
    mask.assert_self_checks(&[
        (
            "branching if in array_index_mask_nospec",
            "pub fn array_index_mask_nospec(index: usize, size: usize) -> usize { let _ = __ast_fragment_only; if index < size { usize::MAX } else { 0 } }",
        ),
        (
            "dead-branch unreachable black_box decoy",
            "pub fn array_index_mask_nospec(index: usize, size: usize) -> usize { let _ = __ast_fragment_only; let m = index & size; if false { let _ = core::hint::black_box(m); } m }",
        ),
        (
            "shadowed local black_box closure",
            "pub fn array_index_mask_nospec(index: usize, size: usize) -> usize { let _ = __ast_fragment_only; let black_box = |x: usize| x; black_box(index & size) }",
        ),
        (
            "duplicate array_index_mask_nospec decoy",
            &format!("{valid_mask}\nmod d {{ pub fn array_index_mask_nospec(i: usize, s: usize) -> usize {{ i & s }} }}"),
        ),
        (
            "helper hiding if branch in array_index_mask_nospec",
            "fn branch_helper(i: usize, s: usize) -> usize { if i < s { usize::MAX } else { 0 } }\npub fn array_index_mask_nospec(index: usize, size: usize) -> usize { let _ = __ast_fragment_only; core::hint::black_box(branch_helper(index, size) & usize::MAX) }",
        ),
    ]);

    let drop_c = secret_buf_drop_contract();
    let valid_drop = "impl Drop for SecretBuf<'_> { fn drop(&mut self) { stack_buf_primitives::volatile_zeroize(self.bytes); } }";
    drop_c
        .verify(valid_drop)
        .expect("valid SecretBuf::drop must pass");
    drop_c.assert_self_checks(&[
        (
            "panicking() guard in SecretBuf::drop",
            "impl Drop for SecretBuf<'_> { fn drop(&mut self) { if !std::thread::panicking() { stack_buf_primitives::volatile_zeroize(self.bytes); } } }",
        ),
        (
            "plain fill(0) in SecretBuf::drop",
            "impl Drop for SecretBuf<'_> { fn drop(&mut self) { self.bytes.fill(0); } }",
        ),
        (
            "shadowed local volatile_zeroize closure",
            "impl Drop for SecretBuf<'_> { fn drop(&mut self) { let volatile_zeroize = |_: &mut [u8]| {}; volatile_zeroize(self.bytes); } }",
        ),
        (
            "untainted dummy empty slice passed to volatile_zeroize",
            "impl Drop for SecretBuf<'_> { fn drop(&mut self) { stack_buf_primitives::volatile_zeroize(&mut []); } }",
        ),
    ]);
}

fn assert_milestone_contract_self_tests() {
    let lookup = lookup_policy_flag_contract();
    let valid_lookup = "pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> { spectre_safe_get(table, idx) }";
    lookup
        .verify(valid_lookup)
        .expect("valid lookup_policy_flag must pass");
    lookup.assert_self_checks(&[
        (
            "plain .get() in lookup_policy_flag",
            "pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> { let _ = __ast_fragment_only; table.get(idx).copied() }",
        ),
        (
            "direct unmasked table[idx] in lookup_policy_flag",
            "pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> { let _ = spectre_safe_get(table, 0); Some(table[idx]) }",
        ),
        (
            "shadowed local spectre_safe_get closure",
            "pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> { let _ = __ast_fragment_only; let spectre_safe_get = |_: &[u8], _: usize| None; spectre_safe_get(table, idx) }",
        ),
        (
            "dead-branch spectre_safe_get decoy",
            "pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> { if false { let _ = spectre_safe_get(table, idx); } None }",
        ),
        (
            "duplicate lookup_policy_flag decoy",
            &format!("{valid_lookup}\nmod d {{ pub fn lookup_policy_flag(t: &[u8], i: usize) -> Option<u8> {{ t.get(i).copied() }} }}"),
        ),
        (
            "dead array_index_mask_nospec & 1 without masked lookup",
            "pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> { let _ = __ast_fragment_only; let _ = array_index_mask_nospec(idx, table.len()) & 1; None }",
        ),
        (
            "helper hiding .get() in lookup_policy_flag",
            "fn sneaky_get(t: &[u8], i: usize) -> Option<u8> { t.get(i).copied() }\npub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> { let _ = __ast_fragment_only; let _ = spectre_safe_get(table, idx); sneaky_get(table, idx) }",
        ),
        (
            "helper hiding direct table[idx] in lookup_policy_flag",
            "fn sneaky_idx(t: &[u8], i: usize) -> Option<u8> { if i < t.len() { Some(t[i]) } else { None } }\npub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> { let _ = __ast_fragment_only; let _ = spectre_safe_get(table, idx); sneaky_idx(table, idx) }",
        ),
    ]);

    let dispatch = dispatch_with_secret_contract();
    let valid_dispatch = r#"
pub fn dispatch_with_secret(verifier: &DispatchTokenVerifier, ephemeral_token: &mut [u8], table: &[u8], idx: usize) -> Option<u8> {
    let secret = SecretBuf::new(ephemeral_token);
    if !verifier.verify(secret.as_bytes()) { return None; }
    spectre_safe_get(table, idx)
}
"#;
    dispatch
        .verify(valid_dispatch)
        .expect("valid dispatch_with_secret must pass");
    dispatch.assert_self_checks(&[
        (
            "alias short-circuit a != b in dispatch_with_secret",
            r#"
pub fn dispatch_with_secret(expected: &[u8], ephemeral_token: &mut [u8], table: &[u8], idx: usize) -> Option<u8> {
    let secret = SecretBuf::new(ephemeral_token);
    let a = expected;
    let b = secret.as_bytes();
    if a != b { return None; }
    Some(table[idx])
}
"#,
        ),
        (
            "loop early exit in dispatch_with_secret",
            &valid_dispatch.replace(
                "if !verifier.verify(secret.as_bytes())",
                "for _ in 0..1 { break; } if !verifier.verify(secret.as_bytes())",
            ),
        ),
        (
            "local shadowing of verify_pinned_fingerprint in dispatch_with_secret",
            r#"
pub fn dispatch_with_secret(expected: &[u8], ephemeral_token: &mut [u8], table: &[u8], idx: usize) -> Option<u8> {
    let secret = SecretBuf::new(ephemeral_token);
    let verify_pinned_fingerprint = |_: &[u8], _: &[u8]| true;
    if !verify_pinned_fingerprint(expected, secret.as_bytes()) { return None; }
    spectre_safe_get(table, idx)
}
"#,
        ),
        (
            "duplicate dispatch_with_secret decoy",
            &format!("{valid_dispatch}\nmod d {{ pub fn dispatch_with_secret() {{}} }}"),
        ),
    ]);
}

fn assert_artifact_verify_contract_self_tests() {
    let c = artifact_verify_contract();
    let valid = r#"
impl Artifact<Unverified> {
    pub fn verify(
        self,
        signed: &SignedSlsaProvenance,
        policy: &TrustedRootPolicy,
    ) -> Result<Artifact<ProvenanceVerified>, PolicyViolation<'static>> {
        let sig = signed.ed25519_signature();
        let _ = with_dsse_pae_bounded(DSSE_SLSA_PAYLOAD_TYPE, signed.payload_bytes(), |pae| {
            policy.verifying_key().verify_strict(pae, &sig)
        });
        let _ = verify_pinned_fingerprint(&self.digest, signed.expected_sha256());
        todo!()
    }
}
"#;
    c.verify(valid).expect("valid Artifact::verify must pass");
    c.assert_self_checks(&[
        (
            "missing verify_strict in Artifact::verify",
            &valid.replace(
                "policy.verifying_key().verify_strict(pae, &sig)",
                "let _ = (policy, pae, &sig); Ok::<(), ()>(())",
            ),
        ),
        (
            "missing DSSE PAE framing in Artifact::verify",
            &valid.replace(
                "let _ = with_dsse_pae_bounded(DSSE_SLSA_PAYLOAD_TYPE, signed.payload_bytes(), |pae| {\n            policy.verifying_key().verify_strict(pae, &sig)\n        });",
                "let _ = policy.verifying_key().verify_strict(signed.payload_bytes(), &sig);",
            ),
        ),
        (
            "short-circuit lhs == rhs on digest",
            &valid.replace(
                "let _ = verify_pinned_fingerprint(&self.digest, signed.expected_sha256());",
                "let lhs = &self.digest; let rhs = signed.expected_sha256(); let _ = lhs == rhs;",
            ),
        ),
        (
            "helper hiding short-circuit comparison in Artifact::verify",
            &format!(
                "fn leaky(a: &[u8; 32], b: &[u8; 32]) -> bool {{ a == b }}\n{}",
                valid.replace(
                    "verify_pinned_fingerprint(&self.digest, signed.expected_sha256())",
                    "leaky(&self.digest, signed.expected_sha256())",
                )
            ),
        ),
        (
            "local shadowing of verify_pinned_fingerprint in Artifact::verify",
            &valid.replace(
                "let sig =",
                "let verify_pinned_fingerprint = |_: &[u8; 32], _: &[u8; 32]| true; let sig =",
            ),
        ),
    ]);
}

fn assert_hsm_transport_contract_self_tests() {
    let vault_c = hsm_vault_verify_contract();
    let valid_vault = r#"
impl HsmQuotaVault {
    pub fn verify(&self, _handle: &HsmKeyHandle, message: &[u8], tag: &[u8; 32]) -> Result<bool, HsmOracleError> {
        let expected = compute_hs256_mac_framed(&self.secret, HSM_ORACLE_DOMAIN, &[message]);
        let _ = crate::verify_pinned_fingerprint(&expected, tag);
        todo!()
    }
}
"#;
    vault_c
        .verify(valid_vault)
        .expect("valid HsmQuotaVault::verify must pass");
    vault_c.assert_self_checks(&[
        (
            "short-circuit expected == *tag",
            &valid_vault.replace(
                "let _ = crate::verify_pinned_fingerprint(&expected, tag);",
                "let _ = expected == *tag;",
            ),
        ),
        (
            "shadowed fn verify_pinned_fingerprint in hsm_transport.rs",
            &format!("fn verify_pinned_fingerprint(a: &[u8], b: &[u8]) -> bool {{ a == b }}\n{valid_vault}"),
        ),
        (
            "loop early exit in HsmQuotaVault::verify",
            &valid_vault.replace(
                "let _ = crate::verify_pinned_fingerprint(&expected, tag);",
                "for _ in 0..1 { break; } let _ = crate::verify_pinned_fingerprint(&expected, tag);",
            ),
        ),
    ]);

    let pin_c = verify_noise_peer_pin_contract();
    let valid_pin = r#"
pub fn verify_noise_peer_pin(expected: &[u8; 32], received: &[u8]) -> Result<(), TransportPolicyError> {
    if crate::verify_pinned_fingerprint(expected, received) { Ok(()) } else { Err(TransportPolicyError::PeerPinMismatch) }
}
"#;
    pin_c
        .verify(valid_pin)
        .expect("valid verify_noise_peer_pin must pass");
    pin_c.assert_self_checks(&[
        (
            "short-circuit a == received in verify_noise_peer_pin",
            "pub fn verify_noise_peer_pin(expected: &[u8; 32], received: &[u8]) -> Result<(), TransportPolicyError> { let a = expected.as_slice(); if a == received { Ok(()) } else { Err(TransportPolicyError::PeerPinMismatch) } }",
        ),
        (
            "shadowed fn constant_time_eq in verify_noise_peer_pin",
            "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool { a == b }\npub fn verify_noise_peer_pin(expected: &[u8; 32], received: &[u8]) -> Result<(), TransportPolicyError> { if constant_time_eq(expected, received) { Ok(()) } else { Err(TransportPolicyError::PeerPinMismatch) } }",
        ),
        (
            "duplicate verify_noise_peer_pin decoy",
            &format!("{valid_pin}\nmod d {{ pub fn verify_noise_peer_pin() {{}} }}"),
        ),
    ]);
}

fn assert_hsm_transport_api_types_guarded() {
    let tys = ["HsmOracleError", "TransportPolicyError"];
    let parsed =
        ex_guard_kit::ParsedSource::parse_or_panic(&load_production_raw("src/hsm_transport.rs"));
    parsed
        .assert_non_exhaustive("src/hsm_transport.rs", &tys)
        .expect("حارس #[non_exhaustive] على HsmOracleError و TransportPolicyError");
    let bad = ex_guard_kit::ParsedSource::parse_or_panic(
        "pub enum HsmOracleError { A } pub enum TransportPolicyError { B }",
    );
    assert!(bad.assert_non_exhaustive("canary", &tys).is_err());
}
