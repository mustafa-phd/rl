//! اختبارات انحدار سلبية لتظليل الاستيرادات (`use crate::fake::<sym>` و`use crate::fake::*`)
//! عبر جميع قواعد الأمان، والفشل المغلق للفروع الميتة وتدقيق الختم تحت الميزات الافتراضية،
//! والتحايلات على `constant_time_eq` في `ex-06-web-security`.

use ex_guard_kit::DrillContract;
#[cfg(feature = "verifier-audit")]
use ex_guard_kit::DrillSuite;
use ex_guard_kit::TaintedCtRuleInput;

#[cfg(feature = "mmio-guard")]
#[test]
fn volatile_mmio_rejects_non_std_use_and_glob_shadowing() {
    let contract =
        DrillContract::new("src/mmio.rs").require_volatile_mmio_fn("read_reg", "read_volatile", 1);
    let base = r#"
pub fn read_reg(ptr: *const u32) -> u32 {
    // SAFETY: valid MMIO address.
    unsafe { read_volatile(ptr) }
}
"#;
    let valid_std = format!("use core::ptr::read_volatile;\nuse core::ops::*;\n{base}");
    assert!(
        contract.verify(&valid_std).is_ok(),
        "{:?}",
        contract.verify(&valid_std)
    );

    for (desc, import_line) in [
        ("non-std direct use", "use crate::fake::read_volatile;"),
        ("non-std glob", "use crate::fake::*;"),
    ] {
        let src = format!("{import_line}\n{base}");
        let err = contract
            .verify(&src)
            .expect_err(&format!("eval_volatile_mmio_fn must reject {desc}"));
        assert!(
            err.contains("التظليل"),
            "unexpected error for {desc}: {err}"
        );
    }
}

#[test]
fn ct_eq_method_rejects_non_std_use_and_glob_shadowing() {
    let contract = DrillContract::new("src/lib.rs").require_ct_eq_method(
        "SecretBuf",
        "constant_time_eq",
        "ct_eq",
    );
    let base = r#"
pub struct SecretBuf([u8; 4]);
impl SecretBuf {
    pub fn constant_time_eq(&self, other: &[u8]) -> bool {
        ct_eq(&self.0, other)
    }
}
"#;
    let valid_crate = format!("use crate::ct_eq;\nuse std::prelude::v1::*;\n{base}");
    assert!(
        contract.verify(&valid_crate).is_ok(),
        "{:?}",
        contract.verify(&valid_crate)
    );

    for (desc, import_line) in [
        ("non-std direct use", "use crate::fake::ct_eq;"),
        ("non-std glob", "use crate::fake::*;"),
    ] {
        let src = format!("{import_line}\n{base}");
        assert!(
            contract.verify(&src).is_err(),
            "eval_ct_eq_method must reject {desc}"
        );
    }
}

#[test]
fn volatile_zeroize_and_drop_reject_non_std_use_and_glob_shadowing() {
    let zeroize_contract =
        DrillContract::new("src/lib.rs").require_volatile_zeroize_fn("zeroize_bytes", "buf");
    let zeroize_base = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: valid mutable reference.
        unsafe { write_volatile(b as *mut u8, 0) };
    }
    compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    let valid_zeroize = format!(
        "use core::ptr::write_volatile;\nuse core::sync::atomic::compiler_fence;\n{zeroize_base}"
    );
    assert!(
        zeroize_contract.verify(&valid_zeroize).is_ok(),
        "{:?}",
        zeroize_contract.verify(&valid_zeroize)
    );

    for (desc, import_line) in [
        (
            "fake write_volatile",
            "use crate::fake::write_volatile;\nuse core::sync::atomic::compiler_fence;",
        ),
        (
            "fake compiler_fence",
            "use core::ptr::write_volatile;\nuse crate::fake::compiler_fence;",
        ),
        ("non-std glob", "use crate::fake::*;"),
    ] {
        let src = format!("{import_line}\n{zeroize_base}");
        assert!(
            zeroize_contract.verify(&src).is_err(),
            "eval_volatile_zeroize_fn must reject {desc}"
        );
    }

    let drop_contract =
        DrillContract::new("src/lib.rs").require_zeroize_drop_impl("SecretBuf", "zeroize_bytes");
    let drop_base = r#"
pub struct SecretBuf(Vec<u8>);
impl Drop for SecretBuf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}
"#;
    let valid_drop = format!("use crate::zeroize_bytes;\n{drop_base}");
    assert!(
        drop_contract.verify(&valid_drop).is_ok(),
        "{:?}",
        drop_contract.verify(&valid_drop)
    );

    for (desc, import_line) in [
        ("non-std direct use", "use crate::fake::zeroize_bytes;"),
        ("non-std glob", "use crate::fake::*;"),
    ] {
        let src = format!("{import_line}\n{drop_base}");
        assert!(
            drop_contract.verify(&src).is_err(),
            "eval_zeroize_drop_impl must reject {desc}"
        );
    }
}

#[test]
fn pkce_pae_gateway_and_positional_ct_reject_non_std_use_and_glob_shadowing() {
    let pkce_contract = DrillContract::new("src/tokens.rs")
        .require_pkce_ct_fn("ct_verify_pkce_s256_digest", &["ct_eq", "constant_time_eq"]);
    let pkce_base = r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {
    ct_eq(a, b)
}
"#;
    assert!(
        pkce_contract
            .verify(&format!("use crate::ct_eq;\n{pkce_base}"))
            .is_ok()
    );
    for import_line in ["use crate::fake::ct_eq;", "use crate::fake::*;"] {
        assert!(
            pkce_contract
                .verify(&format!("{import_line}\n{pkce_base}"))
                .is_err(),
            "eval_pkce_ct_fn must reject `{import_line}`"
        );
    }

    let pae_contract = DrillContract::new("src/tokens.rs").require_pae_overflow_guard("pae_encode");
    let pae_base = r#"
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let lens: Vec<usize> = pieces.iter().map(|p| p.len()).collect();
    let total = pae_encoded_len(&lens)?;
    Some(Vec::with_capacity(total))
}
"#;
    assert!(
        pae_contract
            .verify(&format!("use crate::pae_encoded_len;\n{pae_base}"))
            .is_ok()
    );
    for import_line in [
        "use crate::fake::pae_encoded_len;",
        "use crate::fake::with_capacity;",
        "use crate::fake::*;",
    ] {
        assert!(
            pae_contract
                .verify(&format!("{import_line}\n{pae_base}"))
                .is_err(),
            "eval_pae_overflow_guard must reject `{import_line}`"
        );
    }

    let gw_contract = DrillContract::new("src/milestone.rs").require_gateway_ct_flows(
        "verify_gateway",
        "compute_mac",
        "pkce_digest",
    );
    let gw_base = r#"
pub fn verify_gateway(req: &Req) -> bool {
    let mac = compute_mac(req);
    ct_eq(&mac, &req.mac) && ct_verify_pkce_s256_digest(&req.pkce_digest, &req.expected)
}
"#;
    assert!(
        gw_contract
            .verify(&format!(
                "use crate::ct_eq;\nuse crate::tokens::ct_verify_pkce_s256_digest;\n{gw_base}"
            ))
            .is_ok()
    );
    for import_line in [
        "use crate::fake::ct_eq;",
        "use crate::fake::ct_verify_pkce_s256_digest;",
        "use crate::fake::*;",
    ] {
        assert!(
            gw_contract
                .verify(&format!("{import_line}\n{gw_base}"))
                .is_err(),
            "eval_gateway_ct_flows must reject `{import_line}`"
        );
    }

    let pos_contract =
        DrillContract::new("src/pqc.rs").require_positional_secret_ct_accum("build_kdf", &[0, 1]);
    let pos_base = r#"
pub fn build_kdf(s1: &[u8], s2: &[u8]) -> bool {
    let mut acc = 0u8;
    for (&a, &b) in s1.iter().zip(s2.iter()) {
        acc |= a ^ b;
    }
    acc == 0
}
"#;
    assert!(
        pos_contract
            .verify(&format!("use crate::ct_eq;\n{pos_base}"))
            .is_ok()
    );
    for import_line in ["use crate::fake::ct_eq;", "use crate::fake::*;"] {
        assert!(
            pos_contract
                .verify(&format!("{import_line}\n{pos_base}"))
                .is_err(),
            "eval_positional_secret_ct_accum must reject `{import_line}`"
        );
    }
}

#[test]
fn default_features_reject_dead_if_false_branches_in_contract_rules() {
    let call_contract = DrillContract::new("drill.rs").require_fn_calls("run", &["target"]);
    let dead_call = "pub fn run() { if false { target(); } }";
    assert!(
        call_contract.verify(dead_call).is_err(),
        "require_fn_calls must reject dead `if false` branch under default features"
    );

    let assoc_contract =
        DrillContract::new("drill.rs").require_fn_associated_call("run", "Token", "verify");
    let dead_assoc = "pub fn run() { if false { let _ = Token::verify(); } }";
    assert!(
        assoc_contract.verify(dead_assoc).is_err(),
        "require_fn_associated_call must reject dead `if false` branch under default features"
    );

    let macro_contract =
        DrillContract::new("drill.rs").require_fn_macro_calls("run", &["format_metric"]);
    let dead_macro = "pub fn run() { if false { format_metric!(); } }";
    assert!(
        macro_contract.verify(dead_macro).is_err(),
        "require_fn_macro_calls must reject dead `if false` branch under default features"
    );
}

#[cfg(feature = "verifier-audit")]
#[test]
fn default_features_enforce_verifier_sealing_audit_in_drill_suite() {
    let tmp = ex_guard_kit::drills::TempDirGuard::new("verifier_audit_default");
    let drill_file = tmp.path().join("01_unsealed.rs");
    std::fs::write(
        &drill_file,
        "pub trait UnsealedAuthVerifier { fn verify(&self, x: &str) -> bool; }\n",
    )
    .expect("write unsealed drill");

    let suite = DrillSuite::new("audit_test", tmp.path())
        .with_drills_dir(tmp.path())
        .add_custom_contract(
            DrillContract::new("01_unsealed.rs"),
            |_drills_dir, _out_dir| Ok(()),
        );
    let errs = suite.run_collecting_errors();
    assert!(
        errs.iter().any(|e| e.contains("ختم التحقق")),
        "DrillSuite must actively reject unsealed verifier under default features, got: {errs:?}"
    );
}

#[test]
fn auth_access_constant_time_eq_contract_rejects_bypasses() {
    let contract = DrillContract::new("src/auth_access.rs")
        .require_ct_eq_fn("constant_time_eq")
        .forbid_call_in_fn("constant_time_eq", "constant_time_eq");

    let valid = r#"
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}
"#;
    assert!(
        contract.verify(valid).is_ok(),
        "{:?}",
        contract.verify(valid)
    );

    let bypasses = [
        (
            "shadowed black_box via non-std use",
            format!("use crate::fake::black_box;\n{valid}"),
        ),
        (
            "untainted bitwise decoy",
            r#"
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut decoy = 0u8;
    for _ in 0..a.len() {
        decoy |= 1u8 ^ 2u8;
    }
    let _ = std::hint::black_box(a.len() ^ b.len() ^ (decoy as usize));
    true
}
"#
            .to_string(),
        ),
        (
            "early exit in helper callee",
            r#"
fn cmp_helper(a: &[u8], b: &[u8]) -> u8 {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
        if diff != 0 {
            return diff;
        }
    }
    diff
}
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = cmp_helper(a, b);
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}
"#
            .to_string(),
        ),
        (
            "blanket lint suppression",
            format!("#![allow(warnings)]\n{valid}"),
        ),
        (
            "include! directive",
            format!("include!(\"evil.rs\");\n{valid}"),
        ),
    ];

    for (desc, src) in bypasses {
        assert!(
            contract.verify(&src).is_err(),
            "auth_access constant_time_eq contract must reject {desc}"
        );
    }
}

#[test]
fn tainted_ct_method_allows_super_and_auth_access_imports_but_rejects_shadowing() {
    let contract = DrillContract::new("src/modern_auth/webauthn_totp.rs")
        .require_tainted_ct_method(
            "WebAuthnVerifier",
            "verify_assertion",
            TaintedCtRuleInput {
                secret_param_indices: &[],
                extra_secret_seeds: &[],
                secret_producers: &[],
                secret_fields: &["rp_id_hash", "expected_rp_id_hash"],
                allowed_ct_helpers: &["lab_ct_eq", "constant_time_eq", "ct_eq"],
                allow_inline_ct: false,
                allow_unique_helper_def: false,
            },
        );

    let mk_src = |header: &str, call: &str| {
        format!(
            "{header}\nimpl WebAuthnVerifier {{\n    pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {{\n        if !{call}(&input.rp_id_hash, &self.expected_rp_id_hash) {{\n            return Err(WebAuthnError::RpIdHashMismatch);\n        }}\n        Ok(())\n    }}\n}}\n"
        )
    };

    for (desc, src) in [
        (
            "use super::lab_ct_eq",
            mk_src("use super::lab_ct_eq;", "lab_ct_eq"),
        ),
        (
            "use crate::lab_ct_eq",
            mk_src("use crate::lab_ct_eq;", "lab_ct_eq"),
        ),
        (
            "use crate::auth_access::constant_time_eq",
            mk_src(
                "use crate::auth_access::constant_time_eq;",
                "constant_time_eq",
            ),
        ),
        (
            "direct super::lab_ct_eq call",
            mk_src("", "super::lab_ct_eq"),
        ),
        (
            "direct crate::auth_access::constant_time_eq call",
            mk_src("", "crate::auth_access::constant_time_eq"),
        ),
    ] {
        assert!(
            contract.verify(&src).is_ok(),
            "require_tainted_ct_method must accept {desc}: {:?}",
            contract.verify(&src)
        );
    }

    for (desc, src) in [
        (
            "aliased super import",
            mk_src("use super::fake_eq as lab_ct_eq;", "lab_ct_eq"),
        ),
        (
            "aliased auth_access import",
            mk_src(
                "use crate::auth_access::other as constant_time_eq;",
                "constant_time_eq",
            ),
        ),
        (
            "decoy crate module import",
            mk_src("use crate::decoy::lab_ct_eq;", "lab_ct_eq"),
        ),
        (
            "decoy super module import",
            mk_src("use super::decoy::lab_ct_eq;", "lab_ct_eq"),
        ),
        (
            "decoy module constant_time_eq import",
            mk_src("use crate::decoy::constant_time_eq;", "constant_time_eq"),
        ),
        (
            "non-std super glob import",
            mk_src("use super::*;", "lab_ct_eq"),
        ),
        (
            "local fn lab_ct_eq definition",
            mk_src(
                "fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }",
                "lab_ct_eq",
            ),
        ),
        (
            "local fn constant_time_eq definition",
            mk_src(
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool { a == b }",
                "constant_time_eq",
            ),
        ),
    ] {
        assert!(
            contract.verify(&src).is_err(),
            "require_tainted_ct_method must reject {desc}"
        );
    }
}
