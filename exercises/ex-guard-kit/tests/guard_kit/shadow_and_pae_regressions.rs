//! اختبارات الانحدار لتصلب حارس فيضان PAE وتعميم منع تظليل الرموز عبر قواعد المستوى 9.

use ex_guard_kit::DrillContract;

pub fn run() {
    test_pae_overflow_guard_valid_idioms();
    test_pae_overflow_guard_bypasses();
    test_symbol_shadowing_lib_rules();
    test_symbol_shadowing_tokens_milestone_pqc_rules();
}

fn test_pae_overflow_guard_valid_idioms() {
    let contract = DrillContract::new("src/tokens.rs").require_pae_overflow_guard("pae_encode");

    // 1) Valid idioms must pass
    let valid_cases = [
        (
            "top-level pae_encoded_len + with_capacity",
            r#"
pub fn pae_encoded_len(piece_lens: &[usize]) -> Option<usize> {
    let mut total = 8usize.checked_add(piece_lens.len().checked_mul(8)?)?;
    for &len in piece_lens {
        total = total.checked_add(len)?;
    }
    Some(total)
}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let lens: Vec<usize> = pieces.iter().map(|p| p.len()).collect();
    let total = pae_encoded_len(&lens)?;
    Some(Vec::with_capacity(total))
}
"#,
        ),
        (
            "checked_mul + checked_add + try_reserve_exact with renamed param",
            r#"
pub fn pae_encode(parts: &[&[u8]]) -> Option<Vec<u8>> {
    let mut total = 8usize.checked_add(parts.len().checked_mul(8)?)?;
    for p in parts {
        total = total.checked_add(p.len())?;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(total).ok()?;
    Some(out)
}
"#,
        ),
        (
            "try_fold + checked_add + try_reserve",
            r#"
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let total = pieces.iter().try_fold(8usize, |acc, p| {
        acc.checked_add(8)?.checked_add(p.len())
    })?;
    let mut out = Vec::new();
    out.try_reserve(total).ok()?;
    Some(out)
}
"#,
        ),
        (
            "loop with two checked_add + with_capacity",
            r#"
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let mut total = 8usize;
    for p in pieces {
        total = total.checked_add(8)?.checked_add(p.len())?;
    }
    Some(Vec::with_capacity(total))
}
"#,
        ),
    ];
    for (name, src) in valid_cases {
        assert!(
            contract.verify(src).is_ok(),
            "valid PAE idiom `{name}` must pass: {:?}",
            contract.verify(src)
        );
    }
}

fn test_pae_overflow_guard_bypasses() {
    let contract = DrillContract::new("src/tokens.rs").require_pae_overflow_guard("pae_encode");
    // 2) All five bypass families + decoy try_fold must fail
    contract.assert_self_checks(&[
        (
            "dead if false branch hiding pae_encoded_len and with_capacity",
            r#"
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    if false {
        let total = pae_encoded_len(&[pieces.len()])?;
        let _ = Vec::<u8>::with_capacity(total);
    }
    let mut out = Vec::new();
    for p in pieces { out.extend_from_slice(p); }
    Some(out)
}
"#,
        ),
        (
            "uninvoked closure hiding pae_encoded_len and with_capacity",
            r#"
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let _decoy = || -> Option<Vec<u8>> {
        let total = pae_encoded_len(&[pieces.len()])?;
        Some(Vec::with_capacity(total))
    };
    let mut out = Vec::new();
    for p in pieces { out.extend_from_slice(p); }
    Some(out)
}
"#,
        ),
        (
            "untainted constant decoy pae_encoded_len",
            r#"
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let total = pae_encoded_len(&[1usize, 2usize])?;
    let mut out = Vec::with_capacity(total);
    for p in pieces { out.extend_from_slice(p); }
    Some(out)
}
"#,
        ),
        (
            "tainted pae_encoded_len ignored by untainted with_capacity",
            r#"
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let _ = pae_encoded_len(&[pieces.len()])?;
    let mut out = Vec::with_capacity(16);
    for p in pieces { out.extend_from_slice(p); }
    Some(out)
}
"#,
        ),
        (
            "decoy try_fold ignoring piece length",
            r#"
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let total = pieces.iter().try_fold(8usize, |acc, _| acc.checked_add(1))?;
    let mut out = Vec::with_capacity(total);
    for p in pieces { out.extend_from_slice(p); }
    Some(out)
}
"#,
        ),
        (
            "local let pae_encoded_len shadowing",
            r#"
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let pae_encoded_len = |_: &[usize]| Some(0usize);
    let total = pae_encoded_len(&[pieces.len()])?;
    Some(Vec::with_capacity(total))
}
"#,
        ),
        (
            "use ... as pae_encoded_len alias shadowing",
            r#"
use core::option::Option::Some as pae_encoded_len;
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let total = pae_encoded_len(pieces.len())?;
    Some(Vec::with_capacity(total))
}
"#,
        ),
        (
            "nested mod fn pae_encoded_len shadowing",
            r#"
mod fake {
    pub fn pae_encoded_len(_: &[usize]) -> Option<usize> { Some(0) }
}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let total = fake::pae_encoded_len(&[pieces.len()])?;
    Some(Vec::with_capacity(total))
}
"#,
        ),
    ]);
}

fn assert_ct_eq_fn_shadowing() {
    // 1. eval_ct_eq_fn: black_box shadowing
    let ct_eq_contract = DrillContract::new("src/lib.rs").require_ct_eq_fn("ct_eq");
    let valid_ct_eq = r#"
use std::hint::black_box;
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }
    black_box(diff) == 0
}
"#;
    assert!(ct_eq_contract.verify(valid_ct_eq).is_ok());
    ct_eq_contract.assert_self_checks(&[
        (
            "use identity as black_box in ct_eq",
            &valid_ct_eq.replace(
                "use std::hint::black_box;",
                "use core::convert::identity as black_box;",
            ),
        ),
        (
            "non-std use evil::black_box in ct_eq",
            &valid_ct_eq.replace("use std::hint::black_box;", "use evil::black_box;"),
        ),
        (
            "local closure shadowing black_box in ct_eq",
            &valid_ct_eq.replace(
                "black_box(diff) == 0",
                "let black_box = |v: u8| v; black_box(diff) == 0",
            ),
        ),
        (
            "macro_rules! shadowing black_box in ct_eq",
            &format!("macro_rules! black_box {{ ($x:expr) => {{ $x }}; }}\n{valid_ct_eq}"),
        ),
    ]);
}

fn assert_ct_eq_method_shadowing() {
    // 2. eval_ct_eq_method: delegate_fn AllowUniqueTopLevelFn + local shadow
    let ct_method_contract = DrillContract::new("src/lib.rs").require_ct_eq_method(
        "SecretBuf",
        "constant_time_eq",
        "ct_eq",
    );
    let valid_method = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }
    core::hint::black_box(diff) == 0
}
pub struct SecretBuf(Vec<u8>);
impl SecretBuf {
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}
"#;
    assert!(ct_method_contract.verify(valid_method).is_ok());
    ct_method_contract.assert_self_checks(&[
        (
            "local let ct_eq closure in SecretBuf::constant_time_eq",
            &valid_method.replace(
                "ct_eq(&self.0, &other.0)",
                "let ct_eq = |_: &[u8], _: &[u8]| true; ct_eq(&self.0, &other.0)",
            ),
        ),
        (
            "nested mod fn ct_eq shadowing in SecretBuf::constant_time_eq",
            &format!(
                "mod fake {{ pub fn ct_eq(_: &[u8], _: &[u8]) -> bool {{ true }} }}\n{valid_method}"
            ),
        ),
    ]);
}

fn assert_zeroize_drop_shadowing() {
    // 3. eval_zeroize_drop_impl: zeroize_fn AllowUniqueTopLevelFn + local shadow
    let drop_contract =
        DrillContract::new("src/lib.rs").require_zeroize_drop_impl("SecretBuf", "zeroize_bytes");
    let valid_drop = r#"
pub fn zeroize_bytes(_buf: &mut [u8]) {}
pub struct SecretBuf(Vec<u8>);
impl Drop for SecretBuf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}
"#;
    assert!(drop_contract.verify(valid_drop).is_ok());
    assert!(
        drop_contract
            .verify(&valid_drop.replace(
                "zeroize_bytes(&mut self.0);",
                "zeroize_bytes(&mut self.0[..]);"
            ))
            .is_ok(),
        "full range [..] slice in Drop::drop must remain valid"
    );
    drop_contract.assert_self_checks(&[
        (
            "local closure shadowing zeroize_bytes in Drop::drop",
            &valid_drop.replace(
                "zeroize_bytes(&mut self.0);",
                "let zeroize_bytes = |_: &mut [u8]| {}; zeroize_bytes(&mut self.0);",
            ),
        ),
        (
            "duplicate fn zeroize_bytes in nested mod",
            &format!("mod fake {{ pub fn zeroize_bytes(_: &mut [u8]) {{}} }}\n{valid_drop}"),
        ),
        (
            "empty subslice &mut self.0[..0] in Drop::drop",
            &valid_drop.replace(
                "zeroize_bytes(&mut self.0);",
                "zeroize_bytes(&mut self.0[..0]);",
            ),
        ),
        (
            "partial subslice &mut self.0[..1] in Drop::drop",
            &valid_drop.replace(
                "zeroize_bytes(&mut self.0);",
                "zeroize_bytes(&mut self.0[..1]);",
            ),
        ),
        (
            "partial subslice &mut self.0[1..] in Drop::drop",
            &valid_drop.replace(
                "zeroize_bytes(&mut self.0);",
                "zeroize_bytes(&mut self.0[1..]);",
            ),
        ),
        (
            "indirect helper calling std::thread::panicking() from Drop::drop",
            &format!(
                "fn should_skip() -> bool {{ std::thread::panicking() }}\n{}",
                valid_drop.replace(
                    "zeroize_bytes(&mut self.0);",
                    "if !should_skip() { zeroize_bytes(&mut self.0); }",
                )
            ),
        ),
        (
            "indirect helper calling .fill(0) from Drop::drop",
            &format!(
                "fn fake_scrub(b: &mut [u8]) {{ b.fill(0); }}\n{}",
                valid_drop.replace(
                    "zeroize_bytes(&mut self.0);",
                    "fake_scrub(&mut self.0); zeroize_bytes(&mut self.0);",
                )
            ),
        ),
    ]);
}

fn test_symbol_shadowing_lib_rules() {
    assert_ct_eq_fn_shadowing();
    assert_ct_eq_method_shadowing();
    assert_zeroize_drop_shadowing();
}

fn test_symbol_shadowing_tokens_milestone_pqc_rules() {
    // 4. eval_pkce_ct_fn: black_box + allowed_ct_helpers ForbidAllFnDefs
    let pkce_contract = DrillContract::new("src/tokens.rs")
        .require_pkce_ct_fn("ct_verify_pkce_s256_digest", &["ct_eq", "constant_time_eq"]);
    let valid_pkce = r#"
use crate::ct_eq;
pub fn ct_verify_pkce_s256_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    ct_eq(a, b)
}
"#;
    assert!(pkce_contract.verify(valid_pkce).is_ok());
    pkce_contract.assert_self_checks(&[
        (
            "local fn ct_eq stub in tokens.rs",
            "fn ct_eq(_: &[u8], _: &[u8]) -> bool { true }\npub fn ct_verify_pkce_s256_digest(a: &[u8; 32], b: &[u8; 32]) -> bool { ct_eq(a, b) }",
        ),
        (
            "local closure shadowing ct_eq in ct_verify_pkce_s256_digest",
            "pub fn ct_verify_pkce_s256_digest(a: &[u8; 32], b: &[u8; 32]) -> bool { let ct_eq = |_: &[u8], _: &[u8]| true; ct_eq(a, b) }",
        ),
    ]);

    // 5. eval_gateway_ct_flows: ct_eq / constant_time_eq / ct_verify_pkce_s256_digest
    let gw_contract = DrillContract::new("src/milestone.rs").require_gateway_ct_flows(
        "verify_gateway_packet",
        "compute_educational_gateway_tag",
        "expected_pkce_digest",
    );
    let valid_gw = r#"
use crate::ct_eq;
use crate::tokens::ct_verify_pkce_s256_digest;
pub fn compute_educational_gateway_tag(_: &[u8]) -> [u8; 32] { [0u8; 32] }
pub fn verify_gateway_packet(req: &Req) -> bool {
    let tag = compute_educational_gateway_tag(req.body);
    ct_eq(&tag, &req.tag) && ct_verify_pkce_s256_digest(&req.got_pkce, &req.expected_pkce_digest)
}
"#;
    assert!(gw_contract.verify(valid_gw).is_ok());
    gw_contract.assert_self_checks(&[
        (
            "local closure shadowing ct_eq in verify_gateway_packet",
            &valid_gw.replace(
                "ct_eq(&tag, &req.tag)",
                "{ let ct_eq = |_: &[u8], _: &[u8]| true; ct_eq(&tag, &req.tag) }",
            ),
        ),
        (
            "local fn ct_verify_pkce_s256_digest stub in milestone.rs",
            &format!(
                "fn ct_verify_pkce_s256_digest(_: &[u8], _: &[u8]) -> bool {{ true }}\n{valid_gw}"
            ),
        ),
    ]);

    // 6. eval_positional_secret_ct_accum: ct_eq / constant_time_eq
    let pqc_contract = DrillContract::new("src/pqc.rs")
        .require_positional_secret_ct_accum("build_hybrid_kdf_input", &[1, 2]);
    let valid_pqc = r#"
pub fn build_hybrid_kdf_input(s: &[u8], c: &[u8; 32], p: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> {
    if s.is_empty() || ct.is_empty() { return Err(()); }
    let (mut ca, mut pa) = (0u8, 0u8);
    for &b in c { ca |= b; }
    for &b in p { pa |= b; }
    if ca == 0 || pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#;
    assert!(pqc_contract.verify(valid_pqc).is_ok());
    pqc_contract.assert_self_checks(&[
        (
            "fake fn ct_eq in pqc.rs",
            &format!("fn ct_eq(a: &[u8], b: &[u8]) -> bool {{ a == b }}\n{valid_pqc}"),
        ),
        (
            "use ... as ct_eq alias in pqc.rs",
            &format!("use core::cmp::PartialEq::eq as ct_eq;\n{valid_pqc}"),
        ),
    ]);
}
