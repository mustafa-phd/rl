//! اختبارات وحدة لقاعدة التراكم البتّي ثابت الزمن للمعاملات السرية بالموضع (`require_positional_secret_ct_accum`).

use ex_guard_kit::DrillContract;

fn hybrid_contract() -> DrillContract {
    DrillContract::new("src/pqc.rs")
        .require_positional_secret_ct_accum("build_hybrid_kdf_input", &[1, 2])
}

fn test_accepts_valid_original_and_renamed_secret_ct_accumulations() {
    let contract = hybrid_contract();

    let original = r#"
pub fn build_hybrid_kdf_input(
    suite_label: &[u8],
    classical_ss: &[u8; 32],
    pqc_ss: &[u8; 32],
    pqc_ciphertext: &[u8],
) -> Result<Vec<u8>, ()> {
    if suite_label.is_empty() || pqc_ciphertext.is_empty() {
        return Err(());
    }
    let (mut c_acc, mut p_acc) = (0u8, 0u8);
    for &b in classical_ss {
        c_acc |= b;
    }
    for &b in pqc_ss {
        p_acc |= b;
    }
    if c_acc == 0 || p_acc == 0 {
        return Err(());
    }
    Ok(Vec::new())
}
"#;
    assert!(contract.verify(original).is_ok());

    let renamed = r#"
pub fn build_hybrid_kdf_input(
    _s: &[u8],
    c: &[u8; 32],
    p: &[u8; 32],
    _ct: &[u8],
) -> Result<Vec<u8>, ()> {
    let ca = c.iter().fold(0u8, |acc, &b| acc | b);
    let pa = p.iter().fold(0u8, |acc, &b| acc ^ b);
    if ca == 0 || pa == 0 {
        return Err(());
    }
    Ok(Vec::new())
}
"#;
    assert!(contract.verify(renamed).is_ok());

    let trait_methods = r#"
use core::ops::{BitOrAssign, BitXor};
pub fn build_hybrid_kdf_input(
    _s: &[u8],
    k1: &[u8; 32],
    k2: &[u8; 32],
    _ct: &[u8],
) -> Result<Vec<u8>, ()> {
    let (mut a, mut b) = (0u8, 0u8);
    for (&x, &y) in k1.iter().zip(k2.iter()) {
        a.bitor_assign(x);
        b = b.bitxor(y);
    }
    if a == 0 || b == 0 {
        return Err(());
    }
    Ok(Vec::new())
}
"#;
    assert!(contract.verify(trait_methods).is_ok());

    let non_secret_iter_and_helpers = r#"
fn is_all_zero(secret: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in secret {
        acc |= b;
    }
    acc == 0
}
pub fn build_hybrid_kdf_input(
    suite_label: &[u8],
    classical_ss: &[u8; 32],
    pqc_ss: &[u8; 32],
    pqc_ciphertext: &[u8],
) -> Result<Vec<u8>, ()> {
    if suite_label.is_empty()
        || !suite_label.iter().all(|b| b.is_ascii())
        || pqc_ciphertext.iter().any(|&b| b == 0xFF)
    {
        return Err(());
    }
    if is_all_zero(classical_ss) || is_all_zero(pqc_ss) {
        return Err(());
    }
    Ok(Vec::new())
}
"#;
    assert!(
        contract.verify(non_secret_iter_and_helpers).is_ok(),
        "valid non-secret .all()/.any() + local helper must pass: {:?}",
        contract.verify(non_secret_iter_and_helpers)
    );

    let delegates_to_ct_eq = r#"
pub fn build_hybrid_kdf_input(
    suite_label: &[u8],
    classical_ss: &[u8; 32],
    pqc_ss: &[u8; 32],
    pqc_ciphertext: &[u8],
) -> Result<Vec<u8>, ()> {
    if suite_label.is_empty() || pqc_ciphertext.is_empty() {
        return Err(());
    }
    if crate::ct_eq(classical_ss, &[0u8; 32]) || crate::ct_eq(pqc_ss, &[0u8; 32]) {
        return Err(());
    }
    Ok(Vec::new())
}
"#;
    assert!(
        contract.verify(delegates_to_ct_eq).is_ok(),
        "valid crate::ct_eq delegation must pass: {:?}",
        contract.verify(delegates_to_ct_eq)
    );
}

fn test_rejects_decoys_and_dead_match_arms() {
    let contract = hybrid_contract();

    contract.assert_self_checks(&[
        (
            "discarded 1-byte bitwise decoy outside loop",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let _ = classical_ss[0] | 0;
    let mut pa = 0u8;
    for &b in pqc_ss { pa |= b; }
    if pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "non-loop 1-byte bitwise binding decoy",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let ca = classical_ss[0] | 0;
    let mut pa = 0u8;
    for &b in pqc_ss { pa |= b; }
    if ca == 0 || pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "loop with discarded wildcard bitwise expression",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    for &b in classical_ss { let _ = b | 0; }
    let mut pa = 0u8;
    for &b in pqc_ss { pa |= b; }
    if pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "dead match false arm decoy",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut ca = 0u8;
    for &b in classical_ss { ca |= b; }
    match false {
        true => {
            let mut pa = 0u8;
            for &b in pqc_ss { pa |= b; }
        }
        false => {}
    }
    if ca == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "dead match guard using const binding",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut ca = 0u8;
    for &b in classical_ss { ca |= b; }
    match true {
        flag if !flag => {
            let mut pa = 0u8;
            for &b in pqc_ss { pa |= b; }
        }
        _ => {}
    }
    if ca == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
    ]);
}

fn test_rejects_empty_iterables_and_recursive_helpers() {
    let contract = hybrid_contract();

    contract.assert_self_checks(&[
        (
            "empty repeat array [0u8; 0] loop decoy",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut ca = 0u8;
    for &b in classical_ss { ca |= b; }
    let mut pa = 0u8;
    for _ in [0u8; 0] { pa |= pqc_ss[0]; }
    if ca == 0 || pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "empty array slice &[] loop decoy",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut ca = 0u8;
    for &b in classical_ss { ca |= b; }
    let mut pa = 0u8;
    for _ in &[] { pa |= pqc_ss[0]; }
    if ca == 0 || pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "core::iter::empty() loop decoy",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut ca = 0u8;
    for &b in classical_ss { ca |= b; }
    let mut pa = 0u8;
    for _ in core::iter::empty::<u8>() { pa |= pqc_ss[0]; }
    if ca == 0 || pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "std::iter::empty() loop decoy",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut ca = 0u8;
    for &b in classical_ss { ca |= b; }
    let mut pa = 0u8;
    for _ in std::iter::empty::<u8>() { pa |= pqc_ss[0]; }
    if ca == 0 || pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "direct recursive helper terminates safely and is rejected",
            r#"
fn rec_zero(s: &[u8]) -> bool {
    rec_zero(s)
}
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    if rec_zero(classical_ss) || rec_zero(pqc_ss) {
        return Err(());
    }
    Ok(Vec::new())
}
"#,
        ),
        (
            "mutually recursive helpers terminate safely and are rejected",
            r#"
fn rec_a(s: &[u8]) -> bool { rec_b(s) }
fn rec_b(s: &[u8]) -> bool { rec_a(s) }
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    if rec_a(classical_ss) || rec_b(pqc_ss) {
        return Err(());
    }
    Ok(Vec::new())
}
"#,
        ),
        (
            "tainted secret .iter().all(...) is still rejected",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut pa = 0u8;
    for &b in pqc_ss { pa |= b; }
    if classical_ss.iter().all(|&b| b == 0) || pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
    ]);
}

fn test_rejects_renamed_decoy_wildcard_destructured_and_single_secret_bypasses() {
    let contract = hybrid_contract();

    contract.assert_self_checks(&[
        (
            "renamed secret params with decoy 0u8 | 1u8 and == short-circuit",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let _ = 0u8 | 1u8;
    if c == &[0u8; 32] || p == &[0u8; 32] {
        return Err(());
    }
    Ok(Vec::new())
}
"#,
        ),
        (
            "wildcard secret param at index 1",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], _: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut pa = 0u8;
    for &b in p { pa |= b; }
    if pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "destructured slice secret param at index 2",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], [head, ..]: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut acc = *head;
    for &b in c { acc |= b; }
    if acc == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "single-secret accumulation leaving second secret unaccumulated",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let _ = p.len() | 1usize;
    let mut ca = 0u8;
    for &b in c { ca |= b; }
    if ca == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "zip loop accumulating only first secret",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut ca = 0u8;
    for (&x, _y) in c.iter().zip(p.iter()) { ca |= x; }
    if ca == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "dead-branch decoy accumulation",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let mut ca = 0u8;
    for &b in c { ca |= b; }
    if false {
        let mut pa = 0u8;
        for &b in p { pa |= b; }
    }
    if ca == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "fold ignoring secret element with decoy literal OR",
            r#"
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    let ca = c.iter().fold(0u8, |acc, &b| acc | b);
    let pa = p.iter().fold(0u8, |acc, _| acc | 1u8);
    if ca == 0 || pa == 0 { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
    ]);
}

pub fn run() {
    test_accepts_valid_original_and_renamed_secret_ct_accumulations();
    test_rejects_renamed_decoy_wildcard_destructured_and_single_secret_bypasses();
    test_rejects_decoys_and_dead_match_arms();
    test_rejects_empty_iterables_and_recursive_helpers();
}
