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
}
