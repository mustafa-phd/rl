//! اختبارات وحدة لتشديد `collect_safe_ct_helper_names` و`RequireOwnedSelfReceiver`.

use ex_guard_kit::DrillContract;

#[test]
fn collect_safe_ct_helpers_rejects_leaky_and_recursive_helpers() {
    let contract = DrillContract::new("src/pqc.rs")
        .require_positional_secret_ct_accum("build_hybrid_kdf_input", &[1, 2]);

    let valid_with_clean_helper = r#"
fn is_all_zero_ct(buf: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in buf {
        acc |= b;
    }
    acc == 0
}
fn is_all_zero_outer(buf: &[u8; 32]) -> bool {
    is_all_zero_ct(buf)
}
pub fn build_hybrid_kdf_input(
    s: &[u8],
    classical_ss: &[u8; 32],
    pqc_ss: &[u8; 32],
    ct: &[u8],
) -> Result<Vec<u8>, ()> {
    if s.is_empty() || ct.is_empty() {
        return Err(());
    }
    if is_all_zero_outer(classical_ss) || is_all_zero_outer(pqc_ss) {
        return Err(());
    }
    Ok(Vec::new())
}
"#;
    contract
        .verify(valid_with_clean_helper)
        .expect("clean local CT helper chain must be accepted");

    contract.assert_self_checks(&[
        (
            "helper with dummy bitwise op followed by == on param",
            r#"
fn leaky_eq(buf: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in buf { acc |= b; }
    let _ = acc;
    buf == &[0u8; 32]
}
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    if leaky_eq(c) || leaky_eq(p) { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "helper with dummy bitwise op followed by != on param",
            r#"
fn leaky_ne(buf: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in buf { acc |= b; }
    let _ = acc;
    !(buf != &[0u8; 32])
}
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    if leaky_ne(c) || leaky_ne(p) { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "helper with dummy bitwise op followed by .eq() on param",
            r#"
fn leaky_dot_eq(buf: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in buf { acc |= b; }
    let _ = acc;
    buf.eq(&[0u8; 32])
}
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    if leaky_dot_eq(c) || leaky_dot_eq(p) { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
    ]);
}

#[test]
fn collect_safe_ct_helpers_rejects_loop_early_exit_and_recursive_helpers() {
    let contract = DrillContract::new("src/pqc.rs")
        .require_positional_secret_ct_accum("build_hybrid_kdf_input", &[1, 2]);
    contract.assert_self_checks(&[
        (
            "helper with loop break early exit",
            r#"
fn leaky_break(buf: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in buf {
        acc |= b;
        if b != 0 { break; }
    }
    acc == 0
}
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    if leaky_break(c) || leaky_break(p) { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "helper with loop return early exit",
            r#"
fn leaky_return(buf: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in buf {
        acc |= b;
        return acc == 0;
    }
    acc == 0
}
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    if leaky_return(c) || leaky_return(p) { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "helper with loop continue early exit",
            r#"
fn leaky_continue(buf: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in buf {
        if b == 0 { continue; }
        acc |= b;
    }
    acc == 0
}
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    if leaky_continue(c) || leaky_continue(p) { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
        (
            "mutually recursive helper chain hiding short-circuit comparison",
            r#"
fn helper_a(buf: &[u8; 32], depth: u8) -> bool {
    let mut acc = 0u8;
    for &b in buf { acc |= b; }
    let _ = acc;
    if depth == 0 { helper_b(buf) } else { helper_a(buf, depth - 1) }
}
fn helper_b(buf: &[u8; 32]) -> bool {
    if buf == &[0u8; 32] { true } else { helper_a(buf, 0) }
}
pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {
    if helper_a(c, 1) || helper_a(p, 1) { return Err(()); }
    Ok(Vec::new())
}
"#,
        ),
    ]);
}

#[test]
fn require_owned_self_receiver_accepts_owned_and_rejects_borrowed_self() {
    let contract = DrillContract::new("drill.rs").require_owned_self_receiver("verify_rpki");

    let valid_owned = r#"
pub struct Route;
impl Route {
    pub fn verify_rpki(self) -> Self { self }
}
"#;
    contract
        .verify(valid_owned)
        .expect("owned `self` receiver must pass");

    let valid_mut_owned = r#"
pub struct Route;
impl Route {
    pub fn verify_rpki(mut self) -> Self { self }
}
"#;
    contract
        .verify(valid_mut_owned)
        .expect("owned `mut self` receiver must pass");

    contract.assert_self_checks(&[
        (
            "shared reference &self receiver",
            r#"
pub struct Route;
impl Route {
    pub fn verify_rpki(&self) -> Self { Self }
}
"#,
        ),
        (
            "mutable reference &mut self receiver",
            r#"
pub struct Route;
impl Route {
    pub fn verify_rpki(&mut self) -> Self { Self }
}
"#,
        ),
        (
            "explicit self: &Self receiver",
            r#"
pub struct Route;
impl Route {
    pub fn verify_rpki(self: &Self) -> Self { Self }
}
"#,
        ),
        (
            "free function without self receiver",
            r#"
pub fn verify_rpki() {}
"#,
        ),
    ]);
}
