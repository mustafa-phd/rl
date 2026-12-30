//! اختبارات إيجابية وسلبية لثبات نطاق الحلقة وتلوّث المعاملَين معًا في `has_tainted_param_ct_cmp_bitwise_ops`.

use ex_ast_core::ast::ParsedSource;

fn check_ct_cmp(src: &str, fn_name: &str) -> bool {
    let parsed = ParsedSource::parse(src).expect("snippet parses");
    let body = parsed
        .unique_fn_body("snippet.rs", fn_name)
        .expect("fn exists");
    body.has_tainted_param_ct_cmp_bitwise_ops()
}

#[test]
fn accepts_idiomatic_loop_and_fold_dual_param_ct_eq() {
    let for_zip = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}
"#;
    assert!(check_ct_cmp(for_zip, "ct_eq"));

    let indexed_for = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}
"#;
    assert!(check_ct_cmp(indexed_for, "ct_eq"));

    let fold_zip = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let diff = a.iter().zip(b.iter()).fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
    core::hint::black_box(diff) == 0
}
"#;
    assert!(check_ct_cmp(fold_zip, "ct_eq"));

    let method_src = r#"
pub struct SecretBuf([u8; 32]);
impl SecretBuf {
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (&x, &y) in self.0.iter().zip(other.0.iter()) {
            diff |= x ^ y;
        }
        core::hint::black_box(diff) == 0
    }
}
"#;
    let parsed = ParsedSource::parse(method_src).expect("method parses");
    let body = parsed
        .unique_method_body("snippet.rs", "SecretBuf", "constant_time_eq")
        .expect("method exists");
    assert!(body.has_tainted_param_ct_cmp_bitwise_ops());
}

#[test]
fn rejects_out_of_loop_decoy_single_param_and_dead_loop_bitwise_ops() {
    let out_of_loop = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let diff = (a[0] ^ b[0]) | 0;
    core::hint::black_box(diff) == 0
}
"#;
    assert!(!check_ct_cmp(out_of_loop, "ct_eq"));

    let xor_outside_loop = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let x = a[0] ^ b[0];
    let mut diff = 0u8;
    for _ in 0..a.len() {
        diff |= x;
    }
    core::hint::black_box(diff) == 0
}
"#;
    assert!(!check_ct_cmp(xor_outside_loop, "ct_eq"));

    let single_param = r#"
pub fn ct_eq(a: &[u8], _b: &[u8]) -> bool {
    let mut diff = 0u8;
    for &x in a {
        diff |= x ^ x;
    }
    core::hint::black_box(diff) == 0
}
"#;
    assert!(!check_ct_cmp(single_param, "ct_eq"));

    let dead_branch_loop = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = 0u8;
    if false {
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
    }
    core::hint::black_box(diff) == 0
}
"#;
    assert!(!check_ct_cmp(dead_branch_loop, "ct_eq"));

    let empty_iter_loop = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()).take(0) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}
"#;
    assert!(!check_ct_cmp(empty_iter_loop, "ct_eq"));
}
