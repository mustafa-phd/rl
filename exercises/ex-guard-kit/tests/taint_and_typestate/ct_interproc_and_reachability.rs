//! اختبارات تحصين الخروج المبكر بين الدوال وقابلية الوصول وتدفق المعاملَين في قواعد الثبات الزمني.

use ex_guard_kit::DrillContract;

#[test]
fn ct_eq_fn_and_method_reject_local_helper_early_exit_and_decoys() {
    let fn_contract = DrillContract::new("src/lib.rs").require_ct_eq_fn("ct_eq");

    let valid_ct_eq = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}
"#;
    assert!(fn_contract.verify(valid_ct_eq).is_ok());

    let helper_early_exit = r#"
fn leaky_scan(a: &[u8], b: &[u8]) -> u8 {
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
        if acc != 0 { break; }
    }
    acc
}
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let _ = leaky_scan(a, b);
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}
"#;
    assert!(fn_contract.verify(helper_early_exit).is_err());

    let out_of_loop_decoy = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let diff = (a[0] ^ b[0]) | 0;
    core::hint::black_box(diff) == 0
}
"#;
    assert!(fn_contract.verify(out_of_loop_decoy).is_err());

    let single_param_loop = r#"
pub fn ct_eq(a: &[u8], _b: &[u8]) -> bool {
    let mut diff = 0u8;
    for &x in a {
        diff |= x ^ x;
    }
    core::hint::black_box(diff) == 0
}
"#;
    assert!(fn_contract.verify(single_param_loop).is_err());

    let method_contract = DrillContract::new("src/lib.rs").require_ct_eq_method(
        "SecretBuf",
        "constant_time_eq",
        "ct_eq",
    );

    let method_helper_early_exit = r#"
fn helper_break(a: &[u8], b: &[u8]) -> bool {
    for (&x, &y) in a.iter().zip(b.iter()) {
        if (x ^ y) != 0 { return false; }
    }
    true
}
pub struct SecretBuf([u8; 32]);
impl SecretBuf {
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        let _ = helper_break(&self.0, &other.0);
        ct_eq(&self.0, &other.0)
    }
}
"#;
    assert!(method_contract.verify(method_helper_early_exit).is_err());

    let method_dead_delegate = r#"
pub struct SecretBuf([u8; 32]);
impl SecretBuf {
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        if false {
            let _ = ct_eq(&self.0, &other.0);
        }
        true
    }
}
"#;
    assert!(method_contract.verify(method_dead_delegate).is_err());
}

#[test]
fn pkce_and_gateway_ct_rules_require_reachable_calls_and_dual_param_flow() {
    let pkce_contract = DrillContract::new("src/tokens.rs")
        .require_pkce_ct_fn("ct_verify_pkce_s256_digest", &["ct_eq", "constant_time_eq"]);

    let valid_delegate = r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    ct_eq(a, b)
}
"#;
    assert!(pkce_contract.verify(valid_delegate).is_ok());

    let valid_inline = r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}
"#;
    assert!(pkce_contract.verify(valid_inline).is_ok());

    let pkce_helper_early_exit = r#"
fn early(a: &[u8], b: &[u8]) -> bool {
    for (&x, &y) in a.iter().zip(b.iter()) {
        if (x ^ y) != 0 { break; }
    }
    true
}
pub fn ct_verify_pkce_s256_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let _ = early(a, b);
    ct_eq(a, b)
}
"#;
    assert!(pkce_contract.verify(pkce_helper_early_exit).is_err());

    let pkce_dead_delegate = r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    if false {
        let _ = ct_eq(a, b);
    }
    true
}
"#;
    assert!(pkce_contract.verify(pkce_dead_delegate).is_err());

    let pkce_single_param_delegate = r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8; 32], _b: &[u8; 32]) -> bool {
    ct_eq(a, a)
}
"#;
    assert!(pkce_contract.verify(pkce_single_param_delegate).is_err());

    let gateway_contract = DrillContract::new("src/milestone.rs").require_gateway_ct_flows(
        "verify_gateway_packet",
        "compute_educational_gateway_tag",
        "expected_pkce_digest",
    );

    let gateway_dead_pkce = r#"
pub fn verify_gateway_packet(req: &Req) -> bool {
    let tag = compute_educational_gateway_tag(req.body);
    if false {
        let _ = ct_verify_pkce_s256_digest(&req.got_pkce, &req.expected_pkce_digest);
    }
    ct_eq(&tag, &req.tag)
}
"#;
    assert!(gateway_contract.verify(gateway_dead_pkce).is_err());

    let gateway_dead_ct_eq = r#"
pub fn verify_gateway_packet(req: &Req) -> bool {
    let tag = compute_educational_gateway_tag(req.body);
    if false {
        let _ = ct_eq(&tag, &req.tag);
    }
    ct_verify_pkce_s256_digest(&req.got_pkce, &req.expected_pkce_digest)
}
"#;
    assert!(gateway_contract.verify(gateway_dead_ct_eq).is_err());
}
