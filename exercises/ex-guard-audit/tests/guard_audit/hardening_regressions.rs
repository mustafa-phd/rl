use ex_guard_audit::{
    CrateTypestateContext, ParsedSource, TypestateAuditKind, audit_app_state_and_order_by,
    audit_blocking_in_async, audit_constant_time_helpers, audit_primitive_policy_enums,
    audit_prod_panics, audit_ttl_store_hygiene, audit_typestate,
};

fn test_typestate_pass2_and_where_self_only() {
    // Pass 2: subtrait inherits sealed status from sealed supertrait in same file
    let transitive_sealed = r#"
pub mod machine {
    use core::marker::PhantomData;
    mod sealed {
        pub trait Sealed {}
        impl Sealed for super::Open {}
    }
    pub trait BaseState: sealed::Sealed {}
    pub trait SubState: BaseState {}
    pub struct Open;
    impl BaseState for Open {}
    impl SubState for Open {}
    pub struct Conn<S: SubState> {
        _s: PhantomData<fn() -> S>,
    }
}
"#;
    let parsed = ParsedSource::parse(transitive_sealed).unwrap();
    let findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed).with_typestate_options(true, false),
    );
    assert!(
        findings.is_empty(),
        "transitive sealed supertrait must pass typestate audit, got: {findings:?}"
    );

    // Cross-file CrateTypestateContext propagation
    let sibling_a = ParsedSource::parse(
        r#"
mod sealed { pub trait Sealed {} }
pub trait BaseState: sealed::Sealed {}
pub trait SubState: BaseState {}
"#,
    )
    .unwrap();
    let sibling_b = ParsedSource::parse(
        r#"
pub mod conn {
    use core::marker::PhantomData;
    use super::SubState;
    pub struct Conn<S: SubState> {
        _s: PhantomData<fn() -> S>,
    }
}
"#,
    )
    .unwrap();
    let ctx = CrateTypestateContext::from_parsed_files([&sibling_a, &sibling_b]);
    let cross_findings = audit_typestate(&{
        let mut _c =
            ex_guard_audit::AuditContext::new(&sibling_b).with_typestate_options(true, false);
        if let Some(_t) = Some(&ctx) {
            _c = _c.with_typestate_ctx(_t);
        }
        _c
    });
    assert!(
        cross_findings.is_empty(),
        "cross-file transitive sealed trait must pass, got: {cross_findings:?}"
    );

    // Non-Self where predicate must NOT seal a trait
    let bad_where = r#"
pub mod machine {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait FakeSealed<T> where T: sealed::Sealed {}
    pub struct Conn<S: FakeSealed<u8>> {
        _s: PhantomData<fn() -> S>,
    }
}
"#;
    let parsed_bad = ParsedSource::parse(bad_where).unwrap();
    let bad_findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed_bad).with_typestate_options(true, false),
    );
    assert!(
        bad_findings
            .iter()
            .any(|f| f.kind == TypestateAuditKind::UnsealedStateBound),
        "non-Self where predicate must not be treated as sealed, got: {bad_findings:?}"
    );

    // Self where predicate MUST seal a trait
    let good_where = r#"
pub mod machine {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait GoodSealed where Self: sealed::Sealed {}
    pub struct Conn<S: GoodSealed> {
        _s: PhantomData<fn() -> S>,
    }
}
"#;
    let parsed_good = ParsedSource::parse(good_where).unwrap();
    let good_findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed_good).with_typestate_options(true, false),
    );
    assert!(
        good_findings.is_empty(),
        "where Self: sealed::Sealed must be treated as sealed, got: {good_findings:?}"
    );
}

fn test_spawn_blocking_eager_arg_and_shadowing() {
    // Eagerly evaluated blocking argument to spawn_blocking must be flagged
    let eager_arg = r#"
pub async fn handler() {
    let _ = tokio::task::spawn_blocking(std::fs::read_to_string("/etc/hosts")).await;
}
"#;
    let parsed_eager = ParsedSource::parse(eager_arg).unwrap();
    let findings_eager = audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(&parsed_eager).with_skip_cfg_test(true),
    );
    assert!(
        !findings_eager.is_empty(),
        "blocking call in eager argument to spawn_blocking must be flagged"
    );

    // Shadowed local spawn_blocking must NOT exempt blocking inside its closure
    let shadowed_sb = r#"
fn spawn_blocking<F: FnOnce()>(f: F) { f(); }
pub async fn handler() {
    spawn_blocking(|| {
        let _ = std::fs::read_to_string("/etc/hosts");
    });
}
"#;
    let parsed_shadowed = ParsedSource::parse(shadowed_sb).unwrap();
    let findings_shadowed = audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(&parsed_shadowed).with_skip_cfg_test(true),
    );
    assert!(
        !findings_shadowed.is_empty(),
        "shadowed local spawn_blocking must not exempt blocking calls"
    );

    // Legitimate tokio::task::spawn_blocking(|| ...) MUST pass
    let valid_sb = r#"
pub async fn handler() {
    let _ = tokio::task::spawn_blocking(|| {
        let _ = std::fs::read_to_string("/etc/hosts");
    }).await;
}
"#;
    let parsed_valid = ParsedSource::parse(valid_sb).unwrap();
    let findings_valid = audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(&parsed_valid).with_skip_cfg_test(true),
    );
    assert!(
        findings_valid.is_empty(),
        "legitimate tokio::task::spawn_blocking closure must pass, got: {findings_valid:?}"
    );
}

fn test_ct_helpers_pure_stub_exemption() {
    let pure_stub = r#"
pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool {
    todo!()
}
"#;
    let parsed_stub = ParsedSource::parse(pure_stub).unwrap();
    assert!(
        audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed_stub)).is_empty(),
        "pure todo!() stub ct_eq must be exempted"
    );

    let disguised_non_stub = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a == b {
        return true;
    }
    todo!()
}
"#;
    let parsed_non_stub = ParsedSource::parse(disguised_non_stub).unwrap();
    let findings =
        audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed_non_stub));
    assert!(
        !findings.is_empty(),
        "non-stub ct_eq with trailing todo!() must NOT be exempted as a stub"
    );
}

fn test_extra_guards_tuple_asserts_local_items_and_aliases() {
    // 1) Tuple struct in audit_ttl_store_hygiene
    let tuple_ttl = r#"
use crate::ttl_store::keyed::KeyBlinder;
pub struct TupleStore(pub KeyBlinder);
"#;
    let parsed_ttl = ParsedSource::parse(tuple_ttl).unwrap();
    let ttl_findings = audit_ttl_store_hygiene(
        &ex_guard_audit::AuditContext::new(&parsed_ttl).with_skip_cfg_test(true),
    );
    assert!(
        ttl_findings
            .iter()
            .any(|f| f.kind == "ttl_key_blinder_missing_zeroize_on_drop"),
        "tuple struct holding KeyBlinder without ZeroizeOnDrop must be flagged"
    );
    assert!(
        ttl_findings.iter().any(|f| f.kind == "ttl_store_pub_field"),
        "tuple struct with pub KeyBlinder field must be flagged"
    );

    // 2) assert! and assert_ne! in audit_prod_panics + local impl/mod in walk_block_nodes
    let panics_src = r#"
pub fn check(a: i32, b: i32) {
    assert!(a > 0);
    assert_ne!(a, b);
    struct Local;
    impl Local {
        fn hidden(x: Option<i32>) -> i32 {
            x.unwrap()
        }
    }
    mod nested {
        pub fn inner(x: Option<i32>) -> i32 {
            x.expect("boom")
        }
    }
}
"#;
    let parsed_panics = ParsedSource::parse(panics_src).unwrap();
    let panic_findings = audit_prod_panics(
        &ex_guard_audit::AuditContext::new(&parsed_panics).with_skip_cfg_test(true),
    );
    assert!(
        panic_findings.iter().any(|f| f.item_name == "assert!"),
        "assert! must be flagged in audit_prod_panics"
    );
    assert!(
        panic_findings.iter().any(|f| f.item_name == "assert_ne!"),
        "assert_ne! must be flagged in audit_prod_panics"
    );
    assert!(
        panic_findings.iter().any(|f| f.kind == "prod_unwrap"),
        "unwrap inside local impl inside fn must be flagged"
    );
    assert!(
        panic_findings.iter().any(|f| f.kind == "prod_expect"),
        "expect inside local mod inside fn must be flagged"
    );

    // 3) Macro token trees in walk_block_nodes (ORDER BY format! inside macro)
    let macro_order_by = r#"
pub fn query(col: &str) {
    tracing::info!("{}", format!("SELECT * FROM t ORDER BY {}", col));
}
"#;
    let parsed_macro = ParsedSource::parse(macro_order_by).unwrap();
    let ob_findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed_macro).with_skip_cfg_test(true),
    );
    assert!(
        ob_findings
            .iter()
            .any(|f| f.kind == "order_by_format_interpolation"),
        "format!(ORDER BY ...) nested inside macro token tree must be flagged"
    );

    // 4) Aliased derive in audit_primitive_policy_enums
    let aliased_policy = r#"
use serde::Deserialize as SerdeDe;
#[non_exhaustive]
#[derive(SerdeDe)]
pub enum TokenPolicy {
    Strict,
}
"#;
    let parsed_policy = ParsedSource::parse(aliased_policy).unwrap();
    let policy_findings =
        audit_primitive_policy_enums(&ex_guard_audit::AuditContext::new(&parsed_policy));
    assert!(
        policy_findings
            .iter()
            .any(|f| f.kind == "policy_enum_derives_deserialize"),
        "aliased serde::Deserialize derive on policy enum must be flagged"
    );
}

fn test_ct_helpers_reachability_and_black_box_shadowing() {
    // Dead branch with black_box must NOT satisfy ct_helpers
    let dead_bb = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    if false {
        let _ = core::hint::black_box(diff);
    }
    diff == 0
}
"#;
    let parsed_dead = ParsedSource::parse(dead_bb).unwrap();
    let findings_dead =
        audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed_dead));
    assert!(
        findings_dead.iter().any(|f| f.kind == "ct_eq_unhardened"),
        "dead-branch black_box must not satisfy ct_helpers, got: {findings_dead:?}"
    );

    // Shadowed local black_box must NOT satisfy ct_helpers
    let shadowed_bb = r#"
fn black_box<T>(x: T) -> T { x }
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}
"#;
    let parsed_shadow = ParsedSource::parse(shadowed_bb).unwrap();
    let findings_shadow =
        audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed_shadow));
    assert!(
        findings_shadow.iter().any(|f| f.kind == "ct_eq_unhardened"),
        "shadowed local black_box must not satisfy ct_helpers, got: {findings_shadow:?}"
    );
}

pub fn run() {
    test_typestate_pass2_and_where_self_only();
    test_spawn_blocking_eager_arg_and_shadowing();
    test_ct_helpers_pure_stub_exemption();
    test_extra_guards_tuple_asserts_local_items_and_aliases();
    test_ct_helpers_reachability_and_black_box_shadowing();
}
