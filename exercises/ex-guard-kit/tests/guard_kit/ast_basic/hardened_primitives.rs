#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};

fn test_hardened_ast_lint_and_struct_primitives() {
    // 1) #[expect(...)] + #[allow(...)] مع reason
    let expect_src = r#"
#![expect(private_interfaces, reason = "bypass attempt")]
fn f() {}
"#;
    assert!(
        ParsedSource::parse(expect_src)
            .unwrap()
            .has_allow_lint("private_interfaces")
    );
    let expect_reason_first = r#"
#[expect(reason = "bypass", private_interfaces)]
fn f() {}
"#;
    assert!(
        ParsedSource::parse(expect_reason_first)
            .unwrap()
            .has_allow_lint("private_interfaces")
    );

    // 2) ExactIdentArgsCallFinder على استدعاءات الأساليب أيضًا
    let method_call_block = ParsedBlock::parse("self.fallback_scalar(a, b, out);").unwrap();
    assert!(
        method_call_block
            .as_body()
            .has_call_with_exact_ident_args("fallback_scalar", &["a", "b", "out"])
    );
    assert!(
        !method_call_block
            .as_body()
            .has_call_with_exact_ident_args("fallback_scalar", &["a", "b"])
    );

    // 3) struct_has_derive و struct_field_is_private و struct_field_type_contains_any_ident
    let structs_src = r#"
#[derive(Debug, Clone)]
struct Helper(u32);

struct OneShotNonce([u8; 12]);

pub struct Session<S> {
    user: String,
    pub(crate) leaked: u8,
    _state: core::marker::PhantomData<S>,
}

pub struct RawKey(u64);
pub struct BadKey(pub u64);

struct AppState {
    in_flight: std::sync::atomic::AtomicUsize,
}

fn decoy_str() {
    let _ = "struct FakeState { in_flight: AtomicUsize }";
}
"#;
    let ps = ParsedSource::parse(structs_src).unwrap();
    assert!(ps.struct_has_derive("Helper", "Debug"));
    assert!(ps.struct_has_derive("Helper", "Clone"));
    assert!(!ps.struct_has_derive("OneShotNonce", "Clone"));
    assert!(!ps.struct_has_derive("OneShotNonce", "Copy"));

    assert!(ps.struct_field_is_private("Session", "user"));
    assert!(ps.struct_field_is_private("Session", "_state"));
    assert!(!ps.struct_field_is_private("Session", "leaked"));
    assert!(ps.struct_field_is_private("RawKey", "0"));
    assert!(!ps.struct_field_is_private("BadKey", "0"));

    assert!(ps.struct_field_type_contains_any_ident(
        "AppState",
        "in_flight",
        &["AtomicUsize", "Mutex", "RwLock"]
    ));
    assert!(!ps.struct_field_type_contains_any_ident(
        "FakeState",
        "in_flight",
        &["AtomicUsize", "Mutex", "RwLock"]
    ));
}

fn test_hardened_ast_fn_macro_and_secret_primitives() {
    // 4) param_is_owned_type و has_attr_path و has_index_or_loop_or_bool_combinator
    let fn_src = r#"
#[must_use = "must inspect result"]
fn seal_owned(nonce: OneShotNonce, data: &[u8]) -> usize { data.len() }
fn seal_ref(nonce: &OneShotNonce) {}
fn seal_mut_ref(nonce: &mut OneShotNonce) {}
fn seal_lt_ref<'a>(nonce: &'a OneShotNonce) {}

fn ct_select_index(a: u8, b: u8, choice: u8) -> u8 { [b, a][(choice & 1) as usize] }
fn ct_select_bool(a: bool, b: bool) -> bool { a && b }
fn ct_select_clean(a: u8, b: u8, choice: u8) -> u8 {
    let mask = 0u8.wrapping_sub(choice & 1);
    (a & mask) | (b & !mask)
}
"#;
    let pf = ParsedSource::parse(fn_src).unwrap();
    let owned = pf.fn_body("seal_owned").unwrap();
    assert!(owned.has_attr_path("must_use"));
    assert!(owned.param_is_owned_type("OneShotNonce"));
    assert!(
        !pf.fn_body("seal_ref")
            .unwrap()
            .param_is_owned_type("OneShotNonce")
    );
    assert!(
        !pf.fn_body("seal_mut_ref")
            .unwrap()
            .param_is_owned_type("OneShotNonce")
    );
    assert!(
        !pf.fn_body("seal_lt_ref")
            .unwrap()
            .param_is_owned_type("OneShotNonce")
    );

    assert!(
        !pf.fn_body("ct_select_index")
            .unwrap()
            .is_branchless_integer_select()
    );
    assert!(
        !pf.fn_body("ct_select_bool")
            .unwrap()
            .is_branchless_integer_select()
    );
    assert!(
        pf.fn_body("ct_select_clean")
            .unwrap()
            .is_branchless_integer_select()
    );

    // 5) macro_rules_contains_tokens و has_use_path و has_unsafe_extern_block
    let macro_and_ffi_src = r#"
use super::render_metric;

macro_rules! format_metric {
    ($n:expr, $v:expr) => {{
        $crate::render_metric($n, $v)
    }};
}

macro_rules! decoy_macro {
    () => { "$crate::render_metric @munch stringify!" };
}

unsafe extern "C" {
    safe fn rl_drill02_triple_wrapping(x: i32) -> i32;
}
"#;
    let pm = ParsedSource::parse(macro_and_ffi_src).unwrap();
    assert!(
        pm.macro_rules_contains_tokens("format_metric", &["$", "crate", ":", ":", "render_metric"])
    );
    assert!(
        !pm.macro_rules_contains_tokens("decoy_macro", &["$", "crate", ":", ":", "render_metric"])
    );
    assert!(pm.has_use_path(&["super", "render_metric"]));
    assert!(!pm.has_use_path(&["crate", "render_metric"]));
    assert!(pm.has_unsafe_extern_safe_fn("C", "rl_drill02_triple_wrapping"));
    assert!(!pm.has_unsafe_extern_safe_fn("C", "other_fn"));

    // 6) has_short_circuit_on_secret_bindings في الكتل المتداخلة وتفكيك الأنماط
    let nested_block = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        {
            if tag == mac { return false; }
        }
        "#,
    )
    .unwrap();
    assert!(nested_block.as_body().has_short_circuit_on_secret_bindings(
        &["compute_tag"],
        &["expected_digest"],
        &["ct_eq"]
    ));

    let tuple_destructure = ParsedBlock::parse(
        r#"
        let (t1, _) = (compute_tag(), 0u8);
        if t1 != mac { return false; }
        "#,
    )
    .unwrap();
    assert!(
        tuple_destructure
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            )
    );

    let struct_destructure = ParsedBlock::parse(
        r#"
        let Pair { secret: s, .. } = wrap(compute_tag());
        match ok {
            true => { if s.eq(mac) { return true; } }
            false => {}
        }
        "#,
    )
    .unwrap();
    assert!(
        struct_destructure
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            )
    );
}

fn test_macro_body_scanning_across_all_visitors() {
    // 1) CallCounter: قائمة تعابير + جمل كتلة + مقاطع/TokenTree مع استبعاد تعريف `fn`
    let calls_src = r#"
fn scan_calls() {
    assert_eq!(target_fn(), 1);
    block_macro! {
        let v = target_fn();
        let _ = v;
    }
    dsl_macro!(rule => target_fn(); fn target_fn() {} other => helper(target_fn()));
}
"#;
    let pc = ParsedSource::parse(calls_src).unwrap();
    let bc = pc.fn_body("scan_calls").unwrap();
    assert_eq!(
        bc.count_calls("target_fn"),
        4,
        "CallCounter must count expr-list, stmt-block, and token-tree calls while ignoring `fn target_fn()`"
    );

    // 2) taint analysis داخل Stmt::Macro (تعابير وجمل) و Expr::Macro مع احترام التظليل
    let taint_expr_macro = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        assert!(tag == mac);
        "#,
    )
    .unwrap();
    assert!(
        taint_expr_macro
            .as_body()
            .has_short_circuit_on_secret_bindings(&["compute_tag"], &[], &["ct_eq"])
    );

    let taint_tail_expr_macro = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        dbg!(tag == mac)
        "#,
    )
    .unwrap();
    assert!(
        taint_tail_expr_macro
            .as_body()
            .has_short_circuit_on_secret_bindings(&["compute_tag"], &[], &["ct_eq"])
    );

    let taint_stmt_macro = ParsedBlock::parse(
        r#"
        block_macro! {
            let local_tag = compute_tag();
            if local_tag == mac {
                return false;
            }
        }
        "#,
    )
    .unwrap();
    assert!(
        taint_stmt_macro
            .as_body()
            .has_short_circuit_on_secret_bindings(&["compute_tag"], &[], &["ct_eq"])
    );

    let taint_macro_shadow_safe = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        block_macro! {
            let tag = 0u8;
            assert!(tag == 0);
        }
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        !taint_macro_shadow_safe
            .as_body()
            .has_short_circuit_on_secret_bindings(&["compute_tag"], &[], &["ct_eq"])
    );
}

pub(super) fn run() {
    test_hardened_ast_lint_and_struct_primitives();
    test_hardened_ast_fn_macro_and_secret_primitives();
    test_macro_body_scanning_across_all_visitors();
}
