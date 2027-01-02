use ex_guard_kit::{
    DrillContract, ParsedSource, SealedTypestateWitnessSpec,
    check_safety_comments_for_unsafe_blocks,
};

pub fn run() {
    test_secret_arg_flow_prunes_dead_branches_and_unpolled_async();
    test_negative_taint_remains_conservative();
    test_dead_option_and_result_combinators();
    test_safety_comments_for_cfg_attr_unsafe();
    test_fn_body_mut_ref_to_lifetime_ref_param();
    test_pat_binds_ident_subpat();
    sealed_typestate_with_witness_accepts_valid_and_rejects_clone_bypass();
    forbid_calls_and_private_encapsulated_struct_enforce_invariants();
    forbid_call_and_panic_free_preset_reject_bypasses_and_allow_benign_locals();
}

fn test_secret_arg_flow_prunes_dead_branches_and_unpolled_async() {
    // `if false` dead branch must not satisfy positive secret-arg flow
    let dead_if = ParsedSource::parse(
        r#"
        fn verify(a: &[u8], b: &[u8]) -> bool {
            if false {
                let _ = ct_eq(a, b);
            }
            true
        }
        "#,
    )
    .expect("parse dead_if");
    let body = dead_if.fn_body("verify").expect("fn verify");
    assert!(
        !body.has_call_with_tainted_arg(&["ct_eq"], &["a"], &[], &[]),
        "SecretArgFlowAnalyzer must prune `if false` dead branch"
    );

    // `while false` dead loop must not satisfy positive secret-arg flow
    let dead_while = ParsedSource::parse(
        r#"
        fn verify(a: &[u8], b: &[u8]) -> bool {
            while false {
                let _ = ct_eq(a, b);
            }
            true
        }
        "#,
    )
    .expect("parse dead_while");
    let body = dead_while.fn_body("verify").expect("fn verify");
    assert!(
        !body.has_call_with_tainted_arg(&["ct_eq"], &["a"], &[], &[]),
        "SecretArgFlowAnalyzer must prune `while false` dead loop"
    );

    // Unpolled `async { ... }` must not satisfy positive secret-arg flow
    let unpolled_async = ParsedSource::parse(
        r#"
        fn verify(a: &[u8], b: &[u8]) -> bool {
            let _fut = async {
                let _ = ct_eq(a, b);
            };
            true
        }
        "#,
    )
    .expect("parse unpolled_async");
    let body = unpolled_async.fn_body("verify").expect("fn verify");
    assert!(
        !body.has_call_with_tainted_arg(&["ct_eq"], &["a"], &[], &[]),
        "SecretArgFlowAnalyzer must skip unpolled `async {{ ... }}` block"
    );

    // Polled `(async { ... }).await` MUST still satisfy positive secret-arg flow
    let polled_async = ParsedSource::parse(
        r#"
        async fn verify(a: &[u8], b: &[u8]) -> bool {
            (async { ct_eq(a, b) }).await
        }
        "#,
    )
    .expect("parse polled_async");
    let body = polled_async.fn_body("verify").expect("fn verify");
    assert!(
        body.has_call_with_tainted_arg(&["ct_eq"], &["a"], &[], &[]),
        "SecretArgFlowAnalyzer must still walk polled `(async {{ ... }}).await`"
    );

    // `if true` live branch MUST still satisfy positive secret-arg flow, while else is pruned
    let live_if = ParsedSource::parse(
        r#"
        fn verify(a: &[u8], b: &[u8]) -> bool {
            if true {
                ct_eq(a, b)
            } else {
                false
            }
        }
        fn dead_else(a: &[u8], b: &[u8]) -> bool {
            if true {
                false
            } else {
                ct_eq(a, b)
            }
        }
        "#,
    )
    .expect("parse live_if");
    assert!(
        live_if
            .fn_body("verify")
            .unwrap()
            .has_call_with_tainted_arg(&["ct_eq"], &["a"], &[], &[]),
        "SecretArgFlowAnalyzer must walk live `if true` then-branch"
    );
    assert!(
        !live_if
            .fn_body("dead_else")
            .unwrap()
            .has_call_with_tainted_arg(&["ct_eq"], &["a"], &[], &[]),
        "SecretArgFlowAnalyzer must prune dead `if true {{ ... }} else {{ ... }}` else-branch"
    );
}

fn test_negative_taint_remains_conservative() {
    // TaintAnalyzer (negative short-circuit detector) must remain conservative on `if false` & `async`
    let src = ParsedSource::parse(
        r#"
        fn leak_in_if_false(secret: &[u8], other: &[u8]) -> bool {
            if false {
                return secret == other;
            }
            false
        }
        fn leak_in_async(secret: &[u8], other: &[u8]) -> bool {
            let _ = async { secret == other };
            false
        }
        fn non_volatile_in_if_false(buf: &mut [u8]) {
            if false {
                buf.fill(0);
            }
        }
        "#,
    )
    .expect("parse conservative cases");

    assert!(
        src.fn_body("leak_in_if_false")
            .unwrap()
            .has_short_circuit_on_tainted_bindings(&["secret"], &[], &[], &[]),
        "TaintAnalyzer must stay conservative and flag short-circuit even inside `if false`"
    );
    assert!(
        src.fn_body("leak_in_async")
            .unwrap()
            .has_short_circuit_on_tainted_bindings(&["secret"], &[], &[], &[]),
        "TaintAnalyzer must stay conservative and flag short-circuit even inside `async`"
    );
    assert!(
        src.fn_body("non_volatile_in_if_false")
            .unwrap()
            .has_non_volatile_write_to_buf("buf"),
        "NonVolatileWritePolicy must stay conservative and flag `.fill(0)` inside `if false`"
    );
}

fn test_dead_option_and_result_combinators() {
    let src = ParsedSource::parse(
        r#"
        fn dead_ok_or_else(a: &[u8], b: &[u8]) {
            let _ = Some(1).ok_or_else(|| ct_eq(a, b));
        }
        fn dead_get_or_insert_with(a: &[u8], b: &[u8]) {
            let mut opt = Some(1);
            let _ = Some(1).get_or_insert_with(|| ct_eq(a, b));
            let _ = opt;
        }
        fn dead_map_or_else_some_arg0(a: &[u8], b: &[u8]) {
            let _ = Some(1).map_or_else(|| { let _ = ct_eq(a, b); 0 }, |x| x);
        }
        fn live_map_or_else_some_arg1(a: &[u8], b: &[u8]) {
            let _ = Some(1).map_or_else(|| 0, |_| { let _ = ct_eq(a, b); 1 });
        }
        fn dead_map_or_else_none_arg1(a: &[u8], b: &[u8]) {
            let _ = None::<i32>.map_or_else(|| 0, |_| { let _ = ct_eq(a, b); 1 });
        }
        fn live_map_or_else_none_arg0(a: &[u8], b: &[u8]) {
            let _ = None::<i32>.map_or_else(|| { let _ = ct_eq(a, b); 0 }, |x| x);
        }
        fn dead_map_or_else_ok_arg0(a: &[u8], b: &[u8]) {
            let _ = Ok::<i32, i32>(1).map_or_else(|_| { let _ = ct_eq(a, b); 0 }, |x| x);
        }
        fn dead_map_or_else_err_arg1(a: &[u8], b: &[u8]) {
            let _ = Err::<i32, i32>(1).map_or_else(|_| 0, |_| { let _ = ct_eq(a, b); 1 });
        }
        fn dead_none_and_then(a: &[u8], b: &[u8]) {
            let _ = None::<i32>.and_then(|_| { let _ = ct_eq(a, b); Some(1) });
        }
        "#,
    )
    .expect("parse combinator cases");

    assert!(
        !src.fn_body("dead_ok_or_else")
            .unwrap()
            .contains_reachable_call("ct_eq"),
        "Some(_).ok_or_else(|| ct_eq(..)) must be statically dead"
    );
    assert!(
        !src.fn_body("dead_ok_or_else")
            .unwrap()
            .has_call_with_tainted_arg(&["ct_eq"], &["a"], &[], &[]),
        "SecretArgFlowAnalyzer must reject Some(_).ok_or_else(|| ct_eq(..))"
    );
    assert!(
        !src.fn_body("dead_get_or_insert_with")
            .unwrap()
            .contains_reachable_call("ct_eq"),
        "Some(_).get_or_insert_with(|| ct_eq(..)) must be statically dead"
    );
    assert!(
        !src.fn_body("dead_map_or_else_some_arg0")
            .unwrap()
            .contains_reachable_call("ct_eq"),
        "Some(_).map_or_else(dead_default, live_f) arg 0 must be dead"
    );
    assert!(
        src.fn_body("live_map_or_else_some_arg1")
            .unwrap()
            .contains_reachable_call("ct_eq"),
        "Some(_).map_or_else(dead_default, live_f) arg 1 must be live"
    );
    assert!(
        !src.fn_body("dead_map_or_else_none_arg1")
            .unwrap()
            .contains_reachable_call("ct_eq"),
        "None.map_or_else(live_default, dead_f) arg 1 must be dead"
    );
    assert!(
        src.fn_body("live_map_or_else_none_arg0")
            .unwrap()
            .contains_reachable_call("ct_eq"),
        "None.map_or_else(live_default, dead_f) arg 0 must be live"
    );
    assert!(
        !src.fn_body("dead_map_or_else_ok_arg0")
            .unwrap()
            .contains_reachable_call("ct_eq"),
        "Ok(_).map_or_else(dead_default, live_f) arg 0 must be dead"
    );
    assert!(
        !src.fn_body("dead_map_or_else_err_arg1")
            .unwrap()
            .contains_reachable_call("ct_eq"),
        "Err(_).map_or_else(live_default, dead_f) arg 1 must be dead"
    );
    assert!(
        !src.fn_body("dead_none_and_then")
            .unwrap()
            .has_call_with_tainted_arg(&["ct_eq"], &["a"], &[], &[]),
        "SecretArgFlowAnalyzer must reject None.and_then(|| ct_eq(..))"
    );
}

fn test_safety_comments_for_cfg_attr_unsafe() {
    let missing = r#"
        #[cfg_attr(all(), unsafe(no_mangle))]
        pub extern "C" fn exported_sym() -> i32 { 0 }
    "#;
    assert!(
        check_safety_comments_for_unsafe_blocks(missing).is_err(),
        "#[cfg_attr(all(), unsafe(no_mangle))] without SAFETY comment must be rejected"
    );

    let nested_missing = r#"
        #[cfg_attr(feature = "ffi", cfg_attr(all(), unsafe(export_name = "my_sym")))]
        pub extern "C" fn exported_sym() -> i32 { 0 }
    "#;
    assert!(
        check_safety_comments_for_unsafe_blocks(nested_missing).is_err(),
        "nested cfg_attr wrapping unsafe(...) without SAFETY comment must be rejected"
    );

    let documented = r#"
        // SAFETY: unique C ABI symbol name.
        #[cfg_attr(all(), unsafe(no_mangle))]
        pub extern "C" fn exported_sym() -> i32 { 0 }
    "#;
    assert!(
        check_safety_comments_for_unsafe_blocks(documented).is_ok(),
        "#[cfg_attr(all(), unsafe(no_mangle))] with SAFETY comment must be accepted"
    );

    let disabled = r#"
        #[cfg_attr(any(), unsafe(no_mangle))]
        pub extern "C" fn not_exported() -> i32 { 0 }
    "#;
    assert!(
        check_safety_comments_for_unsafe_blocks(disabled).is_ok(),
        "statically disabled #[cfg_attr(any(), unsafe(no_mangle))] must not require SAFETY comment"
    );
}

fn test_fn_body_mut_ref_to_lifetime_ref_param() {
    let src = ParsedSource::parse(
        r#"
        pub fn ok_elided<'a>(_slot: &mut &'a str) {}
        pub fn ok_explicit<'a, 'b>(_slot: &'b mut &'a str) {}
        pub fn bad_missing_inner(_slot: &mut &str) {}
        pub fn bad_static_inner(_slot: &mut &'static str) {}
        pub fn bad_shared_outer<'a, 'b>(_slot: &'b &'a str) {}
        "#,
    )
    .expect("parse param cases");

    assert!(
        src.fn_body("ok_elided")
            .unwrap()
            .has_mut_ref_to_lifetime_ref_param("str")
    );
    assert!(
        src.fn_body("ok_explicit")
            .unwrap()
            .has_mut_ref_to_lifetime_ref_param("str")
    );
    assert!(
        !src.fn_body("bad_missing_inner")
            .unwrap()
            .has_mut_ref_to_lifetime_ref_param("str")
    );
    assert!(
        !src.fn_body("bad_static_inner")
            .unwrap()
            .has_mut_ref_to_lifetime_ref_param("str")
    );
    assert!(
        !src.fn_body("bad_shared_outer")
            .unwrap()
            .has_mut_ref_to_lifetime_ref_param("str")
    );
}

fn test_pat_binds_ident_subpat() {
    let pat = syn::parse::Parser::parse_str(syn::Pat::parse_multi, "alias @ black_box")
        .expect("parse subpat");
    assert!(
        ex_guard_kit::ast::pat_binds_ident(&pat, "black_box"),
        "pat_binds_ident must detect subpat bindings like `alias @ black_box`"
    );
}

fn sealed_typestate_with_witness_accepts_valid_and_rejects_clone_bypass() {
    let contract = DrillContract::sealed_typestate_with_witness(SealedTypestateWitnessSpec {
        file_name: "preset_test.rs",
        state_markers: &["Draft", "Approved"],
        state_trait: ("Stage", "sealed::Sealed"),
        container_type: "Ticket",
        container_fields: &["id", "_stage"],
        witness_type: "Permit",
        witness_fields: &["0"],
        transition_method: "approve",
        entry_fn: "run_flow",
        entry_calls: &["issue_permit", "new", "approve"],
    });

    let valid = r#"
#![forbid(unsafe_code)]
pub mod flow {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait Stage: sealed::Sealed {}
    pub struct Draft(());
    pub struct Approved(());
    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Approved {}
    impl Stage for Draft {}
    impl Stage for Approved {}
    pub struct Permit(());
    pub fn issue_permit() -> Permit { Permit(()) }
    pub struct Ticket<S: Stage> { id: u32, _stage: PhantomData<fn() -> S> }
    impl Ticket<Draft> {
        pub fn new(id: u32) -> Self { Self { id, _stage: PhantomData } }
        pub fn approve(self, _p: Permit) -> Ticket<Approved> {
            Ticket { id: self.id, _stage: PhantomData }
        }
    }
}
pub fn run_flow() -> flow::Ticket<flow::Approved> {
    let p = flow::issue_permit();
    flow::Ticket::new(1).approve(p)
}
"#;
    assert!(contract.verify(valid).is_ok());

    let clone_bypass = valid.replace(
        "pub struct Permit(());",
        "#[derive(Clone)]\npub struct Permit(());",
    );
    assert!(contract.verify(&clone_bypass).is_err());
}

fn forbid_calls_and_private_encapsulated_struct_enforce_invariants() {
    let contract = DrillContract::new("preset_helper.rs")
        .forbid_unsafe_attr()
        .private_encapsulated_struct("Token", &["0"])
        .forbid_calls(&["clone", "to_owned"])
        .forbid_copy_clone("Token");

    let valid = r#"
#![forbid(unsafe_code)]
pub mod gate {
    pub struct Token(u64);
    pub fn make(v: u64) -> Token { Token(v) }
}
"#;
    assert!(contract.verify(valid).is_ok());

    let pub_field_bypass = valid.replace("Token(u64)", "Token(pub u64)");
    assert!(contract.verify(&pub_field_bypass).is_err());

    let clone_call_bypass = valid.replace("Token(v)", "let _ = v.clone(); Token(v)");
    assert!(contract.verify(&clone_call_bypass).is_err());
}

fn forbid_call_and_panic_free_preset_reject_bypasses_and_allow_benign_locals() {
    let call_contract = DrillContract::new("call_guard.rs").forbid_call("unwrap");
    assert!(
        call_contract
            .verify("pub fn f(x: Option<u8>) -> u8 { let g = Option::unwrap; g(x) }")
            .is_err(),
        "forbid_call must reject indirect Option::unwrap binding"
    );
    assert!(
        call_contract
            .verify("use core::option::Option as O; pub fn f(x: Option<u8>) -> u8 { let g = O::unwrap; g(x) }")
            .is_err(),
        "forbid_call must reject aliased O::unwrap binding"
    );

    #[cfg(feature = "taint")]
    {
        let preset =
            DrillContract::new("panic_free.rs").panic_free_checked_module(&["parse"], &[], &[]);
        let valid = r#"
pub fn parse(input: &[u8], n: usize) -> Option<usize> {
    let index = 0usize;
    let add = 1usize;
    let _ = input.get(index)?;
    n.checked_add(add)
}

#[cfg(test)]
mod tests {
    #[test]
    fn tests_may_use_unwrap_and_unsafe() {
        let _ = Some(1u8).unwrap();
        let _ = unsafe { core::ptr::read(&1u8) };
    }
}
"#;
        assert!(
            preset.verify(valid).is_ok(),
            "benign locals `index`/`add` and #[cfg(test)] code must pass panic_free_checked_module"
        );

        let bypasses = [
            (
                "unsafe block",
                "pub fn parse(i: &[u8], _n: usize) -> Option<usize> { unsafe {} Some(i.len()) }",
            ),
            (
                "unwrap_unchecked",
                "pub fn parse(i: &[u8], _n: usize) -> Option<usize> { let _ = i.first().unwrap_unchecked(); Some(0) }",
            ),
            (
                "unwrap_err",
                "pub fn parse(_i: &[u8], _n: usize) -> Option<usize> { let r: Result<u8, u8> = Err(1); let _ = r.unwrap_err(); Some(0) }",
            ),
            (
                "expect_err",
                "pub fn parse(_i: &[u8], _n: usize) -> Option<usize> { let r: Result<u8, u8> = Err(1); let _ = r.expect_err(\"e\"); Some(0) }",
            ),
            (
                "panic_any",
                "pub fn parse(_i: &[u8], _n: usize) -> Option<usize> { std::panic::panic_any(1u8) }",
            ),
            (
                "split_at_mut",
                "pub fn parse(_i: &[u8], _n: usize) -> Option<usize> { let mut b = [0u8; 4]; let _ = b.split_at_mut(1); Some(0) }",
            ),
            (
                "indirect Option::unwrap",
                "pub fn parse(i: &[u8], _n: usize) -> Option<usize> { let g = Option::unwrap; let _ = g(i.first()); Some(0) }",
            ),
            (
                "aliased O::unwrap",
                "use core::option::Option as O; pub fn parse(i: &[u8], _n: usize) -> Option<usize> { let g = O::unwrap; let _ = g(i.first()); Some(0) }",
            ),
            (
                "core::ops::Index::index",
                "pub fn parse(i: &[u8], _n: usize) -> Option<usize> { let _ = core::ops::Index::index(i, 0); Some(0) }",
            ),
            (
                "core::ops::Add::add",
                "pub fn parse(_i: &[u8], n: usize) -> Option<usize> { Some(core::ops::Add::add(n, 1)) }",
            ),
        ];
        preset.assert_self_checks(&bypasses);
    }
}
