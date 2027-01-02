//! الاختبارات الذاتية الشاملة لحزمة `ex-guard-kit` (`harness = false`).
//!
//! مقسّمة إلى وحدات فرعية متخصصة تحت `tests/guard_kit/`:
//! - `ast_basic`: التحليل النحوي الأساسي لـ Rust 2024 والماكروز والاستدعاءات
//! - `ast_types_and_traits`: خصوصية الهياكل والسمات المغلقة والقيود العامة و`#![no_std]`
//! - `cfg_and_safety`: تطبيع `#[cfg]` و`#[cfg_attr]` ومنطق Kleene وتعليقات `// SAFETY:`
//! - `taint_and_branchless`: محرك التلوث الموحد واختيار عدم التفرع وتدفق الأسرار
//! - `contracts_and_drills`: `DrillSuite` و`DrillContract` وتدقيق الإغلاق وواجهة `ex-guard-audit`
//! - `hygiene`: قيود النظافة البنيوية (حد الأسطر، عدد `Visit`، منع الاستنساخات الساخنة)

#![cfg(test)]
#![forbid(unsafe_code)]

mod guard_kit;

#[cfg(feature = "taint")]
fn check_reachability_o1_scaling() {
    use std::fmt::Write as _;

    let mut src = String::with_capacity(16384);
    src.push_str("use inner::aliased_step as step_alias;\n");
    src.push_str(
        "mod inner { pub(super) fn aliased_step(x: usize) -> usize { super::tail_a(x) } }\n",
    );
    for i in 0..250 {
        let _ = writeln!(src, "fn dead_helper_{i}(x: usize) -> usize {{ x + {i} }}");
    }
    src.push_str(
        r#"
        struct Worker;
        impl Worker {
            fn work_step(&self, x: usize) -> usize { step_alias(x) }
            fn unused_method(&self, x: usize) -> usize { dead_helper_0(x) }
            pub fn public_method(&self, x: usize) -> usize { dead_helper_1(x) }
        }
        fn tail_a(x: usize) -> usize { tail_b(x) }
        fn tail_b(x: usize) -> usize { tail_a(x) }
        fn h1(w: &Worker, x: usize) -> usize {
            if false {
                return dead_helper_2(x);
            }
            w.work_step(x)
        }
        pub fn entry(w: &Worker, x: usize) -> usize {
            let _unused = || dead_helper_3(x);
            let _ = w.public_method(x);
            h1(w, x)
        }
        "#,
    );

    let parsed = ex_guard_kit::ParsedSource::parse(&src).expect("parse scaling sample");
    let entry = parsed.fn_body("entry").expect("entry body");
    let helpers = ex_guard_kit::reachable_private_helper_bodies(&parsed, &entry);
    let names: Vec<&str> = helpers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "h1",
            "Worker::work_step",
            "aliased_step",
            "tail_a",
            "tail_b"
        ],
        "O(1) reachability must preserve deterministic BFS order, resolve use aliases, skip dead branches/public methods, and terminate on mutual recursion"
    );

    let full_src = r#"
        mod inner {
            pub fn pub_mod_helper(x: usize) -> usize { extra_pub(x) }
        }
        pub fn extra_pub(x: usize) -> usize {
            fn nested_leaf(v: usize) -> usize { mutual_a(v) }
            nested_leaf(x)
        }
        fn mutual_a(x: usize) -> usize { mutual_b(x) }
        fn mutual_b(x: usize) -> usize { mutual_a(x) }
        trait TraitWork {
            fn default_step(&self, x: usize) -> usize { inner::pub_mod_helper(x) }
            fn impl_step(&self, x: usize) -> usize;
        }
        struct Runner;
        impl Runner {
            pub fn pub_inherent(&self, x: usize) -> usize { self.impl_step(x) }
        }
        impl TraitWork for Runner {
            fn impl_step(&self, x: usize) -> usize { self.default_step(x) }
        }
        pub fn entry(r: &Runner, x: usize) -> usize {
            if false {
                fn dead_nested() {}
                dead_nested();
            }
            r.pub_inherent(x)
        }
    "#;
    let parsed_full = ex_guard_kit::ParsedSource::parse(full_src).expect("parse full callables");
    let full_entry = parsed_full.fn_body("entry").expect("full entry");
    let expected = vec![
        "Runner::pub_inherent",
        "Runner::impl_step",
        "TraitWork::default_step",
        "pub_mod_helper",
        "extra_pub",
        "nested_leaf",
        "mutual_a",
        "mutual_b",
    ];
    let callable_names: Vec<String> =
        ex_guard_kit::reachable_callable_bodies(&parsed_full, &full_entry)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
    let local_names: Vec<String> =
        ex_guard_kit::reachable_local_helper_bodies(&parsed_full, &full_entry)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
    assert_eq!(callable_names, expected);
    assert_eq!(local_names, expected);
}

#[cfg(feature = "taint")]
fn check_ct_trait_default_and_nested_bypasses() {
    use ex_guard_kit::DrillContract;

    let ct_fn_contract = DrillContract::new("ct.rs").require_ct_eq_fn("ct_eq");
    ct_fn_contract.assert_rejects_bypasses(&[
        (
            "loop early exit hidden in trait default method",
            r#"
            trait EarlyTrait {
                fn scan(&self, a: &[u8], b: &[u8]) -> u8 {
                    let mut diff = 0u8;
                    for i in 0..a.len() {
                        if a[i] != b[i] { return 1; }
                        diff |= a[i] ^ b[i];
                    }
                    diff
                }
            }
            struct S;
            impl EarlyTrait for S {}
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = S.scan(a, b);
                for i in 0..a.len() {
                    diff |= a[i] ^ b[i];
                }
                core::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "loop early exit hidden in nested fn",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                fn nested_scan(a: &[u8], b: &[u8]) -> u8 {
                    let mut d = 0u8;
                    for i in 0..a.len() {
                        if a[i] != b[i] { break; }
                        d |= a[i] ^ b[i];
                    }
                    d
                }
                let mut diff = nested_scan(a, b);
                for i in 0..a.len() {
                    diff |= a[i] ^ b[i];
                }
                core::hint::black_box(diff) == 0
            }
            "#,
        ),
    ]);

    let pos_contract =
        DrillContract::new("pos.rs").require_positional_secret_ct_accum("verify_mac", &[0, 1]);
    pos_contract.assert_rejects_bypasses(&[(
        "short-circuit hidden in nested fn on positional CT accum",
        r#"
        pub fn verify_mac(expected: &[u8], actual: &[u8]) -> bool {
            fn sneaky_eq(x: &[u8], y: &[u8]) -> bool { x == y }
            let _ = sneaky_eq(expected, actual);
            let mut diff = 0u8;
            for i in 0..expected.len() {
                diff |= expected[i] ^ actual[i];
            }
            diff == 0
        }
        "#,
    )]);
}

#[cfg(feature = "taint")]
fn check_reachable_private_helper_bodies_hardening() {
    use ex_guard_kit::{ParsedSource, reachable_private_helper_bodies};

    // 1. Private-module `pub fn`, trait-impl methods, macro calls, fn pointers, and closures
    //    passed to unknown helpers are all reachable via `reachable_private_helper_bodies`,
    //    while public top-level/pub-mod fns, dead branches, and uninvoked closures are excluded.
    let src = r#"
        use priv_mod::priv_pub_helper as aliased_priv_pub;
        mod priv_mod {
            pub fn priv_pub_helper(x: usize) -> usize { x }
        }
        pub mod pub_mod {
            pub fn truly_pub_helper(x: usize) -> usize { x }
        }
        pub fn top_pub_helper(x: usize) -> usize { x }
        trait Step { fn trait_step(&self, x: usize) -> usize; }
        struct S;
        impl Step for S { fn trait_step(&self, x: usize) -> usize { x } }
        fn macro_callee(x: usize) -> usize { x }
        fn fn_ptr_callee(x: usize) -> usize { x }
        fn closure_callee(x: usize) -> usize { x }
        fn dead_callee(x: usize) -> usize { x }
        fn uninvoked_callee(x: usize) -> usize { x }
        macro_rules! invoke { ($f:ident, $x:expr) => { $f($x) }; }
        pub fn entry(s: &S, x: usize) -> usize {
            if false { let _ = dead_callee(x); }
            let _uninvoked = || uninvoked_callee(x);
            let _ = pub_mod::truly_pub_helper(x);
            let _ = top_pub_helper(x);
            let _ = aliased_priv_pub(x);
            let _ = s.trait_step(x);
            let _ = invoke!(macro_callee, x);
            let f = fn_ptr_callee;
            let _ = f(x);
            unknown_hof(|| closure_callee(x))
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse reachability hardening sample");
    let entry = parsed.fn_body("entry").expect("entry body");
    let names: Vec<String> = reachable_private_helper_bodies(&parsed, &entry)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    for expected in [
        "priv_pub_helper",
        "S::trait_step",
        "macro_callee",
        "fn_ptr_callee",
        "closure_callee",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "expected `{expected}` in reachable_private_helper_bodies, got {names:?}"
        );
    }
    for excluded in [
        "truly_pub_helper",
        "top_pub_helper",
        "dead_callee",
        "uninvoked_callee",
    ] {
        assert!(
            !names.iter().any(|n| n == excluded),
            "did not expect `{excluded}` in reachable_private_helper_bodies, got {names:?}"
        );
    }
}

#[cfg(feature = "taint")]
fn check_loop_early_exit_dfs_hardening() {
    use ex_guard_kit::DrillContract;

    // 2. Unified loop-early-exit DFS (`require_ct_eq_fn`) catches all 5 bypass forms.
    let ct_contract = DrillContract::new("ct_hardening.rs").require_ct_eq_fn("ct_eq");
    ct_contract.assert_rejects_bypasses(&[
        (
            "loop early exit in pub fn inside private inline mod",
            r#"
            mod hidden {
                pub fn leaky(a: &[u8], b: &[u8]) -> u8 {
                    for i in 0..a.len() { if a[i] != b[i] { return 1; } }
                    0
                }
            }
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = hidden::leaky(a, b);
                for i in 0..a.len() { diff |= a[i] ^ b[i]; }
                core::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "loop early exit in trait impl method",
            r#"
            trait Check { fn check(&self, a: &[u8], b: &[u8]) -> u8; }
            struct S;
            impl Check for S {
                fn check(&self, a: &[u8], b: &[u8]) -> u8 {
                    for i in 0..a.len() { if a[i] != b[i] { return 1; } }
                    0
                }
            }
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = S.check(a, b);
                for i in 0..a.len() { diff |= a[i] ^ b[i]; }
                core::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "loop early exit reached via macro invocation",
            r#"
            fn leaky(a: &[u8], b: &[u8]) -> u8 {
                for i in 0..a.len() { if a[i] != b[i] { break; } }
                0
            }
            macro_rules! run_it { ($a:expr, $b:expr) => { leaky($a, $b) }; }
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = run_it!(a, b);
                for i in 0..a.len() { diff |= a[i] ^ b[i]; }
                core::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "loop early exit reached via function pointer value",
            r#"
            fn leaky(a: &[u8], b: &[u8]) -> u8 {
                for i in 0..a.len() { if a[i] != b[i] { return 1; } }
                0
            }
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f: fn(&[u8], &[u8]) -> u8 = leaky;
                let mut diff = f(a, b);
                for i in 0..a.len() { diff |= a[i] ^ b[i]; }
                core::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "loop early exit reached via closure passed to unknown helper",
            r#"
            fn leaky(a: &[u8], b: &[u8]) -> u8 {
                for i in 0..a.len() { if a[i] != b[i] { return 1; } }
                0
            }
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = invoke_cb(|| leaky(a, b));
                for i in 0..a.len() { diff |= a[i] ^ b[i]; }
                core::hint::black_box(diff) == 0
            }
            "#,
        ),
    ]);
}

#[cfg(feature = "taint")]
fn check_bound_closure_and_spectre_mask_dataflow_hardening() {
    use ex_guard_kit::{
        DrillContract, ParsedSource, count_reachable_calls_in_source, reachable_callable_bodies,
    };

    // 1. Bound closure reachability & dead closure pruning
    let closure_src = r#"
        fn leaky(a: u8, b: u8) -> u8 { a ^ b }
        fn dead_fn() {}
        pub fn entry(a: u8, b: u8) -> u8 {
            let _dead = || dead_fn();
            let f = || leaky(a, b);
            f()
        }
    "#;
    let parsed = ParsedSource::parse(closure_src).expect("parse bound closure sample");
    let entry = parsed.fn_body("entry").expect("entry body");
    let names: Vec<String> = reachable_callable_bodies(&parsed, &entry)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(names, vec!["leaky"]);
    assert_eq!(count_reachable_calls_in_source(&parsed, &entry, "leaky"), 1);
    assert_eq!(
        count_reachable_calls_in_source(&parsed, &entry, "dead_fn"),
        0
    );

    // 2. Branchless mask helper-hidden branch rejection + branchless helper acceptance
    let mask_contract =
        DrillContract::new("mask.rs").require_branchless_mask_fn("array_index_mask_nospec");
    mask_contract.assert_rejects_bypasses(&[
        (
            "helper hiding if branch in array_index_mask_nospec",
            r#"
            fn decide(i: usize, s: usize) -> usize { if i < s { usize::MAX } else { 0 } }
            pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {
                let m = decide(index, size) & usize::MAX;
                core::hint::black_box(m)
            }
            "#,
        ),
        (
            "helper hiding match branch in array_index_mask_nospec",
            r#"
            fn decide(i: usize, s: usize) -> usize { match i < s { true => usize::MAX, false => 0 } }
            pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {
                let m = decide(index, size) & usize::MAX;
                core::hint::black_box(m)
            }
            "#,
        ),
    ]);
    let valid_helper_mask = r#"
        fn shift_mask(i: usize, s: usize) -> usize { core::hint::black_box((i ^ s) >> 1) }
        pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {
            shift_mask(index, size)
        }
    "#;
    mask_contract
        .verify(valid_helper_mask)
        .expect("branchless helper decomposition must pass");

    // 3. Spectre v1 masked lookup: helper-hidden .get()/index & dead mask rejection + valid dataflow acceptance
    let spectre_contract =
        DrillContract::new("spectre.rs").require_spectre_masked_lookup("lookup_policy_flag");
    spectre_contract.assert_rejects_bypasses(&[
        (
            "dead array_index_mask_nospec & 1 returning None",
            r#"
            pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> {
                let _ = array_index_mask_nospec(idx, table.len()) & 1;
                None
            }
            "#,
        ),
        (
            "helper hiding .get() in lookup_policy_flag",
            r#"
            fn sneaky(t: &[u8], i: usize) -> Option<u8> { t.get(i).copied() }
            pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> {
                let _ = spectre_safe_get(table, idx);
                sneaky(table, idx)
            }
            "#,
        ),
        (
            "helper hiding direct table[idx] in lookup_policy_flag",
            r#"
            fn sneaky(t: &[u8], i: usize) -> Option<u8> { if i < t.len() { Some(t[i]) } else { None } }
            pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> {
                let _ = spectre_safe_get(table, idx);
                sneaky(table, idx)
            }
            "#,
        ),
    ]);
    for (label, src) in [
        (
            "direct masked index table[idx & mask]",
            r#"
            pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> {
                if table.is_empty() || idx >= table.len() { return None; }
                let mask = array_index_mask_nospec(idx, table.len());
                Some(table[idx & mask])
            }
            "#,
        ),
        (
            "compound &= mask into table[safe_idx]",
            r#"
            pub fn lookup_policy_flag(table: &[u8], mut idx: usize) -> Option<u8> {
                if table.is_empty() || idx >= table.len() { return None; }
                let mask = array_index_mask_nospec(idx, table.len());
                idx &= mask;
                Some(table[idx])
            }
            "#,
        ),
        (
            "legitimate helper calling spectre_safe_get",
            r#"
            fn safe_helper(t: &[u8], i: usize) -> Option<u8> { spectre_safe_get(t, i) }
            pub fn lookup_policy_flag(table: &[u8], idx: usize) -> Option<u8> {
                safe_helper(table, idx)
            }
            "#,
        ),
    ] {
        spectre_contract
            .verify(src)
            .unwrap_or_else(|e| panic!("valid spectre lookup ({label}) must pass: {e}"));
    }
}

#[cfg(feature = "taint")]
fn check_nested_macro_and_wrapped_closure_reachability() {
    use ex_guard_kit::{
        ParsedSource, count_reachable_calls_in_source, reachable_private_helper_bodies,
    };

    let nested_macro_src = r#"
    pub fn entry() {
        outer_macro!(inner_macro!(target_sink()));
    }
    "#;
    let parsed_macro = ParsedSource::parse(nested_macro_src).expect("parse nested macro sample");
    let entry_macro = parsed_macro.fn_body("entry").expect("entry body");
    assert_eq!(
        count_reachable_calls_in_source(&parsed_macro, &entry_macro, "target_sink"),
        1,
        "count_reachable_calls_in_source must count depth-2 ReachableEvent::Macro calls"
    );

    let closures_src = r#"
    pub fn entry() {
        let local_cb = || { target_sink(); };
        local_cb();
        let boxed_cb = Box::new(|| { target_sink(); });
        boxed_cb();
        let _never_called = || { target_sink(); };
    }
    "#;
    let parsed_closures = ParsedSource::parse(closures_src).expect("parse closures sample");
    let entry_closures = parsed_closures.fn_body("entry").expect("entry body");
    assert_eq!(
        count_reachable_calls_in_source(&parsed_closures, &entry_closures, "target_sink"),
        2,
        "invoked local and wrapped closures must be counted while uncalled closures are skipped"
    );

    let wrapped_hof_src = r#"
    fn h_ref() {}
    fn h_cast() {}
    fn h_some() {}
    fn h_ok() {}
    fn h_box() {}
    pub fn entry() {
        unknown_hof(&|| h_ref());
        unknown_hof((|| h_cast()) as fn());
        unknown_hof(Some(|| h_some()));
        unknown_hof(Ok::<_, ()>(|| h_ok()));
        unknown_hof(Box::new(|| h_box()));
    }
    "#;
    let parsed_hof = ParsedSource::parse(wrapped_hof_src).expect("parse wrapped HOF sample");
    let entry_hof = parsed_hof.fn_body("entry").expect("entry body");
    let names: Vec<String> = reachable_private_helper_bodies(&parsed_hof, &entry_hof)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    for expected in ["h_ref", "h_cast", "h_some", "h_ok", "h_box"] {
        assert!(
            names.iter().any(|n| n == expected),
            "wrapped closure helper `{expected}` must be reachable via unwrap_closure_expr: {names:?}"
        );
    }
}

#[cfg(feature = "taint")]
fn check_reachability_and_loop_early_exit_hardening() {
    check_reachable_private_helper_bodies_hardening();
    check_loop_early_exit_dfs_hardening();
    check_bound_closure_and_spectre_mask_dataflow_hardening();
    check_nested_macro_and_wrapped_closure_reachability();
}

fn main() {
    #[cfg(feature = "verifier-audit")]
    {
        let smoke = ex_guard_kit::ParsedSource::parse("pub trait UnsealedSmokeVerifier {}")
            .expect("smoke sample parses");
        assert_eq!(
            ex_guard_kit::audit_parsed_verifiers(&smoke).len(),
            1,
            "audit_parsed_verifiers must flag unsealed *Verifier trait"
        );
    }
    #[cfg(feature = "taint")]
    {
        check_reachability_o1_scaling();
        check_ct_trait_default_and_nested_bypasses();
        check_reachability_and_loop_early_exit_hardening();
    }
    guard_kit::run_all();
    println!("ex-guard-kit self-tests: all groups passed.");
}
