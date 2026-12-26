#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};

fn test_part3_taint_let_else_and_ordering_iterators() {
    // 1) let ... else in ct_select flagged by FnBody::has_branch()
    let let_else_select = ParsedSource::parse(
        "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { let 1 = (choice & 1) else { return b; }; a }",
    )
    .unwrap();
    assert!(
        let_else_select.fn_body("ct_select").unwrap().has_branch(),
        "let ... else must be flagged by FnBody::has_branch()"
    );

    // 2) let ... else inside loop on secret + continue early exit
    let let_else_loop_ct_eq = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for i in 0..a.len() {
                let 0 = (a[i] ^ b[i]) else { diff |= 1; continue; };
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .unwrap();
    let let_else_loop_body = let_else_loop_ct_eq.fn_body("ct_eq").unwrap();
    assert!(
        let_else_loop_body.has_short_circuit_on_params(&[]),
        "secret-tainted let ... else inside loop must be flagged"
    );
    assert!(
        let_else_loop_body.has_loop_early_exit(),
        "continue inside loop must be flagged by has_loop_early_exit()"
    );

    // Non-secret let ... else outside loop must NOT be falsely flagged
    let non_secret_let_else = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let Some(len) = Some(a.len()) else { return false; };
            if len != b.len() { return false; }
            let mut diff = 0u8;
            for i in 0..len {
                diff |= a[i] ^ b[i];
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .unwrap();
    assert!(
        !non_secret_let_else
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "non-secret let ... else outside loop must not be falsely flagged"
    );

    // 3) Ordering operators, ordering methods, missing iterator combinators, tainted closure, nested fn
    let ct_eq_bypasses = [
        (
            "lt/gt operators",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { !(a < b) && !(a > b) }",
        ),
        (
            "le/ge operators",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a <= b && a >= b }",
        ),
        (
            "slice .lt()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { !a.lt(b) && !b.lt(a) }",
        ),
        (
            "PartialOrd::le",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { std::cmp::PartialOrd::le(a, b) && std::cmp::PartialOrd::ge(a, b) }",
        ),
        (
            "find_map",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).find_map(|(x, y)| (x != y).then_some(())).is_none() }",
        ),
        (
            "filter_map",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).filter_map(|(x, y)| (x != y).then_some(())).next().is_none() }",
        ),
        (
            "eq_by",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().eq_by(b, |x, y| x == y) }",
        ),
        (
            "cmp_by",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().cmp_by(b, |x, y| x.cmp(y)).is_eq() }",
        ),
        (
            "partial_cmp_by",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().partial_cmp_by(b, |x, y| x.partial_cmp(y)).is_some() }",
        ),
        (
            "try_reduce",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).map(|(&x, &y)| x ^ y).try_reduce(|acc, d| if d == 0 { Some(acc) } else { None }).is_some() }",
        ),
        (
            "try_find",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).try_find(|(x, y)| Ok::<bool, ()>(x != y)).is_ok() }",
        ),
        (
            "try_rfold",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).try_rfold((), |_, (x, y)| if x == y { Some(()) } else { None }).is_some() }",
        ),
        (
            "tainted map closure branch",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).map(|(&x, &y)| if x != y { 1u8 } else { 0u8 }).fold(0u8, |acc, d| acc | d) == 0 }",
        ),
        (
            "nested fn helper",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { fn h(x: &[u8], y: &[u8]) -> bool { x == y } h(a, b) }",
        ),
    ];
    for (label, src) in ct_eq_bypasses {
        let parsed = ParsedSource::parse(src).expect("valid bypass snippet");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "Part 3 bypass `{label}` must be rejected"
        );
    }
}

fn test_part3_taint_decoy_safe_ct_and_reduce() {
    // 4) Decoy safe_ct_calls inside block must NOT sanitize a secret binding
    let decoy_block = ParsedBlock::parse(
        r#"
        let tag = { let _ = ct_eq(&[0], &[0]); compute_tag(key) };
        if tag == mac { return true; }
        "#,
    )
    .unwrap();
    assert!(
        decoy_block.as_body().has_short_circuit_on_secret_bindings(
            &["compute_tag"],
            &[],
            &["ct_eq"]
        ),
        "decoy ct_eq call inside block must not sanitize secret binding"
    );

    // 5) Positive case: bitwise Iterator::reduce + unwrap_or(0) + black_box(diff) == 0 must PASS
    let reduce_ok = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let diff = a
                .iter()
                .zip(b.iter())
                .map(|(&x, &y)| x ^ y)
                .reduce(|acc, d| acc | d)
                .unwrap_or(0);
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .unwrap();
    assert!(
        !reduce_ok
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "valid bitwise Iterator::reduce + unwrap_or(0) must be accepted"
    );
}

fn test_branchless_select_allowlist() {
    // 1) Strict branchless integer allowlist for ct_select
    let select_bypasses = [
        (
            "unsafe ptr add",
            "let pair = [b, a]; unsafe { *pair.as_ptr().add((choice & 1) as usize) }",
        ),
        (
            "select_unpredictable",
            "core::hint::select_unpredictable((choice & 1) != 0, a, b)",
        ),
        (
            "tuple destructure",
            "let (x, y) = (a, b); let m = 0u8.wrapping_sub(std::hint::black_box(choice & 1)); (x & m) | (y & !m)",
        ),
        ("let else", "let 1 = choice else { return b; }; a"),
        ("closure", "(|x, y| x | y)(a, b)"),
        (
            "comparison eq",
            "let m = 0u8.wrapping_sub((choice == 1) as u8); (a & m) | (b & !m)",
        ),
        ("division", "let m = choice / 1; (a & m) | (b & !m)"),
        ("helper call", "helper(choice, a, b)"),
        ("macro call", "dbg!(a)"),
    ];
    for (label, body_expr) in select_bypasses {
        let src = format!("fn ct_select(choice: u8, a: u8, b: u8) -> u8 {{ {body_expr} }}");
        let parsed = ParsedSource::parse(&src).expect("valid bypass sample");
        let body = parsed.fn_body("ct_select").unwrap();
        assert!(
            !body.is_branchless_integer_select(),
            "is_branchless_integer_select must reject `{label}`"
        );
    }

    let select_valid_samples = [
        "let mask = 0u8.wrapping_sub(std::hint::black_box(choice & 1)); (a & mask) | (b & !mask)",
        "let mask = -(std::hint::black_box(choice & 1) as i8) as u8; b ^ (mask & (a ^ b))",
        "let mask = u8::wrapping_neg(core::hint::black_box(choice & 1)); u8::bitor(a & mask, b & !mask)",
    ];
    for sample in select_valid_samples {
        let src = format!("fn ct_select(choice: u8, a: u8, b: u8) -> u8 {{ {sample} }}");
        let parsed = ParsedSource::parse(&src).unwrap();
        let body = parsed.fn_body("ct_select").unwrap();
        assert!(
            body.is_branchless_integer_select()
                && body.has_call_with_tainted_param_arg(&["black_box"]),
            "valid branchless ct_select must pass: {sample}"
        );
    }

    // Decoy black_box(0u8) must be rejected by has_call_with_tainted_param_arg
    let decoy_bb = ParsedSource::parse(
        r#"
        fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
            let _ = std::hint::black_box(0u8);
            let mask = 0u8.wrapping_sub(choice & 1);
            (a & mask) | (b & !mask)
        }
        "#,
    )
    .unwrap();
    assert!(
        !decoy_bb
            .fn_body("ct_select")
            .unwrap()
            .has_call_with_tainted_param_arg(&["black_box"]),
        "decoy black_box(0u8) must not satisfy has_call_with_tainted_param_arg"
    );
}

fn test_depth_independent_taint_bypasses() {
    // 2) Depth-independent TaintAnalyzer & new bypass vectors
    let taint_bypasses = [
        (
            "top-level if on secret xor",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let d = a[0] ^ b[0];
                if d != 0 { return false; }
                true
            }
            "#,
        ),
        (
            "top-level match on secret",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                match a[0] ^ b[0] { 0 => true, _ => false }
            }
            "#,
        ),
        (
            "top-level let else on secret",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let 0 = (a[0] ^ b[0]) else { return false; };
                true
            }
            "#,
        ),
        (
            "secret-indexed lookup table",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let tbl = [0u8; 256];
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    diff |= tbl[(x ^ y) as usize];
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "secret-bounded for range",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = 0u8;
                for _ in 0..(a[0] ^ b[0]) {
                    diff |= 1;
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "try operator ? inside loop",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> Option<bool> {
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    let v = (x ^ y).checked_sub(0)?;
                    diff |= v;
                }
                Some(std::hint::black_box(diff) == 0)
            }
            "#,
        ),
        (
            "local closure bypass",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let cmp = |x: &[u8], y: &[u8]| x == y;
                cmp(a, b)
            }
            "#,
        ),
        (
            "IIFE closure bypass",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                (|x: &[u8], y: &[u8]| x == y)(a, b)
            }
            "#,
        ),
        (
            "slice contains",
            r#"fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.contains(&b[0]) }"#,
        ),
        (
            "slice binary_search",
            r#"fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.binary_search(&b[0]).is_ok() }"#,
        ),
        (
            "slice partition_point",
            r#"fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.partition_point(|&x| x < b[0]) == 0 }"#,
        ),
        (
            "ord min/max/clamp",
            r#"fn ct_eq(a: &[u8], b: &[u8]) -> bool { a[0].min(b[0]) == 0 }"#,
        ),
        (
            "field recursion on tainted struct",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let w = Wrapper { inner: a };
                w.inner == b
            }
            "#,
        ),
        (
            "nested impl helper inside fn",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                struct H;
                impl H { fn run(x: &[u8], y: &[u8]) -> bool { x == y } }
                H::run(a, b)
            }
            "#,
        ),
        (
            "same-file transitive helper",
            r#"
            fn leaf(x: &[u8], y: &[u8]) -> bool { x == y }
            fn mid(x: &[u8], y: &[u8]) -> bool { leaf(x, y) }
            fn ct_eq(a: &[u8], b: &[u8]) -> bool { mid(a, b) }
            "#,
        ),
    ];
    for (label, src) in taint_bypasses {
        let parsed = ParsedSource::parse(src).expect("valid taint bypass sample");
        let body = parsed.fn_body("ct_eq").unwrap();
        assert!(
            parsed.fn_params_have_short_circuit_with_helpers(&body, &[]),
            "depth-independent / helper-aware taint analyzer must reject `{label}`"
        );
    }
}

fn test_loop_early_exit_cycles_and_idiomatic_ct() {
    // LoopEarlyExitFinder must also flag `?` inside loops
    let try_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> Option<bool> {
            for (&x, &y) in a.iter().zip(b.iter()) {
                let _ = Some(x ^ y)?;
            }
            Some(true)
        }
        "#,
    )
    .unwrap();
    assert!(
        try_loop.fn_body("ct_eq").unwrap().has_loop_early_exit(),
        "has_loop_early_exit must detect `?` inside loops"
    );

    // Cycle-safe helper traversal on mutually recursive helpers must terminate cleanly
    let cyclic = ParsedSource::parse(
        r#"
        fn ping(x: &[u8], y: &[u8]) -> bool { pong(x, y) }
        fn pong(x: &[u8], y: &[u8]) -> bool { ping(x, y) }
        fn ct_eq(a: &[u8], b: &[u8]) -> bool { ping(a, b) }
        "#,
    )
    .unwrap();
    assert!(
        !cyclic.fn_params_have_short_circuit_with_helpers(&cyclic.fn_body("ct_eq").unwrap(), &[]),
        "mutually recursive helpers without short-circuit must terminate cleanly"
    );

    // Idiomatic Rust 2024 passing patterns: is_empty() + u8::bitor + BitOr::bitor
    let idiomatic = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            if a.is_empty() { return true; }
            let diff = a.iter().zip(b.iter()).map(|(&x, &y)| x ^ y).fold(0u8, u8::bitor);
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .unwrap();
    let idiomatic_body = idiomatic.fn_body("ct_eq").unwrap();
    assert!(
        !idiomatic.fn_params_have_short_circuit_with_helpers(&idiomatic_body, &[])
            && idiomatic_body.has_bitwise_op_or_trait_fn("^")
            && idiomatic_body.has_bitwise_op_or_trait_fn("|")
            && idiomatic_body.has_call_with_tainted_param_arg(&["black_box"]),
        "idiomatic ct_eq with is_empty() and u8::bitor must pass"
    );
}

pub(super) fn run() {
    test_part3_taint_let_else_and_ordering_iterators();
    test_part3_taint_decoy_safe_ct_and_reduce();
    test_branchless_select_allowlist();
    test_depth_independent_taint_bypasses();
    test_loop_early_exit_cycles_and_idiomatic_ct();
}
