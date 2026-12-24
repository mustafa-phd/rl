#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};
#[allow(unused_imports)]
use std::fs;
#[allow(unused_imports)]
use std::path::PathBuf;

fn test_nested_secret_shadowing_and_early_return_rollback() {
    // 1) تظليل متغيّر سري بمتغيّر غير سري داخل كتلة متداخلة مع مقارنة آمنة خارجها
    let safe_shadow = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        {
            let tag = 0u8;
            if tag == 0 {
                return false;
            }
        }
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        !safe_shadow.as_body().has_short_circuit_on_secret_bindings(
            &["compute_tag"],
            &["expected_digest"],
            &["ct_eq"]
        ),
        "shadowed non-secret local in inner block must not trigger false positive"
    );

    // 2) استعادة وسم السرية تلقائيًا بعد خروج الكتلة المتداخلة (RAII ScopeGuard rollback)
    let restored_after_block = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        {
            let tag = 0u8;
            let _ = tag == 0;
        }
        if tag == mac {
            return false;
        }
        true
        "#,
    )
    .unwrap();
    assert!(
        restored_after_block
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "outer secret binding must be restored after inner shadowing block exits"
    );

    // 3) تظليل متداخل على مستويين (سري -> غير سري -> سري -> عودة لغير سري -> عودة لسري)
    let double_nested_safe = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        {
            let tag = 0u8;
            {
                let tag = compute_tag();
                let _ = ct_eq(tag, mac);
            }
            if tag == 0 {
                return false;
            }
        }
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        !double_nested_safe
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "double-nested secret binding must roll back to intermediate non-secret shadow"
    );

    let double_nested_unsafe = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        {
            let tag = 0u8;
            {
                let tag = compute_tag();
                if tag == mac {
                    return false;
                }
            }
        }
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        double_nested_unsafe
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "re-binding secret inside double-nested block must still be caught"
    );

    // 4) التراجع المبكر في فرع `let ... else { return ...; }` دون تسريب التظليل
    let let_else_safe = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        let Some(_v) = opt else {
            let tag = 0u8;
            if tag == 0 {
                return false;
            }
            return false;
        };
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        !let_else_safe
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "shadowing inside let-else diverge branch must not false-positive"
    );

    let let_else_restored = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        let Some(_v) = opt else {
            let tag = 0u8;
            return false;
        };
        if tag == mac {
            return false;
        }
        true
        "#,
    )
    .unwrap();
    assert!(
        let_else_restored
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "let-else diverge branch must roll back shadow before subsequent statements"
    );

    // 5) عزل نطاقات if/else و match و closure
    let if_else_isolated = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        if flag {
            let tag = 0u8;
            let _ = tag == 0;
        } else {
            if tag == mac {
                return false;
            }
        }
        true
        "#,
    )
    .unwrap();
    assert!(
        if_else_isolated
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "shadow in then-branch must not leak into else-branch"
    );

    let closure_shadow_safe = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        let check = |tag: u8| tag == 0;
        let _ = check(1);
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        !closure_shadow_safe
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "closure parameter shadowing outer secret must not trigger false positive"
    );

    // 6) عزل نطاقات GenericCallFinder::bound_locals عبر ScopeStack
    let generic_shadow_src = r#"
fn shadowed_only() {
    let ticket: Ticket<LocalOnly> = Ticket::new(1);
    {
        let ticket = 0u8;
        assert_send(&ticket);
    }
}

fn restored_after_shadow() {
    let ticket: Ticket<LocalOnly> = Ticket::new(1);
    {
        let ticket = 0u8;
        let _ = ticket;
    }
    assert_send(&ticket);
}

fn inner_does_not_leak() {
    {
        let ticket: Ticket<LocalOnly> = Ticket::new(1);
        let _ = ticket;
    }
    let ticket = 0u8;
    assert_send(&ticket);
}
"#;
    let _ = generic_shadow_src;
}

fn test_unified_ct_taint_analysis_and_branchless_select() {
    // 1) تتبّع الأسماء البديلة وتفكيك الأنماط عبر المحلّل الموحّد `has_short_circuit_on_params`
    let alias_bypasses = [
        (
            "direct local alias chain",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let x = a; let y = b; x == y }",
        ),
        (
            "multi-hop alias chain",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let x = a; let y = x; let z = y; z != b }",
        ),
        (
            "tuple destructure alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let (x, y) = (a, b); x == y }",
        ),
        (
            "slice pattern alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let [first, ..] = a else { return false }; first == &b[0] }",
        ),
        (
            "reference pattern alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let &x = &a; x == b }",
        ),
        (
            "struct pattern alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let Pair { inner: x } = Pair { inner: a }; x == b }",
        ),
        (
            "Rust 2024 if-let chain alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { if let Some(x) = Some(a) && x == b { return true; } false }",
        ),
        (
            "return block alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { return { let x = a; x == b }; }",
        ),
    ];
    for (label, src) in alias_bypasses {
        let parsed = ParsedSource::parse(src).expect("valid alias bypass snippet");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "alias bypass `{label}` must be caught by unified taint analyzer"
        );
    }

    // 2) Expr::Assign: تلويث متغيّر مسبق الإعلان وتطهيره عند الإسناد لقيمة غير سرّية مع حفظ النطاقات
    let assign_tainted = ParsedBlock::parse(
        r#"
        let mut expected_mac = [0u8; 32];
        expected_mac = compute_educational_gateway_tag(key, &transcript);
        if expected_mac != mac {
            return false;
        }
        "#,
    )
    .unwrap();
    assert!(
        assign_tainted
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_educational_gateway_tag"],
                &[],
                &["ct_eq"]
            ),
        "Expr::Assign with secret RHS must taint pre-declared mutable local"
    );

    let assign_in_branch_propagates = ParsedBlock::parse(
        r#"
        let mut expected_mac = [0u8; 32];
        if flag {
            expected_mac = compute_educational_gateway_tag(key, &transcript);
        }
        if expected_mac == mac {
            return true;
        }
        "#,
    )
    .unwrap();
    assert!(
        assign_in_branch_propagates
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_educational_gateway_tag"],
                &[],
                &["ct_eq"]
            ),
        "Expr::Assign inside if-branch mutating outer local must propagate taint out of branch"
    );

    let assign_indexed_taints_buf = ParsedSource::parse(
        r#"
        fn copy_and_eq(a: &[u8; 4], b: &[u8; 4]) -> bool {
            let mut buf = [0u8; 4];
            for i in 0..4 {
                buf[i] = a[i];
            }
            buf == *b
        }
        "#,
    )
    .unwrap();
    assert!(
        assign_indexed_taints_buf
            .fn_body("copy_and_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "indexed assignment buf[i] = a[i] must taint buf"
    );

    let assign_cleared_same_scope = ParsedBlock::parse(
        r#"
        let mut tag = compute_educational_gateway_tag(key, &transcript);
        let ok = ct_eq(&tag, mac);
        tag = [0u8; 32];
        if tag == [0u8; 32] {
            return ok;
        }
        false
        "#,
    )
    .unwrap();
    assert!(
        !assign_cleared_same_scope
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_educational_gateway_tag"],
                &[],
                &["ct_eq"]
            ),
        "Expr::Assign with non-secret RHS in same scope must clear taint"
    );

    let assign_cleared_only_in_branch_keeps_outer_taint = ParsedBlock::parse(
        r#"
        let mut tag = compute_educational_gateway_tag(key, &transcript);
        if flag {
            tag = [0u8; 32];
            if tag == [0u8; 32] {}
        }
        if tag == mac {
            return false;
        }
        true
        "#,
    )
    .unwrap();
    assert!(
        assign_cleared_only_in_branch_keeps_outer_taint
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_educational_gateway_tag"],
                &[],
                &["ct_eq"]
            ),
        "clearing outer local inside conditional branch must not clear taint after branch"
    );

    // 3) جميع أساليب المقارنة والمكررات قصيرة الدائرة وصيغ الاستدعاء المؤهّل و UFCS
    let method_bypasses = [
        ("method .eq", "a.eq(b)"),
        ("method .ne", "a.ne(b)"),
        ("method .cmp", "a.cmp(b).is_eq()"),
        ("method .partial_cmp", "a.partial_cmp(b).is_some()"),
        ("method .all", "a.iter().zip(b).all(|(x, y)| x == y)"),
        ("method .any", "a.iter().zip(b).any(|(x, y)| x != y)"),
        (
            "method .try_for_each",
            "a.iter().zip(b).try_for_each(|(x, y)| if x == y { Ok(()) } else { Err(()) }).is_ok()",
        ),
        (
            "method .try_fold",
            "a.iter().zip(b).try_fold((), |_, (x, y)| if x == y { Some(()) } else { None }).is_some()",
        ),
        (
            "method .find",
            "a.iter().zip(b).find(|(x, y)| x != y).is_none()",
        ),
        (
            "method .position",
            "a.iter().zip(b).position(|(x, y)| x != y).is_none()",
        ),
        ("PartialEq::eq", "PartialEq::eq(a, b)"),
        ("PartialEq::ne", "PartialEq::ne(a, b)"),
        ("Ord::cmp", "Ord::cmp(a, b).is_eq()"),
        (
            "PartialOrd::partial_cmp",
            "PartialOrd::partial_cmp(a, b).is_some()",
        ),
        (
            "UFCS PartialEq::ne",
            "<[u8] as core::cmp::PartialEq>::ne(a, b)",
        ),
        (
            "UFCS Ord::cmp",
            "<[u8] as core::cmp::Ord>::cmp(a, b).is_eq()",
        ),
        (
            "UFCS PartialOrd::partial_cmp",
            "<[u8] as core::cmp::PartialOrd>::partial_cmp(a, b).is_some()",
        ),
        ("direct UFCS <[u8]>::eq", "<[u8]>::eq(a, b)"),
    ];
    for (label, expr) in method_bypasses {
        let src = format!("fn check(a: &[u8], b: &[u8]) -> bool {{ {expr} }}");
        let parsed = ParsedSource::parse(&src).expect("valid short-circuit method sample");
        let body = parsed.fn_body("check").expect("check body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "short-circuit method/UFCS `{label}` must be rejected by unified taint analyzer"
        );
    }

    // 4) السماح بمقارنات `.len()` وحلقات الفهرس `0..a.len()` على المخازن الملوّثة
    let len_allowed = ParsedSource::parse(
        r#"
        fn valid_ct_eq(a: &[u8], b: &[u8]) -> bool {
            let n = a.len();
            if n != b.len() || a.len().cmp(&b.len()).is_ne() {
                return false;
            }
            let mut diff = 0u8;
            for i in 0..a.len() {
                if i == usize::MAX {
                    return false;
                }
                diff |= a[i] ^ b[i];
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .unwrap();
    assert!(
        !len_allowed
            .fn_body("valid_ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        ".len() comparisons and 0..a.len() loop indices must not trigger false positives"
    );

    // 5) كشف تجاوزات ct_select عبر bool::then/then_some وأساليب الفهرسة والتقطيع
    let select_bypasses = [
        (
            "method .then_some",
            "(choice & 1 == 1).then_some(a).unwrap_or(b)",
        ),
        ("method .then", "(choice & 1 == 1).then(|| a).unwrap_or(b)"),
        (
            "bool::then_some",
            "bool::then_some(choice & 1 == 1, a).unwrap_or(b)",
        ),
        (
            "bool::then",
            "bool::then(choice & 1 == 1, || a).unwrap_or(b)",
        ),
        ("slice .get", "*[b, a].get((choice & 1) as usize).unwrap()"),
        (
            "slice .get_unchecked",
            "*[b, a].get_unchecked((choice & 1) as usize)",
        ),
        ("slice .first", "*[b, a].first().unwrap()"),
        ("slice .last", "*[b, a].last().unwrap()"),
        (
            "slice .split_at",
            "let (_, r) = [b, a].split_at((choice & 1) as usize); r[0]",
        ),
        (
            "UFCS <[u8]>::get",
            "*<[u8]>::get(&[b, a], (choice & 1) as usize).unwrap()",
        ),
    ];
    for (label, expr) in select_bypasses {
        let src = format!("fn ct_select(choice: u8, a: u8, b: u8) -> u8 {{ {expr} }}");
        let parsed = ParsedSource::parse(&src).expect("valid ct_select bypass sample");
        let body = parsed.fn_body("ct_select").expect("ct_select body");
        assert!(
            !body.is_branchless_integer_select(),
            "ct_select bypass `{label}` must be rejected by is_branchless_integer_select"
        );
    }

    let select_clean = ParsedSource::parse(
        r#"
        fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
            let mask = 0u8.wrapping_sub(std::hint::black_box(choice & 1));
            (a & mask) | (b & !mask)
        }
        "#,
    )
    .unwrap();
    let select_clean_body = select_clean.fn_body("ct_select").unwrap();
    assert!(
        !select_clean_body.has_branch() && select_clean_body.is_branchless_integer_select(),
        "valid bitwise mask ct_select with black_box must pass"
    );
}

fn test_structured_predicates_and_return_paren_taint() {
    // 1) struct_has_repr
    let repr_src = r#"
        #[repr(align(64))]
        struct ShardCounter { hits: u64 }

        #[repr(C, packed)]
        struct WireFrameHeader { v: u8 }

        #[repr(transparent)]
        struct PackedPayloadLen(u32);

        #[cfg_attr(all(), repr(C))]
        struct AbiVtableHeader { v: u8 }
    "#;
    let p = ParsedSource::parse(repr_src).unwrap();
    assert!(p.struct_has_repr("ShardCounter", "align(64)"));
    assert!(!p.struct_has_repr("ShardCounter", "align(48)"));
    assert!(!p.struct_has_repr("ShardCounter", "C"));
    assert!(p.struct_has_repr("WireFrameHeader", "C"));
    assert!(p.struct_has_repr("WireFrameHeader", "packed"));
    assert!(p.struct_has_repr("PackedPayloadLen", "transparent"));
    assert!(p.struct_has_repr("AbiVtableHeader", "C"));

    // Decoy struct or unrelated ident `repr` must fail
    let decoy_repr = r#"
        mod decoy { #[repr(C)] struct AbiVtableHeader { v: u8 } }
        struct AbiVtableHeader { v: u8 }
    "#;
    assert!(
        !ParsedSource::parse(decoy_repr)
            .unwrap()
            .struct_has_repr("AbiVtableHeader", "C")
    );
    let fake_repr_ident = r#"
        const repr: usize = 64;
        struct ShardCounter { hits: u64 }
    "#;
    assert!(
        !ParsedSource::parse(fake_repr_ident)
            .unwrap()
            .struct_has_repr("ShardCounter", "align(64)")
    );

    // 2) struct_is_encapsulated_in_mod
    let encapsulated = r#"
        mod key_gate {
            pub struct KeyEnvelope<S> { key: [u8; 32], _s: core::marker::PhantomData<S> }
        }
        fn main() {}
    "#;
    assert!(
        ParsedSource::parse(encapsulated)
            .unwrap()
            .struct_is_encapsulated_in_mod("KeyEnvelope")
    );

    let root_level = r#"
        struct KeyEnvelope<S> { key: [u8; 32], _s: core::marker::PhantomData<S> }
        fn main() {}
    "#;
    assert!(
        !ParsedSource::parse(root_level)
            .unwrap()
            .struct_is_encapsulated_in_mod("KeyEnvelope")
    );

    let decoy_mixed_mod = r#"
        mod key_gate { pub struct KeyEnvelope(u8); }
        struct KeyEnvelope(u8);
        fn main() {}
    "#;
    assert!(
        !ParsedSource::parse(decoy_mixed_mod)
            .unwrap()
            .struct_is_encapsulated_in_mod("KeyEnvelope")
    );

    // 3) type_implements_or_derives
    let derive_and_impl_src = r#"
        #[derive(Debug, Clone)]
        struct HelperMeta(u8);

        #[cfg_attr(all(), derive(Copy))]
        struct TargetA(u32);

        struct TargetB(u32);
        impl Clone for TargetB {
            fn clone(&self) -> Self { Self(self.0) }
        }
    "#;
    let p = ParsedSource::parse(derive_and_impl_src).unwrap();
    assert!(p.type_implements_or_derives("TargetA", "Copy"));
    assert!(!p.type_implements_or_derives("TargetA", "Clone"));
    assert!(p.type_implements_or_derives("TargetB", "Clone"));
    assert!(!p.type_implements_or_derives("TargetB", "Copy"));
    assert!(p.type_implements_or_derives("HelperMeta", "Debug"));

    // 4) FnBody::contains_associated_call (direct + UFCS)
    for valid in [
        "fn fetch_one<T: for<'r> FromRow<'r>>() -> T { let row = b\"x\"; T::from_row(row) }",
        "fn fetch_one<T: for<'r> FromRow<'r>>() -> T { let row = b\"x\"; <T as FromRow>::from_row(row) }",
        "fn fetch_one<T: for<'r> FromRow<'r>>() -> T { let row = b\"x\"; <T as crate::FromRow<'_>>::from_row(row) }",
    ] {
        let p = ParsedSource::parse(valid).unwrap();
        let body = p.fn_body("fetch_one").unwrap();
        assert!(
            body.contains_associated_call("T", "from_row"),
            "contains_associated_call must accept: {valid}"
        );
    }
    let wrong_call = "fn fetch_one<T>() { Other::from_row(b\"x\"); }";
    assert!(
        !ParsedSource::parse(wrong_call)
            .unwrap()
            .fn_body("fetch_one")
            .unwrap()
            .contains_associated_call("T", "from_row")
    );

    // 5) TaintAnalyzer: short-circuit inside return { ... } and parenthesized blocks
    for leak_src in [
        r#"
        fn verify(input: &[u8]) -> bool {
            return {
                let s = compute_tag();
                s == input
            };
        }
        "#,
        r#"
        fn verify(input: &[u8]) -> bool {
            ({
                let s = compute_tag();
                s == input
            })
        }
        "#,
    ] {
        let p = ParsedSource::parse(leak_src).unwrap();
        let body = p.fn_body("verify").unwrap();
        assert!(
            body.has_short_circuit_on_secret_bindings(&["compute_tag"], &[], &["ct_eq"]),
            "TaintAnalyzer must detect short-circuit inside return/paren block: {leak_src}"
        );
    }
}

fn test_typed_taint_loop_branches_select_combinators_and_secret_flow() {
    // 1) قبول المراكمات البتّية المشروعة (`BitwiseAccumulator`) خارج الحلقات
    let valid_accumulators = [
        (
            ".fold() with ^ and | and diff == 0",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let diff = a.iter().zip(b.iter()).fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
                diff == 0
            }
            "#,
        ),
        (
            ".fold() with black_box(diff) == 0",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (*x ^ *y));
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            ".fold() with black_box(diff).eq(&0)",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let diff = a.iter().zip(b).fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
                std::hint::black_box(diff).eq(&0)
            }
            "#,
        ),
        (
            "Expr::Assign diff = diff | (x ^ y) in for-zip loop",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    diff = diff | (x ^ y);
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "Expr::Assign diff = diff | (a[i] ^ b[i]) and local black_box binding",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    diff = diff | (a[i] ^ b[i]);
                }
                let final_diff = std::hint::black_box(diff);
                final_diff == 0
            }
            "#,
        ),
        (
            "match on non-secret with bitwise accumulator inside arm",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                match a.len() == b.len() {
                    false => false,
                    true => {
                        let diff = a.iter().zip(b).fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
                        std::hint::black_box(diff) == 0
                    }
                }
            }
            "#,
        ),
        (
            "macro block containing bitwise accumulator",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let diff = a.iter().zip(b).fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
                dbg!(std::hint::black_box(diff) == 0)
            }
            "#,
        ),
        (
            "ct_eq_sample for-zip bitwise OR accumulator with black_box",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() {
                    return false;
                }
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    diff |= x ^ y;
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
    ];
    for (label, src) in valid_accumulators {
        let parsed = ParsedSource::parse(src).expect("valid accumulator snippet");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            !body.has_short_circuit_on_params(&[]),
            "valid BitwiseAccumulator `{label}` must be accepted"
        );
    }

    // 2) رفض black_box على الشرائح السرّية وجميع أساليب القصر الجديدة وصيغها المؤهّلة
    let new_short_circuit_bypasses = [
        ("black_box(a) == b", "std::hint::black_box(a) == b"),
        ("black_box(a).eq(b)", "std::hint::black_box(a).eq(b)"),
        ("a.starts_with(b)", "a.starts_with(b)"),
        ("a.ends_with(b)", "a.ends_with(b)"),
        ("a.strip_prefix(b)", "a.strip_prefix(b) == Some(&[][..])"),
        ("a.strip_suffix(b)", "a.strip_suffix(b) == Some(&[][..])"),
        ("UFCS <[u8]>::starts_with", "<[u8]>::starts_with(a, b)"),
        (
            "UFCS <[u8]>::strip_prefix",
            "<[u8]>::strip_prefix(a, b).is_some()",
        ),
        (
            "iter .rfind()",
            "a.iter().zip(b).rfind(|(x, y)| x != y).is_none()",
        ),
        (
            "iter .rposition()",
            "a.iter().zip(b).rposition(|(x, y)| x != y).is_none()",
        ),
        (
            "iter .filter().next()",
            "a.iter().zip(b).filter(|(x, y)| x != y).next().is_none()",
        ),
        (
            "iter .take_while()",
            "a.iter().zip(b).take_while(|(x, y)| x == y).count() == a.len()",
        ),
        (
            "iter .skip_while()",
            "a.iter().zip(b).skip_while(|(x, y)| x == y).next().is_none()",
        ),
        (
            "Iterator::filter",
            "core::iter::Iterator::filter(a.iter().zip(b), |(x, y)| x != y).next().is_none()",
        ),
        (
            "DoubleEndedIterator::rfind",
            "core::iter::DoubleEndedIterator::rfind(&mut a.iter().zip(b), |(x, y)| x != y).is_none()",
        ),
    ];
    for (label, expr) in new_short_circuit_bypasses {
        let src = format!("fn ct_eq(a: &[u8], b: &[u8]) -> bool {{ {expr} }}");
        let parsed = ParsedSource::parse(&src).expect("valid bypass snippet");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "short-circuit bypass `{label}` must be rejected"
        );
    }

    // 3) كشف التفرّع الشرطي على الأسرار أو تعابير XOR المركّبة داخل الحلقات و .fold()
    let loop_branch_bypasses = [
        (
            "if (a[i] ^ b[i]) != 0 inside for loop",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    if (a[i] ^ b[i]) != 0 {
                        diff |= 1;
                    }
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "match a[i] ^ b[i] inside for loop",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    match a[i] ^ b[i] {
                        0 => {}
                        _ => diff |= 1,
                    }
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "if diff != 0 inside for loop",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    diff |= a[i] ^ b[i];
                    if diff != 0 {
                        diff = 1;
                    }
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "while loop condition referencing secret XOR",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut i = 0;
                while i < a.len() && (a[i] ^ b[i]) == 0 {
                    i += 1;
                }
                i == a.len()
            }
            "#,
        ),
        (
            "if branch inside .fold() closure",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let diff = a.iter().zip(b).fold(0u8, |acc, (&x, &y)| {
                    if (x ^ y) != 0 { 1 } else { acc }
                });
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "macro-wrapped loop branch on secret XOR",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = 0u8;
                for i in 0..a.len() {
                    dbg!(if (a[i] ^ b[i]) != 0 { diff |= 1; });
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
    ];
    for (label, src) in loop_branch_bypasses {
        let parsed = ParsedSource::parse(src).expect("valid loop-branch bypass");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "loop secret-branch bypass `{label}` must be rejected"
        );
    }

    // 4) توسيع has_index_or_loop_or_bool_combinator لرفض مركّبات Option/Result وفهرسة المكررات
    let select_combinator_bypasses = [
        ("checked_sub + map_or", "c.checked_sub(1).map_or(b, |_| a)"),
        (
            "checked_sub + map_or_else",
            "c.checked_sub(1).map_or_else(|| b, |_| a)",
        ),
        ("unwrap_or", "Some(a).unwrap_or(b)"),
        ("unwrap_or_else", "Some(a).unwrap_or_else(|| b)"),
        (
            "into_iter + nth",
            "[b, a].into_iter().nth(usize::from(c & 1)).unwrap()",
        ),
        (
            "iter + nth",
            "*[b, a].iter().nth(usize::from(c & 1)).unwrap()",
        ),
        (
            "Option::map_or UFCS",
            "Option::map_or(u8::checked_sub(c, 1), b, |_| a)",
        ),
        (
            "Iterator::nth UFCS",
            "Iterator::nth(&mut IntoIterator::into_iter([b, a]), usize::from(c & 1)).unwrap()",
        ),
    ];
    for (label, expr) in select_combinator_bypasses {
        let src = format!("fn ct_select(c: u8, a: u8, b: u8) -> u8 {{ {expr} }}");
        let parsed = ParsedSource::parse(&src).expect("valid ct_select combinator bypass");
        let body = parsed.fn_body("ct_select").expect("ct_select body");
        assert!(
            !body.is_branchless_integer_select(),
            "ct_select combinator bypass `{label}` must be rejected"
        );
    }

    // 5) التحقق من تدفّق الوسيط السرّي `has_call_with_secret_arg` وإحباط الاستدعاءات الوهمية
    let real_flow = ParsedBlock::parse(
        r#"
        let tag = compute_educational_gateway_tag(key, &transcript);
        if !ct_eq(&tag, mac) { return false; }
        let pkce_buf = SecretBuf::new(*policy.expected_pkce_digest);
        pkce_buf.constant_time_eq(&actual_pkce)
        "#,
    )
    .unwrap();
    assert!(real_flow.as_body().has_call_with_secret_arg(
        &["ct_eq", "constant_time_eq"],
        &["compute_educational_gateway_tag"],
        &[],
    ));
    assert!(real_flow.as_body().has_call_with_secret_arg(
        &["ct_eq", "constant_time_eq", "ct_verify_pkce_s256_digest"],
        &[],
        &["expected_pkce_digest"],
    ));

    let decoy_flow = ParsedBlock::parse(
        r#"
        let _tag = compute_educational_gateway_tag(key, &transcript);
        let _ = ct_eq(&[0u8; 32], &[0u8; 32]);
        let _ = ct_eq(&[1u8; 32], &[1u8; 32]);
        "#,
    )
    .unwrap();
    assert!(!decoy_flow.as_body().has_call_with_secret_arg(
        &["ct_eq", "constant_time_eq"],
        &["compute_educational_gateway_tag"],
        &[],
    ));
    assert!(!decoy_flow.as_body().has_call_with_secret_arg(
        &["ct_eq", "constant_time_eq", "ct_verify_pkce_s256_digest"],
        &[],
        &["expected_pkce_digest"],
    ));
}

fn test_part3_taint_let_else_ordering_iterators_closures_nested_fn_and_reduce() {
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

fn test_branchless_select_allowlist_and_depth_independent_taint() {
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

fn test_hardened_cfg_attr_indirect_taint_zeroize_where_sealed_and_ufcs_len() {
    // 1) Recursive Kleene 3-valued cfg_attr evaluation
    let cfg_attr_prod_split = r#"
#[cfg_attr(true, cfg(not(test)))]
pub fn split_fn() {}
"#;
    assert!(
        ParsedSource::parse(cfg_attr_prod_split).is_err(),
        "#[cfg_attr(true, cfg(not(test)))] must be rejected as a prod/test split"
    );

    let cfg_attr_nested_split = r#"
#[cfg_attr(true, cfg_attr(all(), cfg(not(test))))]
pub fn nested_split_fn() {}
"#;
    assert!(
        ParsedSource::parse(cfg_attr_nested_split).is_err(),
        "nested #[cfg_attr(true, cfg_attr(all(), cfg(not(test))))] must be rejected"
    );

    let cfg_attr_test_false_split = r#"
#[cfg_attr(test, cfg(false))]
pub fn test_false_split() {}
"#;
    assert!(
        ParsedSource::parse(cfg_attr_test_false_split).is_err(),
        "#[cfg_attr(test, cfg(false))] is equivalent to cfg(not(test)) and must be rejected"
    );

    let cfg_attr_decoy = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    #[cfg_attr(true, cfg(false))]
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0); }
    }
    #[cfg_attr(true, cfg_attr(all(), cfg(false)))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    let parsed_decoy = ParsedSource::parse(cfg_attr_decoy).expect("cfg_attr decoy parses");
    let decoy_body = parsed_decoy
        .fn_body("zeroize_bytes")
        .expect("zeroize_bytes");
    assert!(
        !decoy_body.has_volatile_zeroize_in_loop("buf"),
        "#[cfg_attr(true, cfg(false))] decoy loop must be stripped"
    );
    assert!(
        !decoy_body.has_compiler_fence_seq_cst(),
        "nested #[cfg_attr(true, cfg_attr(all(), cfg(false)))] decoy fence must be stripped"
    );

    let cfg_attr_false_outer_kept = r#"
#[cfg_attr(false, cfg(false))]
pub fn kept_fn() -> u32 { 7 }
"#;
    let parsed_kept =
        ParsedSource::parse(cfg_attr_false_outer_kept).expect("false outer cfg_attr kept");
    assert!(
        parsed_kept.fn_body("kept_fn").is_some(),
        "#[cfg_attr(false, cfg(false))] does not emit cfg(false) and must be kept"
    );

    for (label, src) in [
        (
            "unknown outer cfg_attr emitting cfg(not(test))",
            "#[cfg_attr(unix, cfg(not(test)))]\npub fn f() {}",
        ),
        (
            "unknown outer cfg_attr emitting cfg(false)",
            "#[cfg_attr(unix, cfg(false))]\npub fn f() {}",
        ),
        (
            "unknown outer cfg_attr emitting cfg(test)",
            "#[cfg_attr(unix, cfg(test))]\npub fn f() {}",
        ),
        (
            "nested unknown outer cfg_attr emitting cfg(false)",
            "#[cfg_attr(unix, cfg_attr(true, cfg(false)))]\npub fn f() {}",
        ),
    ] {
        assert!(
            ParsedSource::parse(src).is_err(),
            "{label} must fail closed"
        );
    }

    // 2) Container-aware closure & fn-pointer taint propagation + fail-closed indirect calls
    let indirect_and_closure_bypasses = [
        (
            "tuple-field indirect fn call (f.0)(a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = (<[u8]>::eq, 0u8);
                (f.0)(a, b)
            }
            "#,
        ),
        (
            "array-indexed indirect fn call [<[u8]>::eq][0](a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                [<[u8]>::eq][0](a, b)
            }
            "#,
        ),
        (
            "rebound closure let g = f; g(a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let g = f;
                g(a, b)
            }
            "#,
        ),
        (
            "nested block rebound closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                {
                    let g = f;
                    g(a, b)
                }
            }
            "#,
        ),
        (
            "tuple-stored closure extracted via destructuring",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let pair = (|x: &[u8], y: &[u8]| x == y, 0u8);
                let (g, _) = pair;
                g(a, b)
            }
            "#,
        ),
        (
            "array-stored closure extracted via index",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let arr = [f];
                let g = arr[0];
                g(a, b)
            }
            "#,
        ),
        (
            "struct-stored fn pointer extracted via field",
            r#"
            struct Holder { cmp: fn(&[u8], &[u8]) -> bool }
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let h = Holder { cmp: <[u8]>::eq };
                let g = h.cmp;
                g(a, b)
            }
            "#,
        ),
        (
            "reference-stored closure invoked via deref",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let r = &f;
                (*r)(a, b)
            }
            "#,
        ),
        (
            "reassigned local closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let mut g = |_: &[u8], _: &[u8]| false;
                g = f;
                g(a, b)
            }
            "#,
        ),
    ];
    for (label, src) in indirect_and_closure_bypasses {
        let parsed = ParsedSource::parse(src).expect("bypass snippet parses");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "bypass `{label}` must be rejected by taint analysis"
        );
    }

    // 3) Buffer-bound volatile zeroize loops & non-volatile buf writes
    let empty_range_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            for _ in 0..0 {
                unsafe { core::ptr::write_volatile(buf.as_mut_ptr(), 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("empty range zeroize parses");
    assert!(
        !empty_range_zeroize
            .fn_body("zeroize_bytes")
            .unwrap()
            .has_volatile_zeroize_in_loop("buf"),
        "for _ in 0..0 volatile loop must fail has_volatile_zeroize_in_loop"
    );

    let const_range_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            for _ in 0..1 {
                unsafe { core::ptr::write_volatile(buf.as_mut_ptr(), 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("const range zeroize parses");
    assert!(
        !const_range_zeroize
            .fn_body("zeroize_bytes")
            .unwrap()
            .has_volatile_zeroize_in_loop("buf"),
        "unbound 0..1 volatile loop must fail has_volatile_zeroize_in_loop"
    );

    let non_volatile_plus_volatile = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = 0;
            }
            for b in buf.iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("mixed non-volatile zeroize parses");
    assert!(
        non_volatile_plus_volatile
            .fn_body("zeroize_bytes")
            .unwrap()
            .has_non_volatile_write_to_buf("buf"),
        "non-volatile *b = 0 write must be detected by has_non_volatile_write_to_buf"
    );

    let valid_len_bound_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            let n = buf.len();
            let ptr = buf.as_mut_ptr();
            for i in 0..n {
                unsafe { core::ptr::write_volatile(ptr.add(i), 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("len-bound zeroize parses");
    let valid_len_body = valid_len_bound_zeroize.fn_body("zeroize_bytes").unwrap();
    assert!(
        valid_len_body.has_volatile_zeroize_in_loop("buf")
            && !valid_len_body.has_non_volatile_write_to_buf("buf"),
        "valid len-bound volatile zeroize loop must pass"
    );

    let valid_while_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            let mut i = 0usize;
            while i < buf.len() {
                unsafe { core::ptr::write_volatile(buf.as_mut_ptr().add(i), 0); }
                i += 1;
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("while zeroize parses");
    let valid_while_body = valid_while_zeroize.fn_body("zeroize_bytes").unwrap();
    assert!(
        valid_while_body.has_volatile_zeroize_in_loop("buf")
            && !valid_while_body.has_non_volatile_write_to_buf("buf"),
        "valid while-loop volatile zeroize must pass"
    );

    // 4) Rust 2024 where-clause trait sealing
    let where_sealed_ok = r#"
mod sealed {
    pub trait Sealed {}
}
pub trait TokenVerifier
where
    Self: sealed::Sealed,
{
    fn verify(&self, token: &[u8]) -> bool;
}
"#;
    assert!(
        check_verifier_sealing(where_sealed_ok).is_ok(),
        "valid Rust 2024 `where Self: sealed::Sealed` verifier trait must pass"
    );

    let where_sealed_leaked = r#"
mod sealed {
    pub trait Sealed {}
}
pub use sealed::Sealed;
pub trait TokenVerifier
where
    Self: sealed::Sealed,
{
    fn verify(&self, token: &[u8]) -> bool;
}
"#;
    let leaked_findings = audit_verifier_sealing(where_sealed_leaked).expect("leaked parses");
    assert!(
        leaked_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait),
        "where-clause Sealed trait with public re-export must be flagged"
    );

    let where_sealed_wrong_ty = r#"
mod sealed {
    pub trait Sealed {}
}
pub trait TokenVerifier<T>
where
    T: sealed::Sealed,
{
    fn verify(&self, token: &T) -> bool;
}
"#;
    let wrong_ty_findings = audit_verifier_sealing(where_sealed_wrong_ty).expect("wrong ty parses");
    assert!(
        wrong_ty_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait),
        "`where T: sealed::Sealed` does not seal Self and must be flagged"
    );

    // 5) UFCS slice length exemption (<[u8]>::len(a) and <[u8]>::is_empty(a))
    let ufcs_len_safe = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if <[u8]>::len(a) != <[u8]>::len(b) {
                return false;
            }
            if <[u8]>::is_empty(a) {
                return true;
            }
            let mut diff = 0u8;
            for i in 0..<[u8]>::len(a) {
                diff |= a[i] ^ b[i];
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .expect("UFCS slice len parses");
    assert!(
        !ufcs_len_safe
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "UFCS `<[u8]>::len(a)` and `<[u8]>::is_empty(a)` must be exempted from secret taint"
    );

    let ufcs_other_call_unsafe = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if <[u8]>::eq(a, b) {
                return true;
            }
            false
        }
        "#,
    )
    .expect("UFCS eq parses");
    assert!(
        ufcs_other_call_unsafe
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "UFCS `<[u8]>::eq(a, b)` must remain rejected"
    );
}

fn test_unsafe_call_with_all_tainted_args() {
    // 1) Free-function read_volatile / write_volatile inside unsafe block
    let free_fn_valid = ParsedSource::parse(
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let p = addr;
            unsafe { core::ptr::read_volatile(p) }
        }
        pub unsafe fn mmio_write(addr: *mut u32, val: u32) {
            let p = addr;
            let v = val;
            unsafe { core::ptr::write_volatile(p, v) }
        }
        "#,
    )
    .expect("free_fn_valid parses");
    assert!(
        free_fn_valid
            .fn_body("mmio_read")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&["addr"]]),
        "free-function read_volatile with tainted addr inside unsafe block must pass"
    );
    assert!(
        free_fn_valid
            .fn_body("mmio_write")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["write_volatile"], &[&["addr"], &["val"]]),
        "free-function write_volatile with tainted addr and val inside unsafe block must pass"
    );

    // 2) Pointer method calls (receiver + args) and nested unsafe blocks
    let method_valid = ParsedSource::parse(
        r#"
        impl Reg {
            pub fn read(&self) -> u32 {
                let p = self.inner.get();
                unsafe { unsafe { p.read_volatile() } }
            }
            pub fn write(&mut self, val: u32) {
                unsafe { self.inner.get().write_volatile(val) }
            }
        }
        "#,
    )
    .expect("method_valid parses");
    assert!(
        method_valid
            .fn_body("read")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&["self"]]),
        "pointer method read_volatile on receiver derived from self inside unsafe must pass"
    );
    assert!(
        method_valid
            .fn_body("write")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["write_volatile"], &[&["self"], &["val"]]),
        "pointer method write_volatile with receiver from self and val arg inside unsafe must pass"
    );

    // 3) Inner-block shadow rollback restores outer seed taint
    let shadow_rollback = ParsedBlock::parse(
        r#"
        let _before = 0u32;
        {
            let addr = dummy;
            let _ = addr;
        }
        unsafe { core::ptr::write_volatile(addr, val) }
        "#,
    )
    .expect("shadow_rollback parses");
    assert!(
        shadow_rollback
            .as_body()
            .has_unsafe_call_with_all_tainted_args(&["write_volatile"], &[&["addr"], &["val"]]),
        "outer seed taint must be restored after inner shadowing block exits"
    );

    // 4) Negative bypasses that must all be rejected
    let bypass_cases = [
        (
            "call outside unsafe block after decoy unsafe",
            r#"
            unsafe { let _ = 1; }
            core::ptr::write_volatile(addr, val);
            "#,
        ),
        (
            "call inside closure within unsafe block without inner unsafe",
            r#"
            unsafe {
                let f = || core::ptr::write_volatile(addr, val);
                f();
            }
            "#,
        ),
        (
            "dummy pointer with tainted val",
            r#"
            let mut dummy = 0u32;
            unsafe { core::ptr::write_volatile(&raw mut dummy, val) };
            "#,
        ),
        (
            "tainted pointer with dummy val",
            r#"
            unsafe { core::ptr::write_volatile(addr, 0u32) };
            "#,
        ),
        (
            "split across two separate write_volatile calls",
            r#"
            let mut dummy = 0u32;
            unsafe {
                core::ptr::write_volatile(addr, 0u32);
                core::ptr::write_volatile(&raw mut dummy, val);
            }
            "#,
        ),
        (
            "both seeds packed into one argument while pointer is dummy",
            r#"
            let mut dummy = 0u32;
            let mixed = (addr as usize) as u32 ^ val;
            unsafe { core::ptr::write_volatile(&raw mut dummy, mixed) };
            "#,
        ),
        (
            "local shadowing overwrites addr seed",
            r#"
            let mut dummy = 0u32;
            let addr = &raw mut dummy;
            unsafe { core::ptr::write_volatile(addr, val) };
            "#,
        ),
        (
            "local shadowing overwrites val seed",
            r#"
            let val = 0u32;
            unsafe { addr.write_volatile(val) };
            "#,
        ),
        (
            "raw deref taint laundering via &mut local",
            r#"
            let mut local = unsafe { *addr };
            unsafe { core::ptr::write_volatile(&mut local, val) };
            "#,
        ),
        (
            "stack local &raw mut local tainted via ptr cast",
            r#"
            let mut local = (addr as usize) as u32;
            unsafe { core::ptr::write_volatile(&raw mut local, val) };
            "#,
        ),
        (
            "non-volatile *addr = val alongside decoy write_volatile",
            r#"
            unsafe {
                *addr = val;
                core::ptr::write_volatile(addr, val);
            }
            "#,
        ),
    ];
    for (desc, body_src) in bypass_cases {
        let block = ParsedBlock::parse(body_src).expect("bypass snippet parses");
        assert!(
            !block
                .as_body()
                .has_unsafe_call_with_all_tainted_args(&["write_volatile"], &[&["addr"], &["val"]]),
            "has_unsafe_call_with_all_tainted_args must reject bypass ({desc})"
        );
    }

    // 5) Empty seed groups must return false
    assert!(
        !free_fn_valid
            .fn_body("mmio_read")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[]),
        "empty required_seed_groups must return false"
    );
    assert!(
        !free_fn_valid
            .fn_body("mmio_read")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&[]]),
        "empty seed group inside required_seed_groups must return false"
    );
}

pub fn run() {
    test_nested_secret_shadowing_and_early_return_rollback();
    test_unified_ct_taint_analysis_and_branchless_select();
    test_structured_predicates_and_return_paren_taint();
    test_typed_taint_loop_branches_select_combinators_and_secret_flow();
    test_part3_taint_let_else_ordering_iterators_closures_nested_fn_and_reduce();
    test_branchless_select_allowlist_and_depth_independent_taint();
    test_hardened_cfg_attr_indirect_taint_zeroize_where_sealed_and_ufcs_len();
    test_unsafe_call_with_all_tainted_args();
}
