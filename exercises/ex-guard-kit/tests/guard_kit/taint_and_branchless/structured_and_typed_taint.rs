#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};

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

fn test_typed_taint_bitwise_accumulators() {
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
}

fn test_typed_taint_black_box_and_loop_branches() {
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
}

fn test_typed_taint_select_combinators_and_secret_flow() {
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

pub(super) fn run() {
    test_structured_predicates_and_return_paren_taint();
    test_typed_taint_bitwise_accumulators();
    test_typed_taint_black_box_and_loop_branches();
    test_typed_taint_select_combinators_and_secret_flow();
}
