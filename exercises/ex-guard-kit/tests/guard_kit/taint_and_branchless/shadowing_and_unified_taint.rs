#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};

fn test_nested_secret_shadowing_and_raii_rollback() {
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
}

fn test_let_else_rollback_and_scope_isolation() {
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

fn test_unified_ct_taint_aliases() {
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
}

fn test_unified_ct_taint_assigns() {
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
}

fn test_unified_ct_taint_methods_len_and_select() {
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

pub(super) fn run() {
    test_nested_secret_shadowing_and_raii_rollback();
    test_let_else_rollback_and_scope_isolation();
    test_unified_ct_taint_aliases();
    test_unified_ct_taint_assigns();
    test_unified_ct_taint_methods_len_and_select();
}
