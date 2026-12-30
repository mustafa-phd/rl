//! Regression tests for exhaustive `syn::visit::Visit` traversal and early-return
//! constant-time short-circuit detection in `audit_mac_verifier_ct`.

use ex_guard_audit::{ParsedSource, audit_mac_verifier_ct};

pub fn run() {
    flags_short_circuit_inside_all_expression_forms();
    flags_early_return_and_branch_ct_short_circuits();
    flags_try_let_else_and_lazy_combinator_ct_short_circuits();
    accepts_constant_time_choice_and_single_check_controls();
}

fn flags_short_circuit_inside_all_expression_forms() {
    let bypasses = [
        (
            "Expr::Assign",
            r#"
            pub fn verify_mac_assign(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let mut ok = false;
                ok = constant_time_eq(a, b) && constant_time_eq(c, d);
                ok
            }
            "#,
        ),
        (
            "Expr::Assign local tracking across statements",
            r#"
            pub fn verify_mac_assign_local(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let mut ok = false;
                ok = constant_time_eq(a, b);
                ok && constant_time_eq(c, d)
            }
            "#,
        ),
        (
            "Expr::Loop",
            r#"
            pub fn verify_mac_loop(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                loop {
                    break constant_time_eq(a, b) && constant_time_eq(c, d);
                }
            }
            "#,
        ),
        (
            "Expr::While",
            r#"
            pub fn verify_mac_while(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let mut done = false;
                let mut ok = false;
                while !done {
                    ok = constant_time_eq(a, b) || constant_time_eq(c, d);
                    done = true;
                }
                ok
            }
            "#,
        ),
        (
            "Expr::ForLoop",
            r#"
            pub fn verify_mac_for(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let mut ok = false;
                for _ in 0..1 {
                    ok = constant_time_eq(a, b) && constant_time_eq(c, d);
                }
                ok
            }
            "#,
        ),
        (
            "Expr::Closure",
            r#"
            pub fn verify_mac_closure(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let check = || constant_time_eq(a, b) && constant_time_eq(c, d);
                check()
            }
            "#,
        ),
        (
            "Expr::Tuple",
            r#"
            pub fn verify_mac_tuple(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let t = (constant_time_eq(a, b) && constant_time_eq(c, d), 1u8);
                t.0
            }
            "#,
        ),
        (
            "Expr::Array and Expr::Index",
            r#"
            pub fn verify_mac_array(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                [constant_time_eq(a, b) && constant_time_eq(c, d)][0]
            }
            "#,
        ),
        (
            "Expr::Struct and Expr::Field",
            r#"
            struct Flag { ok: bool }
            pub fn verify_mac_struct(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                (Flag { ok: constant_time_eq(a, b) && constant_time_eq(c, d) }).ok
            }
            "#,
        ),
        (
            "Expr::Unsafe",
            r#"
            pub fn verify_mac_unsafe(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                unsafe { constant_time_eq(a, b) && constant_time_eq(c, d) }
            }
            "#,
        ),
        (
            "Expr::Try",
            r#"
            fn wrap(v: bool) -> Result<bool, ()> { Ok(v) }
            pub fn verify_mac_try(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Result<bool, ()> {
                Ok(wrap(constant_time_eq(a, b) && constant_time_eq(c, d))?)
            }
            "#,
        ),
        (
            "Expr::Repeat",
            r#"
            pub fn verify_mac_repeat(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                [constant_time_eq(a, b) && constant_time_eq(c, d); 1][0]
            }
            "#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse ct bypass");
        let findings = audit_mac_verifier_ct(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "mac_verifier_short_circuit_ct"),
            "audit_mac_verifier_ct must flag ({desc}), got: {findings:?}"
        );
    }
}

fn flags_early_return_and_branch_ct_short_circuits() {
    let bypasses = [
        (
            "if !constant_time_eq(a, b) { return false; } followed by constant_time_eq(c, d)",
            r#"
            pub fn verify_mac_early_return(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                if !constant_time_eq(a, b) {
                    return false;
                }
                constant_time_eq(c, d)
            }
            "#,
        ),
        (
            "local-bound CT result in early-return if followed by second CT check",
            r#"
            pub fn verify_mac_local_early_return(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let first_ok = constant_time_eq(a, b);
                if !first_ok {
                    return false;
                }
                constant_time_eq(c, d)
            }
            "#,
        ),
        (
            "match early-return on CT result followed by second CT check",
            r#"
            pub fn verify_mac_match_early_return(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                match constant_time_eq(a, b) {
                    false => return false,
                    true => {}
                }
                constant_time_eq(c, d)
            }
            "#,
        ),
        (
            "early break in loop on CT result followed by second CT check",
            r#"
            pub fn verify_mac_loop_break(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let mut ok = false;
                for _ in 0..1 {
                    if !constant_time_eq(a, b) {
                        break;
                    }
                    ok = constant_time_eq(c, d);
                }
                ok
            }
            "#,
        ),
        (
            "early continue in loop on CT result followed by second CT check",
            r#"
            pub fn verify_mac_loop_continue(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let mut ok = true;
                for _ in 0..1 {
                    if !constant_time_eq(a, b) {
                        ok = false;
                        continue;
                    }
                    ok &= constant_time_eq(c, d);
                }
                ok
            }
            "#,
        ),
        (
            "asymmetric if/else executing second CT check only when first succeeds",
            r#"
            pub fn verify_mac_asymmetric_if(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                if constant_time_eq(a, b) {
                    constant_time_eq(c, d)
                } else {
                    false
                }
            }
            "#,
        ),
        (
            "asymmetric match executing second CT check only on true arm",
            r#"
            pub fn verify_mac_asymmetric_match(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                match constant_time_eq(a, b) {
                    true => constant_time_eq(c, d),
                    false => false,
                }
            }
            "#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse early-return bypass");
        let findings = audit_mac_verifier_ct(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "mac_verifier_short_circuit_ct"),
            "audit_mac_verifier_ct must flag ({desc}), got: {findings:?}"
        );
    }
}

fn flags_try_let_else_and_lazy_combinator_ct_short_circuits() {
    let bypasses = [
        (
            "sequential ? on verify_slice",
            r#"
            pub fn verify_mac_try_seq(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Result<(), ()> {
                verify_slice(a, b)?;
                verify_slice(c, d)?;
                Ok(())
            }
            "#,
        ),
        (
            "let _ = verify_slice(...)?; followed by second CT check",
            r#"
            pub fn verify_mac_let_try(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Result<(), ()> {
                let _ = verify_slice(a, b)?;
                verify_slice(c, d)
            }
            "#,
        ),
        (
            "verify_slice(...).map_err(...)?; followed by second CT check",
            r#"
            pub fn verify_mac_map_err_try(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Result<(), ()> {
                verify_slice(a, b).map_err(|_| ())?;
                verify_slice(c, d)
            }
            "#,
        ),
        (
            "let-else on verify_slice followed by second CT check",
            r#"
            pub fn verify_mac_let_else(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Result<(), ()> {
                let Ok(()) = verify_slice(a, b) else {
                    return Err(());
                };
                verify_slice(c, d)
            }
            "#,
        ),
        (
            "and_then lazy combinator short-circuiting second CT check",
            r#"
            pub fn verify_mac_and_then(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Result<(), ()> {
                verify_slice(a, b).and_then(|_| verify_slice(c, d))
            }
            "#,
        ),
        (
            "or_else lazy combinator short-circuiting second CT check",
            r#"
            pub fn verify_mac_or_else(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Result<(), ()> {
                verify_slice(a, b).or_else(|_| verify_slice(c, d))
            }
            "#,
        ),
        (
            "map lazy combinator short-circuiting second CT check",
            r#"
            pub fn verify_mac_map(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Result<bool, ()> {
                verify_slice(a, b).map(|_| constant_time_eq(c, d))
            }
            "#,
        ),
        (
            "unwrap_or_else lazy combinator short-circuiting second CT check",
            r#"
            pub fn verify_mac_unwrap_or_else(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                verify_slice(a, b).map(|_| true).unwrap_or_else(|_| constant_time_eq(c, d))
            }
            "#,
        ),
        (
            "ok().filter() lazy combinator short-circuiting second CT check",
            r#"
            pub fn verify_mac_filter(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Option<()> {
                verify_slice(a, b).ok().filter(|_| constant_time_eq(c, d))
            }
            "#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse try/let-else/combinator bypass");
        let findings = audit_mac_verifier_ct(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "mac_verifier_short_circuit_ct"),
            "audit_mac_verifier_ct must flag ({desc}), got: {findings:?}"
        );
    }
}

fn accepts_constant_time_choice_and_single_check_controls() {
    let valid_cases = [
        (
            "single verify_slice with ? and no second CT check",
            r#"
            pub fn verify_mac_single_try(a: &[u8], b: &[u8]) -> Result<(), ()> {
                verify_slice(a, b)?;
                Ok(())
            }
            "#,
        ),
        (
            "eager .and() combining precomputed CT results",
            r#"
            pub fn verify_mac_eager_and(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Result<(), ()> {
                let r1 = verify_slice(a, b);
                let r2 = verify_slice(c, d);
                r1.and(r2)
            }
            "#,
        ),
        (
            "bitwise Choice composition with ct_eq",
            r#"
            pub fn verify_mac_choice(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                (a.ct_eq(b) & c.ct_eq(d)).into()
            }
            "#,
        ),
        (
            "bitwise Choice composition assigned to local",
            r#"
            pub fn verify_mac_choice_assign(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let mut ok = false;
                ok = bool::from(constant_time_eq_choice(a, b) & constant_time_eq_choice(c, d));
                ok
            }
            "#,
        ),
        (
            "single CT check with early return and no subsequent CT check",
            r#"
            pub fn verify_mac_single(a: &[u8], b: &[u8], now_unix: u64, expires_at: u64) -> bool {
                if !constant_time_eq(a, b) {
                    return false;
                }
                now_unix < expires_at
            }
            "#,
        ),
        (
            "both CT checks evaluated unconditionally before early return",
            r#"
            pub fn verify_mac_precomputed(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
                let ok1 = constant_time_eq(a, b);
                let ok2 = constant_time_eq(c, d);
                if !ok1 {
                    return false;
                }
                ok2
            }
            "#,
        ),
    ];

    for (desc, src) in valid_cases {
        let parsed = ParsedSource::parse(src).expect("parse valid ct control");
        let findings = audit_mac_verifier_ct(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings.is_empty(),
            "audit_mac_verifier_ct must accept ({desc}), got: {findings:?}"
        );
    }
}
