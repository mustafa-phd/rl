//! Regression tests for exhaustive `syn::visit::Visit` traversal and early-return
//! constant-time short-circuit detection in `audit_mac_verifier_ct`.

use ex_guard_audit::{ParsedSource, audit_mac_verifier_ct};

pub fn run() {
    flags_short_circuit_inside_all_expression_forms();
    flags_early_return_and_branch_ct_short_circuits();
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
        let findings = audit_mac_verifier_ct(&parsed);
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
        let findings = audit_mac_verifier_ct(&parsed);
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
        let findings = audit_mac_verifier_ct(&parsed);
        assert!(
            findings.is_empty(),
            "audit_mac_verifier_ct must accept ({desc}), got: {findings:?}"
        );
    }
}
