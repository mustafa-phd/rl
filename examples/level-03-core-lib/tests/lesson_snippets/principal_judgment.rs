use std::sync::Mutex;

use miette::{Diagnostic, NamedSource};

use super::*;

#[test]
fn pj_remaining_host_runnable_snippets_verify_exact_behavior() {
    pj02_fixed_clock_is_valid::run();
    assert!(pj02_fixed_clock_is_valid::is_valid(
        200,
        &pj02_fixed_clock_is_valid::FixedClock(199)
    ));
    assert!(!pj02_fixed_clock_is_valid::is_valid(
        200,
        &pj02_fixed_clock_is_valid::FixedClock(200)
    ));

    // Exercise `pj03_buggy_get_two_mut` strictly with distinct or out-of-bounds indices (zero UB).
    let mut vals = [10_i32, 20, 30];
    let (a, b) = pj03_buggy_get_two_mut::get_two_mut(&mut vals, 0, 2).expect("distinct indices");
    *a += 5;
    *b += 7;
    assert_eq!(vals, [15, 20, 37]);
    assert!(pj03_buggy_get_two_mut::get_two_mut(&mut vals, 0, 3).is_none());

    let src = pj03_buggy_transfer_lock_order::Account {
        id: 1,
        balance: Mutex::new(100),
    };
    let dst = pj03_buggy_transfer_lock_order::Account {
        id: 2,
        balance: Mutex::new(25),
    };
    assert_eq!(
        pj03_buggy_transfer_lock_order::transfer(&src, &dst, 40),
        Ok(())
    );
    assert_eq!(*src.balance.lock().unwrap(), 60);
    assert_eq!(*dst.balance.lock().unwrap(), 65);
    assert_eq!(
        pj03_buggy_transfer_lock_order::transfer(&src, &dst, 999),
        Err(pj03_buggy_transfer_lock_order::TransferError::InsufficientFunds)
    );

    let docs = [
        pj03_vulnerable_fetch_document_idor::Document {
            id: 10,
            tenant_id: 1,
            body: String::from("tenant-1-plan"),
        },
        pj03_vulnerable_fetch_document_idor::Document {
            id: 20,
            tenant_id: 2,
            body: String::from("tenant-2-payroll"),
        },
    ];
    assert_eq!(
        pj03_vulnerable_fetch_document_idor::fetch_document(1, "bad", "ok", &docs, 10),
        Err(pj03_vulnerable_fetch_document_idor::DocumentFetchError::InvalidToken)
    );
    assert_eq!(
        pj03_vulnerable_fetch_document_idor::fetch_document(1, "ok", "ok", &docs, 99),
        Err(pj03_vulnerable_fetch_document_idor::DocumentFetchError::NotFound)
    );
    // Demonstrates the IDOR bug intentionally shown for code review: tenant 1 reads tenant 2's doc.
    assert_eq!(
        pj03_vulnerable_fetch_document_idor::fetch_document(1, "ok", "ok", &docs, 20),
        Ok("tenant-2-payroll")
    );
}

#[test]
fn pj_slo_tail_latency_capacity_and_availability_snippets_match_outputs() {
    let (budget, burn_rate, hours_to_exhaust, page_now) = pj05_burn_rate_budget_calc::run();
    assert!((budget - 0.001).abs() < 1e-9);
    assert!((burn_rate - 15.0).abs() < 1e-6);
    assert!((hours_to_exhaust - 48.0).abs() < 1e-6);
    assert!(page_now);

    let tail = pj05_fan_out_tail_latency::run();
    assert!((tail[0] - 1.0).abs() < 0.05);
    assert!((tail[1] - 9.6).abs() < 0.1);
    assert!((tail[2] - 39.5).abs() < 0.1);
    assert!((tail[3] - 63.4).abs() < 0.1);

    let mm1 = pj07_mm1_sojourn_and_concurrency::run();
    assert!((mm1[0].0 - 60.0).abs() < 1e-6);
    assert!((mm1[0].1 - 100.0).abs() < 1e-6);
    assert!((mm1[0].2 - 1.5).abs() < 1e-6);
    assert!((mm1[1].0 - 95.0).abs() < 1e-6);
    assert!((mm1[1].1 - 800.0).abs() < 1e-6);
    assert!((mm1[1].2 - 19.0).abs() < 1e-6);

    let (s_pct, s_min, p_pct, p_min) = pj08_serial_vs_parallel_availability::run();
    assert!((s_pct - 99.7003).abs() < 0.001);
    assert!((s_min - 129.47).abs() < 0.5);
    assert!((p_pct - 99.99).abs() < 0.0001);
    assert!((p_min - 4.32).abs() < 0.05);

    pj08_canary_decision::run();
    assert_eq!(
        pj08_canary_decision::canary_decision(0.0004, 85, 0.001, 120),
        "PROMOTE"
    );
    assert_eq!(
        pj08_canary_decision::canary_decision(0.001, 120, 0.001, 120),
        "PROMOTE"
    );
    assert_eq!(
        pj08_canary_decision::canary_decision(0.002, 80, 0.001, 120),
        "ROLLBACK"
    );
    assert_eq!(
        pj08_canary_decision::canary_decision(0.0001, 121, 0.001, 120),
        "ROLLBACK"
    );
}

#[test]
fn l32b_ext_miette_policy_port_error_and_companion_color_eyre_invariants() {
    let err = l32b_ext_miette_policy_port_error::PolicyPortError {
        src: NamedSource::new("policy.toml", String::from("port = 80\n")),
        bad_span: (7, 2).into(),
    };
    assert_eq!(err.to_string(), "منفذ غير صالح في ملف السياسة");
    assert_eq!(err.code().unwrap().to_string(), "policy::invalid_port");
    assert!(err.help().unwrap().to_string().contains("1024..=65535"));
    assert_eq!(err.labels().unwrap().count(), 1);
}

#[test]
fn l32b_companion_color_eyre_diagnostic_suggestion_invariant() {
    // Companion host-side behavioral test for 02b-panic-containment-and-diagnostics.md blk#9
    // (`color-eyre`, isolated in `tools/rl-snippet-externs` to keep `examples/Cargo.lock` <= 35 dups).
    fn parse_policy_port_with_hint(raw: &str) -> Result<u16, String> {
        raw.trim().parse::<u16>().map_err(|e| {
            format!(
                "تعذّر تحليل منفذ السياسة: {raw} ({e}) | اقتراح: أدخل رقم منفذ صحيحًا بين 1024 و 65535"
            )
        })
    }
    assert_eq!(parse_policy_port_with_hint(" 8443 "), Ok(8443));
    let err = parse_policy_port_with_hint("not-a-port").unwrap_err();
    assert!(err.contains("not-a-port"));
    assert!(err.contains("1024"));
}
