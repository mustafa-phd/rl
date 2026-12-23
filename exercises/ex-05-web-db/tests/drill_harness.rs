//! حارس تدريبات المترجم للمستوى 5 (`exercises/ex-05-web-db/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` حتى لا تتسرب أدوات التحليل أو أي حلول مرجعية إلى شيفرة المتعلم.

#![forbid(unsafe_code)]

mod drill_engine;

#[test]
fn drills_compile_and_pass() {
    drill_engine::assert_drill_harness_self_checks();

    ex_guard_kit::DrillSuite::new("ex05_web_db", env!("CARGO_MANIFEST_DIR"))
        .binary_drills(&[
            "01_sealed_auth_typestate.rs",
            "02_send_sync_app_state.rs",
            "03_oneshot_idempotency_lease.rs",
            "04_hrtb_from_row_lifetime.rs",
        ])
        .with_source_guard(drill_engine::verify_drill_source_invariants)
        .run();
}
