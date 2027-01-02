//! حارس تدريبات المترجم للمستوى 5 (`exercises/ex-05-web-db/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` حتى لا تتسرب أدوات التحليل أو أي حلول مرجعية إلى شيفرة المتعلم.
//! يُترجَم كل تدريب كمكتبة معزولة (`add_lib_drills_with_contracts`, `forbid_unsafe = true`)
//! ثم يرتبط بسائق خارجي غير قابل للتلاعب يتحقق من السلوك الفعلي وقت التشغيل إلى جانب الثوابت البنيوية.

#![cfg(test)]
#![forbid(unsafe_code)]

mod drill_drivers;
mod drill_engine;

use ex_guard_kit::DrillSuite;

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex05_web_db", env!("CARGO_MANIFEST_DIR"))
        .add_lib_drills_with_contracts(drill_drivers::DRILL_SPECS, drill_engine::drill_contract)
        .expect_external_compile_fails(drill_drivers::EXTERNAL_PROBES)
        .forbid_traits_compile_fail(
            "03_oneshot_idempotency_lease.rs",
            "IdempotencyLease",
            &["Copy", "Clone"],
        );
    drill_engine::assert_drill_contract_self_checks(&suite);
    suite.run();
}
