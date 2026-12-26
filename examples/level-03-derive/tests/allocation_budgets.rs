#![forbid(unsafe_code)]

use level_03_derive::{TypeName, audit_call, route_table};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[derive(TypeName)]
struct BudgetTarget;

#[audit_call("budget.check")]
fn check_magic(val: u32) -> bool {
    val == 42
}

fn health_handler() -> &'static str {
    "ok"
}

fn login_handler() -> &'static str {
    "issued"
}

#[test]
fn level_03_derive_generated_code_zero_allocs() {
    let name = ALLOC.assert_zero_allocs("TypeName::type_name", BudgetTarget::type_name);
    assert_eq!(name, "BudgetTarget");

    let tag = ALLOC.assert_zero_allocs("audit_call tag helper", check_magic_audit_tag);
    assert_eq!(tag, "budget.check");

    // Under libtest stdout capture, println! may allocate the capture buffer once (0 reallocs).
    let audited = ALLOC.assert_max_allocs("audit_call wrapped fn", AllocDelta::new(1, 0), || {
        check_magic(42)
    });
    assert!(audited);

    let router = route_table! {
        GET "/health" => health_handler;
        POST "/login" => login_handler;
    };

    let matched =
        ALLOC.assert_zero_allocs("route_table!(GET /health)", || router("GET", "/health"));
    assert_eq!(matched, Some("ok"));

    let missing = ALLOC.assert_zero_allocs("route_table!(404)", || router("DELETE", "/unknown"));
    assert_eq!(missing, None);
}
