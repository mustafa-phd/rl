#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, ParsedSource, contract_backed_source_guard};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn main() {
    let raw = "pub fn compute(x: u32) -> u32 { x.wrapping_add(1) }\n";
    let guard_ok = ALLOC.assert_zero_allocs("contract_backed_source_guard", || {
        contract_backed_source_guard("drill.rs", raw)
    });
    assert!(guard_ok.is_ok());

    let contract = DrillContract::new("drill.rs").forbid_call("clone");
    let label = ALLOC.assert_zero_allocs("DrillContract::file_label", || contract.file_label());
    assert_eq!(label, "drill.rs");

    let parsed = ParsedSource::parse(raw).expect("parse drill sample");
    let verified = ALLOC.assert_max_allocs(
        "DrillContract::verify_parsed",
        AllocDelta::new(64, 16),
        || contract.verify_parsed(raw, &parsed),
    );
    assert!(verified.is_ok(), "unexpected contract error: {verified:?}");

    println!("ex-guard-kit allocation_budgets: all checks passed.");
}
