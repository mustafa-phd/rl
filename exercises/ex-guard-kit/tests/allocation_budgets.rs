#![cfg(test)]
#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, ParsedSource, contract_backed_source_guard};
use rl_alloc_counter::AllocDelta;
#[cfg(feature = "mmio-guard")]
fn check_mmio_guard_budgets() {
    use ex_guard_kit::{verify_volatile_read_write_guard, verify_volatile_wait_ready_guard};

    let mmio_src = r#"
        use core::hint::spin_loop;
        use core::ptr::{read_volatile, write_volatile};

        pub struct Reg {
            addr: *mut u32,
        }

        impl Reg {
            pub fn read(&self) -> u32 {
                // SAFETY: valid aligned MMIO register.
                unsafe { read_volatile(self.addr) }
            }

            pub fn write(&mut self, val: u32) {
                // SAFETY: valid aligned MMIO register.
                unsafe { write_volatile(self.addr, val) }
            }

            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    spin_loop();
                }
                false
            }
        }
    "#;
    let parsed = ParsedSource::parse(mmio_src).expect("parse mmio sample");

    let rw_res = ALLOC.assert_max_allocs(
        "verify_volatile_read_write_guard",
        AllocDelta::new(224, 16),
        || verify_volatile_read_write_guard("mmio.rs", &parsed),
    );
    assert!(rw_res.is_ok(), "unexpected mmio rw error: {rw_res:?}");

    let wr_res = ALLOC.assert_max_allocs(
        "verify_volatile_wait_ready_guard",
        AllocDelta::new(96, 8),
        || verify_volatile_wait_ready_guard("mmio.rs", &parsed),
    );
    assert!(
        wr_res.is_ok(),
        "unexpected mmio wait_ready error: {wr_res:?}"
    );
}

#[cfg(feature = "streaming")]
fn check_streaming_budgets() {
    use ex_guard_kit::{ProgressTrackingWriter, StreamingBudgetReader, StreamingProgress};
    use std::io::{Read, Write};

    let mut reader = StreamingBudgetReader::from_bytes(vec![b'a'; 128], 64);
    let progress = StreamingProgress::new();
    let mut writer = ProgressTrackingWriter::new(Vec::<u8>::with_capacity(128), progress.clone());
    let mut buf = [0u8; 32];

    ALLOC.assert_max_allocs("streaming_read_write_loop", AllocDelta::new(4, 0), || {
        loop {
            let n = reader.read(&mut buf).expect("read chunk");
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n]).expect("write chunk");
        }
    });
    assert_eq!(progress.output_bytes(), 128);
}

#[cfg(feature = "taint")]
fn check_taint_budgets() {
    let ct_src = r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() {
                return false;
            }
            let mut diff = 0u8;
            for i in 0..a.len() {
                diff |= a[i] ^ b[i];
            }
            core::hint::black_box(diff) == 0
        }
    "#;
    let parsed = ParsedSource::parse(ct_src).expect("parse ct sample");
    let contract = DrillContract::new("ct.rs").require_ct_eq_fn("ct_eq");
    let res = ALLOC.assert_max_allocs(
        "DrillContract::require_ct_eq_fn",
        AllocDelta::new(304, 8),
        || contract.verify_parsed(ct_src, &parsed),
    );
    assert!(res.is_ok(), "unexpected taint error: {res:?}");

    let mut reach_src = String::with_capacity(8192);
    for i in 0..220 {
        use std::fmt::Write as _;
        let _ = writeln!(
            reach_src,
            "fn unused_helper_{i}(x: usize) -> usize {{ x + {i} }}"
        );
    }
    reach_src.push_str(
        r#"
        struct Engine;
        impl Engine {
            fn step_method(&self, x: usize) -> usize { leaf_helper(x) }
            fn unused_method(&self, x: usize) -> usize { x }
        }
        fn leaf_helper(x: usize) -> usize { x.wrapping_add(1) }
        fn mid_helper(e: &Engine, x: usize) -> usize { e.step_method(x) }
        pub fn entry(e: &Engine, x: usize) -> usize { mid_helper(e, x) }
        "#,
    );
    let parsed_reach = ParsedSource::parse(&reach_src).expect("parse reachability sample");
    let entry_body = parsed_reach.fn_body("entry").expect("entry body");
    let helpers = ALLOC.assert_max_allocs(
        "reachable_private_helper_bodies_220_unused",
        AllocDelta::new(48, 4),
        || ex_guard_kit::reachable_private_helper_bodies(&parsed_reach, &entry_body),
    );
    let names: Vec<&str> = helpers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        vec!["mid_helper", "Engine::step_method", "leaf_helper"]
    );

    let parsed_local = ParsedSource::parse(&reach_src).expect("parse local reachability sample");
    let local_entry = parsed_local.fn_body("entry").expect("local entry body");
    let local_helpers = ALLOC.assert_max_allocs(
        "reachable_local_helper_bodies_220_unused",
        AllocDelta::new(48, 4),
        || ex_guard_kit::reachable_local_helper_bodies(&parsed_local, &local_entry),
    );
    let local_names: Vec<&str> = local_helpers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        local_names,
        vec!["mid_helper", "Engine::step_method", "leaf_helper"]
    );
}

rl_alloc_counter::allocation_budget_suite! {
    harness_main {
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

    #[cfg(feature = "mmio-guard")]
    check_mmio_guard_budgets();

    #[cfg(feature = "streaming")]
    check_streaming_budgets();

    #[cfg(feature = "taint")]
    check_taint_budgets();

    println!("ex-guard-kit allocation_budgets: all checks passed.");
}
}
