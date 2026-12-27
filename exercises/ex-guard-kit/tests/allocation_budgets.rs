#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, ParsedSource, contract_backed_source_guard};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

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
        AllocDelta::new(256, 32),
        || verify_volatile_read_write_guard("mmio.rs", &parsed),
    );
    assert!(rw_res.is_ok(), "unexpected mmio rw error: {rw_res:?}");

    let wr_res = ALLOC.assert_max_allocs(
        "verify_volatile_wait_ready_guard",
        AllocDelta::new(512, 64),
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
        AllocDelta::new(512, 32),
        || contract.verify_parsed(ct_src, &parsed),
    );
    assert!(res.is_ok(), "unexpected taint error: {res:?}");
}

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

    #[cfg(feature = "mmio-guard")]
    check_mmio_guard_budgets();

    #[cfg(feature = "streaming")]
    check_streaming_budgets();

    #[cfg(feature = "taint")]
    check_taint_budgets();

    println!("ex-guard-kit allocation_budgets: all checks passed.");
}
