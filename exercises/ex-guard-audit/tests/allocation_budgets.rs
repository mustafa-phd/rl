#![forbid(unsafe_code)]

use ex_guard_audit::{
    ParsedSource, audit_foreign_mod_ffi, audit_safe_raw_ptr_write, audit_ttl_store_hygiene,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn main() {
    let ffi_src = ParsedSource::parse(
        r#"
        #[repr(C)]
        pub struct Header { pub len: u32, pub flags: u16 }
        unsafe extern "C" {
            pub fn process_header(hdr: *const Header) -> i32;
        }
        pub extern "C" fn export_len(hdr: *const Header) -> i32 {
            std::panic::catch_unwind(|| {
                if hdr.is_null() { 0 } else { 1 }
            })
            .unwrap_or(-1)
        }
        "#,
    )
    .expect("parse ffi sample");

    let ffi_findings =
        ALLOC.assert_max_allocs("audit_foreign_mod_ffi", AllocDelta::new(256, 32), || {
            audit_foreign_mod_ffi(&ffi_src)
        });
    assert!(
        ffi_findings.is_empty(),
        "unexpected ffi findings: {ffi_findings:?}"
    );

    let ptr_src = ParsedSource::parse(
        r#"
        pub fn check_ptr(p: *const u8) -> bool {
            let aligned = (p as usize).is_multiple_of(8);
            !p.is_null() && aligned
        }
        "#,
    )
    .expect("parse raw ptr sample");

    let ptr_findings =
        ALLOC.assert_max_allocs("audit_safe_raw_ptr_write", AllocDelta::new(128, 16), || {
            audit_safe_raw_ptr_write(&ptr_src, true)
        });
    assert!(
        ptr_findings.is_empty(),
        "unexpected ptr findings: {ptr_findings:?}"
    );

    let ttl_src = ParsedSource::parse(
        r#"
        pub struct ApiKey { secret: String }
        impl Drop for ApiKey {
            fn drop(&mut self) { self.secret.zeroize(); }
        }
        impl ZeroizeOnDrop for ApiKey {}
        "#,
    )
    .expect("parse ttl sample");

    let ttl_findings =
        ALLOC.assert_max_allocs("audit_ttl_store_hygiene", AllocDelta::new(256, 32), || {
            audit_ttl_store_hygiene(&ttl_src)
        });
    assert!(
        ttl_findings.is_empty(),
        "unexpected ttl findings: {ttl_findings:?}"
    );

    println!("ex-guard-audit allocation_budgets: all checks passed.");
}
