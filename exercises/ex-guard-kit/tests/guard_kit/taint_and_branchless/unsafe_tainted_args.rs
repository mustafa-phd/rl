#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};

fn test_unsafe_call_with_all_tainted_args_valid() {
    // 1) Free-function read_volatile / write_volatile inside unsafe block
    let free_fn_valid = ParsedSource::parse(
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let p = addr;
            unsafe { core::ptr::read_volatile(p) }
        }
        pub unsafe fn mmio_write(addr: *mut u32, val: u32) {
            let p = addr;
            let v = val;
            unsafe { core::ptr::write_volatile(p, v) }
        }
        "#,
    )
    .expect("free_fn_valid parses");
    assert!(
        free_fn_valid
            .fn_body("mmio_read")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&["addr"]]),
        "free-function read_volatile with tainted addr inside unsafe block must pass"
    );
    assert!(
        free_fn_valid
            .fn_body("mmio_write")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["write_volatile"], &[&["addr"], &["val"]]),
        "free-function write_volatile with tainted addr and val inside unsafe block must pass"
    );

    // 2) Pointer method calls (receiver + args) and nested unsafe blocks
    let method_valid = ParsedSource::parse(
        r#"
        impl Reg {
            pub fn read(&self) -> u32 {
                let p = self.inner.get();
                unsafe { unsafe { p.read_volatile() } }
            }
            pub fn write(&mut self, val: u32) {
                unsafe { self.inner.get().write_volatile(val) }
            }
        }
        "#,
    )
    .expect("method_valid parses");
    assert!(
        method_valid
            .fn_body("read")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&["self"]]),
        "pointer method read_volatile on receiver derived from self inside unsafe must pass"
    );
    assert!(
        method_valid
            .fn_body("write")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["write_volatile"], &[&["self"], &["val"]]),
        "pointer method write_volatile with receiver from self and val arg inside unsafe must pass"
    );

    // 3) Inner-block shadow rollback restores outer seed taint
    let shadow_rollback = ParsedBlock::parse(
        r#"
        let _before = 0u32;
        {
            let addr = dummy;
            let _ = addr;
        }
        unsafe { core::ptr::write_volatile(addr, val) }
        "#,
    )
    .expect("shadow_rollback parses");
    assert!(
        shadow_rollback
            .as_body()
            .has_unsafe_call_with_all_tainted_args(&["write_volatile"], &[&["addr"], &["val"]]),
        "outer seed taint must be restored after inner shadowing block exits"
    );

    // 5) Empty seed groups must return false
    assert!(
        !free_fn_valid
            .fn_body("mmio_read")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[]),
        "empty required_seed_groups must return false"
    );
    assert!(
        !free_fn_valid
            .fn_body("mmio_read")
            .unwrap()
            .has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&[]]),
        "empty seed group inside required_seed_groups must return false"
    );
}

fn test_unsafe_call_with_all_tainted_args_bypasses() {
    // 4) Negative bypasses that must all be rejected
    let bypass_cases = [
        (
            "call outside unsafe block after decoy unsafe",
            r#"
            unsafe { let _ = 1; }
            core::ptr::write_volatile(addr, val);
            "#,
        ),
        (
            "call inside closure within unsafe block without inner unsafe",
            r#"
            unsafe {
                let f = || core::ptr::write_volatile(addr, val);
                f();
            }
            "#,
        ),
        (
            "dummy pointer with tainted val",
            r#"
            let mut dummy = 0u32;
            unsafe { core::ptr::write_volatile(&raw mut dummy, val) };
            "#,
        ),
        (
            "tainted pointer with dummy val",
            r#"
            unsafe { core::ptr::write_volatile(addr, 0u32) };
            "#,
        ),
        (
            "split across two separate write_volatile calls",
            r#"
            let mut dummy = 0u32;
            unsafe {
                core::ptr::write_volatile(addr, 0u32);
                core::ptr::write_volatile(&raw mut dummy, val);
            }
            "#,
        ),
        (
            "both seeds packed into one argument while pointer is dummy",
            r#"
            let mut dummy = 0u32;
            let mixed = (addr as usize) as u32 ^ val;
            unsafe { core::ptr::write_volatile(&raw mut dummy, mixed) };
            "#,
        ),
        (
            "local shadowing overwrites addr seed",
            r#"
            let mut dummy = 0u32;
            let addr = &raw mut dummy;
            unsafe { core::ptr::write_volatile(addr, val) };
            "#,
        ),
        (
            "local shadowing overwrites val seed",
            r#"
            let val = 0u32;
            unsafe { addr.write_volatile(val) };
            "#,
        ),
        (
            "raw deref taint laundering via &mut local",
            r#"
            let mut local = unsafe { *addr };
            unsafe { core::ptr::write_volatile(&mut local, val) };
            "#,
        ),
        (
            "stack local &raw mut local tainted via ptr cast",
            r#"
            let mut local = (addr as usize) as u32;
            unsafe { core::ptr::write_volatile(&raw mut local, val) };
            "#,
        ),
        (
            "non-volatile *addr = val alongside decoy write_volatile",
            r#"
            unsafe {
                *addr = val;
                core::ptr::write_volatile(addr, val);
            }
            "#,
        ),
    ];
    for (desc, body_src) in bypass_cases {
        let block = ParsedBlock::parse(body_src).expect("bypass snippet parses");
        assert!(
            !block
                .as_body()
                .has_unsafe_call_with_all_tainted_args(&["write_volatile"], &[&["addr"], &["val"]]),
            "has_unsafe_call_with_all_tainted_args must reject bypass ({desc})"
        );
    }
}

pub(super) fn run() {
    test_unsafe_call_with_all_tainted_args_valid();
    test_unsafe_call_with_all_tainted_args_bypasses();
}
