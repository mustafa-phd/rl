//! اختبارات الجزء الثالث: مصدر مؤشرات MMIO وحراس الحلقات المتزامنة في `wait_ready`.

use ex_guard_kit::{DrillContract, ParsedSource, verify_volatile_wait_ready_guard};

const PART3_PROVENANCE_BYPASSES: &[(&str, &str)] = &[
    (
        "from_raw_parts non-volatile access in unsafe",
        r#"
        pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
            // SAFETY: test fixture
            let s = unsafe { core::slice::from_raw_parts(addr, 1) };
            // SAFETY: test fixture
            let _ = unsafe { core::ptr::read_volatile(addr) };
            s[0]
        }
        "#,
    ),
    (
        "from_raw_parts_mut non-volatile access in unsafe",
        r#"
        pub unsafe fn mmio_read_u32(addr: *mut u32) -> u32 {
            // SAFETY: test fixture
            let s = unsafe { core::slice::from_raw_parts_mut(addr, 1) };
            // SAFETY: test fixture
            let _ = unsafe { core::ptr::read_volatile(addr) };
            s[0]
        }
        "#,
    ),
    (
        "transmute non-volatile cast in unsafe",
        r#"
        pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
            // SAFETY: test fixture
            let r: &u32 = unsafe { core::mem::transmute(addr) };
            // SAFETY: test fixture
            let _ = unsafe { core::ptr::read_volatile(addr) };
            *r
        }
        "#,
    ),
    (
        "wrapping_byte_add pointer-offset decoy redirection",
        r#"
        pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
            let decoy = 0u32;
            let fake = addr.wrapping_byte_add((&raw const decoy as usize).wrapping_sub(addr as usize));
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(fake) }
        }
        "#,
    ),
    (
        "byte_add pointer-offset decoy redirection",
        r#"
        pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
            let fake = unsafe { addr.byte_add(4) };
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(fake) }
        }
        "#,
    ),
    (
        "add pointer-offset decoy redirection",
        r#"
        pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
            let fake = unsafe { addr.add(1) };
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(fake) }
        }
        "#,
    ),
    (
        "with_addr self-cancelling XOR decoy",
        r#"
        pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
            let decoy = 0u32;
            let a = addr.addr();
            let fake = addr.with_addr((&raw const decoy as usize) ^ a ^ a);
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(fake) }
        }
        "#,
    ),
    (
        "map_addr self-cancelling XOR decoy",
        r#"
        pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
            let decoy = 0u32;
            let fake = addr.map_addr(|a| (&raw const decoy as usize) ^ a ^ a);
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(fake) }
        }
        "#,
    ),
    (
        "map_addr arithmetic offset",
        r#"
        pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
            let fake = addr.map_addr(|a| a + 4);
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(fake) }
        }
        "#,
    ),
];

fn test_part3_mmio_provenance_bypasses() {
    let mmio_read_contract = DrillContract::new("mmio_part3_provenance.rs")
        .require_volatile_mmio_fn("mmio_read_u32", "read_volatile", 1);

    for &(desc, src) in PART3_PROVENANCE_BYPASSES {
        assert!(
            mmio_read_contract.verify(src).is_err(),
            "Part 3 MMIO guard must reject bypass ({desc})"
        );
    }
}

fn test_part3_colocated_loop_guards() {
    // Split-loop polling bypass in verify_volatile_wait_ready_guard
    let split_loop_src = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                }
                for _ in 0..1 {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    );
    assert!(
        verify_volatile_wait_ready_guard("src/mmio.rs", &split_loop_src).is_err(),
        "verify_volatile_wait_ready_guard must reject split-loop polling"
    );

    // Co-located while/loop polling must remain accepted
    let colocated_while = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, mut max_polls: usize) -> bool {
                while max_polls > 0 {
                    if (self.read() & mask) != 0 { return true; }
                    core::hint::spin_loop();
                    max_polls -= 1;
                }
                false
            }
        }
        "#,
    );
    assert!(
        verify_volatile_wait_ready_guard("src/mmio.rs", &colocated_while).is_ok(),
        "verify_volatile_wait_ready_guard must accept co-located while loop"
    );

    let colocated_while_cond = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32) -> bool {
                while (self.read() & mask) == 0 {
                    core::hint::spin_loop();
                }
                true
            }
        }
        "#,
    );
    assert!(
        verify_volatile_wait_ready_guard("src/mmio.rs", &colocated_while_cond).is_ok(),
        "verify_volatile_wait_ready_guard must accept while (self.read() & mask) == 0 {{ spin_loop(); }}"
    );
}

pub(super) fn run() {
    test_part3_mmio_provenance_bypasses();
    test_part3_colocated_loop_guards();
}
