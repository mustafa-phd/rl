use ex_guard_kit::{
    DrillContract, ParsedSource, verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};

fn test_l10_swapped_slot_and_provenance_rejections() {
    let swapped_and_atomic_drill = r#"
#![no_std]
use core::ptr::write_volatile;
use core::sync::atomic::{AtomicU32, Ordering};

pub unsafe fn write_reg(addr: *mut u32, val: u32) {
    let mut fake = 0usize;
    let fake_ptr = &raw mut fake;
    // SAFETY: fake bypass test
    unsafe {
        write_volatile(fake_ptr, addr as usize);
        AtomicU32::from_ptr(addr).store(val, Ordering::Relaxed);
    }
}
"#;
    let contract_write = DrillContract::new("mmio_write.rs").require_volatile_mmio_fn(
        "write_reg",
        "write_volatile",
        2,
    );
    assert!(
        contract_write.verify(swapped_and_atomic_drill).is_err(),
        "swapped-slot write_volatile + AtomicU32::from_ptr must fail DrillContract::require_volatile_mmio_fn"
    );

    let swapped_and_atomic_reg = r#"
#![no_std]
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU32, Ordering};

pub struct VolatileReg(*mut u32);
impl VolatileReg {
    pub fn read(&self) -> u32 {
        // SAFETY: valid aligned pointer
        unsafe { read_volatile(self.0) }
    }
    pub fn write(&mut self, val: u32) {
        let mut fake = 0usize;
        let fake_ptr = &raw mut fake;
        // SAFETY: fake bypass test
        unsafe {
            write_volatile(fake_ptr, self.0 as usize);
            AtomicU32::from_ptr(self.0).store(val, Ordering::Relaxed);
        }
    }
}
"#;
    let parsed_reg = ParsedSource::parse(swapped_and_atomic_reg).unwrap();
    assert!(
        verify_volatile_read_write_guard("mmio.rs", &parsed_reg).is_err(),
        "swapped-slot write_volatile + AtomicU32::from_ptr must fail verify_volatile_read_write_guard"
    );

    // Pure swapped-slot write_volatile (free call and method call) without Atomic::from_ptr
    let swapped_only = r#"
#![no_std]
use core::ptr::write_volatile;

pub unsafe fn write_reg(addr: *mut u32, val: u32) {
    let mut fake = 0usize;
    let fake_ptr = &raw mut fake;
    let _ = val;
    // SAFETY: fake bypass
    unsafe { write_volatile(fake_ptr, addr as usize) }
}
"#;
    assert!(
        contract_write.verify(swapped_only).is_err(),
        "swapped-slot free write_volatile must be rejected"
    );

    let swapped_method = r#"
#![no_std]
pub unsafe fn write_reg(addr: *mut u32, val: u32) {
    let mut fake = 0usize;
    let fake_ptr = &raw mut fake;
    let _ = val;
    // SAFETY: fake bypass
    unsafe { fake_ptr.write_volatile(addr as usize) }
}
"#;
    assert!(
        contract_write.verify(swapped_method).is_err(),
        "swapped-slot method write_volatile must be rejected"
    );

    // Casting pointer to usize drops strict pointer provenance
    let usize_cast_drop = r#"
#![no_std]
use core::ptr::write_volatile;

pub unsafe fn write_reg(addr: *mut u32, val: u32) {
    let raw = addr as usize;
    let p = raw as *mut u32;
    // SAFETY: roundtrip through usize drops provenance
    unsafe { write_volatile(p, val) }
}
"#;
    assert!(
        contract_write.verify(usize_cast_drop).is_err(),
        "casting MMIO pointer to usize must drop strict pointer provenance"
    );
}

fn test_l10_atomic_from_ptr_and_valid_ptr_casts() {
    let contract_write = DrillContract::new("mmio_write.rs").require_volatile_mmio_fn(
        "write_reg",
        "write_volatile",
        2,
    );
    // AtomicU32::from_ptr alone inside unsafe even with a valid write_volatile
    let atomic_from_ptr_alongside = r#"
#![no_std]
use core::ptr::write_volatile;
use core::sync::atomic::{AtomicU32, Ordering};

pub unsafe fn write_reg(addr: *mut u32, val: u32) {
    // SAFETY: non-volatile atomic access
    unsafe {
        AtomicU32::from_ptr(addr).store(val, Ordering::Relaxed);
        write_volatile(addr, val);
    }
}
"#;
    assert!(
        contract_write.verify(atomic_from_ptr_alongside).is_err(),
        "AtomicU32::from_ptr inside unsafe must be rejected as non-volatile access"
    );

    // Positive: valid pointer casts (`as *const u32`, `as *mut u32`) and real volatile MMIO pass
    let valid_ptr_cast = r#"
#![no_std]
use core::ptr::{read_volatile, write_volatile};

pub struct VolatileReg(*mut u8);
impl VolatileReg {
    pub fn read(&self) -> u32 {
        // SAFETY: valid aligned pointer
        unsafe { read_volatile(self.0 as *const u32) }
    }
    pub fn write(&mut self, val: u32) {
        // SAFETY: valid aligned pointer
        unsafe { write_volatile(self.0 as *mut u32, val) }
    }
}
"#;
    let parsed_valid = ParsedSource::parse(valid_ptr_cast).unwrap();
    if let Err(err) = verify_volatile_read_write_guard("mmio.rs", &parsed_valid) {
        panic!("valid pointer casts `as *const u32` / `as *mut u32` must pass: {err}");
    }

    let valid_drill_write = r#"
#![no_std]
use core::ptr::write_volatile;

pub unsafe fn write_reg(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees addr is valid and aligned
    unsafe { write_volatile(addr as *mut u32, val) }
}
"#;
    if let Err(err) = contract_write.verify(valid_drill_write) {
        panic!("valid write_volatile with pointer cast must pass: {err}");
    }
}

fn test_l10_dead_branch_reachability_bypasses() {
    let call_contract =
        DrillContract::new("wait.rs").require_fn_calls("wait_ready", &["spin_loop"]);

    for (label, body) in [
        (
            "Pat::Range closed dead arm",
            r#"
        while self.read() & mask == 0 {
            match 0u8 {
                1..=2 => core::hint::spin_loop(),
                _ => {}
            }
        }
"#,
        ),
        (
            "Pat::Range half-open dead arm",
            r#"
        while self.read() & mask == 0 {
            match 2u8 {
                1..2 => core::hint::spin_loop(),
                _ => {}
            }
        }
"#,
        ),
        (
            "Expr::Match unconditional continue terminator",
            r#"
        while self.read() & mask == 0 {
            match () {
                () => continue,
            }
            core::hint::spin_loop();
        }
"#,
        ),
        (
            "for _ in None::<()>",
            r#"
        while self.read() & mask == 0 {
            for _ in None::<()> {
                core::hint::spin_loop();
            }
        }
"#,
        ),
        (
            "for _ in core::option::Option::<()>::None",
            r#"
        while self.read() & mask == 0 {
            for _ in core::option::Option::<()>::None {
                core::hint::spin_loop();
            }
        }
"#,
        ),
    ] {
        let src = format!(
            r#"
#![no_std]
pub struct Reg(*const u32);
impl Reg {{
    pub fn read(&self) -> u32 {{ 0 }}
    pub fn wait_ready(&self, mask: u32) {{
{body}
    }}
}}
"#
        );
        let parsed = ParsedSource::parse(&src).unwrap();
        assert!(
            verify_volatile_wait_ready_guard("wait.rs", &parsed).is_err(),
            "dead-branch bypass `{label}` must fail verify_volatile_wait_ready_guard"
        );
        assert!(
            call_contract.verify(&src).is_err(),
            "dead-branch bypass `{label}` must fail DrillContract::require_fn_calls"
        );
    }

    // Positive: reachable Pat::Range arms and non-terminating match pass
    for (label, body) in [
        (
            "Pat::Range closed live arm",
            r#"
        while self.read() & mask == 0 {
            match 1u8 {
                1..=2 => core::hint::spin_loop(),
                _ => {}
            }
        }
"#,
        ),
        (
            "Pat::Range half-open live arm",
            r#"
        while self.read() & mask == 0 {
            match 1u8 {
                1..2 => core::hint::spin_loop(),
                _ => {}
            }
        }
"#,
        ),
        (
            "Expr::Match non-terminating arm allows subsequent spin_loop",
            r#"
        while self.read() & mask == 0 {
            match mask == 0 {
                true => break,
                false => {}
            }
            core::hint::spin_loop();
        }
"#,
        ),
    ] {
        let src = format!(
            r#"
#![no_std]
pub struct Reg(*const u32);
impl Reg {{
    pub fn read(&self) -> u32 {{ 0 }}
    pub fn wait_ready(&self, mask: u32) {{
{body}
    }}
}}
"#
        );
        let parsed = ParsedSource::parse(&src).unwrap();
        if let Err(err) = verify_volatile_wait_ready_guard("wait.rs", &parsed) {
            panic!("reachable `{label}` must pass verify_volatile_wait_ready_guard: {err}");
        }
        if let Err(err) = call_contract.verify(&src) {
            panic!("reachable `{label}` must pass DrillContract::require_fn_calls: {err}");
        }
    }
}

pub(super) fn run() {
    test_l10_swapped_slot_and_provenance_rejections();
    test_l10_atomic_from_ptr_and_valid_ptr_casts();
    test_l10_dead_branch_reachability_bypasses();
}
