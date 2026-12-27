//! اختبارات أنماط التكرار (`find`/`position`/`rposition`/`try_for_each`) في `wait_ready`
//! والتحقق من وجود `core::hint::spin_loop()` على مسار الاستمرار.

use ex_guard_kit::{ParsedSource, verify_volatile_wait_ready_guard};

fn assert_valid_wait_ready_iterators() {
    let valid_cases = [
        (
            "find_exit",
            r#"
use core::cell::UnsafeCell;
pub struct VolatileReg(UnsafeCell<u32>);
impl VolatileReg {
    pub fn read(&self) -> u32 { unsafe { core::ptr::read_volatile(self.0.get()) } }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        (0..max_polls).find(|_| {
            if (self.read() & mask) != 0 { return true; }
            core::hint::spin_loop();
            false
        }).is_some()
    }
}
"#,
        ),
        (
            "position_exit",
            r#"
use core::cell::UnsafeCell;
pub struct VolatileReg(UnsafeCell<u32>);
impl VolatileReg {
    pub fn read(&self) -> u32 { unsafe { core::ptr::read_volatile(self.0.get()) } }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        (0..max_polls).position(|_| {
            if (self.read() & mask) != 0 { true } else { core::hint::spin_loop(); false }
        }).is_some()
    }
}
"#,
        ),
        (
            "rposition_exit",
            r#"
use core::cell::UnsafeCell;
pub struct VolatileReg(UnsafeCell<u32>);
impl VolatileReg {
    pub fn read(&self) -> u32 { unsafe { core::ptr::read_volatile(self.0.get()) } }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        (0..max_polls).rposition(|_| {
            if (self.read() & mask) != 0 { true } else { core::hint::spin_loop(); false }
        }).is_some()
    }
}
"#,
        ),
        (
            "repeat_with_take_find",
            r#"
use core::cell::UnsafeCell;
pub struct VolatileReg(UnsafeCell<u32>);
impl VolatileReg {
    pub fn read(&self) -> u32 { unsafe { core::ptr::read_volatile(self.0.get()) } }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        core::iter::repeat_with(|| self.read()).take(max_polls).find(|&v| {
            if (v & mask) != 0 { return true; }
            core::hint::spin_loop();
            false
        }).is_some()
    }
}
"#,
        ),
        (
            "try_for_each_control_flow",
            r#"
use core::cell::UnsafeCell;
use core::ops::ControlFlow;
pub struct VolatileReg(UnsafeCell<u32>);
impl VolatileReg {
    pub fn read(&self) -> u32 { unsafe { core::ptr::read_volatile(self.0.get()) } }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        (0..max_polls).try_for_each(|_| {
            if (self.read() & mask) != 0 { return ControlFlow::Break(()); }
            core::hint::spin_loop();
            ControlFlow::Continue(())
        }).is_break()
    }
}
"#,
        ),
        (
            "try_for_each_result_err_exit",
            r#"
use core::cell::UnsafeCell;
pub struct VolatileReg(UnsafeCell<u32>);
impl VolatileReg {
    pub fn read(&self) -> u32 { unsafe { core::ptr::read_volatile(self.0.get()) } }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        (0..max_polls).try_for_each(|_| {
            if (self.read() & mask) != 0 { return Err(()); }
            core::hint::spin_loop();
            Ok(())
        }).is_err()
    }
}
"#,
        ),
        (
            "try_for_each_option_none_exit",
            r#"
use core::cell::UnsafeCell;
pub struct VolatileReg(UnsafeCell<u32>);
impl VolatileReg {
    pub fn read(&self) -> u32 { unsafe { core::ptr::read_volatile(self.0.get()) } }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        (0..max_polls).try_for_each(|_| {
            if (self.read() & mask) != 0 { return None; }
            core::hint::spin_loop();
            Some(())
        }).is_none()
    }
}
"#,
        ),
    ];

    for (label, src) in valid_cases {
        let parsed = ParsedSource::parse(src).expect("valid Rust 2024");
        assert!(
            verify_volatile_wait_ready_guard(label, &parsed).is_ok(),
            "valid wait_ready iterator pattern `{label}` must be accepted"
        );
    }
}

fn assert_invalid_wait_ready_iterators() {
    let invalid_cases = [
        (
            "find_missing_spin",
            r#"
use core::cell::UnsafeCell;
pub struct VolatileReg(UnsafeCell<u32>);
impl VolatileReg {
    pub fn read(&self) -> u32 { unsafe { core::ptr::read_volatile(self.0.get()) } }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        (0..max_polls).find(|_| {
            if (self.read() & mask) != 0 { return true; }
            false
        }).is_some()
    }
}
"#,
        ),
        (
            "try_for_each_cf_missing_spin",
            r#"
use core::cell::UnsafeCell;
use core::ops::ControlFlow;
pub struct VolatileReg(UnsafeCell<u32>);
impl VolatileReg {
    pub fn read(&self) -> u32 { unsafe { core::ptr::read_volatile(self.0.get()) } }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        (0..max_polls).try_for_each(|_| {
            if (self.read() & mask) != 0 { return ControlFlow::Break(()); }
            ControlFlow::Continue(())
        }).is_break()
    }
}
"#,
        ),
        (
            "try_for_each_ok_missing_spin",
            r#"
use core::cell::UnsafeCell;
pub struct VolatileReg(UnsafeCell<u32>);
impl VolatileReg {
    pub fn read(&self) -> u32 { unsafe { core::ptr::read_volatile(self.0.get()) } }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        (0..max_polls).try_for_each(|_| {
            if (self.read() & mask) != 0 { return Err(()); }
            Ok(())
        }).is_err()
    }
}
"#,
        ),
    ];

    for (label, src) in invalid_cases {
        let parsed = ParsedSource::parse(src).expect("valid Rust 2024");
        assert!(
            verify_volatile_wait_ready_guard(label, &parsed).is_err(),
            "invalid wait_ready iterator pattern `{label}` omitting spin_loop() must be rejected"
        );
    }
}

#[test]
fn wait_ready_iterator_exit_kinds_and_missing_spin_loop_checks() {
    assert_valid_wait_ready_iterators();
    assert_invalid_wait_ready_iterators();
}
