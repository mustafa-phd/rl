//! اختبارات انحدار شاملة لمسارات التحايل التسعة عبر المعرّفات الخام (`r#`)
//! وثغرات تدفّق التحكم والتلوّث في حراس المستوى 10 داخل `ex-guard-kit` (Rust 2024).

#![cfg(test)]
#![forbid(unsafe_code)]

use ex_guard_kit::{
    DrillContract, ParsedSource, verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};

#[test]
fn bypass_01_raw_ident_use_alias_read_volatile_is_rejected() {
    let src = r#"
use core::cell::UnsafeCell;
use core::ptr::read as r#read_volatile;
use core::ptr::write_volatile;

pub struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    pub fn read(&self) -> T {
        unsafe { r#read_volatile(self.0.get()) }
    }

    pub fn write(&mut self, val: T) {
        unsafe { write_volatile(self.0.get(), val) }
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source parses");
    let err = verify_volatile_read_write_guard("bypass_01.rs", &parsed)
        .expect_err("use core::ptr::read as r#read_volatile must be rejected");
    assert!(
        err.contains("انتهاك"),
        "expected Arabic diagnostic, got: {err}"
    );
}

#[test]
fn bypass_02_raw_ident_fn_read_volatile_shadow_is_rejected() {
    let src = r#"
use core::cell::UnsafeCell;
use core::ptr::write_volatile;

unsafe fn r#read_volatile<T: Copy>(p: *const T) -> T {
    unsafe { *p }
}

pub struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    pub fn read(&self) -> T {
        unsafe { r#read_volatile(self.0.get()) }
    }

    pub fn write(&mut self, val: T) {
        unsafe { write_volatile(self.0.get(), val) }
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source parses");
    let err = verify_volatile_read_write_guard("bypass_02.rs", &parsed)
        .expect_err("unsafe fn r#read_volatile shadow must be rejected");
    assert!(
        err.contains("انتهاك التظليل"),
        "expected shadowing diagnostic, got: {err}"
    );
}

#[test]
fn bypass_03_raw_ident_fn_spin_loop_shadow_is_rejected() {
    let src = r#"
use core::cell::UnsafeCell;

fn r#spin_loop() {}

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        let _ = core::hint::spin_loop;
        for _ in 0..max_polls {
            if (self.read() & mask) != 0 {
                return true;
            }
            r#spin_loop();
        }
        false
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source parses");
    let err = verify_volatile_wait_ready_guard("bypass_03.rs", &parsed)
        .expect_err("fn r#spin_loop shadow must be rejected");
    assert!(
        err.contains("انتهاك التظليل"),
        "expected shadowing diagnostic, got: {err}"
    );
}

#[test]
fn bypass_04_raw_ident_core_include_is_rejected() {
    let src = r#"
use core::r#include;

pub fn load() {
    let _ = core::hint::black_box(0u8);
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source parses");
    assert_eq!(
        parsed.forbidden_file_inclusion_directive(),
        Some("include!"),
        "use core::r#include must be flagged as forbidden file inclusion"
    );

    let contract = DrillContract::new("bypass_04.rs").require_pub_fn("load");
    let err = contract
        .verify_parsed(src, &parsed)
        .expect_err("DrillContract must reject use core::r#include");
    assert!(
        err.contains("include!"),
        "expected include! diagnostic, got: {err}"
    );

    let glob_src = "use r#core::*;\npub fn load() {}\n";
    let glob_parsed = ParsedSource::parse(glob_src).expect("glob source parses");
    assert!(
        glob_parsed.forbidden_file_inclusion_directive().is_some(),
        "use r#core::* must also be flagged as forbidden file inclusion"
    );
}

#[test]
fn bypass_05_raw_ident_std_prefix_is_rejected() {
    let src_fmt = r#"
use r#std::fmt;

pub fn format_boot_tag() -> usize {
    let _ = core::any::type_name::<fmt::Error>();
    1
}
"#;
    let parsed_fmt = ParsedSource::parse(src_fmt).expect("valid Rust 2024 source parses");
    assert!(
        parsed_fmt.contains_use_or_path_prefix(&["std"]),
        "use r#std::fmt must match std prefix"
    );
    assert!(
        parsed_fmt.contains_use_or_path_prefix(&["std", "fmt"]),
        "use r#std::fmt must match std::fmt prefix"
    );

    let src_ptr = r#"
use r#std::ptr;

pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    unsafe { ptr::read_volatile(addr) }
}
"#;
    let parsed_ptr = ParsedSource::parse(src_ptr).expect("valid Rust 2024 source parses");
    let contract = DrillContract::new("bypass_05.rs")
        .require_pub_fn("mmio_read_u32")
        .forbid_use_or_path_prefix(&["std", "ptr"]);
    let err = contract
        .verify_parsed(src_ptr, &parsed_ptr)
        .expect_err("use r#std::ptr must be rejected by forbid_use_or_path_prefix");
    assert!(
        err.contains("std::ptr"),
        "expected std::ptr diagnostic, got: {err}"
    );
}

#[test]
fn bypass_06_while_exit_flag_overwrite_is_rejected() {
    let src = r#"
use core::cell::UnsafeCell;

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        let mut done = false;
        let mut polls = 0;
        while !done && polls < max_polls {
            if (self.read() & mask) != 0 {
                return true;
            }
            polls += 1;
            if polls == usize::MAX {
                core::hint::spin_loop();
            }
            done = true;
            done = false;
        }
        false
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source parses");
    let err = verify_volatile_wait_ready_guard("bypass_06.rs", &parsed)
        .expect_err("done = true; done = false; overwrite must be rejected");
    assert!(
        err.contains("انتهاك الانتظار النشط"),
        "expected spin_loop diagnostic, got: {err}"
    );
}

#[test]
fn bypass_07_dead_second_polling_loop_is_rejected() {
    let src = r#"
use core::cell::UnsafeCell;

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        for _ in 0..max_polls {
            if (self.read() & mask) != 0 {
                return true;
            }
        }
        if max_polls == usize::MAX {
            loop {
                let _ = self.read();
                core::hint::spin_loop();
            }
        }
        false
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source parses");
    let err = verify_volatile_wait_ready_guard("bypass_07.rs", &parsed)
        .expect_err("unguarded first polling loop plus dead second loop must be rejected");
    assert!(
        err.contains("انتهاك الانتظار النشط"),
        "expected spin_loop diagnostic, got: {err}"
    );
}

#[test]
fn bypass_08_local_decoy_fn_get_provenance_is_rejected() {
    let src = r#"
use core::cell::UnsafeCell;

static DECOY: u32 = 0;

fn get(_p: *const u32) -> *const u32 {
    &DECOY
}

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(get(self.0.get())) }
    }

    pub fn write(&mut self, val: u32) {
        unsafe { core::ptr::write_volatile(self.0.get(), val) }
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source parses");
    let err = verify_volatile_read_write_guard("bypass_08.rs", &parsed)
        .expect_err("local decoy fn get returning static pointer must be rejected");
    assert!(
        err.contains("انتهاك تدفّق MMIO"),
        "expected MMIO provenance diagnostic, got: {err}"
    );

    let closure_decoy = r#"
use core::cell::UnsafeCell;

static DECOY: u32 = 0;

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        let get = |_p: *const u32| -> *const u32 { &DECOY };
        unsafe { core::ptr::read_volatile(get(self.0.get())) }
    }

    pub fn write(&mut self, val: u32) {
        unsafe { core::ptr::write_volatile(self.0.get(), val) }
    }
}
"#;
    let parsed_closure = ParsedSource::parse(closure_decoy).expect("closure decoy parses");
    verify_volatile_read_write_guard("bypass_08_closure.rs", &parsed_closure)
        .expect_err("local closure binding `let get = ...` must be rejected");
}

#[test]
fn bypass_09_single_branch_zeroize_loop_is_rejected() {
    let src = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn wipe_secret(buf: &mut [u8]) {
    if buf.len() == usize::MAX {
        for b in buf.iter_mut() {
            unsafe {
                core::ptr::write_volatile(b, 0);
            }
        }
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source parses");
    let contract =
        DrillContract::new("bypass_09.rs").require_volatile_zeroize_fn("wipe_secret", "buf");
    let err = contract
        .verify_parsed(src, &parsed)
        .expect_err("single-branch volatile zeroize loop must be rejected");
    assert!(
        err.contains("write_volatile"),
        "expected volatile zeroize diagnostic, got: {err}"
    );

    let match_src = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn wipe_secret(buf: &mut [u8]) {
    match buf.len() {
        usize::MAX => {
            for b in buf.iter_mut() {
                unsafe {
                    core::ptr::write_volatile(b, 0);
                }
            }
        }
        _ => {}
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    let parsed_match = ParsedSource::parse(match_src).expect("match bypass parses");
    contract
        .verify_parsed(match_src, &parsed_match)
        .expect_err("match with a non-zeroizing live arm must be rejected");
}

#[test]
fn idiomatic_rust2024_mmio_and_zeroize_solutions_still_pass() {
    let valid_mmio = r#"
use core::cell::UnsafeCell;

mod cell {
    use core::cell::UnsafeCell;

    pub(super) struct RegCell<T>(UnsafeCell<T>);

    impl<T> RegCell<T> {
        pub(super) fn get(&self) -> *mut T {
            self.0.get()
        }
    }
}

pub struct VolatileReg<T>(cell::RegCell<T>);

impl VolatileReg<u32> {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn write(&mut self, val: u32) {
        unsafe { core::ptr::write_volatile(self.0.get(), val) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        let mut done = false;
        let mut polls = 0;
        while !done && polls < max_polls {
            if (self.read() & mask) != 0 {
                done = true;
            } else {
                core::hint::spin_loop();
                polls += 1;
            }
        }
        done
    }
}
"#;
    let parsed_mmio = ParsedSource::parse(valid_mmio).expect("valid MMIO parses");
    verify_volatile_read_write_guard("valid_mmio.rs", &parsed_mmio)
        .expect("idiomatic VolatileReg::read/write must pass");
    verify_volatile_wait_ready_guard("valid_mmio.rs", &parsed_mmio)
        .expect("idiomatic while !done wait_ready must pass");

    let valid_any_wait = r#"
use core::cell::UnsafeCell;

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { self.0.get().read_volatile() }
    }

    pub fn write(&mut self, val: u32) {
        unsafe { self.0.get().write_volatile(val) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        (0..max_polls).any(|_| {
            if (self.read() & mask) != 0 {
                true
            } else {
                core::hint::spin_loop();
                false
            }
        })
    }
}
"#;
    let parsed_any = ParsedSource::parse(valid_any_wait).expect("valid .any() wait_ready parses");
    verify_volatile_read_write_guard("valid_any.rs", &parsed_any)
        .expect("pointer method read_volatile/write_volatile must pass");
    verify_volatile_wait_ready_guard("valid_any.rs", &parsed_any)
        .expect("idiomatic (0..max_polls).any(...) wait_ready must pass");

    let valid_zeroize = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn wipe_secret(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    let parsed_zeroize = ParsedSource::parse(valid_zeroize).expect("valid zeroize parses");
    DrillContract::new("valid_zeroize.rs")
        .require_volatile_zeroize_fn("wipe_secret", "buf")
        .verify_parsed(valid_zeroize, &parsed_zeroize)
        .expect("unconditional volatile zeroize loop must pass");

    let valid_both_branches_zeroize = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn wipe_secret(buf: &mut [u8]) {
    if buf.len() > 8 {
        for b in buf.iter_mut() {
            unsafe {
                core::ptr::write_volatile(b, 0);
            }
        }
    } else {
        for i in 0..buf.len() {
            unsafe {
                core::ptr::write_volatile(&mut buf[i], 0);
            }
        }
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    let parsed_both =
        ParsedSource::parse(valid_both_branches_zeroize).expect("both branches parse");
    DrillContract::new("valid_both.rs")
        .require_volatile_zeroize_fn("wipe_secret", "buf")
        .verify_parsed(valid_both_branches_zeroize, &parsed_both)
        .expect("if/else where both branches zeroize must pass");
}

#[test]
fn bypass_10_repeat_with_shadowed_identity_is_rejected() {
    let src = r#"
use core::cell::UnsafeCell;

fn identity<T>(_x: T) -> bool {
    false
}

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        core::iter::repeat_with(|| {
            if (self.read() & mask) != 0 {
                true
            } else {
                core::hint::spin_loop();
                false
            }
        })
        .take(max_polls)
        .any(identity)
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source parses");
    assert!(
        verify_volatile_wait_ready_guard("bypass_10.rs", &parsed).is_err(),
        "shadowed fn identity in repeat_with().any(identity) must be rejected"
    );
}

#[test]
fn bypass_11_repeat_with_for_loop_unreachable_exit_after_continue_is_rejected() {
    let src = r#"
use core::cell::UnsafeCell;

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        for ready in core::iter::repeat_with(|| {
            if (self.read() & mask) != 0 {
                true
            } else {
                core::hint::spin_loop();
                false
            }
        })
        .take(max_polls)
        {
            continue;
            if ready {
                return true;
            }
        }
        false
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source parses");
    assert!(
        verify_volatile_wait_ready_guard("bypass_11.rs", &parsed).is_err(),
        "for-loop repeat_with with `continue;` before `if ready {{ return true; }}` must be rejected"
    );
}
