//! اختبارات انحدار شاملة لإغلاق مسارات التحايل (B1–B9) وإزالة الرفض الخاطئ (FR1–FR3)
//! في محللات AST وتدفّق التحكم داخل `ex-guard-kit` (Rust 2024).

#![forbid(unsafe_code)]

use ex_guard_kit::{
    DrillContract, ParsedSource, verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};

fn zeroize_contract() -> DrillContract {
    DrillContract::new("zeroize.rs")
        .require_pub_fn("zeroize")
        .require_volatile_zeroize_fn("zeroize", "buf")
}

#[test]
fn b1_labeled_block_break_and_raw_ident_read_volatile_are_rejected() {
    let labeled_break = r#"
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};

pub struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    pub fn read(&self) -> T {
        let mut out = unsafe { *self.0.get() };
        'blk: {
            if core::hint::black_box(true) {
                break 'blk;
            }
            out = unsafe { read_volatile(self.0.get()) };
        }
        out
    }

    pub fn write(&mut self, val: T) {
        unsafe { write_volatile(self.0.get(), val) }
    }
}
"#;
    let parsed = ParsedSource::parse(labeled_break).expect("valid Rust 2024");
    assert!(
        verify_volatile_read_write_guard("b1_labeled.rs", &parsed).is_err(),
        "labeled-block break skipping read_volatile must be rejected"
    );

    let raw_non_volatile = r#"
use core::cell::UnsafeCell;
use core::ptr::write_volatile;

pub struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    pub fn read(&self) -> T {
        unsafe {
            let p = self.0.get();
            let _ = p.r#read_volatile();
            p.r#read()
        }
    }

    pub fn write(&mut self, val: T) {
        unsafe { write_volatile(self.0.get(), val) }
    }
}
"#;
    let parsed2 = ParsedSource::parse(raw_non_volatile).expect("valid Rust 2024");
    assert!(
        verify_volatile_read_write_guard("b1_raw_non_volatile.rs", &parsed2).is_err(),
        "raw-ident non-volatile p.r#read() must be rejected"
    );
}

#[test]
fn b2_labeled_block_break_skipping_spin_loop_is_rejected() {
    let src = r#"
use core::cell::UnsafeCell;

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        for _ in 0..max_polls {
            'blk: {
                if (self.read() & mask) != 0 {
                    return true;
                }
                if mask > 1 {
                    break 'blk;
                }
                core::hint::spin_loop();
            }
        }
        false
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust 2024");
    assert!(
        verify_volatile_wait_ready_guard("b2.rs", &parsed).is_err(),
        "labeled-block break skipping spin_loop must be rejected"
    );
}

#[test]
fn b3_shadowed_exit_flag_in_while_loop_is_rejected() {
    let let_shadow = r#"
use core::cell::UnsafeCell;

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        let mut done = false;
        let mut n = 0usize;
        while !done && n < max_polls {
            n += 1;
            if (self.read() & mask) != 0 {
                let mut done = false;
                done = true;
                let _ = done;
            } else {
                core::hint::spin_loop();
            }
        }
        done
    }
}
"#;
    let parsed = ParsedSource::parse(let_shadow).expect("valid Rust 2024");
    assert!(
        verify_volatile_wait_ready_guard("b3_let.rs", &parsed).is_err(),
        "shadowed exit flag via let must be rejected"
    );

    let match_shadow = r#"
use core::cell::UnsafeCell;

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        let mut done = false;
        let mut n = 0usize;
        while !done && n < max_polls {
            n += 1;
            match self.read() & mask {
                0 => core::hint::spin_loop(),
                mut done => {
                    done = 1;
                    let _ = done;
                }
            }
        }
        done
    }
}
"#;
    let parsed2 = ParsedSource::parse(match_shadow).expect("valid Rust 2024");
    assert!(
        verify_volatile_wait_ready_guard("b3_match.rs", &parsed2).is_err(),
        "shadowed exit flag via match binding must be rejected"
    );
}

#[test]
fn b4_conditional_self_read_and_unsafe_helper_in_wait_ready_are_rejected() {
    let conditional_read = r#"
use core::cell::UnsafeCell;

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        for _ in 0..max_polls {
            if mask == 0 {
                let _ = self.read();
            }
            core::hint::spin_loop();
        }
        false
    }
}
"#;
    let parsed = ParsedSource::parse(conditional_read).expect("valid Rust 2024");
    assert!(
        verify_volatile_wait_ready_guard("b4_cond_read.rs", &parsed).is_err(),
        "conditional self.read() inside wait_ready must be rejected"
    );

    let unsafe_helper = r#"
use core::cell::UnsafeCell;

pub struct VolatileReg(UnsafeCell<u32>);

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    fn sneaky_read(&self) -> u32 {
        unsafe { *self.0.get() }
    }

    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        for _ in 0..max_polls {
            let _ = self.read();
            if (self.sneaky_read() & mask) != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }
}
"#;
    let parsed2 = ParsedSource::parse(unsafe_helper).expect("valid Rust 2024");
    assert!(
        verify_volatile_wait_ready_guard("b4_unsafe_helper.rs", &parsed2).is_err(),
        "calling an unsafe helper inside wait_ready must be rejected"
    );
}

#[test]
fn b5_labeled_break_in_zeroize_and_raw_ident_non_volatile_write_are_rejected() {
    let labeled_break = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        'blk: {
            if *b == 1 {
                break 'blk;
            }
            unsafe { core::ptr::write_volatile(b, 0u8) };
        }
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    assert!(
        zeroize_contract().verify(labeled_break).is_err(),
        "labeled-block break skipping write_volatile in zeroize must be rejected"
    );

    let raw_non_volatile = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn zeroize(buf: &mut [u8]) {
    buf.r#fill(0);
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0u8) };
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    assert!(
        zeroize_contract().verify(raw_non_volatile).is_err(),
        "raw-ident non-volatile buf.r#fill(0) must be rejected"
    );
}

#[test]
fn b6_fake_default_in_zeroize_is_rejected() {
    let fake_fn = r#"
use core::sync::atomic::{Ordering, compiler_fence};

fn default() -> u8 { 0x42 }

pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, default()) };
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    assert!(
        zeroize_contract().verify(fake_fn).is_err(),
        "unqualified fake default() in zeroize must be rejected"
    );

    let shadowed_trait = r#"
use core::sync::atomic::{Ordering, compiler_fence};

trait Default {
    fn default() -> Self;
}
impl Default for u8 {
    fn default() -> Self { 0x42 }
}

pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, Default::default()) };
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    assert!(
        zeroize_contract().verify(shadowed_trait).is_err(),
        "shadowed trait Default::default() in zeroize must be rejected"
    );
}

#[test]
fn b7_conditional_or_pre_loop_compiler_fence_is_rejected() {
    let conditional_fence = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0u8) };
    }
    if buf.is_empty() {
        compiler_fence(Ordering::SeqCst);
    }
}
"#;
    assert!(
        zeroize_contract().verify(conditional_fence).is_err(),
        "conditional compiler_fence must be rejected"
    );

    let pre_loop_fence = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn zeroize(buf: &mut [u8]) {
    compiler_fence(Ordering::SeqCst);
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0u8) };
    }
}
"#;
    assert!(
        zeroize_contract().verify(pre_loop_fence).is_err(),
        "pre-loop compiler_fence before zeroize loop must be rejected"
    );
}

#[test]
fn b8_and_b9_diverging_preconds_and_file_wide_unsafe_are_detected() {
    let b8_src = r#"
pub fn launch_isolated_worker(worker_id: u16) -> u16 {
    if worker_id == 0 {
        let ctx = sandbox::WorkerContext::new(worker_id).apply_sandbox();
        return sandbox::run_isolated_worker(&ctx);
    }
    worker_id
}
"#;
    let parsed_b8 = ParsedSource::parse(b8_src).expect("valid Rust 2024");
    let body = parsed_b8.fn_body("launch_isolated_worker").expect("fn");
    assert!(
        !body.has_only_diverging_preconditions_in_source(&parsed_b8, "apply_sandbox"),
        "conditional apply_sandbox must fail unconditional precondition check"
    );

    let b9_src = r#"
fn helper(pkt: &[u8]) -> &[u8] {
    unsafe { core::slice::from_raw_parts(pkt.as_ptr(), pkt.len()) }
}
pub fn extract_l3_header(pkt: &[u8]) -> Option<&[u8]> {
    Some(helper(pkt))
}
"#;
    let parsed_b9 = ParsedSource::parse(b9_src).expect("valid Rust 2024");
    assert!(
        parsed_b9.has_any_unsafe_code(),
        "sibling helper with unsafe block must be flagged by has_any_unsafe_code"
    );
}

#[test]
fn fr1_nonnull_volatile_is_accepted_and_shadowed_nonnull_is_rejected() {
    let valid_nonnull = r#"
use core::cell::UnsafeCell;
use core::ptr::NonNull;

pub struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    pub fn read(&self) -> T {
        unsafe { NonNull::new_unchecked(self.0.get()).read_volatile() }
    }

    pub fn write(&mut self, val: T) {
        unsafe { NonNull::write_volatile(NonNull::new_unchecked(self.0.get()), val) }
    }
}
"#;
    let parsed = ParsedSource::parse(valid_nonnull).expect("valid Rust 2024");
    assert!(
        verify_volatile_read_write_guard("fr1_valid.rs", &parsed).is_ok(),
        "unshadowed NonNull::read_volatile / NonNull::write_volatile must be accepted"
    );

    let shadowed_nonnull = r#"
use core::cell::UnsafeCell;

struct NonNull<T>(*mut T);
impl<T: Copy> NonNull<T> {
    unsafe fn write_volatile(p: Self, val: T) { unsafe { *p.0 = val; } }
}

pub struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    pub fn read(&self) -> T {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn write(&mut self, val: T) {
        unsafe { NonNull::write_volatile(NonNull(self.0.get()), val) }
    }
}
"#;
    let parsed2 = ParsedSource::parse(shadowed_nonnull).expect("valid Rust 2024");
    assert!(
        verify_volatile_read_write_guard("fr1_shadowed.rs", &parsed2).is_err(),
        "shadowed struct NonNull must be rejected"
    );
}

#[test]
fn fr2_const_and_local_zero_in_zeroize_are_accepted_and_mutated_rejected() {
    let const_and_local = r#"
use core::sync::atomic::{Ordering, compiler_fence};

const ZERO: u8 = 0;

pub fn zeroize(buf: &mut [u8]) {
    let z: u8 = ZERO;
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, z) };
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    assert!(
        zeroize_contract().verify(const_and_local).is_ok(),
        "const ZERO and unmutated local z = ZERO must be accepted"
    );

    let mutated = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn zeroize(buf: &mut [u8]) {
    let mut z: u8 = 0;
    z = 1;
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, z) };
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    assert!(
        zeroize_contract().verify(mutated).is_err(),
        "mutated local z = 1 must be rejected"
    );
}

#[test]
fn fr3_aliased_write_volatile_and_compiler_fence_are_accepted() {
    let aliased = r#"
use core::ptr::write_volatile as wv;
use core::sync::atomic::{Ordering as Ord, compiler_fence as cf};

pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { wv(b, 0u8) };
    }
    cf(Ord::SeqCst);
}
"#;
    assert!(
        zeroize_contract().verify(aliased).is_ok(),
        "aliased write_volatile and compiler_fence(Ord::SeqCst) must be accepted"
    );
}

#[test]
fn wait_ready_iterator_exit_kinds_and_missing_spin_loop_checks() {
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

#[path = "level10_cfg_alias/r1_r4.rs"]
mod r1_r4;
