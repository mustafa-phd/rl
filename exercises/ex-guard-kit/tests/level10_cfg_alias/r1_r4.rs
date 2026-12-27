//! اختبارات انحدار Rust 2024 `-D warnings` لمتطلبات R1–R4 في حراس المستوى 10.

use ex_guard_kit::{
    DrillContract, ParsedSource, verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};

use super::zeroize_contract;

fn assert_compiles_rust2024(tag: &str, src: &str) {
    let dir = ex_guard_kit::drills::TempDirGuard::new(tag);
    let src_path = dir.path().join("lib.rs");
    let out_path = dir.path().join("libout.rlib");
    std::fs::write(&src_path, src).expect("write temp rust source");
    let output = std::process::Command::new("rustc")
        .args(["--edition", "2024", "--crate-type", "lib", "-D", "warnings"])
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .expect("invoke rustc");
    assert!(
        output.status.success(),
        "payload `{tag}` must compile cleanly under rustc --edition 2024 -D warnings:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn r1_indirect_mut_ref_and_mem_replace_flag_resets_are_rejected() {
    let deref_mut_reset = r#"
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};

pub struct VolatileReg<T>(UnsafeCell<T>);
impl<T: Copy> VolatileReg<T> {
    pub fn read(&self) -> T { unsafe { read_volatile(self.0.get()) } }
    pub fn write(&mut self, val: T) { unsafe { write_volatile(self.0.get(), val) } }
}

pub fn wait_ready(reg: &VolatileReg<u32>, max_polls: usize) -> bool {
    let mut polls = 0usize;
    let mut done = false;
    while !done && polls < max_polls {
        let v = reg.read();
        if (v & 1) != 0 {
            return true;
        }
        done = true;
        *(&mut done) = false;
        polls += 1;
    }
    false
}
"#;
    assert_compiles_rust2024("r1_deref_mut", deref_mut_reset);
    let parsed = ParsedSource::parse(deref_mut_reset).expect("parse");
    assert!(
        verify_volatile_wait_ready_guard("r1_deref_mut.rs", &parsed).is_err(),
        "*(&mut done) = false bypass must be rejected"
    );

    let mem_replace_reset = r#"
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};

pub struct VolatileReg<T>(UnsafeCell<T>);
impl<T: Copy> VolatileReg<T> {
    pub fn read(&self) -> T { unsafe { read_volatile(self.0.get()) } }
    pub fn write(&mut self, val: T) { unsafe { write_volatile(self.0.get(), val) } }
}

pub fn wait_ready(reg: &VolatileReg<u32>, max_polls: usize) -> bool {
    let mut polls = 0usize;
    let mut done = false;
    while !done && polls < max_polls {
        let v = reg.read();
        if (v & 1) != 0 {
            return true;
        }
        done = true;
        let _ = core::mem::replace(&mut done, false);
        polls += 1;
    }
    false
}
"#;
    assert_compiles_rust2024("r1_mem_replace", mem_replace_reset);
    let parsed2 = ParsedSource::parse(mem_replace_reset).expect("parse");
    assert!(
        verify_volatile_wait_ready_guard("r1_mem_replace.rs", &parsed2).is_err(),
        "core::mem::replace(&mut done, false) bypass must be rejected"
    );
}

#[test]
fn r2_multi_flag_disjoint_branch_collapse_is_rejected() {
    let multi_flag_bypass = r#"
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};

pub struct VolatileReg<T>(UnsafeCell<T>);
impl<T: Copy> VolatileReg<T> {
    pub fn read(&self) -> T { unsafe { read_volatile(self.0.get()) } }
    pub fn write(&mut self, val: T) { unsafe { write_volatile(self.0.get(), val) } }
}

pub fn wait_ready(reg: &VolatileReg<u32>, max_polls: usize) -> bool {
    let mut polls = 0usize;
    let mut a = false;
    let mut b = false;
    while !a && !b && polls < max_polls {
        let v = reg.read();
        if (v & 1) != 0 {
            return true;
        }
        match v & 2 {
            0 => a = true,
            _ => b = true,
        }
        let _ = (a, b);
        a = false;
        b = false;
        polls += 1;
    }
    false
}
"#;
    assert_compiles_rust2024("r2_multi_flag", multi_flag_bypass);
    let parsed = ParsedSource::parse(multi_flag_bypass).expect("parse");
    assert!(
        verify_volatile_wait_ready_guard("r2_multi_flag.rs", &parsed).is_err(),
        "multi-flag disjoint match collapse before a = false; b = false; must be rejected"
    );
}

#[test]
fn r3_conditional_early_return_before_zeroize_loop_and_fence_is_rejected() {
    let early_ret_bypass = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn zeroize(buf: &mut [u8]) {
    if !buf.is_empty() {
        return;
    }
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    assert_compiles_rust2024("r3_early_ret", early_ret_bypass);
    assert!(
        zeroize_contract().verify(early_ret_bypass).is_err(),
        "if !buf.is_empty() {{ return; }} before zeroize loop and fence must be rejected"
    );

    let diverging_precond_ok = r#"
use core::sync::atomic::{Ordering, compiler_fence};

pub fn zeroize(buf: &mut [u8]) {
    if buf.len() > 1024 {
        panic!("oversized");
    }
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}
"#;
    assert_compiles_rust2024("r3_diverging_ok", diverging_precond_ok);
    assert!(
        zeroize_contract().verify(diverging_precond_ok).is_ok(),
        "diverging panic! precondition before zeroize loop must still be accepted"
    );
}

#[test]
fn r4_raw_addr_projections_accepted_and_nested_deref_rejected() {
    let valid_mmio_reg = r#"
use core::ptr::{read_volatile, write_volatile};

#[repr(C)]
pub struct RegBlock {
    pub status: u32,
    pub data: u32,
}

pub struct VolatileReg {
    regs: *mut RegBlock,
}

impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { read_volatile(&raw const (*self.regs).status) }
    }

    pub fn write(&mut self, val: u32) {
        unsafe { write_volatile(&raw mut (*self.regs).data, val) }
    }
}
"#;
    assert_compiles_rust2024("r4_valid_reg", valid_mmio_reg);
    let parsed = ParsedSource::parse(valid_mmio_reg).expect("parse");
    assert!(
        verify_volatile_read_write_guard("r4_valid_reg.rs", &parsed).is_ok(),
        "&raw const (*self.regs).status and &raw mut (*self.regs).data must be accepted"
    );

    let valid_drill03 = r#"
use core::ptr::read_volatile;

pub unsafe fn read_status(addr: *const u32) -> u32 {
    // SAFETY: addr points to a valid MMIO register.
    unsafe { read_volatile(&raw const *addr) }
}
"#;
    assert_compiles_rust2024("r4_valid_drill03", valid_drill03);
    let mmio_contract = DrillContract::new("03_mmio.rs")
        .require_unsafe_fn("read_status")
        .require_volatile_mmio_fn("read_status", "read_volatile", 1);
    assert!(
        mmio_contract.verify(valid_drill03).is_ok(),
        "&raw const *addr in require_volatile_mmio_fn must be accepted"
    );

    let nested_deref_bad = r#"
use core::ptr::read_volatile;

pub unsafe fn read_status(pptr: *const *const u32) -> u32 {
    // SAFETY: deliberately dereferences outer pointer non-volatilely.
    unsafe { read_volatile(&raw const **pptr) }
}
"#;
    assert_compiles_rust2024("r4_nested_bad", nested_deref_bad);
    assert!(
        mmio_contract.verify(nested_deref_bad).is_err(),
        "&raw const **pptr nested dereference must be rejected"
    );
}
