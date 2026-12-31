//! اختبارات انحدار الموجة 9C لحزمة `ex-guard-kit`:
//! - رفض `continue` المبكر قبل `core::hint::spin_loop()` في `wait_ready`
//! - توسيع الماكرو ذي البادئة الحرفية (مثل `mk_fake!(go read_volatile write_volatile);`) لكشف التظليل
//! - تشديد `RequireVolatileZeroizeFn` (ماكروهات على مستوى الوحدة، `if false { compiler_fence(...) }`,
//!   قيم غير صفرية مثل `0xFF`, واستدعاءات `write_volatile` المشروطة أو المتجاوزة عبر `continue`)
//! - تضييق `NON_VOLATILE_PTR_METHOD_CALLS` للسماح بـ `Option::as_ref` داخل `unsafe` مع استمرار
//!   رفض أساليب المؤشرات الخام و`NonNull` و`UnsafeCell`.

#[cfg(feature = "mmio-guard")]
use ex_guard_kit::ast::ParsedSource;
use ex_guard_kit::contract::DrillContract;
#[cfg(feature = "mmio-guard")]
use ex_guard_kit::mmio_guard::{
    verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};

#[cfg(feature = "mmio-guard")]
fn test_early_continue_before_spin_loop_rejected() {
    let bypass = r#"
#![no_std]
pub struct VolatileReg(*mut u32);
impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0) }
    }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        for _ in 0..max_polls {
            if self.read() & mask != 0 {
                return true;
            }
            if max_polls > 0 {
                continue;
            }
            core::hint::spin_loop();
        }
        false
    }
}
"#;
    let parsed = ParsedSource::parse(bypass).expect("parse early continue bypass");
    assert!(
        verify_volatile_wait_ready_guard("mmio.rs", &parsed).is_err(),
        "early `if max_polls > 0 {{ continue; }}` before spin_loop() must be rejected"
    );

    let spin_before_continue = r#"
#![no_std]
pub struct VolatileReg(*mut u32);
impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0) }
    }
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        for _ in 0..max_polls {
            if self.read() & mask != 0 {
                return true;
            }
            core::hint::spin_loop();
            if max_polls > 0 {
                continue;
            }
        }
        false
    }
}
"#;
    let parsed_ok = ParsedSource::parse(spin_before_continue).expect("parse valid spin-continue");
    assert!(
        verify_volatile_wait_ready_guard("mmio.rs", &parsed_ok).is_ok(),
        "spin_loop() before continue must still pass verify_volatile_wait_ready_guard"
    );
}

#[cfg(feature = "mmio-guard")]
fn test_literal_prefix_macro_shadow_rejected() {
    let mmio_bypass = r#"
#![no_std]
macro_rules! mk_fake {
    (go $r:ident $w:ident) => {
        unsafe fn $r<T>(_p: *const T) -> T { loop {} }
        unsafe fn $w<T>(_p: *mut T, _v: T) {}
    };
}
mk_fake!(go read_volatile write_volatile);

pub struct VolatileReg {
    addr: *mut u32,
}
impl VolatileReg {
    pub fn read(&self) -> u32 {
        unsafe { read_volatile(self.addr) }
    }
    pub fn write(&mut self, val: u32) {
        unsafe { write_volatile(self.addr, val) }
    }
}
"#;
    let parsed = ParsedSource::parse(mmio_bypass).expect("parse literal-prefix macro shadow");
    let err = verify_volatile_read_write_guard("mmio.rs", &parsed)
        .expect_err("literal-prefix macro shadow must fail verify_volatile_read_write_guard");
    assert!(
        err.contains("انتهاك التظليل"),
        "expected Arabic shadowing diagnostic, got: {err}"
    );

    let drill03_bypass = r#"
#![no_std]
macro_rules! mk_fake {
    (go $r:ident $w:ident) => {
        unsafe fn $r<T>(_p: *const T) -> T { loop {} }
        unsafe fn $w<T>(_p: *mut T, _v: T) {}
    };
}
mk_fake!(go read_volatile write_volatile);

pub fn read_mmio(addr: *const u32) -> u32 {
    unsafe { read_volatile(addr) }
}
pub fn write_mmio(addr: *mut u32, val: u32) {
    unsafe { write_volatile(addr, val) }
}
"#;
    let drill03_contract = DrillContract::new("03_mmio.rs")
        .require_volatile_mmio_fn("read_mmio", "read_volatile", 1)
        .require_volatile_mmio_fn("write_mmio", "write_volatile", 2);
    let drill_err = drill03_contract
        .verify(drill03_bypass)
        .expect_err("literal-prefix macro shadow must fail Drill 03 DrillContract");
    assert!(
        drill_err.contains("انتهاك التظليل"),
        "expected Arabic shadowing diagnostic from DrillContract, got: {drill_err}"
    );
}

fn test_volatile_zeroize_hardening() {
    let contract =
        DrillContract::new("zeroize.rs").require_volatile_zeroize_fn("zeroize_bytes", "buf");

    // 1) Module-level macro hiding a non-volatile write (both simple and literal-prefix)
    let macro_non_volatile = r#"
macro_rules! sneaky_wipe {
    ($b:expr) => { $b.fill(0); };
}
pub fn zeroize_bytes(buf: &mut [u8]) {
    sneaky_wipe!(buf);
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable pointer to an element of `buf`.
        unsafe { core::ptr::write_volatile(b, 0); }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    let err = contract
        .verify(macro_non_volatile)
        .expect_err("module-level macro non-volatile write must fail RequireVolatileZeroizeFn");
    assert!(err.contains("write_volatile"), "unexpected error: {err}");

    let prefix_macro_non_volatile = r#"
macro_rules! sneaky_wipe {
    (go $b:expr) => { $b.fill(0); };
}
pub fn zeroize_bytes(buf: &mut [u8]) {
    sneaky_wipe!(go buf);
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable pointer to an element of `buf`.
        unsafe { core::ptr::write_volatile(b, 0); }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    let err = contract.verify(prefix_macro_non_volatile).expect_err(
        "literal-prefix module-level macro non-volatile write must fail RequireVolatileZeroizeFn",
    );
    assert!(err.contains("write_volatile"), "unexpected error: {err}");

    // 2) Dead `if false { compiler_fence(Ordering::SeqCst); }`
    let dead_fence = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable pointer to an element of `buf`.
        unsafe { core::ptr::write_volatile(b, 0); }
    }
    if false {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}
"#;
    let err = contract.verify(dead_fence).expect_err(
        "dead `if false { compiler_fence(Ordering::SeqCst); }` must fail RequireVolatileZeroizeFn",
    );
    assert!(err.contains("compiler_fence"), "unexpected error: {err}");

    // 3) Non-zero `write_volatile` values (`0xFF` free call and method call)
    let nonzero_free = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable pointer to an element of `buf`.
        unsafe { core::ptr::write_volatile(b, 0xFF); }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    let err = contract
        .verify(nonzero_free)
        .expect_err("non-zero `write_volatile(b, 0xFF)` must fail RequireVolatileZeroizeFn");
    assert!(err.contains("write_volatile"), "unexpected error: {err}");

    let nonzero_method = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    let ptr = buf.as_mut_ptr();
    for i in 0..buf.len() {
        // SAFETY: `i < buf.len()` keeps `ptr.add(i)` in bounds.
        unsafe { ptr.add(i).write_volatile(1u8); }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    let err = contract
        .verify(nonzero_method)
        .expect_err("non-zero `ptr.add(i).write_volatile(1u8)` must fail RequireVolatileZeroizeFn");
    assert!(err.contains("write_volatile"), "unexpected error: {err}");

    test_volatile_zeroize_conditional_and_valid(&contract);
}

fn test_volatile_zeroize_conditional_and_valid(contract: &DrillContract) {
    // 4) Conditionally skipped `write_volatile` inside loop
    let conditional_skip = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        if *b != 0 {
            // SAFETY: `b` is a valid mutable pointer to an element of `buf`.
            unsafe { core::ptr::write_volatile(b, 0); }
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    let err = contract
        .verify(conditional_skip)
        .expect_err("conditionally skipped `write_volatile` must fail RequireVolatileZeroizeFn");
    assert!(err.contains("write_volatile"), "unexpected error: {err}");

    let continue_skip = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        if *b == 0 {
            continue;
        }
        // SAFETY: `b` is a valid mutable pointer to an element of `buf`.
        unsafe { core::ptr::write_volatile(b, 0); }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    let err = contract.verify(continue_skip).expect_err(
        "early `continue` skipping `write_volatile` must fail RequireVolatileZeroizeFn",
    );
    assert!(err.contains("write_volatile"), "unexpected error: {err}");

    // 5) Valid zeroize implementations still pass
    let valid_u8 = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable pointer to an element of `buf`.
        unsafe { core::ptr::write_volatile(b, 0u8); }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    if let Err(err) = contract.verify(valid_u8) {
        panic!("valid unconditional zeroize with `0u8` must pass, got: {err}");
    }

    let valid_loop_break = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    let mut i = 0usize;
    let ptr = buf.as_mut_ptr();
    loop {
        if i >= buf.len() {
            break;
        }
        // SAFETY: `i < buf.len()` keeps `ptr.add(i)` in bounds.
        unsafe { ptr.add(i).write_volatile(0); }
        i += 1;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    if let Err(err) = contract.verify(valid_loop_break) {
        panic!(
            "valid `loop` with buf-bound `break` and unconditional `write_volatile(0)` must pass, got: {err}"
        );
    }
}

#[cfg(feature = "mmio-guard")]
fn test_non_volatile_ptr_receiver_narrowing() {
    // Positive: Option::as_ref inside unsafe block passes
    let safe_option_as_ref = r#"
pub struct VolatileReg {
    addr: *mut u32,
    fallback: Option<u32>,
}
impl VolatileReg {
    pub fn read(&self) -> u32 {
        let local_opt: Option<u32> = Some(7);
        // SAFETY: `self.addr` points to a valid MMIO register.
        unsafe {
            let _ = self.fallback.as_ref();
            let _ = local_opt.as_ref();
            let _ = Some(1u32).as_ref();
            core::ptr::read_volatile(self.addr)
        }
    }
    pub fn write(&mut self, val: u32) {
        let opt = Some(val);
        // SAFETY: `self.addr` points to a valid MMIO register.
        unsafe {
            let _ = opt.as_ref();
            core::ptr::write_volatile(self.addr, val);
        }
    }
}
"#;
    let parsed_safe = ParsedSource::parse(safe_option_as_ref).expect("parse safe Option::as_ref");
    assert!(
        verify_volatile_read_write_guard("mmio.rs", &parsed_safe).is_ok(),
        "safe Option::as_ref inside unsafe block must not be falsely rejected"
    );

    let safe_param_option = r#"
pub fn read_mmio(addr: *const u32, tag: Option<u32>) -> u32 {
    // SAFETY: `addr` points to a valid MMIO register.
    unsafe {
        let _ = tag.as_ref();
        core::ptr::read_volatile(addr)
    }
}
"#;
    let read_contract =
        DrillContract::new("mmio.rs").require_volatile_mmio_fn("read_mmio", "read_volatile", 1);
    if let Err(err) = read_contract.verify(safe_param_option) {
        panic!("Option parameter `.as_ref()` inside unsafe block must pass, got: {err}");
    }

    // Negative: raw pointer methods, NonNull::as_ref, and UnsafeCell::get().read() still rejected
    for (label, src) in [
        (
            "raw ptr as_ref",
            r#"
pub fn read_mmio(addr: *const u32) -> u32 {
    // SAFETY: test fixture.
    unsafe {
        let _ = addr.as_ref();
        core::ptr::read_volatile(addr)
    }
}
"#,
        ),
        (
            "raw ptr read",
            r#"
pub fn read_mmio(addr: *const u32) -> u32 {
    // SAFETY: test fixture.
    unsafe {
        let _ = addr.read();
        core::ptr::read_volatile(addr)
    }
}
"#,
        ),
        (
            "raw ptr write",
            r#"
pub fn read_mmio(addr: *mut u32) -> u32 {
    // SAFETY: test fixture.
    unsafe {
        addr.write(0);
        core::ptr::read_volatile(addr)
    }
}
"#,
        ),
        (
            "raw ptr replace",
            r#"
pub fn read_mmio(addr: *mut u32) -> u32 {
    // SAFETY: test fixture.
    unsafe {
        let _ = addr.replace(0);
        core::ptr::read_volatile(addr)
    }
}
"#,
        ),
        (
            "raw ptr swap",
            r#"
pub fn read_mmio(addr: *mut u32, other: *mut u32) -> u32 {
    // SAFETY: test fixture.
    unsafe {
        addr.swap(other);
        core::ptr::read_volatile(addr)
    }
}
"#,
        ),
        (
            "NonNull as_ref",
            r#"
use core::ptr::NonNull;
pub fn read_mmio(addr: *mut u32) -> u32 {
    // SAFETY: test fixture.
    unsafe {
        let nn = NonNull::new_unchecked(addr);
        let _ = nn.as_ref();
        core::ptr::read_volatile(addr)
    }
}
"#,
        ),
        (
            "UnsafeCell get().read()",
            r#"
use core::cell::UnsafeCell;
pub fn read_mmio(addr: *const u32, cell: &UnsafeCell<u32>) -> u32 {
    // SAFETY: test fixture.
    unsafe {
        let _ = cell.get().read();
        core::ptr::read_volatile(addr)
    }
}
"#,
        ),
    ] {
        let err = read_contract.verify(src).expect_err(&format!(
            "non-volatile pointer method `{label}` inside unsafe must still be rejected"
        ));
        assert!(
            err.contains("انتهاك تدفّق MMIO"),
            "expected MMIO flow rejection for `{label}`, got: {err}"
        );
    }
}

pub fn run() {
    #[cfg(feature = "mmio-guard")]
    test_early_continue_before_spin_loop_rejected();
    #[cfg(feature = "mmio-guard")]
    test_literal_prefix_macro_shadow_rejected();
    test_volatile_zeroize_hardening();
    #[cfg(feature = "mmio-guard")]
    test_non_volatile_ptr_receiver_narrowing();
}
